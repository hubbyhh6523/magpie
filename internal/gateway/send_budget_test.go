package gateway

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/provider"
)

// fakeUpstream is a transport that answers or fails as told and records
// what reached it: the wire sends a budget is meant to bound.
type fakeUpstream struct {
	sends int
	keys  []string
	fail  bool
}

func (f *fakeUpstream) RoundTrip(r *http.Request) (*http.Response, error) {
	f.sends++
	f.keys = append(f.keys, r.Header.Get("Idempotency-Key"))
	if r.Body != nil {
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	if f.fail {
		return nil, errors.New("connection reset")
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
}

func budgetRequest(ctx context.Context, url, body string) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(body)), nil }
	return req
}

// A request asked again and again by every layer — here, the transport
// asked directly, as each layer's send passes it — is sent at most
// sendBudgetMost times; the next send is refused before it goes out,
// with the budget's error, and nothing more reaches the vendor.
func TestSendBudgetStopsTheSends(t *testing.T) {
	up := &fakeUpstream{fail: true}
	tr := rpmTransport{up}
	ctx := withSendBudget(context.Background())
	var err error
	for i := 0; i < sendBudgetMost+50; i++ {
		_, err = tr.RoundTrip(budgetRequest(ctx, "https://vendor.example/v1/chat/completions", `{"model":"m"}`))
	}
	if up.sends != sendBudgetMost {
		t.Fatalf("%d sends reached the vendor, want %d", up.sends, sendBudgetMost)
	}
	var spent errSendBudget
	if !errors.As(err, &spent) {
		t.Fatalf("the refused send's error is %v, want errSendBudget", err)
	}
	// a GET inside the same request is not charged and still goes
	get, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://vendor.example/v1/models", nil)
	if _, err := tr.RoundTrip(get); err == nil || strings.Contains(err.Error(), sendBudgetWords) {
		t.Fatalf("a GET after the budget was spent: %v", err)
	}
	// and a request with no budget (magpie's own send) is not charged
	if _, err := tr.RoundTrip(budgetRequest(context.Background(), "https://vendor.example/v1/chat/completions", `{}`)); err != nil && strings.Contains(err.Error(), sendBudgetWords) {
		t.Fatalf("an unbudgeted send was refused: %v", err)
	}
}

// The bytes bound cuts a large body re-uploaded whole before the count
// does: sendBudgetBodies bodies of the largest sent, past the floor.
func TestSendBudgetStopsTheBytes(t *testing.T) {
	up := &fakeUpstream{fail: true}
	tr := rpmTransport{up}
	ctx := withSendBudget(context.Background())
	body := strings.Repeat("x", 2<<20)
	var err error
	for i := 0; i < sendBudgetMost; i++ {
		_, err = tr.RoundTrip(budgetRequest(ctx, "https://vendor.example/v1/chat/completions", body))
		if err != nil && strings.Contains(err.Error(), sendBudgetWords) {
			break
		}
	}
	if up.sends != sendBudgetBodies {
		t.Fatalf("%d 2MiB sends reached the vendor, want %d (the bytes bound)", up.sends, sendBudgetBodies)
	}
	if err == nil || !strings.Contains(err.Error(), sendBudgetWords) {
		t.Fatalf("the refused send's error is %v, want the budget's", err)
	}
}

// A plugin account's send, which goes past the transport, is charged
// through the gate the gateway sets on the provider.
func TestSendBudgetGatesPluginSends(t *testing.T) {
	ctx := withSendBudget(context.Background())
	b := sendBudgetOf(ctx)
	for i := 0; i < sendBudgetMost; i++ {
		if err := b.count(http.MethodPost, 1); err != nil {
			t.Fatalf("send %d refused early: %v", i, err)
		}
	}
	req := budgetRequest(ctx, "https://plugin.example/v1/chat/completions", `{}`)
	if err := provider.PluginSendGate(req); err == nil || !strings.Contains(err.Error(), sendBudgetWords) {
		t.Fatalf("the plugin gate let a spent budget's send through: %v", err)
	}
}

// The budget's refusal is nobody's fault: no account rests for it, and
// neither busy nor passing asks again for it.
func TestSendBudgetRefusalRestsNobody(t *testing.T) {
	body := []byte(errSendBudget{sends: sendBudgetMost}.Error())
	if got := failure(http.StatusBadGateway, body); got != failProxy {
		t.Fatalf("failure = %q, want %q", got, failProxy)
	}
	if busy(http.StatusBadGateway, body) {
		t.Fatal("a budget refusal is busy: a patience would ask it again in rounds")
	}
	if _, ok := passing(http.StatusBadGateway, nil, body, 0); ok {
		t.Fatal("a budget refusal passes: the same one would be asked again after a pause")
	}
}

// The same logical send to an official host carries the same
// Idempotency-Key while no answer has come back, a fresh one once the
// vendor has answered (an empty reply asked again is a new ask), and a
// different request's keys differ. Another host is sent none.
func TestIdempotencyKeyStableUntilAnswered(t *testing.T) {
	up := &fakeUpstream{fail: true}
	tr := rpmTransport{up}
	ctx := withSendBudget(context.Background())
	send := func(ctx context.Context, url, body string) {
		_, _ = tr.RoundTrip(budgetRequest(ctx, url, body))
	}
	send(ctx, "https://api.openai.com/v1/chat/completions", `{"model":"m"}`)
	send(ctx, "https://api.openai.com/v1/chat/completions", `{"model":"m"}`)
	if up.keys[0] == "" || up.keys[0] != up.keys[1] {
		t.Fatalf("a retry after no answer carried keys %q, %q", up.keys[0], up.keys[1])
	}
	// a refit: another body, another key, never the first body's
	send(ctx, "https://api.openai.com/v1/chat/completions", `{"model":"m","max_tokens":1}`)
	if up.keys[2] == up.keys[0] {
		t.Fatalf("a different body reused key %q", up.keys[2])
	}
	// answered, then asked again: a fresh key
	up.fail = false
	send(ctx, "https://api.openai.com/v1/chat/completions", `{"model":"m"}`)
	send(ctx, "https://api.openai.com/v1/chat/completions", `{"model":"m"}`)
	if up.keys[3] != up.keys[0] {
		t.Fatalf("the answered send's key is %q, want the retry's %q", up.keys[3], up.keys[0])
	}
	if up.keys[4] == "" || up.keys[4] == up.keys[3] {
		t.Fatalf("a send after an answer reused key %q", up.keys[4])
	}
	// another client request, the same body: a different key
	send(withSendBudget(context.Background()), "https://api.openai.com/v1/chat/completions", `{"model":"m"}`)
	if up.keys[5] == "" || up.keys[5] == up.keys[0] || up.keys[5] == up.keys[4] {
		t.Fatalf("another request's key is %q, want its own", up.keys[5])
	}
	// a host that isn't an official one is sent no key
	send(ctx, "https://relay.example/v1/chat/completions", `{"model":"m"}`)
	if up.keys[6] != "" {
		t.Fatalf("a relay was sent Idempotency-Key %q", up.keys[6])
	}
	// Anthropic's official host is, as OpenAI's is
	send(ctx, "https://api.anthropic.com/v1/messages", `{"model":"m"}`)
	if up.keys[7] == "" {
		t.Fatal("api.anthropic.com was sent no Idempotency-Key")
	}
}

// Magpie's own retry pauses are spread ±25% around their mean, at both
// ends of the spread; a vendor's Retry-After is waited as said.
func TestRetryPausesAreJittered(t *testing.T) {
	old := waitJitter
	t.Cleanup(func() { waitJitter = old })
	for _, spread := range []float64{0.75, 1.0, 1.25} {
		waitJitter = func() float64 { return spread }
		wait, ok := passing(http.StatusServiceUnavailable, nil, []byte(`{"error":{"message":"busy"}}`), 1)
		if !ok {
			t.Fatal("a busy vendor does not pass")
		}
		if want := time.Duration(float64(2*retryPause) * spread); wait != want {
			t.Fatalf("passing's pause at spread %v is %v, want %v", spread, wait, want)
		}
	}
	waitJitter = func() float64 { return 0.75 }
	wait, ok := passing(http.StatusTooManyRequests, http.Header{"Retry-After": {"3"}}, []byte(`{"error":{"message":"rate limit"}}`), 0)
	if !ok || wait != 3*time.Second {
		t.Fatalf("a Retry-After pause is (%v, %v), want (3s, true): the vendor's time is not jittered", wait, ok)
	}
	// the spread itself stays within ±25% of the mean
	waitJitter = old
	for i := 0; i < 1000; i++ {
		if d := jitterWait(4 * time.Second); d < 3*time.Second || d > 5*time.Second {
			t.Fatalf("jitterWait(4s) = %v, outside ±25%%", d)
		}
	}
}

// budgeted gives a POST its budget, a GET none, and keeps one already
// there, as headerLogged keeps its log.
func TestBudgetedMiddleware(t *testing.T) {
	var got *sendBudget
	h := budgeted(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = sendBudgetOf(r.Context())
	}))
	h.ServeHTTP(nil, budgetRequest(context.Background(), "https://magpie.example/v1/chat/completions", `{}`))
	if got == nil {
		t.Fatal("a POST got no send budget")
	}
	first := got
	req := budgetRequest(context.WithValue(context.Background(), sendBudgetKey{}, first), "https://magpie.example/v1/chat/completions", `{}`)
	h.ServeHTTP(nil, req)
	if got != first {
		t.Fatal("a request handed on inside got a fresh budget")
	}
	get, _ := http.NewRequest(http.MethodGet, "https://magpie.example/v1/models", nil)
	h.ServeHTTP(nil, get)
	if got != nil {
		t.Fatal("a GET got a send budget")
	}
}
