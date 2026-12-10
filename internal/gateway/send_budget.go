package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"
)

// One client request's upstream sends are bounded whole, however many
// layers ask again: the transport's replay, forward's refits, the
// passthrough's re-ask, an empty reply's, the passing retries, the next
// candidate, a patience's rounds. Each layer is bounded on its own, but
// they multiply: #5346 was one request tried 656 times, 20 GB of bodies
// re-uploaded in a day, and only that shape (the Qoder plugin's queue
// answer, queued) was closed. This is the general backstop.
//
// The bound is counted where every send passes: rpmTransport, the
// gateway client's transport, and the plugin gate (provider.PluginSendGate)
// for a plugin account, whose fetch goes past that transport. A replay
// under the transport (replayable, drawsApart) counts again through
// countReplay. What isn't counted: Go's own replay of a request on a
// dropped kept-alive connection, inside http.Transport where nothing
// here can see it (at most one extra wire send per counted send, on a
// connection the vendor had already dropped); a plugin's own sends to
// its vendor once the request is handed to it; and a send magpie makes
// for itself with no client request behind it (a probe, a background
// loop), which has no budget in its context.
//
// The numbers: one candidate asked in every way it can be — a refit or
// two, an auth retry, an empty reply asked again, the passing retries —
// is under twenty sends. A group of eight members each failing once and
// a patience asking them again for three rounds is about thirty. 96
// sends is three times that, and a seventh of #5346's 656. The bytes
// bound is tighter for a body sent whole again and again: 48 bodies of
// the largest body this request has sent (a refit is smaller, a
// translation near enough), with a floor so a request of small sends —
// a search's, a count's — is bound by the count, not by its first small
// body. A chain longer than that is cut: a pool of more than 48
// accounts each asked the whole body once, or a patience's later rounds
// over many members, ends on this error instead of the vendor's. That
// is the accident's shape, and the trade is stated in the error.
const (
	sendBudgetMost   = 96
	sendBudgetBodies = 48
	sendBudgetFloor  = 64 << 20
)

// sendBudgetWords mark the budget's error in a failure's message, read by
// failure as nobody's fault (failProxy): nothing was sent, so no account
// rests for it, and busy and passing don't ask again for it.
const sendBudgetWords = "upstream send budget spent"

type errSendBudget struct {
	sends int
	bytes int64
}

func (e errSendBudget) Error() string {
	return fmt.Sprintf("%s: this request has already been sent upstream %d times (%d bytes) and magpie will not send it again; the vendor's last answer is in the tries before this one", sendBudgetWords, e.sends, e.bytes)
}

type sendBudgetKey struct{}

// sendBudget is one client request's count of upstream sends and the
// bytes they carried, and the idempotency keys it has used.
type sendBudget struct {
	mu      sync.Mutex
	sends   int
	bytes   int64
	largest int64
	nonce   string
	keys    map[string]*idemKey
}

// idemKey is the Idempotency-Key one body to one host goes with, and
// whether that host has answered a send carrying it.
type idemKey struct {
	key      string
	answered bool
	gens     int
}

// budgeted gives each request a client makes of the gateway its send
// budget. A GET has none: it sends no body upstream, and a page's reads
// aren't a call. One already in the context is kept, as headerLogged
// keeps its log: a request handed on inside is the same request, while a
// socket's turn, whose context comes from the socket's GET, gets its own.
func budgeted(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			h.ServeHTTP(w, r)
			return
		}
		if _, ok := r.Context().Value(sendBudgetKey{}).(*sendBudget); ok {
			h.ServeHTTP(w, r)
			return
		}
		h.ServeHTTP(w, r.WithContext(withSendBudget(r.Context())))
	})
}

func withSendBudget(ctx context.Context) context.Context {
	return context.WithValue(ctx, sendBudgetKey{}, &sendBudget{
		nonce: fmt.Sprintf("%016x%016x", rand.Uint64(), rand.Uint64()),
		keys:  map[string]*idemKey{},
	})
}

func sendBudgetOf(ctx context.Context) *sendBudget {
	b, _ := ctx.Value(sendBudgetKey{}).(*sendBudget)
	return b
}

// count charges one send of n body bytes to ctx's budget, or refuses it
// with errSendBudget once the budget is spent. No budget, no charge: a
// send magpie makes for itself. A GET or HEAD sends no body and is not
// charged, so a model list read inside a request doesn't spend it.
func (b *sendBudget) count(method string, n int64) error {
	if b == nil || method == http.MethodGet || method == http.MethodHead {
		return nil
	}
	if n < 0 {
		n = 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	largest := max(b.largest, n)
	if b.sends >= sendBudgetMost || b.bytes+n > max(int64(sendBudgetFloor), sendBudgetBodies*largest) {
		return errSendBudget{sends: b.sends, bytes: b.bytes}
	}
	b.sends++
	b.bytes += n
	b.largest = largest
	return nil
}

// countReplay charges a replay under the transport — replayable's second
// try on a new connection, drawsApart's through the uploads transport —
// to the same budget, so a send that goes on the wire twice counts twice.
func countReplay(req *http.Request) error {
	return sendBudgetOf(req.Context()).count(req.Method, req.ContentLength)
}

// idempotencyHosts are the hosts sent an Idempotency-Key. Neither
// OpenAI's Chat Completions or Responses nor Anthropic's Messages
// documents honouring one (OpenAI's documented key is its Agentic
// Commerce API's; Anthropic publishes none), so no other vendor is sent
// a header it may refuse. These two are sent it because their own SDKs
// carry the header's machinery — a key generated per request, stable
// across the SDK's retries, under this name — even though the SDKs
// leave it switched off: the header is one their stack knows, inert if
// ignored, and a retry after a lost answer is deduplicated if it is
// honoured after all. The key is bound to the body (below), so a vendor
// that honours it can neither refuse a refit for reusing a key on a
// different body nor replay one body's answer to another.
var idempotencyHosts = map[string]bool{
	"api.openai.com":    true,
	"api.anthropic.com": true,
}

// idempotencyKey is the key req goes with, "" when it goes with none: no
// budget (magpie's own send), a host not in idempotencyHosts, a body
// that can't be read again to bind the key to it, or a key the agent or
// a plugin already put on it, which is theirs to keep. The same logical
// send asked again — the same host, path and body, after no answer came
// back — carries the same key, so a vendor that honours it deduplicates
// the retry whose first answer was lost. Once the vendor has answered a
// send with that key, the next send of the same body is a new ask (an
// empty reply asked again, a cut stream, a 429's retry) and gets a fresh
// key: replaying the answered one would hand back the very reply magpie
// is asking again to replace. A different client request has a different
// nonce, so its keys differ even for the same body.
func (b *sendBudget) idempotencyKey(req *http.Request) string {
	if b == nil || req.Method != http.MethodPost || req.URL == nil ||
		!idempotencyHosts[req.URL.Hostname()] || req.Header.Get("Idempotency-Key") != "" ||
		req.GetBody == nil {
		return ""
	}
	body, err := req.GetBody()
	if err != nil {
		return ""
	}
	h := sha256.New()
	h.Write([]byte(req.URL.Hostname() + "\x00" + req.URL.Path + "\x00"))
	_, err = io.Copy(h, body)
	body.Close()
	if err != nil {
		return ""
	}
	sum := hex.EncodeToString(h.Sum(nil))
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.keys[sum]
	if e == nil {
		e = &idemKey{}
		b.keys[sum] = e
	}
	if e.key == "" || e.answered {
		e.gens++
		e.key = fmt.Sprintf("magpie-%s-%s-%d", b.nonce, sum[:16], e.gens)
		e.answered = false
	}
	return e.key
}

// answered notes that a send carrying key got an answer back, so the
// next send of that body mints a fresh key (idempotencyKey).
func (b *sendBudget) answered(key string) {
	if b == nil || key == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.keys {
		if e.key == key {
			e.answered = true
			return
		}
	}
}

// waitJitter spreads a retry pause ±25% around its mean, so the many
// requests one vendor moment turned away aren't all sent again in the
// same instant, to be turned away again together. A variable, as
// overloadJitter is, so a test can set the value it runs (LESSONS.md:
// randomness in a timing decision is a variable a test can set). A
// vendor's Retry-After is never jittered: it is the vendor's own time,
// and shortening it asks before the vendor said to; lengthening it
// only waits longer than asked. The pauses magpie chooses itself are
// the ones spread.
var waitJitter = func() float64 { return 0.75 + 0.5*rand.Float64() }

// jitterWait is d spread by waitJitter.
func jitterWait(d time.Duration) time.Duration {
	return time.Duration(float64(d) * waitJitter())
}
