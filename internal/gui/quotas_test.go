package gui

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/catalog"
	"github.com/yetone/magpie/internal/provider"
)

// GET /api/quotas answers the kept cards (quotas.json) without asking a
// vendor: a small client polls it for the Providers tab's balances. A
// provider with no card yet is left out, never an error for the rest.
func TestQuotasReadsKeptCards(t *testing.T) {
	home := sandboxHome(t)
	now := holdUsageClock(t, time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC))
	user := "quotas-test@example.com"
	jwt := func(claims map[string]any) string {
		b, _ := json.Marshal(claims)
		return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".sig"
	}
	write := func(path string, data any) {
		t.Helper()
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	// a login, so the kept card has an account to stand for: without one
	// the kept cards have nobody to show (cards_kept.go)
	write(filepath.Join(home, ".codex", "auth.json"), map[string]any{"auth_mode": "chatgpt", "tokens": map[string]any{
		"id_token":     jwt(map[string]any{"email": user, "https://api.openai.com/auth": map[string]any{"chatgpt_plan_type": "plus", "chatgpt_account_id": "quotas-test"}}),
		"access_token": jwt(map[string]any{"exp": now.Add(24 * time.Hour).Unix()}), "refresh_token": "fake-refresh", "account_id": "quotas-test",
	}})
	write(filepath.Join(filepath.Dir(provider.Path()), "quotas.json"), map[string]any{
		"codex/" + user: map[string]any{"at": now, "quota": provider.SubscriptionQuota{
			Provider: "codex", Name: "ChatGPT", User: user, Balance: "$4.00",
			Windows: []provider.QuotaWindow{
				{Name: "7 days", Used: 0.25},
				{Name: "points", Display: "0 points", Text: true},
			},
		}},
	})
	provider.ForgetAccounts()
	t.Cleanup(provider.ForgetAccounts)
	provider.ForgetKeptCardsForTest()
	t.Cleanup(provider.ForgetKeptCardsForTest)
	catalog.Reset()
	t.Cleanup(catalog.Reset)
	// the endpoint asks no vendor: a vendor that answers 503 is never
	// reached
	var requests atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(503) }))
	t.Cleanup(fake.Close)
	old := provider.CodexBase
	provider.CodexBase = fake.URL + "/backend-api/codex"
	t.Cleanup(func() { provider.CodexBase = old })
	mux := http.NewServeMux()
	usageRoutes(mux, folderOnly{})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/quotas", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/quotas: %d %s", w.Code, w.Body)
	}
	var cards []provider.SubscriptionQuota
	if err := json.Unmarshal(w.Body.Bytes(), &cards); err != nil {
		t.Fatalf("GET /api/quotas is not JSON: %v (%s)", err, w.Body)
	}
	if len(cards) != 1 {
		t.Fatalf("want the 1 kept card, got %d: %s", len(cards), w.Body)
	}
	c := cards[0]
	if c.Provider != "codex" || c.Balance != "$4.00" {
		t.Errorf("kept card: got provider %q balance %q, want codex $4.00", c.Provider, c.Balance)
	}
	if len(c.Windows) != 2 || c.Windows[1].Display != "0 points" {
		t.Errorf("kept card windows: got %+v, want the points window reading 0 points", c.Windows)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the kept cards polled the vendor %d times", n)
	}
}

// GET /api/quotas with nothing kept yet answers an empty list, not an
// error: a fresh install's client shows no balances.
func TestQuotasEmptyWhenNothingKept(t *testing.T) {
	sandboxHome(t)
	holdUsageClock(t, time.Date(2026, 10, 14, 12, 0, 0, 0, time.UTC))
	provider.ForgetAccounts()
	t.Cleanup(provider.ForgetAccounts)
	provider.ForgetKeptCardsForTest()
	t.Cleanup(provider.ForgetKeptCardsForTest)
	mux := http.NewServeMux()
	usageRoutes(mux, folderOnly{})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/quotas", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/quotas: %d %s", w.Code, w.Body)
	}
	var cards []provider.SubscriptionQuota
	if err := json.Unmarshal(w.Body.Bytes(), &cards); err != nil {
		t.Fatalf("GET /api/quotas is not JSON: %v (%s)", err, w.Body)
	}
	if len(cards) != 0 {
		t.Errorf("want no cards, got %d: %s", len(cards), w.Body)
	}
}
