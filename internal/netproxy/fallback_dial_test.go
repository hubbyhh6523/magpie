package netproxy

import (
	"testing"
	"time"
)

// A transport that named no dialer is dialed for with
// http.DefaultTransport's bounds, not the zero Dialer's: a
// black-hole address fails in 30s, not when the operating system
// gives up minutes later.
func TestFallbackDialerIsBounded(t *testing.T) {
	if fallbackDialer.Timeout != 30*time.Second {
		t.Errorf("fallback dial timeout = %s, want 30s", fallbackDialer.Timeout)
	}
	if fallbackDialer.KeepAlive != 30*time.Second {
		t.Errorf("fallback dial keep-alive = %s, want 30s", fallbackDialer.KeepAlive)
	}
}
