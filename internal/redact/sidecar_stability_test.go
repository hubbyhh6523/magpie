package redact

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

// A sidecar that hangs -- not crashed, so its connection stays open
// -- used to hold the request and its pool connection for ever, and
// Go's fallback never ran. A call now has a deadline.
func TestServeCallDeadline(t *testing.T) {
	old := serveCallBase
	serveCallBase = 100 * time.Millisecond
	defer func() { serveCallBase = old }()

	client, server := net.Pipe()
	defer server.Close()
	sc := &serveConn{conn: client, r: bufio.NewReader(client)}
	go func() { // read the request, answer nothing
		_, _ = readFrame(bufio.NewReader(server))
	}()
	start := time.Now()
	if _, err := sc.call("Mask", []any{"x"}); err == nil {
		t.Fatal("a hung sidecar answered")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the call took %s, past its deadline", took)
	}
}

// A start that fails counts toward the downs threshold and holds
// the next start off: a binary that cannot start is not spawned
// once per request.
func TestServeStartFailureBacksOff(t *testing.T) {
	c := &serveClient{path: filepath.Join(t.TempDir(), "no-such-redact-serve")}
	if _, err := c.call("Mask", nil); err == nil {
		t.Fatal("a missing binary started")
	}
	if c.downs != 1 {
		t.Fatalf("downs = %d after one failed start, want 1", c.downs)
	}
	if _, err := c.call("Mask", nil); err == nil {
		t.Fatal("the backoff let a start through")
	}
	if c.downs != 1 {
		t.Fatalf("downs = %d after a call inside the backoff, want 1 (no new spawn)", c.downs)
	}
	// past the wait, and at the threshold, it is left off
	c.downUntil = time.Time{}
	c.downs = serveDownsThreshold
	if _, err := c.call("Mask", nil); err == nil {
		t.Fatal("a sidecar at the downs threshold started")
	}
}

// Concurrent failures on one pool restart it once: a late failure
// from the pool that was replaced does not kill the healthy one.
func TestServeLateFailureKeepsNewPool(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()
	c := &serveClient{started: true, gen: 2, pool: []*serveConn{{conn: client}}}
	if c.failPoolLocked(1) {
		t.Fatal("a failure from pool 1 took pool 2 down")
	}
	if !c.started || len(c.pool) != 1 || c.downs != 0 {
		t.Fatalf("pool 2 was disturbed: started=%v pool=%d downs=%d", c.started, len(c.pool), c.downs)
	}
	if !c.failPoolLocked(2) {
		t.Fatal("a failure from pool 2 did not take it down")
	}
	if c.started || c.downs != 1 {
		t.Fatalf("pool 2 still up or uncounted: started=%v downs=%d", c.started, c.downs)
	}
}

// A binary that never prints READY, or prints it and never answers
// the handshake, fails the start inside serveStartTimeout instead
// of holding serve.mu -- and with it every call -- for ever.
func TestServeStartTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake sidecar is a shell script")
	}
	old := serveStartTimeout
	serveStartTimeout = 200 * time.Millisecond
	defer func() { serveStartTimeout = old }()

	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "redact-serve")
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// no READY line at all
	c := &serveClient{path: write("sleep 30")}
	start := time.Now()
	if err := c.startLocked(); err == nil {
		t.Fatal("a silent binary started")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the silent start took %s", took)
	}
	// READY, then a listener that never answers the hello
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close() // held open, never answered
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c = &serveClient{path: write("echo READY " + strconv.Itoa(port) + " token\nsleep 30")}
	start = time.Now()
	if err := c.startLocked(); err == nil {
		t.Fatal("a handshake that never answers started")
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the unanswered handshake took %s", took)
	}
}
