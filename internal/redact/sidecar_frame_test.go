package redact

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeServe is a redact-serve stand-in speaking just enough of the
// frame protocol: it answers the hello (with caps where caps says so)
// and SetKey, and hands every other frame to handle, which answers it
// and records what was wrong with it in errs.
type fakeServe struct {
	mu   sync.Mutex
	errs []string
}

func (f *fakeServe) failf(format string, args ...any) {
	f.mu.Lock()
	f.errs = append(f.errs, fmt.Sprintf(format, args...))
	f.mu.Unlock()
}

func (f *fakeServe) start(t *testing.T, caps bool, handle func(f *fakeServe, payload []byte) []byte) *serveClient {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake sidecar is a shell script")
	}
	t.Setenv("REDACT_SERVE_WORKERS", "1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(conn, caps, handle)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	script := filepath.Join(t.TempDir(), "redact-serve")
	body := "#!/bin/sh\necho READY " + strconv.Itoa(port) + " token\nsleep 30\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return &serveClient{path: script}
}

func (f *fakeServe) serve(conn net.Conn, caps bool, handle func(f *fakeServe, payload []byte) []byte) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	hello, err := readFrame(r)
	if err != nil {
		return
	}
	var h struct {
		Hello struct {
			Caps []string `json:"caps"`
		} `json:"hello"`
	}
	_ = json.Unmarshal(hello, &h)
	answer := map[string]any{"hello": map[string]any{"version": 2}}
	if caps {
		offered := false
		for _, c := range h.Hello.Caps {
			offered = offered || c == "binbody"
		}
		if !offered {
			f.failf("hello offered no binbody cap: %s", hello)
		} else {
			answer["hello"].(map[string]any)["caps"] = []string{"binbody", "batchrestore"}
		}
	}
	b, _ := json.Marshal(answer)
	if writeFrame(conn, b) != nil {
		return
	}
	for {
		payload, err := readFrame(r)
		if err != nil {
			return
		}
		if bytes.Contains(payload, []byte(`"SetKey"`)) {
			if writeFrame(conn, []byte(`{"ok":{"ok":true}}`)) != nil {
				return
			}
			continue
		}
		if writeFrame(conn, handle(f, payload)) != nil {
			return
		}
	}
}

// withFakeServe runs fn with the sidecar on and serve the fake client.
func withFakeServe(t *testing.T, c *serveClient, fn func()) {
	t.Helper()
	oldServe, oldMode := serve, sidecarModeOf() // the once is spent; the value is ours to set
	serve, sidecarModeValue = c, sidecarOn
	defer func() {
		serve, sidecarModeValue = oldServe, oldMode
		c.mu.Lock()
		c.killLocked()
		c.mu.Unlock()
	}()
	fn()
}

func (f *fakeServe) check(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range f.errs {
		t.Error(e)
	}
}

// A body crosses as raw bytes where the sidecar negotiated binbody:
// the request frame is the marker, the header JSON with the body null,
// then the body itself, bytes no JSON would carry as they are; the
// answer comes back the same way.
func TestServeBinaryBodyFrame(t *testing.T) {
	f := &fakeServe{}
	body := []byte{'{', '"', 'a', '"', ':', '"', 0x00, 0xff, 0xfe, '"', '}'}
	c := f.start(t, true, func(f *fakeServe, payload []byte) []byte {
		if len(payload) < 5 || payload[0] != 0x01 {
			f.failf("request is not a binary frame: %.80s", payload)
			return []byte(`{"error":"not binary"}`)
		}
		n := int(binary.LittleEndian.Uint32(payload[1:]))
		var req struct {
			Fn   string `json:"fn"`
			Args []any  `json:"args"`
			Bin  int    `json:"bin"`
		}
		if err := json.Unmarshal(payload[5:5+n], &req); err != nil {
			f.failf("binary header: %v", err)
			return []byte(`{"error":"bad header"}`)
		}
		if req.Fn != "RestoreJSON" || req.Bin != 0 || len(req.Args) != 1 || req.Args[0] != nil {
			f.failf("binary header = %+v, want RestoreJSON with a null body at bin 0", req)
		}
		if got := payload[5+n:]; !bytes.Equal(got, body) {
			f.failf("binary body = %q, want %q", got, body)
		}
		header := []byte(`{"ok":{"body":null},"bin":"body"}`)
		out := []byte{0x01}
		out = binary.LittleEndian.AppendUint32(out, uint32(len(header)))
		out = append(out, header...)
		return append(out, append(body, '!')...)
	})
	withFakeServe(t, c, func() {
		out := dispatchRestoreJSON(body, func(b []byte) []byte { return b })
		if want := append(body, '!'); !bytes.Equal(out, want) {
			t.Errorf("RestoreJSON = %q, want the sidecar's %q", out, want)
		}
	})
	f.check(t)
}

// An older redact-serve answers the hello without caps: the body keeps
// crossing as a JSON int array, and its int-array answer is read back,
// so a new magpie beside an old sidecar still works.
func TestServeOldSidecarKeepsIntArray(t *testing.T) {
	f := &fakeServe{}
	body := []byte(`{"a":"x"}`)
	c := f.start(t, false, func(f *fakeServe, payload []byte) []byte {
		var req struct {
			Fn   string `json:"fn"`
			Args []any  `json:"args"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			f.failf("request is not JSON: %.80s", payload)
			return []byte(`{"error":"not json"}`)
		}
		ints, ok := req.Args[0].([]any)
		if req.Fn != "RestoreJSON" || !ok || len(ints) != len(body) {
			f.failf("request = %.120s, want RestoreJSON with an int-array body", payload)
			return []byte(`{"error":"bad request"}`)
		}
		for i, x := range ints {
			if byte(x.(float64)) != body[i] {
				f.failf("int array byte %d = %v, want %d", i, x, body[i])
			}
		}
		answer, _ := json.Marshal(map[string]any{"ok": map[string]any{"body": bytesToInts(append(body, '!'))}})
		return answer
	})
	withFakeServe(t, c, func() {
		out := dispatchRestoreJSON(body, func(b []byte) []byte { return b })
		if want := append(body, '!'); !bytes.Equal(out, want) {
			t.Errorf("RestoreJSON = %q, want the old sidecar's %q", out, want)
		}
	})
	f.check(t)
}

// One streamed event's texts are put back in one batch call, not a
// call per string: the fake sidecar answers RestoreCountedBatch and
// records any per-string RestoreCounted frame as a failure. Put and
// unresolved come from the batch answer, counted items only.
func TestWriterEventRestoresInOneBatch(t *testing.T) {
	f := &fakeServe{}
	batches := 0
	c := f.start(t, true, func(f *fakeServe, payload []byte) []byte {
		var req struct {
			Fn   string `json:"fn"`
			Args []any  `json:"args"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			f.failf("request is not JSON: %.80s", payload)
			return []byte(`{"error":"not json"}`)
		}
		if req.Fn != "RestoreCountedBatch" {
			f.failf("per-string frame %s in one event", req.Fn)
			return []byte(`{"ok":{"out":"x","put":{},"unresolved":0}}`)
		}
		batches++
		items, _ := req.Args[0].([]any)
		outs := make([]string, len(items))
		for i, item := range items {
			text, _ := item.([]any)[0].(string)
			outs[i] = strings.ReplaceAll(text, "{{SECRET_abcdefgh}}", "s3cr3t-value")
		}
		answer, _ := json.Marshal(map[string]any{"ok": map[string]any{
			"outs": outs, "put": map[string]int{"{{SECRET_abcdefgh}}": 2}, "unresolved": 1,
		}})
		return answer
	})
	sidecarHolding.Store(true)
	defer sidecarHolding.Store(false)
	withFakeServe(t, c, func() {
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "text/event-stream")
		rw := NewWriter(rec)
		ev := "data: {\"type\":\"x\",\"a\":\"{{SECRET_abcdefgh}} one\",\"b\":\"{{SECRET_abcdefgh}} two\",\"c\":\"plain\",\"d\":\"{{EMAIL_abcdefgh}}\"}\n\n"
		if _, err := rw.Write([]byte(ev)); err != nil {
			t.Fatal(err)
		}
		rw.Finish()
		out := rec.Body.String()
		if strings.Count(out, "s3cr3t-value") != 2 || !strings.Contains(out, "{{EMAIL_abcdefgh}}") {
			t.Errorf("event out = %s, want both secrets put back and the unknown left", out)
		}
		if rw.Put()["{{SECRET_abcdefgh}}"] != 2 {
			t.Errorf("Put = %v, want the batch's count of 2", rw.Put())
		}
		if rw.Unresolved() != 1 {
			t.Errorf("Unresolved = %d, want the batch's 1", rw.Unresolved())
		}
	})
	if batches != 1 {
		t.Errorf("batch calls = %d, want 1 for the whole event", batches)
	}
	f.check(t)
}
