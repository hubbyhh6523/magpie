package redact

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The sidecar: redact-serve, a Rust binary speaking the pf-serve style frame
// protocol (a little-endian u32 length, then that many bytes) over
// a pool of loopback TCP connections, one thread each on its side, so
// concurrent calls run in parallel over one values register. REDACT_SIDECAR
// picks how the ported functions are served:
//
//	off    (default) pure Go, the sidecar is never started
//	shadow Go answers every call; the sidecar answers it too and a mismatch
//	       or an error is counted (sidecarMismatches, sidecarErrors)
//	on     the sidecar answers; Go is the fallback while the sidecar is down
//
// REDACT_SERVE_PATH names the binary; without it the sidecar is found
// beside this executable, or unpacked from the copy embedded in it. The
// mask engine's state (the values register, what is known, the sent memo)
// lives in the sidecar in on mode: a crash loses it as a restart of
// magpie itself would, Go answers in the meantime, and after
// serveDownsThreshold failures in a row the sidecar is taken down until
// ServeReset restarts it (a test), so a loop of broken calls costs one
// process start each at most. The placeholder key and the sent file stay
// Go's: the key crosses after the handshake, the memo crosses on the way
// in and out (ImportSent, ExportSent).

type sidecarMode int

const (
	sidecarOff sidecarMode = iota
	sidecarShadow
	sidecarOn
)

const serveDownsThreshold = 3

var (
	sidecarModeOnce  sync.Once
	sidecarModeValue sidecarMode
	servePathOnce    sync.Once
	servePathValue   string

	sidecarMismatches atomic.Uint64
	sidecarErrors     atomic.Uint64
	sidecarDowns      atomic.Uint64

	// sidecarHolding says the sidecar has masked a value, so its values
	// table may hold placeholders Writer must put back. In on mode the
	// values live there, not in Go's table, and holding() reads this.
	sidecarHolding atomic.Bool
)

func sidecarModeOf() sidecarMode {
	sidecarModeOnce.Do(func() {
		switch os.Getenv("REDACT_SIDECAR") {
		case "shadow":
			sidecarModeValue = sidecarShadow
		case "on":
			sidecarModeValue = sidecarOn
		default:
			sidecarModeValue = sidecarOff
		}
	})
	return sidecarModeValue
}

// serveName is the sidecar binary's name on this platform.
func serveName() string {
	if runtime.GOOS == "windows" {
		return "redact-serve.exe"
	}
	return "redact-serve"
}

// servePath finds the sidecar binary: REDACT_SERVE_PATH first, then a
// redact-serve next to the running executable, then the one the release
// embedded, unpacked into the user's cache.
func servePath() string {
	servePathOnce.Do(func() {
		servePathValue = findServePath()
	})
	return servePathValue
}

func findServePath() string {
	if p := os.Getenv("REDACT_SERVE_PATH"); p != "" {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), serveName())
		if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() {
			return cand
		}
	}
	if len(serveEmbedded) == 0 {
		return ""
	}
	p, err := unpackServe()
	if err != nil {
		log.Printf("redact: unpacking the embedded redact-serve failed: %v", err)
		return ""
	}
	return p
}

var (
	unpackOnce sync.Once
	unpackPath string
	unpackErr  error
)

// unpackServe writes the embedded binary into the user's cache, named by its
// hash so a new build replaces the old one. A file already there from the
// same build is used again.
func unpackServe() (string, error) {
	unpackOnce.Do(func() {
		unpackPath, unpackErr = writeServe()
	})
	return unpackPath, unpackErr
}

func writeServe() (string, error) {
	sum := sha256.Sum256(serveEmbedded)
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir = filepath.Join(dir, "magpie")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	name := serveName()
	hexSum := hex.EncodeToString(sum[:6])
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		name = name[:i] + "-" + hexSum + name[i:]
	} else {
		name += "-" + hexSum
	}
	path := filepath.Join(dir, name)
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, serveEmbedded) {
		return path, nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, serveEmbedded, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return path, nil
}

// SidecarCounts reports the counters of the shadow mode (a test reads them).
func SidecarCounts() (mismatches, errorsN, downs uint64) {
	return sidecarMismatches.Load(), sidecarErrors.Load(), sidecarDowns.Load()
}

// sidecarForget mirrors Forget (a test) on the sidecar: its values, known
// index and sent memo are let go, the current key is sent again (a test
// may have moved keyPath), and holding starts over. Off mode never
// starts the sidecar for this.
func sidecarForget() {
	sidecarHolding.Store(false)
	if sidecarModeOf() == sidecarOff {
		return
	}
	if _, err := serveCall("Reset"); err != nil {
		sidecarErrors.Add(1)
		return
	}
	k := key()
	kints := make([]int, len(k))
	for i, b := range k {
		kints[i] = int(b)
	}
	if _, err := serveCall("SetKey", kints); err != nil {
		sidecarErrors.Add(1)
	}
}

type serveConn struct {
	conn net.Conn
	r    *bufio.Reader
	mu   sync.Mutex
	// bin says this connection negotiated binary body frames (the
	// hello's caps): a body crosses as raw bytes after a JSON header
	// instead of as a JSON array of ints, which cost about twenty
	// times the body in allocation on each side. An older redact-serve
	// (beside the executable, or REDACT_SERVE_PATH) answers the hello
	// without the cap and keeps the int array, so a new magpie beside
	// an old sidecar still works; a new sidecar beside an old magpie
	// is never offered the cap and answers as it always did.
	bin bool
	// batch says this connection negotiated RestoreCountedBatch (the
	// hello's caps), the Writer's one call per streamed event. An
	// older sidecar answers without it and keeps the per-string calls.
	batch bool
}

type serveClient struct {
	mu       sync.Mutex
	cmd      *exec.Cmd
	lifeline io.WriteCloser // stdin, held open so the child exits with us
	pool     []*serveConn
	rr       uint32
	downs    int
	started  bool
	keyHash  [32]byte // sha256 of the key the sidecar was last sent

	// gen names the current pool: a call that failed on an older pool
	// must not take down the one that replaced it while it waited.
	gen uint64
	// downUntil is when a failed start may be tried again, so a
	// sidecar that cannot start is not spawned once per request.
	downUntil time.Time
	// path names the binary where a test sets it; empty is servePath().
	path string
}

// The sidecar's deadlines. A call is given serveCallBase plus a second
// per MiB of request: the engine answers a body in well under that,
// and a sidecar that has hung (not crashed -- a crash closes the
// connection and fails at once) must not hold the request, and the
// pool connection, for ever. Starting is given serveStartTimeout for
// the READY line and for each handshake. Tests shorten both.
var (
	serveCallBase     = 30 * time.Second
	serveStartTimeout = 10 * time.Second
)

var serve = &serveClient{}

// servePoolSize is how many connections (worker threads in the sidecar) run,
// one process whose placeholder register every worker shares.
func servePoolSize() int {
	if n, err := strconv.Atoi(os.Getenv("REDACT_SERVE_WORKERS")); err == nil && n > 0 {
		return n
	}
	n := runtime.NumCPU()
	if n > 4 {
		n = 4
	}
	if n < 1 {
		n = 1
	}
	return n
}

func writeFrame(w io.Writer, payload []byte) error {
	frame := make([]byte, 4+len(payload))
	binary.LittleEndian.PutUint32(frame, uint32(len(payload)))
	copy(frame[4:], payload)
	_, err := w.Write(frame)
	return err
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(lenBuf[:])
	if n > 64<<20 {
		return nil, fmt.Errorf("redact-serve frame of %d bytes exceeds the bound", n)
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(r, buf)
	return buf, err
}

// A binary frame's payload is a marker byte, a little-endian u32
// header length, the header JSON, then the body as raw bytes. The
// header is the request (or answer) JSON as it always was, with the
// body left null where it stood and "bin" naming where it goes: an
// argument index in a request, a field of "ok" in an answer. A plain
// JSON payload starts with '{', so the two never read as each other.
const binFrameMark = 0x01

func binFrame(header, body []byte) []byte {
	out := make([]byte, 0, 5+len(header)+len(body))
	out = append(out, binFrameMark)
	out = binary.LittleEndian.AppendUint32(out, uint32(len(header)))
	out = append(out, header...)
	return append(out, body...)
}

// splitBinFrame parts a binary payload into its header JSON and body.
func splitBinFrame(payload []byte) (header, body []byte, err error) {
	if len(payload) < 5 || payload[0] != binFrameMark {
		return nil, nil, errors.New("redact-serve: not a binary frame")
	}
	n := int(binary.LittleEndian.Uint32(payload[1:]))
	if n < 0 || 5+n > len(payload) {
		return nil, nil, fmt.Errorf("redact-serve: binary frame header of %d bytes in a %d byte frame", n, len(payload))
	}
	return payload[5 : 5+n], payload[5+n:], nil
}

// call runs fn(args) on this connection, one request at a time on it; a
// different connection runs on its own worker in the sidecar in parallel.
func (sc *serveConn) call(fn string, args []any) (json.RawMessage, error) {
	raw, _, err := sc.callBody(fn, "", nil, args)
	return raw, err
}

// callBody is call for a function whose first argument is a body and
// whose answer holds one under field ("body", "out"): on a connection
// that negotiated it, both cross as raw bytes; on an older sidecar
// they cross as JSON int arrays, as before. rest are the arguments
// after the body. With field "" there is no body either way and args
// are the whole argument list (call).
func (sc *serveConn) callBody(fn, field string, body []byte, rest []any) (json.RawMessage, []byte, error) {
	var req []byte
	var err error
	if field == "" {
		req, err = json.Marshal(map[string]any{"fn": fn, "args": rest})
	} else if sc.bin {
		args := make([]any, 0, len(rest)+1)
		args = append(args, nil)
		args = append(args, rest...)
		var header []byte
		header, err = json.Marshal(map[string]any{"fn": fn, "args": args, "bin": 0})
		if err == nil {
			req = binFrame(header, body)
		}
	} else {
		args := make([]any, 0, len(rest)+1)
		args = append(args, bytesToInts(body))
		args = append(args, rest...)
		req, err = json.Marshal(map[string]any{"fn": fn, "args": args})
	}
	if err != nil {
		return nil, nil, err
	}
	sc.mu.Lock()
	defer sc.mu.Unlock()
	deadline := time.Now().Add(serveCallBase + time.Duration(len(req)>>20)*time.Second)
	if err := sc.conn.SetDeadline(deadline); err != nil {
		return nil, nil, err
	}
	if err := writeFrame(sc.conn, req); err != nil {
		return nil, nil, err
	}
	answer, err := readFrame(sc.r)
	if err != nil {
		return nil, nil, err
	}
	var respBody []byte
	if len(answer) > 0 && answer[0] == binFrameMark {
		var header []byte
		header, respBody, err = splitBinFrame(answer)
		if err != nil {
			return nil, nil, err
		}
		answer = header
	}
	var out struct {
		OK    json.RawMessage `json:"ok"`
		Error string          `json:"error"`
		Bin   string          `json:"bin"`
	}
	if err := json.Unmarshal(answer, &out); err != nil {
		return nil, nil, err
	}
	if out.Error != "" {
		return nil, nil, behaviorError{text: out.Error}
	}
	if field == "" {
		return out.OK, nil, nil
	}
	if out.Bin != "" {
		if out.Bin != field {
			return nil, nil, fmt.Errorf("redact-serve: binary answer body under %q, want %q", out.Bin, field)
		}
		return out.OK, respBody, nil
	}
	// an older sidecar's answer: the body is an int array under field
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(out.OK, &fields); err != nil {
		return nil, nil, err
	}
	var ints []float64
	if err := json.Unmarshal(fields[field], &ints); err != nil {
		return nil, nil, err
	}
	respBody = make([]byte, len(ints))
	for i, x := range ints {
		respBody[i] = byte(x)
	}
	return out.OK, respBody, nil
}

func (c *serveClient) startLocked() error {
	path := c.path
	if path == "" {
		path = servePath()
	}
	if path == "" {
		return errors.New("REDACT_SERVE_PATH is not set")
	}
	cmd := exec.Command(path)
	hideServeWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	// the sidecar's stderr is the app's log: the desktop app has no
	// terminal, so a panic written to os.Stderr went nowhere a user
	// could send. log's writer is app.log where applog started it,
	// stderr alone where it didn't.
	cmd.Stderr = log.Writer()
	if err := cmd.Start(); err != nil {
		return err
	}
	if f, ok := stdout.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = f.SetReadDeadline(time.Now().Add(serveStartTimeout))
	}
	ready, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("redact-serve ready: %w", err)
	}
	var port int
	var token string
	if _, err := fmt.Sscanf(strings.TrimSpace(ready), "READY %d %s", &port, &token); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("redact-serve ready line %q: %w", ready, err)
	}
	n := servePoolSize()
	pool := make([]*serveConn, 0, n)
	fail := func(e error) error {
		for _, sc := range pool {
			_ = sc.conn.Close()
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return e
	}
	for i := 0; i < n; i++ {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), serveStartTimeout)
		if err != nil {
			return fail(err)
		}
		_ = conn.SetDeadline(time.Now().Add(serveStartTimeout))
		sc := &serveConn{conn: conn, r: bufio.NewReader(conn)}
		hello, _ := json.Marshal(map[string]any{"hello": map[string]any{"version": 2, "token": token, "caps": []string{"binbody", "batchrestore"}}})
		if err := writeFrame(sc.conn, hello); err != nil {
			_ = conn.Close()
			return fail(err)
		}
		answer, err := readFrame(sc.r)
		if err != nil {
			_ = conn.Close()
			return fail(err)
		}
		var h struct {
			Hello struct {
				Version int      `json:"version"`
				Caps    []string `json:"caps"`
			} `json:"hello"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(answer, &h); err != nil || h.Error != "" || h.Hello.Version != 2 {
			_ = conn.Close()
			return fail(fmt.Errorf("redact-serve handshake: %v %s", err, h.Error))
		}
		// an older sidecar answers without caps: the int array it
		// speaks is kept for that pool (serveConn.bin)
		for _, cap := range h.Hello.Caps {
			switch cap {
			case "binbody":
				sc.bin = true
			case "batchrestore":
				sc.batch = true
			}
		}
		pool = append(pool, sc)
	}
	c.cmd, c.lifeline, c.pool = cmd, stdin, pool
	c.rr, c.started, c.downs = 0, true, 0
	c.gen++
	c.downUntil = time.Time{}
	// the placeholder key: the sidecar's tags must be Go's (values is one
	// process-wide register, so one connection sets it for all)
	k := key()
	kints := make([]int, len(k))
	for i, b := range k {
		kints[i] = int(b)
	}
	if _, err := c.pool[0].call("SetKey", []any{kints}); err != nil {
		c.killLocked()
		return err
	}
	c.keyHash = sha256.Sum256(k)
	// what was sent before a restart, from the file Go keeps: the older
	// generation, as loadSent puts it
	if sent := sentFileEntries(); sent != nil {
		if _, err := c.pool[0].call("ImportSent", []any{sent}); err != nil {
			sidecarErrors.Add(1)
		}
	}
	return nil
}

// sentFileEntries is the sent file's entries in ImportSent's shape, or nil
// where no file is kept or it can't be read whole.
func sentFileEntries() map[string]any {
	sentFile.Lock()
	path := sentFile.path
	sentFile.Unlock()
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	sentMemo.Lock()
	defer sentMemo.Unlock()
	g, _, err := decodeSentAt(b) // a tail an append left uncounted is not read, as loadSent
	if err != nil || len(g.texts) == 0 {
		return nil
	}
	old := make(map[string][]map[string]any, len(g.texts))
	for k, v := range g.texts {
		sp := sentSpansOf(g.placesOf(v))
		arr := make([]map[string]any, len(sp))
		for i, s := range sp {
			arr[i] = map[string]any{"start": s.start, "end": s.end, "kind": s.kind,
				"by": s.by, "score": s.score, "bare": s.bare}
		}
		old[hex.EncodeToString(k[:])] = arr
	}
	return map[string]any{"cur": map[string]any{}, "old": old}
}

// sidecarImportSent brings the sent file into a running sidecar, where
// SetSentPath came after it started.
func sidecarImportSent() {
	if sidecarModeOf() != sidecarOn {
		return
	}
	if sent := sentFileEntries(); sent != nil {
		if _, err := serveCall("ImportSent", sent); err != nil {
			sidecarErrors.Add(1)
		}
	}
}

// sidecarFlushSent writes the sidecar's sent memo to the file, where
// FlushSent is called in on mode: the memo lives there, the file is Go's.
// False where the sidecar isn't the one remembering.
func sidecarFlushSent() bool {
	if sidecarModeOf() != sidecarOn {
		return false
	}
	sentFile.Lock()
	path := sentFile.path
	sentFile.Unlock()
	if path == "" {
		return true
	}
	raw, err := serveCall("ExportSent")
	if err != nil {
		sidecarErrors.Add(1)
		return true
	}
	var gens map[string]map[string][]struct {
		Start int     `json:"start"`
		End   int     `json:"end"`
		Kind  string  `json:"kind"`
		By    string  `json:"by"`
		Score float64 `json:"score"`
		Bare  bool    `json:"bare"`
	}
	if json.Unmarshal(raw, &gens) != nil {
		sidecarErrors.Add(1)
		return true
	}
	sentMemo.Lock()
	var cur, old sentGen
	for gen, g := range map[string]*sentGen{"old": &old, "cur": &cur} {
		for hexKey, sp := range gens[gen] {
			kb, err := hex.DecodeString(hexKey)
			if err != nil || (len(kb) != 16 && len(kb) != 32) {
				continue
			}
			var k sentKey
			copy(k[:], kb) // a 32-byte key from an older sidecar: its first half
			arr := make([]span, len(sp))
			for i, s := range sp {
				arr[i] = span{start: s.Start, end: s.End, kind: s.Kind, by: s.By, score: s.Score, bare: s.Bare}
			}
			if pl, ok := sentPlaces(arr); ok {
				g.put(k, pl)
			}
		}
	}
	b := encodeSentGens(&cur, &old, 0)
	sentMemo.Unlock()
	sentDisk = sentDiskState{} // written whole here; the next Go write is whole too
	if err := writeSent(path, b); err != nil {
		sidecarErrors.Add(1)
	}
	return true
}

// sidecarSetKey sends Go's key again, where SetKeyPath moved it after the
// sidecar started.
func sidecarSetKey() {
	if sidecarModeOf() == sidecarOff {
		return
	}
	k := key()
	kints := make([]int, len(k))
	for i, b := range k {
		kints[i] = int(b)
	}
	if _, err := serveCall("SetKey", kints); err != nil {
		sidecarErrors.Add(1)
	}
}

// killLocked takes the pool down. Counting the failure is the
// caller's: a start that fails after its pool was built (SetKey)
// is one failure, not a kill and a start.
func (c *serveClient) killLocked() {
	for _, sc := range c.pool {
		_ = sc.conn.Close()
	}
	c.pool = nil
	if c.lifeline != nil {
		_ = c.lifeline.Close()
	}
	if c.cmd != nil {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	}
	c.cmd, c.lifeline = nil, nil
	c.started = false
}

// noteDownLocked counts one failure in a row and holds the next
// start off for a growing wait, so a sidecar that cannot start is
// spawned a few times, not once per request. At the threshold it
// is left off, as before.
func (c *serveClient) noteDownLocked() {
	c.downs++
	wait := time.Duration(1<<min(c.downs, 5)) * time.Second
	c.downUntil = time.Now().Add(wait)
	if c.downs == serveDownsThreshold {
		log.Printf("redact: redact-serve failed %d times in a row; leaving it off", c.downs)
	}
}

// failPoolLocked takes down the pool a failed call ran on, unless a
// newer pool has already replaced it: concurrent failures on one
// pool restart it once, and a late failure from the old pool does
// not kill the healthy one or lose its register. It says whether
// this failure was the one that took the pool down.
func (c *serveClient) failPoolLocked(gen uint64) bool {
	if !c.started || c.gen != gen {
		return false
	}
	c.killLocked()
	c.noteDownLocked()
	return true
}

// pickLocked chooses a connection round-robin; the pool lock is held.
func (c *serveClient) pickLocked() *serveConn {
	if len(c.pool) == 1 {
		return c.pool[0]
	}
	return c.pool[int(atomic.AddUint32(&c.rr, 1))%len(c.pool)]
}

// behaviorError is an error the sidecar computed from its inputs (the input
// is bad on purpose), as opposed to a transport failure, which is plain
// error. The caller sees its text as the Go error's text.
type behaviorError struct{ text string }

func (e behaviorError) Error() string { return e.text }

func serveCall(fn string, args ...any) (json.RawMessage, error) {
	return serve.call(fn, args)
}

// serveCallBody is serveCall for a body function (serveConn.callBody):
// the answer's meta JSON and its body bytes.
func serveCallBody(fn, field string, body []byte, rest ...any) (json.RawMessage, []byte, error) {
	return serve.callBody(fn, field, body, rest)
}

func (c *serveClient) call(fn string, args []any) (json.RawMessage, error) {
	raw, _, err := c.do(fn, func(sc *serveConn) (json.RawMessage, []byte, error) {
		return sc.callBody(fn, "", nil, args)
	})
	return raw, err
}

func (c *serveClient) callBody(fn, field string, body []byte, rest []any) (json.RawMessage, []byte, error) {
	return c.do(fn, func(sc *serveConn) (json.RawMessage, []byte, error) {
		return sc.callBody(fn, field, body, rest)
	})
}

// ensureStartedLocked starts the sidecar where it is not up, holding
// off after failures; c.mu is held.
func (c *serveClient) ensureStartedLocked() error {
	if c.started {
		return nil
	}
	if c.downs >= serveDownsThreshold {
		return errors.New("redact-serve is down")
	}
	if wait := time.Until(c.downUntil); wait > 0 {
		return fmt.Errorf("redact-serve is down, retrying in %s", wait.Round(time.Second))
	}
	if err := c.startLocked(); err != nil {
		c.noteDownLocked()
		return err
	}
	return nil
}

// batchCapable says the pool's connections negotiated
// RestoreCountedBatch, starting the sidecar to find out.
func (c *serveClient) batchCapable() (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureStartedLocked(); err != nil {
		return false, err
	}
	return len(c.pool) > 0 && c.pool[0].batch, nil
}

// do runs attempt on a pool connection, starting the sidecar where it
// is not up and retrying once past a transport failure, as call did.
func (c *serveClient) do(fn string, attempt func(*serveConn) (json.RawMessage, []byte, error)) (json.RawMessage, []byte, error) {
	c.mu.Lock()
	if err := c.ensureStartedLocked(); err != nil {
		c.mu.Unlock()
		return nil, nil, err
	}
	// Go's key may have moved since the sidecar started (SetKeyPath, or a
	// test holding keyPath itself): the sidecar's tags must be Go's.
	if fn != "SetKey" {
		if k := key(); sha256.Sum256(k) != c.keyHash {
			kints := make([]int, len(k))
			for i, b := range k {
				kints[i] = int(b)
			}
			if _, err := c.pool[0].call("SetKey", []any{kints}); err != nil {
				var beh behaviorError
				if !errors.As(err, &beh) {
					// the pool is dead or hung: down it counts, or
					// every call would retry SetKey on it for ever
					c.killLocked()
					c.noteDownLocked()
				}
				c.mu.Unlock()
				return nil, nil, err
			}
			c.keyHash = sha256.Sum256(k)
		}
	}
	sc := c.pickLocked()
	gen := c.gen
	c.mu.Unlock()
	raw, respBody, err := attempt(sc)
	if err == nil {
		return raw, respBody, nil
	}
	var beh behaviorError
	if errors.As(err, &beh) {
		return nil, nil, err // a computed error, not a transport one
	}
	// a transport failure: take that pool down and retry once, on the
	// pool that replaced it meanwhile or a fresh one. The retry
	// encodes for the connection it lands on: a pool that replaced an
	// old sidecar with a new one (or the reverse) is spoken to in the
	// encoding it negotiated.
	c.mu.Lock()
	c.failPoolLocked(gen)
	if c.started {
		sc2 := c.pickLocked()
		c.mu.Unlock()
		return attempt(sc2)
	}
	if c.downs < serveDownsThreshold {
		if serr := c.startLocked(); serr == nil {
			sc2 := c.pickLocked()
			c.mu.Unlock()
			return attempt(sc2)
		} else {
			c.noteDownLocked()
		}
	}
	c.mu.Unlock()
	return nil, nil, err
}

// decodeRules is the []Rule a CheckRules answer holds (null is no rules).
func decodeRules(raw json.RawMessage) ([]Rule, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var out []Rule
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// dispatchBool answers fn(arg) from the sidecar or from goImpl, by the mode.
func dispatchBool(fn, arg string, goImpl func(string) bool) bool {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(arg)
	}
	raw, err := serveCall(fn, arg)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(arg)
	}
	var v bool
	if err := json.Unmarshal(raw, &v); err != nil {
		sidecarErrors.Add(1)
		return goImpl(arg)
	}
	if m == sidecarOn {
		return v
	}
	if g := goImpl(arg); g != v {
		sidecarMismatches.Add(1)
		log.Printf("redact: sidecar %s(%q) = %v, Go = %v", fn, arg, v, g)
	}
	return goImpl(arg)
}

func dispatchString(fn, arg string, goImpl func(string) string) string {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(arg)
	}
	raw, err := serveCall(fn, arg)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(arg)
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		sidecarErrors.Add(1)
		return goImpl(arg)
	}
	if m == sidecarOn {
		return v
	}
	if g := goImpl(arg); g != v {
		sidecarMismatches.Add(1)
		log.Printf("redact: sidecar %s(%q) = %q, Go = %q", fn, arg, v, g)
	}
	return goImpl(arg)
}

func dispatchHint(kind, v string, goImpl func(string, string) (string, int)) (string, int) {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(kind, v)
	}
	raw, err := serveCall("Hint", kind, v)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(kind, v)
	}
	var pair [2]json.RawMessage
	if err := json.Unmarshal(raw, &pair); err != nil {
		sidecarErrors.Add(1)
		return goImpl(kind, v)
	}
	var head string
	var n int
	if err := json.Unmarshal(pair[0], &head); err != nil {
		sidecarErrors.Add(1)
		return goImpl(kind, v)
	}
	if err := json.Unmarshal(pair[1], &n); err != nil {
		sidecarErrors.Add(1)
		return goImpl(kind, v)
	}
	if m == sidecarOn {
		return head, n
	}
	gHead, gN := goImpl(kind, v)
	if gHead != head || gN != n {
		sidecarMismatches.Add(1)
		log.Printf("redact: sidecar Hint(%q, %q) = (%q, %d), Go = (%q, %d)", kind, v, head, n, gHead, gN)
	}
	return gHead, gN
}

func dispatchCheckRules(in []Rule, goImpl func([]Rule) ([]Rule, error)) ([]Rule, error) {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(in)
	}
	raw, err := serveCall("CheckRules", in)
	var behErr behaviorError
	behaviorFailed := errors.As(err, &behErr)
	if m == sidecarOn {
		if behaviorFailed {
			return nil, errors.New(behErr.text)
		}
		if err != nil {
			sidecarErrors.Add(1)
			return goImpl(in)
		}
		out, derr := decodeRules(raw)
		if derr != nil {
			sidecarErrors.Add(1)
			return goImpl(in)
		}
		return out, nil
	}
	goOut, goErr := goImpl(in)
	if behaviorFailed {
		if goErr == nil || goErr.Error() != behErr.text {
			sidecarMismatches.Add(1)
			log.Printf("redact: sidecar CheckRules error %q, Go = (%v, %v)", behErr.text, goOut, goErr)
		}
		return goOut, goErr
	}
	if err != nil {
		sidecarErrors.Add(1)
		return goOut, goErr
	}
	if goErr != nil {
		sidecarMismatches.Add(1)
		log.Printf("redact: sidecar CheckRules ok, Go error %v", goErr)
		return goOut, goErr
	}
	out, derr := decodeRules(raw)
	if derr != nil {
		sidecarErrors.Add(1)
		return goOut, goErr
	}
	if !rulesEqual(goOut, out) {
		sidecarMismatches.Add(1)
		log.Printf("redact: sidecar CheckRules = %v, Go = %v", out, goOut)
	}
	return goOut, goErr
}

func rulesEqual(a, b []Rule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---- P2.5: the mask engine's functions through the sidecar ---------------------

// wireOptions is Options as the sidecar's engine reads it: the model's finds
// (found) are data, not a callback; Model itself ran on this side already.
// nowUnix and nowOffset are Go's dateClock for the sidecar: the birthday
// rule's "today" is local, and a test may hold the clock.
func nowUnix() int64 { return dateClock().Unix() }

func nowOffset() int64 {
	_, off := dateClock().Zone()
	return int64(off)
}

func wireOptions(o *Options) map[string]any {
	found := make(map[string][]map[string]any, len(o.found))
	for text, fs := range o.found {
		arr := make([]map[string]any, len(fs))
		for i, f := range fs {
			arr[i] = map[string]any{"start": f.Start, "end": f.End, "label": f.Label, "score": f.Score}
		}
		found[text] = arr
	}
	rules := make([]map[string]any, len(o.Rules))
	for i, r := range o.Rules {
		rules[i] = map[string]any{"kind": r.Kind, "prefix": r.Prefix, "regex": r.Regex}
	}
	// Go's nil slice/map marshals to JSON null, which the sidecar's Options
	// (a non-optional Vec/HashMap) cannot read: send empty ones instead.
	words := o.Words
	if words == nil {
		words = []string{}
	}
	allow := o.Allow
	if allow == nil {
		allow = []string{}
	}
	kinds := o.Kinds
	if kinds == nil {
		kinds = map[string]bool{}
	}
	actions := o.Actions
	if actions == nil {
		actions = map[string]string{}
	}
	return map[string]any{
		"secrets": o.Secrets, "personal": o.Personal,
		"words": words, "words_any_case": o.WordsAnyCase, "words_whole": o.WordsWhole,
		"rules": rules, "kinds": kinds, "actions": actions, "allow": allow,
		"shape": o.Shape, "found": found, "model_present": o.Model != nil,
		"model_generation": o.ModelGeneration, "route": o.Route, "min_score": o.MinScore,
		"names_by_model": o.NamesByModel, "args": o.args,
		"now_unix": nowUnix(), "now_offset": nowOffset(),
	}
}

func bytesToInts(b []byte) []int {
	out := make([]int, len(b))
	for i, x := range b {
		out[i] = int(x)
	}
	return out
}

type hitWire struct {
	Kind        string `json:"kind"`
	By          string `json:"by"`
	Placeholder string `json:"placeholder"`
	Action      string `json:"action"`
	Head        string `json:"head"`
	Len         int    `json:"len"`
}

func (h hitWire) hit() Hit {
	return Hit{Kind: h.Kind, By: h.By, Placeholder: h.Placeholder, Action: h.Action, Head: h.Head, Len: h.Len}
}

func serveMask(o *Options, s string) (string, int, []Hit, error) {
	raw, err := serveCall("Mask", s, wireOptions(o))
	if err != nil {
		return "", 0, nil, err
	}
	var r struct {
		Masked string    `json:"masked"`
		N      int       `json:"n"`
		Hits   []hitWire `json:"hits"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return "", 0, nil, err
	}
	hits := make([]Hit, len(r.Hits))
	for i, h := range r.Hits {
		hits[i] = h.hit()
	}
	return r.Masked, r.N, hits, nil
}

// sidecarSeed holds placeholder -> value in the sidecar too, where Go
// registered it itself in on mode: a fallback mask, or a test seeding the
// values map. Shadow's sidecar masked the same text and holds it already.
func sidecarSeed(placeholder, value, kind string) {
	if sidecarModeOf() != sidecarOn {
		return
	}
	sidecarHolding.Store(true)
	if _, err := serveCall("SetValue", placeholder, value, kind); err != nil {
		sidecarErrors.Add(1)
	}
}

// sidecarNoteScores mirrors noteScores into the sidecar in on mode, where
// Go noted scores itself (a test, or learnLate's fallback).
func sidecarNoteScores(s string, found []span) {
	if sidecarModeOf() != sidecarOn {
		return
	}
	spans := make([]map[string]any, len(found))
	for i, f := range found {
		spans[i] = map[string]any{"start": f.start, "end": f.end, "kind": f.kind, "by": f.by, "score": f.score}
	}
	if _, err := serveCall("NoteScores", s, spans); err != nil {
		sidecarErrors.Add(1)
	}
}

// noteHits mirrors what the sidecar masked into Go's kinds and shapes:
// Writer's tail holding (wordTail, shapeTail) reads them on this side,
// and in on mode nothing else here records a placeholder's kind or form.
func noteHits(hits []Hit) {
	mu.Lock()
	defer mu.Unlock()
	if len(shapes) >= maxValues {
		// the mirror is only Writer's tail holding; past the bound Go's
		// own register keeps, it starts over rather than growing
		shapes = map[string]string{}
	}
	for _, h := range hits {
		if h.Action == Warn || h.Placeholder == "" {
			continue
		}
		kinds[h.Kind] = true
		shapes[h.Placeholder] = h.Kind
	}
}

// dispatchMask: on the sidecar the engine masks; the model ran on this side
// (withModel) and its found crosses as data; hits replay Seen. shadow keeps
// Go the answer and counts a mismatch.
func dispatchMask(s string, o Options, goImpl func(string, Options) (string, int)) (string, int) {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(s, o)
	}
	w := withModel(o, []string{s})
	out, n, hits, err := serveMask(&w, s)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(s, w)
	}
	if m == sidecarOn {
		if n > 0 {
			sidecarHolding.Store(true)
		}
		noteHits(hits)
		if w.Seen != nil {
			for _, h := range hits {
				w.Seen(h)
			}
		}
		return out, n
	}
	gOut, gN := goImpl(s, w)
	if gOut != out || gN != n {
		sidecarMismatches.Add(1)
		log.Printf("redact: sidecar Mask disagrees on %q", trunc(s))
	}
	return gOut, gN
}

func dispatchPreview(s string, o Options, goImpl func(string, Options) string) string {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(s, o)
	}
	w := withModel(o, []string{s})
	raw, err := serveCall("Preview", s, wireOptions(&w))
	var r struct {
		Out  string    `json:"out"`
		Hits []hitWire `json:"hits"`
	}
	if err == nil && json.Unmarshal(raw, &r) != nil {
		err = errors.New("redact-serve: bad Preview reply")
	}
	if err != nil || m == sidecarShadow {
		sidecarErrors.Add(boolToU64(err != nil))
		goOut := goImpl(s, w)
		if err == nil && r.Out != goOut {
			sidecarMismatches.Add(1)
		}
		return goOut
	}
	if w.Seen != nil {
		for _, h := range r.Hits {
			w.Seen(h.hit())
		}
	}
	return r.Out
}

func dispatchMaskJSON(body []byte, o Options, goImpl func([]byte, Options) ([]byte, int)) ([]byte, int) {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(body, o)
	}
	// the texts are only for the model to read: with no model,
	// collecting them is a full scan and walk of the body for nothing
	w := o
	if o.Model != nil {
		w = withModel(o, maskJSONTexts(body))
	}
	raw, out, err := serveCallBody("MaskJSON", "body", body, wireOptions(&w))
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(body, w)
	}
	var r struct {
		N    int       `json:"n"`
		Hits []hitWire `json:"hits"`
	}
	if json.Unmarshal(raw, &r) != nil {
		sidecarErrors.Add(1)
		return goImpl(body, w)
	}
	if m == sidecarOn {
		if r.N > 0 {
			sidecarHolding.Store(true)
		}
		hits := make([]Hit, len(r.Hits))
		for i, h := range r.Hits {
			hits[i] = h.hit()
		}
		noteHits(hits)
		if w.Seen != nil {
			for _, h := range r.Hits {
				w.Seen(h.hit())
			}
		}
		return out, r.N
	}
	gOut, gN := goImpl(body, w)
	if string(gOut) != string(out) || gN != r.N {
		sidecarMismatches.Add(1)
	}
	return gOut, gN
}

func dispatchRestore(s string, escaped bool, goImpl func(string, bool) string) string {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(s, escaped)
	}
	raw, err := serveCall("Restore", s, escaped)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(s, escaped)
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		sidecarErrors.Add(1)
		return goImpl(s, escaped)
	}
	if m == sidecarOn {
		return v
	}
	g := goImpl(s, escaped)
	if g != v {
		sidecarMismatches.Add(1)
	}
	return g
}

func dispatchRestoreJSON(body []byte, goImpl func([]byte) []byte) []byte {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(body)
	}
	_, out, err := serveCallBody("RestoreJSON", "body", body)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(body)
	}
	if m == sidecarOn {
		return out
	}
	g := goImpl(body)
	if string(g) != string(out) {
		sidecarMismatches.Add(1)
	}
	return g
}

func dispatchValue(p string, goImpl func(string) (string, bool)) (string, bool) {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(p)
	}
	raw, err := serveCall("Value", p)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(p)
	}
	var r struct {
		Value string `json:"value"`
		OK    bool   `json:"ok"`
	}
	if json.Unmarshal(raw, &r) != nil {
		sidecarErrors.Add(1)
		return goImpl(p)
	}
	if m == sidecarOn {
		return r.Value, r.OK
	}
	gv, gok := goImpl(p)
	if gv != r.Value || gok != r.OK {
		sidecarMismatches.Add(1)
	}
	return gv, gok
}

func dispatchScrub(s string, goImpl func(string) string) string {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(s)
	}
	raw, err := serveCall("Scrub", s, nowUnix(), nowOffset())
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(s)
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		sidecarErrors.Add(1)
		return goImpl(s)
	}
	if m == sidecarOn {
		return v
	}
	g := goImpl(s)
	if g != v {
		sidecarMismatches.Add(1)
	}
	return g
}

func dispatchScrubJSON(body []byte, goImpl func([]byte) []byte) []byte {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(body)
	}
	_, out, err := serveCallBody("ScrubJSON", "body", body, nowUnix(), nowOffset())
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(body)
	}
	if m == sidecarOn {
		return out
	}
	g := goImpl(body)
	if string(g) != string(out) {
		sidecarMismatches.Add(1)
	}
	return g
}

func dispatchScrubHeader(name, value string, goImpl func(string, string) string) string {
	m := sidecarModeOf()
	if m == sidecarOff {
		return goImpl(name, value)
	}
	raw, err := serveCall("ScrubHeader", name, value, nowUnix(), nowOffset())
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl(name, value)
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		sidecarErrors.Add(1)
		return goImpl(name, value)
	}
	if m == sidecarOn {
		return v
	}
	g := goImpl(name, value)
	if g != v {
		sidecarMismatches.Add(1)
	}
	return g
}

func trunc(s string) string {
	if len(s) > 40 {
		return s[:40]
	}
	return s
}

func boolToU64(b bool) uint64 {
	if b {
		return 1
	}
	return 0
}

// maskJSONTexts are the texts MaskJSON asks the model about: the request's
// own text, not the definitions (Go keeps the model off the defs).
func maskJSONTexts(body []byte) []string {
	signed, args, defs := scan(body)
	masked := func(path, key, s string) bool {
		return !keepIn(path, key, s, args, defs) && (signed == nil || !under(path, signed))
	}
	var texts []string
	walk(body, func(path, key, s string) string {
		if masked(path, key, s) && !under(path, defs) {
			texts = append(texts, s)
		}
		return s
	})
	return texts
}

// dispatchRestoreCounted is the Writer's counted Restore on the sidecar: the
// streamed text is put back with the sidecar's values, and the places the
// answer put back (and those it could not) are added to put and unresolved.
// dispatchRestoreCounted is restore through the sidecar where it can
// answer: with g set, only the placeholders the request was given may be
// put back from a lookalike (given), which the sidecar's register does
// not know, so Go answers.
func dispatchRestoreCounted(g *given, s string, escaped bool, put map[string]int, unresolved *int) string {
	m := sidecarModeOf()
	goImpl := func() string { return restore(g, s, escaped, put, unresolved) }
	if m == sidecarOff || g != nil {
		return goImpl()
	}
	raw, err := serveCall("RestoreCounted", s, escaped)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl()
	}
	var r struct {
		Out        string         `json:"out"`
		Put        map[string]int `json:"put"`
		Unresolved int            `json:"unresolved"`
	}
	if json.Unmarshal(raw, &r) != nil {
		sidecarErrors.Add(1)
		return goImpl()
	}
	if m == sidecarOn {
		for k, v := range r.Put {
			if put != nil {
				put[k] += v
			}
		}
		if unresolved != nil {
			*unresolved += r.Unresolved
		}
		return r.Out
	}
	want := goImpl()
	if want != r.Out {
		sidecarMismatches.Add(1)
	}
	return want
}

// restoreItem is one text of a streamed event to put back: counted
// items add their places to put and unresolved, uncounted ones (a held
// tail's cut) do not, their places counted with the whole text.
type restoreItem struct {
	s       string
	escaped bool
	counted bool
}

// dispatchRestoreCountedBatch is dispatchRestoreCounted for every text
// of one streamed event in one round trip, where before the Writer
// made a call per string. unresolved is added to only in on mode,
// from the sidecar's own register: in off and shadow the Writer counts
// unresolved from Go's values itself (noteUnresolved), as it did.
func dispatchRestoreCountedBatch(g *given, items []restoreItem, put map[string]int, unresolved *int) ([]string, [][]putBack) {
	m := sidecarModeOf()
	goLoop := func() ([]string, [][]putBack) {
		outs := make([]string, len(items))
		backs := make([][]putBack, len(items))
		for i, it := range items {
			if it.counted {
				outs[i], backs[i] = restoreNoting(g, it.s, it.escaped, put, nil, true)
			} else {
				outs[i], backs[i] = restoreNoting(g, it.s, it.escaped, nil, nil, true)
			}
		}
		return outs, backs
	}
	noBacks := func(outs []string) ([]string, [][]putBack) {
		return outs, make([][]putBack, len(items))
	}
	if m == sidecarOff || g != nil || len(items) == 0 {
		return goLoop()
	}
	// a sidecar too old for the batch call keeps the per-string calls;
	// where it cannot start at all, Go answers and unresolved is
	// counted from Go's register, as the per-string path counted it
	capable, err := serve.batchCapable()
	if err != nil {
		sidecarErrors.Add(1)
		outs, backs := goLoop()
		if m == sidecarOn {
			countUnresolvedGo(g, items, unresolved)
		}
		return outs, backs
	}
	if !capable {
		return noBacks(restorePerString(g, items, put, unresolved, m))
	}
	wire := make([]any, len(items))
	for i, it := range items {
		wire[i] = []any{it.s, it.escaped, it.counted}
	}
	raw, err := serveCall("RestoreCountedBatch", wire)
	var r struct {
		Outs       []string       `json:"outs"`
		Put        map[string]int `json:"put"`
		Unresolved int            `json:"unresolved"`
	}
	if err != nil || json.Unmarshal(raw, &r) != nil || len(r.Outs) != len(items) {
		sidecarErrors.Add(1)
		outs, backs := goLoop()
		if m == sidecarOn {
			countUnresolvedGo(g, items, unresolved)
		}
		return outs, backs
	}
	if m == sidecarOn {
		for k, v := range r.Put {
			if put != nil {
				put[k] += v
			}
		}
		if unresolved != nil {
			*unresolved += r.Unresolved
		}
		// the sidecar's register holds the values, so where each was
		// put back (putback.go) is not known here
		return noBacks(r.Outs)
	}
	outs, backs := goLoop()
	for i := range outs {
		if outs[i] != r.Outs[i] {
			sidecarMismatches.Add(1)
		}
	}
	return outs, backs
}

// countUnresolvedGo adds the counted items' unresolved placeholders
// from Go's register, where the sidecar could not answer for its own.
func countUnresolvedGo(g *given, items []restoreItem, unresolved *int) {
	if unresolved == nil {
		return
	}
	mu.RLock()
	defer mu.RUnlock()
	for _, it := range items {
		if it.counted {
			*unresolved += unresolvedIn(g, it.s)
		}
	}
}

// restorePerString is the Writer's old per-string path, for a sidecar
// too old for the batch call.
func restorePerString(g *given, items []restoreItem, put map[string]int, unresolved *int, m sidecarMode) []string {
	outs := make([]string, len(items))
	for i, it := range items {
		if it.counted {
			if m == sidecarOn {
				outs[i] = dispatchRestoreCounted(g, it.s, it.escaped, put, unresolved)
			} else {
				outs[i] = dispatchRestoreCounted(g, it.s, it.escaped, put, nil)
			}
		} else {
			outs[i] = dispatchRestore(it.s, it.escaped, restoreGo)
		}
	}
	return outs
}

// dispatchRestoreJSONCounted is dispatchRestoreCounted for a whole JSON body.
func dispatchRestoreJSONCounted(g *given, body []byte, put map[string]int, unresolved *int) []byte {
	m := sidecarModeOf()
	goImpl := func() []byte { return restoreJSON(g, body, put, unresolved) }
	if m == sidecarOff || g != nil {
		return goImpl()
	}
	raw, out, err := serveCallBody("RestoreJSONCounted", "out", body)
	if err != nil {
		sidecarErrors.Add(1)
		return goImpl()
	}
	var r struct {
		Put        map[string]int `json:"put"`
		Unresolved int            `json:"unresolved"`
	}
	if json.Unmarshal(raw, &r) != nil {
		sidecarErrors.Add(1)
		return goImpl()
	}
	if m == sidecarOn {
		for k, v := range r.Put {
			if put != nil {
				put[k] += v
			}
		}
		if unresolved != nil {
			*unresolved += r.Unresolved
		}
		return out
	}
	want := goImpl()
	if string(want) != string(out) {
		sidecarMismatches.Add(1)
	}
	return want
}
