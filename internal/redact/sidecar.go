package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// The sidecar: redact-serve, a Rust binary speaking the pf-serve style frame
// protocol over stdio (a little-endian u32 length, then that many bytes of
// JSON). REDACT_SIDECAR picks how the ported functions are served:
//
//	off    (default) pure Go, the sidecar is never started
//	shadow Go answers every call; the sidecar answers it too and a mismatch
//	       or an error is counted (sidecarMismatches, sidecarErrors)
//	on     the sidecar answers; Go is the fallback while the sidecar is down
//
// REDACT_SERVE_PATH names the binary (a run of `go test` sets it from the
// crate's target directory). A crash or a restart loses nothing: every call
// is stateless, and after serveDownsThreshold failures in a row the sidecar
// is taken down until ServeReset restarts it (a test), so a loop of broken
// calls costs one process start each at most.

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

type serveClient struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	w       io.WriteCloser
	r       io.Reader
	downs   int
	started bool
}

var serve = &serveClient{}

func (c *serveClient) startLocked() error {
	path := servePath()
	if path == "" {
		return errors.New("REDACT_SERVE_PATH is not set")
	}
	cmd := exec.Command(path)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	c.cmd = cmd
	c.w = stdin
	c.r = stdout
	hello, err := json.Marshal(map[string]any{"hello": map[string]any{"version": 1}})
	if err != nil {
		c.killLocked()
		return err
	}
	if err := c.writeFrameLocked(hello); err != nil {
		c.killLocked()
		return err
	}
	answer, err := c.readFrameLocked()
	if err != nil {
		c.killLocked()
		return err
	}
	var h struct {
		Hello struct {
			Version int `json:"version"`
		} `json:"hello"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(answer, &h); err != nil {
		c.killLocked()
		return err
	}
	if h.Error != "" || h.Hello.Version != 1 {
		c.killLocked()
		return fmt.Errorf("redact-serve handshake: %s", h.Error)
	}
	c.started = true
	c.downs = 0
	return nil
}

func (c *serveClient) killLocked() {
	if c.cmd != nil {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	}
	c.cmd, c.w, c.r = nil, nil, nil
	c.started = false
	c.downs++
	if c.downs == serveDownsThreshold {
		log.Printf("redact: redact-serve failed %d times in a row; leaving it off", c.downs)
	}
}

func (c *serveClient) writeFrameLocked(payload []byte) error {
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(payload)))
	if _, err := c.w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err := c.w.Write(payload)
	return err
}

func (c *serveClient) readFrameLocked() ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(c.r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(lenBuf[:])
	if n > 64<<20 {
		return nil, fmt.Errorf("redact-serve frame of %d bytes exceeds the bound", n)
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(c.r, buf)
	return buf, err
}

// callLocked runs fn(args) against the sidecar; the lock is held. A transport
// failure takes the sidecar down and the call is retried once on a fresh
// process.
func (c *serveClient) callLocked(fn string, args []any) (json.RawMessage, error) {
	if !c.started {
		if c.downs >= serveDownsThreshold {
			return nil, errors.New("redact-serve is down")
		}
		if err := c.startLocked(); err != nil {
			return nil, err
		}
	}
	req, err := json.Marshal(map[string]any{"fn": fn, "args": args})
	if err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := c.writeFrameLocked(req); err != nil {
			c.killLocked()
			if attempt == 0 {
				if err := c.startLocked(); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		answer, err := c.readFrameLocked()
		if err != nil {
			c.killLocked()
			if attempt == 0 {
				if err := c.startLocked(); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		var out struct {
			OK    json.RawMessage `json:"ok"`
			Error string          `json:"error"`
		}
		if err := json.Unmarshal(answer, &out); err != nil {
			return nil, err
		}
		if out.Error != "" {
			return nil, behaviorError{text: out.Error}
		}
		return out.OK, nil
	}
	return nil, errors.New("redact-serve unreachable")
}

// behaviorError is an error the sidecar computed from its inputs (the input
// is bad on purpose), as opposed to a transport failure, which is plain
// error. The caller sees its text as the Go error's text.
type behaviorError struct{ text string }

func (e behaviorError) Error() string { return e.text }

func serveCall(fn string, args ...any) (json.RawMessage, error) {
	serve.mu.Lock()
	defer serve.mu.Unlock()
	return serve.callLocked(fn, args)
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
