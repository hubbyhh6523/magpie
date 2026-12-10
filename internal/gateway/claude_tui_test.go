package gateway

import (
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/yetone/magpie/internal/settings"
)

// A Claude run is Claude Code's interactive mode on macOS, Linux and
// Windows, for this machine's Claude Code, unless the user turned it off
// or the run needs what only -p takes.
func TestClaudeTUIChosen(t *testing.T) {
	was := settings.Load()
	t.Cleanup(func() { _ = settings.Save(was) })
	claudeTUIRuns = true
	t.Cleanup(func() { claudeTUIRuns = false })
	here := claudeCLI{path: "/usr/local/bin/claude"}
	text := func(s string) []Message {
		return []Message{{Role: "user", Parts: []Part{{Kind: Text, Text: s}}}}
	}
	on := runtime.GOOS == "darwin" || runtime.GOOS == "linux" || runtime.GOOS == "windows"
	cases := []struct {
		name   string
		req    *Request
		binary claudeCLI
		print  bool
		want   bool
		why    string // what is logged, on macOS, Linux and Windows
	}{
		{"a plain turn", &Request{Messages: text("hi")}, here, false, on, ""},
		{"turned off", &Request{Messages: text("hi")}, here, true, false, "the interactive mode is turned off"},
		{"safeguards", &Request{Messages: text("hi"), Safeguards: json.RawMessage(`{"a":1}`)}, here, false, on, ""},
		{"client cache marks", &Request{Messages: text("hi"), clientCache: &clientCache{}}, here, false, on, ""},
		{"a schema", &Request{Messages: text("hi"), Format: &Format{Type: "json_schema", Schema: json.RawMessage(`{"type":"object"}`)}}, here, false, on, ""},
		{"an image", &Request{Messages: []Message{{Role: "user", Parts: []Part{{Kind: Image, MediaType: "image/png", Data: "AA=="}}}}}, here, false, on, ""},
		{"an image by its URL", &Request{Messages: []Message{{Role: "user", Parts: []Part{{Kind: Image, URL: "https://example.com/a.png"}}}}}, here, false, false, "an image known by its URL"},
		{"a tool's image by its URL", &Request{Messages: []Message{{Role: "user", Parts: []Part{{Kind: ToolResult, Images: []Part{{Kind: Image, URL: "https://example.com/a.png"}}}}}}}, here, false, false, "an image known by its URL"},
		{"a long first message", &Request{Messages: text(strings.Repeat("the codebase as read so far. ", 40000))}, here, false, on, ""},
	}
	for _, c := range cases {
		st := settings.Load()
		st.ClaudePrintMode = c.print
		if err := settings.Save(st); err != nil {
			t.Fatal(err)
		}
		if got, _ := claudeTUI(c.req, c.binary); got != c.want {
			t.Errorf("%s: claudeTUI = %v, want %v", c.name, got, c.want)
		}
		if got := claudePrintWhy(c.req, c.binary); on && got != c.why {
			t.Errorf("%s: -p because %q, want %q", c.name, got, c.why)
		}
	}
}

// The helper's line saying why it became -p is logged; the rest of Claude
// Code's stderr isn't.
func TestClaudeTUIFallbackLogged(t *testing.T) {
	logs := keepLog(t)
	w := &lockedWriter{run: &subscriptionRun{}}
	_, _ = w.Write([]byte("warming up\nclaude-tui: Claude Code ended before it showed its prompt (exit status 1): B; this run is -p\n"))
	_, _ = w.Write([]byte("Error: something else\n"))
	got := logs.String()
	if !strings.Contains(got, "claude: Claude Code ended before it showed its prompt (exit status 1): B; this run is -p") || strings.Contains(got, "warming up") || strings.Contains(got, "something else") {
		t.Fatalf("logged %q", got)
	}
	if !strings.Contains(w.run.stderr.String(), "something else") {
		t.Fatalf("stderr kept %q", w.run.stderr.String())
	}
}

// The helper's lines, why it ended and Claude Code's screen row by row,
// go to the log without the user's folders or secrets, as a one-off run's
// do (logOneOff): the screen is the user's own, a folder and a token on it.
func TestClaudeTUIScreenLoggedSafe(t *testing.T) {
	logs := keepLog(t)
	token := "sk-ant-oat01-" + strings.Repeat("Q7x", 20)
	w := &lockedWriter{run: &subscriptionRun{}}
	_, _ = w.Write([]byte("claude-tui: Claude Code did not take the message: ⎿ Error · Please run /login\n" +
		"claude-tui: screen| C:\\Users\\fremont\\work\n" +
		"claude-tui: screen| ❯ use " + token + "\n"))
	got := logs.String()
	for _, want := range []string{"claude: Claude Code did not take the message: ⎿ Error · Please run /login", "claude: screen| ~\\work", "claude: screen| ❯ use "} {
		if !strings.Contains(got, want) {
			t.Errorf("the log lacks %q:\n%s", want, got)
		}
	}
	for _, gone := range []string{"fremont", strings.Repeat("Q7x", 20)} {
		if strings.Contains(got, gone) {
			t.Errorf("the log has %q:\n%s", gone, got)
		}
	}
}

// A run of the interactive mode that ends before it answered says why
// with its stderr's tail, never Claude Code's screen: the helper writes
// the screen row by row before its last line, and its prompt held the
// user's message, so a 502 on the Routing page ended in a diff the user
// had pasted (alien_jambob on X). The rows still go to the log.
func TestClaudeTUIEndedSaysNoScreen(t *testing.T) {
	r := &subscriptionRun{exit: errors.New("exit status 1")}
	r.stderr.WriteString("claude-tui: Claude Code ended (exit status 1) while a 92 KB message was pasted into its prompt\n" +
		"claude-tui: screen| ❯ [Pasted text #1 +2412 lines] diff --git a/internal/maintenance/backup/section_test.go\n" +
		"claude-tui: screen| ⏸ manual mode on · ? for shortcuts\n" +
		"magpie: Claude Code ended (exit status 1) while a 92 KB message was pasted into its prompt\n")
	got := r.endedBefore("answered").Error()
	if !strings.HasSuffix(got, "magpie: Claude Code ended (exit status 1) while a 92 KB message was pasted into its prompt") {
		t.Errorf("the error lacks the helper's last line: %s", got)
	}
	for _, gone := range []string{"screen|", "section_test", "Pasted text"} {
		if strings.Contains(got, gone) {
			t.Errorf("the error has %q: %s", gone, got)
		}
	}
}

// The provider page's codes for why every run is -p: the setting, none
// found; "" for the TUI, a WSL Claude Code whose home is unknown too.
func TestClaudeMachineWhy(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("no interactive mode on " + runtime.GOOS)
	}
	was := settings.Load()
	t.Cleanup(func() { _ = settings.Save(was) })
	claudeTUIRuns = true
	t.Cleanup(func() { claudeTUIRuns = false })
	here := claudeCLI{path: "/usr/local/bin/claude"}
	for _, c := range []struct {
		name   string
		binary claudeCLI
		print  bool
		code   string
	}{
		{"here", here, false, ""},
		{"turned off", here, true, "off"},
		{"none", claudeCLI{}, false, "missing"},
	} {
		st := settings.Load()
		st.ClaudePrintMode = c.print
		if err := settings.Save(st); err != nil {
			t.Fatal(err)
		}
		if code, why := claudeMachineWhy(c.binary); code != c.code || (code == "") != (why == "") {
			t.Errorf("%s: %q %q, want code %q", c.name, code, why, c.code)
		}
	}
	claudeTUIRuns = false
	if code, _ := claudeMachineWhy(here); code != "no-shim" {
		t.Errorf("no shim: %q", code)
	}
}
