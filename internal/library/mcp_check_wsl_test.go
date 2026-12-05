package library

import (
	"context"
	"slices"
	"testing"
)

// A server only this machine's agents have is checked here as before,
// WSL never asked; so is a Windows program given to agents in WSL, which
// WSL is gone for: everything is checked here now.
func TestCheckWindowsServerHere(t *testing.T) {
	s := fakeStdio(t, "ok", nil)
	s.Agents = []string{"claude", "codex"}
	h := CheckServer(context.Background(), s)
	if h.State != "ok" || h.Tools != 3 || h.Checked != nil {
		t.Fatalf("got %+v, want ok here with nothing named", h)
	}
	for _, c := range []string{`D:\tools\Magpie\magpie-windows-amd64.exe`, `C:/x/npx.cmd`} {
		if got := checkSides(&Server{Transport: "stdio", Command: c, Agents: []string{"claude@wsl:Ubuntu"}}); !slices.Equal(got, []string{""}) {
			t.Errorf("%s: sides %q, want this machine", c, got)
		}
	}
}

// hubWSL saves a library with the router on (or off) holding s, whose
// agents in WSL named in given were given magpie's entry by a sync.
func hubWSL(t *testing.T, on bool, s *Server, given ...string) {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	l, err := load()
	if err != nil {
		t.Fatal(err)
	}
	c := *s
	l.MCPHub, l.MCP, l.Applied = on, []*Server{&c}, map[string]*Applied{}
	for _, id := range given {
		l.Applied[id] = &Applied{MCP: []string{HubEntry}}
	}
	if err := l.save(); err != nil {
		t.Fatal(err)
	}
}
