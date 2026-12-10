package gateway

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yetone/magpie/internal/provider"
)

// A session id is the caller's to choose, up to the header limit: kept
// whole it was a stick's key in memory and in affinity.json. Past
// sessionIDMost it is hashed, the same session to the same key, a
// session differing only past the cut to another; a short id, every
// agent's own, is itself, as the file already has it.
func TestAffinityIDBoundsALongSessionID(t *testing.T) {
	long := strings.Repeat("a", 100_000)
	in := http.Header{"X-Session-Id": {long}}
	got := affinityID(in, nil)
	if len(got) > 128 {
		t.Fatalf("affinityID of a %d-byte session id is %d bytes", len(long), len(got))
	}
	if again := affinityID(in, nil); again != got {
		t.Fatalf("the same session keys as %q, then %q", got, again)
	}
	other := http.Header{"X-Session-Id": {long + "b"}}
	if affinityID(other, nil) == got {
		t.Fatal("two sessions differing past the cut share a key")
	}
	if id := affinityID(http.Header{"X-Session-Id": {"agent-s"}}, nil); id != "agent-s" {
		t.Fatalf("a short session id keys as %q, want itself", id)
	}
	if id := affinityID(http.Header{SessionHeader: {long}}, nil); id != got {
		t.Fatalf("X-Magpie-Session keys a long id as %q, want %q", id, got)
	}
	// conversationID goes upstream and keeps the id itself
	if id := conversationID(in, nil); id != long {
		t.Fatalf("conversationID is %d bytes, want the session id itself", len(id))
	}
}

// The affinity tables are bounded in memory, not only by age: past a
// bound the least recently used go, the one just written stays, and
// the newest of the old stay with it.
func TestAffinityTablesAreBounded(t *testing.T) {
	fresh(t)
	now := time.Now()
	reset := func() {
		sticks.Lock()
		sticks.m, sticks.opening, sticks.forks = map[string]stick{}, map[string]stick{}, map[string]string{}
		sticks.from, sticks.mod = "", time.Time{}
		sticks.Unlock()
		refusedSeals.Lock()
		refusedSeals.m = map[string]sealsRefused{}
		refusedSeals.Unlock()
		overflowLearned.Lock()
		overflowLearned.m = map[string]map[string]refusedLong{}
		overflowLearned.Unlock()
	}
	reset()
	t.Cleanup(reset)
	c := candidate{p: provider.Provider{ID: "a", Key: "k"}, model: "m", rest: "a"}

	t.Run("sticks", func(t *testing.T) {
		reset()
		sticks.Lock()
		for i := range sticksMost {
			sticks.m[fmt.Sprintf("conv-%d", i)] = stick{who: "a#k", model: "m", at: now.Add(time.Duration(i) * time.Second)}
		}
		sticks.Unlock()
		answered("conv-new", c, 1, Usage{})
		sticks.Lock()
		defer sticks.Unlock()
		if len(sticks.m) > sticksMost {
			t.Fatalf("%d sticks held, bound %d", len(sticks.m), sticksMost)
		}
		if _, ok := sticks.m["conv-new"]; !ok {
			t.Fatal("the conversation just answered was dropped")
		}
		if _, ok := sticks.m["conv-0"]; ok {
			t.Fatal("the least recently used stick stayed")
		}
		if _, ok := sticks.m[fmt.Sprintf("conv-%d", sticksMost-1)]; !ok {
			t.Fatal("the most recently used old stick went")
		}
	})

	t.Run("opening", func(t *testing.T) {
		reset()
		sticks.Lock()
		for i := range openingMost {
			sticks.opening[fmt.Sprintf("other|conv-%d", i)] = stick{who: "a#k", model: "m", at: now.Add(time.Duration(i) * time.Second)}
		}
		sticks.Unlock()
		cs := []candidate{c, {p: provider.Provider{ID: "b", Key: "k"}, model: "m", rest: "b"}}
		leastHeld("scope", "scope|new", cs, planned{order: []Weighed{{}, {}}}, false)
		sticks.Lock()
		defer sticks.Unlock()
		if len(sticks.opening) > openingMost {
			t.Fatalf("%d openings held, bound %d", len(sticks.opening), openingMost)
		}
		if _, ok := sticks.opening["scope|new"]; !ok {
			t.Fatal("the conversation just opened was dropped")
		}
		if _, ok := sticks.opening["other|conv-0"]; ok {
			t.Fatal("the least recently opened stayed")
		}
	})

	t.Run("forks", func(t *testing.T) {
		reset()
		sticks.Lock()
		for i := range forksMost {
			key := fmt.Sprintf("scope|conv-%d", i)
			sticks.m[key] = stick{who: "a#k", model: "m", at: now.Add(time.Duration(i) * time.Second)}
			sticks.forks[fmt.Sprintf("scope|hist-%d", i)] = key
		}
		sticks.m["scope|lead"] = stick{who: "a#k", model: "m", at: now}
		sticks.Unlock()
		in := http.Header{"X-Session-Id": {"lead"}}
		body := []byte(`{"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"hello"}]}`)
		if _, had, _ := strictStick("scope", in, "scope|lead", body); !had {
			t.Fatal("the lead's stick was not found")
		}
		sticks.Lock()
		defer sticks.Unlock()
		if len(sticks.forks) > forksMost {
			t.Fatalf("%d forks held, bound %d", len(sticks.forks), forksMost)
		}
		if _, ok := sticks.forks["scope|hist-0"]; ok {
			t.Fatal("the fork of the least recently used conversation stayed")
		}
	})

	t.Run("refused seals", func(t *testing.T) {
		reset()
		refusedSeals.Lock()
		for i := range refusedMost {
			refusedSeals.m[fmt.Sprintf("conv-%d|who", i)] = sealsRefused{at: now.Add(time.Duration(i) * time.Second), seals: map[[sha256.Size]byte]bool{}}
		}
		refusedSeals.Unlock()
		noteRefused("conv-new", "who", [][sha256.Size]byte{sha256.Sum256([]byte("seal"))})
		refusedSeals.Lock()
		defer refusedSeals.Unlock()
		if len(refusedSeals.m) > refusedMost {
			t.Fatalf("%d refused-seal entries held, bound %d", len(refusedSeals.m), refusedMost)
		}
		if _, ok := refusedSeals.m["conv-new|who"]; !ok {
			t.Fatal("the refusal just noted was dropped")
		}
		if _, ok := refusedSeals.m["conv-0|who"]; ok {
			t.Fatal("the least recently refused stayed")
		}
	})

	t.Run("one conversation's seals", func(t *testing.T) {
		reset()
		var ss [][sha256.Size]byte
		for i := range sealsMost + 1 {
			ss = append(ss, sha256.Sum256([]byte(fmt.Sprint(i))))
		}
		noteRefused("conv", "who", ss)
		refusedSeals.Lock()
		defer refusedSeals.Unlock()
		if n := len(refusedSeals.m["conv|who"].seals); n > sealsMost {
			t.Fatalf("%d seals held for one conversation, bound %d", n, sealsMost)
		}
	})

	t.Run("overflow", func(t *testing.T) {
		reset()
		overflowLearned.Lock()
		for i := range overflowMost {
			overflowLearned.m[fmt.Sprintf("conv-%d", i)] = map[string]refusedLong{"a\x00m": {at: now.Add(time.Duration(i) * time.Second), bytes: 10}}
		}
		overflowLearned.Unlock()
		noteOverflow("conv-new", c, 10)
		overflowLearned.Lock()
		defer overflowLearned.Unlock()
		if len(overflowLearned.m) > overflowMost {
			t.Fatalf("%d overflow entries held, bound %d", len(overflowLearned.m), overflowMost)
		}
		if _, ok := overflowLearned.m["conv-new"]; !ok {
			t.Fatal("the overflow just noted was dropped")
		}
		if _, ok := overflowLearned.m["conv-0"]; ok {
			t.Fatal("the least recently refused conversation stayed")
		}
	})
}

// An affinity.json from before session ids were bounded, a long id kept
// whole in it, still reads: its ordinary conversations are found, the
// long key is left out rather than held and written back, and a file
// far past what this magpie writes is not read whole on a miss.
func TestSticksFileFromBeforeBoundsReads(t *testing.T) {
	fresh(t)
	sticks.Lock()
	sticks.m, sticks.from, sticks.mod = map[string]stick{}, "", time.Time{}
	sticks.Unlock()
	t.Cleanup(func() {
		sticks.Lock()
		sticks.m, sticks.from, sticks.mod = map[string]stick{}, "", time.Time{}
		sticks.Unlock()
	})
	saved := map[string]savedStick{
		"scope|conv":                         {Who: "a#k", Model: "m", At: time.Now()},
		"scope|" + strings.Repeat("a", 5000): {Who: "a#k", Model: "m", At: time.Now()},
	}
	b, _ := json.Marshal(saved)
	if err := os.MkdirAll(filepath.Dir(sticksPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sticksPath(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	sticks.Lock()
	st, ok := stickOf("scope|conv")
	n := len(sticks.m)
	sticks.Unlock()
	if !ok || st.who != "a#k" {
		t.Fatalf("an ordinary conversation in an old file: %+v, %v", st, ok)
	}
	if n != 1 {
		t.Fatalf("%d sticks loaded from an old file, want the ordinary one alone", n)
	}
	// a file far past this magpie's own is skipped, not read whole
	if err := os.Truncate(sticksPath(), 17<<20); err != nil {
		t.Fatal(err)
	}
	sticks.Lock()
	sticks.m, sticks.from, sticks.mod = map[string]stick{}, "", time.Time{}
	_, ok = stickOf("scope|conv")
	sticks.Unlock()
	if ok {
		t.Fatal("a 17 MiB affinity.json was read")
	}
}
