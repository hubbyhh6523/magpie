package redact

import (
	"fmt"
	"strings"
	"testing"
	"unsafe"
)

// A value held for Restore is a copy of itself, not a substring of the
// field it was found in: held as it was, one secret kept a whole tool
// output alive for as long as the register held it. The known index's
// head and a score's key are copies for the same reason.
func TestValuesAreHeldAsCopies(t *testing.T) {
	Forget()
	defer Forget()
	field := strings.Repeat("x", 100_000) + "s3cr3t-value-0123456789" + strings.Repeat("y", 100_000)
	v := field[100_000 : 100_000+len("s3cr3t-value-0123456789")]
	p := placeholder("SECRET", v)
	mu.RLock()
	stored := values[p]
	var indexed string
	for _, k := range known[v[:8]] {
		indexed = k.v
	}
	mu.RUnlock()
	if stored != v {
		t.Fatalf("stored %q, want %q", stored, v)
	}
	if unsafe.StringData(stored) == unsafe.StringData(v) {
		t.Error("the held value is a substring of its field, keeping the field alive")
	}
	if indexed != "" && unsafe.StringData(indexed) == unsafe.StringData(v) {
		t.Error("the known index holds a substring of the field")
	}
	noteScores(field, []span{{start: 100_000, end: 100_000 + len(v), kind: "SECRET", by: ByRule}})
	mu.RLock()
	for k := range scores {
		if unsafe.StringData(k) == unsafe.StringData(v) {
			t.Error("a score's key is a substring of the text it was found in")
		}
	}
	mu.RUnlock()
}

// The register is bounded in bytes as well as entries: past the byte
// bound the values used longest ago go first, and the newest -- the
// ones a request in flight may still bring back -- stay.
func TestValuesByteBudgetEvictsOldest(t *testing.T) {
	Forget()
	defer Forget()
	const each = 64 << 10
	var first, last string
	for i := 0; i < 600; i++ { // 37.5 MiB of values, past the 32 MiB bound
		v := fmt.Sprintf("%06d", i) + strings.Repeat("a", each-6)
		p := placeholder("SECRET", v)
		if i == 0 {
			first = p
		}
		last = p
	}
	mu.RLock()
	total := 0
	for _, v := range values {
		total += len(v)
	}
	_, firstHeld := values[first]
	_, lastHeld := values[last]
	mu.RUnlock()
	if total > 32<<20 {
		t.Errorf("the register holds %d bytes, past its 32 MiB bound", total)
	}
	if firstHeld {
		t.Error("the oldest value is still held past the byte bound")
	}
	if !lastHeld {
		t.Error("the newest value was let go")
	}
}

// A value past the single-value bound is held whole for Restore -- its
// placeholder is already out -- but it is not matched as known: a later
// text holding it is masked only where a rule or the model finds it,
// as the first one was.
func TestOversizeValueRestoresButIsNotKnown(t *testing.T) {
	Forget()
	defer Forget()
	v := strings.TrimSpace(strings.Repeat("alpha bravo charlie delta ", 3000)) // ~78 KiB
	p := placeholder("SECRET", v)
	if got := Restore(p, false); got != v {
		t.Fatalf("Restore of an oversize value = %.40q..., want the value whole", got)
	}
	out, _ := Mask("say "+v+" end", Options{Secrets: true})
	if !strings.Contains(out, v) {
		t.Error("an oversize value was masked as known in a later text")
	}
}
