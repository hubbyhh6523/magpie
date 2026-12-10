package redact

import "testing"

// under is the roots test every string value of a request passes on
// each walk: a path is in a root when it is the root or below it, and
// a root that is only a name's prefix (tools.1 against tools.10) is
// not its parent.
func TestUnder(t *testing.T) {
	roots := []string{"messages.0.content", "tools.1"}
	for path, want := range map[string]bool{
		"messages.0.content":        true,
		"messages.0.content.0.text": true,
		"messages.0.contentx":       false,
		"messages.0":                false,
		"tools.1":                   true,
		"tools.1.input.command":     true,
		"tools.10":                  false,
		"tools.10.input":            false,
		"":                          false,
	} {
		if got := under(path, roots); got != want {
			t.Errorf("under(%q) = %v, want %v", path, got, want)
		}
	}
	if !under("anything", []string{""}) {
		t.Error("an empty root holds every path")
	}
	if under("anything", nil) {
		t.Error("no roots hold nothing")
	}
}
