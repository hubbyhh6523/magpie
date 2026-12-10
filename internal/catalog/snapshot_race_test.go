package catalog

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// Readers of the loaded catalog's tables race a Reset (a background Sync
// forgetting it, fresh.go) and the reload after it: an answer is read
// from one load's tables whole, never from tables being let go or built.
func TestCatalogReadsRaceReset(t *testing.T) {
	writeCatalog(t, `{"openai":{"models":{"gpt-6.1-sol":{"id":"gpt-6.1-sol","name":"GPT-6.1 Sol","release_date":"2026-01-01","reasoning":true,"reasoning_options":[{"type":"effort","values":["low","high"]}],"modalities":{"input":["text","image"],"output":["text"]},"limit":{"context":400000,"input":300000,"output":100000},"cost":{"input":1,"output":2}}}}}`)
	if ContextOf("gpt-6.1-sol") != 300000 || !SeesImages("gpt-6.1-sol") {
		t.Fatal("the catalog wasn't read")
	}
	var reads atomic.Int64
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				_ = Spelling("gpt-6.1-sol")
				_ = Lists("gpt-6.1-sol")
				_ = SeesImages("gpt-6.1-sol")
				_ = Thinks("gpt-6.1-sol")
				_ = NameOf("gpt-6.1-sol")
				_ = ContextOf("gpt-6.1-sol")
				_ = WholeOf("gpt-6.1-sol", 300000)
				_ = OutputOf("gpt-6.1-sol")
				_ = EffortsOf("gpt-6.1-sol")
				_ = InputsOf("gpt-6.1-sol")
				_ = ReleasedOf("gpt-6.1-sol")
				reads.Add(1)
				runtime.Gosched()
			}
		}()
	}
	for range 100 {
		Reset()
		runtime.Gosched()
	}
	close(done)
	wg.Wait()
	if reads.Load() == 0 {
		t.Fatal("no reader ran")
	}
	// and the catalog is whole again after the last Reset
	if ContextOf("gpt-6.1-sol") != 300000 || !SeesImages("gpt-6.1-sol") || Spelling("gpt-6.1-sol") != "gpt-6.1-sol" {
		t.Fatal("the catalog isn't read whole after a Reset")
	}
}
