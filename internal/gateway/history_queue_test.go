package gateway

import (
	"sync"
	"testing"
	"time"
)

// A full queue drops the route and counts it, rather than blocking the
// call that finished or piling a goroutine up behind the writer: the
// queue is swapped for a full one, the writer still on the real one.
func TestHistoryQueueDropsWhenFull(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	now := historyNoon(t)
	saveRoute(Route{ID: 1, Time: now, Model: "a", Done: true})
	flushHistory() // the writer is running, on the real queue
	real := historyJobs
	full := make(chan historyJob, 1)
	full <- historyJob{}
	historyJobs = full
	dropped := historyDropped.Load()
	done := make(chan struct{})
	go func() {
		saveRoute(Route{ID: 2, Time: now, Model: "b", Done: true})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		historyJobs = real
		t.Fatal("saveRoute blocked on a full queue")
	}
	historyJobs = real
	if n := historyDropped.Load(); n != dropped+1 {
		t.Fatalf("dropped %d, want %d", n, dropped+1)
	}
	flushHistory()
	if _, routes, _ := History(now.Format(dayForm)); len(routes) != 1 || routes[0].ID != 1 {
		t.Fatalf("routes %+v, want only the one that was queued", routes)
	}
}

// Routes queued from many goroutines at once all land, once each, in
// their day's file: one writer, however many calls finish together.
func TestHistoryQueueWritesEveryRouteOnce(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	now := historyNoon(t)
	dropped := historyDropped.Load()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 20 {
				saveRoute(Route{ID: int64(g*20 + i + 1), Time: now, Model: "m", Done: true})
			}
		}()
	}
	wg.Wait()
	flushHistory()
	if n := historyDropped.Load(); n != dropped {
		t.Fatalf("dropped %d of 160 routes under the queue's %d", n-dropped, historyQueue)
	}
	_, routes, _ := History(now.Format(dayForm))
	if len(routes) != 160 {
		t.Fatalf("%d routes kept, want 160", len(routes))
	}
	seen := map[int64]bool{}
	for _, r := range routes {
		if seen[r.ID] {
			t.Fatalf("route %d kept twice", r.ID)
		}
		seen[r.ID] = true
	}
}
