package core

import (
	"sync/atomic"
	"testing"
	"time"
)

// A reload that is slow must not finish after a newer one: it would put the
// older state back, and nothing would correct it until the next event.
func TestReplicaDebouncerRunsOneAtATime(t *testing.T) {
	t.Parallel()

	var stored, loaded, calls atomic.Int64
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{}, 2)

	stored.Store(1)

	d := &replicaDebouncer{fn: func() {
		read := stored.Load()
		if calls.Add(1) == 1 {
			close(started)
			<-release // the first reload is slow
		}
		loaded.Store(read)
		done <- struct{}{}
	}}

	d.trigger()
	<-started

	stored.Store(2)
	d.trigger()
	time.Sleep(4 * replicaReloadDebounce) // the second reload is due by now
	close(release)

	for range 2 {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("a reload did not run")
		}
	}

	if v := loaded.Load(); v != 2 {
		t.Fatalf("the newest state must win, got %d", v)
	}
}
