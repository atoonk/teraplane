package peerconn

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// TestRetireUnheld: with no worker inside, the resources are released before
// Retire returns, by the goroutine that called it.
func TestRetireUnheld(t *testing.T) {
	var r Retirer
	released := 0 // not atomic: the race detector sees a release on another goroutine
	r.Retire(func() bool { return false }, func() {
		released++
	}, func() { t.Error("stuck") })
	if released != 1 {
		t.Fatalf("released %d times", released)
	}
	if !r.Drain(0) {
		t.Error("something is left to drain")
	}
}

// TestRetireHeld: Retire returns at once, nothing is released while a worker
// is inside, and each connection is released once when its worker leaves,
// whatever the others do.
func TestRetireHeld(t *testing.T) {
	var r Retirer
	const n = 20
	var held [n]atomic.Bool
	var released [n]atomic.Int32
	for i := range n {
		held[i].Store(true)
		start := time.Now()
		r.Retire(held[i].Load, func() {
			if held[i].Load() {
				t.Error("released with a worker inside")
			}
			released[i].Add(1)
		}, func() {})
		if d := time.Since(start); d > time.Second {
			t.Fatalf("Retire waited %v", d)
		}
	}
	if r.Drain(20 * time.Millisecond) {
		t.Fatal("drained with workers inside")
	}
	held[7].Store(false)
	eventually(t, "the one that is free is released", func() bool { return released[7].Load() == 1 })
	if r.Drain(20 * time.Millisecond) {
		t.Fatal("drained with workers inside")
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { held[i].Store(false) })
	}
	if !r.Drain(10 * time.Second) {
		t.Fatal("not drained")
	}
	wg.Wait()
	for i := range n {
		if c := released[i].Load(); c != 1 {
			t.Errorf("%d released %d times", i, c)
		}
	}
}

// TestRetireStuck: a worker that stays is reported once, and what it is inside
// is released when it leaves all the same.
func TestRetireStuck(t *testing.T) {
	var r Retirer
	var held, released atomic.Bool
	var stuck atomic.Int32
	held.Store(true)
	start := time.Now()
	r.Retire(held.Load, func() { released.Store(true) }, func() { stuck.Add(1) })
	eventually(t, "reported", func() bool { return stuck.Load() == 1 })
	if d := time.Since(start); d < stuckAfter {
		t.Errorf("reported after %v", d)
	}
	time.Sleep(3 * stuckPoll)
	if n := stuck.Load(); n != 1 || released.Load() {
		t.Errorf("reported %d times, released=%v", n, released.Load())
	}
	held.Store(false)
	if !r.Drain(10*time.Second) || !released.Load() {
		t.Error("not released")
	}
}
