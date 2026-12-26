package peerconn

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestDrainWaitsForTheRelease: Drain returns after release has run, not when
// the worker has left.
func TestDrainWaitsForTheRelease(t *testing.T) {
	var r Retirer
	var held, released atomic.Bool
	held.Store(true)
	r.Retire(held.Load, func() { time.Sleep(20 * time.Millisecond); released.Store(true) }, func() {})
	held.Store(false)
	if !r.Drain(10*time.Second) || !released.Load() {
		t.Error("drained before the release was done")
	}
}
