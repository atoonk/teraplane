package runner

// A recovered dataplane panic must not take the control plane with it.

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// TestExecEachSurvivesAPanickingCommand is the amplifier behind the
// forwarding member-id overflow, isolated.
//
// ExecEach's closure used to call wg.Done() as the LAST STATEMENT of its body.
// The worker runs commands under a recover, so a closure that panics never
// reaches that line — and wg.Wait(), which runs while holding r.mu, then blocks
// for ever. One out-of-range index inside a stats snapshot wedged every future
// commit, every stat and every config change for the life of the process.
// ExecEach's own comment already described this deadlock shape, for the
// different cause it had been fixed for.
//
// The test hangs rather than failing if the regression comes back, so it runs
// the fan-out on its own goroutine and gives it a deadline.
func TestExecEachSurvivesAPanickingCommand(t *testing.T) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
	w, stopW := runWorker(dp, &spinIO{})
	defer stopW()
	r := &Runner{Workers: []*Worker{w}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			var members []int
			_ = members[42] // the shape of the defect: an out-of-range index
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ExecEach never returned after a command panicked: r.mu is held " +
			"for ever and the control plane is wedged")
	}

	// Read it the way production does — on the worker's own goroutine — rather
	// than reaching into the counter from here: it is worker-owned state.
	if n := panicsOf(r, 0); n != 1 {
		t.Fatalf("recovered panics = %d, want 1 (the failure must still be counted)", n)
	}

	// The real proof: the control plane still works afterwards.
	ran := 0
	second := make(chan struct{})
	go func() {
		defer close(second)
		r.ExecEach(func(i int, dp *dataplane.Dataplane) { ran++ })
	}()
	select {
	case <-second:
	case <-time.After(5 * time.Second):
		t.Fatal("a later ExecEach blocked: r.mu was never released")
	}
	if ran != 1 {
		t.Fatalf("the follow-up command ran %d times, want 1", ran)
	}
}

// TestExecOneRunsOnceAndSurvivesAPanic covers the single-worker variant added
// for neighbor probing: it must put ONE packet on the wire, not one per worker,
// and it must not wedge r.mu either.
func TestExecOneRunsOnceAndSurvivesAPanic(t *testing.T) {
	var ws []*Worker
	for i := 0; i < 3; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1})
		w, stop := runWorker(dp, &spinIO{})
		defer stop()
		ws = append(ws, w)
	}
	r := &Runner{Workers: ws}

	calls := 0
	if !r.ExecOne(func(dp *dataplane.Dataplane) { calls++ }) {
		t.Fatal("ExecOne reported no worker to run on")
	}
	if calls != 1 {
		t.Fatalf("ExecOne ran %d times across %d workers, want 1: a fan-out would put "+
			"one ARP request on the wire per worker", calls, len(ws))
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.ExecOne(func(dp *dataplane.Dataplane) {
			var s []int
			_ = s[7]
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ExecOne never returned after its command panicked")
	}
	if n := panicsOf(r, 0); n != 1 {
		t.Fatalf("recovered panics on worker 0 = %d, want 1", n)
	}
}

// panicsOf reads one worker's recovered-panic counter from that worker's own
// goroutine, which is the only place it is written.
func panicsOf(r *Runner, worker int) uint64 {
	per := make([]uint64, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.Panics })
	return per[worker]
}
