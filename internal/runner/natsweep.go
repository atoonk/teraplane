package runner

// The port-block hold-down, driven from the control plane.
//
// It used to ride the packet path with the session wheel, and the arithmetic
// there did not work: wheelSched.claim grants at most two slot-visits per call
// and demands thirty-two a second, so no more than ~16 calls a second reached
// the block walk regardless of frame rate or core count. At 64 slots each that
// is 1024 subscriber slots a second for the whole box, and a subscriber needs
// two visits to be released. A million subscribers took about 33 minutes
// against a 120-second hold-down, and five million about 2.7 hours.
//
// The deeper problem was the dependency itself. The walk advanced only while
// packets flowed, so the box with nothing to do — the box whose subscribers have
// all gone idle, the one with blocks worth reclaiming — is exactly the box that
// never reclaimed them.
//
// The session wheel has the same shape of problem and the same cause, so the
// ticker drives both: claim demands 32 slot visits a second and one datapath
// call supplies two, which below roughly 16 vectors a second means sessions stop
// expiring at all. Their ports are never returned, so their subscribers never
// look drained, so a promptly-running block walk has nothing it may release.
// Reclaiming blocks on a clock is worth nothing unless the sessions holding them
// expire on one too. Scenario 370 found this the hard way.
//
// A ticker owned by the store's lifecycle fixes both. It is deliberately NOT
// part of the logging pipeline: port blocks are useful without an exporter (they
// bound how scattered a subscriber's ports are), and tying reclaim to a logging
// block that may not be configured would leave the pool leaking on a perfectly
// ordinary configuration.

import (
	"sync"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// natSweepInterval is how often the hold-down walk advances. One second matches
// the exporter's drain and is far below any hold-down worth configuring; the
// walk sizes its own per-tick budget from the table so a full pass fits inside
// the configured idle time at any scale.
const natSweepInterval = time.Second

// natBlockSweeper owns the ticker for one store.
type natBlockSweeper struct {
	stop chan struct{}
	wg   sync.WaitGroup
}

// startNATBlockSweep begins the hold-down walk against the current store,
// replacing any sweeper already running.
func (r *Runner) startNATBlockSweep() {
	r.stopNATBlockSweep()
	store := r.natCGStore
	if store == nil {
		return
	}
	sw := &natBlockSweeper{stop: make(chan struct{})}
	r.mu.Lock()
	r.natSweep = sw
	r.mu.Unlock()

	sw.wg.Add(1)
	go func() {
		defer sw.wg.Done()
		t := time.NewTicker(natSweepInterval)
		defer t.Stop()
		for {
			select {
			case <-sw.stop:
				return
			case <-t.C:
				// Sessions first. The block hold-down can only release a
				// subscriber that holds no ports, and ports come back when
				// sessions expire — so a block walk running promptly against a
				// session table that has stopped expiring reclaims nothing.
				// On a loaded box this finds the clock already satisfied by the
				// workers and returns immediately.
				store.SweepSessions()
				// Returns on a single atomic load when port blocks are off, so
				// this costs nothing on a plain masquerade box.
				store.SweepBlocks()
			}
		}
	}()
}

// stopNATBlockSweep joins the sweeper, so a store is never swept after it has
// been retired.
func (r *Runner) stopNATBlockSweep() {
	r.mu.Lock()
	sw := r.natSweep
	r.natSweep = nil
	r.mu.Unlock()
	if sw == nil {
		return
	}
	close(sw.stop)
	sw.wg.Wait()
}

// sweepBlocksNow advances the walk synchronously. Test support: the ticker makes
// timing-dependent assertions flaky, and the property under test is the walk's
// behaviour, not the ticker's.
func sweepBlocksNow(store *dataplane.CGStoreHandle) int {
	if store == nil {
		return 0
	}
	return store.SweepBlocks()
}
