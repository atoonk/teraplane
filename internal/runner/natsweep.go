package runner

// Session expiry and the port-block hold-down, driven from the control plane.
//
// Both used to ride the packet path, and the arithmetic there did not work: the
// workers were granted at most two slot-visits of the session wheel per call
// against thirty-two owed a second, so no more than ~16 calls a second reached
// the block walk regardless of frame rate or core count. At 64 slots each that
// is 1024 subscriber slots a second for the whole box, and a subscriber needs
// two visits to be released. A million subscribers took about 33 minutes
// against a 120-second hold-down, and five million about 2.7 hours.
//
// The deeper problem was the dependency itself. The walk advanced only while
// packets flowed, so the box with nothing to do — the box whose subscribers have
// all gone idle, the one with blocks worth reclaiming — is exactly the box that
// never reclaimed them. And below roughly 16 vectors a second sessions stopped
// expiring at all: their ports were never returned, so their subscribers never
// looked drained, so a promptly-running block walk had nothing it might release.
// Reclaiming blocks on a clock is worth nothing unless the sessions holding them
// expire on one too. Scenario 370 found this the hard way.
//
// The workers kept a share of the session expiry after that, and it cost them: a
// second's share came due at once and was done in 16 batches in a row, 2 to 4 ms
// in which the port's queue overflowed. Now they do none. This goroutine is all
// the scheduled expiry a store has. It starts when the runner makes the store and
// stops when the runner replaces the store, drops it, stops, or is closed after a
// Start that failed. The store's logging pipeline and its PCP service stop there
// too.
//
// A ticker owned by the store's lifecycle drives both. It is deliberately NOT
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
	store := r.natStore()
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
		// Two tickers: the session pass comes eight times a second, so that the
		// work of a second is done in eight pieces, and the block walk once a
		// second, which is what its budget is sized for.
		sessions := time.NewTicker(dataplane.CGSweepInterval)
		defer sessions.Stop()
		blocks := time.NewTicker(natSweepInterval)
		defer blocks.Stop()
		// Sessions: the block hold-down can only release a subscriber that holds
		// no ports, and ports come back when sessions expire. So a block walk
		// running promptly against a session table that has stopped expiring
		// reclaims nothing. Blocks: returns on a single atomic load when port
		// blocks are off, so this costs nothing on a plain masquerade box.
		// Both pause between their pieces of work, so that the packet workers
		// are not slowed by a tick's worth in a row, and both stop pausing when
		// the sweeper is stopped.
		natSweepLoop(sw.stop, sessions.C, blocks.C,
			func() { store.SweepSessionsPaced(sw.stop) }, func() { store.SweepBlocksPaced(sw.stop) })
	}()
}

// natSweepLoop runs the session pass on each tick of sessions and the block walk on
// each tick of blocks, until stop is closed.
//
// A stop comes first. Then, if both are due, the one that did not run last: the two
// take turns. Either can take longer than its tick, and its ticker is then due
// again when it ends. A select picks among what is ready at random, so one over all
// three could pick the same one time after time; and with the block walk always
// first, a walk that takes a second would keep the session passes, the only expiry
// there is, out for good. This way neither waits for more than one run of the
// other, and a stop for no more than the run that is under way.
func natSweepLoop(stop <-chan struct{}, sessions, blocks <-chan time.Time, sweepSessions, sweepBlocks func()) {
	blocksRan := false // the block walk ran last: the turn is the session pass's
	for {
		select {
		case <-stop:
			return
		default:
		}
		// The one whose turn it is, if it is due.
		if blocksRan {
			select {
			case <-sessions:
				sweepSessions()
				blocksRan = false
				continue
			default:
			}
		} else {
			select {
			case <-blocks:
				sweepBlocks()
				blocksRan = true
				continue
			default:
			}
		}
		// It is not: whatever comes.
		select {
		case <-stop:
			return
		case <-blocks:
			sweepBlocks()
			blocksRan = true
		case <-sessions:
			sweepSessions()
			blocksRan = false
		}
	}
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
