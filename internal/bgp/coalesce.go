package bgp

// Coalescing for best-path pushes.
//
// GoBGP fires a BEST event per UPDATE, and pushBest answers one by re-reading the
// ENTIRE Loc-RIB for both families and handing the result to a full
// SyncSourceTable. That is level-triggered on purpose — one push after the last
// change is always sufficient and always correct, which is what makes withdrawals
// need no representation at all — but it also means a peer converging a full
// table turns a million route changes into a million full-table walks.
//
// So the watch signals a coalescer rather than pushing inline. It fires once the
// churn goes quiet, and at least every maxDelay while it does not, so a steady
// stream converges promptly instead of being starved by its own noise.
//
// The correctness argument is entirely the level-triggered one: a signal that
// arrives while a push is running is not lost (the channel holds it) and the next
// push re-reads everything, so no coalescing decision can drop a change. Only the
// LATENCY of convergence is traded, bounded by maxDelay.

import (
	"context"
	"time"
)

const (
	// bgpQuietWindow is how long the table must be still before a push. Short
	// enough that a single route change is not perceptibly delayed, long enough
	// that the UPDATEs of one convergence event ride together.
	bgpQuietWindow = 20 * time.Millisecond
	// bgpMaxPushDelay bounds how long sustained churn can defer a push. Without
	// it a peer that never goes quiet would never converge into the RIB.
	bgpMaxPushDelay = 250 * time.Millisecond
)

// coalescer collapses a burst of signals into as few calls to fn as the timing
// allows. fn runs on the coalescer's own goroutine, one at a time.
type coalescer struct {
	sig      chan struct{} // capacity 1: holds "something changed", never blocks a signaller
	quiet    time.Duration
	maxDelay time.Duration
	fn       func()

	// fired counts calls to fn, for tests and for the observability of how much
	// work the coalescing actually saved. Touched only from run.
	fired uint64
}

func newCoalescer(quiet, maxDelay time.Duration, fn func()) *coalescer {
	return &coalescer{sig: make(chan struct{}, 1), quiet: quiet, maxDelay: maxDelay, fn: fn}
}

// signal marks the state dirty. Never blocks: a signal already pending means the
// next fire will read the new state anyway.
func (c *coalescer) signal() {
	select {
	case c.sig <- struct{}{}:
	default:
	}
}

// run is the coalescing loop. Returns when ctx is done.
func (c *coalescer) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.sig:
		}
		// Something changed. Wait for the table to settle, but never past the
		// deadline — sustained churn must still converge.
		deadline := time.Now().Add(c.maxDelay)
		for settled := false; !settled; {
			t := time.NewTimer(c.quiet)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-c.sig:
				// More churn: restart the quiet window, unless we have already
				// deferred as long as we are allowed to.
				t.Stop()
				settled = !time.Now().Before(deadline)
			case <-t.C:
				settled = true
			}
		}
		c.fired++
		c.fn()
	}
}
