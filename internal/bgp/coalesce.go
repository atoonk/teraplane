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
	// bgpPushRest is how long the coalescer leaves between pushes, in units
	// of the push that just ran. A push costs time in proportion to the
	// table: microseconds for a lab, a second or more for full tables. With
	// no rest, a converging full table is re-read back to back and the
	// reading takes more of the machine than the converging. Two rests to
	// one push bounds the pushes to a third of the time, whatever the table
	// size, and adds nothing measurable when a push is cheap. A session that
	// goes down does not wait for it (coalescer.urgent).
	bgpPushRest = 2
	// bgpUrgentBurst urgent pushes may skip the rest at once (several
	// sessions lost together, as over one failed link), and one more every
	// bgpUrgentRefill. Past that, a peer flapping over and over would push
	// back to back: its urgent pushes rest like any other.
	bgpUrgentBurst  = 4
	bgpUrgentRefill = 5 * time.Second
)

// coalescer collapses a burst of signals into as few calls to fn as the timing
// allows. fn runs on the coalescer's own goroutine, one at a time.
type coalescer struct {
	sig      chan struct{} // capacity 1: holds "something changed", never blocks a signaller
	hurry    chan struct{} // capacity 1: holds "push now", see urgent
	quiet    time.Duration
	maxDelay time.Duration
	fn       func()

	// fired counts calls to fn, for tests and for the observability of how much
	// work the coalescing actually saved. Touched only from run.
	fired uint64

	// rest is how long after a call to fn the next may start, as a multiple
	// of the time that call took (0: no rest).
	rest int

	// skips is how many urgent pushes may still end a rest early, refilled
	// one per refill up to burst. Touched only from run.
	skips, burst int
	refill       time.Duration
	refilled     time.Time
}

func newCoalescer(quiet, maxDelay time.Duration, fn func()) *coalescer {
	return &coalescer{sig: make(chan struct{}, 1), hurry: make(chan struct{}, 1), quiet: quiet, maxDelay: maxDelay, fn: fn,
		skips: bgpUrgentBurst, burst: bgpUrgentBurst, refill: bgpUrgentRefill}
}

// takeSkip spends one early end of a rest, if any is left.
func (c *coalescer) takeSkip(now time.Time) bool {
	if c.refill > 0 && c.skips < c.burst {
		if c.refilled.IsZero() {
			c.refilled = now
		}
		n := int(now.Sub(c.refilled) / c.refill)
		if n > 0 {
			c.skips = min(c.burst, c.skips+n)
			c.refilled = c.refilled.Add(time.Duration(n) * c.refill)
		}
	}
	if c.skips == 0 {
		return false
	}
	if c.skips == c.burst {
		c.refilled = now // the refill clock starts with the first spend
	}
	c.skips--
	return true
}

// signal marks the state dirty. Never blocks: a signal already pending means the
// next fire will read the new state anyway.
func (c *coalescer) signal() {
	select {
	case c.sig <- struct{}{}:
	default:
	}
}

// urgent asks for a push without the quiet window or the rest: a session that
// went down takes its routes with it, and forwarding to its next hops must
// stop now, not after the next bulk push. Raised during a push, it starts the
// next one as soon as that push ends, so a push that read the table before
// the routes left is followed at once by one that reads it after.
func (c *coalescer) urgent() {
	select {
	case c.hurry <- struct{}{}:
	default:
	}
}

// run is the coalescing loop. Returns when ctx is done.
func (c *coalescer) run(ctx context.Context) {
	now := false // an urgent push is owed
	early := 0   // rests ended early in a row
	for {
		if !now {
			select {
			case <-ctx.Done():
				return
			case <-c.sig:
			case <-c.hurry:
				now = true
			}
		}
		// Something changed. Wait for the table to settle, but never past the
		// deadline — sustained churn must still converge.
		deadline := time.Now().Add(c.maxDelay)
		for settled := now; !settled; {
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
			case <-c.hurry:
				t.Stop()
				settled = true
			case <-t.C:
				settled = true
			}
		}
		now = false
		// The push reads everything, so a signal or an urgent request
		// pending from before it starts is answered by it: left queued, a
		// second urgent request would start a second walk for nothing.
		select {
		case <-c.sig:
		default:
		}
		select {
		case <-c.hurry:
		default:
		}
		c.fired++
		start := time.Now()
		c.fn()
		if c.rest > 0 {
			// Signals raised meanwhile stay pending in sig: the next push
			// reads everything, so resting loses nothing. An urgent one ends
			// the rest.
			t := time.NewTimer(time.Duration(c.rest) * time.Since(start))
		rest:
			for {
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-c.hurry:
					now = true
					// At most burst early ends in a row, whatever the
					// time budget says: a push longer than the refill
					// interval earns back the early end it spent.
					if early < c.burst && c.takeSkip(time.Now()) {
						early++
						t.Stop()
						break rest
					}
					// Out of early ends: the urgent push waits the rest
					// out, then goes without the quiet window.
				case <-t.C:
					early = 0
					break rest
				}
			}
		}
	}
}
