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
// stream converges promptly instead of being starved by its own noise. After a
// push it rests in proportion to what the push cost (bgpPushRest), so a full
// table is not re-read back to back. A session that goes down, or a neighbor
// that is removed, skips the quiet window and, within a budget, the rest
// (urgent).
//
// The correctness argument is entirely the level-triggered one: a signal that
// arrives while a push is running or the coalescer rests is not lost (the
// channel holds it) and the next push re-reads everything, so no coalescing
// decision can drop a change. Only the LATENCY of convergence is traded: at
// most maxDelay, plus a rest of at most bgpMaxRest after a push.

import (
	"context"
	"sync/atomic"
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
	// bgpPushRest is a multiplier, not a time: the rest after a push is this
	// many times the work the push that just ran reported (reading and collecting the
	// table, not time spent waiting for the engine lock behind a commit). That
	// work grows with the table: microseconds for a lab, a second or more for
	// full tables. With no rest, a converging full table is re-read back to
	// back and the reading takes more of the machine than the converging. Two
	// rests to one push bounds the reading to a third of the time while a push
	// costs up to bgpMaxRest/2; past that the cap wins (a 6 s push reads two
	// thirds of the time). It adds nothing measurable when a push is cheap.
	bgpPushRest = 2
	// bgpMaxRest caps a rest, whatever the push reported: a route change that
	// is not urgent never waits longer than this behind a slow push.
	bgpMaxRest = 3 * time.Second
	// bgpUrgentBurst urgent pushes may end a rest early at once (several
	// sessions lost together, as over one failed link), and one more every
	// bgpUrgentRefill. Without the limit, a peer flapping over and over would
	// keep full-table pushes running back to back; past it, an urgent push
	// waits the rest out (and still skips the quiet window).
	bgpUrgentBurst  = 4
	bgpUrgentRefill = 5 * time.Second
)

// coalescer collapses a burst of signals into as few calls to fn as the timing
// allows. fn runs on the coalescer's own goroutine, one at a time, and returns
// the work to rest in proportion to.
type coalescer struct {
	sig      chan struct{} // capacity 1: holds "something changed", never blocks a signaller
	hurry    chan struct{} // capacity 1: holds "a session went down", see urgent
	quiet    time.Duration
	maxDelay time.Duration
	fn       func() time.Duration

	// rest is how long after a call to fn the next may start, as a multiple
	// of the work fn reported (0: no rest), never longer than maxRest. Set
	// before run starts.
	rest    int
	maxRest time.Duration

	// budget decides when an urgent request may end a rest early. Touched
	// only from run.
	budget urgentBudget

	// urgents counts urgent requests (not pushes: requests that arrive
	// together share one push). Read by tests; not exported anywhere yet.
	urgents atomic.Uint64
}

func newCoalescer(quiet, maxDelay time.Duration, fn func() time.Duration) *coalescer {
	return &coalescer{sig: make(chan struct{}, 1), hurry: make(chan struct{}, 1),
		quiet: quiet, maxDelay: maxDelay, fn: fn, maxRest: bgpMaxRest,
		budget: newUrgentBudget(bgpUrgentBurst, bgpUrgentRefill)}
}

// urgentBudget limits how often urgent pushes may end a rest early: burst at
// once, one more per refill, and never more than burst in a row. The in-a-row
// cap is needed beside the rate: a push that takes longer than refill earns
// back the early end it spent, so the rate alone would let a session lost
// during every slow push end every rest.
type urgentBudget struct {
	tokens, burst int
	refill        time.Duration
	refilled      time.Time // the refill clock: reset by the first spend from a full budget
	inRow         int       // rests ended early since the last full one
}

func newUrgentBudget(burst int, refill time.Duration) urgentBudget {
	return urgentBudget{tokens: burst, burst: burst, refill: refill}
}

// allow spends one early end, if the budget has one.
func (b *urgentBudget) allow(now time.Time) bool {
	if b.tokens < b.burst && b.refill > 0 {
		if n := int(now.Sub(b.refilled) / b.refill); n > 0 {
			b.tokens = min(b.burst, b.tokens+n)
			b.refilled = b.refilled.Add(time.Duration(n) * b.refill)
		}
	}
	if b.tokens == 0 || b.inRow >= b.burst {
		return false
	}
	if b.tokens == b.burst {
		b.refilled = now // the refill clock starts with the first spend
	}
	b.tokens--
	b.inRow++
	return true
}

// rested records a rest that ran to its end.
func (b *urgentBudget) rested() { b.inRow = 0 }

// signal marks the state dirty. Never blocks: a signal already pending means the
// next fire will read the new state anyway.
func (c *coalescer) signal() {
	select {
	case c.sig <- struct{}{}:
	default:
	}
}

// urgent asks for a push without the quiet window and, within the budget,
// without the rest: a session that went down took its routes with it, and
// forwarding to its next hops must stop now, not after the next bulk push.
// Raised during a push, it starts the next one as soon as that push ends if
// the budget allows, else after the rest (at most bgpMaxRest), so a push that
// read the table before the routes left is always followed by one that reads
// it after.
func (c *coalescer) urgent() {
	c.urgents.Add(1)
	select {
	case c.hurry <- struct{}{}:
	default:
	}
}

// run is the coalescing loop. Returns when ctx is done.
func (c *coalescer) run(ctx context.Context) {
	urgentOwed := false // an urgent request is waiting for the next push
	for {
		if !urgentOwed {
			select {
			case <-ctx.Done():
				return
			case <-c.sig:
			case <-c.hurry:
				urgentOwed = true
			}
		}
		// Something changed. Wait for the table to settle, but never past the
		// deadline — sustained churn must still converge. An urgent push does
		// not wait.
		deadline := time.Now().Add(c.maxDelay)
		for settled := urgentOwed; !settled; {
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
		urgentOwed = false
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
		work := c.fn()
		if c.rest <= 0 {
			continue
		}
		// Signals raised from here on stay pending in sig: the next push reads
		// everything, so resting loses nothing.
		t := time.NewTimer(min(time.Duration(c.rest)*work, c.maxRest))
	rest:
		for {
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-c.hurry:
				urgentOwed = true
				if c.budget.allow(time.Now()) {
					t.Stop()
					break rest
				}
				// Out of early ends: the urgent push waits the rest out,
				// then goes without the quiet window.
			case <-t.C:
				c.budget.rested()
				break rest
			}
		}
	}
}
