package runner

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// The runner's sweeper is all the scheduled expiry a store has: no packet worker ends a
// session. So a store that the runner makes has the sweeper from the start, and the
// sweeper keeps the expiry schedule up with the clock. Without it the schedule falls
// behind, which is what the store reports as lag.
func TestNATStoreIsSweptFromTheStart(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the clock")
	}
	r := &Runner{}
	r.buildNATStore(mustParse(t, natBase+`nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
}
`))
	t.Cleanup(r.stopNATBlockSweep)
	if r.natStore() == nil || r.natSweep == nil {
		t.Fatalf("a masquerade rule gave store %v and sweeper %v, want both", r.natStore() != nil, r.natSweep != nil)
	}
	// On a busy machine the sweeper may be a tick or two late at the moment of the
	// reading, so one second of lag is allowed; without the sweeper it is three or more.
	time.Sleep(4500 * time.Millisecond)
	if lag := r.natStore().Stats().Sweep.LagSec; lag > 1 {
		t.Errorf("after 4.5 s with the sweeper the expiry schedule is %d s behind, want 0", lag)
	}
	// The check above means something: with the sweeper stopped the schedule does fall
	// behind.
	r.stopNATBlockSweep()
	time.Sleep(4500 * time.Millisecond)
	if lag := r.natStore().Stats().Sweep.LagSec; lag < 3 {
		t.Errorf("4.5 s after the sweeper stopped the expiry schedule is %d s behind, want 3 or more", lag)
	}
}

// When a session pass and a block walk are both due all the time, they take turns: neither
// waits for more than one of the other. Each of them can take longer than its tick, and is
// then due again when it ends. A plain choice between the two picks at random, and with a
// fixed order of the two the one that comes first can keep the other out for good.
func TestSessionPassesAndBlockWalksTakeTurns(t *testing.T) {
	const rounds = 200
	due := make(chan time.Time)
	close(due) // always due, both of them
	stop := make(chan struct{})
	var order []byte
	note := func(c byte) func() {
		return func() {
			order = append(order, c)
			if len(order) == rounds {
				close(stop)
			}
		}
	}
	natSweepLoop(stop, due, due, note('s'), note('b'))
	if len(order) != rounds {
		t.Fatalf("%d passes after the stop, want %d: a stop comes first", len(order), rounds)
	}
	for i := 1; i < len(order); i++ {
		if order[i] == order[i-1] {
			t.Fatalf("the same one twice in a row at %d, with both due: %s", i, order)
		}
	}
}

// One that is due alone does not wait for the other.
func TestSweepLoopRunsWhatIsDue(t *testing.T) {
	for _, c := range []struct {
		name string
		want byte
	}{{"only session passes", 's'}, {"only block walks", 'b'}} {
		t.Run(c.name, func(t *testing.T) {
			due, never := make(chan time.Time, 5), make(chan time.Time)
			for range 5 {
				due <- time.Time{}
			}
			stop := make(chan struct{})
			var order []byte
			note := func(b byte) func() {
				return func() {
					if order = append(order, b); len(order) == 5 {
						close(stop)
					}
				}
			}
			sessions, blocks := due, never
			if c.want == 'b' {
				sessions, blocks = never, due
			}
			natSweepLoop(stop, sessions, blocks, note('s'), note('b'))
			if string(order) != string([]byte{c.want, c.want, c.want, c.want, c.want}) {
				t.Errorf("ran %q", order)
			}
		})
	}
}

// The sweeper ticks as often as the store expects, eight times a second: each tick does an
// eighth of a second's work. At once a second the work would come in one lump again.
func TestNATSweeperTicksAtTheStoresInterval(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the clock")
	}
	r := &Runner{}
	r.buildNATStore(mustParse(t, natBase+`nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
}
`))
	t.Cleanup(r.stopNATBlockSweep)
	from := r.natStore().Stats().Sweep.Passes
	const wait = 3 * time.Second
	time.Sleep(wait)
	got := r.natStore().Stats().Sweep.Passes - from
	// 24 on an idle machine. A busy one loses some, never more than there are.
	if want := uint64(wait / dataplane.CGSweepInterval); got < want/2 || got > want+2 {
		t.Errorf("%d ticks of the sweep in %v, want about %d", got, wait, want)
	}
}

// A stop is seen at once, also when a session pass and a block walk are both due all the
// time: the loop looks for it before it looks for work. Without that, with both always
// due, it would never be seen, and whoever stops the sweeper, a commit that replaces the
// store, would wait for good.
func TestSweepLoopStopsWhenBothAreAlwaysDue(t *testing.T) {
	due := make(chan time.Time)
	close(due)
	stop := make(chan struct{})
	close(stop)
	ran := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		natSweepLoop(stop, due, due, func() { ran++ }, func() { ran++ })
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the loop does not stop while a pass and a walk are due")
	}
	if ran != 0 {
		t.Errorf("%d passes or walks after the stop, want none", ran)
	}
}
