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

// A store's sweeper stops when a runner is closed without having been stopped, which is
// what a Start that fails does. It used to run on, and to hold the store, for as long as
// the process lived.
func TestCloseStopsTheNATSweeper(t *testing.T) {
	r := &Runner{}
	r.buildNATStore(mustParse(t, natBase+`nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
}
`))
	sw := r.natSweep
	if sw == nil {
		t.Fatal("a masquerade rule started no sweeper")
	}
	t.Cleanup(r.stopNATBlockSweep)
	r.close()
	select {
	case <-sw.stop:
	default:
		t.Error("after close the sweeper has not been told to stop")
	}
	if r.natSweep != nil {
		t.Error("after close the runner still has its sweeper")
	}
	r.close() // and again: every failure path and Stop come by here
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

// The store's other two services stop with a close as well. buildNATStore starts the
// logging pipeline and the PCP service together with the sweeper, early in Start, and a
// Start that failed later left both running. Each holds the store.
func TestCloseStopsNATLogging(t *testing.T) {
	r := natLogRunner(t, natLogConf)
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	if nl == nil {
		t.Fatal("a logging block started no pipeline")
	}
	r.close()
	select {
	case <-nl.stop:
	default:
		t.Error("after close the logging pipeline has not been told to stop")
	}
	r.mu.Lock()
	left := r.natLog
	r.mu.Unlock()
	if left != nil || r.natSweep != nil {
		t.Errorf("after close the runner still has its logging pipeline (%v) or its sweeper (%v)", left != nil, r.natSweep != nil)
	}
	r.close()
}

func TestCloseStopsPCP(t *testing.T) {
	r := pcpRunner(t, pcpConf("203.0.113.64/29", ""))
	svc := r.pcp.Load()
	if svc == nil {
		t.Fatal("a pcp block started no service")
	}
	// A worker that Start made and never ran, as after a failure: nothing may wait
	// for it to answer.
	w := &Worker{mbox: make(chan Command, 4), stop: make(chan struct{})}
	w.wakefd.Store(-1)
	r.Workers = []*Worker{w}
	done := make(chan struct{})
	go func() { defer close(done); r.close() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("close waits for a worker that never ran")
	}
	select {
	case <-svc.stop:
	default:
		t.Error("after close the PCP service has not been told to stop")
	}
	if r.pcp.Load() != nil {
		t.Error("after close the runner still has its PCP service")
	}
	r.Workers = nil
	r.close()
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
	from, paced := r.natStore().Stats().Sweep.Passes, r.natStore().Stats().Sweep.Paced
	const wait = 3 * time.Second
	time.Sleep(wait)
	got := r.natStore().Stats().Sweep.Passes - from
	// 24 on an idle machine. A busy one loses some, never more than there are.
	if want := uint64(wait / dataplane.CGSweepInterval); got < want/2 || got > want+2 {
		t.Errorf("%d ticks of the sweep in %v, want about %d", got, wait, want)
	}
	// And they are the ticks that pause between their chunks when there are any
	// (the store's own tests hold that they do): without pauses the ticks slow the
	// packet workers. Only a tick that is late has none.
	if paced := r.natStore().Stats().Sweep.Paced - paced; paced < got/2 {
		t.Errorf("%d of %d ticks of the sweep were paced, want nearly all", paced, got)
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
