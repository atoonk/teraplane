package dataplane

// The clock is set forward: a correction, or a machine that was paused and goes on.
//
// The sweep's schedule is then behind by the size of the step. Sessions that were idle
// are past their timeout by the new clock and end. What matters is how long the sweep
// takes to be on time again, because until it is, sessions that are made after the step
// are looked at late as well.

import (
	"fmt"
	"testing"
)

func TestClockSetForwardIsCaughtUpWithInSeconds(t *testing.T) {
	const (
		timeout = 30
		perTick = 12  // new sessions a tick, before and after
		before  = 120 // seconds of traffic before the step
		after   = 150 // seconds of traffic after it
		// How long the sweep may be behind after the step: the four seconds a turn
		// of the wheel takes, and one. And how late a session that was made after
		// it may end: one slot, as always.
		maxLag  = 5
		maxLate = cgTickSec
	)
	for _, step := range []uint32{60, 3600, 10800, 86400} {
		t.Run(fmt.Sprintf("+%d s", step), func(t *testing.T) {
			r := newSweepRig(t, 1<<17, 40000, NATTimeoutSet{UDP: timeout})
			type cohort struct {
				keys     []cgKey
				deadline uint32
			}
			var cohorts []cohort
			second := func(track bool) {
				r.now++
				var keys []cgKey
				for tick := uint64(0); tick < cgSweepHz; tick++ {
					keys = append(keys, r.add(perTick, -1)...)
					r.st.sweepSessions(uint64(r.now)*cgSweepHz+tick, cgSweepHz)
				}
				if track {
					cohorts = append(cohorts, cohort{keys, r.now + timeout})
				}
			}
			for i := 0; i < before; i++ {
				second(false)
			}
			steady := r.st.Active()

			r.now += step
			stepped := r.now
			lagFor, worstLag, peak := 0, uint32(0), 0
			early, late, worstLate := 0, 0, uint32(0)
			for i := 0; i < after; i++ {
				second(true)
				if st := r.st.sweepStats(cgLastTick(r.now)); st.LagSec > 0 || st.Owing > 0 {
					lagFor = i + 1
					if st.LagSec > worstLag {
						worstLag = st.LagSec
					}
				}
				if n := r.st.Active(); n > peak {
					peak = n
				}
				// Each lot of sessions is looked at a second before its deadline and
				// when it has to be gone.
				for _, c := range cohorts {
					switch r.now {
					case c.deadline - 1:
						if left := r.live(c.keys); left != len(c.keys) {
							early += len(c.keys) - left
						}
					case c.deadline + maxLate:
						if left := r.live(c.keys); left != 0 {
							late += left
						}
					}
					if r.now > c.deadline && r.now <= c.deadline+maxLate && r.live(c.keys[:1]) != 0 && r.now-c.deadline > worstLate {
						worstLate = r.now - c.deadline
					}
				}
			}
			t.Logf("a step of +%d s at second %d with %d sessions: the sweep was behind for %d s (at most %d s), "+
				"at most %d sessions after it, a session made after it was there up to %d s past its timeout",
				step, stepped-step, steady, lagFor, worstLag, peak, worstLate)
			if lagFor > maxLag {
				t.Errorf("the sweep was behind for %d s after the step, want at most %d", lagFor, maxLag)
			}
			if early != 0 || late != 0 {
				t.Errorf("of the sessions made after the step %d ended before their timeout and %d were there %d s after it",
					early, late, maxLate)
			}
			// The sessions from before the step are idle for longer than their timeout by
			// the new clock. They are gone, and the table is not fuller than before.
			if peak > steady+steady/4 {
				t.Errorf("at most %d sessions after the step, %d before it", peak, steady)
			}
			for i := 0; i < timeout+3*cgTickSec; i++ {
				r.now++
				for tick := uint64(0); tick < cgSweepHz; tick++ {
					r.st.sweepSessions(uint64(r.now)*cgSweepHz+tick, cgSweepHz)
				}
			}
			if n := r.st.Active(); n != 0 {
				t.Errorf("%d sessions are left when the traffic has stopped", n)
			}
			r.atRest()
		})
	}
}

// A sweep that is behind may take many positions in a tick, and still looks at no more
// sessions in it than a tick's part: what bounds a tick's work is the sessions, not the
// positions. The part is a limit, for the visits that the schedule owes and for the
// positions with work left each, and a tick is the two together. Here 600,000 sessions are
// due in the positions of one slot, and the sweep is a hundred seconds behind.
//
// The visits that the schedule owes used to take up to 32 positions before they looked at
// what was left of their part, and gave each a whole visit's worth: half as much again.
func TestTickOfASweepThatIsBehindLooksAtItsPartOnly(t *testing.T) {
	if testing.Short() {
		t.Skip("600,000 sessions")
	}
	const (
		n, timeout = 600000, 30
		scheduled  = cgCPSweepExamBudget / cgSweepHz
		leftOver   = cgPendingBudget / cgSweepHz
	)
	t.Run("the visits that the schedule owes", func(t *testing.T) {
		r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
		r.add(n, -1)
		r.now += timeout + 100
		tick := uint64(r.now) * cgSweepHz
		for i := 0; i < 3; i++ {
			before := r.st.examined.Load()
			r.st.sweepScheduled(tick, uint32(tick/cgSweepHz), cgSweepHz)
			if got := r.st.examined.Load() - before; got != scheduled {
				t.Fatalf("pass %d looked at %d sessions, want a tick's part, %d, and no more", i, got, scheduled)
			}
		}
		// No position that was taken is forgotten: what the passes did not look at is
		// in positions that are marked, or in ones the cursor has yet to come to.
		for tick++; r.st.Active() > 0; tick++ {
			r.st.sweepSessions(tick, cgSweepHz)
			if tick > uint64(r.now)*cgSweepHz+100 {
				t.Fatalf("%d sessions are left after a hundred ticks", r.st.Active())
			}
		}
		r.atRest()
	})
	t.Run("a whole tick", func(t *testing.T) {
		r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
		r.add(n, -1)
		r.now += timeout + 100
		ticks := 0
		for tick := uint64(r.now) * cgSweepHz; r.st.Active() > 0; tick++ {
			before := r.st.examined.Load()
			r.st.sweepSessions(tick, cgSweepHz)
			if got := r.st.examined.Load() - before; got > scheduled+leftOver {
				t.Fatalf("tick %d looked at %d sessions, want at most %d", ticks, got, scheduled+leftOver)
			}
			if ticks++; ticks > 100 {
				t.Fatalf("%d sessions are left after %d ticks", r.st.Active(), ticks)
			}
		}
		if ticks < 3 {
			t.Errorf("all %d sessions ended in %d ticks: the test did not reach a tick's limit", n, ticks)
		}
		r.atRest()
	})
}

// How much a tick does. On time it takes the positions of an eighth of a second and no
// more. Behind, it takes its part of what the sweep may take in a second, and looks at
// its part of the sessions. The store's own entry point, which its owner calls eight
// times a second, does a tick's part and not a second's.
func TestTickDoesAnEighthOfASecondsWork(t *testing.T) {
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: 30})
	at := func() uint64 { return r.st.sched.cursor.Load() }

	t.Run("on time", func(t *testing.T) {
		for tick := uint64(1001) * cgSweepHz; tick < 1003*cgSweepHz; tick++ {
			before := at()
			r.st.sweepSessions(tick, cgSweepHz)
			if got := at() - before; got != cgSweepPerTick {
				t.Fatalf("tick %d took %d positions, want %d", tick, got, cgSweepPerTick)
			}
		}
	})
	t.Run("behind", func(t *testing.T) {
		tick := uint64(1003+10000) * cgSweepHz // ten thousand seconds on: a turn of the wheel to do
		r.st.sweepSessions(tick, cgSweepHz)    // the first leaves out what is more than a turn
		for i := 0; i < 3; i++ {
			before := at()
			r.st.sweepSessions(tick, cgSweepHz)
			if got := at() - before; got != cgCPSweepBudget/cgSweepHz {
				t.Fatalf("a tick of a sweep that is far behind took %d positions, want %d", got, cgCPSweepBudget/cgSweepHz)
			}
		}
		before := at()
		r.st.sweepSessions(tick, 1)
		if got := at() - before; got != cgCPSweepBudget {
			t.Fatalf("a pass with a whole second's part took %d positions, want %d", got, cgCPSweepBudget)
		}
	})
	t.Run("the store's entry point", func(t *testing.T) {
		// The store's own clock, set a thousand seconds on.
		st := newTestStore(t, 1<<12)
		h := &CGStoreHandle{st: st}
		st.epoch -= 1000e9
		h.SweepSessions()
		if got := st.sched.cursor.Load(); got != cgCPSweepBudget/cgSweepHz {
			t.Errorf("one call of SweepSessions on a store that is 1000 s behind took %d positions, want a tick's part, %d", got, cgCPSweepBudget/cgSweepHz)
		}
		if got := h.Stats().Sweep.Passes; got != 1 {
			t.Errorf("%d ticks counted after one call", got)
		}
	})
	t.Run("positions with work left", func(t *testing.T) {
		// Three times a tick's part of sessions, in the positions of one slot, all of
		// which owe work.
		const deep = 3 * cgPendingBudget / cgSweepHz
		rr := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: 30})
		owe := func() {
			keys := rr.add(deep, -1)
			for shard := uint32(0); shard < cgIndexShards; shard++ {
				rr.markOwing(shard, rr.slotOf(keys[0]))
			}
		}
		owe()
		rr.now = 1040
		for i := 1; i <= 3; i++ {
			before := rr.st.examined.Load()
			rr.st.sweepPending(rr.now, cgPendingBudget/cgSweepHz)
			// The part is a limit. A visit costs one of it besides the sessions it
			// looks at, so a pass comes to a little less.
			if got := rr.st.examined.Load() - before; got < cgPendingBudget/cgSweepHz-cgIndexShards || got > cgPendingBudget/cgSweepHz {
				t.Fatalf("pass %d looked at %d sessions, want a tick's part, %d, and no more", i, got, cgPendingBudget/cgSweepHz)
			}
		}
		// And a tick gives that pass a tick's part, not a second's.
		owe()
		rr.now += 40
		// The schedule itself owes nothing: the cursor is where the clock is.
		rr.st.sched.claim(cgLastTick(rr.now), 1<<30)
		before := rr.st.examined.Load()
		rr.st.sweepSessions(cgLastTick(rr.now), cgSweepHz)
		if got := rr.st.examined.Load() - before; got < cgPendingBudget/cgSweepHz-cgIndexShards || got > cgPendingBudget/cgSweepHz {
			t.Errorf("a tick looked at %d sessions in positions with work left, want a tick's part, %d, and no more", got, cgPendingBudget/cgSweepHz)
		}
	})
}

// The one case in which a session ends later than a slot after its timeout although the
// sweep is on time again. The clock is set forward by two turns of the wheel. A session is
// made before the sweep has made up for it, in a position that still holds a visit's worth
// of sessions from before the step. On its way round the cursor comes by the slot the new
// session is filed in for the turn to come and moves it one slot on, since a visit moves
// what it keeps out of the slot it empties; the visit of that slot puts it back; and the
// pass for positions with work left, which still has the old sessions to look at, moves it
// on once more, after the cursor has passed both. Two slots is what holds.
func TestSessionMadeRightAfterALongStepForwardEndsWithinTwoSlots(t *testing.T) {
	const timeout, shard, step = 30, cgIndexShards - 1, 2 * cgWheelSlots * cgTickSec
	r := newSweepRig(t, 1<<21, 1000, NATTimeoutSet{UDP: timeout})
	r.add(cgCPSweepSessionBudget, shard)
	r.now += step
	made := r.now
	fresh := r.add(1, shard)
	deadline := made + timeout
	lagFor := 0
	for r.now < deadline-1 {
		r.ticksTo(r.now + 1)
		if st := r.st.sweepStats(cgLastTick(r.now)); st.LagSec != 0 || st.Owing != 0 {
			lagFor = int(r.now - made)
		}
	}
	if lagFor > 5 {
		t.Errorf("the sweep was behind for %d s after the step, want at most 5", lagFor)
	}
	if left := r.live(fresh); left != 1 {
		t.Fatalf("the session made after the step was gone a second before its timeout")
	}
	gone := uint32(0)
	for r.now < deadline+2*cgTickSec+1 && gone == 0 {
		r.ticksTo(r.now + 1)
		if r.live(fresh) == 0 {
			gone = r.now
		}
	}
	if gone == 0 {
		t.Fatalf("the session is there %d s after its timeout", r.now-deadline)
	}
	t.Logf("the session made after a step of %d s was gone %d s after its timeout", step, gone-deadline)
	if r.st.Active() != 0 {
		t.Errorf("%d sessions are left", r.st.Active())
	}
	r.atRest()
}
