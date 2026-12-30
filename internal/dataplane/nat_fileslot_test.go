package dataplane

// The slot a session is filed in, and what a visit with a budget does with the slot it
// is emptying.

import (
	"math"
	"testing"
)

func TestFileSlot(t *testing.T) {
	const top = math.MaxUint32
	for _, c := range []struct {
		name                            string
		lastSeen, timeout, now, vacates uint32
		want                            uint32
	}{
		{"a new session, the slot of its deadline", 0, 60, 0, cgNil, 7},
		{"a look before the deadline keeps the deadline", 0, 60, 30, cgNil, 7},
		{"used at 30, looked at at 40", 30, 60, 40, cgNil, 11},
		{"the deadline is in the clock's slot: that slot", 0, 60, 57, cgNil, 7},
		{"a timeout shorter than a slot: the clock's slot", 0, 5, 0, cgNil, 0},
		{"a deadline that has passed: the clock's slot", 0, 60, 100, cgNil, 12},
		{"a long timeout: the revisit time ahead of now", 0, 1200, 0, cgNil, 64},
		{"a long timeout, looked at at 512", 0, 1200, 512, cgNil, 128},
		{"a long timeout, idle for longer than the revisit time", 0, 1200, 600, cgNil, 139},
		{"a long timeout, the deadline is near", 0, 1200, 1024, cgNil, 150},
		{"a deadline two slots past the furthest: the furthest", 0, 528, 0, cgNil, 64},
		{"a deadline a slot past the furthest: the deadline", 0, 527, 0, cgNil, 65},
		{"a deadline in the furthest slot: the deadline", 0, 514, 0, cgNil, 64},
		{"514 s made at 1007: the deadline, not the slot before it", 1007, 514, 1007, cgNil, 190},
		{"a last use ahead of the clock counts as now", 10, 60, 5, cgNil, 8},
		{"not the slot that is being emptied", 0, 60, 0, 7, 8},
		{"the slot that is being emptied is the last of the wheel", 8128, 60, 8128, 1023, 0},
		{"another slot is being emptied", 0, 60, 0, 8, 7},
		{"the longest timeout there is", 0, top, 0, cgNil, 64},
		{"the longest timeout, used a moment ago", 990, top, 1000, cgNil, 189},
		// The sums below pass 32 bits. Done in 32 they give a small number, which
		// reads as a slot long past, and the session goes to the next slot at
		// every look.
		{"the clock is near the end of 32 bits", top - 10, 600, top - 5, cgNil, 63},
		{"the clock is at the end of 32 bits", top, 600, top, cgNil, 63},
		{"the clock is at the end, a short timeout", top, 5, top, cgNil, 0},
	} {
		// The sweep is where the clock is, or at the store's beginning: it has passed
		// nothing that these would be filed in.
		for _, swept := range []uint64{0, uint64(c.now/cgTickSec) * cgIndexShards} {
			if got := cgFileSlot(c.lastSeen, c.timeout, c.now, c.vacates, 0, swept); got != c.want {
				t.Errorf("%s: last use %d, timeout %d, now %d, emptying %d, sweep at %d: slot %d, want %d",
					c.name, c.lastSeen, c.timeout, c.now, c.vacates, swept, got, c.want)
			}
		}
	}
}

// The slot is never one in which the sweep has passed the session's shard, whatever the
// clock reading it is filed with.
func TestFileSlotIsNotBehindTheSweep(t *testing.T) {
	const pos = cgIndexShards // positions to a slot
	for _, c := range []struct {
		name                string
		lastSeen, timeout   uint32
		now, vacates, shard uint32
		swept               uint64
		want                uint32
	}{
		{"the sweep has not begun the slot", 1007, 5, 1007, cgNil, 0, 126 * pos, 126},
		{"the clock's own slot, a shard the sweep has not come to", 1000, 5, 1003, cgNil, 200, 125*pos + 96, 125},
		{"the clock's own slot, a shard the sweep has passed", 1000, 5, 1003, cgNil, 50, 125*pos + 96, 126},
		{"the look at the old place of a session that was used: the clock's slot", 1009, 8, 1016, 126, 255, 126*pos + 256, 127},
		{"the sweep has passed shard 0 of the slot", 1007, 5, 1007, cgNil, 0, 126*pos + 1, 127},
		{"it has passed shards 0 to 31", 1007, 5, 1007, cgNil, 31, 126*pos + 32, 127},
		{"and not shard 32", 1007, 5, 1007, cgNil, 32, 126*pos + 32, 126},
		{"nor the last shard", 1007, 5, 1007, cgNil, 255, 126*pos + 32, 126},
		{"the sweep is a slot further on", 1007, 5, 1007, cgNil, 0, 127*pos + 32, 128},
		{"a slot further on, a later shard", 1007, 5, 1007, cgNil, 200, 127*pos + 32, 127},
		{"the sweep is far ahead: the clock was set back", 50, 30, 50, cgNil, 127, 3200, 13},
		{"far ahead, a shard it has not passed in its slot", 50, 30, 50, cgNil, 128, 3200, 12},
		{"a long timeout is ahead of any sweep that is on time", 1000, 600, 1000, cgNil, 0, 125*pos + 200, 189},
		{"the first slot not passed is the one being emptied", 1007, 5, 1007, 127, 0, 126*pos + 1, 128},
		{"the sweep is past the end of the wheel", 8190, 5, 8190, cgNil, 0, 1024*pos + 1, 1},
	} {
		if got := cgFileSlot(c.lastSeen, c.timeout, c.now, c.vacates, c.shard, c.swept); got != c.want {
			t.Errorf("%s: last use %d, timeout %d, now %d, shard %d, sweep at %d: slot %d, want %d",
				c.name, c.lastSeen, c.timeout, c.now, c.shard, c.swept, got, c.want)
		}
	}
}

// chainOf is the sessions of one wheel slot, in the order of the chain.
func chainOf(st *cgStore, shard, slot uint32) []uint32 {
	var out []uint32
	for idx := st.wheels[shard].slots[slot]; idx != cgNil; idx = st.sessions.at(idx).wheelNext {
		out = append(out, idx)
	}
	return out
}

// sweepHolds notes, until the test ends, what each hold of a shard's lock by the sweep
// looked at. A clear's holds are counted apart.
type sweepHolds struct {
	holds, examined, worst int
	clears                 int
}

func watchSweepHolds(t *testing.T) *sweepHolds {
	t.Helper()
	h := &sweepHolds{}
	testHookSweepHold = func(_, _ uint32, examined int, clear bool) {
		if clear {
			h.clears++
			return
		}
		h.holds++
		h.examined += examined
		h.worst = max(h.worst, examined)
	}
	t.Cleanup(func() { testHookSweepHold = nil })
	return h
}

// A visit with a budget meets sessions that are alive and whose slot, by the clock, is
// the very slot it is emptying. That takes a clock that is not where the cursor is: one
// that was set back, or a cursor a wheel turn behind. It files them in the next slot. Filed
// where they were, they would be looked at again by each visit and what lies behind them
// never, or, as it was, the rest would be walked to its end under the lock to join the two.
func TestVisitWithABudgetFilesNothingIntoItsOwnSlot(t *testing.T) {
	const (
		n      = 200
		shard  = 7
		now    = 16
		budget = 64
	)
	// A table large enough that one shard's part of the index holds them all.
	st := newTestStore(t, 1<<17)
	st.SetTimeouts(NATTimeoutSet{UDP: 5})
	made := 0
	for i := 0; made < n; i++ {
		in, port := lanHost+uint32(i>>10), uint16(1024+i&0x3ff)
		if cgMakeKey(protoUDP, in, wanHost, port, 53, 0).hash()>>24 != shard {
			continue
		}
		if se, _ := st.create(mkReq(protoUDP, in, port, wanHost, 53, now)); se == nil {
			t.Fatalf("no session for host %d port %d", i>>10, port)
		}
		made++
	}
	// A timeout of 5 at second 16: they are in the slot of their deadline, 2. A visit
	// of slot 2 at second 16 finds them alive and would file them in slot 2.
	const slot = 2
	if got := len(chainOf(st, shard, slot)); got != n {
		t.Fatalf("slot %d of shard %d has %d sessions, want %d", slot, shard, got, n)
	}
	holds := watchSweepHolds(t)
	for visit := 1; visit <= (n+budget-1)/budget; visit++ {
		if dead := st.sweepSlotN(shard, slot, now, budget, cgClearSpec{}); dead != 0 {
			t.Fatalf("visit %d ended %d sessions that are alive", visit, dead)
		}
		left, moved := len(chainOf(st, shard, slot)), len(chainOf(st, shard, slot+1))
		wantLeft := max(n-visit*budget, 0)
		if left != wantLeft || moved != n-wantLeft {
			t.Fatalf("after visit %d: %d sessions in the slot and %d in the next, want %d and %d",
				visit, left, moved, wantLeft, n-wantLeft)
		}
		if pending := st.wheels[shard].pending[0]&(1<<slot) != 0; pending != (left > 0) {
			t.Fatalf("after visit %d: %d sessions are left and the slot is marked as owing: %v", visit, left, pending)
		}
	}
	if holds.worst > budget || holds.examined != n {
		t.Errorf("the visits looked at %d sessions, at most %d under one hold: want %d and at most %d",
			holds.examined, holds.worst, n, budget)
	}
	if v := (&CGStoreHandle{st: st}).Verify(); len(v) != 0 {
		t.Fatalf("the store is not consistent after the visits: %v", v)
	}
	if st.Active() != n {
		t.Fatalf("%d sessions, want %d", st.Active(), n)
	}
}

// A session with a timeout above cgRevisitSec is looked at every cgRevisitSec, and once
// more for its deadline: not every eight seconds once it has been idle for cgRevisitSec.
func TestLongTimeoutIsLookedAtAFewTimes(t *testing.T) {
	const timeout = 1200
	r := newLifeRig(t, NATTimeoutSet{UDP: timeout})
	for _, shard := range []int{0, 100, cgIndexShards - 1} {
		r.add(timeout, cgTickSec, shard)
	}
	holds := watchSweepHolds(t)
	r.check()
	// At 512 and at 1024, and at the deadline; once more for a session whose shard is
	// visited before its deadline in the last slot.
	if per := float64(holds.examined) / float64(len(r.sess)); per > 4 {
		t.Errorf("a session with a timeout of %d s was looked at %.1f times, want at most 4", timeout, per)
	}
}
