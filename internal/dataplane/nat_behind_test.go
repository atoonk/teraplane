package dataplane

// A session is never filed in a position of the wheel that the sweep has passed.
//
// Only the sweep's cursor visits a position, once in a turn of the wheel: 8192 seconds. A
// session filed behind the cursor is not looked at for that long, whatever its timeout, and
// the sweep's own numbers say that all is well. The clock alone does not say where the
// cursor is: a worker files by a clock reading that is as old as its batch, a reset moves
// a session by the time of its packet, a clear walks for a while with the time it began
// at, and the clock can be set back.

import (
	"fmt"
	"testing"
	"time"
)

// ticksTo runs the sweep as the runner does, eight ticks a second, up to and with the
// last tick of second sec.
func (r *sweepRig) ticksTo(sec uint32) {
	for r.now < sec {
		r.now++
		for tick := uint64(0); tick < cgSweepHz; tick++ {
			r.st.sweepSessions(uint64(r.now)*cgSweepHz+tick, cgSweepHz)
		}
	}
}

// goneBy runs the clock on to second sec and says how many of the sessions are left.
func (r *sweepRig) goneBy(keys []cgKey, sec uint32) int {
	r.ticksTo(sec)
	return r.live(keys)
}

// A worker reads the clock, is held up, and then makes a session with that reading. The
// sweep has gone on meanwhile. The session ends within one slot of the later of its
// deadline and the moment it was made, not a turn of the wheel later.
//
// Held up for two seconds: a worker read second 1007, the sweep did second 1009, and the
// session with a timeout of 5 s, in the first shard, was there until second 9201.
func TestSessionOfAWorkerThatWasHeldUpEndsInTime(t *testing.T) {
	const timeout, read = 5, 1007
	for _, late := range []uint32{1, 2, 10} {
		t.Run(fmt.Sprintf("%d s", late), func(t *testing.T) {
			r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{UDP: timeout})
			r.ticksTo(read + late)
			made := r.now
			r.now = read // the worker's reading
			keys := append(r.add(4, 0), r.add(4, cgIndexShards-1)...)
			keys = append(keys, r.add(64, -1)...)
			r.now = made
			if got := r.goneBy(keys, read+timeout-1); got != len(keys) && late < timeout {
				t.Errorf("%d of %d sessions are left a second before their timeout", got, len(keys))
			}
			by := uint32(read + timeout)
			if made > by {
				by = made
			}
			by += cgTickSec
			if left := r.goneBy(keys, by); left != 0 {
				t.Errorf("%d of %d sessions made at second %d with a clock reading of %d are there at second %d: "+
					"they were filed behind the sweep", left, len(keys), made, read, by)
			}
			if st := r.st.sweepStats(cgLastTick(r.now)); st.Owing != 0 || st.LagSec != 0 {
				t.Errorf("the sweep was on time all along, and says %+v", st)
			}
			r.atRest()
		})
	}
}

// A reset moves a closed session to the next slot by the time of its packet. If the sweep
// has passed that slot, the session goes to the first one it has not passed.
func TestResetWithAnOlderClockReadingEndsInTime(t *testing.T) {
	const closed, read, late = 10, 1007, 10
	r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{TCPEstablished: 600, TCPTransitory: 600, TCPClosed: closed})
	var keys []cgKey
	for port := uint16(2000); len(keys) < 64; port++ {
		k := cgMakeKey(protoTCP, lanHost, wanHost, port, 80, 0)
		if se, _ := r.st.create(mkReq(protoTCP, lanHost, port, wanHost, 80, r.now)); se == nil {
			t.Fatalf("no session for port %d", port)
		}
		keys = append(keys, k)
	}
	r.ticksTo(read + late)
	for _, k := range keys {
		idx, ok := r.st.lookup(k, cgFwd)
		if !ok {
			t.Fatal("a session is gone before its reset")
		}
		closeAndExpedite(r.st, idx, read)
	}
	if got := r.st.expedited.Load(); got != uint64(len(keys)) {
		t.Fatalf("%d of %d sessions were moved by their reset", got, len(keys))
	}
	// Last used at 1000 and closed: due at once, at the next visit.
	by := uint32(read + late + cgTickSec)
	if left := r.goneBy(keys, by); left != 0 {
		t.Errorf("%d of %d sessions that were reset with a clock reading of %d at second %d are there at second %d",
			left, len(keys), read, read+late, by)
	}
	r.atRest()
}

// A clear works with the time it began at for its whole walk. A session it keeps is filed
// by that time, and not behind the sweep.
func TestClearWithAnOlderClockReadingStrandsNothing(t *testing.T) {
	const timeout = 10
	r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{UDP: timeout})
	r.ticksTo(1042)
	keys := r.add(512, -1) // due at 1052: slot 131
	r.ticksTo(1050)        // the sweep has done the first shards of slot 131
	if n := r.st.Clear(lanHost+0x00100000, 1040); n != 0 {
		t.Fatalf("the clear of another host took %d sessions", n)
	}
	by := uint32(1052 + cgTickSec)
	if left := r.goneBy(keys, by); left != 0 {
		t.Errorf("%d of %d sessions that a clear with a clock reading of 1040 kept at second 1050 are there at second %d",
			left, len(keys), by)
	}
	r.atRest()
}

// The clock is set back while a position owes work. The sweep goes on with the position
// by the clock as it is now, finds the sessions alive, and files them: where the cursor
// is, not where that clock says, which the cursor has long passed.
func TestPositionOwingWorkAfterTheClockWasSetBackStrandsNothing(t *testing.T) {
	const timeout, shard = 30, 9
	r := newSweepRig(t, 1<<16, 100, NATTimeoutSet{UDP: timeout})
	keys := r.add(8, shard) // due at 130: slot 16
	r.markOwing(shard, r.slotOf(keys[0]))
	// Back to second 50. By that clock the sessions were used in 50 s from now.
	if n := r.st.sweepPending(50, cgPendingBudget); n != 0 {
		t.Fatalf("the sweep ended %d sessions that are alive", n)
	}
	if slot := r.slotOf(keys[0]); slot != 13 {
		t.Errorf("the sessions were filed in slot %d: the cursor is in slot 12 and past shard %d, so 13 is the first it has not passed", slot, shard)
	}
	for r.now = 50; r.now < 130+cgTickSec; {
		r.now++
		r.h.SweepSessionsAt(r.now)
	}
	if left := r.live(keys); left != 0 {
		t.Errorf("%d of %d sessions are there at second %d, %d s after their timeout", left, len(keys), r.now, r.now-130)
	}
	r.atRest()
}

// The cursor is read under the lock of the session's shard, the lock that the sweep takes
// to visit the position. A worker waits for that lock with an old clock reading while the
// sweep's cursor goes on. When it gets the lock it files by the cursor of that moment. Read
// before the lock, the cursor would be as old as the wait, and the session could go behind
// the sweep again.
func TestCursorIsReadUnderTheShardLock(t *testing.T) {
	r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{UDP: 8, TCPEstablished: 600, TCPTransitory: 600, TCPClosed: 8})
	st := r.st
	ahead := func(k cgKey) int {
		t.Helper()
		shard := k.hash() >> 24
		first := uint32(cgFirstUnswept(shard, st.sched.cursor.Load())) & cgWheelMask
		return int(int32((r.slotOf(k)-first)<<22) >> 22) // signed distance on the wheel
	}

	t.Run("creation", func(t *testing.T) {
		in, port := uint32(0x0a000007), uint16(2000)
		k2 := cgMakeKey(protoUDP, in, wanHost, port, 54, 0)
		old := r.now
		// Every shard, so that the creation waits wherever its two entries are.
		for i := range st.index.shards {
			st.index.shards[i].mu.Lock()
		}
		unlock := func() {
			for i := range st.index.shards {
				st.index.shards[i].mu.Unlock()
			}
		}
		done := make(chan struct{})
		go func() { st.create(mkReq(protoUDP, in, port, wanHost, 54, old)); close(done) }()
		time.Sleep(200 * time.Millisecond)
		st.sched.cursor.Add(3 * cgIndexShards) // the sweep claims three slots' positions meanwhile
		unlock()
		<-done
		if d := ahead(k2); d < 0 {
			t.Errorf("a session whose creation waited for a shard lock is filed %d slots behind the sweep's cursor", -d)
		}
	})

	t.Run("reset", func(t *testing.T) {
		se, idx := st.create(mkReq(protoTCP, 0x0a010101, 4000, wanHost, 80, r.now))
		if se == nil {
			t.Fatal("no session")
		}
		k := se.keyOf(cgFwd)
		for {
			o := se.state.Load()
			if se.state.CompareAndSwap(o, o&^cgStateTCPMask|cgTCPClosed|cgStateRST) {
				break
			}
		}
		sh := st.index.shardFor(k.hash())
		old := r.now
		sh.mu.Lock()
		done := make(chan struct{})
		go func() { st.expedite(idx, old, k); close(done) }()
		time.Sleep(200 * time.Millisecond)
		st.sched.cursor.Add(3 * cgIndexShards)
		sh.mu.Unlock()
		<-done
		if st.expedited.Load() == 0 {
			t.Fatal("the reset did not move the session")
		}
		if d := ahead(k); d < 0 {
			t.Errorf("a session whose reset waited for the shard lock is filed %d slots behind the sweep's cursor", -d)
		}
	})
}
