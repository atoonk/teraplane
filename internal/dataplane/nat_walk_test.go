package dataplane

// The walkers of the control plane, the expiry sweep and a clear, do not run at the same
// time.

import (
	"testing"
	"time"
)

// A clear is complete: it takes every session it is asked for that is there when it
// begins. A sweep that ran in the middle of it used to move a live session from a slot the
// clear had not reached into one it had done with, and the clear returned without it.
//
// Here the session is in the last slot of the wheel and the slot of its deadline is the
// clock's, so the sweep files it in the next one, which is slot 0.
func TestClearIsNotPassedByTheSweep(t *testing.T) {
	const timeout, shard = 15, 0
	r := newSweepRig(t, 1<<16, 8176, NATTimeoutSet{UDP: timeout})
	keys := r.add(1, shard) // due at 8191: slot 1023
	if slot := r.slotOf(keys[0]); slot != 1023 {
		t.Fatalf("the session is in slot %d, want 1023", slot)
	}
	for r.now < 8184 {
		r.now++
		r.h.SweepSessionsAt(r.now)
	}
	// Second 8185: the sweep is due at slot 1023 of shard 0, and an operator clears
	// everything. When the clear has done slot 0 of shard 0, the sweep's tick comes.
	r.now = 8185
	swept := make(chan struct{})
	started := false
	testHookSweepFree = func(sh, sl uint32) {
		if sh != shard || sl != 0 || started {
			return
		}
		started = true
		go func() {
			defer close(swept)
			r.h.SweepSessionsAt(8185)
		}()
		// The tick has all the time it wants. It either runs now, or waits for the clear.
		select {
		case <-swept:
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Cleanup(func() { testHookSweepFree = nil })
	got := r.st.Clear(0, r.now)
	if !started {
		t.Fatal("the clear did not come by slot 0 of shard 0")
	}
	<-swept
	if got != 1 || r.live(keys) != 0 || r.st.Active() != 0 {
		t.Errorf("a clear of everything took %d sessions, and %d are left: the sweep moved one behind it", got, r.st.Active())
	}
	testHookSweepFree = nil
	r.atRest()
}

// A sweep's tick that is under way is finished before a clear begins, and the clear takes
// what the tick filed again.
func TestClearWaitsForTheTickThatIsUnderWay(t *testing.T) {
	const timeout, shard = 15, 0
	r := newSweepRig(t, 1<<16, 8176, NATTimeoutSet{UDP: timeout})
	keys := r.add(1, shard)
	for r.now < 8184 {
		r.now++
		r.h.SweepSessionsAt(r.now)
	}
	r.now = 8185
	cleared := make(chan int)
	started := false
	// The tick visits slot 1023 of shard 0 and files the session into slot 0. A clear
	// that begins right then waits until the tick is over.
	testHookSweepFree = func(sh, sl uint32) {
		if sh != shard || sl != 1023 || started {
			return
		}
		started = true
		go func() { cleared <- r.st.Clear(0, 8185) }()
		select {
		case n := <-cleared:
			t.Errorf("a clear ran in the middle of a tick of the sweep and took %d sessions", n)
			go func() { cleared <- n }()
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Cleanup(func() { testHookSweepFree = nil })
	r.h.SweepSessionsAt(8185)
	if !started {
		t.Fatal("the tick did not come by slot 1023 of shard 0")
	}
	if got := <-cleared; got != 1 || r.live(keys) != 0 || r.st.Active() != 0 {
		t.Errorf("the clear took %d sessions and %d are left, want 1 and 0", got, r.st.Active())
	}
	testHookSweepFree = nil
	r.atRest()
}

// A reset moves a closed TCP session to the slot the sweep comes to next, on the packet
// path. During a clear that slot can be one the clear has done with, and the clear then
// ended without the session: zero cleared, one there. While a clear walks, a reset leaves
// the session where it is. The clear takes it there, or, if it is not the clear's to take,
// the sweep does at the session's next look.
func TestClearIsNotPassedByAReset(t *testing.T) {
	for _, c := range []struct {
		name  string
		clear func(st *cgStore, se *cgSession) int
	}{
		{"everything", func(st *cgStore, _ *cgSession) int { return st.Clear(0, 1000) }},
		{"one host", func(st *cgStore, se *cgSession) int { return st.Clear(se.inAddr, 1000) }},
		{"what no rule covers", func(st *cgStore, _ *cgSession) int {
			return (&CGStoreHandle{st: st}).ClearUncovered(func(uint32, uint32, uint32) bool { return false }, nil)
		}},
		{"an external port", func(st *cgStore, se *cgSession) int {
			return st.clearExternal([][2]uint32{{se.extAddr, uint32(se.extPort)}}, 1000)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{TCPEstablished: 600, TCPTransitory: 600, TCPClosed: 10})
			se, idx := r.st.create(mkReq(protoTCP, lanHost, 2000, wanHost, 80, 1000))
			if se == nil {
				t.Fatal("no session")
			}
			shard, to := wheelShard(se), uint32(1000/cgTickSec+1)
			if se.wheelSlot <= to {
				t.Fatalf("the session is in slot %d, want one after %d", se.wheelSlot, to)
			}
			// The clear has done slot 126 of the session's shard. Then the reset comes.
			reset := false
			testHookSweepFree = func(sh, sl uint32) {
				if sh != shard || sl != to || reset {
					return
				}
				reset = true
				closeAndExpedite(r.st, idx, 1000)
			}
			t.Cleanup(func() { testHookSweepFree = nil })
			got := c.clear(r.st, se)
			if !reset {
				t.Fatal("the clear did not come by the slot")
			}
			if got != 1 || r.st.Active() != 0 {
				t.Errorf("the clear took %d sessions and %d are left, want 1 and 0: the reset moved the session behind it", got, r.st.Active())
			}
			testHookSweepFree = nil
			r.atRest()
		})
	}
}

// With no clear under way a reset moves the session as before, and after a clear it does
// again.
func TestResetMovesTheSessionWhenNoClearWalks(t *testing.T) {
	r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{TCPEstablished: 600, TCPTransitory: 600, TCPClosed: 10})
	r.st.Clear(lanHost+1, 1000) // of another host, and over
	se, idx := r.st.create(mkReq(protoTCP, lanHost, 2000, wanHost, 80, 1000))
	if se == nil {
		t.Fatal("no session")
	}
	closeAndExpedite(r.st, idx, 1000)
	if got := r.st.expedited.Load(); got != 1 || se.wheelSlot != 1000/cgTickSec+1 {
		t.Errorf("%d sessions moved by a reset, and the session is in slot %d: want 1 and slot %d", got, se.wheelSlot, 1000/cgTickSec+1)
	}
}

// A reset that falls into a clear which does not take its session costs the session its
// move forward. If the clear has yet to come to the session, it files it by its closed
// deadline when it does. If the clear has passed it, the session stays where it was filed
// and gets its closed timeout at its ordinary look. That is at most cgRevisitSec and a
// slot after it was filed, and the visit of that slot, 529 s in all, whatever the timeout
// it had before. This is the second case.
func TestResetDuringAClearThatKeepsTheSessionWaitsForItsLook(t *testing.T) {
	const worst = cgRevisitSec + cgTickSec + cgTickSec + 1
	r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{TCPEstablished: 3600, TCPTransitory: 3600, TCPClosed: 10})
	se, idx := r.st.create(mkReq(protoTCP, lanHost, 2000, wanHost, 80, 1000))
	if se == nil {
		t.Fatal("no session")
	}
	key, shard, slot := se.keyOf(cgFwd), wheelShard(se), se.wheelSlot
	reset := false
	testHookSweepFree = func(sh, sl uint32) {
		if sh != shard || sl != slot || reset {
			return
		}
		reset = true // the clear has done with the session's slot
		closeAndExpedite(r.st, idx, 1000)
	}
	t.Cleanup(func() { testHookSweepFree = nil })
	if n := r.st.Clear(lanHost+0x00100000, 1000); n != 0 || !reset {
		t.Fatalf("the clear of another host took %d sessions; the reset came: %v", n, reset)
	}
	testHookSweepFree = nil
	if got := r.st.expedited.Load(); got != 0 || se.wheelSlot != slot {
		t.Fatalf("the reset moved the session during the clear: %d moved, slot %d, was %d", got, se.wheelSlot, slot)
	}
	keys := []cgKey{key}
	if left := r.goneBy(keys, 1000+100); left != 1 {
		t.Errorf("the session was gone 100 s after its reset: it is to wait for its look")
	}
	if left := r.goneBy(keys, 1000+worst); left != 0 {
		t.Errorf("the session is there %d s after its reset", worst)
	}
	r.atRest()
}

// Whether a clear walks is read under the lock of the session's shard, which the clear
// takes for each of the shard's slots after it has said so. A reset that waits for that
// lock while a clear begins sees the clear when it gets the lock, and does not move its
// session. Read before the lock, the answer would be as old as the wait, and the session
// could go to a slot that the clear has passed.
func TestClearFlagIsReadUnderTheShardLock(t *testing.T) {
	r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{UDP: 8, TCPEstablished: 600, TCPTransitory: 600, TCPClosed: 8})
	st := r.st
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
	was := se.wheelSlot
	sh := st.index.shardFor(k.hash())
	sh.mu.Lock()
	done := make(chan struct{})
	go func() { st.expedite(idx, r.now, k); close(done) }()
	time.Sleep(200 * time.Millisecond)
	st.clearing.Store(true) // as clearMatching does, before its walk
	sh.mu.Unlock()
	<-done
	st.clearing.Store(false)
	if n := st.expedited.Load(); n != 0 || se.wheelSlot != was {
		t.Errorf("a reset that waited for the shard lock while a clear began moved its session (from slot %d to %d): the clear may have passed that slot", was, se.wheelSlot)
	}
}
