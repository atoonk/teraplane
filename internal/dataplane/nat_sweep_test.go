package dataplane

// Who does the scheduled expiry, and how.
//
// A packet worker does none of it. The control plane's sweep does all of it, holds a
// shard's lock for cgSweepChunk sessions at a time, goes on with a position as long as
// it has more, and is fair between the shards when more is left over than it may do.

import (
	"fmt"
	"testing"
	"time"
)

// sweepRig is a store whose sweep has kept up with a simulated clock.
type sweepRig struct {
	t   *testing.T
	st  *cgStore
	h   *CGStoreHandle
	now uint32
	n   int // sessions asked for, to give each its own key
}

func newSweepRig(t *testing.T, maxSessions uint32, start uint32, timeouts NATTimeoutSet) *sweepRig {
	t.Helper()
	exts := make([]uint32, maxSessions/50000+2)
	for i := range exts {
		exts[i] = natExt + uint32(i)
	}
	st := newCGStore(maxSessions, newCGPortSpace(wholeRange(exts...), nil))
	st.SetTimeouts(timeouts)
	r := &sweepRig{t: t, st: st, h: &CGStoreHandle{st: st}}
	for r.now < start {
		r.now++
		r.h.SweepSessionsAt(r.now)
	}
	return r
}

// add creates n UDP sessions now: in the given wheel shard, or in any if shard is -1. It
// returns their keys in the order of creation.
func (r *sweepRig) add(n, shard int) []cgKey {
	r.t.Helper()
	keys := make([]cgKey, 0, n)
	for len(keys) < n {
		i := r.n
		r.n++
		in, port := uint32(0x0a000000)|uint32(i&0xffff), uint16(1024+(i>>16))
		k := cgMakeKey(protoUDP, in, wanHost, port, 53, 0)
		if shard >= 0 && k.hash()>>24 != uint32(shard) {
			continue
		}
		if se, _ := r.st.create(mkReq(protoUDP, in, port, wanHost, 53, r.now)); se == nil {
			r.t.Fatalf("session %d could not be created at second %d (%d live)", i, r.now, r.st.Active())
		}
		keys = append(keys, k)
	}
	return keys
}

// use is a packet of the session now.
func (r *sweepRig) use(k cgKey) {
	r.t.Helper()
	se, _, sh, ok := r.st.find(k, cgFwd)
	if !ok {
		release(sh)
		r.t.Fatalf("the session to use is gone at second %d", r.now)
	}
	se.touch(r.now, 100)
	release(sh)
}

// live is how many of the sessions are in the index.
func (r *sweepRig) live(keys []cgKey) int {
	n := 0
	for _, k := range keys {
		if _, ok := r.st.lookup(k, cgFwd); ok {
			n++
		}
	}
	return n
}

// slotOf is the wheel slot that the session is filed in.
func (r *sweepRig) slotOf(k cgKey) uint32 {
	r.t.Helper()
	idx, ok := r.st.lookup(k, cgFwd)
	if !ok {
		r.t.Fatal("the session is gone")
	}
	return r.st.sessions.at(idx).wheelSlot
}

// atRest checks the counters and the store's own consistency once nothing runs.
func (r *sweepRig) atRest() {
	r.t.Helper()
	created, expired, _, _ := r.h.Counters()
	cleared := r.st.cleared.Load()
	if active := uint64(r.st.Active()); created != expired+cleared+active {
		r.t.Errorf("%d sessions created, %d expired, %d cleared and %d there: these do not add up",
			created, expired, cleared, active)
	}
	if v := r.h.Verify(); len(v) != 0 {
		r.t.Errorf("the store is not consistent: %v", v)
	}
	owing := 0
	for shard := range r.st.wheels {
		for slot := uint32(0); slot < cgWheelSlots; slot++ {
			if r.st.wheels[shard].isPending(slot) {
				owing++
			}
		}
	}
	if n := r.st.pendingN.Load(); n != int64(owing) {
		r.t.Errorf("%d positions are counted as owing work and %d are marked", n, owing)
	}
}

// owing is how many positions are marked as owing work, and how long ago the visit of
// the oldest of them was due, in seconds.
func (r *sweepRig) owing() (positions int, age uint32) {
	cur := r.now / cgTickSec
	for shard := range r.st.wheels {
		for slot := uint32(0); slot < cgWheelSlots; slot++ {
			if !r.st.wheels[shard].isPending(slot) {
				continue
			}
			positions++
			if a := ((cur-slot)&cgWheelMask)*cgTickSec + r.now%cgTickSec; a > age {
				age = a
			}
		}
	}
	return positions, age
}

// A batch of packets does no expiry work, however many sessions are due.
//
// It used to do a share: two positions of the wheel a batch, up to 128 sessions each, and
// the 32 positions of a second in 16 batches in a row.
func TestPacketBatchDoesNoExpiryWork(t *testing.T) {
	const (
		due     = 61440
		timeout = 30
		batches = 4000
	)
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	})
	st := dp.nat.cg
	st.SetTimeouts(NATTimeoutSet{UDP: timeout})
	for i := 0; i < due; i++ {
		// From hosts that the rule does not cover: nothing but their timeout ends them.
		if se, _ := st.create(mkReq(protoUDP, 0x0b000000|uint32(i&0xfff), uint16(1024+i>>12), wanHost, 53, 0)); se == nil {
			t.Fatalf("session %d could not be created", i)
		}
	}
	// The store's clock, 40 s on: every session is past its timeout, and the positions
	// they are filed in are due.
	st.epoch = time.Now().UnixNano() - 40e9
	holds := watchSweepHolds(t)
	for i := 0; i < batches; i++ {
		if !soakInject(dp, 0, mkL4(lanHost, wanHost, protoUDP, 4000, 53)) {
			t.Fatal("packet pool exhausted")
		}
	}
	if holds.holds != 0 || holds.clears != 0 {
		t.Errorf("%d batches of packets swept: %d holds of a shard's lock, %d sessions looked at",
			batches, holds.holds, holds.examined)
	}
	if got := st.Active(); got != due+1 || st.expired.Load() != 0 || dp.Nat.SessExpired != 0 {
		t.Errorf("after %d batches %d sessions are there, want %d: the store counts %d as expired and the worker %d",
			batches, got, due+1, st.expired.Load(), dp.Nat.SessExpired)
	}
	// They are due: the control plane's sweep ends them all, and the one with traffic stays.
	h := &CGStoreHandle{st: st}
	for sec := uint32(1); sec <= 48; sec++ {
		h.SweepSessionsAt(sec)
	}
	if got := st.Active(); got != 1 || st.expired.Load() != due {
		t.Errorf("after the control plane's sweep %d sessions are there and %d are counted as expired, want 1 and %d",
			got, st.expired.Load(), due)
	}
}

// BenchmarkPacketBatchWhileSessionsAreDue is the cost of a batch of one packet of an
// established session, with no other session in the store and with 61,440 that are
// past their timeout. The two are the same: the batch does nothing about them.
func BenchmarkPacketBatchWhileSessionsAreDue(b *testing.B) {
	for _, due := range []int{0, 61440} {
		b.Run(fmt.Sprintf("due-%d", due), func(b *testing.B) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2,
				IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
			dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
			dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
			dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
			dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
			dp.SetNAT(NATConfig{
				Roles: map[uint16]uint8{0: natInside, 1: natOutside},
				Masquerade: []NATMasqRule{{Name: "lan-out",
					Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
			})
			st := dp.nat.cg
			st.SetTimeouts(NATTimeoutSet{UDP: 30})
			for i := 0; i < due; i++ {
				if se, _ := st.create(mkReq(protoUDP, 0x0b000000|uint32(i&0xfff), uint16(1024+i>>12), wanHost, 53, 0)); se == nil {
					b.Fatalf("session %d could not be created", i)
				}
			}
			st.epoch = time.Now().UnixNano() - 40e9
			pkt := mkL4(lanHost, wanHost, protoUDP, 4000, 53)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				// The clock goes on a second every 512 batches, so that positions
				// keep falling due.
				if i&511 == 0 {
					st.epoch -= 1e9
				}
				if !soakInject(dp, 0, pkt) {
					b.Fatal("packet pool exhausted")
				}
			}
			b.ReportMetric(float64(due+1-st.Active()), "ended")
		})
	}
}

// The sweep holds a shard's lock for at most cgSweepChunk sessions, in the visit that the
// clock owes and in the ones that go on with what was left over.
//
// The control plane's visit used to hold it for the whole chain, up to 4,096 sessions.
func TestSweepHoldsAShardLockForOneChunk(t *testing.T) {
	const timeout = 30
	for _, c := range []struct {
		name     string
		n, shard int
	}{
		{"a burst over all shards", 61440, -1},
		{"more in one position than a visit may look at", 2*cgCPSweepSessionBudget + 100, 9},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
			keys := r.add(c.n, c.shard)
			holds := watchSweepHolds(t)
			for r.now < 1000+timeout+2*cgTickSec {
				r.now++
				r.h.SweepSessionsAt(r.now)
			}
			// The number itself, not the constant: it is what a packet waits for.
			if holds.worst > 64 {
				t.Errorf("one hold of a shard's lock looked at %d sessions, want at most 64", holds.worst)
			}
			if holds.examined < c.n || holds.holds < c.n/cgSweepChunk {
				t.Errorf("the sweep looked at %d sessions in %d holds, of %d sessions", holds.examined, holds.holds, c.n)
			}
			if left := r.live(keys); left != 0 || r.st.expired.Load() != uint64(c.n) {
				t.Errorf("%d of %d sessions are left %d s after their timeout, and %d are counted as expired",
					left, c.n, 2*cgTickSec, r.st.expired.Load())
			}
			r.atRest()
		})
	}
}

// Between two holds the lock is free: a packet of the shard gets its turn after one chunk.
func TestShardLockIsFreeBetweenChunks(t *testing.T) {
	const n, shard, timeout = 300, 9, 30
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
	keys := r.add(n, shard)
	slot := r.slotOf(keys[0])
	free, held := 0, 0
	testHookSweepFree = func(sh, sl uint32) {
		if sh != shard || sl != slot {
			return
		}
		mu := &r.st.index.shards[shard].mu
		if !mu.TryRLock() {
			held++
			return
		}
		mu.RUnlock()
		free++
	}
	t.Cleanup(func() { testHookSweepFree = nil })
	examined, dead, more := r.st.sweepPosition(shard, slot, 1000+timeout, cgCPSweepSessionBudget)
	if examined != n || dead != n || more {
		t.Fatalf("the visit looked at %d sessions and ended %d, more: %v; want %d, %d and no more", examined, dead, more, n, n)
	}
	if want := (n + cgSweepChunk - 1) / cgSweepChunk; free != want || held != 0 {
		t.Errorf("a reader had the lock %d times between the chunks and not %d times, want %d and 0", free, held, want)
	}
	r.atRest()
}

// A position owes work when a visit ends with sessions it did not look at. While a visit
// is under way, between its chunks, the position does not: the visit goes on with it at
// once. The count of such positions is what the store reports about its sweep, and it
// read above zero in every visit of more than one chunk.
func TestPositionDoesNotOweWorkWhileItsVisitGoesOn(t *testing.T) {
	const n, shard, timeout = 300, 9, 30
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
	keys := r.add(n, shard)
	slot := r.slotOf(keys[0])
	chunks, owing := 0, 0
	testHookSweepFree = func(sh, sl uint32) {
		if sh != shard || sl != slot {
			return
		}
		chunks++
		if r.st.pendingN.Load() != 0 || r.st.sweepStats(cgLastTick(1000+timeout)).Owing != 0 {
			owing++
		}
	}
	t.Cleanup(func() { testHookSweepFree = nil })
	if e, dead, more := r.st.sweepPosition(shard, slot, 1000+timeout, cgCPSweepSessionBudget); e != n || dead != n || more {
		t.Fatalf("the visit looked at %d sessions and ended %d, more: %v", e, dead, more)
	}
	if chunks < 2 || owing != 0 {
		t.Errorf("in a visit of %d chunks the position was counted as owing work after %d of them, want none", chunks, owing)
	}
	// A visit that ends with sessions left does leave it owing, whichever chunk it ends in.
	more := r.add(n, shard)
	slot = r.slotOf(more[0])
	chunks = 0
	if e, _, left := r.st.sweepPosition(shard, slot, r.now+timeout, 2*cgSweepChunk); e != 2*cgSweepChunk || !left {
		t.Fatalf("the short visit looked at %d sessions, more: %v", e, left)
	}
	if got := r.st.pendingN.Load(); got != 1 {
		t.Errorf("after a visit that ended with sessions left %d positions are counted as owing work, want 1", got)
	}
	testHookSweepFree = nil
	r.st.sweepPending(r.now+timeout, cgPendingBudget)
	r.atRest()
}

// A chunk of sessions that are all alive ends none. The visit goes on behind it.
//
// The newest sessions of a slot are at the head of its chain. Here the first two chunks
// are sessions with traffic and the ones behind them are idle.
func TestChunkOfLiveSessionsDoesNotEndTheVisit(t *testing.T) {
	const idle, used, shard, timeout = 200, 2 * cgSweepChunk, 9, 60
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
	old := r.add(idle, shard)
	fresh := r.add(used, shard)
	slot := r.slotOf(old[0])
	if got := len(chainOf(r.st, shard, slot)); got != idle+used {
		t.Fatalf("the slot has %d sessions, want %d", got, idle+used)
	}
	r.now = 1000 + timeout - 1
	for _, k := range fresh {
		r.use(k)
	}

	t.Run("one visit", func(t *testing.T) {
		holds := watchSweepHolds(t)
		examined, dead, more := r.st.sweepPosition(shard, slot, 1000+timeout, cgCPSweepSessionBudget)
		if examined != idle+used || dead != idle || more {
			t.Errorf("the visit looked at %d sessions and ended %d, more: %v; want %d, %d and no more",
				examined, dead, more, idle+used, idle)
		}
		if holds.worst > cgSweepChunk {
			t.Errorf("one hold looked at %d sessions", holds.worst)
		}
		if left := r.live(old); left != 0 {
			t.Errorf("%d of the %d idle sessions are left", left, idle)
		}
		if left := r.live(fresh); left != used {
			t.Errorf("%d of the %d sessions with traffic are left", left, used)
		}
		if got := r.st.expired.Load(); got != idle {
			t.Errorf("%d sessions are counted as expired, want %d", got, idle)
		}
	})
	r.atRest()
}

// A visit stops at its budget and leaves the position marked. The sweep goes on with it,
// and a chunk of live sessions at the head does not end that either.
func TestPositionOwingWorkGoesOnPastLiveSessions(t *testing.T) {
	const idle, used, shard, timeout = 200, 2 * cgSweepChunk, 9, 60
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
	old := r.add(idle, shard)
	fresh := r.add(used, shard)
	slot := r.slotOf(old[0])
	r.now = 1000 + timeout - 1
	for _, k := range fresh {
		r.use(k)
	}
	r.now = 1000 + timeout
	// A visit with a budget of one chunk: live sessions only, none ended, more to do.
	examined, dead, more := r.st.sweepPosition(shard, slot, r.now, cgSweepChunk)
	if examined != cgSweepChunk || dead != 0 || !more {
		t.Fatalf("the short visit looked at %d sessions and ended %d, more: %v; want %d, 0 and more",
			examined, dead, more, cgSweepChunk)
	}
	if positions, _ := r.owing(); positions != 1 || r.st.pendingN.Load() != 1 {
		t.Fatalf("%d positions are marked as owing work and %d counted, want 1", positions, r.st.pendingN.Load())
	}
	if got := r.st.sweepPending(r.now, cgPendingBudget); got != idle {
		t.Errorf("going on with the position ended %d sessions, want %d", got, idle)
	}
	if left := r.live(old); left != 0 {
		t.Errorf("%d of the %d idle sessions are left", left, idle)
	}
	if left := r.live(fresh); left != used {
		t.Errorf("%d of the %d sessions with traffic are left", left, used)
	}
	if positions, _ := r.owing(); positions != 0 {
		t.Errorf("%d positions are still marked as owing work", positions)
	}
	r.atRest()
}

// markOwing marks a position as owing work, as a visit that ran out of budget leaves it.
func (r *sweepRig) markOwing(shard, slot uint32) {
	sh := &r.st.index.shards[shard]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if w := &r.st.wheels[shard]; !w.isPending(slot) {
		w.markPending(slot)
		r.st.pendingN.Add(1)
	}
}

// moveOwing puts the session into the given slot of its shard's wheel and marks that
// position as owing work.
func (r *sweepRig) moveOwing(k cgKey, slot uint32) {
	r.t.Helper()
	idx, ok := r.st.lookup(k, cgFwd)
	if !ok {
		r.t.Fatal("the session is gone")
	}
	shard := k.hash() >> 24
	sh := &r.st.index.shards[shard]
	sh.mu.Lock()
	if !r.st.wheelUnlinkLocked(shard, idx) {
		sh.mu.Unlock()
		r.t.Fatal("the session could not be taken out of its slot")
	}
	r.st.wheelLinkLocked(shard, slot, idx)
	sh.mu.Unlock()
	r.markOwing(shard, slot)
}

// One low shard owes work in more positions than the sweep used to visit in a second.
// A higher shard that owes work too gets its turn in the same pass.
//
// The pass began at shard 0 every time and stayed with a shard until it owed nothing,
// 256 visits a second in all.
func TestBusyLowShardDoesNotStarveTheOthers(t *testing.T) {
	const timeout, busy, other = 30, 300, 200
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
	low := r.add(busy, 0)
	high := r.add(1, other)
	// Positions far from the cursor: nothing but the pass for positions that owe work
	// comes to them. The newest session of a slot first: it is the head of the chain.
	for i := range low {
		r.moveOwing(low[len(low)-1-i], uint32(600+i))
	}
	r.moveOwing(high[0], 600)
	r.now = 1000 + timeout + 1
	r.h.SweepSessionsAt(r.now)
	if left := r.live(high); left != 0 {
		t.Errorf("the session of shard %d is still there after a pass: shard 0, with %d positions that owe work "+
			"(%d sessions left), took all of it", other, busy, r.live(low))
	}
	for r.now < 1000+timeout+5 {
		r.now++
		r.h.SweepSessionsAt(r.now)
	}
	if left := r.live(low); left != 0 {
		t.Errorf("%d sessions of shard 0 are left after five passes", left)
	}
	r.atRest()
}

// When more is owed than a pass may do, the passes take turns between the shards: the
// next one begins where the last one stopped.
func TestPassesTakeTurnsBetweenTheShards(t *testing.T) {
	const timeout = 30
	const deep = 3 * cgCPSweepSessionBudget
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
	low := r.add(deep, 0)
	mid := r.add(1, 100)
	high := r.add(1, 200)
	for _, k := range [][]cgKey{low, mid, high} {
		r.markOwing(k[0].hash()>>24, r.slotOf(k[0]))
	}
	r.now = 1000 + timeout + 1
	// A pass that may look at one visit's worth: all of it goes to shard 0.
	r.st.sweepPending(r.now, cgCPSweepSessionBudget)
	if got := r.live(low); got != deep-cgCPSweepSessionBudget {
		t.Fatalf("after the first pass %d sessions of shard 0 are left, want %d", got, deep-cgCPSweepSessionBudget)
	}
	if r.live(mid) != 1 || r.live(high) != 1 {
		t.Fatalf("the first pass, whose budget shard 0 used up, reached another shard")
	}
	// The second begins behind shard 0: the others first, shard 0 with what is left.
	r.st.sweepPending(r.now, cgCPSweepSessionBudget)
	if r.live(mid) != 0 || r.live(high) != 0 {
		t.Errorf("after the second pass the sessions of shards 100 and 200 are still there (%d, %d): it began at shard 0 again",
			r.live(mid), r.live(high))
	}
	if got := r.live(low); got == 0 || got >= deep-cgCPSweepSessionBudget {
		t.Errorf("after the second pass %d sessions of shard 0 are left: it got none of the pass, or all", got)
	}
	for i := 0; i < 4; i++ {
		r.st.sweepPending(r.now, cgCPSweepSessionBudget)
	}
	if got := r.live(low); got != 0 {
		t.Errorf("%d sessions of shard 0 are left after six passes", got)
	}
	r.atRest()
}

// A pass takes one position of a shard and then goes to the next shard. A shard with
// two deep positions does not get a second visit before another shard had its first.
func TestPassVisitsOnePositionOfAShardThenTheNextShard(t *testing.T) {
	const timeout = 30
	const deep = cgCPSweepSessionBudget + 100
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
	first := r.add(deep, 0)
	r.now++
	second := r.add(deep, 0) // a second later
	high := r.add(1, 200)
	// The second lot into a slot of its own.
	for i := range second {
		r.moveOwing(second[len(second)-1-i], 700)
	}
	r.markOwing(0, r.slotOf(first[0]))
	r.markOwing(200, r.slotOf(high[0]))
	r.now = 1000 + timeout + 2
	// Two visits' worth. The first goes to shard 0, the second must not.
	r.st.sweepPending(r.now, 2*cgCPSweepSessionBudget)
	if r.live(high) != 0 {
		t.Errorf("the session of shard 200 is still there: shard 0 got two visits (%d and %d sessions left) before shard 200 got one",
			r.live(first), r.live(second))
	}
	for i := 0; i < 4; i++ {
		r.st.sweepPending(r.now, 2*cgCPSweepSessionBudget)
	}
	if a, b := r.live(first), r.live(second); a != 0 || b != 0 {
		t.Errorf("%d and %d sessions of shard 0 are left after five passes", a, b)
	}
	r.atRest()
}

// Of two positions of a shard that owe work, the pass takes the older one first, also when
// the wheel has turned in between and the newer one has the lower number.
func TestOldestOwingPositionOfAShardComesFirst(t *testing.T) {
	const timeout, shard = 30, 9
	r := newSweepRig(t, 1<<16, 8100, NATTimeoutSet{UDP: timeout})
	r.now = 8130
	older := r.add(5, shard) // due at 8160: slot 1020
	r.now = 8186
	newer := r.add(5, shard) // due at 8216: slot 3 of the next turn
	if a, b := r.slotOf(older[0]), r.slotOf(newer[0]); a != 1020 || b != 3 {
		t.Fatalf("the sessions are in slots %d and %d, want 1020 and 3", a, b)
	}
	r.markOwing(shard, 1020)
	r.markOwing(shard, 3)
	r.now = 8250
	// Room for one of the two.
	r.st.sweepPending(r.now, 5)
	if a, b := r.live(older), r.live(newer); a != 0 || b != 5 {
		t.Errorf("after a pass with room for one position %d of the older sessions and %d of the newer are left, want 0 and 5", a, b)
	}
	r.st.sweepPending(r.now, 5)
	if b := r.live(newer); b != 0 {
		t.Errorf("%d of the newer sessions are left after the second pass", b)
	}
	r.atRest()
}

// Among the positions of a shard that owe work, the one whose visit is longest ago comes
// first: the first one after the clock's slot, going round the wheel.
func TestNextPendingGoesRoundTheWheel(t *testing.T) {
	var w cgWheel
	if _, ok := w.nextPending(5); ok {
		t.Fatal("an empty wheel has a position that owes work")
	}
	for _, slot := range []uint32{3, 70, 700, 1023} {
		w.markPending(slot)
	}
	for _, c := range []struct{ from, want uint32 }{
		{0, 3}, {3, 3}, {4, 70}, {64, 70}, {70, 70}, {71, 700}, {701, 1023}, {1023, 1023},
		{1024, 3}, // past the end: round to the beginning
	} {
		if got, ok := w.nextPending(c.from); !ok || got != c.want {
			t.Errorf("from slot %d: slot %d (found: %v), want %d", c.from, got, ok, c.want)
		}
	}
	w.clearPending(1023)
	w.clearPending(700)
	if got, ok := w.nextPending(71); !ok || got != 3 {
		t.Errorf("from slot 71 with only 3 and 70 marked: slot %d (found: %v), want 3", got, ok)
	}
	w.clearPending(3)
	if got, ok := w.nextPending(71); !ok || got != 70 {
		t.Errorf("from slot 71 with only 70 marked: slot %d (found: %v), want 70: the same word, below where the search began", got, ok)
	}
}

// A worker reads the clock once a batch and files a new session by that reading. If the
// clock has gone on to the next slot since, the session is in the clock's own slot. The
// sweep has not come to that slot's shards yet, so the session is filed there and ends
// within a slot of its timeout.
func TestSessionFiledByAnOlderClockReadingIsAheadOfTheCursor(t *testing.T) {
	const timeout, bound = 5, cgTickSec
	r := newSweepRig(t, 1<<16, 1000, NATTimeoutSet{UDP: timeout})
	// The sweep runs up to second 1008, the first of a slot: all of its ticks.
	for r.now < 1008 {
		r.now++
		for tick := uint64(0); tick < cgSweepHz; tick++ {
			r.st.sweepSessions(uint64(r.now)*cgSweepHz+tick, cgSweepHz)
		}
	}
	// A session whose worker read the clock at 1007, in the first shard and in the last.
	r.now = 1007
	keys := append(r.add(4, 0), r.add(4, cgIndexShards-1)...)
	if slot := r.slotOf(keys[0]); slot != 1008/cgTickSec {
		t.Fatalf("the session is in slot %d, want the one that began at second 1008", slot)
	}
	for r.now = 1008; r.now < 1007+timeout+bound; {
		r.now++
		for tick := uint64(0); tick < cgSweepHz; tick++ {
			r.st.sweepSessions(uint64(r.now)*cgSweepHz+tick, cgSweepHz)
		}
	}
	if left := r.live(keys); left != 0 {
		t.Errorf("%d of %d sessions filed by a clock reading of a second before are there %d s after their timeout: "+
			"they were filed behind the cursor", left, len(keys), bound)
	}
	r.atRest()
}

// The sweep keeps up with a steady load, in simulated time, driven eight times a second
// as the runner drives it: the positions that owe work and the age of the oldest stay
// small, sessions live for their timeout and a slot, and at the end every session that
// was created has expired.
func TestSweepKeepsUpWithCreation(t *testing.T) {
	if testing.Short() {
		t.Skip("millions of sessions")
	}
	for _, c := range []struct {
		perSec, timeout int
	}{
		{20000, 60},
		{200000, 10},
	} {
		t.Run(fmt.Sprintf("%d a second", c.perSec), func(t *testing.T) {
			if raceEnabled && c.perSec > 20000 {
				t.Skip("too many sessions for the race detector")
			}
			const start = 1000
			warm := c.timeout + 3*cgTickSec // steady from here on
			measure := 3 * cgTickSec
			steady := c.perSec * c.timeout
			r := newSweepRig(t, uint32(c.perSec*(c.timeout+2*cgTickSec)), start, NATTimeoutSet{UDP: uint32(c.timeout)})
			holds := watchSweepHolds(t)
			// What somebody who asks in the middle of a tick is told: between two
			// holds of a lock, every thousandth time.
			asked, askedOwing, askedLag := 0, 0, uint32(0)
			testHookSweepFree = func(uint32, uint32) {
				if asked++; asked%1000 != 0 {
					return
				}
				st := r.st.sweepStats(uint64(r.now)*cgSweepHz + cgSweepHz - 1)
				askedOwing = max(askedOwing, st.Owing)
				if st.LagSec > askedLag {
					askedLag = st.LagSec
				}
			}
			t.Cleanup(func() { testHookSweepFree = nil })

			var peak, worstOwing int
			var worstAge uint32
			var owingSum [2]int // of the two halves of the measured time
			for sec := 0; sec < warm+measure; sec++ {
				r.now = start + 1 + uint32(sec)
				for tick := 0; tick < cgSweepHz; tick++ {
					r.add(c.perSec/cgSweepHz, -1)
					r.st.sweepSessions(uint64(r.now)*cgSweepHz+uint64(tick), cgSweepHz)
					if sec < warm {
						continue
					}
					positions, age := r.owing()
					worstOwing = max(worstOwing, positions)
					if age > worstAge {
						worstAge = age
					}
					owingSum[(sec-warm)*2/measure] += positions
					peak = max(peak, r.st.Active())
				}
			}
			created, expired, full, noPort := r.h.Counters()
			t.Logf("%d sessions a second, timeout %d s: at most %d live (%d would be the timeout alone), "+
				"at most %d positions owing work after a tick, the oldest %d s; %d created, %d expired, "+
				"%d sessions looked at in %d holds, at most %d under one",
				c.perSec, c.timeout, peak, steady, worstOwing, worstAge, created, expired,
				holds.examined, holds.holds, holds.worst)
			// In the middle of a tick a position or two may have work left, at the higher
			// rate. That is no lag, and `show nat` goes by the lag.
			t.Logf("asked in the middle of a tick: at most %d positions with work left, a lag of at most %d s", askedOwing, askedLag)
			if askedLag != 0 {
				t.Errorf("a sweep that keeps up reported a lag of %d s in the middle of a tick", askedLag)
			}
			if full != 0 || noPort != 0 {
				t.Fatalf("the fixture ran out of room: %d sessions refused for the table, %d for ports", full, noPort)
			}
			// A session ends within a slot after its timeout, and the last shards of a
			// slot are visited in the second after it.
			if most := c.perSec * (c.timeout + cgTickSec + 1); peak > most || peak < steady {
				t.Errorf("at most %d sessions were live, want between %d and %d", peak, steady, most)
			}
			// What a tick's own positions leave over is done in the same tick.
			if worstOwing > 2*cgSweepPerTick || worstAge > 2*cgTickSec {
				t.Errorf("%d positions owed work after a tick, the oldest for %d s: want at most %d and %d s",
					worstOwing, worstAge, 2*cgSweepPerTick, 2*cgTickSec)
			}
			if owingSum[1] > owingSum[0]+cgSweepPerTick*cgSweepHz {
				t.Errorf("the positions that owe work grow: %d in the first half of the measured time, %d in the second",
					owingSum[0], owingSum[1])
			}
			if holds.worst > cgSweepChunk {
				t.Errorf("one hold of a shard's lock looked at %d sessions, want at most %d", holds.worst, cgSweepChunk)
			}

			testHookSweepFree = nil
			// The load stops, and everything drains.
			for sec := 0; sec < c.timeout+3*cgTickSec; sec++ {
				r.now++
				for tick := 0; tick < cgSweepHz; tick++ {
					r.st.sweepSessions(uint64(r.now)*cgSweepHz+uint64(tick), cgSweepHz)
				}
			}
			created, expired, _, _ = r.h.Counters()
			if n := r.st.Active(); n != 0 || created != expired {
				t.Errorf("%d s after the load stopped %d sessions are there; %d created and %d expired",
					c.timeout+3*cgTickSec, n, created, expired)
			}
			if positions, _ := r.owing(); positions != 0 {
				t.Errorf("%d positions still owe work", positions)
			}
			r.atRest()
		})
	}
}

// What the schedule does when the clock is set back: it waits until the clock is back
// where the cursor is, and visits nothing meanwhile. A session that is made in that time
// is filed where the cursor is, not where the clock says, which is behind the cursor. So
// it is looked at when the schedule goes on, and not a turn of the wheel later. A clock
// that cannot go back would end the wait as well.
func TestClockSetBackStopsTheScheduleUntilItCatchesUp(t *testing.T) {
	const timeout = 30
	r := newSweepRig(t, 1<<16, 100, NATTimeoutSet{UDP: timeout})
	at100 := r.st.sched.cursor.Load()
	if want := uint64(100 * cgIndexShards / cgTickSec); at100 != want {
		t.Fatalf("at second 100 the cursor is at %d, want %d", at100, want)
	}
	before := r.add(64, -1) // due at 130

	// Back to second 50.
	r.now = 50
	during := r.add(512, -1) // due at 80, by a clock that the cursor is 50 s ahead of
	for ; r.now <= 100; r.now++ {
		r.h.SweepSessionsAt(r.now)
		if got := r.st.sched.cursor.Load(); got != at100 {
			t.Fatalf("at second %d after the step back the cursor moved from %d to %d", r.now, at100, got)
		}
	}
	// No session ends at its timeout while the schedule waits: that is the limit.
	if got := r.live(during); got != len(during) {
		t.Errorf("%d of %d sessions made after the step back are there at second 100", got, len(during))
	}
	// The schedule goes on, and comes to them within two slots.
	for ; r.now <= 100+2*cgTickSec; r.now++ {
		r.h.SweepSessionsAt(r.now)
	}
	if got := r.st.sched.cursor.Load(); got <= at100 {
		t.Errorf("the cursor did not go on once the clock was past where it had been: %d", got)
	}
	if got := r.live(during); got != 0 {
		t.Errorf("%d of %d sessions made after the step back are there at second %d, %d s after their timeout: "+
			"they were filed behind the cursor", got, len(during), r.now, r.now-80)
	}
	for ; r.now <= 130+cgTickSec; r.now++ {
		r.h.SweepSessionsAt(r.now)
	}
	if got := r.live(before); got != 0 {
		t.Errorf("%d of the sessions made before the step are left at second %d", got, r.now)
	}
	if n := r.st.Active(); n != 0 {
		t.Errorf("%d sessions are left", n)
	}
	r.atRest()
}

// What the store says about its sweep: how many sessions it has looked at, how many
// positions owe work, and how late it is.
func TestSweepStatsShowTheLag(t *testing.T) {
	const idle, used, shard, timeout = 200, 2 * cgSweepChunk, 9, 60
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: timeout})
	at := func(sec uint32) NATSweepStats { return r.st.sweepStats(cgLastTick(sec)) }
	if got := at(1000); got != (NATSweepStats{Passes: got.Passes}) {
		t.Fatalf("a sweep that is on time, with nothing to do: %+v", got)
	}
	// The sweep does not run for 20 s.
	if got := at(1020); got.LagSec != 20 || got.Owing != 0 {
		t.Errorf("20 s without a sweep: %+v, want a lag of 20 s", got)
	}
	for r.now < 1020 {
		r.now++
		r.h.SweepSessionsAt(r.now)
	}
	if got := at(1020); got.LagSec != 0 {
		t.Errorf("after the sweep caught up: %+v, want no lag", got)
	}

	// A position that a visit did not finish: live sessions at the head, idle ones behind.
	old := r.add(idle, shard)
	fresh := r.add(used, shard)
	slot := r.slotOf(old[0]) // seconds 1080 to 1087
	r.now = 1020 + timeout - 1
	for _, k := range fresh {
		r.use(k)
	}
	r.now = 1020 + timeout
	if e, _, more := r.st.sweepPosition(shard, slot, r.now, cgSweepChunk); e != cgSweepChunk || !more {
		t.Fatalf("the short visit looked at %d sessions, more: %v", e, more)
	}
	// Its visits were to end with second 1088. At 1100 it is 11 s late; the schedule
	// itself is 80 s behind, since nothing swept from 1020 on.
	if got := at(1100); got.Examined != cgSweepChunk || got.Owing != 1 || got.LagSec != 80 {
		t.Errorf("one position owes work and the schedule is 80 s behind: %+v", got)
	}
	// The schedule catches up without the pass for positions that owe work.
	for sec := uint32(1021); sec <= 1100; sec++ {
		r.st.sched.claim(cgLastTick(sec), 1<<20)
	}
	if got := at(1100); got.Owing != 1 || got.LagSec != 11 {
		t.Errorf("one position owes work since second 1089: %+v, want a lag of 11 s", got)
	}
	r.st.sweepPending(1100, cgPendingBudget)
	if got := at(1100); got.Owing != 0 || got.LagSec != 0 || got.Examined != idle+used {
		t.Errorf("after the sweep went on with it: %+v, want nothing owing and %d looked at", got, idle+used)
	}
	if got := r.h.Stats().Sweep.Examined; got != idle+used {
		t.Errorf("the summary says %d sessions looked at, want %d", got, idle+used)
	}
}

// The numbers after the clock was set back. A position that owes work and lies ahead of
// the clock is not late: it was taken for one of the wheel's last turn, and a step back of
// three seconds read as a lag of 8182 s. And the wait itself shows: the schedule visits nothing until
// the clock is back where the cursor is, which read as no lag at all.
func TestSweepStatsAfterTheClockWasSetBack(t *testing.T) {
	const timeout, shard = 30, 9
	r := newSweepRig(t, 1<<16, 130, NATTimeoutSet{UDP: timeout})
	at := func(sec uint32) NATSweepStats { return r.st.sweepStats(cgLastTick(sec)) }
	r.markOwing(shard, 16) // the slot of second 130
	if got := at(130); got.Owing != 1 || got.LagSec != 0 || got.WaitSec != 0 {
		t.Fatalf("at second 130, a position of the clock's slot owes work: %+v, want no lag and no wait", got)
	}
	// Back to 127: the clock is 3 s behind the cursor, and the position is ahead of it.
	if got := at(127); got.Owing != 1 || got.WaitSec != 3 || got.LagSec != 3 {
		t.Errorf("the clock set back by 3 s: %+v, want a wait of 3 s and a lag of 3 s", got)
	}
	// Back by much more than a turn of the wheel would hide.
	if got := at(10); got.WaitSec != 120 || got.LagSec != 120 {
		t.Errorf("the clock set back by 120 s: %+v, want a wait of 120 s and a lag of 120 s", got)
	}
	// A part of a second is a wait too, and counts as a whole one.
	if got := r.st.sweepStats(cgLastTick(130) - 3); got.WaitSec != 1 || got.LagSec != 1 {
		t.Errorf("the clock three ticks behind the cursor: %+v, want a wait of 1 s", got)
	}
	// The clock has caught up, the position is done.
	r.st.sweepPending(130, cgPendingBudget)
	if got := at(131); got.Owing != 0 || got.WaitSec != 0 || got.LagSec != 1 {
		t.Errorf("the clock is past the cursor again by a second: %+v, want no wait and a lag of 1 s", got)
	}
	// A position that is late and one that is ahead of the clock: the late one counts.
	r.markOwing(shard, 3)  // seconds 24 to 31
	r.markOwing(shard, 16) // ahead of second 125
	if got := at(125); got.Owing != 2 || got.WaitSec != 5 || got.LagSec != 125-33 {
		t.Errorf("one position late since second 33 and one ahead of the clock, at second 125: %+v, want a lag of %d s", got, 125-33)
	}
}

// The lag of positions that owe work is that of the oldest, also when the wheel has turned
// and the oldest has the higher number.
func TestSweepLagIsOfTheOldestPositionAcrossTheWheelsEnd(t *testing.T) {
	r := newSweepRig(t, 1<<16, 8300, NATTimeoutSet{UDP: 30})
	r.markOwing(9, 5)    // seconds 8232 to 8239 of this turn: due by 8241
	r.markOwing(9, 1020) // seconds 8160 to 8167: due by 8169
	if got := r.st.sweepStats(cgLastTick(8300)); got.Owing != 2 || got.LagSec != 8300-8169 {
		t.Errorf("positions late since seconds 8169 and 8241, at second 8300: %+v, want a lag of %d s", got, 8300-8169)
	}
}

// A visit of a position that owes work looks at a visit's worth and then the next shard
// has its turn, however much the pass may still do.
func TestPassGivesOnePositionAVisitsWorthAtATime(t *testing.T) {
	const deep = 3 * cgCPSweepSessionBudget
	r := newSweepRig(t, 1<<20, 1000, NATTimeoutSet{UDP: 30})
	low := r.add(deep, 0)
	high := r.add(1, 200)
	r.markOwing(0, r.slotOf(low[0]))
	r.markOwing(200, r.slotOf(high[0]))
	r.now = 1040
	// How many sessions of shard 0 the pass has looked at when it first comes to shard 200.
	seen, first := 0, -1
	testHookSweepHold = func(shard, _ uint32, examined int, _ bool) {
		if shard == 0 {
			seen += examined
		} else if shard == 200 && first < 0 {
			first = seen
		}
	}
	t.Cleanup(func() { testHookSweepHold = nil })
	r.st.sweepPending(r.now, cgPendingBudget)
	if first != cgCPSweepSessionBudget {
		t.Errorf("the pass had looked at %d sessions of shard 0 when it came to shard 200, want one visit's worth, %d", first, cgCPSweepSessionBudget)
	}
	if r.st.Active() != 0 {
		t.Errorf("%d sessions are left", r.st.Active())
	}
	testHookSweepHold = nil
	r.atRest()
}

// The wait is from the clock as it is to the time the cursor stands for, rounded up once,
// also when the clock is set back to before the store was made: a session's time is the
// store's beginning then, the wait is not. Worked out from the clamped clock, a step of
// 2.65 s on a store of 1.75 s read as no wait at all.
func TestWaitForAClockThatWasSetBackIsExact(t *testing.T) {
	const tick = int64(time.Second / cgSweepHz)
	st := newTestStore(t, 1<<12)
	st.epoch = 1_000_000 * int64(time.Second) // a fixed beginning
	for _, c := range []struct {
		name   string
		swept  uint64 // the last tick the sweep did
		nowNs  int64  // the clock after that, from the store's beginning
		want   uint32
		behind uint32 // the lag the schedule has by itself
	}{
		{"the clock where the sweep left it", 80, 80 * tick, 0, 0},
		{"a moment later", 80, 80*tick + 5, 0, 0},
		{"a nanosecond short", 80, 80*tick - 1, 1, 0},
		{"a second short", 80, 72 * tick, 1, 0},
		{"a second and a nanosecond", 80, 72*tick - 1, 2, 0},
		{"2.65 s back on a store of 1.75 s: before its beginning", 14, -900 * int64(time.Millisecond), 3, 0},
		{"3599.1 s back on a store of 10 s", 80, -35891 * int64(time.Second) / 10, 3600, 0},
		{"an hour back to the store's beginning exactly", 8 * 3600, 0, 3600, 0},
		{"the clock ahead by 20 s: no wait, a lag", 80, (80 + 160) * tick, 0, 20},
	} {
		// The cursor of a sweep that did that tick and was on time.
		cursor := (c.swept - cgSweepTrail) * cgSweepPerTick
		st.sched.cursor.Store(cursor)
		got := st.sweepStatsAt(st.epoch+c.nowNs, cursor)
		lag := c.behind
		if c.want > lag {
			lag = c.want
		}
		if got.WaitSec != c.want || got.LagSec != lag {
			t.Errorf("%s: a wait of %d s and a lag of %d s, want %d and %d", c.name, got.WaitSec, got.LagSec, c.want, lag)
		}
	}
}

// A store that was just made is not waiting for the clock. Its cursor has not moved and
// stands for the store's beginning, not for the ticks the schedule trails by, which the
// clock has yet to go through: for its first 875 ms a new store said that it waited a
// second for a clock that was set back, after every commit that makes a store. A clock
// before the store's beginning is still a wait, the whole of it.
func TestNewStoreDoesNotWaitForTheClock(t *testing.T) {
	st := newTestStore(t, 1<<12)
	st.epoch = 1_000_000 * int64(time.Second)
	ms := int64(time.Millisecond)
	for _, c := range []struct {
		nowNs int64 // from the store's beginning
		want  uint32
	}{{0, 0}, {100 * ms, 0}, {500 * ms, 0}, {874 * ms, 0}, {875 * ms, 0}, {3000 * ms, 0},
		{-1, 1}, {-2500 * ms, 3}, {-3600 * 1000 * ms, 3600}} {
		if got := st.sweepStatsAt(st.epoch+c.nowNs, 0); got.WaitSec != c.want || (c.want > 0 && got.LagSec != c.want) {
			t.Errorf("a new store with the clock %d ms from its beginning: a wait of %d s and a lag of %d s, want a wait of %d",
				c.nowNs/ms, got.WaitSec, got.LagSec, c.want)
		}
	}
	if got := (&CGStoreHandle{st: newTestStore(t, 1<<12)}).Stats().Sweep; got.WaitSec != 0 || got.LagSec != 0 {
		t.Errorf("a store that was just made: %+v, want no wait and no lag", got)
	}
}
