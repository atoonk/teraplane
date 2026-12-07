package dataplane

// The question this file exists to answer: does a box carrying real subscribers
// for weeks fill up, or does it reach a steady state?
//
// Every other test here runs for milliseconds and a few hundred subscribers,
// which is the regime where nothing has had time to accumulate. These drive
// hundreds of thousands of subscribers through hours of SIMULATED time, which
// the store's clock makes possible: nowSec is a parameter, so a whole day of
// churn costs a few seconds of CPU and is deterministic rather than flaky.

import (
	"testing"
)

// soakRig builds a store wide enough for a real subscriber population.
func soakRig(t testing.TB, blockSize, idle, maxPorts, nAddrs int) *cgStore {
	t.Helper()
	addrs := make([]uint32, 0, nAddrs)
	for i := 0; i < nAddrs; i++ {
		addrs = append(addrs, uint32(0xC6330000+i))
	}
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: addrs}}, nil)
	st := newCGStore(1<<20, ps)
	h := &CGStoreHandle{st: st}
	h.SetPortBlocks(blockSize, idle, maxPorts, nil)
	st.limits.maxPorts.Store(int32(maxPorts))
	return st
}

// seat drives one subscriber's first allocation exactly as the packet path
// would. Reports false when the pool refused it.
func seat(st *cgStore, in uint32, nowSec uint32) bool {
	_, sub, ok := st.subscriberAcquire(in, 0, nowSec)
	if !ok {
		return false
	}
	if !st.reservePort(sub, nowSec) {
		return false
	}
	if _, _, ok := st.allocPort(sub, sub.pairAddr.Load(), in, 0, true, nowSec); !ok {
		sub.ports.Add(-1)
		return false
	}
	if sub.pairAddr.Load() == 0 {
		sub.pairAddr.CompareAndSwap(0, sub.blkAddr.Load())
	}
	return true
}

// drain marks a subscriber as having finished, the way session reclaim does.
func drainSub(st *cgStore, in uint32) {
	idx, ok := st.subLookup(subKey(in, 0))
	if !ok {
		return
	}
	sub := st.subs.at(idx)
	sub.ports.Store(0)
	sub.sessions.Store(0)
}

// TestBlockGridReachesSteadyStateUnderChurn is the headline soak.
//
// A subscriber population that arrives, works, and leaves, over and over, for
// hours of simulated time. Grid occupancy must PLATEAU near the working set
// rather than climb with uptime, because a grid that climbs is a box that stops
// seating subscribers some number of days after it was installed, with the
// reported pool utilization near zero the whole time.
func TestBlockGridReachesSteadyStateUnderChurn(t *testing.T) {
	const (
		blockSize = 128
		idle      = 120
		addrs     = 40   // 40 x 504 = 20,160 concurrent subscribers seatable
		working   = 6000 // the concurrent population
		hours     = 6
	)
	st := soakRig(t, blockSize, idle, 512, addrs)

	// Prime the working set.
	for i := 0; i < working; i++ {
		if !seat(st, uint32(0x64400000+i), 1) {
			t.Fatalf("could not seat the initial working set (stopped at %d)", i)
		}
	}

	var peakGrid, lastGrid int
	refused := 0
	// One "second" per iteration, with a sliding window of identities: each
	// second the oldest perSec subscribers leave and perSec new ones arrive, so
	// the CONCURRENT population is constant at `working` and only the identities
	// churn. That is the shape that accumulates state, because every departure
	// leaves a subscriber record and a block behind for the hold-down to clean
	// up. A leak shows as a grid that never comes back down.
	const perSec = 20
	id := func(n int) uint32 { return uint32(0x64400000 + n) }
	for sec := uint32(2); sec <= uint32(hours*3600); sec++ {
		high := int(sec) * perSec // one past the newest identity seated so far
		for i := 0; i < perSec; i++ {
			if old := high - working + i; old >= 0 {
				drainSub(st, id(old))
			}
		}
		for i := 0; i < perSec; i++ {
			if !seat(st, id(high+i), sec) {
				refused++
			}
		}
		st.sweepBlocks(sec)

		lastGrid = gridSlotsUsed(st)
		if lastGrid > peakGrid {
			peakGrid = lastGrid
		}
	}

	capacity := addrs * cgBlockSlots
	t.Logf("after %dh simulated: grid %d/%d slots (peak %d), %d refusals, "+
		"%d subscriber slots in the slab", hours, lastGrid, capacity, peakGrid,
		refused, st.subs.watermark())

	if refused != 0 {
		t.Errorf("%d subscribers refused; the pool is sized for %d concurrent and "+
			"the working set is %d, so a refusal means state accumulated",
			refused, capacity/(blockSize/cgBlockGrain), working)
	}
	// The plateau. The legitimate live set is the working population plus
	// everyone still inside their hold-down (idle x perSec of them), so the bound
	// is that, with 50% slack for the phase of the walk. Anything above it means
	// the grid is tracking uptime rather than load.
	slots := blockSize / cgBlockGrain
	const perSecArrivals = 20
	bound := (working + idle*perSecArrivals) * slots * 3 / 2
	if peakGrid > bound {
		t.Errorf("grid peaked at %d slots for a working set of %d subscribers "+
			"(%d slots' worth, %d allowing for the hold-down). It is climbing "+
			"with uptime, not plateauing",
			peakGrid, working, working*slots, bound)
	}
	if lastGrid > bound {
		t.Errorf("grid ended at %d slots, above the %d plateau bound", lastGrid, bound)
	}
}

// TestGridRecoversFullyWhenEveryoneLeaves: after the whole population goes away
// and the hold-down passes, the grid must return to exactly zero.
//
// Anything left behind is a permanent loss of capacity, and it compounds: a box
// that leaks one slot per churn cycle is a box that stops working in a month,
// with nothing in `show nat` counting down to it.
func TestGridRecoversFullyWhenEveryoneLeaves(t *testing.T) {
	const (
		idle  = 60
		subs  = 5000
		addrs = 40
	)
	st := soakRig(t, 128, idle, 512, addrs)

	// Three full cycles of arrive-work-leave, so a per-cycle leak compounds
	// visibly rather than hiding in the noise of one.
	for cycle := 0; cycle < 3; cycle++ {
		base := uint32(0x64400000 + cycle*subs*2)
		start := uint32(1 + cycle*idle*4)
		for i := 0; i < subs; i++ {
			if !seat(st, base+uint32(i), start) {
				t.Fatalf("cycle %d: refused at subscriber %d", cycle, i)
			}
		}
		if g := gridSlotsUsed(st); g == 0 {
			t.Fatalf("cycle %d: nothing was allocated", cycle)
		}
		for i := 0; i < subs; i++ {
			drainSub(st, base+uint32(i))
		}
		// Run the walk for one and a half hold-downs, the design bound.
		for sec := start; sec <= start+uint32(idle*3/2); sec++ {
			st.sweepBlocks(sec)
		}
		if g := gridSlotsUsed(st); g != 0 {
			t.Fatalf("cycle %d: %d grid slots survived a full drain and hold-down; "+
				"that capacity is gone for the life of the process", cycle, g)
		}
		if b := blocksHeld(st); b != 0 {
			t.Fatalf("cycle %d: %d blocks still held after full reclaim", cycle, b)
		}
	}
}

// TestSubscriberSlabDoesNotGrowWithoutBound: the subscriber slab's watermark
// must track the working set, not the total number of subscribers ever seen.
//
// It matters twice over: the record itself is 76 bytes, and BOTH control-plane
// walks (the hold-down sweep and the interim re-log) are sized by the watermark,
// so a slab that only ever grows makes every pass more expensive forever.
func TestSubscriberSlabDoesNotGrowWithoutBound(t *testing.T) {
	const (
		idle    = 60
		working = 2000
		rounds  = 8
	)
	st := soakRig(t, 128, idle, 512, 40)

	var first, last uint32
	for round := 0; round < rounds; round++ {
		base := uint32(0x64400000 + round*working*2)
		start := uint32(1 + round*idle*3)
		for i := 0; i < working; i++ {
			if !seat(st, base+uint32(i), start) {
				t.Fatalf("round %d: refused at %d", round, i)
			}
		}
		for i := 0; i < working; i++ {
			drainSub(st, base+uint32(i))
		}
		for sec := start; sec <= start+uint32(idle*2); sec++ {
			st.sweepBlocks(sec)
		}
		if round == 0 {
			first = st.subs.watermark()
		}
		last = st.subs.watermark()
	}
	t.Logf("watermark after round 1: %d, after round %d: %d (working set %d)",
		first, rounds, last, working)

	// Freed slots are reused, so the watermark should stay near one working set
	// rather than approaching rounds x working.
	if last > first*2 {
		t.Errorf("the subscriber slab grew from %d to %d slots across %d rounds of "+
			"the same %d-subscriber working set: records are not being reused, so "+
			"both control-plane walks get slower for the life of the process",
			first, last, rounds, working)
	}
}

// TestGridFillsWhenTheSweepIsStarved is the negative control for the soak above.
//
// Identical churn, with the hold-down walk never running. The grid must fill and
// the pool must start refusing, which is what the old packet-path pacing
// produced on a box below roughly 16 vectors a second: the sweep advanced too
// slowly to keep up, and the box quietly stopped seating subscribers.
//
// Without this, a steady-state assertion that passes proves nothing, because a
// test where nothing accumulates passes whether or not reclaim works.
func TestGridFillsWhenTheSweepIsStarved(t *testing.T) {
	const (
		addrs   = 40
		working = 6000
		perSec  = 20
	)
	st := soakRig(t, 128, 120, 512, addrs)
	id := func(n int) uint32 { return uint32(0x64400000 + n) }

	refused := 0
	for sec := uint32(1); sec <= 3600 && refused == 0; sec++ {
		high := int(sec) * perSec
		for i := 0; i < perSec; i++ {
			if old := high - working + i; old >= 0 {
				drainSub(st, id(old))
			}
		}
		for i := 0; i < perSec; i++ {
			if !seat(st, id(high+i), sec) {
				refused++
			}
		}
		// No st.sweepBlocks: nothing reclaims.
	}
	if refused == 0 {
		t.Fatal("an hour of churn with no reclaim at all did not exhaust a pool " +
			"sized for 20,160 concurrent subscribers; the soak's steady-state " +
			"assertion is therefore not testing anything")
	}
	if g := gridSlotsUsed(st); g < addrs*cgBlockSlots*9/10 {
		t.Errorf("the grid only reached %d of %d slots", g, addrs*cgBlockSlots)
	}
	if st.gridFull.Load() == 0 {
		t.Error("the refusals were not counted as block-grid-full")
	}
}

// TestSessionsExpireOnTheirTimeoutNotTheirShard is the timer wheel's core
// promise, and it did not hold.
//
// sweepSlots decoded its cursor as shard-major: shard = pos/cgWheelSlots. That
// walks one shard's entire 1024-slot wheel before touching the next, so any
// given position is revisited once per cgWheelSlots*cgTickSec = 8192 seconds and
// a session's expiry latency is decided by which shard it hashed into rather
// than by its configured timeout. A 300-second UDP session in a high-numbered
// shard could hold its port, and its subscriber's block, for over two hours.
//
// Slot-major is what makes it a wheel: the cursor advances
// cgIndexShards/cgTickSec positions a second, so pos/cgIndexShards steps one
// slot per cgTickSec, and the slot being visited is always the one holding the
// deadlines that have just come due, across every shard at once.
//
// Sessions are spread over many shards deliberately: with shard-major decoding
// the ones landing late in the order are the ones that fail.
func TestSessionsExpireOnTheirTimeoutNotTheirShard(t *testing.T) {
	const timeout = 30
	st := newTestStore(t, 1<<16)
	st.SetTimeouts(NATTimeoutSet{
		UDP: timeout, ICMP: timeout,
		TCPEstablished: timeout, TCPTransitory: timeout, TCPClosed: timeout,
	})
	h := &CGStoreHandle{st: st}

	const n = 400
	for i := 0; i < n; i++ {
		se, _ := st.create(mkReq(protoUDP, uint32(0x64400000+i), 5000, wanHost, 53, 1))
		if se == nil {
			t.Fatalf("could not create session %d", i)
		}
	}
	if got := h.Active(); got != n {
		t.Fatalf("setup: %d sessions, want %d", got, n)
	}

	// Sweep for four timeouts' worth of simulated time. Every session is long
	// past due; anything left is waiting on the cursor, not on its timer.
	for sec := uint32(1); sec <= timeout*4; sec++ {
		h.SweepSessionsAt(sec)
	}
	if left := h.Active(); left != 0 {
		t.Fatalf("%d of %d sessions survived %ds with a %ds timeout: expiry is "+
			"paced by the sweep cursor's shard order, not by the configured "+
			"timeout, so a port can be held for up to %ds",
			left, n, timeout*4, timeout, cgWheelSlots*cgTickSec)
	}
}

// TestSessionExpiryDoesNotDependOnPacketRate: with the sweep on the control
// plane, a table that stops receiving traffic still drains.
//
// wheelSched.claim demands cgIndexShards/cgTickSec = 32 slot visits a second and
// one datapath call supplies at most cgSweepSlotBudget = 2, so below roughly 16
// vectors a second the packet path cannot satisfy the clock however hard it
// tries. A quiet box stopped expiring sessions, so ports were never returned, so
// subscribers never looked drained, so the port-block hold-down had nothing it
// was allowed to release however promptly it ran.
func TestSessionExpiryDoesNotDependOnPacketRate(t *testing.T) {
	const timeout = 30
	st := newTestStore(t, 1<<16)
	st.SetTimeouts(NATTimeoutSet{UDP: timeout, ICMP: timeout,
		TCPEstablished: timeout, TCPTransitory: timeout, TCPClosed: timeout})
	h := &CGStoreHandle{st: st}
	for i := 0; i < 50; i++ {
		st.create(mkReq(protoUDP, uint32(0x64400000+i), 5000, wanHost, 53, 1))
	}
	before := h.Active()
	if before == 0 {
		t.Fatal("setup: no sessions")
	}

	// Not one packet is injected below: only the control-plane tick runs.
	for sec := uint32(1); sec <= timeout*4; sec++ {
		h.SweepSessionsAt(sec)
	}
	if h.Active() != 0 {
		t.Fatalf("%d of %d sessions still live after %d control-plane ticks and "+
			"no traffic at all", h.Active(), before, timeout*4)
	}
	// And the ports went back with them.
	for _, p := range st.ports.used() {
		if p.Used != 0 {
			t.Fatalf("%d ports still in use after every session expired", p.Used)
		}
	}
}

// TestSessionExpiryKeepsUpWithCreation is the finding the one-hour soak's dry
// run produced, reduced to simulated time.
//
// On the rig: 28,193 sessions created per second, 155 expired per second, the
// table climbing from 1.8M to 6.7M in four minutes with no sign of a plateau,
// and 848,638 of 1,032,192 grid slots consumed because no subscriber ever
// drained. A box at that rate fills its session table and stops serving anyone.
//
// The ceiling is structural rather than incidental. wheelSched.claim grants
// cgIndexShards/cgTickSec = 32 slot visits a second box-wide, and sweepSlot
// reclaims at most cgSweepSessionBudget sessions per visit, so expiry cannot
// exceed 32 x 128 = 4,096 sessions a second however many cores are running or
// however far behind it falls. The constant's comment calls it "generous by
// three orders of magnitude", which is true of the SLOT budget and false of the
// session budget it sits next to.
//
// The second half is worse: whatever a visit does not reach stays in its slot,
// and the cursor only returns after a full revolution — cgWheelSlots x
// cgTickSec = 8192 seconds. One over-budget slot therefore defers its remainder
// by 2.3 hours.
func TestSessionExpiryKeepsUpWithCreation(t *testing.T) {
	const (
		timeout  = 30
		perSec   = 20000 // well inside what the rig produced
		duration = 240
	)
	st := newTestStore(t, 1<<23)
	st.SetTimeouts(NATTimeoutSet{UDP: timeout, ICMP: timeout,
		TCPEstablished: timeout, TCPTransitory: timeout, TCPClosed: timeout})
	h := &CGStoreHandle{st: st}

	var peak, final int
	id := 0
	for sec := uint32(1); sec <= duration; sec++ {
		for i := 0; i < perSec; i++ {
			// A fresh 5-tuple every time: this is churn, not refresh.
			st.create(mkReq(protoUDP, uint32(0x64400000+id%60000), uint16(1024+id%40000),
				wanHost, uint16(1024+(id/40000)%40000), sec))
			id++
		}
		// The datapath sweeps too, constantly: sweepBudget runs once per frame
		// on every worker. It shares wheelSched with the control plane, so at
		// any real packet rate it consumes the visits the clock owes long before
		// the one-second tick arrives — and it consumes them with the SMALL
		// per-slot budget. A control-plane budget that can only be spent when
		// the datapath is idle is not a fix for a box under load.
		for i := 0; i < 2000; i++ {
			st.sweepBudget(sec)
		}
		h.SweepSessionsAt(sec)
		if n := h.Active(); n > peak {
			peak = n
		}
	}
	final = h.Active()

	// Steady state is creation rate x timeout, plus slack for the sweep's own
	// phase. Anything far above that is a table growing without bound.
	want := perSec * timeout
	bound := want * 2
	t.Logf("after %ds at %d/s with a %ds timeout: %d active (peak %d), steady state should be ~%d",
		duration, perSec, timeout, final, peak, want)
	if final > bound {
		t.Fatalf("%d sessions still live after %ds at %d/s with a %ds timeout. "+
			"Steady state is ~%d; the table is growing without bound because "+
			"expiry is capped at cgIndexShards/cgTickSec x cgSweepSessionBudget "+
			"= %d sessions/s box-wide, whatever the load",
			final, duration, perSec, timeout, want,
			(cgIndexShards/cgTickSec)*cgSweepSessionBudget)
	}
}

// TestTableDrainsToZeroAfterTrafficStops is the end-of-soak invariant, and the
// rig says it does not hold.
//
// After traffic stopped, the real run drained 2,086,602 sessions down to 84,805
// and then stopped dead — flat to the sample, for the rest of a ten-minute
// window. A residue that never expires is a table that never empties, and it is
// the difference between "reclaim is slow" and "reclaim does not finish".
func TestTableDrainsToZeroAfterTrafficStops(t *testing.T) {
	const (
		timeout = 30
		perSec  = 20000
		build   = 120
	)
	st := newTestStore(t, 1<<23)
	st.SetTimeouts(NATTimeoutSet{UDP: timeout, ICMP: timeout,
		TCPEstablished: timeout, TCPTransitory: timeout, TCPClosed: timeout})
	h := &CGStoreHandle{st: st}

	sec := uint32(1)
	id := 0
	for ; sec <= build; sec++ {
		for i := 0; i < perSec; i++ {
			st.create(mkReq(protoUDP, uint32(0x64400000+id%60000), uint16(1024+id%40000),
				wanHost, uint16(1024+(id/40000)%40000), sec))
			id++
		}
		for i := 0; i < 2000; i++ {
			st.sweepBudget(sec)
		}
		h.SweepSessionsAt(sec)
	}
	built := h.Active()
	if built == 0 {
		t.Fatal("setup: no sessions")
	}

	// Traffic stops. The datapath stops sweeping with it — no frames, no
	// sweepBudget — so only the control-plane tick runs, which is exactly the
	// drain phase on the rig.
	drained, at := false, 0
	for i := 0; i < 1200 && !drained; i++ {
		sec++
		h.SweepSessionsAt(sec)
		if h.Active() == 0 {
			drained, at = true, i
		}
	}
	t.Logf("built %d sessions, after traffic stopped: %d live, drained=%v at %ds",
		built, h.Active(), drained, at)
	if !drained {
		t.Fatalf("%d of %d sessions never expired after %d simulated seconds with "+
			"a %ds timeout. The table does not drain: whatever is left sits in "+
			"wheel positions the cursor has already passed, and the cursor only "+
			"returns after a full revolution (cgWheelSlots x cgTickSec = %ds)",
			h.Active(), built, 1200, timeout, cgWheelSlots*cgTickSec)
	}
}
