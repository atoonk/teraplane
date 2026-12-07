package dataplane

// Wheel forensics for the drain investigation.
//
// The rig drained 2,086,602 sessions to 84,805 and then went flat: not decaying
// slowly, static to the sample, with blocks stranded almost 1:1 alongside. This
// file provides the instrument to say WHERE those sessions physically are,
// rather than reasoning about where they ought to be.

import (
	"fmt"
	"sort"
	"testing"
)

// wheelSnapshot is the state of the timer wheel at one instant.
type wheelSnapshot struct {
	cursor, cpCursor uint64
	cursorSlot       uint32 // slot the datapath cursor is currently on
	cpCursorSlot     uint32
	total            int         // sessions found on the wheel
	expired          int         // of those, past their deadline
	bySlotTotal      map[int]int // slot -> sessions
	bySlotExpired    map[int]int // slot -> expired sessions
	// distance is expired-session count keyed by how many slots AHEAD of the
	// control-plane cursor the session sits, modulo the wheel. A large count at
	// a large distance means the cursor has already passed it and will not
	// return for the rest of a revolution.
	distance map[int]int
}

// takeWheelSnapshot walks every shard and slot. Test-only and O(table); never
// called from anything that forwards.
func takeWheelSnapshot(st *cgStore, nowSec uint32) wheelSnapshot {
	s := wheelSnapshot{
		bySlotTotal:   map[int]int{},
		bySlotExpired: map[int]int{},
		distance:      map[int]int{},
	}
	s.cursor = st.sched.cursor.Load()
	s.cpCursor = st.sched.cpCursor.Load()
	s.cursorSlot = uint32(s.cursor % (cgIndexShards * cgWheelSlots) / cgIndexShards)
	s.cpCursorSlot = uint32(s.cpCursor % (cgIndexShards * cgWheelSlots) / cgIndexShards)

	for shard := 0; shard < cgIndexShards; shard++ {
		sh := &st.index.shards[shard]
		sh.mu.Lock()
		for slot := 0; slot < cgWheelSlots; slot++ {
			for idx := st.wheels[shard].slots[slot]; idx != cgNil; {
				se := st.sessions.at(idx)
				s.total++
				s.bySlotTotal[slot]++
				if se.state.Load() != 0 &&
					nowSec-se.lastSeen.Load() >= st.timeouts.forState(se.state.Load()) {
					s.expired++
					s.bySlotExpired[slot]++
					d := (slot - int(s.cpCursorSlot) + cgWheelSlots) % cgWheelSlots
					s.distance[d]++
				}
				idx = se.wheelNext
			}
		}
		sh.mu.Unlock()
	}
	return s
}

func (s wheelSnapshot) report(t *testing.T, label string) {
	t.Helper()
	t.Logf("%s: cursor slot %d, cp cursor slot %d, %d sessions on the wheel, %d expired",
		label, s.cursorSlot, s.cpCursorSlot, s.total, s.expired)
	if s.expired == 0 {
		return
	}
	// The distribution that matters: how far ahead of the cursor the expired
	// work sits. Everything near 0 is about to be swept; everything near
	// cgWheelSlots is behind the cursor and waits a full revolution.
	type kv struct{ d, n int }
	var ds []kv
	for d, n := range s.distance {
		ds = append(ds, kv{d, n})
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].n > ds[j].n })
	var lines []string
	for i, e := range ds {
		if i == 8 {
			break
		}
		lines = append(lines, fmt.Sprintf("+%d slots: %d", e.d, e.n))
	}
	t.Logf("  expired by distance ahead of the cp cursor (top): %v", lines)
	behind := 0
	for d, n := range s.distance {
		if d > cgWheelSlots/2 {
			behind += n // more than half a revolution ahead == just behind
		}
	}
	t.Logf("  expired sitting BEHIND the cursor (stranded for up to %ds): %d of %d",
		cgWheelSlots*cgTickSec, behind, s.expired)
}

// TestDrainStrandsSessionsBehindTheCursor reproduces the rig's drain failure
// deterministically, with the block and subscriber lifecycle the earlier
// simulation did not have.
//
// The rig: 2,086,602 sessions drained to 84,805 and went flat, with 83,032
// blocks stranded alongside — nearly one block per surviving session, so every
// straggler is also holding a subscriber that can never be reaped.
//
// The theory under test: a visit that hits its per-slot budget leaves the
// remainder where it is, the cursor moves on, and nothing returns to that slot
// for a full revolution — cgWheelSlots x cgTickSec = 8192 seconds. While traffic
// flows the shortfall is invisible because new sessions keep the counters
// moving; when it stops, the strandings are all that is left.
func TestDrainStrandsSessionsBehindTheCursor(t *testing.T) {
	const (
		timeout = 30
		perSec  = 20000
		build   = 200
	)
	addrs := make([]uint32, 0, 64)
	for i := 0; i < 64; i++ {
		addrs = append(addrs, uint32(0xC6330000+i))
	}
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: addrs}}, nil)
	st := newCGStore(1<<23, ps)
	h := &CGStoreHandle{st: st}
	// Blocks and subscribers on, as on the rig.
	h.SetPortBlocks(128, 30, 512, nil)
	st.limits.maxPorts.Store(512)
	st.SetTimeouts(NATTimeoutSet{UDP: timeout, ICMP: timeout,
		TCPEstablished: timeout, TCPTransitory: timeout, TCPClosed: timeout})

	sec := uint32(1)
	id := 0
	for ; sec <= build; sec++ {
		for i := 0; i < perSec; i++ {
			st.create(mkReq(protoUDP, uint32(0x64400000+id%60000), uint16(1024+id%40000),
				wanHost, uint16(1024+(id/40000)%40000), sec))
			id++
		}
		for i := 0; i < 2000; i++ { // the datapath, sweeping every frame
			st.sweepBudget(sec)
		}
		h.SweepSessionsAt(sec)
		h.SweepBlocksAt(sec)
	}
	built := h.Active()
	takeWheelSnapshot(st, sec).report(t, "at the moment traffic stops")

	// Traffic stops: no more creates, and no more datapath sweeps either,
	// because there are no frames. Only the control-plane tick runs.
	var flatAt, flatVal int
	prev, same := -1, 0
	for i := 0; i < 900; i++ {
		sec++
		h.SweepSessionsAt(sec)
		h.SweepBlocksAt(sec)
		n := h.Active()
		if n == prev {
			same++
			if same == 20 && flatAt == 0 {
				flatAt, flatVal = i, n
			}
		} else {
			same = 0
		}
		prev = n
		if i%100 == 0 {
			t.Logf("  idle t+%3ds: sessions %7d blocks %7d (sweep budget %d/call, watermark %d)",
				i, n, blocksHeld(st),
				int(st.subs.watermark())*4/int(max32(uint32(st.blocks.idleSecs.Load()), 1)),
				st.subs.watermark())
		}
		if n == 0 && blocksHeld(st) == 0 {
			break
		}
	}
	left := h.Active()
	t.Logf("built %d, after 900 idle seconds: %d live (%.1f%% residue), went flat at t+%ds with %d",
		built, left, 100*float64(left)/float64(built), flatAt, flatVal)
	takeWheelSnapshot(st, sec).report(t, "after the drain went flat")
	t.Logf("blocks still held: %d", blocksHeld(st))
	subDiag(t, st, sec)

	if left != 0 {
		t.Fatalf("%d of %d sessions never expired after 900 idle simulated seconds "+
			"with a %ds timeout", left, built, timeout)
	}
}

// subDiag reports why subscribers holding blocks are not being reclaimed. The
// release chain is: session expires -> mapping released -> subscriber's port
// count drops -> at zero ports and zero sessions the hold-down starts -> blocks
// released -> record reaped. A stall anywhere shows up here.
func subDiag(t *testing.T, st *cgStore, nowSec uint32) {
	t.Helper()
	var held, withSessions, withPorts, drainedNoStamp, drainedStamped, ready int
	idle := uint32(st.blocks.idleSecs.Load())
	for pos := uint32(0); pos < st.subs.watermark(); pos++ {
		sub := st.subs.at(pos)
		if sub == nil || sub.nblocks.Load() == 0 {
			continue
		}
		held++
		switch {
		case sub.sessions.Load() != 0:
			withSessions++
		case sub.ports.Load() != 0:
			withPorts++
		case sub.blkIdle.Load() == 0:
			drainedNoStamp++
		case nowSec-sub.blkIdle.Load() < idle:
			drainedStamped++
		default:
			ready++
		}
	}
	t.Logf("subscribers holding blocks: %d", held)
	t.Logf("  still have sessions:            %d", withSessions)
	t.Logf("  zero sessions but PORTS != 0:   %d   <- mapping/port accounting", withPorts)
	t.Logf("  drained, hold-down not stamped: %d", drainedNoStamp)
	t.Logf("  drained, hold-down running:     %d", drainedStamped)
	t.Logf("  drained, hold-down EXPIRED:     %d   <- the sweep should have taken these", ready)
	t.Logf("  slab: live %d, watermark %d", st.subs.live(), st.subs.watermark())
}

// TestBurstStrandsTheRemainderInOneSlot is the class the rig's drain forensics
// named, reduced to simulated time.
//
// Every one of 400 sampled survivors was UDP, idle for 330-389 seconds against a
// 30-second timeout, with its packet counter and lastSeen both static and the
// NIC receiving 30 packets in 8 seconds. Expired, untouched, unreclaimed. Their
// idle ages placed their last packet in the PILOT — an unpaced 96 Mpps burst
// that cycles the generator's whole 1,048,576-tuple set in about 11
// milliseconds, so a million sessions take near-identical deadlines and land in
// ONE wheel slot, spread over cgIndexShards shards: ~4,096 per (shard, slot),
// which is exactly the control-plane per-slot budget.
//
// The earlier reproduction ran a steady 20,000/s and never put more than the
// budget in one position, which is why it drained cleanly and made the strand
// hypothesis look dead. It was not wrong; it was too gentle to trigger.
//
// This one synchronises the deadlines deliberately.
func TestBurstStrandsTheRemainderInOneSlot(t *testing.T) {
	const (
		timeout = 30
		// Several times the control-plane budget in a single position. Sessions
		// created in the same second share a deadline, so they share a slot.
		perPosition = cgCPSweepSessionBudget * 4
		burst       = perPosition * cgIndexShards
	)
	st := newTestStore(t, 1<<24)
	st.SetTimeouts(NATTimeoutSet{UDP: timeout, ICMP: timeout,
		TCPEstablished: timeout, TCPTransitory: timeout, TCPClosed: timeout})
	h := &CGStoreHandle{st: st}

	// One synchronised burst: every session created in the same store-second,
	// so every deadline lands in the same slot.
	id := 0
	for i := 0; i < burst; i++ {
		st.create(mkReq(protoUDP, uint32(0x64400000+id%60000), uint16(1024+id%40000),
			wanHost, uint16(1024+(id/40000)%40000), 1))
		id++
	}
	built := h.Active()
	t.Logf("burst: %d sessions created in one second (~%d per shard/slot, budget %d)",
		built, built/cgIndexShards, cgCPSweepSessionBudget)

	// Quiesce: no more creates, no datapath sweeps, only the control-plane tick.
	// Run far longer than the documented bound (timeout + sweep phase) but far
	// SHORTER than a wheel revolution, so anything left is provably waiting on
	// the revolution rather than merely being slow.
	// The BOUND is the point, not eventual success. Backlog draining does
	// cgBacklogPositions x cgCPSweepSessionBudget entries per tick, so a burst of
	// N clears in about N/(positions x budget) seconds after the timeout — and
	// crucially that expression contains no wheel revolution.
	// timeout + backlog drain + the scheduled sweep's own phase, with real slack
	// so the assertion is about the PROPERTY rather than about hitting a number
	// exactly. The property is that reclaim scales with outstanding work: the
	// expression has no wheel revolution in it, and the second assertion below
	// pins that directly.
	wantBound := timeout + built/(cgBacklogPositions*cgCPSweepSessionBudget) + 90
	const idleFor = 600
	drainedAt := -1
	for sec := uint32(2); sec <= idleFor; sec++ {
		h.SweepSessionsAt(sec)
		if drainedAt < 0 && h.Active() == 0 {
			drainedAt = int(sec)
		}
	}
	left := h.Active()
	t.Logf("drained at t+%ds; bound for this burst is %ds (a wheel revolution is %ds)",
		drainedAt, wantBound, cgWheelSlots*cgTickSec)
	if drainedAt < 0 || drainedAt > wantBound {
		t.Errorf("took %ds to reclaim %d expired sessions; the bound is %ds. "+
			"Reclaim must scale with outstanding work, not with cursor position",
			drainedAt, built, wantBound)
	}
	// The invariant that actually matters, stated independently of any tuning:
	// reclaim must not be on the order of a wheel revolution.
	if drainedAt < 0 || drainedAt > cgWheelSlots*cgTickSec/10 {
		t.Errorf("reclaim took %ds, within an order of magnitude of a full wheel "+
			"revolution (%ds) — that is the failure mode, whatever the budgets",
			drainedAt, cgWheelSlots*cgTickSec)
	}
	snap := takeWheelSnapshot(st, uint32(idleFor))
	t.Logf("after %ds idle with a %ds timeout: %d of %d still live (%.1f%%)",
		idleFor, timeout, left, built, 100*float64(left)/float64(built))
	snap.report(t, "at the end of the drain")

	if left != 0 {
		t.Fatalf("%d of %d sessions survived %ds of quiescence with a %ds timeout. "+
			"A budget-limited visit left them where they were, the cursor moved "+
			"on, and nothing returns to that position for a full revolution "+
			"(cgWheelSlots x cgTickSec = %ds). Expiry must not depend on the "+
			"revolution: unprocessed expired entries have to stay scheduled.",
			left, built, idleFor, timeout, cgWheelSlots*cgTickSec)
	}
}
