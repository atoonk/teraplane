package dataplane

// Does every port block come back after `clear nat sessions -all`?
//
// The pressure run's clear case ended with sessions, mappings and ports all at
// zero and FOUR grid slots still held, 180 seconds after the last packet. That
// shape is not a slow drain: a block whose subscriber holds no sessions and no
// ports is released one hold-down later, so a residue that survives eighteen
// hold-downs is either a reclamation miss or an accounting drift. The rig
// cannot tell those apart -- it can only see the aggregate -- so the question
// is settled here, where every subscriber, every block range and the grid
// bitmap itself can be read directly.
//
// Deterministic and single-threaded on purpose. TestCGNATRaceSoak already
// drives this surface concurrently under -race; what was missing is a test that
// FAILS THE SAME WAY EVERY TIME when a block is left behind, so the residue can
// be counted rather than caught.
//
// The invariant it adds beyond "blocks reach zero" is the one that would
// explain the rig's number without any block actually being stranded:
//
//	blkN (the counter `show nat` reports) == popcount(blkUsed) (the allocator)
//
// Those are two representations of one fact, updated together in allocBlock and
// freeBlock. If they ever disagree, one of two bad things is true: the box
// reports capacity it cannot allocate, or it allocates capacity it does not
// report. The first refuses subscribers with a grid that looks empty; the
// second is a slow leak that ends as permanent grid-full. Both were candidate
// explanations for what the rig saw, and neither is visible from outside.

import (
	"math/bits"
	"testing"
	"time"
)

// gridState reads the allocator's own view of one external address.
func gridState(st *cgStore, addr uint32) (blkN, popcount, portsUsed int, ok bool) {
	ap := st.ports.byIP[addr]
	if ap == nil {
		return 0, 0, 0, false
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	for _, w := range ap.blkUsed {
		popcount += bits.OnesCount64(w)
	}
	return ap.blkN, popcount, ap.n, true
}

// dumpBlockHolders reports every subscriber still holding a block, with the
// state needed to classify it: in hold-down, orphaned, or missed entirely.
func dumpBlockHolders(t *testing.T, st *cgStore, nowSec uint32) int {
	t.Helper()
	held := 0
	limit := st.subs.watermark()
	for i := uint32(0); i < limit; i++ {
		sub := st.subs.at(i)
		if sub == nil || sub.nblocks.Load() == 0 {
			continue
		}
		held++
		idle := sub.blkIdle.Load()
		age := "never stamped idle"
		if idle != 0 {
			age = "idle for " + itoa(int(nowSec-idle)) + "s"
		}
		ranges := ""
		for b := 0; b < cgMaxSubBlocks; b++ {
			blk := sub.blocks[b]
			if blk.empty() {
				continue
			}
			ranges += " [" + itoa(int(blk.lo)) + "-" + itoa(int(blk.hi)) + "]"
		}
		t.Errorf("slot %d: subscriber %s on external %s holds %d block(s)%s; "+
			"sessions=%d ports=%d %s",
			i, ip4(sub.inAddr.Load()), ip4(sub.blkAddr.Load()),
			sub.nblocks.Load(), ranges,
			sub.sessions.Load(), sub.ports.Load(), age)
	}
	return held
}

// ip4 formats an inside/external address for the residue dump. itoa comes
// from fuzz_helpers_test.go -- one definition per package.
func ip4(a uint32) string {
	return itoa(int(a>>24)) + "." + itoa(int(a>>16&0xff)) + "." +
		itoa(int(a>>8&0xff)) + "." + itoa(int(a&0xff))
}

// settle runs the control plane forward until nothing is left to reclaim, or
// until the budget of simulated time runs out. Blocks are released one to one
// and a half hold-downs after a subscriber drains (two passes: one to stamp
// blkIdle, one to act on it), so a correct store finishes far inside this.
func settle(h *CGStoreHandle, from uint32, seconds int) uint32 {
	at := from
	for i := 0; i < seconds; i++ {
		at++
		h.SweepSessionsAt(at)
		h.SweepBlocksAt(at)
	}
	return at
}

func TestCGNATBlocksReturnAfterClear(t *testing.T) {
	const (
		subSpace  = 300 // inside hosts
		blockSize = 128 // two 64-port grid slots per block
		idleSecs  = 10  // the pressure run's block-idle-timeout
		maxSess   = 1 << 16
	)

	h := NewCGStore(maxSess, wholeRange(natExt), nil)
	h.SetPortBlocks(blockSize, idleSecs, 512, nil)
	h.EnableNATLogging(4096)

	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)

	// Allocate: every inside host opens several sockets, so subscribers hold
	// real blocks rather than one port each.
	for i := 0; i < subSpace*8; i++ {
		src := uint32(0x0a000001 + i%subSpace)
		sport := uint16(1024 + (i/subSpace)*137)
		if !soakInject(dp, 0, mkL4(src, wanHost, protoUDP, sport, 53)) {
			t.Fatalf("packet %d: injection failed", i)
		}
	}

	blkN, pop, ports, ok := gridState(h.st, natExt)
	if !ok {
		t.Fatal("external address is not in the port space")
	}
	if blkN == 0 {
		t.Fatal("no port block was allocated; this test would prove nothing")
	}
	if blkN != pop {
		t.Fatalf("grid accounting already disagrees before the clear: "+
			"blkN=%d popcount=%d", blkN, pop)
	}
	t.Logf("allocated: %d grid slots, %d ports, %d live blocks",
		blkN, ports, h.st.blkLive.Load())

	// The operator's most destructive command, which is the thing the rig case
	// does differently from the hour and therefore the thing under suspicion.
	now := uint32(time.Now().Unix())
	cleared := h.Clear(0, nil)
	if cleared == 0 {
		t.Fatal("clear reported nothing cleared; this test would prove nothing")
	}
	t.Logf("clear reclaimed %d sessions", cleared)

	// Well past idle + two passes. If the blocks are merely in hold-down they
	// come back inside this; if they are stranded, no amount of time helps and
	// the residue is reported per subscriber below.
	now = settle(h, now, idleSecs*20)

	blkN, pop, ports, _ = gridState(h.st, natExt)
	held := dumpBlockHolders(t, h.st, now)

	if got := h.st.blkLive.Load(); got != 0 {
		t.Errorf("blkLive = %d after the clear drained, want 0", got)
	}
	if held != 0 {
		t.Errorf("%d subscriber(s) still hold port blocks %d hold-downs after the clear",
			held, 20)
	}
	// The drift check. A residue with no subscriber behind it is an accounting
	// bug, not a stranded resource, and it is the one that makes `show nat`
	// lie in the direction an operator cannot investigate.
	if blkN != pop {
		t.Errorf("grid accounting drifted: blkN=%d but the bitmap holds %d slot(s) -- "+
			"one of these is what `show nat` reports and the other is what the "+
			"allocator honours", blkN, pop)
	}
	if blkN != 0 || pop != 0 {
		t.Errorf("grid did not empty: blkN=%d popcount=%d (ports still marked: %d)",
			blkN, pop, ports)
	}
	if ports != 0 {
		t.Errorf("ports still marked in use after the clear drained: %d", ports)
	}
}

// The same question for ordinary expiry rather than an operator clear, so a
// failure in the one above can be attributed. If both fail, reclamation is
// broken generally; if only the clear fails, the clear path is what misses.
func TestCGNATBlocksReturnAfterExpiry(t *testing.T) {
	const (
		subSpace  = 300
		blockSize = 128
		idleSecs  = 10
		maxSess   = 1 << 16
	)

	h := NewCGStore(maxSess, wholeRange(natExt), nil)
	h.SetPortBlocks(blockSize, idleSecs, 512, nil)
	h.EnableNATLogging(4096)

	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)

	for i := 0; i < subSpace*8; i++ {
		src := uint32(0x0a000001 + i%subSpace)
		sport := uint16(1024 + (i/subSpace)*137)
		if !soakInject(dp, 0, mkL4(src, wanHost, protoUDP, sport, 53)) {
			t.Fatalf("packet %d: injection failed", i)
		}
	}
	blkN, pop, _, ok := gridState(h.st, natExt)
	if !ok || blkN == 0 {
		t.Fatal("no port block was allocated; this test would prove nothing")
	}
	if blkN != pop {
		t.Fatalf("grid accounting already disagrees: blkN=%d popcount=%d", blkN, pop)
	}

	// No clear: just let everything time out, then keep sweeping.
	now := settle(h, uint32(time.Now().Unix()), 3600+idleSecs*20)

	blkN, pop, ports, _ := gridState(h.st, natExt)
	held := dumpBlockHolders(t, h.st, now)
	if held != 0 || blkN != 0 || pop != 0 || ports != 0 ||
		h.st.blkLive.Load() != 0 {
		t.Errorf("expiry alone did not return the grid: holders=%d blkN=%d popcount=%d "+
			"ports=%d blkLive=%d", held, blkN, pop, ports, h.st.blkLive.Load())
	}
}

// The rig's actual sequence, which the two above do not reproduce: the clear
// happens WHILE traffic is still arriving, and traffic keeps arriving after it.
//
// That matters because Clear marks sessions cgStateDying and hands them to the
// ordinary sweep, while the datapath is concurrently creating new sessions for
// the same subscribers -- so a subscriber can be re-acquired between the clear
// marking its last session and the sweep reclaiming it. If the block hold-down
// then stamps blkIdle against a subscriber that is briefly live again, or a
// release races a re-allocation, a block can end up held by a subscriber that
// never becomes idle again once traffic stops.
//
// Interleaved deterministically rather than run from goroutines: the point is a
// test that fails identically every time, and TestCGNATRaceSoak already covers
// the concurrent case under -race.
func TestCGNATBlocksReturnAfterClearUnderLoad(t *testing.T) {
	const (
		subSpace  = 400
		blockSize = 128
		idleSecs  = 10
		maxSess   = 1 << 17
		rounds    = 6
	)

	h := NewCGStore(maxSess, wholeRange(natExt), nil)
	h.SetPortBlocks(blockSize, idleSecs, 512, nil)
	h.EnableNATLogging(4096)

	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)

	now := uint32(time.Now().Unix())
	seq := 0
	offer := func(n int) {
		for i := 0; i < n; i++ {
			src := uint32(0x0a000001 + seq%subSpace)
			sport := uint16(1024 + (seq/subSpace)%400*151)
			soakInject(dp, 0, mkL4(src, wanHost, protoUDP, sport, 53))
			seq++
		}
	}

	// Load, clear, keep loading -- several times, so a subscriber re-acquired in
	// the window between marking and reclamation is hit repeatedly rather than
	// once by luck.
	totalCleared := 0
	for r := 0; r < rounds; r++ {
		offer(subSpace * 4)
		now++
		h.SweepSessionsAt(now)
		h.SweepBlocksAt(now)
		totalCleared += h.Clear(0, nil)
		offer(subSpace * 4) // traffic does not stop for the operator
		now++
		h.SweepSessionsAt(now)
		h.SweepBlocksAt(now)
	}
	if totalCleared == 0 {
		t.Fatal("no clear reclaimed anything; this test would prove nothing")
	}
	t.Logf("%d rounds of clear-under-load reclaimed %d sessions", rounds, totalCleared)

	// Now traffic stops, exactly as the rig's stop_traffic does, and the box is
	// given far longer than the documented bound to give everything back.
	now = settle(h, now, 3600+idleSecs*20)

	blkN, pop, ports, _ := gridState(h.st, natExt)
	held := dumpBlockHolders(t, h.st, now)
	if held != 0 {
		t.Errorf("%d subscriber(s) still hold blocks after traffic stopped and the "+
			"store was swept for an hour", held)
	}
	if blkN != pop {
		t.Errorf("grid accounting drifted: blkN=%d popcount=%d", blkN, pop)
	}
	if blkN != 0 || pop != 0 || ports != 0 || h.st.blkLive.Load() != 0 {
		t.Errorf("grid did not empty after clear-under-load: blkN=%d popcount=%d "+
			"ports=%d blkLive=%d", blkN, pop, ports, h.st.blkLive.Load())
	}
}

// The rig's exact final state, asserted directly: a subscriber holding one port
// block, zero sessions, and a port count of -1 must still give the block back.
//
// This is the guard half of the fix. sweepBlocks decided idleness with
// `ports > 0` while releaseIdleBlocks decided it with `ports != 0`; the two
// agree on every count a correct store can produce and disagree on exactly the
// negative, so -1 was stamped idle by one and refused release by the other. The
// subscriber sat between them holding grid capacity for the lifetime of the
// process, which is unrecoverable without a restart and ends as block-grid-full
// on a pool that reads empty.
//
// Deterministic: the state is constructed rather than raced for.
func TestCGNATNegativePortCountStillReleasesBlocks(t *testing.T) {
	const (
		blockSize = 128
		idleSecs  = 10
		maxSess   = 1 << 12
	)
	h := NewCGStore(maxSess, wholeRange(natExt), nil)
	h.SetPortBlocks(blockSize, idleSecs, 512, nil)

	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)

	// One subscriber with a real block, from real packets.
	for i := 0; i < 8; i++ {
		if !soakInject(dp, 0, mkL4(0x0a000001, wanHost, protoUDP, uint16(1024+i), 53)) {
			t.Fatal("injection failed")
		}
	}
	blkN, pop, _, _ := gridState(h.st, natExt)
	if blkN == 0 || blkN != pop {
		t.Fatalf("setup: blkN=%d popcount=%d, want a block and agreement", blkN, pop)
	}

	// Find it, drain its sessions, and force the count the rig observed.
	var target *cgSubscriber
	for i := uint32(0); i < h.st.subs.watermark(); i++ {
		if sub := h.st.subs.at(i); sub != nil && sub.nblocks.Load() > 0 {
			target = sub
			break
		}
	}
	if target == nil {
		t.Fatal("setup: no subscriber holds a block")
	}
	// Force the state WHILE THE BLOCK IS STILL HELD. Settling first would
	// release it and leave nothing for the negative count to strand -- the test
	// would then pass against the broken guards, which is how the first version
	// of it proved nothing.
	if target.nblocks.Load() == 0 {
		t.Fatal("setup: the subscriber released its block before the state was forced")
	}
	target.sessions.Store(0)
	target.ports.Store(-1) // the rig: sessions=0 ports=-1 blocks=1
	target.blkIdle.Store(0)

	now := settle(h, uint32(time.Now().Unix()), 3600+idleSecs*20)

	if held := dumpBlockHolders(t, h.st, now); held != 0 {
		t.Errorf("a subscriber with ports=-1 kept its block through %d hold-downs; "+
			"negative accounting must not strand grid capacity", 20)
	}
	blkN, pop, _, _ = gridState(h.st, natExt)
	if blkN != 0 || pop != 0 {
		t.Errorf("grid not returned from a negative-count subscriber: blkN=%d popcount=%d",
			blkN, pop)
	}
}

// The accounting bug itself, forced open rather than waited for.
//
// mappingFor's caller decides whether to reserve a port by looking the mapping
// up FIRST. If that pre-check finds one and the mapping is freed before
// mappingFor looks again, mappingFor creates a NEW mapping whose port nothing
// accounted for -- and every mapping hands its port back on release, so that
// release decrements an increment that never happened and the count goes
// negative. On the rig this happened once in 237,324 grid slots, and only in
// the case that runs `clear nat sessions -all` under load, because a bulk free
// while the datapath is still creating is what widens the window.
//
// testHookMapRace opens it deterministically: the mapping is freed between the
// pre-check and the creation, every time.
func TestCGNATPortAccountedWhenMappingRacesFree(t *testing.T) {
	const (
		blockSize = 128
		idleSecs  = 10
		maxSess   = 1 << 12
	)
	h := NewCGStore(maxSess, wholeRange(natExt), nil)
	h.SetPortBlocks(blockSize, idleSecs, 512, nil)

	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)

	const src = uint32(0x0a000001)
	const keep, racy = uint16(4444), uint16(5555)

	// TWO inside sockets for one subscriber. `keep` is what makes the subscriber
	// survive the race -- on the rig the stranded subscriber was still holding a
	// block, and a subscriber that is freed outright never gets to carry a
	// corrupted count into its hold-down.
	for _, sp := range []uint16{keep, racy} {
		if !soakInject(dp, 0, mkL4(src, wanHost, protoUDP, sp, 53)) {
			t.Fatal("injection failed")
		}
	}
	var sub *cgSubscriber
	for i := uint32(0); i < h.st.subs.watermark(); i++ {
		if s := h.st.subs.at(i); s != nil && s.inAddr.Load() == src {
			sub = s
			break
		}
	}
	if sub == nil {
		t.Fatal("setup: subscriber not found")
	}
	if got := sub.ports.Load(); got != 2 {
		t.Fatalf("setup: subscriber holds %d ports, want 2", got)
	}

	// Release ONLY the racy mapping, exactly as a concurrent last-session
	// teardown would: the mapping goes away and its port is handed back. That
	// is the state the pre-check's answer has just become stale against.
	fired := false
	testHookMapRace = func() {
		if fired {
			return
		}
		fired = true
		st := h.st
		idx, okk := st.mapLookup(st.mapFwd, mapFwdKey(protoUDP, src, racy, 0), cgFwd)
		if !okk {
			return
		}
		for !st.releaseMapping(idx) {
		}
		sub.ports.Add(-1) // the balanced giveback a real teardown performs
	}
	defer func() { testHookMapRace = nil }()

	// Same inside socket, different remote: a new session on what the pre-check
	// still believes is an existing mapping.
	if !soakInject(dp, 0, mkL4(src, wanHost, protoUDP, racy, 54)) {
		t.Fatal("injection failed")
	}
	if !fired {
		t.Fatal("the race hook never ran; the seam is not on the path under test")
	}

	// The invariant. The mapping that mappingFor just created owns a port; if
	// nothing accounted for it, its eventual release decrements an increment
	// that never happened.
	if got := sub.ports.Load(); got != 2 {
		t.Errorf("subscriber holds %d ports, want 2: one mapping was created "+
			"without its port accounted for", got)
	}

	// Drain, and watch the count go where the rig found it.
	now := settle(h, uint32(time.Now().Unix()), 3600+idleSecs*20)
	if got := sub.ports.Load(); got < 0 {
		t.Errorf("subscriber port count reached %d: every mapping hands its port "+
			"back on release, so an unaccounted mapping drives this negative -- "+
			"and negative strands the block forever", got)
	}
	if held := dumpBlockHolders(t, h.st, now); held != 0 {
		t.Errorf("%d subscriber(s) stranded after the create/free race", held)
	}
	blkN, pop, ports, _ := gridState(h.st, natExt)
	if blkN != 0 || pop != 0 || ports != 0 {
		t.Errorf("capacity stranded: blkN=%d popcount=%d ports=%d", blkN, pop, ports)
	}
}

// A mapping whose last session has gone must not be revived, and must not be
// freed twice.
//
// The certification hour finished its drain with mappings = -3 (reported as
// 4294967293) and four stranded ports. mapSlab.live() is next-free on uint32s,
// so a negative means the slab index was pushed onto the free list more times
// than it was taken off -- a double free, which also lets one slot be handed to
// two mappings at once. That is misdelivered return traffic and attribution
// naming the wrong subscriber.
//
// The cause: mappingFor's fast path returned an existing index unlocked, and
// the caller took the reference afterwards with a plain Add(1). A release that
// landed in between freed and zeroed the mapping, the caller incremented a dead
// slot, and its own release freed the same index again.
//
// Deterministic: the refcount is driven to zero explicitly rather than raced to.
func TestCGNATMappingNotResurrectedOrDoubleFreed(t *testing.T) {
	h := NewCGStore(1<<12, wholeRange(natExt), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)

	const src, sport = uint32(0x0a000001), uint16(7777)
	if !soakInject(dp, 0, mkL4(src, wanHost, protoUDP, sport, 53)) {
		t.Fatal("injection failed")
	}
	st := h.st
	idx, ok := st.mapLookup(st.mapFwd, mapFwdKey(protoUDP, src, sport, 0), cgFwd)
	if !ok {
		t.Fatal("setup: no mapping was created")
	}
	m := st.mappings.at(idx)
	if got := m.sessions.Load(); got <= 0 {
		t.Fatalf("setup: a live mapping holds %d references, want > 0", got)
	}
	liveBefore := st.mappings.live()

	// Drop every reference, so the mapping is freed exactly once.
	for m.sessions.Load() > 0 {
		st.releaseMapping(idx)
	}

	// A second release must NOT free it again. Before the fix this pushed the
	// same slab index onto the free list a second time.
	if st.releaseMapping(idx) {
		t.Error("releaseMapping freed the same mapping twice")
	}
	if got := st.mappings.live(); got < 0 || got > liveBefore {
		t.Errorf("mapping count is %d after one create and its releases "+
			"(was %d before): a double free drives this negative", got, liveBefore)
	}

	// And it must not be revivable: a worker that found it just before the free
	// has to be told no rather than handed a dead slot.
	if m.tryRef() {
		t.Error("a mapping with no remaining sessions accepted a new reference")
	}

	// Drain fully and require exact zero -- the drain assertion the hour failed.
	settle(h, uint32(time.Now().Unix()), 3600)
	if got := st.mappings.live(); got != 0 {
		t.Errorf("mappings did not drain to zero: %d", got)
	}
}

// Sessions that end all at once are more than a sweep may take from a position of the
// wheel in one visit. The backlog pass reclaims the rest, and these have expired as well.
func TestSessionsOfTheBacklogAreCountedAsExpired(t *testing.T) {
	const n, late = 2000, 100 + 10000
	h := NewCGStore(4096, wholeRange(natExt), nil)
	st := h.st
	for i := range uint32(n) {
		if se, _ := st.create(mkReq(protoUDP, lanHost, uint16(2000+i), wanHost, 80, 100)); se == nil {
			t.Fatal("setup")
		}
	}
	for shard := range uint32(cgIndexShards) { // one of each position
		for slot := range uint32(cgWheelSlots) {
			st.sweepPosition(shard, slot, late, 1)
		}
	}
	left := h.Active()
	for range 100 {
		st.sweepPending(late, cgPendingBudget)
	}
	if left == 0 || left == n || h.Active() != 0 {
		t.Fatalf("setup: %d of %d sessions were left for the backlog pass, and %d after it", left, n, h.Active())
	}
	if created, expired, _, _ := h.Counters(); created != n || expired != n {
		t.Errorf("%d sessions counted as created and %d as expired, want %d", created, expired, n)
	}
}
