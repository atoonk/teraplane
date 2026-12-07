package dataplane

import "testing"

// blocksHeld counts live blocks across the whole subscriber slab.
func blocksHeld(st *cgStore) int {
	n := 0
	for pos := uint32(0); pos < st.subs.watermark(); pos++ {
		if sub := st.subs.at(pos); sub != nil {
			n += int(sub.nblocks.Load())
		}
	}
	return n
}

// TestTeardownLosesNoReleaseRecordsAtScale is B2.
//
// releaseAllBlocks emitted one record per block synchronously into the bounded
// event buffer, and the pipeline drained only AFTER it returned. Above a few
// thousand live blocks most of the PBDELs were dropped at emit, so the
// collector kept allocation records with no matching release — permanently,
// since a released block is never restated. That is the exact divergence the
// teardown drain exists to prevent.
//
// Every existing teardown test uses 2-20 blocks and the e2e uses 3, which is
// why this went unseen.
func TestTeardownLosesNoReleaseRecordsAtScale(t *testing.T) {
	const (
		subscribers = 12000
		capacity    = 4096 // the shipped default queue-depth
	)
	addrs := make([]uint32, 0, 16)
	for i := 1; i <= 16; i++ {
		addrs = append(addrs, uint32(0xC6336400+i))
	}
	st := blockRig(t, 64, 512, addrs...)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(capacity)

	// Each subscriber takes one block; a full grid would cap us early, so the
	// pool above is wide enough to seat them all.
	seated := 0
	for i := 0; i < subscribers; i++ {
		in := uint32(0x64400000 + i)
		if h.AllocPortsForTest(in, 1) == 1 {
			seated++
		}
	}
	live := blocksHeld(st)
	if live < 10000 {
		t.Fatalf("only %d blocks live (%d subscribers seated); the scale this "+
			"test exists to cover was not reached", live, seated)
	}

	// Drain everything the allocation phase produced, so the buffer starts the
	// teardown empty and the only pressure measured is the teardown's own.
	buf := make([]NATLogEvent, 1024)
	for h.DrainNATLog(buf) > 0 {
	}
	beforeDropped := st.logBuf.Load().dropped.Load()

	// Teardown, with the drain interleaved exactly as the pipeline does it.
	dels := 0
	drain := func() {
		for {
			n := h.DrainNATLog(buf)
			if n == 0 {
				return
			}
			for _, e := range buf[:n] {
				if e.Kind == NATLogBlockFree {
					dels++
				}
			}
		}
	}
	released := h.DrainForShutdown(drain)
	drain()

	if released != live {
		t.Errorf("released %d blocks, %d were live", released, live)
	}
	if dropped := st.logBuf.Load().dropped.Load() - beforeDropped; dropped != 0 {
		t.Errorf("teardown dropped %d records: a collector keeps %d allocation "+
			"records with no matching release, forever", dropped, dropped)
	}
	if dels != live {
		t.Errorf("collector saw %d release records for %d live blocks — %d "+
			"subscribers stay attributed to ports they no longer hold",
			dels, live, live-dels)
	}
}

// TestClearReleasesBlocksAndLogsThem is B4.
//
// `clear nat sessions` reclaimed sessions and ports but never touched blocks.
// The hold-down sweep rides the packet path, so on the box an operator has just
// drained nothing ever advances it: the grid stays fully claimed for the life of
// the process, subscriberRelease refuses to reap a record still holding blocks
// so the subscriber slab leaks too, and `show nat` reports zero sessions the
// whole time. The collector, meanwhile, keeps allocation records for ranges
// that no longer belong to anyone.
//
// Driven through the packet path, because the bug is about what a REAL session
// teardown leaves behind.
func TestClearReleasesBlocksAndLogsThem(t *testing.T) {
	dp, h := cgRig(t, 4096)
	st := h.st
	h.SetPortBlocks(128, cgDefaultBlockIdle, 512, nil)
	h.EnableNATLogging(1 << 16)

	const hosts = 20
	for i := 0; i < hosts; i++ {
		in := uint32(0x0a000000 | uint32(10+i))
		natInject(t, dp, 0, mkTCP(in, wanHost, uint16(1111+i), 80))
	}
	held := blocksHeld(st)
	if held < hosts {
		t.Fatalf("setup: %d blocks held for %d hosts", held, hosts)
	}
	buf := make([]NATLogEvent, 4096)
	for h.DrainNATLog(buf) > 0 {
	}
	gridBefore := gridSlotsUsed(st)

	h.Clear(0, nil)

	if n := blocksHeld(st); n != 0 {
		t.Errorf("%d blocks still held after clearing every session; the grid "+
			"stays claimed until a packet arrives, and on a drained box that is "+
			"never", n)
	}
	if g := gridSlotsUsed(st); g != 0 {
		t.Errorf("%d grid slots still claimed (was %d) — the pool cannot seat "+
			"new subscribers even though nothing is using it", g, gridBefore)
	}
	dels := 0
	for {
		n := h.DrainNATLog(buf)
		if n == 0 {
			break
		}
		for _, e := range buf[:n] {
			if e.Kind == NATLogBlockFree {
				dels++
			}
		}
	}
	if dels != held {
		t.Errorf("clear emitted %d release records for %d blocks — the collector "+
			"keeps attributing ranges that were handed back", dels, held)
	}
}

// TestClearOneHostLeavesOtherSubscribersAlone: the targeted form must not take
// anyone else's blocks with it.
func TestClearOneHostLeavesOtherSubscribersAlone(t *testing.T) {
	dp, h := cgRig(t, 4096)
	st := h.st
	h.SetPortBlocks(128, cgDefaultBlockIdle, 512, nil)

	const victim, bystander = uint32(0x0a00000a), uint32(0x0a00000b)
	natInject(t, dp, 0, mkTCP(victim, wanHost, 1111, 80))
	natInject(t, dp, 0, mkTCP(bystander, wanHost, 2222, 80))
	before := blocksHeld(st)
	if before < 2 {
		t.Fatalf("setup: %d blocks held", before)
	}

	h.Clear(victim, nil)

	idx, ok := st.subLookup(subKey(bystander, 0))
	if !ok {
		t.Fatal("clearing one host reaped another's subscriber record")
	}
	if n := st.subs.at(idx).nblocks.Load(); n == 0 {
		t.Fatal("clearing one host released another subscriber's blocks")
	}
	if after := blocksHeld(st); after >= before {
		t.Fatalf("the cleared host kept its blocks (%d held, was %d)", after, before)
	}
}

// gridSlotsUsed totals the block-grid occupancy across the pool.
func gridSlotsUsed(st *cgStore) int {
	n := 0
	for _, ap := range st.ports.addrs {
		ap.mu.Lock()
		n += ap.blkN
		ap.mu.Unlock()
	}
	return n
}

// TestMasqueradeKeepsItsCapacityBesideCGNAT is B5.
//
// PBA is a store-wide policy, but one box can run a cgnat rule and a plain
// masquerade at the same time, and they share one port space. Block-managing
// the masquerade external collapsed it from 64512 ports to cgBlockSlots grid
// slots: at the default 128-port block, 504 hosts instead of tens of thousands
// of sessions, and the cgnat rule's max-ports-per-subscriber started applying to
// an office LAN nobody had configured a limit for. There was no validation and
// no test; the symptom is "out of ports" on a masquerade that has worked for
// years, appearing the day CGNAT logging was turned on somewhere else.
func TestMasqueradeKeepsItsCapacityBesideCGNAT(t *testing.T) {
	dp := masqRig(t, 0, 0)
	h := cgHandleOf(dp)
	st := h.st
	// The cgnat rule's shape, as applyCGNATPolicy would install it store-wide.
	// The port limit is set high enough that the BLOCK ceiling is what bites
	// first: cgMaxSubBlocks x 128 = 1024 ports, against 4096 from the bitmap.
	st.limits.maxPorts.Store(4096)
	h.SetPortBlocks(128, cgDefaultBlockIdle, 4096, nil)

	// One inside host, many conversations. Under blocks it would stop dead at
	// 1024; on the bitmap the masquerade external has always had the range.
	const want = 2000
	got := 0
	for i := 0; i < want; i++ {
		out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, uint16(1024+i), 80))
		if out != nil {
			got++
		}
	}
	if got != want {
		t.Fatalf("masquerade host got %d of %d conversations; a cgnat rule "+
			"elsewhere in the config must not cap it", got, want)
	}
	if n := blocksHeld(st); n != 0 {
		t.Errorf("%d blocks were taken on a masquerade external", n)
	}
	if g := gridSlotsUsed(st); g != 0 {
		t.Errorf("%d grid slots claimed on a masquerade external", g)
	}
}

// TestBackwardClockDoesNotMassReleaseBlocks: a backward wall-clock step past the
// moment a subscriber drained used to make `nowSec - since` an unsigned number
// near 2^32, which sails past every hold-down. One sweep would then release the
// blocks of every idle subscriber on the box — a burst of release records, and
// every one of them re-allocating a different range on its next packet, all from
// an ordinary large NTP correction.
func TestBackwardClockDoesNotMassReleaseBlocks(t *testing.T) {
	st := blockRig(t, 128, 512, 0xC6336401)
	const subs = 8
	for i := 0; i < subs; i++ {
		allocN(t, st, uint32(0x64400001+i), 1)
	}
	// Drain them and stamp the idle clock at a late store-second.
	for i := 0; i < subs; i++ {
		idx, _ := st.subLookup(subKey(uint32(0x64400001+i), 0))
		sub := st.subs.at(idx)
		sub.ports.Store(0)
		sub.sessions.Store(0)
		sub.blkIdle.Store(100000)
	}
	held := blocksHeld(st)
	if held != subs {
		t.Fatalf("setup: %d blocks held, want %d", held, subs)
	}

	// The clock steps back past the epoch: nowSec clamps to 0, well before the
	// stamps above. Sweep the whole table.
	for i := 0; i < subs*4; i++ {
		st.sweepBlocks(0)
	}

	if n := blocksHeld(st); n != held {
		t.Fatalf("a backward clock step released %d of %d blocks; the hold-down "+
			"is %ds and no time has passed", held-n, held, cgDefaultBlockIdle)
	}
}

// TestGridExhaustionIsVisible is the observability half of the scale review, and
// the highest-value item in it.
//
// Pool utilization was computed from PORTS alone. Under port-block allocation
// the binding resource is the 64-port grid — cgBlockSlots slots per address —
// and an address whose grid is full seats no further subscribers however many
// individual ports are free. At a 512-port block that wall arrives with 0.8% of
// the ports handed out, so the single number every operator watches read near
// zero at the exact moment the pool stopped working, and the refusal was
// reported as `pool-exhausted` against a pool that plainly had room.
func TestGridExhaustionIsVisible(t *testing.T) {
	const addr = uint32(0xC6336401)
	st := blockRig(t, 512, 512, addr) // one big block each: the grid fills fast

	// Fill the grid: 1008 slots / 8 slots per 512-port block = 126 subscribers.
	seated := 0
	for i := 0; i < 400; i++ {
		in := uint32(0x64400000 + i)
		_, sub, ok := st.subscriberAcquire(in, 0, 1)
		if !ok || !st.reservePort(sub, 1) {
			break
		}
		if _, _, ok := st.allocPort(sub, 0, in, 0, true, 1); ok {
			seated++
		} else {
			sub.ports.Add(-1)
			break
		}
	}
	stat := st.ports.used()[addr]
	if stat.BlocksCap == 0 {
		t.Fatal("grid capacity is not reported at all")
	}
	if stat.BlocksUsed < stat.BlocksCap {
		t.Fatalf("the grid did not fill: %d/%d slots after %d subscribers",
			stat.BlocksUsed, stat.BlocksCap, seated)
	}

	// The headline number must say the address is finished.
	if u := stat.Util(); u < 0.99 {
		t.Errorf("utilization reads %.3f on a grid-exhausted address; ports "+
			"alone would say %.3f, and that is the number an operator alerts on",
			u, float64(stat.Used)/float64(stat.Cap))
	}
	// And the port figure must still be visible, because it is what tells the
	// operator WHICH resource is the wall.
	if portUtil := float64(stat.Used) / float64(stat.Cap); portUtil > 0.5 {
		t.Fatalf("test premise: ports are %.1f%% used, so the two numbers do not "+
			"diverge and this proves nothing", portUtil*100)
	}

	// The refusal must be attributed to the grid, not to ports.
	before := st.gridFull.Load()
	in := uint32(0x64500001)
	_, sub, _ := st.subscriberAcquire(in, 0, 1)
	st.reservePort(sub, 1)
	if _, _, ok := st.allocPort(sub, 0, in, 0, true, 1); ok {
		t.Fatal("test premise: an allocation succeeded on a full grid")
	}
	if st.gridFull.Load() == before {
		t.Error("a grid refusal was not counted as block-grid-full; reported as " +
			"pool-exhausted, it sends an investigation to look at port " +
			"utilization, which reads near zero and looks fine")
	}
}

// TestMasqueradeReportsNoGrid: an address blocks do not apply to must report no
// grid capacity at all, so a dashboard does not grow a permanently-zero series
// and an operator does not alert on a number that can never move.
func TestMasqueradeReportsNoGrid(t *testing.T) {
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: []uint32{0xC6336401}, NoBlocks: true}}, nil)
	st := newCGStore(1<<12, ps)
	(&CGStoreHandle{st: st}).SetPortBlocks(128, cgDefaultBlockIdle, 512, nil)
	stat := st.ports.used()[0xC6336401]
	if stat.BlocksCap != 0 || stat.BlocksUsed != 0 {
		t.Fatalf("a block-exempt address reports a grid: %d/%d", stat.BlocksUsed, stat.BlocksCap)
	}
	if stat.Util() != 0 {
		t.Fatalf("utilization %v on an empty exempt address", stat.Util())
	}
}

// TestReclaimCompletesWithinTheHoldDown is the reclaim-latency bound.
//
// The walk used to ride the session wheel's claim, which grants at most two
// slot-visits per call and demands thirty-two a second, so no more than ~16
// calls a second reached it however many packets arrived. At 64 slots each that
// is 1024 subscriber slots a second box-wide, and a subscriber needs TWO visits
// to be released: one to stamp blkIdle, one to act on it. A million subscribers
// against a 120-second hold-down took about 33 minutes, and five million about
// 2.7 hours.
//
// Off the packet path the budget is sized from the table, so a full pass fits
// inside the hold-down at any scale. Simulated time, because the property is
// about the number of ticks, not about waiting for them.
func TestReclaimCompletesWithinTheHoldDown(t *testing.T) {
	const (
		subs = 20000
		idle = 120
	)
	addrs := make([]uint32, 0, 64)
	for i := 1; i <= 64; i++ {
		addrs = append(addrs, uint32(0xC6336400+i))
	}
	st := blockRig(t, 64, 512, addrs...)
	(&CGStoreHandle{st: st}).SetPortBlocks(64, idle, 512, nil)

	seated := 0
	for i := 0; i < subs; i++ {
		in := uint32(0x64400000 + i)
		_, sub, ok := st.subscriberAcquire(in, 0, 1)
		if !ok || !st.reservePort(sub, 1) {
			break
		}
		if _, _, ok := st.allocPort(sub, 0, in, 0, true, 1); !ok {
			sub.ports.Add(-1)
			break
		}
		seated++
	}
	if seated < subs {
		t.Fatalf("only %d of %d subscribers seated", seated, subs)
	}
	held := blocksHeld(st)

	// Every one of them goes idle at t=0.
	for i := 0; i < seated; i++ {
		idx, ok := st.subLookup(subKey(uint32(0x64400000+i), 0))
		if !ok {
			continue
		}
		sub := st.subs.at(idx)
		sub.ports.Store(0)
		sub.sessions.Store(0)
	}

	// One sweep call per simulated second. The design bound is idle + 2P with
	// P = idle/4, so one and a half hold-downs; assert against that and not
	// against the timeout alone, because a subscriber cannot be released before
	// its timer has run AND a visit has come round after it.
	const bound = idle * 3 / 2
	for sec := uint32(1); sec <= bound; sec++ {
		st.sweepBlocks(sec)
	}
	if n := blocksHeld(st); n != 0 {
		t.Fatalf("%d of %d blocks still held %ds after every subscriber drained "+
			"(hold-down %ds). At the old fixed budget, paced by the session "+
			"wheel, this table would have needed about %d seconds",
			n, held, bound, idle, seated*2/cgBlockSweepBudget/16)
	}
	if g := gridSlotsUsed(st); g != 0 {
		t.Errorf("%d grid slots still claimed after reclaim", g)
	}
}

// TestReclaimDoesNotDependOnPacketRate: the walk must advance on a box that is
// forwarding nothing, because that is precisely the box whose subscribers have
// all gone idle and whose blocks are worth reclaiming.
func TestReclaimDoesNotDependOnPacketRate(t *testing.T) {
	dp, h := cgRig(t, 4096)
	st := h.st
	h.SetPortBlocks(128, 10, 512, nil)

	natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if blocksHeld(st) == 0 {
		t.Fatal("setup: no block taken")
	}
	// The subscriber goes quiet. No further packets: under the old design the
	// sweep would never run again.
	idx, _ := st.subLookup(subKey(lanHost, 0))
	sub := st.subs.at(idx)
	sub.ports.Store(0)
	sub.sessions.Store(0)

	for sec := uint32(1); sec <= 40; sec++ {
		h.SweepBlocksAt(sec) // the control-plane tick, with no traffic at all
	}
	if n := blocksHeld(st); n != 0 {
		t.Fatalf("%d blocks still held on a silent box after four hold-downs", n)
	}
}

// TestDisablingBlocksKeepsLivePortsAllocated is the second review's critical
// finding, and it is the same corruption the FIRST review caught on the
// collector-change path, reachable through a different door.
//
// Removing `port-block-size` from the config (or switching the rule to `mode
// deterministic`) calls SetPortBlocks(0, nil), which releases every live block. That
// release is correct in itself — without it the grid leaks for the life of the
// process — but freeBlock also cleared the in-use PORT bits of the range, and
// releaseBlocks has no drained re-check. So an ordinary live edit marked the
// ports of running sessions free, the per-port allocator handed one out again,
// and two mappings ended up sharing an external address and port: return
// traffic to the wrong subscriber, and a log naming the wrong customer.
func TestDisablingBlocksKeepsLivePortsAllocated(t *testing.T) {
	st := blockRig(t, 128, 512, 0xC6336401)
	h := &CGStoreHandle{st: st}

	// Four subscribers, each holding live ports inside its own block.
	held := map[uint16]bool{}
	for i := 0; i < 4; i++ {
		for _, p := range allocN(t, st, uint32(0x64400001+i), 3) {
			held[p] = true
		}
	}
	if len(held) != 12 {
		t.Fatalf("setup: %d distinct ports, want 12", len(held))
	}
	ap := st.ports.byIP[0xC6336401]
	ap.mu.Lock()
	usedBefore := ap.n
	ap.mu.Unlock()

	// The edit: port-block-size removed.
	h.SetPortBlocks(0, 0, 0, nil)

	if n := blocksHeld(st); n != 0 {
		t.Errorf("%d blocks survived the edit; the grid would leak for the life "+
			"of the process", n)
	}
	if g := gridSlotsUsed(st); g != 0 {
		t.Errorf("%d grid slots survived the edit", g)
	}
	// The ports must still be spoken for. take() refuses a port already claimed,
	// so being able to take one back is proof its bit was wrongly cleared.
	ap.mu.Lock()
	usedAfter := ap.n
	var stolen []uint16
	for p := range held {
		if ap.take(p) {
			stolen = append(stolen, p)
			ap.release(p)
		}
	}
	ap.mu.Unlock()
	if len(stolen) != 0 {
		t.Fatalf("%d of %d live ports were marked free by the edit (e.g. %d): the "+
			"allocator will hand them to a second subscriber behind the same "+
			"external address", len(stolen), len(held), stolen[0])
	}
	if usedAfter != usedBefore {
		t.Errorf("the in-use port count moved from %d to %d across a policy edit",
			usedBefore, usedAfter)
	}
}
