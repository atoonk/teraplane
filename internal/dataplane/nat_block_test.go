package dataplane

// Dynamic port-block allocation (nat_block.go).
//
// The properties under test are the ones the attribution log depends on: a
// subscriber only ever gets ports inside blocks it owns, two subscribers never
// share a block, a block is not reissued while its owner still holds it, and
// the size can change under a running table without disturbing what is already
// allocated.

import (
	"sync"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// blockRig builds a store with PBA on over a single external address.
func blockRig(t *testing.T, size, maxPorts int, addrs ...uint32) *cgStore {
	t.Helper()
	if len(addrs) == 0 {
		addrs = []uint32{0xC6336401} // 198.51.100.1
	}
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: addrs}}, nil)
	st := newCGStore(1<<16, ps)
	h := &CGStoreHandle{st: st}
	h.SetPortBlocks(size, cgDefaultBlockIdle, maxPorts, nil)
	st.limits.maxPorts.Store(int32(maxPorts))
	return st
}

// allocN drives n mappings for one inside address and returns the external
// ports handed out.
func allocN(t *testing.T, st *cgStore, inAddr uint32, n int) []uint16 {
	t.Helper()
	var ports []uint16
	for i := 0; i < n; i++ {
		_, sub, ok := st.subscriberAcquire(inAddr, 0, 1)
		if !ok {
			t.Fatalf("subscriberAcquire refused at i=%d", i)
		}
		if !st.reservePort(sub, 1) {
			t.Fatalf("reservePort refused at i=%d (port limit)", i)
		}
		_, port, ok := st.allocPort(sub, sub.pairAddr.Load(), inAddr, 0, true, 1)
		if !ok {
			t.Fatalf("allocPort refused at i=%d", i)
		}
		if sub.pairAddr.Load() == 0 {
			sub.pairAddr.Store(sub.blkAddr.Load())
		}
		ports = append(ports, port)
	}
	return ports
}

// TestBlockPortsStayInsideOwnedBlocks is the core attribution property: every
// port a subscriber is given falls inside a block that subscriber owns. If this
// fails, a port-block log record is a lie.
func TestBlockPortsStayInsideOwnedBlocks(t *testing.T) {
	st := blockRig(t, 128, 512)
	const inAddr = 0x64400001 // 100.64.0.1

	ports := allocN(t, st, inAddr, 300)

	_, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	defer st.subscriberRelease(0)
	for _, p := range ports {
		inside := false
		for i := 0; i < cgMaxSubBlocks; i++ {
			b := sub.blocks[i]
			if !b.empty() && p >= b.lo && p <= b.hi {
				inside = true
				break
			}
		}
		if !inside {
			t.Fatalf("port %d is outside every block the subscriber owns", p)
		}
	}
	// 300 ports at 128 per block is three blocks.
	if got := sub.nblocks.Load(); got != 3 {
		t.Fatalf("nblocks = %d, want 3 for 300 ports at 128/block", got)
	}
}

// TestBlockNoOverlapBetweenSubscribers is the other half of the same property:
// two subscribers must never be handed ranges that overlap, or one abuse report
// resolves to two customers.
func TestBlockNoOverlapBetweenSubscribers(t *testing.T) {
	st := blockRig(t, 128, 512)

	type owned struct {
		who uint32
		b   cgPortBlock
	}
	var all []owned
	for i := 0; i < 40; i++ {
		in := uint32(0x64400001 + i)
		allocN(t, st, in, 200) // two blocks each
		_, sub, _ := st.subscriberAcquire(in, 0, 1)
		for j := 0; j < cgMaxSubBlocks; j++ {
			if b := sub.blocks[j]; !b.empty() {
				all = append(all, owned{who: in, b: b})
			}
		}
	}
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			a, b := all[i], all[j]
			if a.b.lo <= b.b.hi && b.b.lo <= a.b.hi {
				t.Fatalf("blocks overlap: %v holds %d-%d, %v holds %d-%d",
					a.who, a.b.lo, a.b.hi, b.who, b.b.lo, b.b.hi)
			}
		}
	}
	if len(all) != 80 {
		t.Fatalf("expected 80 blocks across 40 subscribers, got %d", len(all))
	}
}

// TestBlockGridAlignment: blocks land on the 64-port grid, which is what makes
// "is this slot free" a word test rather than a bit scan.
func TestBlockGridAlignment(t *testing.T) {
	st := blockRig(t, 256, 1024)
	allocN(t, st, 0x64400001, 1)
	_, sub, _ := st.subscriberAcquire(0x64400001, 0, 1)
	b := sub.blocks[0]
	if (int(b.lo)-cgPortMin)%cgBlockGrain != 0 {
		t.Fatalf("block lo %d is not on the %d-port grid", b.lo, cgBlockGrain)
	}
	if int(b.hi)-int(b.lo)+1 != 256 {
		t.Fatalf("block is %d ports, want 256", int(b.hi)-int(b.lo)+1)
	}
}

// TestBlockSizeRoundsUpToGrid: an operator asking for 100 gets 128, not a
// silent 64. Rounding down would hand out fewer ports than configured.
func TestBlockSizeRoundsUpToGrid(t *testing.T) {
	st := blockRig(t, 100, 512)
	if got := st.blocks.size.Load(); got != 128 {
		t.Fatalf("port-block-size 100 stored as %d, want 128 (rounded up to grid)", got)
	}
}

// TestBlockSizeChangeDoesNotDisturbLiveBlocks is the claim made in the design
// against Cisco's behaviour: changing the size is a live edit, not a table
// flush. Existing subscribers keep the blocks they hold at the old size, and
// only new blocks come out at the new one.
func TestBlockSizeChangeDoesNotDisturbLiveBlocks(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	const inA = 0x64400001

	allocN(t, st, inA, 100) // one 128-port block
	_, subA, _ := st.subscriberAcquire(inA, 0, 1)
	before := subA.blocks[0]
	if before.empty() {
		t.Fatal("subscriber has no block")
	}

	h.SetPortBlocks(512, cgDefaultBlockIdle, 4096, nil)

	if after := subA.blocks[0]; after != before {
		t.Fatalf("live block moved on a size change: was %d-%d, now %d-%d",
			before.lo, before.hi, after.lo, after.hi)
	}
	// The old block still allocates, at its own size.
	if _, _, ok := st.allocPort(subA, subA.pairAddr.Load(), inA, 0, true, 2); !ok {
		t.Fatal("allocation from the pre-existing block failed after a size change")
	}
	// A new subscriber gets the new size.
	const inB = 0x64400002
	allocN(t, st, inB, 1)
	_, subB, _ := st.subscriberAcquire(inB, 0, 1)
	if got := int(subB.blocks[0].hi) - int(subB.blocks[0].lo) + 1; got != 512 {
		t.Fatalf("new subscriber's block is %d ports, want the new size 512", got)
	}
}

// TestBlockRespectsPortRangeAndReservations: a block must never cover a port
// outside the pool's configured range, nor one a port-forward has claimed.
func TestBlockRespectsPortRangeAndReservations(t *testing.T) {
	const addr = 0xC6336401
	ps := newCGPortSpace(
		[]CGPoolSpec{{Addrs: []uint32{addr}, PortLo: 20000, PortHi: 30000}},
		map[uint32][]uint16{addr: {25000}},
	)
	st := newCGStore(1<<16, ps)
	h := &CGStoreHandle{st: st}
	h.SetPortBlocks(128, cgDefaultBlockIdle, 8192, nil)
	st.limits.maxPorts.Store(8192)

	// Drain the address of blocks and check every one.
	seen := 0
	for i := 0; i < 200; i++ {
		in := uint32(0x64400001 + i)
		_, sub, ok := st.subscriberAcquire(in, 0, 1)
		if !ok {
			break
		}
		if !st.reservePort(sub, 1) {
			break
		}
		if _, _, ok := st.allocPort(sub, 0, in, 0, true, 1); !ok {
			continue
		}
		for j := 0; j < cgMaxSubBlocks; j++ {
			b := sub.blocks[j]
			if b.empty() {
				continue
			}
			seen++
			if b.lo < 20000 || b.hi > 30000 {
				t.Fatalf("block %d-%d escapes the configured range 20000-30000", b.lo, b.hi)
			}
			if b.lo <= 25000 && 25000 <= b.hi {
				t.Fatalf("block %d-%d covers reserved port 25000", b.lo, b.hi)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no blocks were allocated at all")
	}
}

// TestBlockHoldDownAndRelease: a drained subscriber keeps its blocks until the
// hold-down expires, then gives them back and its record is reaped.
func TestBlockHoldDownAndRelease(t *testing.T) {
	st := blockRig(t, 128, 512)
	const inAddr = 0x64400001

	idx, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	st.reservePort(sub, 1)
	if _, _, ok := st.allocPort(sub, 0, inAddr, 0, true, 1000); !ok {
		t.Fatal("first allocation failed")
	}
	blk := sub.blocks[0]
	sub.ports.Add(-1)
	st.subscriberRelease(idx)

	if sub.nblocks.Load() != 1 {
		t.Fatal("a drained subscriber released its block immediately; the hold-down did not apply")
	}
	if st.subs.at(idx).inAddr.Load() != inAddr {
		t.Fatal("subscriber record was freed while it still held a block")
	}

	// First sweep marks it idle; nothing is released yet.
	st.blkCursor.Store(0)
	st.sweepBlocks(1000)
	if sub.nblocks.Load() != 1 {
		t.Fatal("block released on the first sweep, before the hold-down elapsed")
	}

	// Past the hold-down: released and reaped.
	st.blkCursor.Store(0)
	st.sweepBlocks(1000 + cgDefaultBlockIdle + 1)
	if got := sub.nblocks.Load(); got != 0 {
		t.Fatalf("nblocks = %d after the hold-down expired, want 0", got)
	}
	if _, ok := st.subLookup(subKey(inAddr, 0)); ok {
		t.Fatal("subscriber record survived losing its last block")
	}

	// The range is available again.
	const other = 0x64400002
	allocN(t, st, other, 1)
	_, sub2, _ := st.subscriberAcquire(other, 0, 1)
	if sub2.blocks[0] != blk {
		t.Logf("reissued %d-%d rather than the freed %d-%d (cursor rotation, fine)",
			sub2.blocks[0].lo, sub2.blocks[0].hi, blk.lo, blk.hi)
	}
}

// TestBlockActivityCancelsHoldDown: a subscriber that comes back before the
// hold-down expires keeps its block, which is the whole point — otherwise a
// household draining overnight churns its assignment and its log records.
func TestBlockActivityCancelsHoldDown(t *testing.T) {
	st := blockRig(t, 128, 512)
	const inAddr = 0x64400001

	idx, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	st.reservePort(sub, 1)
	st.allocPort(sub, 0, inAddr, 0, true, 1000)
	want := sub.blocks[0]
	sub.ports.Add(-1)
	st.subscriberRelease(idx)

	st.blkCursor.Store(0)
	st.sweepBlocks(1000) // marks idle

	// Traffic again, well inside the hold-down.
	_, sub2, ok := st.subscriberAcquire(inAddr, 0, 1)
	if !ok {
		t.Fatal("subscriberAcquire failed for a returning subscriber")
	}
	st.reservePort(sub2, 1)
	st.allocPort(sub2, sub2.pairAddr.Load(), inAddr, 0, true, 1000+30)

	st.blkCursor.Store(0)
	st.sweepBlocks(1000 + cgDefaultBlockIdle + 1)
	if sub2.blocks[0] != want {
		t.Fatalf("returning subscriber lost its block: had %d-%d, now %d-%d",
			want.lo, want.hi, sub2.blocks[0].lo, sub2.blocks[0].hi)
	}
}

// TestBlockPortLimitIsBlockBounded: the subscriber's port cap is still exact
// under PBA — it must not be able to take more blocks than its limit allows.
func TestBlockPortLimitIsBlockBounded(t *testing.T) {
	st := blockRig(t, 128, 512)
	const inAddr = 0x64400001
	allocN(t, st, inAddr, 512)

	_, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	if got := sub.nblocks.Load(); got != 4 {
		t.Fatalf("nblocks = %d at the 512-port limit with 128-port blocks, want 4", got)
	}
	// One more block must be refused.
	if st.reservePort(sub, 1) {
		t.Fatal("reservePort allowed a 513th port past max-ports-per-subscriber 512")
	}
}

// TestBlockConcurrentAllocation: two workers creating the same subscriber's
// first mappings at the same instant must agree on one set of blocks, and must
// not hand out the same port twice.
func TestBlockConcurrentAllocation(t *testing.T) {
	st := blockRig(t, 128, 512)
	const inAddr = 0x64400001

	const workers, each = 8, 40
	var wg sync.WaitGroup
	seen := make([]map[uint16]bool, workers)
	for w := 0; w < workers; w++ {
		seen[w] = map[uint16]bool{}
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				_, sub, ok := st.subscriberAcquire(inAddr, 0, 1)
				if !ok {
					return
				}
				if !st.reservePort(sub, 1) {
					return
				}
				_, p, ok := st.allocPort(sub, sub.pairAddr.Load(), inAddr, 0, true, 1)
				if !ok {
					return
				}
				seen[w][p] = true
			}
		}(w)
	}
	wg.Wait()

	all := map[uint16]int{}
	total := 0
	for w := range seen {
		for p := range seen[w] {
			all[p]++
			total++
		}
	}
	// Without this the duplicate check below is vacuous: a run in which every
	// allocation failed would pass it.
	if total < workers*each/2 {
		t.Fatalf("only %d of %d allocations succeeded; the duplicate check below "+
			"would be meaningless", total, workers*each)
	}
	for p, n := range all {
		if n > 1 {
			t.Fatalf("port %d was handed out %d times concurrently", p, n)
		}
	}
	_, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	if n := sub.nblocks.Load(); n < 1 || n > 4 {
		t.Fatalf("nblocks = %d after concurrent allocation, want 1..4", n)
	}
}

// TestBlockOffIsUnchanged: with PBA off nothing about allocation changes — the
// path is the pre-existing per-port bitmap, and no block state is touched.
func TestBlockOffIsUnchanged(t *testing.T) {
	st := blockRig(t, 0, 512) // size 0 = off
	if st.blocks.on() {
		t.Fatal("PBA reports on with size 0")
	}
	const inAddr = 0x64400001
	allocN(t, st, inAddr, 50)
	_, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	if sub.nblocks.Load() != 0 || sub.blkAddr.Load() != 0 {
		t.Fatal("block state was touched with PBA off")
	}
}

// TestBlockDeterministicModeUnaffected: deterministic mode computes its own
// blocks and must ignore PBA entirely; the two are mutually exclusive and
// config validation rejects the combination, but the dataplane must not
// misbehave if it ever sees both.
func TestBlockDeterministicModeUnaffected(t *testing.T) {
	addrs := []uint32{0xC6336401, 0xC6336402}
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: addrs}}, nil)
	det, err := newDetMap(DetSpec{
		From:          []NATExtRange{{Lo: 0x64400000, Hi: 0x644000FF}},
		Addrs:         addrs,
		PortLo:        cgPortMin,
		PortHi:        65535,
		BlocksPerAddr: 128,
		PortsPerSub:   503,
	})
	if err != nil {
		t.Fatalf("newDetMap: %v", err)
	}
	ps.setPlan(det)
	st := newCGStore(1<<16, ps)
	h := &CGStoreHandle{st: st}
	h.SetPortBlocks(128, cgDefaultBlockIdle, 512, nil)
	st.limits.maxPorts.Store(512)

	const inAddr = 0x64400005
	_, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	st.reservePort(sub, 1)
	ext, port, ok := st.allocPort(sub, 0, inAddr, 0, true, 1)
	if !ok {
		t.Fatal("deterministic allocation failed")
	}
	wantExt, lo, hi, _ := det.forward(inAddr)
	if ext != wantExt || port < lo || port > hi {
		t.Fatalf("deterministic mapping broken by PBA: got %08x:%d, want %08x in %d-%d",
			ext, port, wantExt, lo, hi)
	}
	if sub.nblocks.Load() != 0 {
		t.Fatal("PBA allocated a block in deterministic mode")
	}
}

// TestBlockExhaustionIsRefusedNotSilent: when an address has no free block
// left, allocation fails visibly rather than falling back to scattered ports —
// a fallback would put a subscriber outside every block it owns and break the
// log.
func TestBlockExhaustionIsRefusedNotSilent(t *testing.T) {
	// One address, biggest legal blocks, so the grid runs out quickly.
	st := blockRig(t, 4096, 4096)
	refused := 0
	for i := 0; i < 40; i++ {
		in := uint32(0x64400001 + i)
		_, sub, ok := st.subscriberAcquire(in, 0, 1)
		if !ok {
			break
		}
		if !st.reservePort(sub, 1) {
			break
		}
		_, p, ok := st.allocPort(sub, 0, in, 0, true, 1)
		if !ok {
			refused++
			continue
		}
		inside := false
		for j := 0; j < cgMaxSubBlocks; j++ {
			b := sub.blocks[j]
			if !b.empty() && p >= b.lo && p <= b.hi {
				inside = true
			}
		}
		if !inside {
			t.Fatalf("subscriber %d got port %d outside its blocks", i, p)
		}
	}
	if refused == 0 {
		t.Fatal("expected some subscribers to be refused once the grid was full")
	}
}

// TestBlockGridSlotIsOneWord documents the coincidence the allocator relies on:
// 64512 ports is exactly 1008 words of 64 bits, so a grid slot is one word.
func TestBlockGridSlotIsOneWord(t *testing.T) {
	if cgBlockSlots != cgPortWords {
		t.Fatalf("grid slots (%d) and port bitmap words (%d) have diverged; "+
			"allocBlock/freeBlock index used[] by slot and assume they are the same",
			cgBlockSlots, cgPortWords)
	}
	if cgPortsPerAddr/cgBlockGrain != cgBlockSlots {
		t.Fatalf("grid arithmetic is inconsistent: %d/%d != %d",
			cgPortsPerAddr, cgBlockGrain, cgBlockSlots)
	}
}

// TestBlockConstantsMatchConfig pins the dataplane's block constants against
// the config package's, which is where the sizing rules live and what
// validation and the docs quote. If these drift, a configuration validation
// accepted is one the allocator refuses at runtime — the failure mode this
// whole arrangement exists to prevent.
func TestBlockConstantsMatchConfig(t *testing.T) {
	if cgBlockGrain != config.PortBlockGrain {
		t.Errorf("grain: dataplane %d, config %d", cgBlockGrain, config.PortBlockGrain)
	}
	if cgMaxSubBlocks != config.MaxBlocksPerSubscriber {
		t.Errorf("blocks per subscriber: dataplane %d, config %d",
			cgMaxSubBlocks, config.MaxBlocksPerSubscriber)
	}
	if cgDefaultBlockSize != config.DefaultPortBlockSize {
		t.Errorf("default block size: dataplane %d, config %d",
			cgDefaultBlockSize, config.DefaultPortBlockSize)
	}
	if cgDefaultBlockIdle != config.DefaultBlockIdleTimeout {
		t.Errorf("default idle: dataplane %d, config %d",
			cgDefaultBlockIdle, config.DefaultBlockIdleTimeout)
	}
	if cgDefaultSubPorts != config.DefaultMaxPortsPerSubscriber {
		t.Errorf("default port cap: dataplane %d, config %d",
			cgDefaultSubPorts, config.DefaultMaxPortsPerSubscriber)
	}
	// The largest block config will accept must fit the grid on one address.
	if config.MaxPortBlockSize/cgBlockGrain > cgBlockSlots {
		t.Errorf("config permits a %d-port block, larger than one address's %d slots",
			config.MaxPortBlockSize, cgBlockSlots)
	}
}

func TestBlockSweepIsBounded(t *testing.T) {
	st := blockRig(t, 128, 512)
	for i := 0; i < 500; i++ {
		allocN(t, st, uint32(0x64400001+i), 1)
	}
	st.blkCursor.Store(0)
	st.sweepBlocks(5)
	if got := st.blkCursor.Load(); got != cgBlockSweepBudget {
		t.Fatalf("one sweep advanced the cursor to %d, want the budget %d", got, cgBlockSweepBudget)
	}
}

func BenchmarkBlockAllocReuse(b *testing.B) {
	st := blockRig(&testing.T{}, 128, 512)
	const inAddr = 0x64400001
	_, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	st.reservePort(sub, 1)
	st.allocPort(sub, 0, inAddr, 0, true, 1)
	ext := sub.pairAddr.Load()
	if ext == 0 {
		ext = sub.blkAddr.Load()
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, p, ok := st.allocPort(sub, ext, inAddr, 0, true, 1)
		if !ok {
			b.StopTimer()
			st.ports.free(ext, 0, true)
			b.Fatalf("allocation failed at i=%d", i)
		}
		st.ports.free(ext, p, true)
	}
}

// TestBlockFallsForwardWhenGridIsFull. Port occupancy alone is the wrong
// fullness test under block allocation: an address whose grid is fully claimed
// but whose ports are mostly free reports "not full", so pick returns it, the
// block allocation fails, and a new subscriber is refused outright — while
// other addresses in the pool sit idle. One subscriber sourcing from a prefix
// could lock out every newcomer hashed to that address.
func TestBlockFallsForwardWhenGridIsFull(t *testing.T) {
	// Two addresses, biggest legal blocks, so one grid fills fast.
	st := blockRig(t, 4096, 4096, 0xC6336401, 0xC6336402)

	seated, refused := 0, 0
	for i := 0; i < 40; i++ {
		in := uint32(0x64400001 + i)
		_, sub, ok := st.subscriberAcquire(in, 0, 1)
		if !ok {
			break
		}
		if !st.reservePort(sub, 1) {
			break
		}
		if _, _, ok := st.allocPort(sub, 0, in, 0, true, 1); ok {
			seated++
		} else {
			refused++
		}
	}
	// 1008 slots / 64 slots per 4096-port block = 15 blocks per address, 30 total.
	if seated < 20 {
		t.Fatalf("only %d subscribers were seated across two addresses (%d refused); "+
			"pick is not falling forward past a full grid", seated, refused)
	}

	// Every seated subscriber must be on an address it actually holds a block on.
	for i := 0; i < seated; i++ {
		in := uint32(0x64400001 + i)
		idx, ok := st.subLookup(subKey(in, 0))
		if !ok {
			continue
		}
		sub := st.subs.at(idx)
		if sub.nblocks.Load() == 0 {
			continue
		}
		if sub.blkAddr.Load() == 0 {
			t.Fatalf("subscriber %d holds a block but no address", i)
		}
	}
}

// TestBlockPlacementRotates: allocBlock used to key its scan off the PORT
// cursor, which nothing advances under block allocation — so it always returned
// the lowest free slot and handed a just-released block straight back to the
// next requester. That makes placement predictable and maximises the blast
// radius of any release/allocate race.
func TestBlockPlacementRotates(t *testing.T) {
	st := blockRig(t, 128, 512)
	var los []uint16
	for i := 0; i < 4; i++ {
		in := uint32(0x64400001 + i)
		allocN(t, st, in, 1)
		idx, _ := st.subLookup(subKey(in, 0))
		los = append(los, st.subs.at(idx).blocks[0].lo)
	}
	for i := 1; i < len(los); i++ {
		if los[i] == los[i-1] {
			t.Fatalf("consecutive subscribers got the same block start %d", los[i])
		}
	}
	if los[0] == los[len(los)-1] {
		t.Fatal("block placement did not advance across four allocations")
	}
}

// TestBlockOrderingPerSubscriber: a collector reconstructs ownership from the
// order of a subscriber's records, so an allocate must never arrive after the
// release that ends it. Sharding by subscriber is what buys this, and nothing
// asserted it.
func TestBlockOrderingPerSubscriber(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)

	const inAddr = 0x64400001
	buf := make([]NATLogEvent, 1<<16)
	var seq []NATLogKind

	for round := 0; round < 5; round++ {
		idx, sub, _ := st.subscriberAcquire(inAddr, 0, uint32(round*1000))
		st.reservePort(sub, uint32(round*1000))
		st.allocPort(sub, sub.pairAddr.Load(), inAddr, 0, true, uint32(round*1000))
		if sub.pairAddr.Load() == 0 {
			sub.pairAddr.Store(sub.blkAddr.Load())
		}
		sub.ports.Add(-1)
		st.subscriberRelease(idx)

		st.blkCursor.Store(0)
		st.sweepBlocks(uint32(round*1000 + 1))
		st.blkCursor.Store(0)
		st.sweepBlocks(uint32(round*1000 + cgDefaultBlockIdle + 2))

		n := h.DrainNATLog(buf)
		for _, e := range buf[:n] {
			if e.InAddr == inAddr {
				seq = append(seq, e.Kind)
			}
		}
	}

	if len(seq) < 4 {
		t.Fatalf("only %d records across five alloc/release rounds", len(seq))
	}
	// Strictly alternating: alloc, free, alloc, free...
	for i, k := range seq {
		want := NATLogBlockAlloc
		if i%2 == 1 {
			want = NATLogBlockFree
		}
		if k != want {
			t.Fatalf("record %d is %v, want %v — the sequence is %v, and a collector "+
				"replaying it would misattribute the block", i, k, want, seq)
		}
	}
}

// TestPinnedSubscriberIsNotRefusedOnAFullGrid is B1, and it is far more
// reachable than it looks.
//
// pick() honoured `want` unconditionally, skipping the grid-fullness test. A
// subscriber reaches that path whenever pairAddr is set but blkAddr is 0 — and
// releaseBlocks clears blkAddr while LEAVING pairAddr set, so this is every
// subscriber that idles out and comes back. If its old address's grid filled
// while it was away, every allocation for it failed permanently, reported as
// pool-exhausted against a pool with room.
func TestPinnedSubscriberIsNotRefusedOnAFullGrid(t *testing.T) {
	// Two addresses, big blocks so one grid fills quickly.
	st := blockRig(t, 4096, 4096, 0xC6336401, 0xC6336402)

	// Fill the FIRST address's grid completely.
	victimAddr := uint32(0xC6336401)
	filled := 0
	for i := 0; i < 200 && filled < 15; i++ {
		in := uint32(0x64500001 + i)
		_, sub, ok := st.subscriberAcquire(in, 0, 1)
		if !ok {
			break
		}
		if !st.reservePort(sub, 1) {
			break
		}
		// Pin each filler to the victim address so its grid is the one consumed.
		if _, _, ok := st.allocPort(sub, victimAddr, in, 0, true, 1); ok {
			filled++
		}
	}
	ap := st.ports.byIP[victimAddr]
	ap.mu.Lock()
	full := ap.blkN+64 > cgBlockSlots
	ap.mu.Unlock()
	if !full {
		t.Skipf("could not fill the victim grid (%d blocks placed)", filled)
	}

	// Our subscriber: paired to the now-full address, holding no blocks —
	// exactly the state releaseBlocks leaves behind.
	const in = 0x64400001
	_, sub, _ := st.subscriberAcquire(in, 0, 1)
	sub.pairAddr.Store(victimAddr)
	if sub.blkAddr.Load() != 0 || sub.nblocks.Load() != 0 {
		t.Fatal("test premise: the subscriber should hold no blocks")
	}
	st.reservePort(sub, 1)

	ext, port, ok := st.allocPort(sub, sub.pairAddr.Load(), in, 0, true, 1)
	if !ok {
		t.Fatal("a subscriber paired to a grid-full address was refused, with a " +
			"second address in the pool sitting idle — it would be refused forever")
	}
	if ext == victimAddr {
		t.Fatalf("allocated on the full address %08x", ext)
	}
	if port == 0 {
		t.Fatal("allocation reported success with no port")
	}
}

// TestPinnedSubscriberStaysPutWhenItHoldsBlocks: the fall-forward above must
// NOT loosen the pinning that matters. A subscriber holding blocks stays on
// their address, because its ranges are indices into that address's bitmap.
func TestPinnedSubscriberStaysPutWhenItHoldsBlocks(t *testing.T) {
	st := blockRig(t, 128, 512, 0xC6336401, 0xC6336402)
	const in = 0x64400001
	allocN(t, st, in, 1)

	idx, _ := st.subLookup(subKey(in, 0))
	sub := st.subs.at(idx)
	home := sub.blkAddr.Load()
	if home == 0 {
		t.Fatal("no block address recorded")
	}
	// Ask for the OTHER address explicitly; the subscriber must ignore it.
	other := uint32(0xC6336401)
	if home == other {
		other = 0xC6336402
	}
	st.reservePort(sub, 1)
	ext, _, ok := st.allocPort(sub, other, in, 0, true, 1)
	if !ok {
		t.Fatal("allocation failed")
	}
	if ext != home {
		t.Fatalf("a subscriber holding blocks on %08x was moved to %08x — its "+
			"ranges index the old address's bitmap", home, ext)
	}
}

// TestPortlessFirstFlowDoesNotStrandASubscriber: a subscriber whose FIRST flow
// is GRE or ESP takes allocPort's !hasPort early return, so it is paired by the
// non-block-aware allocator and ends up with pairAddr set and blkAddr 0 — the
// same state releaseBlocks leaves, and the same trap. Its later TCP/UDP traffic
// must still find a block somewhere.
func TestPortlessFirstFlowDoesNotStrandASubscriber(t *testing.T) {
	st := blockRig(t, 128, 512, 0xC6336401, 0xC6336402)
	const in = 0x64400001

	// A portless first flow: consumes no port, but pairs the subscriber.
	_, sub, _ := st.subscriberAcquire(in, 0, 1)
	st.reservePort(sub, 1)
	ext, port, ok := st.allocPort(sub, 0, in, 0, false /* hasPort */, 1)
	if !ok {
		t.Fatal("portless allocation failed")
	}
	if port != 0 {
		t.Fatalf("a portless allocation consumed port %d", port)
	}
	sub.pairAddr.CompareAndSwap(0, ext)
	if sub.blkAddr.Load() != 0 {
		t.Fatal("a portless allocation took a block")
	}

	// Now a port-bearing flow from the same subscriber.
	st.reservePort(sub, 1)
	got, p, ok := st.allocPort(sub, sub.pairAddr.Load(), in, 0, true, 1)
	if !ok {
		t.Fatal("a subscriber whose first flow was portless could not get a block")
	}
	if p == 0 {
		t.Fatal("no port allocated")
	}
	idx, _ := st.subLookup(subKey(in, 0))
	s2 := st.subs.at(idx)
	inside := false
	for i := 0; i < cgMaxSubBlocks; i++ {
		b := s2.blocks[i]
		if !b.empty() && p >= b.lo && p <= b.hi {
			inside = true
		}
	}
	if !inside {
		t.Fatalf("port %d on %08x is outside every block the subscriber owns", p, got)
	}
}
