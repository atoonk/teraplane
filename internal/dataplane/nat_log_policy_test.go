package dataplane

// Slice E, store half: interim re-logging, the teardown drain, and the refusal
// events. These are what make the log trustworthy rather than merely present.

import (
	"sync"
	"testing"
	"time"
)

// TestInterimReLogRestatesLiveBlocks is the loss insurance. Over UDP a lost
// allocation record leaves a subscriber unattributable for the whole life of
// its block; restating live blocks means every archive window holds at least
// one record for each.
func TestInterimReLogRestatesLiveBlocks(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(4096)

	allocN(t, st, 0x64400001, 1)
	allocN(t, st, 0x64400002, 1)
	buf := make([]NATLogEvent, 256)
	h.DrainNATLog(buf) // discard the allocation records

	if n := h.InterimReLog(1024); n != 2 {
		t.Fatalf("interim re-log emitted %d records for 2 live blocks, want 2", n)
	}
	got := h.DrainNATLog(buf)
	if got != 2 {
		t.Fatalf("drained %d interim records, want 2", got)
	}
	seen := map[uint32]bool{}
	for _, e := range buf[:got] {
		if e.Kind != NATLogBlockActive {
			t.Fatalf("interim record kind = %v, want block-active", e.Kind)
		}
		if e.PortLo == 0 || e.PortHi < e.PortLo {
			t.Fatalf("interim record carries a nonsense range %d-%d", e.PortLo, e.PortHi)
		}
		if e.ExtAddr == 0 {
			t.Fatal("interim record has no external address; it would not resolve")
		}
		seen[e.InAddr] = true
	}
	if !seen[0x64400001] || !seen[0x64400002] {
		t.Fatalf("interim re-log missed a subscriber: %v", seen)
	}
}

// TestInterimReLogMatchesTheAllocationRecord: a restatement that disagreed with
// the original would be worse than none — the collector would hold two
// conflicting answers for the same block.
func TestInterimReLogMatchesTheAllocationRecord(t *testing.T) {
	st := blockRig(t, 256, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(4096)

	allocN(t, st, 0x64400001, 1)
	buf := make([]NATLogEvent, 64)
	n := h.DrainNATLog(buf)
	if n != 1 {
		t.Fatalf("expected one allocation record, got %d", n)
	}
	alloc := buf[0]

	h.InterimReLog(1024)
	n = h.DrainNATLog(buf)
	if n != 1 {
		t.Fatalf("expected one interim record, got %d", n)
	}
	interim := buf[0]

	if interim.InAddr != alloc.InAddr || interim.ExtAddr != alloc.ExtAddr ||
		interim.PortLo != alloc.PortLo || interim.PortHi != alloc.PortHi ||
		interim.VRF != alloc.VRF {
		t.Fatalf("interim record disagrees with the allocation it restates:\n alloc: %+v\ninterim: %+v",
			alloc, interim)
	}
}

// TestInterimReLogIsPacedByBudget: at a million subscribers an unpaced pass is a
// million records in one tick, which is the spike the whole design avoids.
func TestInterimReLogIsPacedByBudget(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)
	const subs = 100
	for i := 0; i < subs; i++ {
		allocN(t, st, uint32(0x64400001+i), 1)
	}
	h.DrainNATLog(make([]NATLogEvent, 1<<16))

	if n := h.InterimReLog(10); n > 10 {
		t.Fatalf("a budget of 10 emitted %d records", n)
	}
}

// TestInterimReLogCoversEveryoneOverAFullPass: paced only helps if the walk
// eventually reaches everyone.
func TestInterimReLogCoversEveryoneOverAFullPass(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)
	const subs = 50
	for i := 0; i < subs; i++ {
		allocN(t, st, uint32(0x64400001+i), 1)
	}
	buf := make([]NATLogEvent, 1<<16)
	h.DrainNATLog(buf)

	seen := map[uint32]bool{}
	for i := 0; i < subs*2; i++ { // enough steps for a full pass at budget 1
		h.InterimReLog(1)
		n := h.DrainNATLog(buf)
		for _, e := range buf[:n] {
			seen[e.InAddr] = true
		}
	}
	if len(seen) != subs {
		t.Fatalf("a full pass restated %d of %d subscribers", len(seen), subs)
	}
}

// TestInterimReLogSilentWithoutBlocksOrLogging: nothing to restate, nothing
// emitted — the walk must not cost anything when it has no work.
func TestInterimReLogSilentWithoutBlocksOrLogging(t *testing.T) {
	// Logging off.
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	allocN(t, st, 0x64400001, 1)
	if n := h.InterimReLog(1024); n != 0 {
		t.Fatalf("interim re-log emitted %d records with logging off", n)
	}

	// PBA off.
	st2 := blockRig(t, 0, 512)
	h2 := &CGStoreHandle{st: st2}
	h2.EnableNATLogging(1024)
	allocN(t, st2, 0x64400001, 5)
	if n := h2.InterimReLog(1024); n != 0 {
		t.Fatalf("interim re-log emitted %d records with no port blocks", n)
	}
}

// TestDrainForShutdownReleasesEveryBlock. Without this a store replacement
// leaves every open block with an allocation record and no matching release, so
// a collector's view of who holds what diverges from reality permanently.
func TestDrainForShutdownReleasesEveryBlock(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)

	const subs = 5
	for i := 0; i < subs; i++ {
		allocN(t, st, uint32(0x64400001+i), 200) // two blocks each
	}
	buf := make([]NATLogEvent, 1<<16)
	allocs := h.DrainNATLog(buf)
	if allocs != subs*2 {
		t.Fatalf("expected %d allocation records, got %d", subs*2, allocs)
	}
	held := map[[3]uint32]bool{}
	for _, e := range buf[:allocs] {
		held[[3]uint32{e.InAddr, uint32(e.PortLo), uint32(e.PortHi)}] = true
	}

	if n := h.DrainForShutdown(nil); n != subs*2 {
		t.Fatalf("teardown released %d blocks, want %d", n, subs*2)
	}
	frees := h.DrainNATLog(buf)
	if frees != subs*2 {
		t.Fatalf("teardown emitted %d release records for %d live blocks — a collector "+
			"would still believe those blocks are held", frees, subs*2)
	}
	for _, e := range buf[:frees] {
		if e.Kind != NATLogBlockFree {
			t.Fatalf("teardown record kind = %v, want block-free", e.Kind)
		}
		k := [3]uint32{e.InAddr, uint32(e.PortLo), uint32(e.PortHi)}
		if !held[k] {
			t.Fatalf("release record %v does not match any allocation", k)
		}
		delete(held, k)
	}
	if len(held) != 0 {
		t.Fatalf("%d allocations were never released", len(held))
	}

	// And the blocks really are back: the state matches the records.
	if live := st.blkLive.Load(); live != 0 {
		t.Fatalf("%d blocks still held after the teardown drain", live)
	}
}

// TestDrainForShutdownIsIdempotent: calling it twice must not invent releases
// for blocks that are already gone.
func TestDrainForShutdownIsIdempotent(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(4096)
	allocN(t, st, 0x64400001, 1)
	h.DrainNATLog(make([]NATLogEvent, 64))

	if n := h.DrainForShutdown(nil); n != 1 {
		t.Fatalf("first drain released %d, want 1", n)
	}
	if n := h.DrainForShutdown(nil); n != 0 {
		t.Fatalf("second drain released %d, want 0", n)
	}
}

// TestQuotaEventCarriesTheLimit: a refusal that does not say what the limit was
// tells an operator something broke without saying what to change.
func TestQuotaEventCarriesTheLimit(t *testing.T) {
	st := blockRig(t, 128, 128) // one block, 128 ports
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(4096)

	const inAddr = 0x64400001
	// Fill the quota, then ask for one more.
	for i := 0; i < 200; i++ {
		_, sub, ok := st.subscriberAcquire(inAddr, 0, 1)
		if !ok {
			break
		}
		if !st.reservePort(sub, 1) {
			break // the refusal we are here for
		}
		st.allocPort(sub, sub.pairAddr.Load(), inAddr, 0, true, 1)
		if sub.pairAddr.Load() == 0 {
			sub.pairAddr.Store(sub.blkAddr.Load())
		}
	}

	buf := make([]NATLogEvent, 4096)
	n := h.DrainNATLog(buf)
	var quota *NATLogEvent
	for i := 0; i < n; i++ {
		if buf[i].Kind == NATLogQuota {
			quota = &buf[i]
			break
		}
	}
	if quota == nil {
		t.Fatal("exceeding max-ports-per-subscriber emitted no quota event")
	}
	if quota.Limit != 128 {
		t.Fatalf("quota event reports limit %d, want the configured 128", quota.Limit)
	}
	if quota.InAddr != inAddr {
		t.Fatalf("quota event names %08x, want the refused subscriber %08x", quota.InAddr, inAddr)
	}
}

// TestExhaustionEventWhenThePoolRunsOut: the operator-facing signal that a pool
// needs more addresses.
func TestExhaustionEventWhenThePoolRunsOut(t *testing.T) {
	// One address, one big block each, so the grid runs out fast.
	st := blockRig(t, 4096, 4096)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)

	for i := 0; i < 40; i++ {
		in := uint32(0x64400001 + i)
		_, sub, ok := st.subscriberAcquire(in, 0, 1)
		if !ok {
			break
		}
		if !st.reservePort(sub, 1) {
			continue
		}
		// mappingFor is what reports exhaustion, so go through it.
		st.mappingFor(cgCreateReq{Proto: protoUDP, InAddr: in, InPort: uint16(1000 + i), NowSec: 1}, sub)
	}

	buf := make([]NATLogEvent, 1<<16)
	n := h.DrainNATLog(buf)
	found := false
	for i := 0; i < n; i++ {
		if buf[i].Kind == NATLogPoolExhaust {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("filling the pool emitted no exhaustion event; an operator would " +
			"see refusals with nothing explaining them")
	}
}

// TestRefusalEventsSilentWithoutLogging: no sink, no events, no cost.
func TestRefusalEventsSilentWithoutLogging(t *testing.T) {
	st := blockRig(t, 128, 128)
	h := &CGStoreHandle{st: st}
	for i := 0; i < 200; i++ {
		_, sub, ok := st.subscriberAcquire(0x64400001, 0, 1)
		if !ok {
			break
		}
		if !st.reservePort(sub, 1) {
			break
		}
		st.allocPort(sub, 0, 0x64400001, 0, true, 1)
	}
	if got := h.NATLogStats(); got.Emitted != 0 {
		t.Fatalf("refusal events were produced with logging off: %+v", got)
	}
}

// TestInterimReLogBudgetNeverExceedsOnePass pins the bug the tests above found:
// a budget larger than the table used to wrap and restate the same subscribers
// repeatedly, so a small table with a generous budget produced hundreds of
// duplicate records for one block.
func TestInterimReLogBudgetNeverExceedsOnePass(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)
	allocN(t, st, 0x64400001, 1)
	allocN(t, st, 0x64400002, 1)
	h.DrainNATLog(make([]NATLogEvent, 1<<16))

	for _, budget := range []int{2, 100, 10000, 1 << 20} {
		if n := h.InterimReLog(budget); n != 2 {
			t.Fatalf("budget %d emitted %d records for 2 live blocks, want 2", budget, n)
		}
		h.DrainNATLog(make([]NATLogEvent, 1<<16))
	}
}

// --- regressions from the code review -------------------------------------

// TestRefusalFloodCannotEraseBlockRecords is the log-suppression attack.
//
// A subscriber reaching its own limit — trivial and self-inflicted — used to
// emit one refusal event per new-flow PACKET. The buffer shards by subscriber,
// so that flood filled its shard in microseconds and every event landing there
// for the rest of the drain interval was dropped, INCLUDING the port-block
// records of every other subscriber in the shard. Sixteen chosen inside
// addresses cover all sixteen shards and blank the attribution stream for the
// whole box.
//
// Two defences, both tested here: one refusal per subscriber per second at the
// source, and refusal events may only ever fill half a shard.
func TestRefusalFloodCannotEraseBlockRecords(t *testing.T) {
	st := blockRig(t, 128, 128) // a 128-port cap: easy to sit at the limit
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1024)

	const attacker = 0x64400001
	// Fill the attacker's quota.
	allocN(t, st, attacker, 128)
	h.DrainNATLog(make([]NATLogEvent, 4096))

	// Now flood: thousands of refused allocations in the same second.
	for i := 0; i < 20000; i++ {
		_, sub, ok := st.subscriberAcquire(attacker, 0, 500)
		if !ok {
			continue
		}
		st.reservePort(sub, 500)
	}

	// A victim allocates a block in the same window.
	victim := uint32(attacker)
	for cand := uint32(0x64400002); cand < 0x64400200; cand++ {
		if mix32(cand)&(natLogShards-1) == mix32(attacker)&(natLogShards-1) {
			victim = cand
			break
		}
	}
	if victim == attacker {
		t.Skip("no colliding victim address found")
	}
	allocN(t, st, victim, 1)

	buf := make([]NATLogEvent, 8192)
	n := h.DrainNATLog(buf)
	refusals, victimBlocks := 0, 0
	for _, e := range buf[:n] {
		switch {
		case e.Kind == NATLogQuota || e.Kind == NATLogPoolExhaust:
			refusals++
		case e.InAddr == victim:
			victimBlocks++
		}
	}
	if victimBlocks == 0 {
		t.Fatalf("a refusal flood erased the victim's block record: %d refusals, "+
			"%d victim records in %d events (dropped %d)",
			refusals, victimBlocks, n, h.NATLogStats().Dropped)
	}
	if refusals > 5 {
		t.Fatalf("20000 refusals in one second produced %d records; the source-side "+
			"suppression is not working", refusals)
	}
}

// TestRefusalIsReportedOncePerSecond: suppression must not silence the signal
// entirely — an operator still needs to see that a subscriber is being refused.
func TestRefusalIsReportedOncePerSecond(t *testing.T) {
	st := blockRig(t, 128, 128)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(4096)
	const inAddr = 0x64400001
	allocN(t, st, inAddr, 128)
	h.DrainNATLog(make([]NATLogEvent, 4096))

	buf := make([]NATLogEvent, 4096)
	for _, sec := range []uint32{100, 100, 100, 101, 102} {
		_, sub, _ := st.subscriberAcquire(inAddr, 0, sec)
		if sub != nil {
			st.reservePort(sub, sec)
		}
	}
	n := h.DrainNATLog(buf)
	perSec := map[uint32]int{}
	for _, e := range buf[:n] {
		if e.Kind == NATLogQuota {
			perSec[e.NowSec]++
		}
	}
	if len(perSec) != 3 {
		t.Fatalf("refusals across 3 distinct seconds produced records in %d: %v", len(perSec), perSec)
	}
	for sec, c := range perSec {
		if c != 1 {
			t.Errorf("second %d produced %d refusal records, want 1", sec, c)
		}
	}
}

// TestQuotaEventIsTimestamped: a record stamped at store construction is hours
// stale on a long-running box and invisible in a collector's recent view.
func TestQuotaEventIsTimestamped(t *testing.T) {
	st := blockRig(t, 128, 128)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(4096)
	const inAddr = 0x64400001
	allocN(t, st, inAddr, 128)
	h.DrainNATLog(make([]NATLogEvent, 4096))

	_, sub, _ := st.subscriberAcquire(inAddr, 0, 4242)
	st.reservePort(sub, 4242)
	buf := make([]NATLogEvent, 64)
	n := h.DrainNATLog(buf)
	for _, e := range buf[:n] {
		if e.Kind == NATLogQuota {
			if e.NowSec != 4242 {
				t.Fatalf("quota record stamped %d, want 4242", e.NowSec)
			}
			return
		}
	}
	t.Fatal("no quota record")
}

// TestInjectedEventIsTimestamped: `teractl test nat logging` must not produce a
// record dated at boot — that is the one command an operator runs to prove the
// pipeline works, and they look for it in the collector's recent view.
func TestInjectedEventIsTimestamped(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(64)
	// A store built an hour ago: the point is that the record is stamped NOW
	// and not at that epoch, which is exactly the case on a long-running box.
	st.epoch -= int64(time.Hour)

	if !h.InjectNATLogEvent(NATLogEvent{Kind: NATLogBlockActive, InAddr: 0xC0000200}) {
		t.Fatal("injection refused")
	}
	buf := make([]NATLogEvent, 8)
	if n := h.DrainNATLog(buf); n != 1 {
		t.Fatalf("drained %d, want 1", n)
	}
	if got := buf[0].NowSec; got < 3500 || got > 3700 {
		t.Fatalf("injected record stamped at +%ds; the store epoch is an hour ago, "+
			"so a record stamped now should be near +3600", got)
	}
}

// TestDisablingBlocksReleasesThem. With PBA off the hold-down sweep returns
// immediately, so nothing would ever release what was already held: grid slots
// stay claimed forever, the per-port allocator hands those ports to other
// subscribers while the collector still believes the original owner has them,
// and subscriberRelease refuses to free a record holding blocks — so the
// subscriber slab leaks without bound on a live edit.
func TestDisablingBlocksReleasesThem(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)

	const subs = 5
	for i := 0; i < subs; i++ {
		allocN(t, st, uint32(0x64400001+i), 1)
	}
	buf := make([]NATLogEvent, 1<<16)
	h.DrainNATLog(buf)
	if st.blkLive.Load() != subs {
		t.Fatalf("%d blocks live, want %d", st.blkLive.Load(), subs)
	}

	h.SetPortBlocks(0, 0, 0, nil) // the operator removes port-block-size

	if got := st.blkLive.Load(); got != 0 {
		t.Fatalf("%d blocks still held after PBA was turned off", got)
	}
	frees := 0
	n := h.DrainNATLog(buf)
	for _, e := range buf[:n] {
		if e.Kind == NATLogBlockFree {
			frees++
		}
	}
	if frees != subs {
		t.Fatalf("turning PBA off emitted %d release records for %d blocks", frees, subs)
	}
	// A subscriber that has since drained must now be reclaimable, where before
	// this fix it was pinned in the slab forever by a block nothing would free.
	for i := 0; i < subs; i++ {
		in := uint32(0x64400001 + i)
		idx, ok := st.subLookup(subKey(in, 0))
		if !ok {
			continue // already gone
		}
		sub := st.subs.at(idx)
		if sub.nblocks.Load() != 0 {
			t.Fatalf("subscriber %d still holds %d blocks with PBA off — its record "+
				"can never be freed and the slab leaks", i, sub.nblocks.Load())
		}
		// Drain it and confirm the record can now go.
		sub.ports.Store(0)
		sub.sessions.Store(1)
		st.subscriberRelease(idx)
		if _, still := st.subLookup(subKey(in, 0)); still {
			t.Fatalf("a drained subscriber %d could not be reclaimed after PBA was "+
				"turned off", i)
		}
	}
}

// TestInterimReLogRaceWithSweep is the concurrency the previous tests
// structurally could not reach: the interim walk runs on the control plane
// while workers churn sessions and the sweep reaps subscriber records.
//
// subSlab.free zeroes the whole record — INCLUDING the block lock word — under
// the stripe lock only. A walk that took just the block lock raced that memset:
// the lock could be reset under a holder, and after slot reuse the walk would
// emit block-active records naming a different subscriber. Run under -race.
func TestInterimReLogRaceWithSweep(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Workers: churn subscribers in and out.
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				in := uint32(0x64400001 + (i+w*97)%64)
				idx, sub, ok := st.subscriberAcquire(in, 0, uint32(i))
				if !ok {
					continue
				}
				if st.reservePort(sub, uint32(i)) {
					st.allocPort(sub, sub.pairAddr.Load(), in, 0, true, uint32(i))
					sub.ports.Add(-1)
				}
				st.subscriberRelease(idx)
			}
		}(w)
	}
	// Sweeper: reaps drained subscribers.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			st.sweepBlocks(uint32(i * 1000))
		}
	}()
	// Control plane: the interim walk and the drain.
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]NATLogEvent, 4096)
		for {
			select {
			case <-stop:
				return
			default:
			}
			h.InterimReLog(64)
			h.DrainNATLog(buf)
		}
	}()

	time.Sleep(400 * time.Millisecond)
	close(stop)
	wg.Wait()
}

// TestExhaustionRefusalsSurviveRecordRecycling is the second security round's
// top finding, and it is the FIRST round's log-suppression attack reached
// through a door the first fix did not cover.
//
// The per-subscriber limiter lived on the subscriber record. On the exhaustion
// path a refused create unwinds and subscriberRelease frees that record —
// sessions, ports and blocks are all zero — which zeroes its refusal clock. The
// next packet from the same inside address made a fresh record with a fresh
// clock and emitted again, so it was one refusal record per new-flow PACKET
// from a SINGLE address: the original flood at a sixteenth of the cost.
//
// The quota refusals the first round fixed stay fixed, because those leave the
// record alive and so keep their clock. Only exhaustion recycles, and that is
// the path an attacker can actually drive.
func TestExhaustionRefusalsSurviveRecordRecycling(t *testing.T) {
	// A pool with no room at all: every allocation is an exhaustion refusal.
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: []uint32{0xC6336401}, PortLo: 1024, PortHi: 1024}}, nil)
	st := newCGStore(1<<12, ps)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)

	// Take the single available port so nothing else can be allocated.
	st.ports.byIP[0xC6336401].take(1024)

	const packets = 500
	const in = uint32(0x64400001)
	for i := 0; i < packets; i++ {
		// Exactly what a retransmitting host produces: create, refuse, unwind,
		// free the record, repeat. All within one store-second.
		idx, sub, ok := st.subscriberAcquire(in, 0, 7)
		if !ok {
			continue
		}
		if st.reservePort(sub, 7) {
			if _, _, allocated := st.allocPort(sub, 0, in, 0, true, 7); !allocated {
				sub.ports.Add(-1)
			}
			st.notifyAllocFailure(sub, in, 0, 7)
		}
		st.subscriberRelease(idx)
	}

	buf := make([]NATLogEvent, 4096)
	refusals := 0
	for {
		n := h.DrainNATLog(buf)
		if n == 0 {
			break
		}
		for _, e := range buf[:n] {
			if e.Kind == NATLogPoolExhaust {
				refusals++
			}
		}
	}
	if refusals > 1 {
		t.Fatalf("%d exhaustion records from %d packets in ONE second by one "+
			"inside address: the limiter is reset by the record recycling it is "+
			"supposed to be limiting, so a single host floods the buffer",
			refusals, packets)
	}
	if refusals == 0 {
		t.Error("no refusal record at all; the limiter suppressed the first one too")
	}
}

// TestInterimReLogConcurrentWalkersShareOnePass: two callers of the walk must
// not lose each other's progress.
//
// The cursor was read, walked from locally and stored back. Two walkers that
// overlapped both started from the same position, and whichever stored last
// set the cursor back: slots at the low end were restated twice and the same
// number at the high end were not reached in that pass. The daemon runs one
// walker per logger, so this bit only a caller that stepped the walk beside a
// live logger (the scale test in internal/runner did, and failed about one run
// in eight under load), but a pass that skips subscribers is the one thing the
// walk exists to prevent, so the cursor now hands each caller its own slice.
//
// Eight walkers take 25 steps of 5 slots: exactly one pass over 1000 slots.
// Every subscriber must be restated exactly once.
func TestInterimReLogConcurrentWalkersShareOnePass(t *testing.T) {
	st := blockRig(t, 64, 64)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)
	const subs = 1000
	for i := 0; i < subs; i++ {
		allocN(t, st, uint32(0x64400001+i), 1)
	}
	if wm := st.subs.watermark(); wm != subs {
		t.Fatalf("slab watermark %d, want %d: the arithmetic below assumes one slot per subscriber", wm, subs)
	}
	buf := make([]NATLogEvent, 1<<16)
	h.DrainNATLog(buf)

	const walkers, steps, budget = 8, 25, 5
	start := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < walkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for s := 0; s < steps; s++ {
				h.InterimReLog(budget)
			}
		}()
	}
	close(start)
	wg.Wait()

	n := h.DrainNATLog(buf)
	times := map[uint32]int{}
	for _, e := range buf[:n] {
		if e.Kind == NATLogBlockActive {
			times[e.InAddr]++
		}
	}
	twice := 0
	for _, c := range times {
		if c > 1 {
			twice++
		}
	}
	if len(times) != subs || twice != 0 {
		t.Fatalf("one pass by %d walkers restated %d of %d subscribers, %d of them more than once (%d records)",
			walkers, len(times), subs, twice, n)
	}
}
