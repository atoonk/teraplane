package dataplane

// The companion to the 100 GbE hour: the same lifecycle, under -race.
//
// The wire soak proves the system survives an hour of real churn, but it is one
// process on one machine with no race detector attached. A data race that
// corrupts one session in ten million is invisible there, and it is exactly the
// failure this feature cannot have: a corrupted mapping misdelivers return
// traffic, and a corrupted subscriber record bills it to the wrong customer.
//
// The surface under test is the sweep's continuation state -- cgWheel.pending,
// marked and cleared under the shard lock, walked by sweepPending from the control
// plane a chunk at a time, with the lock free in between, while the forwarders
// create sessions in the same wheels and an operator clears them. Shared slots
// with a bitmap between the visits is the shape that hides a race, so it is driven
// as hard as the iteration budget allows.
//
// The concurrency model is production's, not a convenient one: N forwarders,
// each single-threaded exactly as a worker is, all sharing ONE store. That is
// where the locking has to be right. A test that drove one forwarder from many
// goroutines would be testing a configuration that never ships.
//
// Bounded by iterations rather than wall clock, so the same work happens on a
// loaded box and an idle one and two runs can be compared. Skipped under -short.

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/robustness"
)

// soakInject is inject() without the *testing.T. The helpers in this package
// take a T for Fatal, which may only be called from the goroutine running the
// test; this one reports failure by return value so the datapath can be driven
// from worker goroutines.
func soakInject(dp *Dataplane, port uint16, pkt []byte) bool {
	id, ok := dp.Pool.Alloc()
	if !ok {
		return false
	}
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), port)
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	return true
}

func TestCGNATRaceSoak(t *testing.T) {
	if testing.Short() {
		t.Skip("race soak: -short")
	}

	const (
		iters    = 25000 // packets per forwarder
		workers  = 4
		subSpace = 200 // inside hosts, well inside the masquerade /24
		maxSess  = 1 << 16
	)

	// One store, small pool, small subscriber space: every actor contends for the
	// same external address, the same block grid rows and the same subscribers.
	// A roomy pool would let each worker settle into its own corner and prove
	// nothing about sharing.
	h := NewCGStore(maxSess, wholeRange(natExt), nil)
	h.SetPortBlocks(128, 1, 512, nil)
	h.EnableNATLogging(4096)

	dps := make([]*Dataplane, workers)
	for i := range dps {
		cfg := NATConfig{
			Roles: map[uint16]uint8{0: natInside, 1: natOutside},
			Masquerade: []NATMasqRule{{Name: "lan-out",
				Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
		}
		cfg.SetCGStore(h)
		dps[i] = natRig(t, cfg)
	}

	base := robustness.Take()

	var (
		wg      sync.WaitGroup // the producing actors
		dwg     sync.WaitGroup // the log consumer, which must outlive them
		sent    atomic.Int64
		logged  atomic.Int64
		sweeps  atomic.Int64
		cleared atomic.Int64
		overCap atomic.Int64
		stop    atomic.Bool
		// producersDone releases the log consumer. It cannot simply count
		// iterations: see the comment on the drain actor.
		producersDone atomic.Bool
	)
	actor := func(fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}

	// The sweep's clock, see below. It is far ahead of the store's, and the sweep's
	// cursor has to make up for that first: a turn of the wheel, a quarter of it
	// a call. New sessions are filed where the cursor is. A clear and a tick of the
	// sweep take turns, and under the race detector a clear is so much the longer
	// one that the sweep gets about one tick for each clear. Without this head
	// start, before anything else runs, the sweep would spend those ticks on the
	// way, and the clears would have taken every session before it was on time.
	simBase := uint32(time.Now().Unix())
	for range 64 {
		h.SweepSessionsAt(simBase)
	}

	// The datapath: real packets through real forwarders, creating real sessions,
	// subscribers and port blocks. Source ports advance so every packet is a new
	// flow, which is what keeps the allocator and the wheel busy rather than
	// merely refreshing one mapping.
	for w := 0; w < workers; w++ {
		w, dp := w, dps[w]
		actor(func() {
			for i := 0; i < iters && !stop.Load(); i++ {
				src := uint32(0x0a000001 + (i*workers+w)%subSpace)
				sport := uint16(1024 + (i*7+w)%40000)
				if soakInject(dp, 0, mkL4(src, wanHost, protoUDP, sport, 53)) {
					sent.Add(1)
				}
			}
		})
	}

	// The control plane, sweeping against a clock that ADVANCES. Sweeping at the
	// real time would reclaim nothing -- the wall clock barely moves inside a
	// test, so no session reaches its timeout and the expiry path, which is the
	// code this round changed, would never run at all. Driving it from a clock
	// that runs ahead means sessions expire continuously while the datapath is
	// still creating them, which is the contention this test exists to find:
	// sweepSessions and sweepPending walking the wheels and the pending bitmap
	// while four forwarders insert into the same slots.
	//
	// A slot of the wheel a call: a new session is filed where the sweep's cursor
	// is, so each call comes to what was made since the last but one. With a clock
	// that moved a tenth of a second a call the cursor took eighty calls for a
	// slot, and whether the sweep ended anything before the clears had taken it
	// all was a matter of which actor ran first.
	actor(func() {
		for i := 0; i < iters && !stop.Load(); i++ {
			at := simBase + uint32(i)*cgTickSec
			sweeps.Add(int64(h.SweepSessionsAt(at)))
			h.SweepBlocksAt(at)
		}
	})

	// The log drain: a consumer on the event ring while allocation and release
	// are producing into it from four forwarders at once.
	//
	// It runs until the producers stop, NOT for a fixed number of iterations.
	// DrainNATLog is non-blocking, so the original `for i := 0; i < iters` loop
	// was a spin: it burned all 25,000 turns in 1.7 ms of a 495 ms soak, then
	// exited while the run was still 99.7% ahead of it. It collected whatever
	// happened to exist in that 1.7 ms window (about 200 records, leaving 598
	// in the ring), and when the scheduler put that window before the first
	// block allocation it collected nothing and the "did no work" floor failed
	// the test. That is roughly 1 run in 10, and it was never the product: the
	// store emitted every record and dropped none in the failing runs too.
	dwg.Add(1)
	go func() {
		defer dwg.Done()
		buf := make([]NATLogEvent, 256)
		for {
			n := h.DrainNATLog(buf)
			logged.Add(int64(n))
			if n > 0 {
				continue
			}
			// Empty. Stop only once the producers have finished AND one last
			// pass comes back empty, so the tail of the run is never left in
			// the ring.
			if producersDone.Load() {
				logged.Add(int64(h.DrainNATLog(buf)))
				return
			}
			runtime.Gosched()
		}
	}()

	// Every observability path the management API can reach while the table moves
	// underneath it, plus the continuous accounting invariant: neither ports nor
	// grid slots can report more in use than exist. If a concurrent free
	// double-counts or an alloc is lost, utilization goes impossible before
	// anything else visible breaks -- and impossible utilization is also what an
	// operator's capacity alarm reads.
	actor(func() {
		for i := 0; i < iters && !stop.Load(); i++ {
			for _, ps := range h.Stats().Ports {
				if ps.Used > ps.Cap || (ps.BlocksCap > 0 && ps.BlocksUsed > ps.BlocksCap) {
					overCap.Add(1)
				}
			}
			h.NATBlockStats()
			h.Subscribers(16)
			h.Refusals()
		}
	})

	// The operator, doing the most destructive available thing mid-flight. Clear
	// releases blocks and their ports, and a session created in that window must
	// not be handed a port from a range being freed.
	actor(func() {
		for i := 0; i < iters/200 && !stop.Load(); i++ {
			cleared.Add(int64(h.Clear(0, nil)))
		}
	})

	wg.Wait()
	stop.Store(true)
	producersDone.Store(true)
	dwg.Wait()

	if overCap.Load() != 0 {
		t.Errorf("%d observations saw more ports or grid slots in use than exist: "+
			"port or block accounting is not safe against concurrent alloc/free",
			overCap.Load())
	}

	// Everything has stopped, so the table must empty. A race that leaks a
	// session or a block leaves a residue here even when it never corrupted a
	// value anyone read, which makes this the most sensitive assertion in the
	// test. Swept at a time past every timeout because the wall clock does not
	// advance in a tight loop; bounded iterations, so a sweep that cannot make
	// progress fails the test instead of hanging it.
	future := simBase + iters*cgTickSec + 3600 // past where the sweep's clock has come to
	drained := false
	for i := 0; i < 4000 && !drained; i++ {
		h.SweepSessionsAt(future)
		h.SweepBlocksAt(future)
		drained = h.Stats().Active == 0 && h.NATBlockStats().Live == 0
	}
	// No stale index -> slab reference. This is the failure the old Clear caused
	// directly: it freed slab entries that were still linked into their wheel
	// slots, so a later sweep would walk a chain through a freed -- and by then
	// possibly reallocated -- index. Assert the registry is genuinely empty
	// rather than merely reporting zero sessions.
	st := h.st
	stale, staleSlots := 0, 0
	for shard := range st.wheels {
		for slot, head := range st.wheels[shard].slots {
			if head != cgNil {
				staleSlots++
				for idx, n := head, 0; idx != cgNil && n < 64; n++ {
					stale++
					idx = st.sessions.at(idx).wheelNext
				}
				_ = slot
			}
		}
		for _, w := range st.wheels[shard].pending {
			if w != 0 {
				staleSlots++
			}
		}
	}
	if stale != 0 || staleSlots != 0 {
		t.Errorf("after a full drain the wheel still links %d session(s) across "+
			"%d slot/pending positions: a freed slab entry reachable from the "+
			"wheel is what lets a later sweep walk a reallocated index",
			stale, staleSlots)
	}
	// Ports, mappings and subscribers release exactly once too -- blocks are
	// covered by the drain above. A counter that released twice goes negative or
	// under-reports; one that never released stays positive.
	for addr, ps := range h.Stats().Ports {
		if ps.Used != 0 {
			t.Errorf("%d port(s) still held on %08x after a full drain", ps.Used, addr)
		}
	}
	if live, _, _ := h.Mappings(); live != 0 {
		t.Errorf("%d mapping(s) survived a full drain", live)
	}

	if !drained {
		t.Errorf("after the churn stopped: %d sessions and %d blocks never came "+
			"back across 4000 sweeps at a time an hour past every timeout",
			h.Stats().Active, h.NATBlockStats().Live)
	}

	// EXACTLY ONCE. Every session created must be reclaimed by exactly one of the
	// two paths -- expiry or operator clear -- and by only one of them. The sum
	// over-shooting is a double reclaim, which is the specific corruption the old
	// Clear could cause: two owners freeing one slab entry. The sum falling short
	// is a leak, which the drain-to-zero above independently rules out. Both
	// together are the exactly-once property.
	created := int64(0)
	for _, dp := range dps {
		created += int64(dp.Nat.SessCreated)
	}
	if reclaimed := sweeps.Load() + cleared.Load(); reclaimed != created {
		t.Errorf("%d sessions created but %d reclaimed (%d expired, %d cleared): "+
			"a surplus is a double reclaim, a shortfall is a leak",
			created, reclaimed, sweeps.Load(), cleared.Load())
	}

	d := robustness.Take().Since(base)
	t.Logf("packets %d, sessions swept %d, log records %d (emitted %d, dropped %d), cleared %d | %s",
		sent.Load(), sweeps.Load(), logged.Load(), h.NATLogStats().Emitted,
		h.NATLogStats().DroppedRecords, cleared.Load(), d)
	if d.Leaked(4, 8) {
		t.Errorf("resource growth across the soak: %s", d)
	}

	// A soak that exercised nothing passes everything above. Pin the floor.
	if sent.Load() == 0 || sweeps.Load() == 0 || logged.Load() == 0 {
		t.Fatalf("the soak did no work: %d packets, %d sessions swept, %d records",
			sent.Load(), sweeps.Load(), logged.Load())
	}

	// EXACTLY ONCE for the attribution log too. Now that the consumer outlives
	// the producers, every record the store emitted must have reached it: the
	// ring is empty, so emitted accounts for exactly what was drained. A
	// shortfall means records went into the ring and never came out, which is
	// the failure an operator cannot see -- an attribution log that is quietly
	// missing records looks identical to one with nothing to report.
	ls := h.NATLogStats()
	if int64(ls.Emitted) != logged.Load() {
		t.Errorf("attribution log: %d records emitted but %d drained (%d still pending): "+
			"records were produced that no consumer ever received",
			ls.Emitted, logged.Load(), ls.Pending)
	}
	if ls.Pending != 0 {
		t.Errorf("%d records left in the ring after the consumer drained it dry", ls.Pending)
	}
	// Drops are a permanent hole, and this soak is nowhere near the 4096-record
	// buffer. If this ever fires, the buffer is undersized for the event rate
	// rather than the test being wrong.
	if ls.DroppedRecords != 0 {
		t.Errorf("%d attribution records were dropped by a full buffer (%d refusals also dropped)",
			ls.DroppedRecords, ls.DroppedRefusals)
	}
	// Clear specifically. The first version of this test passed with cleared == 0
	// -- the operator actor found no session, never reached the reclaim path, and
	// the run went green while testing the exact thing it existed to test. A soak
	// that can silently skip its most destructive actor is not evidence.
	if cleared.Load() == 0 {
		t.Fatal("no session was ever cleared: the clear path went unexercised, " +
			"which is how this test passed while the race it targets was live")
	}
}

// TestSubscriberCountCannotDriftFromEnumeration pins the O(1) aggregate against
// the expensive authority it replaces.
//
// SubscriberCount exists because Subscribers(limit) walks the slab, materialises
// every subscriber, sorts them all and discards all but `limit` -- seconds of
// work at 160k subscribers for a soak that wants one integer. A cheap counter
// that can drift from the thing it summarises is worse than the slow call: the
// soak uses this number for leak detection, plateau detection and final-drain
// validation, and a count that quietly runs low would hide exactly the leak it
// is there to find.
//
// So the two are compared through a full lifecycle, including the states where a
// hand-maintained counter would go wrong: mid-churn, after clear, and at zero.
func TestSubscriberCountCannotDriftFromEnumeration(t *testing.T) {
	h := NewCGStore(1<<16, wholeRange(natExt), nil)
	h.SetPortBlocks(128, 1, 512, nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)

	agree := func(stage string) int {
		t.Helper()
		// 0 means "every subscriber", so this is the full enumeration.
		_, total := h.Subscribers(0)
		got := h.SubscriberCount()
		if got != total {
			t.Fatalf("%s: SubscriberCount()=%d but enumerating found %d — the "+
				"cheap aggregate has drifted from the authority it replaces, and "+
				"a soak would read that drift as a leak or miss a real one",
				stage, got, total)
		}
		return total
	}

	if n := agree("empty"); n != 0 {
		t.Fatalf("a fresh store already has %d subscribers", n)
	}

	// Build a population.
	for i := 0; i < 200; i++ {
		src := uint32(0x0a000001 + i)
		if !soakInject(dp, 0, mkL4(src, wanHost, protoUDP, uint16(1024+i), 53)) {
			t.Fatal("packet pool exhausted")
		}
	}
	built := agree("after 200 subscribers")
	if built == 0 {
		t.Fatal("no subscribers were created; the test premise is gone")
	}

	// Mid-churn: new arrivals while others expire underneath.
	future := uint32(time.Now().Unix()) + 3600
	for i := 0; i < 100; i++ {
		soakInject(dp, 0, mkL4(uint32(0x0a000101+i), wanHost, protoUDP, uint16(2048+i), 53))
		if i%10 == 0 {
			h.SweepSessionsAt(future)
			h.SweepBlocksAt(future)
			agree("mid-churn")
		}
	}

	// Clear takes a different path to reclamation than expiry does, and a
	// counter maintained by hand is most likely to be missed on exactly one of
	// the two.
	h.Clear(0, nil)
	agree("after clear")

	// Drain to nothing: the state the final-drain assertion depends on.
	for i := 0; i < 4000; i++ {
		h.SweepSessionsAt(future)
		h.SweepBlocksAt(future)
		if h.SubscriberCount() == 0 {
			break
		}
	}
	if n := agree("after full drain"); n != 0 {
		t.Errorf("%d subscribers survived a full drain", n)
	}
}
