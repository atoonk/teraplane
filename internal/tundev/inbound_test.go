package tundev

import (
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
)

// The inbound (wireguard -> dataplane) queue is the tunnel's hottest handoff:
// every decrypted packet crosses it. It moved from channels to a mutex
// double-buffer for the round-29 worker profile, and these tests pin the
// contract the swap must keep: order, the drop accounting at the cap, the
// max-bounded drain leaving a remainder, and delivery surviving recycling.

func inPkt(seq uint32) []byte {
	p := mkIPv4([4]byte{100, 64, 0, 1}, [4]byte{10, 0, 0, 5}, 24)
	binary.BigEndian.PutUint32(p[len(p)-4:], seq)
	return p
}

func inSeq(b []byte) uint32 { return binary.BigEndian.Uint32(b[len(b)-4:]) }

// A Write batch is delivered by DrainInbound complete and in order.
func TestInboundBatchOrdered(t *testing.T) {
	d, err := New(Config{Name: "t0"})
	if err != nil {
		t.Fatal(err)
	}
	var bufs [][]byte
	for i := 0; i < 300; i++ { // more than one wireguard batch
		bufs = append(bufs, inPkt(uint32(i)))
	}
	if _, err := d.Write(bufs, 0); err != nil {
		t.Fatal(err)
	}
	if !d.HasInbound(0) {
		t.Fatal("HasInbound false with 300 packets queued")
	}

	var got []uint32
	n := d.DrainInbound(0, 1024, func(p []byte) { got = append(got, inSeq(p)) })
	if n != 300 || len(got) != 300 {
		t.Fatalf("drained %d/%d, want 300", n, len(got))
	}
	for i, s := range got {
		if s != uint32(i) {
			t.Fatalf("packet %d has seq %d: order not preserved across the swap", i, s)
		}
	}
	if d.HasInbound(0) {
		t.Error("HasInbound true after a full drain")
	}
}

// A max-bounded drain keeps the remainder for the next call, still in order,
// and HasInbound stays true while the stash holds it.
func TestInboundDrainBudgetLeavesRemainder(t *testing.T) {
	d, err := New(Config{Name: "t0"})
	if err != nil {
		t.Fatal(err)
	}
	var bufs [][]byte
	for i := 0; i < 100; i++ {
		bufs = append(bufs, inPkt(uint32(i)))
	}
	if _, err := d.Write(bufs, 0); err != nil {
		t.Fatal(err)
	}

	var got []uint32
	take := func(p []byte) { got = append(got, inSeq(p)) }
	if n := d.DrainInbound(0, 30, take); n != 30 {
		t.Fatalf("first drain took %d, want 30", n)
	}
	if !d.HasInbound(0) {
		t.Fatal("HasInbound false with 70 packets still stashed")
	}
	if n := d.DrainInbound(0, 1024, take); n != 70 {
		t.Fatalf("second drain took %d, want the 70 remainder", n)
	}
	for i, s := range got {
		if s != uint32(i) {
			t.Fatalf("packet %d has seq %d: budget boundary broke ordering", i, s)
		}
	}
}

// Overflow past the queue cap drops the excess, counts every drop, and never
// blocks the writer.
func TestInboundOverflowDropsAndCounts(t *testing.T) {
	d, err := New(Config{Name: "t0"})
	if err != nil {
		t.Fatal(err)
	}
	batch := make([][]byte, 512)
	for i := range batch {
		batch[i] = inPkt(uint32(i))
	}
	total := 0
	qLen := d.inShards[0].qLen
	for total < qLen+1000 { // past the cap without draining
		if _, err := d.Write(batch, 0); err != nil {
			t.Fatal(err)
		}
		total += len(batch)
	}
	st := d.Stats()
	if st.RxDrops == 0 {
		t.Fatal("no drops counted past the queue cap")
	}
	drained := d.DrainInbound(0, 1<<20, func([]byte) {})
	if got := uint64(drained) + st.RxDrops; got != uint64(total) {
		t.Fatalf("delivered %d + dropped %d = %d, want %d: packets leaked",
			drained, st.RxDrops, got, total)
	}
	if drained > qLen {
		t.Fatalf("drained %d, more than the %d cap", drained, qLen)
	}
}

// Concurrent writers interleave, but the queue never tears a batch's packets
// out of that batch's order, and nothing is lost below the cap.
func TestInboundConcurrentWritersKeepPerWriterOrder(t *testing.T) {
	d, err := New(Config{Name: "t0"})
	if err != nil {
		t.Fatal(err)
	}
	const writers, per = 4, 1000
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i += 50 {
				var bufs [][]byte
				for j := i; j < i+50; j++ {
					bufs = append(bufs, inPkt(uint32(w*1_000_000+j)))
				}
				_, _ = d.Write(bufs, 0)
			}
		}(w)
	}

	last := map[int]int{}
	seen := 0
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for {
		n := d.DrainInbound(0, 256, func(p []byte) {
			s := int(inSeq(p))
			w, i := s/1_000_000, s%1_000_000
			if prev, ok := last[w]; ok && i <= prev {
				panic(fmt.Sprintf("writer %d went backwards: %d after %d", w, i, prev))
			}
			last[w] = i
			seen++
		})
		if n == 0 {
			select {
			case <-done:
				if !d.HasInbound(0) && seen == writers*per {
					if st := d.Stats(); st.RxDrops != 0 {
						t.Fatalf("unexpected drops: %d", st.RxDrops)
					}
					return
				}
			default:
			}
		}
	}
}

// The queue past its cap must be survivable. The cap check and the append live
// in different lock sections (deliberately: copies run outside the lock), so
// producers racing through the last-batch zone overshoot the cap by up to a
// batch each; the NEXT Write then computes negative room, and unclamped that
// reached make() and killed the whole daemon with "makeslice: cap out of
// range" under the 100G rig's 8-peer UDP flood. The interleave needs
// microsecond timing this test cannot force reliably, so it manufactures the
// overshoot state directly (same package) and pins the consequence: a Write
// against an over-cap queue drops and returns, never panics.
func TestInboundWriteSurvivesOvershootQueue(t *testing.T) {
	d, err := New(Config{Name: "t0"})
	if err != nil {
		t.Fatal(err)
	}
	s := d.inShards[0]
	s.mu.Lock()
	for i := 0; i < s.qLen+100; i++ { // the state racing producers create
		s.pending = append(s.pending, new(pkt))
	}
	s.count.Store(int32(len(s.pending)))
	s.mu.Unlock()

	before := d.Stats().RxDrops
	if _, err := d.Write([][]byte{inPkt(7)}, 0); err != nil {
		t.Fatal(err)
	}
	if got := d.Stats().RxDrops; got != before+1 {
		t.Errorf("RxDrops = %d, want %d: the over-cap write must count as a drop", got, before+1)
	}
}

// Concurrent writers hammering AT the queue cap while a drain runs: the
// general stressor for the same window, kept alongside the deterministic test
// above because it also exercises swap/refill cycles under contention.
func TestInboundConcurrentWritersAtTheCap(t *testing.T) {
	d, err := New(Config{Name: "t0"})
	if err != nil {
		t.Fatal(err)
	}
	// Park the queue near the cap with nothing draining. FULL-SIZED packets:
	// the race window is the copy phase between the reserve lock and the
	// publish lock, and tiny payloads shrink it to nothing (the first version
	// of this test used 44-byte packets and never reproduced the crash).
	big := make([]byte, 1400)
	copy(big, inPkt(1))
	fill := make([][]byte, 512)
	for i := range fill {
		fill[i] = big
	}
	for int(d.inShards[0].count.Load()) < d.inShards[0].qLen {
		if _, err := d.Write(fill, 0); err != nil {
			t.Fatal(err)
		}
	}

	const writers = 8
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([][]byte, batchSize)
			for i := range b {
				b[i] = big
			}
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = d.Write(b, 0) // must never panic, never block
				}
			}
		}()
	}
	// Drain in parallel so the queue keeps crossing the cap boundary in both
	// directions; every crossing with two writers mid-copy is an overshoot,
	// and the very next Write after an overshoot computes negative room.
	for i := 0; i < 3000; i++ {
		d.DrainInbound(0, 96, func([]byte) {})
	}
	close(stop)
	wg.Wait()

	// The soft cap may overshoot by at most one in-flight batch per writer.
	if cap0 := d.inShards[0].qLen; int(d.inShards[0].count.Load()) > cap0+writers*batchSize {
		t.Fatalf("queue at %d, beyond the soft cap %d + %d slack",
			d.inShards[0].count.Load(), cap0, writers*batchSize)
	}
}

// The bytes handed to fn must be intact even though the buffer recycles at the
// next swap: the fn-must-copy contract only works if the CURRENT stash is never
// scribbled on by concurrent Writes.
func TestInboundDeliveryNotCorruptedByConcurrentWrites(t *testing.T) {
	d, err := New(Config{Name: "t0"})
	if err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // hostile writer hammering the queue during drains
		defer wg.Done()
		b := [][]byte{inPkt(0xAAAAAAAA)}
		for {
			select {
			case <-stop:
				return
			default:
				_, _ = d.Write(b, 0)
			}
		}
	}()
	want := inPkt(0x12345678)
	for round := 0; round < 200; round++ {
		_, _ = d.Write([][]byte{want}, 0)
		d.DrainInbound(0, 1<<16, func(p []byte) {
			if s := inSeq(p); s != 0xAAAAAAAA && s != 0x12345678 {
				t.Errorf("delivered packet with seq %#x: buffer torn", s)
			}
			if len(p) != len(want) {
				t.Errorf("delivered %dB, want %dB", len(p), len(want))
			}
		})
	}
	close(stop)
	wg.Wait()
}

// With multiple shards, each flow (an inner src/dst IP pair) is drained from a
// single shard in order, and every packet is accounted for exactly once across
// all shards. This is the property the worker-0-funnel sharding relies on.
func TestInboundShardingKeepsPerFlowOrder(t *testing.T) {
	d, err := New(Config{Name: "t0", InboundShards: 4})
	if err != nil {
		t.Fatal(err)
	}
	if d.NumShards() != 4 {
		t.Fatalf("NumShards = %d, want 4", d.NumShards())
	}
	// per is bounded by ONE shard's queue depth (rxPerShard): the flow tag below
	// lands in the last byte of the destination address, so these synthetic
	// flows all hash to a single shard, and the whole write stream has to fit
	// there undrained. Real traffic spreads; this is an artefact of the fixture.
	const flows, per = 12, 300
	// Interleave all flows' packets into the write stream (as decrypt would).
	for i := 0; i < per; i++ {
		var batch [][]byte
		for f := 0; f < flows; f++ {
			p := mkIPv4([4]byte{100, 64, 0, byte(f)}, [4]byte{10, 0, 0, 5}, 24)
			binary.BigEndian.PutUint32(p[len(p)-4:], uint32(i)) // seq within flow
			// tag the flow id in a spare byte so the drain can recover it
			p[len(p)-5] = byte(f)
			batch = append(batch, p)
		}
		if _, err := d.Write(batch, 0); err != nil {
			t.Fatal(err)
		}
	}
	// Drain every shard; a flow must appear in only ONE shard, strictly ordered.
	flowShard := map[int]int{}
	lastSeq := map[int]int64{}
	total := 0
	for sh := 0; sh < d.NumShards(); sh++ {
		d.DrainInbound(sh, 1<<20, func(p []byte) {
			f := int(p[len(p)-5])
			seq := int64(binary.BigEndian.Uint32(p[len(p)-4:]))
			if prev, ok := flowShard[f]; ok && prev != sh {
				t.Fatalf("flow %d appeared in shards %d and %d", f, prev, sh)
			}
			flowShard[f] = sh
			if last, ok := lastSeq[f]; ok && seq <= last {
				t.Fatalf("flow %d out of order: seq %d after %d", f, seq, last)
			}
			lastSeq[f] = seq
			total++
		})
	}
	if total != flows*per {
		t.Fatalf("drained %d packets across shards, want %d", total, flows*per)
	}
}

// Regression for the SAO 32-queue crash: 32 shards (above the OLD cap of 16)
// must survive the slow-path Write fan-out. enqueueInBatch used a hardcoded
// [16] bucket array, so shardOf indices >= 16 panicked "index out of range".
func TestInboundThirtyTwoShardsWriteFanout(t *testing.T) {
	d, err := New(Config{Name: "t0", InboundShards: 32})
	if err != nil {
		t.Fatal(err)
	}
	if d.NumShards() != 32 {
		t.Fatalf("NumShards = %d, want 32", d.NumShards())
	}
	// Enough distinct flows to hit every shard index, batched like decrypt does.
	var batch [][]byte
	for f := 0; f < 256; f++ {
		batch = append(batch, mkIPv4([4]byte{100, 64, byte(f >> 8), byte(f)}, [4]byte{10, 0, 0, 5}, 24))
	}
	if _, err := d.Write(batch, 0); err != nil {
		t.Fatal(err)
	}
	got := 0
	for s := 0; s < d.NumShards(); s++ {
		got += d.DrainInbound(s, 1024, func(p []byte) {})
	}
	if got != 256 {
		t.Fatalf("drained %d of 256", got)
	}
}

// Regression: a NON-power-of-two shard count must give every worker its own
// shard. The old pow2AtMost rounded 24 down to 16, so InjectDirect(worker=20)
// masked to shard 4: workers 16-23 never drained anything and the box sat 70%
// idle while dropping packets (SAO ledger, 2026-07-31).
func TestInjectDirectUsesEveryWorkersOwnShard(t *testing.T) {
	const workers = 24
	d, err := New(Config{Name: "t0", InboundShards: workers})
	if err != nil {
		t.Fatal(err)
	}
	if d.NumShards() != workers {
		t.Fatalf("NumShards = %d, want %d (no power-of-two rounding)", d.NumShards(), workers)
	}
	// Every worker's direct hook must receive ITS OWN injects, not another's.
	got := make([]int, workers)
	for w := 0; w < workers; w++ {
		w := w
		d.SetDirectDrain(w, func(pt []byte) bool { got[w]++; return true })
	}
	for w := 0; w < workers; w++ {
		d.InjectDirect(uint32(w), mkIPv4([4]byte{10, 0, 0, byte(w)}, [4]byte{10, 0, 1, 1}, 24))
	}
	for w := 0; w < workers; w++ {
		if got[w] != 1 {
			t.Errorf("worker %d received %d injects, want 1 (aliased onto another shard?)", w, got[w])
		}
	}
}

// Regression: the on-core fast path with direct inject DISABLED must still
// spread across shards. Its old route was InjectInnerOne(worker), and that
// entry point reduces a HASH: reduce(w) = (w*nShards)>>32 is 0 for every
// realistic worker id, so all 48 workers funnelled into shard 0 and one drainer
// carried the box (82,630 pps against 18.4M, ablation ladder rung 6).
func TestInjectToWorkerSpreadsAcrossShards(t *testing.T) {
	const workers = 48
	d, err := New(Config{Name: "t0", InboundShards: workers})
	if err != nil {
		t.Fatal(err)
	}
	for w := 0; w < workers; w++ {
		d.InjectToWorker(uint32(w), mkIPv4([4]byte{10, 0, 0, byte(w)}, [4]byte{10, 0, 1, 1}, 24))
	}
	for sh := 0; sh < d.NumShards(); sh++ {
		if n := d.DrainInbound(sh, 1024, func(p []byte) {}); n != 1 {
			t.Errorf("shard %d drained %d packets, want 1 (all workers funnelled to one shard?)", sh, n)
		}
	}
}

// The inbound queue budget is a DEVICE budget divided across shards, not a
// per-shard constant. Applied per shard it was a silent multiplier: 48 shards x
// (16384 pending + 16384 stash + 4096 free) x ~2KB is 3.85 GB of packet buffers
// that the backing arrays never release (security audit 2026-08-01, finding 11).
func TestInboundQueueBudgetIsPerDevice(t *testing.T) {
	// One shard keeps exactly the old whole-device depth: no regression for an
	// unsharded device.
	if got := rxPerShard(1); got != rxQueueBudget {
		t.Errorf("rxPerShard(1) = %d, want the full budget %d", got, rxQueueBudget)
	}
	// Sharding divides rather than multiplies, down to the burst floor.
	for _, n := range []int{2, 4, 16, 48, 64} {
		per := rxPerShard(n)
		if per > rxQueueBudget {
			t.Errorf("rxPerShard(%d) = %d, above the whole-device budget %d", n, per, rxQueueBudget)
		}
		if per < rxShardFloor {
			t.Errorf("rxPerShard(%d) = %d, below the burst floor %d", n, per, rxShardFloor)
		}
	}
	// The worst case that motivated this: 64 shards must not authorize more
	// than the floor each.
	if got, want := rxPerShard(64)*64, rxShardFloor*64; got != want {
		t.Errorf("64 shards authorize %d packets, want %d", got, want)
	}
	d, err := New(Config{Name: "t0", InboundShards: 48})
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range d.inShards {
		if s.qLen != rxPerShard(48) {
			t.Fatalf("shard %d qLen = %d, want %d", i, s.qLen, rxPerShard(48))
		}
	}
}

// The free list must be able to hold a whole queue's worth of buffers. A cap
// below the queue depth cannot return buffers fast enough in the steady state,
// so the producer allocates a fresh 2KB pkt per packet at line rate.
func TestInboundFreeListMatchesQueueDepth(t *testing.T) {
	// Few shards, so the per-shard depth is DEEPER than the old fixed
	// freeListCap of 4096. That is the shape the bug had: with the shorter cap
	// only 4096 of a 16384-deep queue's buffers were retained and the rest were
	// dropped to the GC every cycle.
	d, err := New(Config{Name: "t0", InboundShards: 2})
	if err != nil {
		t.Fatal(err)
	}
	s := d.inShards[0]
	pkts := make([][]byte, 0, s.qLen)
	for i := 0; i < s.qLen; i++ {
		pkts = append(pkts, inPkt(uint32(i)))
	}
	d.enqueueToShard(s, pkts)
	// Two drains: the first swaps pending into the stash, the second recycles
	// that whole stash into the free list.
	d.DrainInbound(0, 1<<20, func([]byte) {})
	d.DrainInbound(0, 1<<20, func([]byte) {})
	if len(s.freeL) != s.qLen {
		t.Fatalf("free list holds %d of %d drained buffers; the rest are garbage and the producer will allocate again", len(s.freeL), s.qLen)
	}
	// And the recycled buffers are actually reused: no new allocation.
	before := len(s.freeL)
	d.enqueueToShard(s, pkts[:100])
	if got := len(s.freeL); got != before-100 {
		t.Fatalf("free list went %d -> %d for 100 packets; buffers are not being reused", before, got)
	}
}

// A shard index the device was never built with must not panic. A device
// outlives a runner restart (engine replayTailscale re-registers the SAME
// device), so a commit that raises the queue count hands these a shard index
// beyond the device's own count. This used to kill the forwarding worker.
func TestInboundOutOfRangeShardIsQuiet(t *testing.T) {
	d, err := New(Config{Name: "t0", InboundShards: 4})
	if err != nil {
		t.Fatal(err)
	}
	for _, shard := range []int{-1, 4, 20, 1 << 20} {
		if d.HasInbound(shard) {
			t.Errorf("HasInbound(%d) = true for a shard this device does not have", shard)
		}
		if n := d.DrainInbound(shard, 128, func([]byte) {}); n != 0 {
			t.Errorf("DrainInbound(%d) drained %d, want 0", shard, n)
		}
	}
	// The valid shards still work.
	if _, err := d.Write([][]byte{inPkt(1)}, 0); err != nil {
		t.Fatal(err)
	}
	total := 0
	for sh := 0; sh < d.NumShards(); sh++ {
		total += d.DrainInbound(sh, 128, func([]byte) {})
	}
	if total != 1 {
		t.Fatalf("drained %d packets from the valid shards, want 1", total)
	}
}

// A worker with no shard of its own must NOT borrow another worker's direct
// drain. That hook closes over its own worker's dataplane and mutates that
// worker's buffer pool unsynchronized, so calling it from a second worker hands
// both the same buffer and one peer's plaintext lands in another peer's packet
// (security audit 2026-08-01, finding 1). Reachable whenever workers outnumber
// shards, e.g. TERAPLANE_TUNNEL_SHARDS below the queue count.
func TestInjectDirectNeverBorrowsAnotherWorkersDrain(t *testing.T) {
	const shards = 4
	d, err := New(Config{Name: "t0", InboundShards: shards})
	if err != nil {
		t.Fatal(err)
	}
	hits := make([]int, shards)
	for i := 0; i < shards; i++ {
		i := i
		d.SetDirectDrain(i, func(pt []byte) bool { hits[i]++; return true })
	}
	// Workers beyond the shard count: no hook of their own.
	for _, w := range []uint32{shards, shards + 1, 20, 47, 1 << 20} {
		d.InjectDirect(w, inPkt(w))
	}
	for i, n := range hits {
		if n != 0 {
			t.Fatalf("shard %d's drain hook ran %d times for workers that do not own it", i, n)
		}
	}
	// The packets are not lost: they take the mutex-protected queue instead.
	total := 0
	for sh := 0; sh < shards; sh++ {
		total += d.DrainInbound(sh, 128, func([]byte) {})
	}
	if total != 5 {
		t.Fatalf("queued %d of 5 packets from shardless workers", total)
	}
	// A worker that DOES own a shard still takes the direct path.
	d.InjectDirect(1, inPkt(99))
	if hits[1] != 1 {
		t.Fatalf("worker 1 owns shard 1 but its direct drain ran %d times, want 1", hits[1])
	}
}
