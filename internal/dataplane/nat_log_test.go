package dataplane

// The attribution event buffer.
//
// What is under test is the promise the feature makes: events that happen are
// either delivered or COUNTED as lost. A buffer that drops silently means an
// operator discovers the gap when they need the record that is missing.
// Everything here is about making that impossible.

import (
	"sync"
	"testing"
)

func TestLogBufferRoundTrip(t *testing.T) {
	b := newNATLogBuffer(64)
	for i := 0; i < 10; i++ {
		b.emit(natLogEvent{Kind: NATLogBlockAlloc, InAddr: uint32(i), PortLo: 1024, PortHi: 1151})
	}
	dst := make([]natLogEvent, 32)
	n := b.drain(dst)
	if n != 10 {
		t.Fatalf("drained %d, want 10", n)
	}
	if got := b.emitted.Load(); got != 10 {
		t.Fatalf("emitted = %d, want 10", got)
	}
	if got := b.dropped.Load(); got != 0 {
		t.Fatalf("dropped = %d, want 0", got)
	}
	if n := b.drain(dst); n != 0 {
		t.Fatalf("second drain returned %d, want 0", n)
	}
}

// TestLogBufferOverflowIsCounted is the central one: a buffer that fills must
// account for what it lost.
func TestLogBufferOverflowIsCounted(t *testing.T) {
	const cap = 64
	b := newNATLogBuffer(cap)
	// All on one shard, so the shard genuinely overflows rather than the load
	// spreading and hiding it.
	const same = 0x64400001
	const sent = 5000
	for i := 0; i < sent; i++ {
		b.emit(natLogEvent{Kind: NATLogBlockAlloc, InAddr: same})
	}
	held := b.pending()
	dropped := b.dropped.Load()
	emitted := b.emitted.Load()

	if dropped == 0 {
		t.Fatal("a buffer that overflowed reported zero drops")
	}
	if uint64(held)+dropped != uint64(sent) {
		t.Fatalf("accounting lost events: %d held + %d dropped != %d emitted",
			held, dropped, sent)
	}
	if emitted != uint64(held) {
		t.Fatalf("emitted %d but only %d were actually buffered", emitted, held)
	}
}

// TestLogBufferPartialDrainKeepsRemainder: a slow exporter costs latency, not
// records. What does not fit in one drain must still be there for the next.
func TestLogBufferPartialDrainKeepsRemainder(t *testing.T) {
	b := newNATLogBuffer(1024)
	const n = 100
	for i := 0; i < n; i++ {
		b.emit(natLogEvent{Kind: NATLogBlockAlloc, InAddr: uint32(i)})
	}
	small := make([]natLogEvent, 7)
	total := 0
	for i := 0; i < 100; i++ {
		got := b.drain(small)
		if got == 0 {
			break
		}
		total += got
	}
	if total != n {
		t.Fatalf("recovered %d of %d events across partial drains", total, n)
	}
	if p := b.pending(); p != 0 {
		t.Fatalf("%d events still buffered after draining to empty", p)
	}
}

// TestLogBufferConcurrentEmit: workers emit from every core at once; nothing
// may be lost silently or double-counted.
func TestLogBufferConcurrentEmit(t *testing.T) {
	b := newNATLogBuffer(1 << 16)
	const workers, each = 16, 500
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				b.emit(natLogEvent{Kind: NATLogBlockAlloc, InAddr: uint32(w*each + i)})
			}
		}(w)
	}
	wg.Wait()

	dst := make([]natLogEvent, 4096)
	total := 0
	for {
		n := b.drain(dst)
		if n == 0 {
			break
		}
		total += n
	}
	if uint64(total)+b.dropped.Load() != workers*each {
		t.Fatalf("%d drained + %d dropped != %d emitted", total, b.dropped.Load(), workers*each)
	}
}

// TestBlockEventsReachTheSink wires the buffer to a real store and checks that
// allocating and releasing a port block produces the matching records — the
// end-to-end property the whole slice exists for.
func TestBlockEventsReachTheSink(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1024)

	const inAddr = 0x64400001
	idx, sub, _ := st.subscriberAcquire(inAddr, 0, 1)
	st.reservePort(sub, 1)
	if _, _, ok := st.allocPort(sub, 0, inAddr, 0, true, 1000); !ok {
		t.Fatal("allocation failed")
	}

	dst := make([]NATLogEvent, 16)
	n := h.DrainNATLog(dst)
	if n != 1 {
		t.Fatalf("drained %d events after one block allocation, want 1", n)
	}
	ev := dst[0]
	if ev.Kind != NATLogBlockAlloc {
		t.Fatalf("kind = %v, want block-alloc", ev.Kind)
	}
	if ev.InAddr != inAddr {
		t.Fatalf("event names subscriber %08x, want %08x", ev.InAddr, inAddr)
	}
	if ev.PortLo == 0 || ev.PortHi < ev.PortLo {
		t.Fatalf("event carries a nonsense range %d-%d", ev.PortLo, ev.PortHi)
	}
	if int(ev.PortHi)-int(ev.PortLo)+1 != 128 {
		t.Fatalf("event range is %d ports, want the configured 128",
			int(ev.PortHi)-int(ev.PortLo)+1)
	}
	blk := cgPortBlock{lo: ev.PortLo, hi: ev.PortHi}
	if sub.blocks[0] != blk {
		t.Fatalf("event reports %d-%d but the subscriber holds %d-%d — the log would be a lie",
			ev.PortLo, ev.PortHi, sub.blocks[0].lo, sub.blocks[0].hi)
	}

	// Release: the block goes back and a matching free record appears.
	sub.ports.Add(-1)
	st.subscriberRelease(idx)
	st.blkCursor.Store(0)
	st.sweepBlocks(1000)
	st.blkCursor.Store(0)
	st.sweepBlocks(1000 + cgDefaultBlockIdle + 1)

	n = h.DrainNATLog(dst)
	if n != 1 {
		t.Fatalf("drained %d events after the block was released, want 1", n)
	}
	if dst[0].Kind != NATLogBlockFree {
		t.Fatalf("kind = %v, want block-free", dst[0].Kind)
	}
	if dst[0].PortLo != blk.lo || dst[0].PortHi != blk.hi {
		t.Fatalf("free record is %d-%d, does not match the alloc record %d-%d",
			dst[0].PortLo, dst[0].PortHi, blk.lo, blk.hi)
	}
}

// TestLoggingOffProducesNothing: with no sink installed the store must not
// build events at all, rather than building and discarding them.
func TestLoggingOffProducesNothing(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	if st.logging() {
		t.Fatal("a fresh store reports logging enabled")
	}
	allocN(t, st, 0x64400001, 200) // two blocks
	if got := h.NATLogStats(); got.Enabled || got.Emitted != 0 {
		t.Fatalf("events were produced with logging off: %+v", got)
	}
	if n := h.DrainNATLog(make([]NATLogEvent, 8)); n != 0 {
		t.Fatalf("drained %d events with logging off", n)
	}
}

// TestLoggingDisableStopsAtSource, rather than continuing to produce events
// into a buffer nobody reads.
func TestLoggingDisableStopsAtSource(t *testing.T) {
	st := blockRig(t, 128, 512)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1024)
	allocN(t, st, 0x64400001, 1)
	h.DisableNATLogging()
	if st.logging() {
		t.Fatal("store still reports logging after DisableNATLogging")
	}
	allocN(t, st, 0x64400002, 200)
	if n := h.DrainNATLog(make([]NATLogEvent, 8)); n != 0 {
		t.Fatalf("drained %d events after logging was disabled", n)
	}
}

// TestLogStatsReportBlocks: `show nat logging` must be able to say why a block
// event stream is empty, which is nearly always "no rule allocates blocks".
func TestLogStatsReportBlocks(t *testing.T) {
	st := blockRig(t, 0, 512) // PBA off
	h := &CGStoreHandle{st: st}
	if got := h.NATBlockStats(); got.Enabled {
		t.Fatal("block stats report enabled with port-block-size 0")
	}
	h.SetPortBlocks(256, 60, 1024, nil)
	got := h.NATBlockStats()
	if !got.Enabled || got.Size != 256 || got.IdleSecs != 60 || got.MaxBlocks != 4 {
		t.Fatalf("block stats = %+v, want size 256 / idle 60 / 4 blocks", got)
	}
}

// BenchmarkLogEmit measures the cost of an event reaching the buffer. Block
// events happen once per hundred-odd ports, so this is nowhere near the
// per-packet path — but it must not allocate, because anything that allocates
// on a dataplane-reachable path eventually shows up as a GC pause.
func BenchmarkLogEmit(b *testing.B) {
	buf := newNATLogBuffer(1 << 20)
	ev := natLogEvent{Kind: NATLogBlockAlloc, InAddr: 0x64400001, PortLo: 1024, PortHi: 1151}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ev.InAddr = uint32(i)
		buf.emit(ev)
		if i%1024 == 1023 {
			b.StopTimer()
			buf.drain(make([]natLogEvent, 4096))
			b.StartTimer()
		}
	}
}
