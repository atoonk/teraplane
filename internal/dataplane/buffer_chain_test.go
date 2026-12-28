package dataplane

import (
	"bytes"
	"fmt"
	"testing"
)

func chainLen(p *BufferPool, head BufferID) int {
	n := 0
	for id := head; ; {
		n++
		if !p.hasChain(id) {
			return n
		}
		id = p.chainNext(id)
	}
}

// poolTiers are the capacities a pool is built with (config.PoolBufSize): the
// default, the middle and the jumbo tier. The chain geometry must hold for all,
// because a GSO super-frame chains across whichever the config chose.
var poolTiers = []int{2048, 4096, 9344}

func TestChainCapacityGeometry(t *testing.T) {
	for _, bufSize := range poolTiers {
		p := NewBufferPool(64, bufSize)
		headCap := bufSize - Headroom // 1984 in the default tier
		cases := map[int]int{
			1:                     1,
			headCap:               1,
			headCap + 1:           2,
			headCap + bufSize:     2,
			headCap + bufSize + 1: 3,
			65536:                 1 + (65536-headCap+bufSize-1)/bufSize,
		}
		for frame, want := range cases {
			if got := p.ChainCapacity(frame); got != want {
				t.Errorf("bufSize %d: ChainCapacity(%d) = %d, want %d", bufSize, frame, got, want)
			}
		}
		// A jumbo packet is ONE buffer in the jumbo tier: the graph chains
		// only super-frames, so a 9216-byte MTU frame must never need two.
		if bufSize >= 9344 {
			if got := p.ChainCapacity(9216 + 18); got != 1 {
				t.Errorf("bufSize %d: a full jumbo frame needs %d buffers, want 1", bufSize, got)
			}
		}
	}
}

func TestAllocChainRoundTrip(t *testing.T) {
	for _, bufSize := range poolTiers {
		t.Run(fmt.Sprint(bufSize), func(t *testing.T) { testAllocChainRoundTrip(t, bufSize) })
	}
}

func testAllocChainRoundTrip(t *testing.T, bufSize int) {
	p := NewBufferPool(64, bufSize)
	headCap := bufSize - Headroom
	for _, n := range []int{1, 100, headCap, headCap + 1, 4096, 5000, 9234, 60000} {
		src := make([]byte, n)
		for i := range src {
			src[i] = byte(i*31 + 7)
		}
		freeBefore := p.NumFree()
		head, ok := p.AllocChainFrom(src)
		if !ok {
			t.Fatalf("n=%d: AllocChainFrom failed", n)
		}
		if got := p.Total(head); got != n {
			t.Fatalf("n=%d: Total=%d", n, got)
		}
		if p.Meta(head).DataOff != Headroom {
			t.Fatalf("n=%d: head DataOff=%d, want %d", n, p.Meta(head).DataOff, Headroom)
		}
		if got, want := chainLen(p, head), p.ChainCapacity(n); got != want {
			t.Fatalf("n=%d: chain has %d buffers, want %d", n, got, want)
		}
		dst := make([]byte, n)
		if got := p.ChainInto(head, dst); got != n {
			t.Fatalf("n=%d: ChainInto copied %d", n, got)
		}
		if !bytes.Equal(dst, src) {
			t.Fatalf("n=%d: chain round-trip mismatch", n)
		}
		p.FreeChain(head)
		if p.NumFree() != freeBefore {
			t.Fatalf("n=%d: leak — free %d, want %d", n, p.NumFree(), freeBefore)
		}
	}
}

func TestFreeChainClearsNext(t *testing.T) {
	p := NewBufferPool(64, 2048)
	head, ok := p.AllocChainFrom(make([]byte, 5000)) // 3 buffers
	if !ok {
		t.Fatal("alloc")
	}
	// collect the ids, then free and check each has Next==0 on the free list.
	var ids []BufferID
	for id := head; ; {
		ids = append(ids, id)
		if !p.hasChain(id) {
			break
		}
		id = p.chainNext(id)
	}
	p.FreeChain(head)
	for _, id := range ids {
		if p.hasChain(id) {
			t.Fatalf("buffer %d still linked after FreeChain", id)
		}
	}
}

func TestAllocChainPartialFailureNoLeak(t *testing.T) {
	// a pool too small to hold a chain must leave NO buffer allocated on failure.
	p := NewBufferPool(2, 2048) // 2 buffers; a 5000-byte frame needs 3
	head, ok := p.AllocChainFrom(make([]byte, 5000))
	if ok {
		t.Fatalf("AllocChainFrom should have failed (head=%d)", head)
	}
	if p.NumFree() != 2 {
		t.Fatalf("partial chain leaked: free=%d, want 2", p.NumFree())
	}
	// the pool is still fully usable afterward.
	if _, ok := p.AllocChainFrom(make([]byte, 3000)); !ok {
		t.Fatal("pool unusable after a partial-alloc failure")
	}
}

func TestFreeChainNMixed(t *testing.T) {
	p := NewBufferPool(64, 2048)
	before := p.NumFree()
	single, _ := p.Alloc()
	p.Meta(single).Reset(Headroom, 100, 0)
	chain, _ := p.AllocChainFrom(make([]byte, 4000)) // 2 buffers
	p.FreeChainN([]BufferID{single, chain})
	if p.NumFree() != before {
		t.Fatalf("FreeChainN leak: free=%d, want %d", p.NumFree(), before)
	}
}

// TestAllocChainFromSegs covers the single-copy ingress builder: arbitrary
// segment splits (including 1-byte segments), a skip spanning segment
// boundaries, round-trip integrity, and all-or-nothing failure.
func TestAllocChainFromSegs(t *testing.T) {
	for _, bufSize := range poolTiers {
		t.Run(fmt.Sprint(bufSize), func(t *testing.T) { testAllocChainFromSegs(t, bufSize) })
	}
}

func testAllocChainFromSegs(t *testing.T, bufSize int) {
	p := NewBufferPool(64, bufSize)
	full := p.NumFree()
	src := make([]byte, 9000)
	for i := range src {
		src[i] = byte(i*7 + 3)
	}
	splits := [][]int{
		{9000},                 // one segment
		{12, 8988},             // virtio-header-in-own-segment shape
		{1, 1, 1, 8997},        // hostile tiny segments
		{4000, 4000, 1000},     // even chunks
		{13, 2048, 2048, 4891}, // odd boundary straddles
	}
	for _, split := range splits {
		var segs [][]byte
		off := 0
		for _, n := range split {
			segs = append(segs, src[off:off+n])
			off += n
		}
		for _, skip := range []int{0, 12, 13, 2060} { // skips within and across segments
			head, ok := p.AllocChainFromSegs(segs, skip, len(src)-skip)
			if !ok {
				t.Fatalf("split %v skip %d: alloc failed", split, skip)
			}
			if got := p.Total(head); got != len(src)-skip {
				t.Fatalf("split %v skip %d: Total=%d want %d", split, skip, got, len(src)-skip)
			}
			dst := make([]byte, len(src)-skip)
			p.ChainInto(head, dst)
			if !bytes.Equal(dst, src[skip:]) {
				t.Fatalf("split %v skip %d: content mismatch", split, skip)
			}
			p.FreeChain(head)
			if p.NumFree() != full {
				t.Fatalf("split %v skip %d: leak (%d != %d)", split, skip, p.NumFree(), full)
			}
		}
	}
	// short segment stream (promises more than it provides) must fail cleanly.
	if _, ok := p.AllocChainFromSegs([][]byte{src[:100]}, 0, 200); ok {
		t.Fatal("short segment stream accepted")
	}
	if p.NumFree() != full {
		t.Fatal("short-stream failure leaked")
	}
	// pool exhaustion mid-chain must free the partial chain.
	small := NewBufferPool(2, bufSize)
	big := make([]byte, 3*bufSize)
	if _, ok := small.AllocChainFromSegs([][]byte{big}, 0, len(big)); ok {
		t.Fatal("alloc should have failed on a 2-buffer pool")
	}
	if small.NumFree() != 2 {
		t.Fatalf("partial chain leaked: free=%d", small.NumFree())
	}
}

func TestResetClearsGSOType(t *testing.T) {
	p := NewBufferPool(4, 2048)
	id, _ := p.Alloc()
	m := p.Meta(id)
	m.GSOType = 1 // simulate a recycled super-frame head
	m.Reset(Headroom, 200, 5)
	if m.GSOType != 0 {
		t.Fatalf("Reset left stale GSOType=%d", m.GSOType)
	}
}

func TestLiveLenOf(t *testing.T) {
	p := NewBufferPool(64, 2048)
	// Ordinary packet: answers from the meta, no chain record involved.
	id, _ := p.Alloc()
	*p.Meta(id) = PacketBuffer{DataOff: Headroom, Length: 1400}
	if got := p.LiveLenOf(p.Meta(id)); got != 1400 {
		t.Fatalf("plain LiveLenOf=%d, want 1400", got)
	}
	p.Free(id)
	// Super-frame: the pointer arithmetic must find the same record LiveLen
	// reaches by id, for a head anywhere in the meta slice.
	for _, n := range []int{5000, 60000} {
		head, ok := p.AllocChainFrom(make([]byte, n))
		if !ok {
			t.Fatalf("n=%d: AllocChainFrom failed", n)
		}
		m := p.Meta(head)
		m.GSOType = 1
		if got, want := p.LiveLenOf(m), p.LiveLen(head, m); got != want || got != uint64(n) {
			t.Fatalf("n=%d: LiveLenOf=%d, LiveLen=%d", n, got, want)
		}
		p.FreeChain(head)
	}
}

// A steering record lives exactly as long as the buffer: freeing the buffer
// clears it, so the next packet in that buffer answers from its own InputIf,
// and the live count that gates the free-path clearing returns to zero.
func TestSteerRecordDiesWithTheBuffer(t *testing.T) {
	p := NewBufferPool(4, 2048)
	id, _ := p.Alloc()
	m := p.Meta(id)
	m.Reset(Headroom, 100, 3)
	p.steerLookup(m, 7)
	if m.InputIf != 7 || p.rxIf(id, m) != 3 || p.steeredLive != 1 {
		t.Fatalf("after steer: InputIf=%d rxIf=%d live=%d", m.InputIf, p.rxIf(id, m), p.steeredLive)
	}
	p.steerLookup(m, 9) // a second steer keeps the original arrival
	if p.rxIf(id, m) != 3 || p.steeredLive != 1 {
		t.Fatalf("after re-steer: rxIf=%d live=%d", p.rxIf(id, m), p.steeredLive)
	}
	p.FreeN([]BufferID{id})
	id2, _ := p.Alloc()
	if id2 != id {
		t.Fatalf("LIFO pool handed out %d, want %d", id2, id)
	}
	m.Reset(Headroom, 100, 5)
	if p.rxIf(id, m) != 5 || p.steeredLive != 0 {
		t.Fatalf("stale steering survived the free: rxIf=%d live=%d", p.rxIf(id, m), p.steeredLive)
	}
}
