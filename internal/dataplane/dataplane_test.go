package dataplane

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

func TestBufferPool(t *testing.T) {
	p := NewBufferPool(4, 128)
	seen := map[BufferID]bool{}
	var ids []BufferID
	for i := 0; i < 4; i++ {
		id, ok := p.Alloc()
		if !ok {
			t.Fatalf("alloc %d failed", i)
		}
		if seen[id] {
			t.Fatalf("duplicate id %d", id)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	if _, ok := p.Alloc(); ok {
		t.Fatal("alloc succeeded on empty pool")
	}
	p.FreeN(ids)
	if p.NumFree() != 4 {
		t.Fatalf("NumFree = %d, want 4", p.NumFree())
	}
	// Data regions must not overlap.
	a, _ := p.Alloc()
	b, _ := p.Alloc()
	p.Data(a)[0] = 0xaa
	p.Data(b)[0] = 0xbb
	if p.Data(a)[0] != 0xaa {
		t.Fatal("buffer data overlap")
	}
}

func TestFIB(t *testing.T) {
	f := newV4Fib(0)
	f.Insert(0x01020000, 16, 7)
	if got := f.Lookup(0x01020304); got != 7 {
		t.Fatalf("Lookup hit = %d, want 7", got)
	}
	if got := f.Lookup(0x01030304); got != 0 {
		t.Fatalf("Lookup miss = %d, want 0", got)
	}
}

// buildIPv4Header creates a valid 20-byte header with the given TTL and a
// correct checksum, randomizing the other fields. The addresses are random
// within 1.0.0.0-126.255.255.255: ones ip4-input forwards.
func buildIPv4Header(rng *rand.Rand, ttl byte) []byte {
	h := make([]byte, IPv4HeaderLen)
	h[0] = 0x45
	h[1] = byte(rng.Intn(256))
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+rng.Intn(1400)))
	binary.BigEndian.PutUint16(h[4:6], uint16(rng.Intn(1<<16)))
	binary.BigEndian.PutUint16(h[6:8], uint16(rng.Intn(1<<14))) // flags/frag
	h[8] = ttl
	h[9] = byte(rng.Intn(256))
	binary.BigEndian.PutUint32(h[12:16], uint32(1+rng.Intn(126))<<24|rng.Uint32()>>8)
	binary.BigEndian.PutUint32(h[16:20], uint32(1+rng.Intn(126))<<24|rng.Uint32()>>8)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	return h
}

// TestIncrementalChecksum verifies that the RFC 1624-style TTL/checksum
// update used by rewriteIPv4 always yields a header that still validates,
// across random headers including checksum values near the fold boundary.
func TestIncrementalChecksum(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	dp := NewForwarder(Config{PoolSize: 4, Routes: 1, Outputs: 1})
	for trial := 0; trial < 200000; trial++ {
		ttl := byte(2 + rng.Intn(254))
		h := buildIPv4Header(rng, ttl)
		if !ChecksumValid(h) {
			t.Fatal("generated header does not validate")
		}
		pkt := make([]byte, EthHeaderLen+IPv4HeaderLen)
		copy(pkt[EthHeaderLen:], h)
		m := &PacketBuffer{L3Off: EthHeaderLen, NextHop: 1}
		if !dp.rewriteIPv4(0, m, pkt) {
			t.Fatalf("rewrite failed for ttl %d", ttl)
		}
		out := pkt[EthHeaderLen:]
		if out[8] != ttl-1 {
			t.Fatalf("ttl = %d, want %d", out[8], ttl-1)
		}
		if !ChecksumValid(out) {
			t.Fatalf("incremental checksum invalid: header %x", out)
		}
	}
}

// TestChecksumUpdate32 verifies the RFC 1624 incremental update against a
// full recompute for random headers and address rewrites.
func TestChecksumUpdate32(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	for trial := 0; trial < 200000; trial++ {
		h := buildIPv4Header(rng, 64)
		old := binary.BigEndian.Uint32(h[16:20])
		new := rng.Uint32()
		csum := binary.BigEndian.Uint16(h[10:12])
		binary.BigEndian.PutUint32(h[16:20], new)
		binary.BigEndian.PutUint16(h[10:12], ChecksumUpdate32(csum, old, new))
		if !ChecksumValid(h) {
			t.Fatalf("incremental update invalid: old %08x new %08x header %x", old, new, h)
		}
	}
}

func TestRewriteTTLExpired(t *testing.T) {
	dp := NewForwarder(Config{PoolSize: 4, Routes: 1, Outputs: 1})
	rng := rand.New(rand.NewSource(1))
	h := buildIPv4Header(rng, 1)
	pkt := make([]byte, EthHeaderLen+IPv4HeaderLen)
	copy(pkt[EthHeaderLen:], h)
	m := &PacketBuffer{L3Off: EthHeaderLen, NextHop: 1}
	if dp.rewriteIPv4(0, m, pkt) {
		t.Fatal("rewrite accepted TTL=1 packet")
	}
	if m.Error != ErrTTLExpired {
		t.Fatalf("error = %d, want ttl-expired", m.Error)
	}
}

func TestValidateIPv4Errors(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	mk := func(mutate func(h []byte)) *PacketBuffer {
		h := buildIPv4Header(rng, 64)
		binary.BigEndian.PutUint16(h[2:4], IPv4HeaderLen) // in-bounds total length
		binary.BigEndian.PutUint16(h[10:12], 0)
		h[10] = 0
		h[11] = 0
		binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
		pkt := make([]byte, EthHeaderLen+IPv4HeaderLen)
		copy(pkt[EthHeaderLen:], h)
		mutate(pkt[EthHeaderLen:])
		m := &PacketBuffer{L3Off: EthHeaderLen}
		if validateIPv4(m, pkt) {
			t.Fatal("validation accepted a mutated header")
		}
		return m
	}
	if m := mk(func(h []byte) { h[0] = 0x55 }); m.Error != ErrBadVersion {
		t.Fatalf("bad version -> %s", ErrorNames[m.Error])
	}
	if m := mk(func(h []byte) { h[12] ^= 1 }); m.Error != ErrBadChecksum {
		t.Fatalf("corrupted src -> %s", ErrorNames[m.Error])
	}
	if m := mk(func(h []byte) { h[8] = 0 }); m.Error != ErrTTLExpired {
		t.Fatalf("ttl 0 -> %s", ErrorNames[m.Error])
	}
	if m := mk(func(h []byte) { binary.BigEndian.PutUint16(h[2:4], 5000) }); m.Error != ErrBadLength {
		t.Fatalf("oversize total length -> %s", ErrorNames[m.Error])
	}
}

// TestEnqueueGrouping checks the run-segmented enqueue: an interleaved nexts
// pattern must produce one output frame per arc, preserving per-arc order.
func TestEnqueueGrouping(t *testing.T) {
	dp := NewForwarder(Config{PoolSize: 16})
	n := &dp.Nodes[dp.EthernetInput]

	in := dp.GetFrame()
	var nexts [MaxFrame]uint8
	pattern := []uint8{0, 0, 1, 0, 1, 1, 0, 0}
	for i, arc := range pattern {
		in.Buffers[i] = BufferID(100 + i)
		nexts[i] = arc
	}
	in.N = len(pattern)
	dp.EnqueueByNext(n, in, &nexts)

	if len(dp.pending) != 2 {
		t.Fatalf("pending frames = %d, want 2", len(dp.pending))
	}
	// Arc 0 was used first -> queued first.
	f0, f1 := dp.pending[0], dp.pending[1]
	ip4Input, _ := dp.NodeByName("ip4-input")
	drop, _ := dp.NodeByName("drop")
	if f0.node != ip4Input || f1.node != drop {
		t.Fatalf("frame targets = %d,%d want %d,%d", f0.node, f1.node, ip4Input, drop)
	}
	want0 := []BufferID{100, 101, 103, 106, 107}
	want1 := []BufferID{102, 104, 105}
	check := func(f *Frame, want []BufferID) {
		if f.N != len(want) {
			t.Fatalf("frame N = %d, want %d", f.N, len(want))
		}
		for i, w := range want {
			if f.Buffers[i] != w {
				t.Fatalf("buffer[%d] = %d, want %d", i, f.Buffers[i], w)
			}
		}
	}
	check(f0.frame, want0)
	check(f1.frame, want1)
}

// TestForwardKnownPacket pushes one hand-built packet through the vector
// graph and checks the exact output bytes.
func TestForwardKnownPacket(t *testing.T) {
	dp := NewForwarder(Config{PoolSize: 4, Routes: 4, Outputs: 2})

	pkt := make([]byte, 64)
	copy(pkt[0:6], []byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	copy(pkt[6:12], []byte{0x02, 0xf1, 0, 0, 0, 9})
	binary.BigEndian.PutUint16(pkt[12:14], EtherTypeIPv4)
	h := pkt[14:34]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], 50)
	h[8] = 64
	h[9] = 17
	binary.BigEndian.PutUint32(h[12:16], 0x0a000001)
	binary.BigEndian.PutUint32(h[16:20], RouteDst(2, 0x1234)) // route 2 -> adj 3 -> if 0? routes stripe over outputs: 2%2=0 -> adj 1
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))

	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id), pkt)
	dp.Pool.Meta(id).Reset(0, uint16(len(pkt)), 0)

	var got []byte
	var gotIf uint16
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		got = append([]byte(nil), b...)
		gotIf = m.OutputIf
	}
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()

	if dp.TxPackets != 1 {
		t.Fatalf("TxPackets = %d, want 1", dp.TxPackets)
	}
	adj := dp.Adj[1+2%2] // route 2 with 2 outputs -> adjacency 1
	if gotIf != adj.Port {
		t.Fatalf("output if = %d, want %d", gotIf, adj.Port)
	}
	want := append([]byte(nil), pkt...)
	copy(want[0:14], adj.L2[:adj.L2Len]) // untagged: 14-byte pre-formed header
	want[14+8] = 63                      // TTL
	wh := want[14:34]
	wh[10], wh[11] = 0, 0
	binary.BigEndian.PutUint16(wh[10:12], ChecksumIPv4(wh))
	if string(got) != string(want) {
		t.Fatalf("forwarded packet mismatch\n got %x\nwant %x", got, want)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d free of %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}
