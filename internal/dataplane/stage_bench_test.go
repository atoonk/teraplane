package dataplane

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

// Per-stage microbenchmarks: the cost of each forwarding stage in isolation,
// per packet, over a 256-packet working set that stays cache-resident. These
// identify which stages are compute-bound (benefit little from batching) and
// which are memory-bound (dominated by loads batching can overlap).

// benchSetup fills n pool buffers with well-formed forwardable packets and
// returns their IDs.
func benchSetup(b testing.TB, dp *Dataplane, n int) []BufferID {
	b.Helper()
	rng := rand.New(rand.NewSource(3))
	ids := make([]BufferID, n)
	for i := range ids {
		id, ok := dp.Pool.Alloc()
		if !ok {
			b.Fatal("pool too small")
		}
		pkt := dp.Pool.Data(id)[:64]
		binary.BigEndian.PutUint16(pkt[12:14], EtherTypeIPv4)
		h := buildIPv4Header(rng, 64)
		binary.BigEndian.PutUint16(h[2:4], 50)
		binary.BigEndian.PutUint32(h[16:20], RouteDst(i%64, uint16(i)))
		binary.BigEndian.PutUint16(h[10:12], 0)
		h[10], h[11] = 0, 0
		binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
		copy(pkt[EthHeaderLen:], h)
		dp.Pool.Meta(id).Reset(0, 64, 0)
		dp.Pool.Meta(id).L3Off = EthHeaderLen
		ids[i] = id
	}
	return ids
}

func BenchmarkStageEthernetParse(b *testing.B) {
	dp := NewForwarder(Config{Routes: 64})
	ids := benchSetup(b, dp, 256)
	sink := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := ids[i&255]
		m := &dp.Pool.meta[id]
		if dp.classifyEthFast(m, dp.Pool.Bytes(id, m)) {
			sink++
		}
	}
	if sink != b.N {
		b.Fatal("unexpected classification")
	}
}

func BenchmarkStageIPv4Validate(b *testing.B) {
	dp := NewForwarder(Config{Routes: 64})
	ids := benchSetup(b, dp, 256)
	sink := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := ids[i&255]
		m := &dp.Pool.meta[id]
		if validateIPv4(m, dp.Pool.Bytes(id, m)) {
			sink++
		}
	}
	if sink != b.N {
		b.Fatal("unexpected validation failure")
	}
}

func BenchmarkStageLookup(b *testing.B) {
	dp := NewForwarder(Config{Routes: 64})
	ids := benchSetup(b, dp, 256)
	sink := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		id := ids[i&255]
		m := &dp.Pool.meta[id]
		if dp.lookupIPv4(m, dp.Pool.Bytes(id, m)) {
			sink++
		}
	}
	if sink != b.N {
		b.Fatal("unexpected lookup miss")
	}
}

// BenchmarkStageRewrite restores TTL and checksum each iteration (two
// stores) since rewrite mutates the packet; the restore cost is included.
func BenchmarkStageRewrite(b *testing.B) {
	dp := NewForwarder(Config{Routes: 64})
	ids := benchSetup(b, dp, 256)
	// snapshot original ttl+checksum bytes
	type orig struct{ ttl, c0, c1 byte }
	origs := make([]orig, len(ids))
	for i, id := range ids {
		m := &dp.Pool.meta[id]
		d := dp.Pool.Bytes(id, m)
		m.NextHop = 1
		origs[i] = orig{d[EthHeaderLen+8], d[EthHeaderLen+10], d[EthHeaderLen+11]}
	}
	sink := 0
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := i & 255
		id := ids[k]
		m := &dp.Pool.meta[id]
		d := dp.Pool.Bytes(id, m)
		d[EthHeaderLen+8] = origs[k].ttl
		d[EthHeaderLen+10] = origs[k].c0
		d[EthHeaderLen+11] = origs[k].c1
		if dp.rewriteIPv4(id, m, dp.Pool.Data(id)) { // full buffer: headroom-aware
			sink++
		}
	}
	if sink != b.N {
		b.Fatal("unexpected rewrite failure")
	}
}

// BenchmarkFibLPMMixed measures raw trie lookups over a realistic mix of
// prefix lengths (10k routes: /8..“/32, weighted toward /16../24), random
// destinations — exercising 1, 2, and 3-level walks.
func BenchmarkFibLPMMixed(b *testing.B) {
	rng := rand.New(rand.NewSource(11))
	f := newV4Fib(0)
	plens := []uint8{8, 12, 16, 20, 22, 24, 24, 24, 28, 32}
	for i := 0; i < 10000; i++ {
		l := plens[rng.Intn(len(plens))]
		f.Insert(rng.Uint32()&plenMask(l), l, uint32(i%1000)+1)
	}
	dsts := make([]uint32, 1<<16)
	for i := range dsts {
		dsts[i] = rng.Uint32()
	}
	var sum uint32
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sum += f.Lookup(dsts[i&0xffff])
	}
	_ = sum
}

// BenchmarkStageFIBRandom measures the FIB under random access across 4096
// routes — closer to memory-bound lookup behavior than the 64-route
// cache-resident case above.
func BenchmarkStageFIBRandom(b *testing.B) {
	dp := NewForwarder(Config{Routes: 4096})
	rng := rand.New(rand.NewSource(4))
	dsts := make([]uint32, 1<<16)
	for i := range dsts {
		dsts[i] = RouteDst(rng.Intn(4096), uint16(i))
	}
	var sum uint32
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sum += dp.v4Fibs[0].Lookup(dsts[i&0xffff])
	}
	if sum == 0 {
		b.Fatal("no lookups hit")
	}
}

// BenchmarkRewriteRun is the rewrite as the graph does it, over whole frames.
// The TTL and the checksum are put back before each frame, which is included.
func BenchmarkRewriteRun(b *testing.B) {
	dp := NewForwarder(Config{Routes: 64})
	ids := benchSetup(b, dp, 128)
	in := &Frame{N: copy(new(Frame).Buffers[:], ids)}
	copy(in.Buffers[:], ids)
	var heads [128][IPv4HeaderLen]byte
	for i, id := range ids {
		m := &dp.Pool.meta[id]
		m.NextHop = 1
		m.L3Off = EthHeaderLen
		heads[i] = [IPv4HeaderLen]byte(dp.Pool.Bytes(id, m)[EthHeaderLen:])
	}
	var nexts [MaxFrame]uint8
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n += len(ids) {
		for i, id := range ids {
			copy(dp.Pool.Bytes(id, &dp.Pool.meta[id])[EthHeaderLen:], heads[i][:])
		}
		if done := dp.ip4RewriteRun(in, 0, false, &nexts); done != in.N {
			b.Fatalf("stopped at packet %d", done)
		}
	}
}

// BenchmarkRewritePlain is BenchmarkRewriteRun with the loop for the plain case.
func BenchmarkRewritePlain(b *testing.B) {
	dp := NewForwarder(Config{Routes: 64})
	ids := benchSetup(b, dp, 128)
	in := &Frame{N: copy(new(Frame).Buffers[:], ids)}
	copy(in.Buffers[:], ids)
	var heads [128][IPv4HeaderLen]byte
	for i, id := range ids {
		m := &dp.Pool.meta[id]
		m.NextHop = 1
		m.L3Off = EthHeaderLen
		heads[i] = [IPv4HeaderLen]byte(dp.Pool.Bytes(id, m)[EthHeaderLen:])
	}
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n += len(ids) {
		for i, id := range ids {
			copy(dp.Pool.Bytes(id, &dp.Pool.meta[id])[EthHeaderLen:], heads[i][:])
		}
		if done := dp.ip4RewritePlain(in, 0); done != in.N {
			b.Fatalf("stopped at packet %d", done)
		}
	}
}
