package dataplane

// Where the CGNAT established path actually spends its time.
//
// NAT is the only feature on the 100G rig that saturates CPU (98% against 44%
// for plain forwarding), so it is worth knowing which part of the per-packet
// work that is before optimizing any of it. One answer is to precompute the
// whole translation at session-create time and make the datapath branch-free;
// whether that is worth doing depends on how much of our packet cost is the
// rewrite and how much is the lookup it follows.
//
// These three benchmarks decompose the same packet:
//
//	CGTranslateEstablished  the whole node-level path, as a packet sees it
//	CGFindEstablished       the store lookup alone (hash, probe, DRAM miss)
//	CGRewriteOnly           the header rewrite alone (the branches precomputing removes)
//
// Run them at a table size where the index does not fit in cache, because at
// 4096 sessions everything is L2-resident and the ratio is a fiction.

import (
	"encoding/binary"
	"testing"
)

// benchSessions is large enough that the index and slab miss cache, which is
// the regime a CGN runs in. 1M sessions is ~120 MB of store.
const benchSessions = 1 << 20

// cgBenchRig builds a store holding n established sessions and returns the
// dataplane, the store, and a packet belonging to one of them.
func cgBenchRig(b *testing.B, n int) (*Dataplane, *cgStore, BufferID, *PacketBuffer) {
	b.Helper()
	// 1M inside SOCKETS need 1M external ports, and one address has 64512 of
	// them — so the rig needs a pool, exactly as a real deployment does.
	var pool []uint32
	for i := 0; i < 32; i++ {
		pool = append(pool, natExt+uint32(i))
	}
	h := NewCGStore(uint32(n)+1024, wholeRange(pool...), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xff000000, ExtAddr: natExt}},
	}
	cfg.SetCGStore(h)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
	dp.SetNAT(cfg)

	// Sessions spread over many inside hosts and ports, so the probe lands all
	// over the index rather than walking one hot region.
	st := h.st
	for i := 0; i < n; i++ {
		in := 0x0a000000 | uint32(i>>10)&0xffff
		if se, _ := st.create(mkReq(protoUDP, in, uint16(1024+i&0x3ff), wanHost, 53, 0)); se == nil {
			b.Fatalf("only %d of %d sessions materialized: the rig is measuring the wrong thing", i, n)
		}
	}

	// The packet under test belongs to a session in the middle of the table.
	mid := n / 2
	pkt := mkUDPPol(0x0a000000|uint32(mid>>10)&0xffff, wanHost, uint16(1024+mid&0x3ff), 53)
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	m.L3Off = EthHeaderLen
	return dp, st, id, m
}

// The whole per-packet path for an established flow: role dispatch, header
// parse, store lookup, rewrite, counters.
func BenchmarkCGTranslateEstablished(b *testing.B) {
	dp, _, id, m := cgBenchRig(b, benchSessions)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = dp.natTranslate(id, m, natInside, dp.nat, 0, 0)
	}
}

// The lookup alone. Everything above this line in the translate path is header
// parsing; everything below it is the rewrite.
func BenchmarkCGFindEstablished(b *testing.B) {
	dp, st, id, _ := cgBenchRig(b, benchSessions)
	data := dp.Pool.Data(id)[Headroom:]
	l3 := EthHeaderLen
	src := binary.BigEndian.Uint32(data[l3+12:])
	dst := binary.BigEndian.Uint32(data[l3+16:])
	sport := binary.BigEndian.Uint16(data[l3+20:])
	dport := binary.BigEndian.Uint16(data[l3+22:])
	k := cgMakeKey(protoUDP, src, dst, sport, dport, 0)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, sh, ok := st.find(k, cgFwd)
		if !ok {
			b.Fatal("session not found: the benchmark is measuring a miss")
		}
		release(sh)
	}
}

// The same lookup with a DIFFERENT session every iteration, which is what a
// million concurrent flows actually do to the index. BenchmarkCGFindEstablished
// re-probes one key, so its line stays in L1 and it measures the instruction
// count rather than the memory system; the gap between the two is the DRAM miss
// the real datapath pays and the rewrite does not.
func BenchmarkCGFindScattered(b *testing.B) {
	_, st, _, _ := cgBenchRig(b, benchSessions)
	keys := make([]cgKey, benchSessions)
	for i := range keys {
		in := 0x0a000000 | uint32(i>>10)&0xffff
		keys[i] = cgMakeKey(protoUDP, in, wanHost, uint16(1024+i&0x3ff), 53, 0)
	}
	// A large odd stride walks every key without the prefetcher following it.
	const stride = 524287
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, sh, ok := st.find(keys[(i*stride)%len(keys)], cgFwd)
		if !ok {
			b.Fatal("session not found: the benchmark is measuring a miss")
		}
		release(sh)
	}
}

// The rewrite alone — the part precomputing would remove. Whatever fraction of
// BenchmarkCGTranslateEstablished this is, is the ceiling on what a branch-free
// translation could win.
func BenchmarkCGRewriteOnly(b *testing.B) {
	dp, _, id, _ := cgBenchRig(b, benchSessions)
	data := dp.Pool.Data(id)[Headroom:]
	tg := natTarget{addr: natExt, port: 40000, hasPort: true}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dp.natRewrite(data, EthHeaderLen, IPv4HeaderLen, protoUDP, false, tg, false)
	}
}
