package dataplane

import (
	"encoding/binary"
	"testing"
)

// mkV4Flow builds an IPv4 TCP/UDP packet with a full L4 header so the 5-tuple
// varies per flow. proto 6=TCP 17=UDP.
// flowSrc is the i-th of a set of well-spread source addresses in 20.0.0.0/8.
// (The spread used to run over the whole 32 bits, which put some of them in
// 0/8, 127/8 and 224/4, where ip4-input now drops them.)
func flowSrc(i int) uint32 { return 0x14000000 | uint32(i)*2654435761>>8 }

func mkV4Flow(dst, src uint32, sport, dport uint16, proto byte) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+8)
	copy(p[0:6], []byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	copy(p[6:12], []byte{0x02, 0xf1, 0, 0, 0, 9})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+8))
	h[8] = 64
	h[9] = proto
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	l4 := p[EthHeaderLen+IPv4HeaderLen:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	return p
}

// ecmp3 sets up three egress interfaces (ports 0,1,2), each connected with a
// static neighbor of a distinct MAC, and returns their MACs. The caller installs
// the multipath route.
func ecmp3(t *testing.T) (dp *Dataplane, macs [3][6]byte, nh [3]uint32) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	for i := 0; i < 3; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		dp.SetInterfaceAddr(uint16(i), 0x0a000001+uint32(i)<<8) // 10.0.i.1
		nh[i] = 0x0a000002 + uint32(i)<<8                       // 10.0.i.2
		macs[i] = [6]byte{2, 0xaa, 0, 0, 0, byte(i + 1)}
		dp.AddNeighborStatic(uint16(i), nh[i], macs[i])
	}
	return dp, macs, nh
}

// egressMAC returns the dst MAC of a forwarded packet — identifies the path.
func egressMAC(out []byte) [6]byte {
	var m [6]byte
	copy(m[:], out[0:6])
	return m
}

// TestECMPDistributesAndPins: many flows spread across all three paths, and each
// flow deterministically pins to one path (re-injecting is identical).
func TestECMPDistributesAndPins(t *testing.T) {
	dp, macs, nh := ecmp3(t)
	dp.AddRouteV4Multi(0x01000000, 8, nh[:], []uint16{0, 1, 2}) // 1.0.0.0/8 ECMP x3

	byMAC := map[[6]byte]int{}
	assign := map[uint32][6]byte{} // flowkey -> path
	const N = 600
	for i := 0; i < N; i++ {
		src := flowSrc(i) // vary the 5-tuple
		sport := uint16(1024 + i)
		pkt := mkV4Flow(0x01020304, src, sport, 80, 6)
		out, _ := inject(t, dp, 0, pkt)
		if out == nil {
			t.Fatalf("flow %d dropped: %v", i, dp.Drops)
		}
		m := egressMAC(out)
		byMAC[m]++
		key := src ^ uint32(sport)
		assign[key] = m
		// re-inject the SAME flow: must pin to the same path
		out2, _ := inject(t, dp, 0, pkt)
		if egressMAC(out2) != m {
			t.Fatalf("flow %d not pinned: %x then %x", i, m, egressMAC(out2))
		}
	}
	// all three paths used, none wildly starved (expect ~1/3 each; require >10%)
	for i, mac := range macs {
		if byMAC[mac] == 0 {
			t.Fatalf("path %d (%x) received no traffic", i, mac)
		}
		if byMAC[mac] < N/10 {
			t.Errorf("path %d starved: %d/%d (<10%%)", i, byMAC[mac], N)
		}
	}
	// full re-run: with the path set unchanged, every flow lands where it did.
	for i := 0; i < N; i++ {
		src := flowSrc(i)
		sport := uint16(1024 + i)
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, src, sport, 80, 6))
		if egressMAC(out) != assign[src^uint32(sport)] {
			t.Fatalf("flow %d moved on a stable path set", i)
		}
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d/%d free", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// TestECMPWithdrawRecovers: withdrawing a next hop leaves the survivors carrying
// all flows with no drops, and the withdrawn path receives nothing.
func TestECMPWithdrawRecovers(t *testing.T) {
	dp, macs, nh := ecmp3(t)
	dp.AddRouteV4Multi(0x01000000, 8, nh[:], []uint16{0, 1, 2})

	// withdraw path 2: reprogram the route with the two survivors.
	dp.AddRouteV4Multi(0x01000000, 8, nh[:2], []uint16{0, 1})

	byMAC := map[[6]byte]int{}
	const N = 400
	for i := 0; i < N; i++ {
		src := flowSrc(i)
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, src, uint16(1024+i), 80, 6))
		if out == nil {
			t.Fatalf("flow %d dropped after withdrawal: %v", i, dp.Drops)
		}
		byMAC[egressMAC(out)]++
	}
	if byMAC[macs[2]] != 0 {
		t.Fatalf("withdrawn path 2 still received %d packets", byMAC[macs[2]])
	}
	if byMAC[macs[0]] == 0 || byMAC[macs[1]] == 0 {
		t.Fatalf("a surviving path is unused: %v", byMAC)
	}
}

// TestECMPUpdateStickyOnWithdraw: withdrawing 1 of K paths via UpdateRouteV4Multi
// (the fixed-bucket in-place update) moves ONLY the flows that were on the withdrawn
// path — every survivor keeps its egress. With a naive buckets[flow%N] table, N→N-1
// would reshuffle ~(K-1)/K of flows; the fixed 64-bucket table holds them at ~1/K.
func TestECMPUpdateStickyOnWithdraw(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 8})
	const K = 4
	var macs [K][6]byte
	var nh [K]uint32
	for i := 0; i < K; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		dp.SetInterfaceAddr(uint16(i), 0x0a000001+uint32(i)<<8)
		nh[i] = 0x0a000002 + uint32(i)<<8
		macs[i] = [6]byte{2, 0xaa, 0, 0, 0, byte(i + 1)}
		dp.AddNeighborStatic(uint16(i), nh[i], macs[i])
	}
	ifIDs := []uint16{0, 1, 2, 3}
	dp.AddRouteV4Multi(0x01000000, 8, nh[:], ifIDs)

	const N = 2000
	before := make([]([6]byte), N)
	flows := make([]struct {
		src   uint32
		sport uint16
	}, N)
	for i := 0; i < N; i++ {
		flows[i].src = flowSrc(i)
		flows[i].sport = uint16(1024 + i)
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, flows[i].src, flows[i].sport, 80, 6))
		if out == nil {
			t.Fatalf("flow %d dropped: %v", i, dp.Drops)
		}
		before[i] = egressMAC(out)
	}

	// withdraw path 3 IN PLACE (survivors 0,1,2).
	dp.UpdateRouteV4Multi(0x01000000, 8, nh[:3], ifIDs[:3])

	moved, movedOffWithdrawn := 0, 0
	for i := 0; i < N; i++ {
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, flows[i].src, flows[i].sport, 80, 6))
		if out == nil {
			t.Fatalf("flow %d dropped after withdrawal: %v", i, dp.Drops)
		}
		now := egressMAC(out)
		if now == macs[3] {
			t.Fatalf("flow %d still on withdrawn path 3", i)
		}
		if now != before[i] {
			moved++
			if before[i] == macs[3] {
				movedOffWithdrawn++
			} else {
				t.Fatalf("flow %d moved off SURVIVING path %x -> %x (not sticky)", i, before[i], now)
			}
		}
	}
	// every moved flow was on the withdrawn path; total churn ~1/K.
	if movedOffWithdrawn != moved {
		t.Fatalf("some flows moved off survivors: %d of %d", moved-movedOffWithdrawn, moved)
	}
	frac := float64(moved) / float64(N)
	if frac > 0.35 { // ideal 1/4 = 0.25; allow hashing noise, but nowhere near (K-1)/K
		t.Fatalf("churn %.1f%% too high for a fixed table (want ~25%%)", frac*100)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d/%d free", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// ecmpN sets up n egress ports with a static neighbor each, returning MACs+nexthops.
func ecmpN(t *testing.T, n int) (dp *Dataplane, macs [][6]byte, nh []uint32) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: n + 2})
	macs = make([][6]byte, n)
	nh = make([]uint32, n)
	for i := 0; i < n; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		dp.SetInterfaceAddr(uint16(i), 0x0a000001+uint32(i)<<8)
		nh[i] = 0x0a000002 + uint32(i)<<8
		macs[i] = [6]byte{2, 0xaa, 0, 0, 0, byte(i + 1)}
		dp.AddNeighborStatic(uint16(i), nh[i], macs[i])
	}
	return dp, macs, nh
}

// TestECMPWeightedDistribution: with unequal weights, each path's measured share of
// flows tracks its configured weight (within hashing noise), and the low-weight path
// is never black-holed.
func TestECMPWeightedDistribution(t *testing.T) {
	dp, macs, nh := ecmpN(t, 3)
	weights := []uint16{1, 1, 6} // shares 12.5% / 12.5% / 75%
	dp.AddRouteV4MultiW(0x01000000, 8, nh, []uint16{0, 1, 2}, weights)

	byMAC := map[[6]byte]int{}
	const N = 8000
	for i := 0; i < N; i++ {
		src := flowSrc(i)
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, src, uint16(1024+i), 80, 6))
		if out == nil {
			t.Fatalf("flow %d dropped: %v", i, dp.Drops)
		}
		byMAC[egressMAC(out)]++
	}
	sum := 0
	for _, w := range weights {
		sum += int(w)
	}
	for i, mac := range macs {
		got := float64(byMAC[mac]) / float64(N)
		want := float64(weights[i]) / float64(sum)
		if byMAC[mac] == 0 {
			t.Fatalf("weighted path %d black-holed", i)
		}
		if d := got - want; d < -0.03 || d > 0.03 { // within 3 points of the configured share
			t.Errorf("path %d share %.1f%%, want ~%.1f%% (weight %d)", i, got*100, want*100, weights[i])
		}
	}
}

// TestECMPWeightChangeSticky: raising one path's weight in place moves only enough
// flows to hit the new share — flows on paths whose share didn't grow stay put where
// they can (movement is bounded by the share delta, far below a full reshuffle).
func TestECMPWeightChangeSticky(t *testing.T) {
	dp, _, nh := ecmpN(t, 3)
	ifIDs := []uint16{0, 1, 2}
	dp.AddRouteV4MultiW(0x01000000, 8, nh, ifIDs, []uint16{1, 1, 1}) // start equal

	const N = 3000
	before := make([][6]byte, N)
	srcs := make([]uint32, N)
	for i := 0; i < N; i++ {
		srcs[i] = flowSrc(i)
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, srcs[i], uint16(1024+i), 80, 6))
		before[i] = egressMAC(out)
	}
	// bump path 2 to weight 4 (shares 1/6,1/6,4/6) in place — same members, same T.
	dp.UpdateRouteV4MultiW(0x01000000, 8, nh, ifIDs, []uint16{1, 1, 4})

	moved := 0
	for i := 0; i < N; i++ {
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, srcs[i], uint16(1024+i), 80, 6))
		if egressMAC(out) != before[i] {
			moved++
		}
	}
	// ideal net shift ~ (4/6 - 1/3) = 1/3 of flows onto path 2; require well under a
	// full reshuffle (a naive rebuild would move ~2/3+).
	if frac := float64(moved) / float64(N); frac > 0.45 {
		t.Fatalf("weight change moved %.1f%% of flows, want ~33%% (not a full reshuffle)", frac*100)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d/%d free", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// TestECMPPacketIdenticalToDirect: ECMP only SELECTS a path; the forwarded bytes
// must be identical to what a direct single-path route to the chosen next hop
// produces. (Differential check against the flat adjacency path.)
func TestECMPPacketIdenticalToDirect(t *testing.T) {
	dp, _, nh := ecmp3(t)
	dp.AddRouteV4Multi(0x01000000, 8, nh[:], []uint16{0, 1, 2})

	ref, _, _ := ecmp3(t) // identical topology, but single-path routes per nh
	for i := 0; i < 3; i++ {
		ref.AddRouteV4(uint32(2+i)<<24, 8, nh[i], uint16(i)) // 2/8, 3/8, 4/8 (distinct)
	}

	for i := 0; i < 200; i++ {
		src := flowSrc(i)
		sport := uint16(1024 + i)
		out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, src, sport, 80, 6))
		if out == nil {
			t.Fatalf("flow %d dropped", i)
		}
		// which path did ECMP pick? match by MAC to the corresponding ref route.
		mac := egressMAC(out)
		var path int = -1
		for j := 0; j < 3; j++ {
			if mac == [6]byte{2, 0xaa, 0, 0, 0, byte(j + 1)} {
				path = j
			}
		}
		if path < 0 {
			t.Fatalf("flow %d egressed an unknown MAC %x", i, mac)
		}
		// send the same flow through the ref's direct route to that same nh.
		refDst := uint32(2+path)<<24 | 0x0304
		refOut, _ := inject(t, ref, 0, mkV4Flow(refDst, src, sport, 80, 6))
		// compare everything except the dst IP field (different test prefix).
		a := append([]byte(nil), out...)
		b := append([]byte(nil), refOut...)
		// zero the dst-IP + IP checksum in both (the only intended difference)
		for _, buf := range [][]byte{a, b} {
			ip := buf[EthHeaderLen:]
			binary.BigEndian.PutUint32(ip[16:20], 0)
			ip[10], ip[11] = 0, 0
		}
		if string(a) != string(b) {
			t.Fatalf("flow %d: ECMP output differs from direct path %d\n ecmp %x\n ref  %x", i, path, a, b)
		}
	}
}

// TestECMPSinglePathIsFlat: a "multipath" route with one next hop allocates NO
// load-balance object — it is the flat adjacency fast path.
func TestECMPSinglePathIsFlat(t *testing.T) {
	dp, _, nh := ecmp3(t)
	dp.AddRouteV4Multi(0x01000000, 8, nh[:1], []uint16{0})
	if used, _ := dp.LBInUse(); used != 0 {
		t.Fatalf("single-path route allocated %d load-balance objects, want 0", used)
	}
	out, _ := inject(t, dp, 0, mkV4Flow(0x01020304, 0x14000001, 1234, 80, 6))
	if out == nil || egressMAC(out) != [6]byte{2, 0xaa, 0, 0, 0, 1} {
		t.Fatalf("single-path multipath route did not forward correctly")
	}
}

// TestECMPFragmentPinning: all fragments of a datagram (including the first, MF
// set) hash L3-only, so they pin to ONE path regardless of ports.
func TestECMPFragmentPinning(t *testing.T) {
	dp, _, nh := ecmp3(t)
	dp.AddRouteV4Multi(0x01000000, 8, nh[:], []uint16{0, 1, 2})

	mkFrag := func(src uint32, offset uint16, mf bool, sport uint16) []byte {
		p := mkV4Flow(0x01020304, src, sport, 80, 6)
		h := p[EthHeaderLen:]
		flags := offset / 8
		if mf {
			flags |= 0x2000
		}
		binary.BigEndian.PutUint16(h[6:8], flags)
		h[10], h[11] = 0, 0
		binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h[:IPv4HeaderLen]))
		return p
	}
	for i := 0; i < 50; i++ {
		src := flowSrc(i)
		// first fragment (MF, offset 0, has ports) and a later fragment (offset
		// 185, no meaningful ports) of the same datagram must pick the same path.
		first, _ := inject(t, dp, 0, mkFrag(src, 0, true, 4000))
		later, _ := inject(t, dp, 0, mkFrag(src, 1480, false, 9999))
		if first == nil || later == nil {
			t.Fatalf("frag %d dropped", i)
		}
		if egressMAC(first) != egressMAC(later) {
			t.Fatalf("frag %d split across paths: %x vs %x", i, egressMAC(first), egressMAC(later))
		}
	}
}

// TestECMPLifecycleNoLeak: installing then deleting an ECMP route returns the
// load-balance and adjacency pools to their pre-route occupancy.
func TestECMPLifecycleNoLeak(t *testing.T) {
	dp, _, nh := ecmp3(t)
	adjUsed0, _ := dp.AdjInUse()
	lbUsed0, _ := dp.LBInUse()

	dp.AddRouteV4Multi(0x01000000, 8, nh[:], []uint16{0, 1, 2})
	if used, _ := dp.LBInUse(); used != 1 {
		t.Fatalf("LB in use = %d, want 1", used)
	}
	dp.DeleteRouteV4(0x01000000, 8, 0)
	if used, _ := dp.LBInUse(); used != 0 {
		t.Fatalf("LB not freed after route delete: %d in use", used)
	}
	if used, _ := dp.AdjInUse(); used != adjUsed0 {
		t.Fatalf("adjacency leak: %d in use, want %d", used, adjUsed0)
	}
	if lbUsed0 != 0 {
		t.Fatalf("unexpected pre-existing LB objects: %d", lbUsed0)
	}
	// the freed LB index is reused, not grown.
	dp.AddRouteV4Multi(0x03000000, 8, nh[:], []uint16{0, 1, 2})
	if _, free := dp.LBInUse(); free != 0 {
		t.Fatalf("freed LB slot not reused (free=%d)", free)
	}
}

// v6addr builds a 2001:db8:AABB:: style address quickly.
func v6addr(net uint16, host byte) IP6 {
	return ip6(0x20, 0x01, 0x0d, 0xb8, byte(net>>8), byte(net), 0, 0, 0, 0, 0, 0, 0, 0, 0, host)
}

// TestECMP6DistributesAndPins: IPv6 multipath — flows spread across all paths
// and pin deterministically.
func TestECMP6DistributesAndPins(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	var macs [3][6]byte
	var nh [3]IP6
	for i := 0; i < 3; i++ {
		dp.SetPortMAC(uint16(i), [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		dp.SetInterfaceAddr6(uint16(i), v6addr(uint16(i), 1))
		nh[i] = v6addr(uint16(i), 2)
		macs[i] = [6]byte{2, 0xaa, 0, 0, 0, byte(i + 1)}
		dp.AddNeighbor6Static(uint16(i), nh[i], macs[i])
	}
	dst := ip6(0x30, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07)
	dp.AddRoute6Multi(mask6(dst, 16), 16, nh[:], []uint16{0, 1, 2}) // 3001::/16 ECMP

	byMAC := map[[6]byte]int{}
	const N = 400
	for i := 0; i < N; i++ {
		src := v6addr(0x1400, byte(i))
		src[8], src[9] = byte(i>>8), byte(i) // vary more bits
		sport := uint16(1024 + i)
		pkt := mkV6L4(src, dst, 6, sport, 80)
		out, _ := inject(t, dp, 0, pkt)
		if out == nil {
			t.Fatalf("v6 flow %d dropped: %v", i, dp.Drops)
		}
		byMAC[egressMAC(out)]++
		out2, _ := inject(t, dp, 0, pkt) // pin
		if egressMAC(out2) != egressMAC(out) {
			t.Fatalf("v6 flow %d not pinned", i)
		}
	}
	for i, mac := range macs {
		if byMAC[mac] < N/10 {
			t.Errorf("v6 path %d starved: %d/%d", i, byMAC[mac], N)
		}
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("v6 buffer leak")
	}
}

// BenchmarkSinglePathForward measures the ordinary (non-ECMP) IPv4 forward path
// end to end — ethernet-input -> ip4-input -> ip4-lookup -> ip4-rewrite -> tx —
// which is where the forwarding-handle `fwdIsObj` branch was added. This is the
// fast-path guardrail: single-path forwarding must stay effectively unchanged.
func BenchmarkSinglePathForward(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.AddNeighborStatic(0, 0x0a000002, [6]byte{2, 0xaa, 0, 0, 0, 1})
	dp.AddRouteV4(0x01000000, 8, 0x0a000002, 0) // single-path 1.0.0.0/8
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}

	const batch = 256
	pkts := make([][]byte, batch)
	for i := range pkts {
		pkts[i] = mkV4Flow(0x01020304, 0x14000000+uint32(i), uint16(1024+i), 80, 6)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f := dp.GetFrame()
		for j := 0; j < batch; j++ {
			id, _ := dp.Pool.Alloc()
			copy(dp.Pool.Data(id)[Headroom:], pkts[j])
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkts[j])), 0)
			f.Buffers[f.N] = id
			f.N++
		}
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	b.StopTimer()
	if dp.TxPackets == 0 {
		b.Fatal("nothing forwarded")
	}
}

// TestECMPMultiWorkerConsistency: independent per-worker Dataplane replicas (the
// shared-nothing model) each build their own load-balance + adjacencies from the
// same route program, and MUST agree on flow->path — a flow lands on the same
// next hop on every replica (deterministic hash + identical bucket order), while
// still distributing across paths. This is the multi-worker correctness proof.
func TestECMPMultiWorkerConsistency(t *testing.T) {
	const workers = 4
	reps := make([]*Dataplane, workers)
	for w := range reps {
		dp, _, nh := ecmp3(t) // identical topology per replica (as ExecEach fans out)
		dp.AddRouteV4Multi(0x01000000, 8, nh[:], []uint16{0, 1, 2})
		reps[w] = dp
	}
	byMAC := map[[6]byte]int{}
	const N = 300
	for i := 0; i < N; i++ {
		src := flowSrc(i)
		sport := uint16(1024 + i)
		pkt := mkV4Flow(0x01020304, src, sport, 80, 6)
		var first [6]byte
		for w, dp := range reps {
			out, _ := inject(t, dp, 0, pkt)
			if out == nil {
				t.Fatalf("worker %d dropped flow %d", w, i)
			}
			mac := egressMAC(out)
			if w == 0 {
				first = mac
				byMAC[mac]++
			} else if mac != first {
				t.Fatalf("flow %d diverged across workers: w0=%x w%d=%x", i, first, w, mac)
			}
		}
	}
	// distribution still holds (measured on replica 0).
	if len(byMAC) < 3 {
		t.Fatalf("flows did not spread across all paths: %v", byMAC)
	}
}

// FuzzFlowHash: the ECMP flow hashers must never panic or read out of bounds on
// any bytes / any L3 offset (defense in depth against a hostile L3Off).
func FuzzFlowHash(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 80, 0, 80}, 0)
	f.Add(make([]byte, 60), 14)
	f.Fuzz(func(t *testing.T, data []byte, l3 int) {
		if l3 < 0 || l3 > len(data) {
			l3 = 0
		}
		_ = flowHash4(data, l3) // must not panic
		_ = flowHash6(data, l3)
	})
}
