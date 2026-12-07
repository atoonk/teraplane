package dataplane

import (
	"encoding/binary"
	"sync"
	"testing"
)

// TestLBDNATStoreConcurrent hammers the shared reverse-session store from many
// goroutines (the workers a flow's two directions can land on), race-detected.
func TestLBDNATStoreConcurrent(t *testing.T) {
	s := NewLBDNATStore()
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				k := natSessKey{proto: protoTCP, srcA: uint32(w)<<16 | uint32(i), dstA: 0x08080808, srcP: 80, dstP: uint16(i)}
				s.forward(k, 0xc6336401, 0, tcpFlagSYN, int64(i))
				if vip, _, ok := s.reverse(k, tcpFlagSYN|tcpFlagACK, int64(i)); !ok || vip != 0xc6336401 {
					t.Errorf("w%d i%d: reverse after forward failed (%v %v)", w, i, vip, ok)
					return
				}
				s.maybeSweep(int64(i))
			}
		}(w)
	}
	wg.Wait()
}

const (
	lbVIP4   = 0xc6336401 // 198.51.100.1 (the VIP)
	lbB1     = 0x0a000011 // 10.0.0.17 (backend 1)
	lbB2     = 0x0a000012 // 10.0.0.18 (backend 2)
	lbClient = 0xcb007107 // 203.0.113.7
)

var (
	lbB1MAC = [6]byte{2, 2, 2, 2, 0, 0x11}
	lbB2MAC = [6]byte{2, 2, 2, 2, 0, 0x12}
)

// lbRig builds a forwarder with the lb4 feature and one TCP VIP on vipPort whose
// backends are reachable (static neighbors) on port 0.
func lbRig(t *testing.T, vipPort uint16, backends ...uint32) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, IPv4Features: []Feature{LBFeature(), LBRevFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(0, lbB1, lbB1MAC)
	dp.AddNeighborStatic(0, lbB2, lbB2MAC)
	bes := make([]LBBackendConfig, len(backends))
	for i, b := range backends {
		bes[i] = LBBackendConfig{Addr: b, Weight: 1, IfID: 0}
	}
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbVIP4, Proto: protoTCP, Port: vipPort, Mode: LBModeDSRL2, Backends: bes}}})
	return dp
}

func dstMAC(frame []byte) [6]byte {
	var m [6]byte
	copy(m[:], frame[0:6])
	return m
}

// TestLBDSRL2: a packet to the VIP:service is sent to a backend by MAC rewrite,
// the destination IP stays the VIP (direct server return), and the TTL is
// decremented like any routed hop.
func TestLBDSRL2(t *testing.T) {
	dp := lbRig(t, 80, lbB1, lbB2)
	out, meta := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, 40000, 80))
	if out == nil {
		t.Fatalf("dropped: %v", dp.Drops)
	}
	if m := dstMAC(out); m != lbB1MAC && m != lbB2MAC {
		t.Fatalf("dst MAC %v is not a backend", m)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[16:20]) != lbVIP4 {
		t.Fatalf("dst IP rewritten (DSR-L2 must keep the VIP): %08x", binary.BigEndian.Uint32(ip[16:20]))
	}
	if ip[8] != 63 {
		t.Fatalf("TTL not decremented (64 -> 63): %d", ip[8])
	}
	if !ChecksumValid(ip) {
		t.Fatal("IP checksum invalid after rewrite")
	}
	if meta.OutputIf != 0 {
		t.Fatalf("egress %d, want 0 (backend segment)", meta.OutputIf)
	}
}

// TestLBBackendCounters: LBStats reports per-backend forward counters; every
// steered packet is attributed to exactly one backend, and both are used.
func TestLBBackendCounters(t *testing.T) {
	dp := lbRig(t, 80, lbB1, lbB2)
	const flows = 40
	for sp := uint16(20000); sp < 20000+flows; sp++ {
		if out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sp, 80)); out == nil {
			t.Fatalf("flow sport %d dropped", sp)
		}
	}
	st := dp.LBStats()
	if len(st) != 1 {
		t.Fatalf("want 1 VIP stat, got %d", len(st))
	}
	var total uint64
	nonzero := 0
	for _, b := range st[0].Backends {
		total += b.Pkts
		if b.Pkts > 0 {
			nonzero++
		}
		if b.Pkts > 0 && b.Bytes == 0 {
			t.Fatalf("backend %s has packets but zero bytes", b.Addr)
		}
	}
	if total != flows {
		t.Fatalf("counted %d packets across backends, want %d", total, flows)
	}
	if nonzero != 2 {
		t.Fatalf("want both backends used, got %d", nonzero)
	}
}

// TestLBDSREncap: a dsr-encap VIP IP-in-IP-encapsulates the client packet to the
// backend (reachable by routing, on a different subnet). The outer header is
// proto-4 from the encap source to the backend; the inner packet is preserved
// (dst still the VIP) with its TTL decremented once.
func TestLBDSREncap(t *testing.T) {
	const (
		encapSrc = 0xcb007102 // 203.0.113.2 (balancer's outer source)
		backend  = 0xac100005 // 172.16.0.5 (on a different subnet)
		gw       = 0xac100001 // 172.16.0.1 (route to the backend subnet)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, IPv4Features: []Feature{LBFeature(), LBRevFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	gwMAC := [6]byte{2, 2, 2, 2, 1, 1}
	dp.AddNeighborStatic(1, gw, gwMAC)
	dp.AddRouteV4(0xac100000, 24, gw, 1) // 172.16.0.0/24 via gw on port1 (the underlay route)
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbVIP4, Proto: protoTCP, Port: 80, Mode: LBModeDSREncap, EncapSrc: encapSrc,
		Backends: []LBBackendConfig{{Addr: backend, Weight: 1}}}}})

	out, meta := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, 40000, 80))
	if out == nil {
		t.Fatalf("encapsulated packet dropped: %v", dp.Drops)
	}
	if dstMAC(out) != gwMAC {
		t.Fatalf("outer frame not sent to the underlay gateway: %v", dstMAC(out))
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress %d, want 1 (toward the backend)", meta.OutputIf)
	}
	outer := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if outer[9] != 4 {
		t.Fatalf("outer proto %d, want 4 (IP-in-IP)", outer[9])
	}
	if binary.BigEndian.Uint32(outer[12:16]) != encapSrc || binary.BigEndian.Uint32(outer[16:20]) != backend {
		t.Fatalf("outer src/dst wrong: %08x -> %08x", binary.BigEndian.Uint32(outer[12:16]), binary.BigEndian.Uint32(outer[16:20]))
	}
	if !ChecksumValid(outer) {
		t.Fatal("outer IP checksum invalid")
	}
	inner := out[EthHeaderLen+IPv4HeaderLen : EthHeaderLen+2*IPv4HeaderLen]
	if binary.BigEndian.Uint32(inner[16:20]) != lbVIP4 {
		t.Fatalf("inner dst rewritten (DSR must keep the VIP): %08x", binary.BigEndian.Uint32(inner[16:20]))
	}
	if binary.BigEndian.Uint32(inner[12:16]) != lbClient {
		t.Fatal("inner src changed")
	}
	if inner[8] != 63 {
		t.Fatalf("inner TTL not decremented once (64 -> 63): %d", inner[8])
	}
	if !ChecksumValid(inner) {
		t.Fatal("inner IP checksum invalid after TTL decrement")
	}
}

// TestLBDNAT: a dnat VIP rewrites the destination to the backend on the forward
// path (client IP preserved) and rewrites the source back to the VIP on the
// return path, so an unmodified backend behind the balancer works.
func TestLBDNAT(t *testing.T) {
	const (
		backend = 0x0a00000b // 10.0.0.11 (unmodified server)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, IPv4Features: []Feature{LBFeature(), LBRevFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1}) // client-facing
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2}) // backend-facing
	backendMAC := [6]byte{2, 2, 2, 2, 0, 0x0b}
	clientMAC := [6]byte{2, 2, 2, 2, 0, 0x07}
	dp.AddNeighborStatic(1, backend, backendMAC)
	dp.AddNeighborStatic(0, lbClient, clientMAC)
	dp.AddRouteV4(backend, 32, backend, 1)   // DNAT'd dst -> backend on port1
	dp.AddRouteV4(lbClient, 32, lbClient, 0) // un-DNAT'd reply -> client on port0
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbVIP4, Proto: protoTCP, Port: 80, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: backend, Weight: 1}}}}})

	// forward: client -> VIP:80  =>  dst rewritten to the backend, src preserved.
	fwd, fmeta := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, 40000, 80))
	if fwd == nil {
		t.Fatalf("forward dropped: %v", dp.Drops)
	}
	fip := fwd[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(fip[16:20]) != backend {
		t.Fatalf("dst not DNAT'd to the backend: %08x", binary.BigEndian.Uint32(fip[16:20]))
	}
	if binary.BigEndian.Uint32(fip[12:16]) != lbClient {
		t.Fatal("client source address not preserved")
	}
	if fmeta.OutputIf != 1 || dstMAC(fwd) != backendMAC {
		t.Fatalf("not forwarded to the backend (egress %d, mac %v)", fmeta.OutputIf, dstMAC(fwd))
	}
	if !ChecksumValid(fip) || !tcpChecksumValid(fip, fwd[EthHeaderLen+IPv4HeaderLen:]) {
		t.Fatal("checksums invalid after DNAT")
	}

	// return: backend -> client  =>  source rewritten back to the VIP.
	rev, rmeta := inject(t, dp, 1, mkTCP(backend, lbClient, 80, 40000))
	if rev == nil {
		t.Fatalf("return dropped: %v (no reverse session?)", dp.Drops)
	}
	rip := rev[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(rip[12:16]) != lbVIP4 {
		t.Fatalf("return source not restored to the VIP: %08x", binary.BigEndian.Uint32(rip[12:16]))
	}
	if binary.BigEndian.Uint32(rip[16:20]) != lbClient {
		t.Fatal("client destination changed on the return")
	}
	if rmeta.OutputIf != 0 || dstMAC(rev) != clientMAC {
		t.Fatalf("return not routed to the client (egress %d)", rmeta.OutputIf)
	}
	if !ChecksumValid(rip) || !tcpChecksumValid(rip, rev[EthHeaderLen+IPv4HeaderLen:]) {
		t.Fatal("checksums invalid after un-DNAT")
	}
}

// TestLBConsistentAndSpread: one flow always hits the same backend; many flows
// spread across both.
func TestLBConsistentAndSpread(t *testing.T) {
	dp := lbRig(t, 80, lbB1, lbB2)
	a, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, 12345, 80))
	b, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, 12345, 80))
	if dstMAC(a) != dstMAC(b) {
		t.Fatal("same flow hit two different backends (not consistent)")
	}
	hits := map[[6]byte]int{}
	for sp := 20000; sp < 20200; sp++ {
		out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, uint16(sp), 80))
		if out == nil {
			t.Fatalf("flow sport %d dropped", sp)
		}
		hits[dstMAC(out)]++
	}
	if hits[lbB1MAC] == 0 || hits[lbB2MAC] == 0 {
		t.Fatalf("flows did not spread across both backends: %v", hits)
	}
}

// TestLBPunt: traffic to the VIP on a NON-service port is not load-balanced; it
// falls through to normal routing (here, a route sends it elsewhere).
func TestLBPunt(t *testing.T) {
	dp := lbRig(t, 80, lbB1, lbB2)
	dp.AddNeighborStatic(1, 0xcb007101, [6]byte{9, 9, 9, 9, 9, 1})
	dp.AddRouteV4(lbVIP4, 32, 0xcb007101, 1) // VIP routed elsewhere (stands in for local punt)
	out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, 40000, 81))
	if out == nil {
		t.Fatalf("non-service packet dropped: %v", dp.Drops)
	}
	if m := dstMAC(out); m == lbB1MAC || m == lbB2MAC {
		t.Fatal("non-service traffic to the VIP was load-balanced (must punt / route normally)")
	}
}

// TestMaglevDistributionAndDisruption: the Maglev table spreads slots evenly,
// and removing one backend of N moves far fewer slots than a naive rehash.
func TestMaglevDistributionAndDisruption(t *testing.T) {
	mk := func(addrs ...uint32) []lbBackend {
		b := make([]lbBackend, len(addrs))
		for i, a := range addrs {
			b[i] = lbBackend{addr: a, weight: 1}
		}
		return b
	}
	be := mk(0x0a000001, 0x0a000002, 0x0a000003, 0x0a000004, 0x0a000005)
	tbl := buildMaglev(be)
	if len(tbl) != maglevM {
		t.Fatalf("table size %d, want %d", len(tbl), maglevM)
	}
	counts := make([]int, len(be))
	for _, b := range tbl {
		counts[b]++
	}
	exp := maglevM / len(be)
	for i, c := range counts {
		if c < exp*85/100 || c > exp*115/100 {
			t.Fatalf("backend %d got %d slots, expected ~%d (uneven)", i, c, exp)
		}
	}
	// remove one backend: count slots whose serving backend identity changed.
	be2 := mk(0x0a000001, 0x0a000002, 0x0a000003, 0x0a000004)
	tbl2 := buildMaglev(be2)
	disrupted := 0
	for i := 0; i < maglevM; i++ {
		if be[tbl[i]].addr != be2[tbl2[i]].addr {
			disrupted++
		}
	}
	frac := float64(disrupted) / maglevM
	// removing 1 of 5 must move that backend's ~1/5 of slots; Maglev keeps total
	// disruption close to 1/N. A naive hash-mod-N would move ~(N-1)/N ≈ 80%.
	if frac > 0.35 {
		t.Fatalf("disruption %.1f%% too high (Maglev target ~20%%, naive rehash ~80%%)", frac*100)
	}
	if frac == 0 {
		t.Fatal("removing a backend moved no slots (impossible)")
	}
}

// TestMaglevWeights: a heavier backend gets proportionally more slots, and a
// weight-0 backend is excluded (drained).
func TestMaglevWeights(t *testing.T) {
	be := []lbBackend{
		{addr: 0x0a000001, weight: 3},
		{addr: 0x0a000002, weight: 1},
		{addr: 0x0a000003, weight: 0}, // drained
	}
	tbl := buildMaglev(be)
	counts := make([]int, len(be))
	for _, b := range tbl {
		counts[b]++
	}
	if counts[2] != 0 {
		t.Fatalf("drained (weight 0) backend got %d slots, want 0", counts[2])
	}
	ratio := float64(counts[0]) / float64(counts[1])
	if ratio < 2.7 || ratio > 3.3 {
		t.Fatalf("weight-3:weight-1 ratio %.2f, want ~3", ratio)
	}
}

// TestMaglevNoBackends: an empty / all-drained set yields no table (VIP punts).
func TestMaglevNoBackends(t *testing.T) {
	if tbl := buildMaglev(nil); tbl != nil {
		t.Fatal("empty backend set should yield a nil table")
	}
	if tbl := buildMaglev([]lbBackend{{addr: 1, weight: 0}}); tbl != nil {
		t.Fatal("all-drained backend set should yield a nil table")
	}
}

// --- P1: flow-affinity cache ------------------------------------------------

const (
	lbB3 = 0x0a000013
	lbB4 = 0x0a000014
	lbB5 = 0x0a000015
)

// macFor is the deterministic backend MAC used by the rig (matches lbB1MAC/lbB2MAC).
func macFor(addr uint32) [6]byte {
	return [6]byte{2, 2, 2, 2, byte(addr >> 8), byte(addr)}
}

func cfgs(addrs ...uint32) []LBBackendConfig {
	b := make([]LBBackendConfig, len(addrs))
	for i, a := range addrs {
		b[i] = LBBackendConfig{Addr: a, Weight: 1, IfID: 0}
	}
	return b
}

// lbSet re-pushes an LB program (a new backend set) onto an existing rig; the
// per-worker flow cache persists across the change.
func lbSet(t *testing.T, dp *Dataplane, port uint16, bes []LBBackendConfig) {
	t.Helper()
	for _, b := range bes {
		dp.AddNeighborStatic(0, b.Addr, macFor(b.Addr))
	}
	dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{
		Addr: lbVIP4, Proto: protoTCP, Port: port, Mode: LBModeDSRL2, Backends: bes}}})
}

// TestLBFlowPinOverridesTable is the core P1 guarantee: an established flow stays
// on its original backend after a backend is added, even though the rebuilt
// Maglev table would now send it elsewhere.
func TestLBFlowPinOverridesTable(t *testing.T) {
	two := []lbBackend{{addr: lbB1, weight: 1}, {addr: lbB2, weight: 1}}
	five := []lbBackend{{addr: lbB1, weight: 1}, {addr: lbB2, weight: 1},
		{addr: lbB3, weight: 1}, {addr: lbB4, weight: 1}, {addr: lbB5, weight: 1}}
	t2, t5 := buildMaglev(two), buildMaglev(five)

	// find a client flow the table REMAPS when the pool grows from 2 to 5.
	var sport uint16
	var wantPin, tableAfter uint32
	for sp := uint16(1000); sp < 6000; sp++ {
		fh := flowHash4(mkTCP(lbClient, lbVIP4, sp, 80), EthHeaderLen)
		a2, a5 := two[t2[fh%maglevM]].addr, five[t5[fh%maglevM]].addr
		if a2 != a5 {
			sport, wantPin, tableAfter = sp, a2, a5
			break
		}
	}
	if wantPin == 0 {
		t.Fatal("could not find a flow the table remaps (test setup)")
	}

	dp := lbRig(t, 80, lbB1, lbB2)
	out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sport, 80))
	if dstMAC(out) != macFor(wantPin) {
		t.Fatalf("initial backend %v, expected %08x", dstMAC(out), wantPin)
	}
	lbSet(t, dp, 80, cfgs(lbB1, lbB2, lbB3, lbB4, lbB5)) // table regenerates
	out2, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sport, 80))
	if dstMAC(out2) != macFor(wantPin) {
		t.Fatalf("flow moved to %v after a backend add; the table would map it to %08x, "+
			"but the cache should pin it to %08x", dstMAC(out2), tableAfter, wantPin)
	}
}

// TestLBFlowMigrateOnRemove: when a pinned backend is removed, its flows migrate
// to a live backend (check-on-use), never serving the dead pin.
func TestLBFlowMigrateOnRemove(t *testing.T) {
	dp := lbRig(t, 80, lbB1, lbB2)
	var sport uint16
	for sp := uint16(1000); sp < 4000; sp++ {
		out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sp, 80))
		if dstMAC(out) == macFor(lbB1) {
			sport = sp
			break
		}
	}
	if sport == 0 {
		t.Fatal("no flow landed on B1")
	}
	lbSet(t, dp, 80, cfgs(lbB2)) // remove B1 entirely
	out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sport, 80))
	if out == nil {
		t.Fatalf("migrated flow dropped: %v", dp.Drops)
	}
	if dstMAC(out) != macFor(lbB2) {
		t.Fatalf("removed backend's flow did not migrate (still %v)", dstMAC(out))
	}
}

// TestLBFlowDrain: a drained (weight 0) backend keeps its existing pins but takes
// no new flows.
func TestLBFlowDrain(t *testing.T) {
	dp := lbRig(t, 80, lbB1, lbB2)
	var sport uint16
	for sp := uint16(1000); sp < 4000; sp++ {
		out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sp, 80))
		if dstMAC(out) == macFor(lbB1) {
			sport = sp
			break
		}
	}
	if sport == 0 {
		t.Fatal("no flow landed on B1")
	}
	lbSet(t, dp, 80, []LBBackendConfig{{Addr: lbB1, Weight: 0}, {Addr: lbB2, Weight: 1}}) // drain B1
	// the existing flow stays pinned to the drained backend
	out, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sport, 80))
	if dstMAC(out) != macFor(lbB1) {
		t.Fatalf("drained backend lost its existing pin: %v", dstMAC(out))
	}
	// no NEW flow lands on the drained backend
	for sp := uint16(6000); sp < 6300; sp++ {
		o, _ := inject(t, dp, 0, mkTCP(lbClient, lbVIP4, sp, 80))
		if dstMAC(o) == macFor(lbB1) {
			t.Fatalf("new flow (sport %d) picked the drained backend", sp)
		}
	}
}

// TestFlowCache: the direct-mapped cache basics — hit after insert, a colliding
// different key is a clean miss (never a wrong pin), and same-slot insert evicts.
func TestFlowCache(t *testing.T) {
	c := newFlowCache(16)
	if len(c.ents) != 16 {
		t.Fatalf("cache size %d, want 16", len(c.ents))
	}
	k1 := lbFlowKey{srcA: 1, dstA: 2, srcP: 3, dstP: 4, proto: 6}
	if _, ok := c.lookup(k1, 100); ok {
		t.Fatal("empty cache returned a hit")
	}
	c.insert(k1, 100, 0xaa)
	if b, ok := c.lookup(k1, 100); !ok || b != 0xaa {
		t.Fatalf("miss after insert: b=%x ok=%v", b, ok)
	}
	k2 := lbFlowKey{srcA: 9, dstA: 2, srcP: 3, dstP: 4, proto: 6} // same slot (same hash), different key
	if _, ok := c.lookup(k2, 100); ok {
		t.Fatal("slot collision returned a wrong pin")
	}
	c.insert(k2, 100, 0xbb) // evicts k1
	if _, ok := c.lookup(k1, 100); ok {
		t.Fatal("k1 should have been evicted by k2 (same slot)")
	}
	if b, _ := c.lookup(k2, 100); b != 0xbb {
		t.Fatalf("k2 lost: %x", b)
	}
}
