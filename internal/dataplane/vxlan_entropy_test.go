package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// innerL4 builds an inner IPv4 Ethernet frame carrying proto with L4 ports and a
// fragment field, for exercising the VXLAN source-port hash.
func innerL4(proto byte, sip, dip uint32, sport, dport uint16, frag uint16) []byte {
	f := make([]byte, EthHeaderLen+20+8)
	copy(f[0:6], []byte{2, 0, 0, 0, 0, 2})
	copy(f[6:12], []byte{2, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
	ip := f[EthHeaderLen:]
	ip[0] = 0x45
	ip[9] = proto
	binary.BigEndian.PutUint16(ip[2:4], 28)
	binary.BigEndian.PutUint16(ip[6:8], frag)
	binary.BigEndian.PutUint32(ip[12:16], sip)
	binary.BigEndian.PutUint32(ip[16:20], dip)
	l4 := ip[20:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	return f
}

// TestVXLANSrcPortRangeAndPinning: the derived port is always in the ephemeral
// range and identical for repeated calls on the same flow (order preservation).
func TestVXLANSrcPortRangeAndPinning(t *testing.T) {
	f := innerL4(17, 0x0a000001, 0x0a000002, 1234, 5678, 0)
	want := vxlanSrcPort(f, 0, len(f))
	if want < vxlanSrcPortBase { // uint16 upper bound is 65535 by type
		t.Fatalf("port %d below ephemeral range %d", want, vxlanSrcPortBase)
	}
	for i := 0; i < 1000; i++ {
		if got := vxlanSrcPort(f, 0, len(f)); got != want {
			t.Fatalf("same flow not pinned: %d vs %d", got, want)
		}
	}
	// a different flow (swapped ports) generally lands elsewhere but still in range.
	rev := vxlanSrcPort(innerL4(17, 0x0a000001, 0x0a000002, 5678, 1234, 0), 0, len(f))
	if rev < vxlanSrcPortBase {
		t.Fatalf("reverse-flow port %d out of range", rev)
	}
}

// TestVXLANSrcPortDistribution: many distinct flows spread evenly across N
// simulated underlay ECMP paths (port % N), and produce many distinct ports.
func TestVXLANSrcPortDistribution(t *testing.T) {
	const paths = 8
	const flows = 8192
	buckets := make([]int, paths)
	distinct := map[uint16]bool{}
	for i := 0; i < flows; i++ {
		// vary the full 5-tuple the way real flows do.
		f := innerL4(6, 0x0a000000|uint32(i&0xff), 0x0a010000|uint32((i>>8)&0xff),
			uint16(1024+i), uint16(80+(i%7)), 0)
		p := vxlanSrcPort(f, 0, len(f))
		if p < vxlanSrcPortBase {
			t.Fatalf("port %d out of range", p)
		}
		buckets[p%paths]++
		distinct[p] = true
	}
	exp := flows / paths
	for i, n := range buckets {
		if n < exp*7/10 || n > exp*13/10 { // within ±30% of even
			t.Errorf("ECMP path %d got %d flows, want ~%d (uneven spread)", i, n, exp)
		}
	}
	if len(distinct) < 3000 { // 8192 flows into 16384 ports ~ 3600 distinct expected
		t.Errorf("only %d distinct source ports — poor entropy", len(distinct))
	}
	t.Logf("distribution across %d paths: %v; %d distinct ports", paths, buckets, len(distinct))
}

// TestVXLANSrcPortFragments: every fragment of one datagram pins to ONE port
// (L3 3-tuple), independent of L4 port bytes that only the first fragment has.
func TestVXLANSrcPortFragments(t *testing.T) {
	// first fragment: offset 0, MF set (0x2000); later fragment: offset 185.
	first := vxlanSrcPort(innerL4(17, 0x0a000001, 0x0a000002, 1111, 2222, 0x2000), 0, EthHeaderLen+28)
	later := vxlanSrcPort(innerL4(17, 0x0a000001, 0x0a000002, 9999, 8888, 185), 0, EthHeaderLen+28)
	if first != later {
		t.Fatalf("fragments of one datagram took different ports: %d vs %d", first, later)
	}
	// a non-fragmented flow with the same 3-tuple but real ports differs (uses L4).
	whole := vxlanSrcPort(innerL4(17, 0x0a000001, 0x0a000002, 1111, 2222, 0), 0, EthHeaderLen+28)
	if whole == first {
		t.Log("note: non-fragment coincidentally hashed to the fragment port (allowed)")
	}
}

// TestVXLANSrcPortNonIPAndRunt: non-IP frames hash on the MAC pair (stable), and
// a runt frame still yields an in-range port without panicking.
func TestVXLANSrcPortNonIPAndRunt(t *testing.T) {
	arp := make([]byte, 42)
	copy(arp[0:6], []byte{2, 0, 0, 0, 0, 0xbb})
	copy(arp[6:12], []byte{2, 0, 0, 0, 0, 0xaa})
	binary.BigEndian.PutUint16(arp[12:14], 0x0806) // ARP
	a1 := vxlanSrcPort(arp, 0, len(arp))
	if a1 != vxlanSrcPort(arp, 0, len(arp)) || a1 < vxlanSrcPortBase {
		t.Fatalf("non-IP frame not stable/in-range: %d", a1)
	}
	// different source MAC -> generally a different port.
	arp[11] = 0xcc
	_ = vxlanSrcPort(arp, 0, len(arp))
	// runt (< 14 bytes): must not panic, must be in range.
	if p := vxlanSrcPort([]byte{1, 2, 3}, 0, 3); p < vxlanSrcPortBase {
		t.Fatalf("runt frame port %d out of range", p)
	}
}

// bcastL4 builds a broadcast-dst inner frame carrying an IPv4/UDP 5-tuple, so it
// floods to the tunnel and its inner flow drives the outer source port.
func bcastL4(sip, dip uint32, sport, dport uint16) []byte {
	f := innerL4(17, sip, dip, sport, dport, 0)
	copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	return f
}

// TestVXLANEntropyWire drives entropy through the real egress path: the outer
// UDP source port is in range and valid, the dst port stays 4789, the outer IP
// checksum is correct, one flow pins, and many flows spread.
func TestVXLANEntropyWire(t *testing.T) {
	dp, _ := vxlanRig(t)
	srcPort := func(sip, dip uint32, sp, dp2 uint16) uint16 {
		out, _ := inject(t, dp, 0, bcastL4(sip, dip, sp, dp2))
		if out == nil {
			t.Fatalf("not forwarded")
		}
		ip := out[EthHeaderLen:]
		if !ChecksumValid(ip[:IPv4HeaderLen]) {
			t.Fatalf("outer IP checksum invalid after entropy")
		}
		udp := ip[IPv4HeaderLen:]
		if binary.BigEndian.Uint16(udp[2:4]) != vxlanPort {
			t.Fatalf("dst port moved off 4789: %d", binary.BigEndian.Uint16(udp[2:4]))
		}
		sp2 := binary.BigEndian.Uint16(udp[0:2])
		if sp2 < vxlanSrcPortBase {
			t.Fatalf("outer src port %d out of ephemeral range", sp2)
		}
		return sp2
	}

	// pinning: the same inner flow always egresses with the same source port.
	p := srcPort(0x0a000001, 0x0a000002, 1234, 5678)
	for i := 0; i < 20; i++ {
		if q := srcPort(0x0a000001, 0x0a000002, 1234, 5678); q != p {
			t.Fatalf("wire pinning broken: %d vs %d", q, p)
		}
	}

	// spread: distinct flows populate multiple ECMP paths.
	const paths = 4
	seen := make([]int, paths)
	for i := 0; i < 400; i++ {
		sp := srcPort(0x0a000001, 0x0a000002, uint16(1024+i), 80)
		seen[sp%paths]++
	}
	for i, n := range seen {
		if n == 0 {
			t.Fatalf("ECMP path %d received no flows (no spread)", i)
		}
	}
}

// BenchmarkVXLANEncap measures the per-packet VXLAN encapsulation cost
// (encapVXLAN4), where the inner-flow source-port hash was added.
func BenchmarkVXLANEncap(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetInterfaceAddr(1, vtepLocal)
	tunID := dp.AddVXLANTunnel(1, vtepLocal, vtepRemote, testVNI)
	tun := dp.ifs.entries[tunID].vxlanTun
	inner := innerL4(17, 0x0a000001, 0x0a000002, 1234, 5678, 0)

	id, _ := dp.Pool.Alloc()
	buf := dp.Pool.Data(id)
	base := uint16(Headroom + 64) // room for the encap to prepend
	copy(buf[base:], inner)
	m := dp.Pool.Meta(id)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.DataOff = base
		m.Length = uint16(len(inner))
		m.L3Off = EthHeaderLen
		if !dp.encapVXLAN4(m, buf, tun) {
			b.Fatal("encap failed")
		}
	}
}

// BenchmarkVXLANEgress measures END-TO-END single-core VXLAN encapsulation
// throughput: a known-unicast frame from a local bridge member, destined to a
// MAC learned behind the tunnel, traverses the whole graph — l2-input (classify/
// learn/lookup) -> l2-output (encap) -> ip4-lookup (underlay) -> ip4-rewrite ->
// tx. This is the real "VXLAN egress pps" path.
func BenchmarkVXLANEgress(b *testing.B) {
	dp, tunIf := vxlanRig(b)
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	dp.AddL2FibStatic(1, remoteMAC, tunIf) // known-unicast -> the tunnel
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}

	// inner frame: dst = the learned remote MAC, carrying an IPv4/UDP 5-tuple.
	pkt := innerL4(17, 0x0a000105, 0x0a000106, 1234, 5678, 0)
	copy(pkt[0:6], remoteMAC[:])
	copy(pkt[6:12], []byte{2, 0xaa, 0, 0, 0, 1})

	const batch = 256
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f := dp.GetFrame()
		for j := 0; j < batch; j++ {
			id, _ := dp.Pool.Alloc()
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
			f.Buffers[f.N] = id
			f.N++
		}
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	b.StopTimer()
	if dp.TxPackets == 0 {
		b.Fatal("nothing encapsulated/forwarded")
	}
}

// BenchmarkVXLANDecap measures END-TO-END single-core VXLAN decapsulation
// throughput: a UDP:4789 packet addressed to our VTEP arrives on the underlay
// and traverses ethernet-input -> ip4-input -> ip4-local (isVXLANArrival) ->
// vxlan-input (strip) -> l2-input (learn/lookup) -> l2-output -> tx to the local
// bridge member. Known-unicast (static l2fib) so it bridges, not floods.
func BenchmarkVXLANDecap(b *testing.B) {
	dp, _ := vxlanRig(b)
	innerDst := [6]byte{2, 0xaa, 0, 0, 0, 1} // the local station (behind if0/port 0)
	innerSrc := [6]byte{2, 0xbb, 0, 0, 0, 2} // remote station behind the tunnel
	dp.AddL2FibStatic(1, innerDst, 0)        // known-unicast to the local member
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}

	arr := vxlanArrival(vtepRemote, vtepLocal, testVNI, innerFrame(innerDst, innerSrc, 0x11))

	const batch = 256
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f := dp.GetFrame()
		for j := 0; j < batch; j++ {
			id, _ := dp.Pool.Alloc()
			copy(dp.Pool.Data(id)[Headroom:], arr)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(arr)), 1) // arrive on the underlay port
			f.Buffers[f.N] = id
			f.N++
		}
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	b.StopTimer()
	if dp.TxPackets == 0 {
		b.Fatal("nothing decapsulated/bridged")
	}
}

// innerTaggedL4 builds an inner Ethernet/IPv4/L4 frame carrying `tags` 802.1Q
// tags (2 = 802.1ad QinQ, outer TPID 0x88a8).
func innerTaggedL4(tags int, proto byte, sip, dip uint32, sport, dport uint16) []byte {
	hdr := EthHeaderLen + tags*VlanTagLen
	f := make([]byte, hdr+20+8)
	copy(f[0:6], []byte{2, 0, 0, 0, 0, 2})
	copy(f[6:12], []byte{2, 0, 0, 0, 0, 1})
	p := 12
	for i := 0; i < tags; i++ {
		tpid := uint16(EtherTypeVlan)
		if tags == 2 && i == 0 {
			tpid = etherTypeQinQ
		}
		binary.BigEndian.PutUint16(f[p:p+2], tpid)
		binary.BigEndian.PutUint16(f[p+2:p+4], uint16(100+i)) // TCI/vid
		p += 4
	}
	binary.BigEndian.PutUint16(f[p:p+2], EtherTypeIPv4)
	p += 2
	ip := f[p:]
	ip[0] = 0x45
	ip[9] = proto
	binary.BigEndian.PutUint16(ip[2:4], 28)
	binary.BigEndian.PutUint32(ip[12:16], sip)
	binary.BigEndian.PutUint32(ip[16:20], dip)
	binary.BigEndian.PutUint16(ip[20:22], sport)
	binary.BigEndian.PutUint16(ip[22:24], dport)
	return f
}

// TestInnerL3Off: the tag walker reports the right L3 offset and ethertype for
// untagged, single-tagged, QinQ, and non-IP frames, and is bounds-safe.
func TestInnerL3Off(t *testing.T) {
	cases := []struct {
		name    string
		frame   []byte
		wantL3  int
		wantEth uint16
	}{
		{"untagged", innerL4(17, 1, 2, 3, 4, 0), EthHeaderLen, EtherTypeIPv4},
		{"one-tag", innerTaggedL4(1, 17, 1, 2, 3, 4), EthHeaderLen + 4, EtherTypeIPv4},
		{"qinq", innerTaggedL4(2, 17, 1, 2, 3, 4), EthHeaderLen + 8, EtherTypeIPv4},
	}
	for _, c := range cases {
		l3, et := innerL3Off(c.frame, 0, len(c.frame))
		if l3 != c.wantL3 || et != c.wantEth {
			t.Errorf("%s: l3=%d et=%#x, want l3=%d et=%#x", c.name, l3, et, c.wantL3, c.wantEth)
		}
	}
	// runt: must not panic, returns EthHeaderLen with a zero ethertype.
	if l3, et := innerL3Off([]byte{1, 2, 3}, 0, 3); l3 != EthHeaderLen || et != 0 {
		t.Errorf("runt: l3=%d et=%#x", l3, et)
	}
}

// TestVXLANSrcPortTaggedInner: tagged tenant flows keep full 5-tuple entropy —
// with the same inner MAC pair, distinct L4 flows behind a VLAN tag land on many
// ports (the MAC fallback would collapse them to ONE).
func TestVXLANSrcPortTaggedInner(t *testing.T) {
	for _, tags := range []int{1, 2} {
		distinct := map[uint16]bool{}
		for i := 0; i < 256; i++ {
			f := innerTaggedL4(tags, 6, 0x0a000001, 0x0a000002, uint16(1024+i), 80)
			distinct[vxlanSrcPort(f, 0, len(f))] = true
		}
		if len(distinct) < 100 { // MAC fallback would give exactly 1
			t.Errorf("%d-tag inner: only %d distinct ports — not hashing past the tag", tags, len(distinct))
		}
	}
}

// TestVXLANTaggedInnerCarriage: a VLAN-tagged inner frame is opaque tenant data.
// On egress the encap is a blind prepend that preserves it byte-identically; on
// decap (a remote VTEP that put the tag in) it bridges to the local member
// unchanged, with its source MAC learned behind the tunnel. (Bridging keys on the
// VNI->domain, never on the inner tag — RFC 7348.)
func TestVXLANTaggedInnerCarriage(t *testing.T) {
	dp, tunIf := vxlanRig(t)
	tun := dp.ifs.entries[tunIf].vxlanTun

	// egress carriage: encapVXLAN4 must not disturb the tagged inner bytes.
	eg := innerTaggedL4(1, 17, 0x0a000105, 0x0a000106, 1234, 5678)
	id, _ := dp.Pool.Alloc()
	buf := dp.Pool.Data(id)
	base := Headroom + 64
	copy(buf[base:], eg)
	m := dp.Pool.Meta(id)
	m.Reset(uint16(base), uint16(len(eg)), 0)
	m.L3Off = EthHeaderLen
	if !dp.encapVXLAN4(m, buf, tun) {
		t.Fatal("encap failed")
	}
	if !bytes.Equal(buf[int(m.DataOff)+vxlanOverIP:int(m.DataOff)+int(m.Length)], eg) {
		t.Fatal("tagged inner frame not carried byte-identically by encap")
	}
	// egress entropy saw past the tag: the outer src port is a 5-tuple hash, i.e.
	// it matches the same 5-tuple in an UNTAGGED frame (not the MAC fallback).
	sp := binary.BigEndian.Uint16(buf[int(m.DataOff)+IPv4HeaderLen : int(m.DataOff)+IPv4HeaderLen+2])
	untagged := innerL4(17, 0x0a000105, 0x0a000106, 1234, 5678, 0)
	if sp != vxlanSrcPort(untagged, 0, len(untagged)) {
		t.Fatal("tagged-inner egress port differs from the same 5-tuple untagged (tag not skipped)")
	}
	dp.Pool.Free(id)

	// decap carriage: a remote tagged frame (broadcast) bridges to the local
	// member byte-identically and its source MAC learns behind the tunnel.
	srcMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	in := innerTaggedL4(1, 17, 0x0a000106, 0x0a000105, 5678, 1234)
	copy(in[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(in[6:12], srcMAC[:])
	dout, dmeta := inject(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, testVNI, in))
	if dout == nil || dmeta.OutputIf != 0 {
		t.Fatalf("tagged inner not bridged to local member: if=%d drops=%v", dmeta.OutputIf, dp.Drops)
	}
	if !bytes.Equal(dout, in) {
		t.Fatalf("bridged tagged frame differs:\n got  (%d) %x\nwant (%d) %x", len(dout), dout, len(in), in)
	}
	if nb, ok := dp.l2fib.lookup(l2Key(dp.BdIndex(1), macU64(srcMAC[:]))); !ok || nb != tunIf {
		t.Fatalf("tagged inner src not learned behind tunnel (if %d ok %v)", nb, ok)
	}
}
