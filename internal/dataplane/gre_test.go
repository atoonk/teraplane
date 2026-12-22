package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

const (
	greLocal  = uint32(0x0a000001) // 10.0.0.1  (our tunnel source / underlay addr on if1)
	greRemote = uint32(0x0a000009) // 10.0.0.9  (remote endpoint)
	ingressIP = uint32(0xc0a80101) // 192.168.1.1 (if0 address)
)

var (
	greUnderlayMAC = [6]byte{2, 0, 0, 0, 0xff, 1} // if1 (underlay) port MAC
	greNbrMAC      = [6]byte{2, 0xdd, 0, 0, 0, 9} // remote endpoint's L2 next hop
	greIf0MAC      = [6]byte{2, 0, 0, 0, 0, 1}    // if0 port MAC
	greHostMAC     = [6]byte{2, 0xaa, 0, 0, 0, 5} // a host on if0's subnet
)

// greRig: if0 = a routed access port (192.168.1.0/24), if1 = the underlay with a
// resolved route to the remote endpoint. A GRE tunnel local->remote with routes
// 192.168.2.0/24 (v4) and 2001:db8:2::/64 (v6) egressing it, and a return route so
// decapsulated inner packets forward back out if0.
func greRig(t testing.TB) (dp *Dataplane, tunIf uint16) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	// underlay (if1)
	dp.SetPortMAC(1, greUnderlayMAC)
	dp.SetInterfaceAddr(1, greLocal)
	dp.AddNeighborStatic(1, greRemote, greNbrMAC)
	dp.AddRouteV4(greRemote, 32, greRemote, 1)
	// access (if0): a v4 + v6 host reachable behind it (decap targets)
	dp.SetPortMAC(0, greIf0MAC)
	dp.SetInterfaceAddr(0, ingressIP)
	dp.AddNeighborStatic(0, 0xc0a80105, greHostMAC)
	dp.AddRouteV4(0xc0a80105, 32, 0xc0a80105, 0) // 192.168.1.5/32 via if0 (host)
	host6 := mkIP6(0x2001, 0x0db8, 1)
	host6[15] = 0x05
	dp.SetInterfaceAddr6(0, mkIP6(0x2001, 0x0db8, 1))
	dp.AddNeighbor6Static(0, host6, greHostMAC)
	dp.AddRoute6(host6, 128, host6, 0) // 2001:db8:1::5/128 via if0
	// GRE tunnel + tunnel-egress routes
	tunIf = dp.AddGRETunnel(greLocal, greRemote, GREOptions{})
	dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tunIf) // 192.168.2.0/24 via gre
	dp.AddRouteViaGRE6(0, mkIP6(0x2001, 0x0db8, 2), 64, tunIf)
	return dp, tunIf
}

func mkIP6(a, b, net uint16) IP6 {
	var ip IP6
	binary.BigEndian.PutUint16(ip[0:2], a)
	binary.BigEndian.PutUint16(ip[2:4], b)
	binary.BigEndian.PutUint16(ip[4:6], net)
	return ip
}

// innerV4 builds an Ethernet+IPv4/UDP frame from a host on if0 to dst.
func innerV4(dst uint32, ttl byte, payload int) []byte {
	f := make([]byte, EthHeaderLen+IPv4HeaderLen+8+payload)
	copy(f[0:6], greIf0MAC[:])
	copy(f[6:12], greHostMAC[:])
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
	ip := f[EthHeaderLen:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(IPv4HeaderLen+8+payload))
	ip[8] = ttl
	ip[9] = 17
	binary.BigEndian.PutUint32(ip[12:16], 0xc0a80105) // 192.168.1.5
	binary.BigEndian.PutUint32(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	binary.BigEndian.PutUint16(ip[20:22], 1234)
	binary.BigEndian.PutUint16(ip[22:24], 5678)
	return f
}

// innerV6 builds an Ethernet+IPv6/UDP frame to dst6.
func innerV6(dst6 IP6, hop byte, payload int) []byte {
	f := make([]byte, EthHeaderLen+IPv6HeaderLen+8+payload)
	copy(f[0:6], greIf0MAC[:])
	copy(f[6:12], greHostMAC[:])
	binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv6)
	ip := f[EthHeaderLen:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(8+payload)) // payload length
	ip[6] = 17                                             // next header UDP
	ip[7] = hop
	src := mkIP6(0x2001, 0x0db8, 1)
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst6[:])
	binary.BigEndian.PutUint16(ip[40:42], 1234)
	binary.BigEndian.PutUint16(ip[42:44], 5678)
	return f
}

// checkOuterGRE verifies the egress frame is a GRE packet local->remote carrying
// the given GRE proto type, and returns the inner packet bytes.
func checkOuterGRE(t *testing.T, out []byte, wantProto uint16) []byte {
	t.Helper()
	if [6]byte(out[0:6]) != greNbrMAC {
		t.Fatalf("outer dst MAC = %x, want the underlay next hop %x", out[0:6], greNbrMAC)
	}
	ip := out[EthHeaderLen:]
	if ip[0] != 0x45 || ip[9] != greProto || !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatalf("outer IP malformed: %x", ip[:IPv4HeaderLen])
	}
	if binary.BigEndian.Uint32(ip[12:16]) != greLocal || binary.BigEndian.Uint32(ip[16:20]) != greRemote {
		t.Fatalf("outer src/dst = %x -> %x, want %08x -> %08x", ip[12:16], ip[16:20], greLocal, greRemote)
	}
	gre := ip[IPv4HeaderLen:]
	if binary.BigEndian.Uint16(gre[0:2]) != 0 {
		t.Fatalf("GRE flags/version = %#x, want 0", binary.BigEndian.Uint16(gre[0:2]))
	}
	if got := binary.BigEndian.Uint16(gre[2:4]); got != wantProto {
		t.Fatalf("GRE proto type = %#x, want %#x", got, wantProto)
	}
	if !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatal("outer IP checksum invalid")
	}
	// total length = outer IP header + GRE + inner
	if int(binary.BigEndian.Uint16(ip[2:4])) != len(out)-EthHeaderLen {
		t.Fatalf("outer IP total length %d != frame - L2 %d", binary.BigEndian.Uint16(ip[2:4]), len(out)-EthHeaderLen)
	}
	return gre[greHdrLen:]
}

func TestGREEncapV4(t *testing.T) {
	dp, _ := greRig(t)
	out, meta := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20)) // to 192.168.2.5 via gre
	if out == nil {
		t.Fatalf("not forwarded: %v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress port = %d, want 1 (underlay)", meta.OutputIf)
	}
	inner := checkOuterGRE(t, out, greProtoIPv4)
	if inner[8] != 63 { // inner TTL decremented once (the tunnel is a routing hop)
		t.Fatalf("inner TTL = %d, want 63", inner[8])
	}
	if binary.BigEndian.Uint32(inner[16:20]) != 0xc0a80205 {
		t.Fatalf("inner dst corrupted: %x", inner[16:20])
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

func TestGREEncapV6(t *testing.T) {
	dp, _ := greRig(t)
	dst6 := mkIP6(0x2001, 0x0db8, 2)
	dst6[15] = 0x05
	out, meta := inject(t, dp, 0, innerV6(dst6, 64, 20))
	if out == nil || meta.OutputIf != 1 {
		t.Fatalf("v6 inner not GRE-forwarded: if=%d drops=%v", meta.OutputIf, dp.Drops)
	}
	inner := checkOuterGRE(t, out, greProtoIPv6)
	if inner[7] != 63 { // inner hop limit decremented
		t.Fatalf("inner hop limit = %d, want 63", inner[7])
	}
	if !bytes.Equal(inner[24:40], dst6[:]) {
		t.Fatalf("inner v6 dst corrupted")
	}
}

// bareV4 / bareV6: a GRE inner IP packet (no L2), for building decap arrivals.
func bareV4(src, dst uint32, ttl byte) []byte {
	ip := make([]byte, IPv4HeaderLen+8)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = ttl
	ip[9] = 17
	binary.BigEndian.PutUint32(ip[12:16], src)
	binary.BigEndian.PutUint32(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	return ip
}

func bareV6(dst IP6, hop byte) []byte {
	ip := make([]byte, IPv6HeaderLen+8)
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], 8)
	ip[6] = 17
	ip[7] = hop
	src := mkIP6(0x2001, 0x0db8, 9)
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	return ip
}

// greArrival wraps a bare inner IP packet in [outer-Eth | outer-IP(proto47) | GRE].
func greArrival(inner []byte, protoType uint16) []byte {
	p := make([]byte, EthHeaderLen+greOverIP+len(inner))
	copy(p[0:6], greUnderlayMAC[:]) // to us (if1)
	copy(p[6:12], greNbrMAC[:])
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	ip := p[EthHeaderLen:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(greOverIP+len(inner)))
	ip[8] = 64
	ip[9] = greProto
	binary.BigEndian.PutUint32(ip[12:16], greRemote) // outer src = remote endpoint
	binary.BigEndian.PutUint32(ip[16:20], greLocal)  // outer dst = us
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	binary.BigEndian.PutUint16(p[EthHeaderLen+IPv4HeaderLen+2:EthHeaderLen+IPv4HeaderLen+4], protoType)
	copy(p[EthHeaderLen+greOverIP:], inner)
	return p
}

func TestGREDecapV4(t *testing.T) {
	dp, _ := greRig(t)
	out, meta := inject(t, dp, 1, greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4))
	if out == nil {
		t.Fatalf("GRE v4 not decapsulated/forwarded: %v", dp.Drops)
	}
	if meta.OutputIf != 0 {
		t.Fatalf("decap egress port = %d, want 0 (if0 to the host)", meta.OutputIf)
	}
	if [6]byte(out[0:6]) != greHostMAC {
		t.Fatalf("inner forwarded to %x, want the host %x", out[0:6], greHostMAC)
	}
	ip := out[EthHeaderLen:]
	if ip[0] != 0x45 || binary.BigEndian.Uint32(ip[16:20]) != 0xc0a80105 || ip[8] != 63 {
		t.Fatalf("decapped inner wrong (dst %x ttl %d)", ip[16:20], ip[8])
	}
}

func TestGREDecapV6(t *testing.T) {
	dp, _ := greRig(t)
	host6 := mkIP6(0x2001, 0x0db8, 1)
	host6[15] = 0x05
	out, meta := inject(t, dp, 1, greArrival(bareV6(host6, 64), greProtoIPv6))
	if out == nil || meta.OutputIf != 0 {
		t.Fatalf("GRE v6 not decapsulated/forwarded: if=%d drops=%v", meta.OutputIf, dp.Drops)
	}
	ip := out[EthHeaderLen:]
	if ip[0]&0xf0 != 0x60 || !bytes.Equal(ip[24:40], host6[:]) || ip[7] != 63 {
		t.Fatalf("decapped v6 inner wrong (hop %d)", ip[7])
	}
}

// TestGREUnsupportedFlags: a GRE packet with a key/checksum bit (flags != 0) is
// dropped as unsupported, not mis-parsed.
func TestGREUnsupportedFlags(t *testing.T) {
	dp, _ := greRig(t)
	arr := greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4)
	arr[EthHeaderLen+IPv4HeaderLen] = 0x80 // set the Checksum-present bit (unsupported)
	out, _ := inject(t, dp, 1, arr)
	if out != nil {
		t.Fatal("keyed GRE was forwarded; expected drop")
	}
	if dp.Drops[ErrGREUnsupported] == 0 {
		t.Fatalf("expected gre-unsupported drop, got %v", dp.Drops)
	}
}

// TestGREMTU: an inner packet too large for the tunnel MTU (underlay-24) is
// dropped with ICMP Frag Needed to the inner sender (DF set), not encapsulated.
func TestGREMTU(t *testing.T) {
	dp, _ := greRig(t)
	big := innerV4(0xc0a80205, 64, 1500) // inner total 1528 > tunnel MTU 1476
	big[EthHeaderLen+6] |= 0x40          // set DF in the inner IPv4 header
	binary.BigEndian.PutUint16(big[EthHeaderLen+10:EthHeaderLen+12], 0)
	binary.BigEndian.PutUint16(big[EthHeaderLen+10:EthHeaderLen+12], ChecksumIPv4(big[EthHeaderLen:EthHeaderLen+IPv4HeaderLen]))
	out, _ := inject(t, dp, 0, big)
	if out != nil && out[EthHeaderLen+9] == greProto {
		t.Fatal("oversize inner was GRE-encapsulated; expected MTU drop")
	}
	if dp.Drops[ErrMTUExceeded] == 0 {
		t.Fatalf("expected mtu-exceeded drop, got %v", dp.Drops)
	}
	if dp.PacketTooBig == 0 {
		t.Fatal("no ICMP Frag Needed generated for the inner sender")
	}
}

// TestGREMTUCountsOptions: the tunnel's inner MTU is the underlay MTU minus the
// WHOLE encap. With a key and a sequence the GRE header is 12 bytes, so the
// tunnel MTU is 1468, and an inner packet that a 1476 tunnel would take must
// draw Frag Needed instead of an outer frame the egress MTU then rejects.
func TestGREMTUCountsOptions(t *testing.T) {
	plain, plainIf := greRig(t)
	if got := plain.InterfaceMTU(plainIf); got != DefaultMTU-24 {
		t.Fatalf("plain tunnel mtu %d, want %d", got, DefaultMTU-24)
	}
	var seq uint32
	dp, tunIf := greKeyedRig(t, 7, &seq)
	if got := dp.InterfaceMTU(tunIf); got != DefaultMTU-32 {
		t.Fatalf("keyed+sequenced tunnel mtu %d, want %d", got, DefaultMTU-32)
	}
	pkt := innerV4(0xc0a80205, 64, DefaultMTU-32-IPv4HeaderLen+1) // one byte over the keyed MTU, under the plain one
	pkt[EthHeaderLen+6] |= 0x40                                   // DF
	binary.BigEndian.PutUint16(pkt[EthHeaderLen+10:EthHeaderLen+12], 0)
	binary.BigEndian.PutUint16(pkt[EthHeaderLen+10:EthHeaderLen+12], ChecksumIPv4(pkt[EthHeaderLen:EthHeaderLen+IPv4HeaderLen]))
	out, _ := inject(t, dp, 0, pkt)
	if out != nil && out[EthHeaderLen+9] == greProto {
		t.Fatalf("%d-byte inner encapsulated into a %d-byte outer over a %d underlay", len(pkt)-EthHeaderLen, len(out)-EthHeaderLen, DefaultMTU)
	}
	if dp.PacketTooBig == 0 || dp.Drops[ErrMTUExceeded] == 0 {
		t.Fatalf("no Frag Needed for the inner sender: %v", dp.Drops)
	}
}

// TestGRELoopBounded: an underlay that routes the tunnel's own outer dst back
// through the tunnel loops the encap; the headroom guard bounds it (ErrEncapNoRoom),
// no hang, no crash.
func TestGRELoopBounded(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(0, greIf0MAC)
	dp.SetInterfaceAddr(0, ingressIP)
	dp.SetInterfaceAddr(1, greLocal)
	tunIf := dp.AddGRETunnel(greLocal, greRemote, GREOptions{})
	dp.AddRouteViaGRE4(0, 0, 0, tunIf) // 0.0.0.0/0 via gre — the outer dst loops back in
	inject(t, dp, 0, innerV4(0xc0a80205, 64, 20))
	if dp.Drops[ErrEncapNoRoom] == 0 {
		t.Fatalf("encap loop not bounded by headroom guard: %v", dp.Drops)
	}
}

// TestGRERemoveTunnel: removal stops decap and releases the adjacency refs.
func TestGRERemoveTunnel(t *testing.T) {
	dp, tunIf := greRig(t)
	// precondition: decap works
	if out, _ := inject(t, dp, 1, greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4)); out == nil {
		t.Fatal("precondition: decap should work")
	}
	dp.RemoveRouteViaGRE4(0, 0xc0a80200, 24, tunIf)
	dp.RemoveRouteViaGRE6(0, mkIP6(0x2001, 0x0db8, 2), 64, tunIf)
	dp.RemoveGRETunnel(greLocal, greRemote)
	// decap no longer active
	if out, _ := inject(t, dp, 1, greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4)); out != nil {
		t.Fatal("decap still active after tunnel removal")
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak after removal")
	}
}

// FuzzGREDecap: hostile proto-47 arrivals through the decap path must never
// panic or read/write out of bounds.
func FuzzGREDecap(f *testing.F) {
	f.Add(greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4))
	f.Add(greArrival(bareV6(mkIP6(0x2001, 0x0db8, 1), 64), greProtoIPv6))
	f.Add([]byte{0x02, 0, 0, 0, 0xff, 1, 2, 0xdd, 0, 0, 0, 9, 0x08, 0x00, 0x45})
	f.Fuzz(func(t *testing.T, frame []byte) {
		dp, _ := greRig(t)
		if len(frame) > MaxFrame*32 {
			frame = frame[:MaxFrame*32]
		}
		id, ok := dp.Pool.Alloc()
		if !ok {
			return
		}
		n := copy(dp.Pool.Data(id)[Headroom:], frame)
		dp.Pool.Meta(id).Reset(Headroom, uint16(n), 1) // arrive on the underlay port
		dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}
		fr := dp.GetFrame()
		fr.Buffers[0] = id
		fr.N = 1
		dp.SendFrame(dp.EthernetInput, fr)
		dp.RunPending() // must not panic / OOB
	})
}

// TestGREUnderlayReconverge: the midchain re-enters the live FIB every packet, so
// an underlay neighbor MAC change is reflected on the very next encapsulated packet
// with no tunnel-side action.
func TestGREUnderlayReconverge(t *testing.T) {
	dp, _ := greRig(t)
	out, _ := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20))
	if [6]byte(out[0:6]) != greNbrMAC {
		t.Fatalf("initial outer MAC %x, want %x", out[0:6], greNbrMAC)
	}
	newMAC := [6]byte{2, 0xee, 0, 0, 0, 9}
	dp.AddNeighborStatic(1, greRemote, newMAC) // operator moves the underlay next hop
	out2, _ := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20))
	if [6]byte(out2[0:6]) != newMAC {
		t.Fatalf("after reconverge outer MAC %x, want %x", out2[0:6], newMAC)
	}
}

// BenchmarkGREEncap: single-core GRE IPv4-inner encapsulation throughput
// (inner route -> midchain encap -> underlay re-lookup -> outer rewrite -> tx).
func BenchmarkGREEncap(b *testing.B) {
	dp, _ := greRig(b)
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}
	pkt := innerV4(0xc0a80205, 64, 20)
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
		b.Fatal("nothing encapsulated")
	}
}

// greKeyedRig: like greRig but the tunnel carries a key and (optionally) sequence.
func greKeyedRig(t testing.TB, key uint32, seq *uint32) (dp *Dataplane, tunIf uint16) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, greUnderlayMAC)
	dp.SetInterfaceAddr(1, greLocal)
	dp.AddNeighborStatic(1, greRemote, greNbrMAC)
	dp.AddRouteV4(greRemote, 32, greRemote, 1)
	dp.SetPortMAC(0, greIf0MAC)
	dp.SetInterfaceAddr(0, ingressIP)
	dp.AddNeighborStatic(0, 0xc0a80105, greHostMAC)
	dp.AddRouteV4(0xc0a80105, 32, 0xc0a80105, 0)
	tunIf = dp.AddGRETunnel(greLocal, greRemote, GREOptions{Key: key, HasKey: true, Seq: seq})
	dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tunIf)
	return dp, tunIf
}

// greArrivalKeyed wraps a bare inner packet with a keyed (and optionally
// sequenced) GRE header.
func greArrivalKeyed(inner []byte, protoType uint16, key uint32, hasKey bool, seq int64) []byte {
	flags := uint16(0)
	hdr := 4
	if hasKey {
		flags |= 0x2000
		hdr += 4
	}
	if seq >= 0 {
		flags |= 0x1000
		hdr += 4
	}
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+hdr+len(inner))
	copy(p[0:6], greUnderlayMAC[:])
	copy(p[6:12], greNbrMAC[:])
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	ip := p[EthHeaderLen:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(IPv4HeaderLen+hdr+len(inner)))
	ip[8] = 64
	ip[9] = greProto
	binary.BigEndian.PutUint32(ip[12:16], greRemote)
	binary.BigEndian.PutUint32(ip[16:20], greLocal)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	gre := ip[IPv4HeaderLen:]
	binary.BigEndian.PutUint16(gre[0:2], flags)
	binary.BigEndian.PutUint16(gre[2:4], protoType)
	off := 4
	if hasKey {
		binary.BigEndian.PutUint32(gre[off:off+4], key)
		off += 4
	}
	if seq >= 0 {
		binary.BigEndian.PutUint32(gre[off:off+4], uint32(seq))
	}
	copy(p[EthHeaderLen+IPv4HeaderLen+hdr:], inner)
	return p
}

// TestGREKeyEncap: a keyed tunnel emits the K bit + key in the GRE header.
func TestGREKeyEncap(t *testing.T) {
	dp, _ := greKeyedRig(t, 0xdeadbeef, nil)
	out, _ := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20))
	if out == nil {
		t.Fatalf("not forwarded: %v", dp.Drops)
	}
	gre := out[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint16(gre[0:2]) != 0x2000 {
		t.Fatalf("GRE flags = %#x, want K bit 0x2000", binary.BigEndian.Uint16(gre[0:2]))
	}
	if binary.BigEndian.Uint32(gre[4:8]) != 0xdeadbeef {
		t.Fatalf("GRE key = %#x, want 0xdeadbeef", binary.BigEndian.Uint32(gre[4:8]))
	}
}

// TestGREKeyDecap: a matching key decaps; a wrong/absent key is dropped + counted.
func TestGREKeyDecap(t *testing.T) {
	dp, _ := greKeyedRig(t, 0x11223344, nil)
	// matching key -> forwarded to the host on if0.
	out, _ := inject(t, dp, 1, greArrivalKeyed(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4, 0x11223344, true, -1))
	if out == nil {
		t.Fatalf("keyed arrival not decapsulated: %v", dp.Drops)
	}
	// wrong key -> drop + count.
	before := dp.Gre.KeyMismatch
	if o, _ := inject(t, dp, 1, greArrivalKeyed(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4, 0x99999999, true, -1)); o != nil {
		t.Fatal("wrong-key arrival was forwarded")
	}
	if dp.Gre.KeyMismatch != before+1 {
		t.Fatalf("KeyMismatch counter not bumped: %d", dp.Gre.KeyMismatch)
	}
	// no key on a keyed tunnel -> drop.
	if o, _ := inject(t, dp, 1, greArrivalKeyed(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4, 0, false, -1)); o != nil {
		t.Fatal("keyless arrival on a keyed tunnel was forwarded")
	}
}

// TestGRESequence: sequence numbers increment per packet, shared across families.
func TestGRESequence(t *testing.T) {
	var ctr uint32
	dp, _ := greKeyedRig(t, 7, &ctr)
	seqOf := func(out []byte) uint32 {
		gre := out[EthHeaderLen+IPv4HeaderLen:]
		if binary.BigEndian.Uint16(gre[0:2]) != 0x3000 { // K|S
			t.Fatalf("flags = %#x, want K|S 0x3000", binary.BigEndian.Uint16(gre[0:2]))
		}
		return binary.BigEndian.Uint32(gre[8:12]) // after flags(2)+proto(2)+key(4)
	}
	out0, _ := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20))
	out1, _ := inject(t, dp, 0, innerV4(0xc0a80206, 64, 20))
	if out0 == nil || out1 == nil {
		t.Fatalf("not forwarded: %v", dp.Drops)
	}
	if s0, s1 := seqOf(out0), seqOf(out1); s0 != 0 || s1 != 1 {
		t.Fatalf("sequence numbers = %d, %d; want 0, 1", s0, s1)
	}
	// a keyed+sequenced arrival still decaps (sequence is accepted, not required).
	if out, _ := inject(t, dp, 1, greArrivalKeyed(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4, 7, true, 42)); out == nil {
		t.Fatalf("keyed+sequenced arrival not decapsulated: %v", dp.Drops)
	}
}

// TestGRETunnelTTLExceeded: routing an inner packet whose TTL expires INTO a GRE
// tunnel must return an ICMP Time Exceeded to the inner sender (RFC 1812), like any
// other routing hop — not drop it silently. Regression for the midchain encap path,
// which dropped without notifying (broke traceroute through tunnels; synthetic-e2e
// scenario 84).
func TestGRETunnelTTLExceeded(t *testing.T) {
	dp, _ := greRig(t)
	out, _ := inject(t, dp, 0, innerV4(0xc0a80205, 1, 20)) // TTL=1 to 192.168.2.5 via gre
	if dp.Drops[ErrTTLExpired] == 0 {
		t.Fatalf("expected a ttl-expired drop, got %v", dp.Drops)
	}
	if out == nil {
		t.Fatal("TTL-expired inner packet was dropped silently; expected an ICMP Time Exceeded")
	}
	ip := out[EthHeaderLen:]
	if ip[0]>>4 != 4 || ip[9] != 1 { // IPv4 + ICMP
		t.Fatalf("emitted packet is not ICMPv4: first byte %02x proto %d", ip[0], ip[9])
	}
	icmp := ip[IPv4HeaderLen:]
	if icmp[0] != 11 { // Time Exceeded
		t.Fatalf("ICMP type = %d, want 11 (Time Exceeded)", icmp[0])
	}
	if binary.BigEndian.Uint32(ip[16:20]) != 0xc0a80105 { // back to the inner source
		t.Fatalf("Time Exceeded dst = %x, want the inner source 192.168.1.5", ip[16:20])
	}
}

// TestGRETunnelHopLimitExceeded6: the IPv6 twin — an inner v6 hop limit expiring at
// the tunnel ingress returns ICMPv6 Time Exceeded.
func TestGRETunnelHopLimitExceeded6(t *testing.T) {
	dp, _ := greRig(t)
	out, _ := inject(t, dp, 0, innerV6(mkIP6(0x2001, 0x0db8, 2), 1, 20)) // hop=1 via gre
	if dp.Drops[ErrTTLExpired] == 0 {
		t.Fatalf("expected a ttl-expired (hop-limit) drop, got %v", dp.Drops)
	}
	if out == nil {
		t.Fatal("hop-limit-expired inner v6 packet dropped silently; expected ICMPv6 Time Exceeded")
	}
	ip := out[EthHeaderLen:]
	if ip[0]>>4 != 6 || ip[6] != 58 { // IPv6 + ICMPv6
		t.Fatalf("emitted packet is not ICMPv6: first byte %02x next-hdr %d", ip[0], ip[6])
	}
	if ip[IPv6HeaderLen] != 3 { // ICMPv6 Time Exceeded = type 3
		t.Fatalf("ICMPv6 type = %d, want 3 (Time Exceeded)", ip[IPv6HeaderLen])
	}
}

// TestGRETunnelInVRF: a tunnel bound to a non-default table. Its tunnel-egress
// route lives in the table it is CONFIGURED in (the customer VRF, if0), the outer
// packet resolves in the TUNNEL's table (if1's underlay VRF) — not in the table
// the inner packet arrived from, which here holds a decoy route to the same
// endpoint out if2 — and a decapsulated packet is looked up in the tunnel's
// table, so the VRF isolation the docs promise holds across the tunnel.
func TestGRETunnelInVRF(t *testing.T) {
	const underlayFib, customerFib = FibID(1), FibID(2)
	decoyMAC := [6]byte{2, 0xde, 0xc0, 0, 0, 2}
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	// if1: the real underlay, in table 1, with the route to the remote endpoint.
	dp.SetPortMAC(1, greUnderlayMAC)
	dp.BindInterfaceV4Fib(1, underlayFib)
	dp.SetInterfaceAddr(1, greLocal)
	dp.AddNeighborStatic(1, greRemote, greNbrMAC)
	dp.AddRouteV4(greRemote, 32, greRemote, 1)
	// if2: a decoy in the default table that also claims the remote endpoint.
	dp.SetPortMAC(2, [6]byte{2, 0, 0, 0, 0xff, 2})
	dp.SetInterfaceAddr(2, 0x0a000101) // 10.0.1.1
	dp.AddNeighborStatic(2, greRemote, decoyMAC)
	dp.AddRouteV4(greRemote, 32, greRemote, 2)
	// if0: the customer access port, in table 2, with the host behind it.
	dp.SetPortMAC(0, greIf0MAC)
	dp.BindInterfaceV4Fib(0, customerFib)
	dp.SetInterfaceAddr(0, ingressIP)
	dp.AddNeighborStatic(0, 0xc0a80105, greHostMAC)
	dp.AddRouteV4(0xc0a80105, 32, 0xc0a80105, 0)
	// the tunnel lives in the underlay table; the customer table routes into it.
	tunIf := dp.AddGRETunnel(greLocal, greRemote, GREOptions{})
	dp.BindInterfaceV4Fib(tunIf, underlayFib)
	dp.BindInterfaceV6Fib(tunIf, underlayFib)
	dp.AddRouteViaGRE4(customerFib, 0xc0a80200, 24, tunIf)

	// encap: the customer's packet takes the tunnel and the outer resolves in the
	// underlay table (if1), not in the ingress or default table (if2).
	out, meta := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20))
	if out == nil {
		t.Fatalf("customer packet not forwarded into the tunnel: %v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("outer egress port = %d, want 1 (the tunnel table's underlay)", meta.OutputIf)
	}
	checkOuterGRE(t, out, greProtoIPv4)
	// the tunnel-egress route is not in the default table: an if2 arrival for the
	// same destination has no route.
	f := innerV4(0xc0a80205, 64, 20)
	copy(f[0:6], []byte{2, 0, 0, 0, 0xff, 2})
	if out, _ := inject(t, dp, 2, f); out != nil {
		t.Fatal("tunnel route leaked into the default table")
	}
	// decap: the inner packet is looked up in the tunnel's table. Its host route
	// is in the customer table only, so it must NOT forward until the underlay
	// table can reach it.
	if out, _ := inject(t, dp, 1, greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4)); out != nil {
		t.Fatal("decapsulated packet forwarded through a table the tunnel is not in")
	}
	dp.AddRouteV4NextTable(underlayFib, customerFib, 0xc0a80100, 24) // explicit leak
	out, meta = inject(t, dp, 1, greArrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4))
	if out == nil || meta.OutputIf != 0 {
		t.Fatalf("decapsulated packet not forwarded via the leak: if=%d drops=%v", meta.OutputIf, dp.Drops)
	}
	dp.RemoveRouteViaGRE4(customerFib, 0xc0a80200, 24, tunIf)
	if out, _ := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20)); out != nil {
		t.Fatal("tunnel route still forwards after removal")
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

func TestGRELocalEchoReplies(t *testing.T) {
	dp, _ := greRig(t)
	v4 := mkEcho4(ingressIP, 42, 7)[EthHeaderLen:]
	v6 := mkEcho6(0, mkIP6(0x2001, 0xdb8, 2), mkIP6(0x2001, 0xdb8, 1), greNbrMAC, greUnderlayMAC)
	v6 = v6[len(v6)-IPv6HeaderLen-16:]
	for _, tc := range []struct {
		proto       uint16
		request     []byte
		offset, ttl int
		reply       byte
	}{
		{greProtoIPv4, v4, IPv4HeaderLen, 8, icmp4EchoReply},
		{greProtoIPv6, v6, IPv6HeaderLen, 7, icmp6EchoReply},
	} {
		out, m := inject(t, dp, 1, greArrival(tc.request, tc.proto))
		if out == nil || m.OutputIf != 1 {
			t.Fatalf("no underlay reply for %#x: %v", tc.proto, dp.Drops)
		}
		inner := checkOuterGRE(t, out, tc.proto)
		if inner[tc.offset] != tc.reply || inner[tc.ttl] != 64 {
			t.Fatalf("wrong echo reply: %x", inner)
		}
		if tc.proto == greProtoIPv4 && !ChecksumValid(inner[:IPv4HeaderLen]) {
			t.Fatal("bad inner checksum")
		}
	}
}
