package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// GRE over an IPv6 underlay (gre6.go). Same access side as greRig, but the tunnel
// endpoints and the underlay (if1) are IPv6, so encap produces an outer IPv6 header
// and re-looks-up in the v6 FIB.

func greLocal6() IP6  { ip := mkIP6(0x2001, 0x0db8, 0xff); ip[15] = 1; return ip } // our tunnel src (if1)
func greRemote6() IP6 { ip := mkIP6(0x2001, 0x0db8, 0xff); ip[15] = 9; return ip } // remote endpoint

func gre6Rig(t testing.TB) (dp *Dataplane, tunIf uint16) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	// underlay (if1): IPv6, with a resolved route to the remote v6 endpoint.
	dp.SetPortMAC(1, greUnderlayMAC)
	dp.SetInterfaceAddr6(1, greLocal6())
	dp.AddNeighbor6Static(1, greRemote6(), greNbrMAC)
	dp.AddRoute6(greRemote6(), 128, greRemote6(), 1)
	// access (if0): a v4 + v6 host behind it (decap targets).
	dp.SetPortMAC(0, greIf0MAC)
	dp.SetInterfaceAddr(0, ingressIP)
	dp.AddNeighborStatic(0, 0xc0a80105, greHostMAC)
	dp.AddRouteV4(0xc0a80105, 32, 0xc0a80105, 0)
	host6 := mkIP6(0x2001, 0x0db8, 1)
	host6[15] = 0x05
	dp.SetInterfaceAddr6(0, mkIP6(0x2001, 0x0db8, 1))
	dp.AddNeighbor6Static(0, host6, greHostMAC)
	dp.AddRoute6(host6, 128, host6, 0)
	// GRE-over-IPv6 tunnel + tunnel-egress routes (v4 and v6 inner).
	tunIf = dp.AddGRETunnel6(greLocal6(), greRemote6(), GREOptions{})
	dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tunIf)               // 192.168.2.0/24 via gre6
	dp.AddRouteViaGRE6(0, mkIP6(0x2001, 0x0db8, 2), 64, tunIf) // 2001:db8:2::/64 via gre6
	return dp, tunIf
}

// checkOuterGRE6 verifies the egress frame is an outer-IPv6 GRE packet
// greLocal6 -> greRemote6 with the given inner proto type; returns the inner bytes.
func checkOuterGRE6(t *testing.T, out []byte, wantProto uint16) []byte {
	t.Helper()
	if [6]byte(out[0:6]) != greNbrMAC {
		t.Fatalf("outer dst MAC = %x, want underlay next hop %x", out[0:6], greNbrMAC)
	}
	ip := out[EthHeaderLen:]
	if ip[0]>>4 != 6 || ip[6] != greProto {
		t.Fatalf("outer IPv6 malformed: version=%d nh=%d", ip[0]>>4, ip[6])
	}
	var s, d IP6
	copy(s[:], ip[8:24])
	copy(d[:], ip[24:40])
	if s != greLocal6() || d != greRemote6() {
		t.Fatalf("outer src/dst = %x -> %x, want local -> remote", s, d)
	}
	if int(binary.BigEndian.Uint16(ip[4:6])) != len(out)-EthHeaderLen-IPv6HeaderLen {
		t.Fatalf("outer payload length %d != GRE+inner %d", binary.BigEndian.Uint16(ip[4:6]), len(out)-EthHeaderLen-IPv6HeaderLen)
	}
	gre := ip[IPv6HeaderLen:]
	if f := binary.BigEndian.Uint16(gre[0:2]); f != 0 {
		t.Fatalf("GRE flags/version = %#x, want 0", f)
	}
	if got := binary.BigEndian.Uint16(gre[2:4]); got != wantProto {
		t.Fatalf("GRE proto type = %#x, want %#x", got, wantProto)
	}
	return gre[greHdrLen:]
}

// gre6Arrival builds a GRE-over-IPv6 packet (remote -> us) carrying inner, with the
// underlay L2 addressed to us on if1.
func gre6Arrival(inner []byte, protoType uint16) []byte {
	p := make([]byte, EthHeaderLen+greOverIP6+len(inner))
	copy(p[0:6], greUnderlayMAC[:]) // to us (if1)
	copy(p[6:12], greNbrMAC[:])
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv6)
	ip := p[EthHeaderLen:]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(greHdrLen+len(inner))) // payload length
	ip[6] = greProto                                                  // next header GRE
	ip[7] = 64
	rs, ls := greRemote6(), greLocal6()
	copy(ip[8:24], rs[:])  // outer src = remote
	copy(ip[24:40], ls[:]) // outer dst = us
	binary.BigEndian.PutUint16(ip[IPv6HeaderLen+2:IPv6HeaderLen+4], protoType)
	copy(p[EthHeaderLen+greOverIP6:], inner)
	return p
}

func TestGRE6EncapV4(t *testing.T) {
	dp, _ := gre6Rig(t)
	out, meta := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20)) // 192.168.2.5 via gre6
	if out == nil {
		t.Fatalf("v4 inner not GRE-forwarded: %v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress port = %d, want 1 (v6 underlay)", meta.OutputIf)
	}
	inner := checkOuterGRE6(t, out, greProtoIPv4)
	if inner[8] != 63 {
		t.Fatalf("inner TTL = %d, want 63 (decremented once)", inner[8])
	}
	if binary.BigEndian.Uint32(inner[16:20]) != 0xc0a80205 {
		t.Fatalf("inner dst corrupted: %x", inner[16:20])
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

func TestGRE6EncapV6(t *testing.T) {
	dp, _ := gre6Rig(t)
	dst6 := mkIP6(0x2001, 0x0db8, 2)
	dst6[15] = 0x05
	out, meta := inject(t, dp, 0, innerV6(dst6, 64, 20))
	if out == nil || meta.OutputIf != 1 {
		t.Fatalf("v6 inner not GRE-forwarded: if=%d drops=%v", meta.OutputIf, dp.Drops)
	}
	inner := checkOuterGRE6(t, out, greProtoIPv6)
	if inner[7] != 63 {
		t.Fatalf("inner hop limit = %d, want 63", inner[7])
	}
	if !bytes.Equal(inner[24:40], dst6[:]) {
		t.Fatal("inner v6 dst corrupted")
	}
}

func TestGRE6DecapV4(t *testing.T) {
	dp, _ := gre6Rig(t)
	out, meta := inject(t, dp, 1, gre6Arrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4))
	if out == nil {
		t.Fatalf("GRE6 v4 not decapsulated/forwarded: %v", dp.Drops)
	}
	if meta.OutputIf != 0 {
		t.Fatalf("decap egress port = %d, want 0 (if0 to host)", meta.OutputIf)
	}
	if [6]byte(out[0:6]) != greHostMAC {
		t.Fatalf("inner forwarded to %x, want host %x", out[0:6], greHostMAC)
	}
	ip := out[EthHeaderLen:]
	if ip[0] != 0x45 || binary.BigEndian.Uint32(ip[16:20]) != 0xc0a80105 || ip[8] != 63 {
		t.Fatalf("decapped inner wrong (dst %x ttl %d)", ip[16:20], ip[8])
	}
}

func TestGRE6DecapV6(t *testing.T) {
	dp, _ := gre6Rig(t)
	host6 := mkIP6(0x2001, 0x0db8, 1)
	host6[15] = 0x05
	out, meta := inject(t, dp, 1, gre6Arrival(bareV6(host6, 64), greProtoIPv6))
	if out == nil || meta.OutputIf != 0 {
		t.Fatalf("GRE6 v6 not decapsulated/forwarded: if=%d drops=%v", meta.OutputIf, dp.Drops)
	}
	ip := out[EthHeaderLen:]
	if ip[0]>>4 != 6 || !bytes.Equal(ip[24:40], host6[:]) || ip[7] != 63 {
		t.Fatalf("decapped v6 inner wrong (hop %d)", ip[7])
	}
}

// benchGRE6 drives `pkt` (injected on inPort) through the GRE-over-IPv6 tunnel in
// 256-packet batches — the in-process encap/decap engine rate.
func benchGRE6(b *testing.B, pkt []byte, inPort uint16) {
	dp, _ := gre6Rig(b)
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) {}
	const batch = 256
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f := dp.GetFrame()
		for j := 0; j < batch; j++ {
			id, _ := dp.Pool.Alloc()
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), inPort)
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

func BenchmarkGRE6EncapV4(b *testing.B) { benchGRE6(b, innerV4(0xc0a80205, 64, 20), 0) }
func BenchmarkGRE6EncapV6(b *testing.B) {
	d6 := mkIP6(0x2001, 0x0db8, 2)
	d6[15] = 5
	benchGRE6(b, innerV6(d6, 64, 20), 0)
}
func BenchmarkGRE6Decap(b *testing.B) {
	benchGRE6(b, gre6Arrival(bareV4(0x08080808, 0xc0a80105, 64), greProtoIPv4), 1)
}

// TestGRE6RestackOnUnderlayChange: the stacked underlay adjacency tracks underlay
// FIB events. Withdrawing the underlay route must CLEAR the stack (no stale/retired
// adjacency); re-adding it (with a resolved neighbor) must re-stack.
func TestGRE6RestackOnUnderlayChange(t *testing.T) {
	dp, tunIf := gre6Rig(t)
	tun := dp.ifs.entries[tunIf].greTun
	if dp.Adj[tun.adjV4].stackedAdj == 0 {
		t.Fatal("expected the tunnel to be stacked after rig setup")
	}
	// withdraw the underlay route -> fibDelete6 hook re-stacks -> Lookup misses -> cleared.
	dp.DeleteRoute6(greRemote6(), 128, 1)
	if dp.Adj[tun.adjV4].stackedAdj != 0 || dp.Adj[tun.adjV6].stackedAdj != 0 {
		t.Fatal("stacked adjacency not cleared after underlay route withdrawn (stale)")
	}
	// re-add the underlay route -> fibInsert6 hook re-stacks.
	dp.AddRoute6(greRemote6(), 128, greRemote6(), 1)
	if dp.Adj[tun.adjV4].stackedAdj == 0 {
		t.Fatal("tunnel not re-stacked after underlay route re-added")
	}
	// still forwards correctly through the re-stacked path.
	if out, meta := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20)); out == nil || meta.OutputIf != 1 {
		t.Fatalf("not forwarded after re-stack: %v", dp.Drops)
	}
}

// TestGRE6RestackOnNeighborResolve: a tunnel created while its underlay neighbor is
// unresolved starts un-stacked (re-lookup path); resolving the neighbor re-stacks it,
// also when the neighbor answers a packet that waits.
func TestGRE6RestackOnNeighborResolve(t *testing.T) {
	for _, answer := range []bool{false, true} {
		dp := NewForwarder(Config{Routes: -1, Outputs: 4})
		dp.SetPortMAC(1, greUnderlayMAC)
		dp.SetInterfaceAddr6(1, greLocal6())
		dp.AddRoute6(greRemote6(), 128, greRemote6(), 1) // route present, neighbor UNRESOLVED
		dp.SetPortMAC(0, greIf0MAC)
		dp.SetInterfaceAddr(0, ingressIP)
		tunIf := dp.AddGRETunnel6(greLocal6(), greRemote6(), GREOptions{})
		dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tunIf)
		tun := dp.ifs.entries[tunIf].greTun
		if dp.Adj[tun.adjV4].stackedAdj != 0 {
			t.Fatal("stacked despite an unresolved underlay neighbor")
		}
		if answer {
			inject(t, dp, 0, innerV4(0xc0a80205, 64, 20)) // asks for it, and waits
			na := mkNA(0, greRemote6(), greNbrMAC, greLocal6())
			copy(na, greUnderlayMAC[:])
			copy(na[6:], greNbrMAC[:])
			if out, _ := inject(t, dp, 1, na); out == nil {
				t.Fatalf("the packet that waited did not leave: %v", dp.Drops)
			}
		} else {
			dp.AddNeighbor6Static(1, greRemote6(), greNbrMAC)
		}
		if dp.Adj[tun.adjV4].stackedAdj == 0 {
			t.Errorf("answer=%v: tunnel not re-stacked after the underlay neighbor resolved", answer)
		}
	}
}
