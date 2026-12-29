package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"

	"github.com/atoonk/teraplane/internal/wire"
)

// qinqUp is the double-tagged uplink the egress tests route to: service tag
// 100, customer tag 20.
var qinqUp = wire.Stacked(100, 20)

// qinqHdr is what the router must put in front of an IPv4 / IPv6 packet it
// sends to the far router over qinqUp: written out, not built by the code
// under test.
func qinqHdr(et uint16) []byte {
	h := append([]byte(nil), vrFarMAC[:]...)
	h = append(h, vrUpMAC[:]...)
	h = append(h, 0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14, byte(et>>8), byte(et))
	return h
}

// qinqRig is the VRRP test LAN with the uplink on up: port 1 itself when 0, a
// VLAN unit of it otherwise. It returns the uplink's interface.
func qinqRig(t testing.TB, up wire.VLAN) (*Dataplane, uint16) {
	t.Helper()
	strictMAC(t)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, vrIfMAC)
	dp.SetPortMAC(1, vrUpMAC)
	dp.SetInterfaceAddr(0, vrOwn)
	dp.AddConnectedV4(0xc0000200, 24, 0)
	dp.SetInterfaceAddr6(0, vrOwn6)
	dp.AddConnected6(mask6(vrOwn6, 64), 64, 0)
	upIf := uint16(1)
	if up != 0 {
		upIf = dp.AddInterface(1, up)
	}
	dp.SetInterfaceAddr(upIf, vrUp)
	dp.AddConnectedV4(0xc6336400, 24, upIf)
	dp.SetInterfaceAddr6(upIf, vrUp6)
	dp.AddConnected6(mask6(vrUp6, 64), 64, upIf)
	dp.AddNeighborStatic(0, vrHost, vrHostMAC)
	dp.AddNeighborStatic(upIf, vrFar, vrFarMAC)
	dp.AddNeighbor6Static(0, vrHost6, vrHostMAC)
	dp.AddNeighbor6Static(upIf, vrFar6, vrFarMAC)
	return dp, upIf
}

// The header an adjacency carries is 22 bytes at most, and growing it must not
// move what the per-packet code reads: the struct stays 136 bytes (pinned by
// TestAdjacencyDidNotGrow) and the spill pointer stays in the first cache line
// with L2, L2Len and Port.
func TestAdjacencyLayout(t *testing.T) {
	var a Adjacency
	if got := unsafe.Offsetof(a.spill); got != 40 {
		t.Fatalf("spill is at offset %d, want 40", got)
	}
	if got := len(a.L2); got != 22 {
		t.Fatalf("inline header is %d bytes, want 22 (Ethernet + two tags)", got)
	}
}

func TestNewAdjacencyStacked(t *testing.T) {
	a := NewAdjacency(vrFarMAC, vrUpMAC, qinqUp, 1)
	if a.L2Len != 22 || !bytes.Equal(a.L2[:a.L2Len], qinqHdr(EtherTypeIPv4)) {
		t.Fatalf("header % x (len %d), want % x", a.L2[:a.L2Len], a.L2Len, qinqHdr(EtherTypeIPv4))
	}
	a.setL2EtherType(EtherTypeIPv6)
	if !bytes.Equal(a.L2[:a.L2Len], qinqHdr(EtherTypeIPv6)) {
		t.Fatalf("after setL2EtherType: % x, want % x", a.L2[:a.L2Len], qinqHdr(EtherTypeIPv6))
	}
}

// An untagged frame routed to a double-tagged uplink leaves with both tags,
// IPv4 and IPv6, on the vector path and the scalar one.
func TestRewriteToStacked(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp, _ := qinqRig(t, qinqUp)
			in4 := vrFwd4(vrIfMAC)
			out := path.send(t, dp, 0, in4)
			l3 := append([]byte(nil), in4[14:]...)
			l3[8]--
			l3[10], l3[11] = 0, 0
			binary.BigEndian.PutUint16(l3[10:12], ChecksumIPv4(l3[:IPv4HeaderLen]))
			if want := append(qinqHdr(EtherTypeIPv4), l3...); !bytes.Equal(out, want) {
				t.Fatalf("IPv4\n got % x\nwant % x (drops %v)", out, want, dropNames(dp))
			}

			in6 := vrFwd6(vrIfMAC)
			out = path.send(t, dp, 0, in6)
			l3 = append([]byte(nil), in6[14:]...)
			l3[7]--
			if want := append(qinqHdr(EtherTypeIPv6), l3...); !bytes.Equal(out, want) {
				t.Fatalf("IPv6\n got % x\nwant % x (drops %v)", out, want, dropNames(dp))
			}
		})
	}
}

// A frame that leaves no room in front of it for the 22-byte header is dropped
// and counted, never written before the start of the buffer.
func TestStackedNeedsHeadroom(t *testing.T) {
	for _, family := range []struct {
		name string
		pkt  []byte
	}{{"ipv4", vrFwd4(vrIfMAC)}, {"ipv6", vrFwd6(vrIfMAC)}} {
		for _, path := range []struct {
			name   string
			scalar bool
		}{{"vector", false}, {"scalar", true}} {
			t.Run(family.name+"/"+path.name, func(t *testing.T) {
				dp, _ := qinqRig(t, qinqUp)
				id, ok := dp.Pool.Alloc()
				if !ok {
					t.Fatal("pool exhausted")
				}
				// The frame starts at offset 0: its own 14-byte header is all
				// the room there is, and the new header is 22.
				copy(dp.Pool.Data(id)[0:], family.pkt)
				dp.Pool.Meta(id).Reset(0, uint16(len(family.pkt)), 0)
				if path.scalar {
					dp.forwardOne(id, nil)
				} else {
					f := dp.GetFrame()
					f.Buffers[0] = id
					f.N = 1
					dp.SendFrame(dp.EthernetInput, f)
				}
				dp.RunPending()
				if dp.TxPackets != 0 || dp.Drops[ErrEncapNoRoom] != 1 {
					t.Fatalf("tx %d, drops %v; want one encap-no-headroom drop", dp.TxPackets, dropNames(dp))
				}
				if dp.Pool.NumFree() != dp.Pool.Cap() {
					t.Fatal("buffer leaked")
				}
			})
		}
	}
}

// A super-frame routed out a double-tagged uplink keeps its virtio descriptor
// in step with the 8 bytes the two tags add: the segmenting kernel reads the L4
// header where hdrLen and csumStart say it is.
func TestStackedGSOHeaderOffsets(t *testing.T) {
	dp := ttlRig4(t)
	sub := dp.AddInterface(1, qinqUp)
	dp.SetInterfaceAddr(sub, 0xcb000001)
	dp.AddNeighborStatic(sub, 0xcb000002, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRouteV4(0xcb000000, 8, 0xcb000002, sub)
	dp.SetPortGSOCapable(1, true)

	frame, hdrLen, csumStart := gsoBuildTCP4(3500, 1, 0)
	patchV4Addrs(frame, 0x0a000005, wan4)
	gotHdrLen, gotCsumStart, gotTotal, gotL3Off := injectTaggedChain(t, dp, frame, hdrLen, csumStart)

	if gotL3Off != EthHeaderLen+2*VlanTagLen {
		t.Fatalf("egress L3Off = %d, want %d", gotL3Off, EthHeaderLen+2*VlanTagLen)
	}
	if gotHdrLen != hdrLen+2*VlanTagLen || gotCsumStart != csumStart+2*VlanTagLen {
		t.Errorf("descriptor hdrLen/csumStart = %d/%d, want %d/%d", gotHdrLen, gotCsumStart,
			hdrLen+2*VlanTagLen, csumStart+2*VlanTagLen)
	}
	if want := len(frame) + 2*VlanTagLen; gotTotal != want {
		t.Errorf("chain total = %d, want %d", gotTotal, want)
	}
}

// Label imposition toward a core link on a double-tagged unit writes the
// 22-byte header, and a frame with too little room in front of it is dropped
// and counted: the offset sweep crosses the point where 18 bytes of headroom
// would have been enough and 22 are not.
func TestMplsImposeOverStacked(t *testing.T) {
	var sent, noRoom int
	for off := 0; off <= 40; off++ {
		dp := mplsRig(t)
		sub := dp.AddInterface(1, qinqUp)
		dp.SetInterfaceAddr(sub, mCoreAIP)
		dp.AddNeighborStatic(sub, mCoreANH, mCoreAMAC)
		dp.SetInterfaceMpls(sub, true)
		dp.AddRouteV4Labels(0x08080000, 16, mCoreANH, sub, []uint32{16001})

		f := make([]byte, EthHeaderLen)
		copy(f[0:6], mIf0MAC[:])
		copy(f[6:12], mHostMAC[:])
		binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
		f = append(f, mplsPayload4(mHostIP, 0x08080808, 64, 1000)...)
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		copy(dp.Pool.Data(id)[off:], f)
		dp.Pool.Meta(id).Reset(uint16(off), uint16(len(f)), 0)
		var out []byte
		dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
		fr := dp.GetFrame()
		fr.Buffers[0] = id
		fr.N = 1
		dp.SendFrame(dp.EthernetInput, fr)
		dp.RunPending()
		if out != nil {
			sent++
			want := append(append([]byte(nil), mCoreAMAC[:]...), mIf1MAC[:]...)
			want = append(want, 0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14, 0x88, 0x47)
			if !bytes.Equal(out[:22], want) {
				t.Fatalf("offset %d: header % x, want % x", off, out[:22], want)
			}
			if w := binary.BigEndian.Uint32(out[22:26]); w>>12 != 16001 {
				t.Fatalf("offset %d: label word %#x", off, w)
			}
		} else if dp.Drops[ErrEncapNoRoom] == 1 {
			noRoom++
		} else {
			t.Fatalf("offset %d: neither sent nor encap-no-headroom: drops %v", off, dropNames(dp))
		}
		checkNoLeak(t, dp)
	}
	if sent == 0 || noRoom == 0 {
		t.Fatalf("sweep never crossed the headroom limit: sent %d, no-room %d", sent, noRoom)
	}
}

// gre6OverStacked is gre6Rig with its IPv6 underlay on a double-tagged unit.
func gre6OverStacked(t testing.TB) (dp *Dataplane, tunIf uint16) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, greUnderlayMAC)
	under := dp.AddInterface(1, qinqUp)
	dp.SetInterfaceAddr6(under, greLocal6())
	dp.AddNeighbor6Static(under, greRemote6(), greNbrMAC)
	dp.AddRoute6(greRemote6(), 128, greRemote6(), under)
	dp.SetPortMAC(0, greIf0MAC)
	dp.SetInterfaceAddr6(0, mkIP6(0x2001, 0x0db8, 1))
	tunIf = dp.AddGRETunnel6(greLocal6(), greRemote6(), GREOptions{})
	dp.AddRouteViaGRE6(0, mkIP6(0x2001, 0x0db8, 2), 64, tunIf)
	dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tunIf) // 192.168.2.0/24 via gre6, an IPv4 inner
	return dp, tunIf
}

// A tunnel whose underlay is a double-tagged unit gets the 22-byte header in
// front of the outer packet. A locally originated packet is the case that
// matters: InjectLocal puts a bare packet 64 bytes into the buffer, GRE over
// IPv6 takes 44 of them, and the 18 bytes a plain or single-tagged header needs
// are left but the 22 of a pair are not; the encap moves the packet 4 bytes
// toward the tail to make them.
func TestGRE6OverStacked(t *testing.T) {
	dst6 := mkIP6(0x2001, 0x0db8, 2)
	dst6[15] = 5

	t.Run("routed", func(t *testing.T) {
		dp, _ := gre6OverStacked(t)
		out, meta := inject(t, dp, 0, innerV6(dst6, 64, 20))
		if out == nil || meta.OutputIf != 1 {
			t.Fatalf("not encapsulated: drops %v", dropNames(dp))
		}
		want := append(append([]byte(nil), greNbrMAC[:]...), greUnderlayMAC[:]...)
		want = append(want, 0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14, 0x86, 0xdd)
		if !bytes.Equal(out[:22], want) {
			t.Fatalf("header % x, want % x", out[:22], want)
		}
		checkOuterGRE6(t, append(append([]byte(nil), out[:12]...), append([]byte{0x86, 0xdd}, out[22:]...)...), greProtoIPv6)
		checkNoLeak(t, dp)
	})

	t.Run("injected-locally", func(t *testing.T) {
		dp, _ := gre6OverStacked(t)
		var out []byte
		dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
		ip := innerV6(dst6, 64, 20)[EthHeaderLen:]
		if !dp.InjectLocal(ip) {
			t.Fatalf("InjectLocal refused: %v", dropNames(dp))
		}
		dp.RunPending()
		if out == nil {
			t.Fatalf("nothing sent: drops %v", dropNames(dp))
		}
		want := append(append([]byte(nil), greNbrMAC[:]...), greUnderlayMAC[:]...)
		want = append(want, 0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14, 0x86, 0xdd)
		if !bytes.Equal(out[:22], want) {
			t.Fatalf("header % x, want % x", out[:22], want)
		}
		inner := checkOuterGRE6(t, append(append([]byte(nil), out[:12]...), append([]byte{0x86, 0xdd}, out[22:]...)...), greProtoIPv6)
		if len(inner) != len(ip) || !bytes.Equal(inner[:7], ip[:7]) || !bytes.Equal(inner[8:], ip[8:]) {
			t.Fatalf("the inner packet was damaged by the move:\n got % x\nwant % x", inner, ip)
		}
		checkNoLeak(t, dp)
	})
}

// An IPv4 packet in a GRE-over-IPv6 tunnel over a pair, routed and originated
// locally (the other call of the slide), and one with no room at the tail to
// slide into: that one is dropped, never written before the buffer.
func TestGRE6OverStackedIPv4Inner(t *testing.T) {
	wantHdr := append(append([]byte(nil), greNbrMAC[:]...), greUnderlayMAC[:]...)
	wantHdr = append(wantHdr, 0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14, 0x86, 0xdd)

	t.Run("routed", func(t *testing.T) {
		dp, _ := gre6OverStacked(t)
		out, meta := inject(t, dp, 0, innerV4(0xc0a80205, 64, 20))
		if out == nil || meta.OutputIf != 1 {
			t.Fatalf("not encapsulated: drops %v", dropNames(dp))
		}
		if !bytes.Equal(out[:22], wantHdr) {
			t.Fatalf("header % x, want % x", out[:22], wantHdr)
		}
		checkOuterGRE6(t, append(append([]byte(nil), out[:12]...), append([]byte{0x86, 0xdd}, out[22:]...)...), greProtoIPv4)
		checkNoLeak(t, dp)
	})

	t.Run("injected-locally", func(t *testing.T) {
		dp, _ := gre6OverStacked(t)
		var out []byte
		dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
		ip := innerV4(0xc0a80205, 64, 20)[EthHeaderLen:]
		if !dp.InjectLocal(ip) {
			t.Fatalf("InjectLocal refused: %v", dropNames(dp))
		}
		dp.RunPending()
		if out == nil {
			t.Fatalf("nothing sent: drops %v", dropNames(dp))
		}
		if !bytes.Equal(out[:22], wantHdr) {
			t.Fatalf("header % x, want % x", out[:22], wantHdr)
		}
		inner := checkOuterGRE6(t, append(append([]byte(nil), out[:12]...), append([]byte{0x86, 0xdd}, out[22:]...)...), greProtoIPv4)
		if len(inner) != len(ip) || !bytes.Equal(inner[:8], ip[:8]) || !bytes.Equal(inner[12:], ip[12:]) {
			t.Fatalf("the inner packet was damaged by the move:\n got % x\nwant % x", inner, ip)
		}
		checkNoLeak(t, dp)
	})

	// A packet that fills the buffer has nowhere to slide to. No packet under the
	// MTU does (the buffer is larger), so it is called directly: the packet and
	// DataOff stay as they were. The encap that follows still succeeds; it is the
	// rewrite of the pair after it that finds no room and drops the packet.
	t.Run("no-room-at-the-tail", func(t *testing.T) {
		dp, _ := gre6OverStacked(t)
		adj := &Adjacency{Midchain: true, OuterV6: true}
		adj.SetRewrite(make([]byte, 44))
		buf := make([]byte, 2048)
		for i := range buf {
			buf[i] = byte(i)
		}
		want := append([]byte(nil), buf...)
		var m PacketBuffer
		m.Reset(Headroom, uint16(len(buf)-Headroom), 0) // to the last byte
		dp.slideForUnderlayPair(&m, buf, adj)
		if m.DataOff != Headroom || !bytes.Equal(buf, want) {
			t.Fatalf("a packet with no room at the tail was moved (DataOff %d)", m.DataOff)
		}
	})
}

// Units that share an address (a link-local, say) rank port, then outer tag,
// then inner tag, whatever order they were created in.
func TestAddr6RankStacked(t *testing.T) {
	vlans := []wire.VLAN{0, 100, wire.Stacked(100, 20), wire.Stacked(100, 30), 101}
	ip := mkIP6(0x2001, 0x0db8, 7)
	for _, order := range [][]int{{0, 1, 2, 3, 4}, {4, 3, 2, 1, 0}, {2, 4, 0, 3, 1}} {
		dp := NewForwarder(Config{Routes: -1, Outputs: 2})
		dp.SetPortMAC(1, vrUpMAC)
		ids := make([]uint16, len(vlans))
		for _, i := range order {
			ids[i] = 1
			if vlans[i] != 0 {
				ids[i] = dp.AddInterface(1, vlans[i])
			}
		}
		for _, i := range order {
			dp.SetInterfaceAddr6(ids[i], ip)
		}
		for i := 1; i < len(ids); i++ {
			if dp.addr6Rank(ids[i-1]) >= dp.addr6Rank(ids[i]) {
				t.Fatalf("order %v: %s ranks %#x, not below %s at %#x", order, vlans[i-1],
					dp.addr6Rank(ids[i-1]), vlans[i], dp.addr6Rank(ids[i]))
			}
		}
		h, ok := dp.ifFib6(ids[0]).routes[v6key{ip, 128}]
		if !ok {
			t.Fatalf("order %v: no /128 for the shared address", order)
		}
		if a, _ := dp.lifecycleRoute(h); a.IfID != ids[0] {
			t.Fatalf("order %v: the /128 names interface %d, want the port's %d", order, a.IfID, ids[0])
		}
	}
}

// A raw frame the control plane hands the router (VRRP, DHCP, an advert) has
// its payload where its tags leave it: 14, 18 or 22.
func TestTxRawAllocFindsTheL3Header(t *testing.T) {
	ip := mkVlanPacket(0, 0x0a000002)[EthHeaderLen:]
	for _, c := range []struct {
		name string
		f    []byte
		want uint16
	}{
		{"untagged", tagged(0x0800, ip), 14},
		{"one tag", tagged(0x0800, ip, tag8100(100)), 18},
		{"two tags", tagged(0x0800, ip, tag88a8(100), tag8100(20)), 22},
	} {
		dp := NewForwarder(Config{Routes: -1, Outputs: 1})
		id, ok := dp.txRawAlloc(0, c.f)
		if !ok {
			t.Fatalf("%s: dropped", c.name)
		}
		if got := dp.Pool.Meta(id).L3Off; got != c.want {
			t.Errorf("%s: L3Off %d, want %d", c.name, got, c.want)
		}
	}
}

// The underlay of a VXLAN tunnel on a unit behind two tags.
func TestVXLANUnderlayOnAPair(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, underlayPortMAC)
	pair := dp.AddInterface(1, wire.Stacked(100, 20))
	dp.SetInterfaceAddr(pair, vtepLocal)
	dp.AddNeighborStatic(pair, vtepRemote, underlayNbrMAC)
	dp.AddRouteV4(vtepRemote, 32, vtepRemote, pair)
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	dp.AddVXLANTunnel(1, vtepLocal, vtepRemote, testVNI)

	inner := innerFrame([6]byte{2, 0xbb, 0, 0, 0, 2}, [6]byte{2, 0xaa, 0, 0, 0, 1}, 0x42)
	out, meta := inject(t, dp, 0, inner)
	if out == nil || meta.OutputIf != 1 {
		t.Fatalf("not encapsulated: drops %v", dropNames(dp))
	}
	want := append(append([]byte(nil), underlayNbrMAC[:]...), underlayPortMAC[:]...)
	want = append(want, 0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14, 0x08, 0x00)
	if !bytes.Equal(out[:22], want) {
		t.Fatalf("header % x, want % x", out[:22], want)
	}
	ip := out[22:]
	if ip[0] != 0x45 || ip[9] != 17 || !ChecksumValid(ip[:IPv4HeaderLen]) ||
		binary.BigEndian.Uint32(ip[16:20]) != vtepRemote || !bytes.Equal(out[22+vxlanOverIP:], inner) {
		t.Fatalf("outer packet malformed: % x", out[22:22+vxlanOverIP])
	}
	checkNoLeak(t, dp)
}
