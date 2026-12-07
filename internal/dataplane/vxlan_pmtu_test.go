package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

func vxlanGatewayRig(t testing.TB) (dp *Dataplane, bvi, tunIf uint16) {
	t.Helper()
	return vxlanGatewayRigWith(t, Config{Routes: -1, Outputs: 4})
}

func vxlanGatewayRigWith(t testing.TB, cfg Config) (dp *Dataplane, bvi, tunIf uint16) {
	t.Helper()
	dp = NewForwarder(cfg)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	// underlay
	dp.SetPortMAC(1, underlayPortMAC)
	dp.SetInterfaceAddr(1, pmVtepLocal)
	dp.AddNeighborStatic(1, pmVtepRemote, underlayNbrMAC)
	dp.AddRouteV4(pmVtepRemote, 32, pmVtepRemote, 1)
	// the domain: a local member, the tunnel, the gateway
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	tunIf = dp.AddVXLANTunnel(1, pmVtepLocal, pmVtepRemote, testVNI)
	bvi = dp.AddBVI(1, bviMAC)
	dp.BindInterfaceV4Fib(bvi, 0)
	dp.SetInterfaceAddr(bvi, pmGw)
	dp.AddConnectedV4(pmGw&^0xff, 24, bvi)
	dp.SetInterfaceAddr6(bvi, pmGw6)
	// the routed uplink
	dp.SetPortMAC(2, pmUplinkMAC)
	dp.SetInterfaceAddr(2, pmUplinkIP)
	dp.AddNeighborStatic(2, pmUplinkNH, pmUplinkNHMAC)
	dp.AddRouteV4(0xcb007100, 24, pmUplinkNH, 2)
	dp.SetInterfaceAddr6(2, pmUplink6)
	dp.AddNeighbor6Static(2, pmUplinkNH6, pmUplinkNHMAC)
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0x99}, 48, pmUplinkNH6, 2)
	return dp, bvi, tunIf
}

// pmLearnRemote puts the remote host behind the tunnel: its MAC is learned from
// a frame arriving over the VNI, and the gateway holds neighbor entries for it.
func pmLearnRemote(t *testing.T, dp *Dataplane, bvi uint16) {
	t.Helper()
	inject(t, dp, 1, vxlanArrival(pmVtepRemote, pmVtepLocal, testVNI, innerFrame(bcast, pmRemoteMAC, 1)))
	dp.AddNeighborStatic(bvi, pmRemoteHost, pmRemoteMAC)
	dp.AddNeighbor6Static(bvi, pmRemote6, pmRemoteMAC)
	dp.AddRoute6(pmRemote6, 128, pmRemote6, bvi)
}

// TestVXLANGatewayPMTU4: a packet the gateway routes into the segment and that
// does not fit the underlay once encapsulated gets an ICMP Fragmentation
// Needed carrying the size that does fit. It used to pass the gateway's own
// 1500-byte MTU, grow by 50 bytes, and die at the underlay port as
// frag-not-implemented with nothing sent back: a PMTUD black hole for every
// packet of 1451 to 1500 bytes.
func TestVXLANGatewayPMTU4(t *testing.T) {
	for _, c := range []struct {
		name    string
		total   int // IP total length of the routed packet
		df      bool
		wantFwd bool
		wantErr ErrorCode
		icmp    bool
	}{
		{"1450 bytes fits (outer 1500)", 1450, true, true, ErrNone, false},
		{"1451 bytes, DF", 1451, true, false, ErrMTUExceeded, true},
		{"1500 bytes, DF", 1500, true, false, ErrMTUExceeded, true},
		{"1500 bytes, DF clear", 1500, false, false, ErrFragNotImpl, false},
	} {
		dp, bvi, _ := vxlanGatewayRig(t)
		pmLearnRemote(t, dp, bvi)
		pkt := mkBigV4(pmSender, pmRemoteHost, c.df, EthHeaderLen+c.total)
		outs, metas := injectAll(t, dp, 2, pkt)
		encap, other, otherIf := pmSplit(outs, metas)
		if c.wantFwd {
			if len(encap) != 1 || len(other) != 0 {
				t.Errorf("%s: %d encapsulated, %d other frames, drops %v; want 1 and 0", c.name, len(encap), len(other), dropNames(dp))
			}
			continue
		}
		if len(encap) != 0 {
			t.Errorf("%s: an oversize frame left on the underlay", c.name)
		}
		if dp.Drops[c.wantErr] != 1 {
			t.Errorf("%s: %s counted %d, want 1 (drops %v)", c.name, ErrorNames[c.wantErr], dp.Drops[c.wantErr], dropNames(dp))
		}
		if !c.icmp {
			if len(other) != 0 || dp.PacketTooBig != 0 {
				t.Errorf("%s: %d frame(s) sent, PacketTooBig %d; want silence", c.name, len(other), dp.PacketTooBig)
			}
			continue
		}
		if len(other) != 1 || dp.PacketTooBig != 1 {
			t.Errorf("%s: %d frame(s) back, PacketTooBig %d (drops %v); want one Fragmentation Needed", c.name, len(other), dp.PacketTooBig, dropNames(dp))
			continue
		}
		f := other[0]
		if otherIf[0] != 2 || [6]byte(f[0:6]) != pmUplinkNHMAC {
			t.Errorf("%s: the error left on port %d to %x, want the uplink (2) to the sender's next hop", c.name, otherIf[0], f[0:6])
		}
		ip := f[EthHeaderLen:]
		icmp := ip[IPv4HeaderLen:]
		if ip[9] != protoICMP || icmp[0] != 3 || icmp[1] != 4 {
			t.Errorf("%s: protocol %d type %d code %d, want ICMP 3/4", c.name, ip[9], icmp[0], icmp[1])
			continue
		}
		if src, dst := binary.BigEndian.Uint32(ip[12:16]), binary.BigEndian.Uint32(ip[16:20]); src != pmGw || dst != pmSender {
			t.Errorf("%s: error from %08x to %08x, want from the gateway %08x to the sender %08x", c.name, src, dst, pmGw, pmSender)
		}
		if mtu := binary.BigEndian.Uint16(icmp[6:8]); mtu != 1450 {
			t.Errorf("%s: next-hop MTU %d, want 1450 (1500 less 50 bytes of VXLAN)", c.name, mtu)
		}
		if !ChecksumValid(ip[:IPv4HeaderLen]) || !icmpChecksumValid(icmp) {
			t.Errorf("%s: bad checksum in the error", c.name)
		}
		// The quote is the sender's own packet: its header and 8 bytes.
		q := icmp[8:]
		want := pkt[EthHeaderLen : EthHeaderLen+IPv4HeaderLen+8]
		if len(q) != len(want) {
			t.Errorf("%s: quote is %d bytes, want %d", c.name, len(q), len(want))
			continue
		}
		if binary.BigEndian.Uint32(q[12:16]) != pmSender || binary.BigEndian.Uint32(q[16:20]) != pmRemoteHost ||
			binary.BigEndian.Uint16(q[2:4]) != uint16(c.total) || [8]byte(q[20:28]) != [8]byte(want[20:28]) {
			t.Errorf("%s: the quote is not the sender's packet: % x", c.name, q)
		}
	}
}

// TestVXLANGatewayPMTU6: the IPv6 twin, Packet Too Big.
func TestVXLANGatewayPMTU6(t *testing.T) {
	for _, c := range []struct {
		name    string
		total   int // IPv6 packet length, header included
		wantFwd bool
	}{
		{"1450 bytes fits", 1450, true},
		{"1451 bytes", 1451, false},
		{"1500 bytes", 1500, false},
	} {
		dp, bvi, _ := vxlanGatewayRig(t)
		pmLearnRemote(t, dp, bvi)
		pkt := mkBigV6(pmSender6, pmRemote6, EthHeaderLen+c.total)
		outs, metas := injectAll(t, dp, 2, pkt)
		encap, other, otherIf := pmSplit(outs, metas)
		if c.wantFwd {
			if len(encap) != 1 || len(other) != 0 {
				t.Errorf("%s: %d encapsulated, %d other frames, drops %v; want 1 and 0", c.name, len(encap), len(other), dropNames(dp))
			}
			continue
		}
		if len(encap) != 0 {
			t.Errorf("%s: an oversize frame left on the underlay", c.name)
		}
		if dp.Drops[ErrMTUExceeded] != 1 {
			t.Errorf("%s: mtu-exceeded counted %d, want 1 (drops %v)", c.name, dp.Drops[ErrMTUExceeded], dropNames(dp))
		}
		if len(other) != 1 || dp.PacketTooBig != 1 {
			t.Errorf("%s: %d frame(s) back, PacketTooBig %d; want one Packet Too Big", c.name, len(other), dp.PacketTooBig)
			continue
		}
		f := other[0]
		if otherIf[0] != 2 || [6]byte(f[0:6]) != pmUplinkNHMAC {
			t.Errorf("%s: the error left on port %d to %x, want the uplink (2) to the sender's next hop", c.name, otherIf[0], f[0:6])
		}
		ip := f[EthHeaderLen:]
		icmp := ip[IPv6HeaderLen:]
		if ip[6] != protoICMPv6 || icmp[0] != 2 || icmp[1] != 0 {
			t.Errorf("%s: next header %d type %d code %d, want ICMPv6 2/0", c.name, ip[6], icmp[0], icmp[1])
			continue
		}
		if IP6(ip[8:24]) != pmGw6 || IP6(ip[24:40]) != pmSender6 {
			t.Errorf("%s: error from %x to %x, want from the gateway to the sender", c.name, ip[8:24], ip[24:40])
		}
		if mtu := binary.BigEndian.Uint32(icmp[4:8]); mtu != 1450 {
			t.Errorf("%s: MTU %d, want 1450", c.name, mtu)
		}
		if IP6(icmp[8+8:8+24]) != pmSender6 || IP6(icmp[8+24:8+40]) != pmRemote6 {
			t.Errorf("%s: the quote is not the sender's packet", c.name)
		}
		if len(f)-EthHeaderLen > 1280 {
			t.Errorf("%s: the error is %d bytes, over the IPv6 minimum MTU", c.name, len(f)-EthHeaderLen)
		}
	}
}

// TestVXLANGatewayPMTUBridgedSilent: a frame that was bridged into the tunnel,
// not routed, gets no ICMP error. The gateway is not a hop on its path, and
// answering would let any host on the segment aim errors at any address.
func TestVXLANGatewayPMTUBridgedSilent(t *testing.T) {
	dp, bvi, _ := vxlanGatewayRig(t)
	pmLearnRemote(t, dp, bvi)
	local := uint32(0x0a140007)
	frame := mkIP4(pmRemoteMAC, hostA, 0, local, pmRemoteHost, 17, make([]byte, 1480-8))
	frame[EthHeaderLen+6] = ipv4FlagDF
	binary.BigEndian.PutUint16(frame[EthHeaderLen+10:], 0)
	binary.BigEndian.PutUint16(frame[EthHeaderLen+10:], ChecksumIPv4(frame[EthHeaderLen:EthHeaderLen+IPv4HeaderLen]))
	outs, _ := injectAll(t, dp, 0, frame)
	if len(outs) != 0 || dp.PacketTooBig != 0 {
		t.Errorf("%d frame(s) sent, PacketTooBig %d; want silence for a bridged frame", len(outs), dp.PacketTooBig)
	}
	if dp.Drops[ErrFragNotImpl] != 1 {
		t.Errorf("drops %v, want frag-not-implemented 1", dropNames(dp))
	}
}

// TestVXLANGatewayPMTUNoGateway: a domain that only bridges has no gateway to
// answer from.
func TestVXLANGatewayPMTUNoGateway(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, underlayPortMAC)
	dp.SetInterfaceAddr(1, pmVtepLocal)
	dp.AddNeighborStatic(1, pmVtepRemote, underlayNbrMAC)
	dp.AddRouteV4(pmVtepRemote, 32, pmVtepRemote, 1)
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	dp.AddVXLANTunnel(1, pmVtepLocal, pmVtepRemote, testVNI)
	frame := mkIP4(bcast, hostA, 0, 0x0a140007, pmRemoteHost, 17, make([]byte, 1480-8))
	frame[EthHeaderLen+6] = ipv4FlagDF
	binary.BigEndian.PutUint16(frame[EthHeaderLen+10:], 0)
	binary.BigEndian.PutUint16(frame[EthHeaderLen+10:], ChecksumIPv4(frame[EthHeaderLen:EthHeaderLen+IPv4HeaderLen]))
	outs, _ := injectAll(t, dp, 0, frame)
	if len(outs) != 0 || dp.PacketTooBig != 0 || dp.Drops[ErrFragNotImpl] != 1 {
		t.Errorf("%d frame(s) sent, PacketTooBig %d, drops %v; want silence and frag-not-implemented 1", len(outs), dp.PacketTooBig, dropNames(dp))
	}
}

// TestVXLANGatewayPMTUFlood: before the remote host's MAC is known the routed
// packet is replicated to every tunnel. Each copy is too big; the sender hears
// about it once.
func TestVXLANGatewayPMTUFlood(t *testing.T) {
	dp, bvi, _ := vxlanGatewayRig(t)
	vtep2 := uint32(0xc000020a)
	dp.AddNeighborStatic(1, vtep2, [6]byte{2, 0xdd, 0, 0, 0, 10})
	dp.AddRouteV4(vtep2, 32, vtep2, 1)
	dp.AddVXLANTunnel(1, pmVtepLocal, vtep2, testVNI)
	dp.AddNeighborStatic(bvi, pmRemoteHost, pmRemoteMAC) // resolved, but the MAC is not in the bridge table
	outs, metas := injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+1500))
	encap, other, otherIf := pmSplit(outs, metas)
	if len(encap) != 0 {
		t.Errorf("%d oversize frame(s) left on the underlay", len(encap))
	}
	back := 0 // the local member port gets its flooded copy; that one fits
	for _, port := range otherIf {
		if port == 2 {
			back++
		}
	}
	if back != 1 || len(other) != 2 || dp.PacketTooBig != 1 {
		t.Errorf("%d frame(s) back of %d sent, PacketTooBig %d (drops %v); want one Fragmentation Needed for the two copies",
			back, len(other), dp.PacketTooBig, dropNames(dp))
	}
	if dp.Drops[ErrMTUExceeded] != 2 {
		t.Errorf("drops %v, want mtu-exceeded 2 (one per tunnel copy)", dropNames(dp))
	}
}

// TestVXLANGatewayPMTUUnderlayMTU: the size reported follows the underlay
// port's MTU, and a larger underlay carries the full 1500.
func TestVXLANGatewayPMTUUnderlayMTU(t *testing.T) {
	dp, bvi, _ := vxlanGatewayRig(t)
	pmLearnRemote(t, dp, bvi)
	dp.SetInterfaceMTU(1, 1400)
	outs, metas := injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+1400))
	_, other, _ := pmSplit(outs, metas)
	if len(other) != 1 {
		t.Fatalf("%d frame(s) back (drops %v), want one Fragmentation Needed", len(other), dropNames(dp))
	}
	if mtu := binary.BigEndian.Uint16(other[0][EthHeaderLen+IPv4HeaderLen+6:]); mtu != 1350 {
		t.Errorf("next-hop MTU %d, want 1350 (underlay 1400 less 50)", mtu)
	}

	dp, bvi, _ = vxlanGatewayRig(t)
	pmLearnRemote(t, dp, bvi)
	dp.SetInterfaceMTU(1, 1550)
	outs, metas = injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+1500))
	if encap, other, _ := pmSplit(outs, metas); len(encap) != 1 || len(other) != 0 {
		t.Errorf("underlay MTU 1550: %d encapsulated, %d other, drops %v; want the 1500-byte packet carried", len(encap), len(other), dropNames(dp))
	}
}

// pmFragNeeded sends one DF packet of the given size from the uplink sender to
// the remote host and returns the next-hop MTU of the Fragmentation Needed that
// came back on the uplink, or 0.
func pmFragNeeded(t *testing.T, dp *Dataplane, total int) uint16 {
	t.Helper()
	outs, metas := injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+total))
	for i, f := range outs {
		if metas[i].OutputIf != 2 || len(f) < EthHeaderLen+IPv4HeaderLen+8 {
			continue
		}
		if icmp := f[EthHeaderLen+IPv4HeaderLen:]; f[EthHeaderLen+9] == protoICMP && icmp[0] == 3 && icmp[1] == 4 {
			return binary.BigEndian.Uint16(icmp[6:8])
		}
	}
	return 0
}

// TestVXLANGatewayPMTUTenantTable: with the gateway and the uplink in a routing
// table of their own, the error is routed back in that table.
func TestVXLANGatewayPMTUTenantTable(t *testing.T) {
	dp, _ := vxlanTableRig(7, 0)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	inject(t, dp, 1, vxlanArrival(pmVtepRemote, pmVtepLocal, testVNI, innerFrame(bcast, pmRemoteMAC, 1)))
	if mtu := pmFragNeeded(t, dp, 1500); mtu != 1450 {
		t.Errorf("next-hop MTU %d, want 1450 (drops %v)", mtu, dropNames(dp))
	}
}

// pmFarRig puts the remote host behind a second VTEP that is not on the
// underlay link, so the test can choose how the router reaches it.
func pmFarRig(t *testing.T) (*Dataplane, uint32) {
	t.Helper()
	far := uint32(0xc6120009) // 198.18.0.9
	dp, bvi, _ := vxlanGatewayRig(t)
	dp.AddVXLANTunnel(1, pmVtepLocal, far, testVNI)
	inject(t, dp, 1, vxlanArrival(far, pmVtepLocal, testVNI, innerFrame(bcast, pmRemoteMAC, 1)))
	dp.AddNeighborStatic(bvi, pmRemoteHost, pmRemoteMAC)
	return dp, far
}

// TestVXLANGatewayPMTUOverMPLS: the remote VTEP is reached over a labelled
// path, so one label comes off what the inner packet may be.
func TestVXLANGatewayPMTUOverMPLS(t *testing.T) {
	dp, far := pmFarRig(t)
	dp.SetInterfaceMpls(1, true)
	dp.AddRouteV4Labels(far, 32, pmVtepRemote, 1, []uint32{1000})
	if mtu := pmFragNeeded(t, dp, 1500); mtu != 1446 {
		t.Errorf("next-hop MTU %d, want 1446 (1500 less a label and 50 bytes of VXLAN; drops %v)", mtu, dropNames(dp))
	}
	dp, far = pmFarRig(t)
	dp.SetInterfaceMpls(1, true)
	dp.AddRouteV4Labels(far, 32, pmVtepRemote, 1, []uint32{1000})
	outs, metas := injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+1446))
	if len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Errorf("a 1446-byte packet: %d frame(s) sent (drops %v), want it carried on the underlay", len(outs), dropNames(dp))
	}
}

// TestVXLANGatewayPMTUOverGRE: the remote VTEP is reached through a GRE tunnel
// interface, whose MTU already allows for the GRE header. Only the error is
// checked. A packet that fits is not carried today for another reason: VXLAN,
// GRE and the Ethernet header need 74 bytes in front of the inner frame and a
// buffer has 64, so it is counted encap-no-headroom.
func TestVXLANGatewayPMTUOverGRE(t *testing.T) {
	dp, far := pmFarRig(t)
	gre := dp.AddGRETunnel(pmVtepLocal, pmVtepRemote, GREOptions{})
	dp.AddRouteViaGRE4(0, far, 32, gre)
	if mtu := pmFragNeeded(t, dp, 1500); mtu != 1426 {
		t.Errorf("next-hop MTU %d, want 1426 (GRE tunnel MTU 1476 less 50 bytes of VXLAN; drops %v)", mtu, dropNames(dp))
	}
}

// TestVXLANGatewayPMTUPortForward: the sender reached the host through a port
// forward. The error it gets quotes the packet as it sent it, to the public
// address and port, or its stack cannot match the error to a socket.
func TestVXLANGatewayPMTUPortForward(t *testing.T) {
	pub := uint32(0xc6336409) // 198.51.100.9
	dp, bvi, _ := vxlanGatewayRigWith(t, Config{Routes: -1, Outputs: 4,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	pmLearnRemote(t, dp, bvi)
	dp.SetNAT(NATConfig{
		Roles: map[uint16]uint8{bvi: natInside, 2: natOutside},
		PortForward: []NATPortForwardRule{{Name: "dns", Proto: protoUDP,
			ExtAddr: pub, ExtPort: 5353, IntAddr: pmRemoteHost, IntPort: 53}},
	})
	pkt := mkBigV4(pmSender, pub, true, EthHeaderLen+1500)
	udp := pkt[EthHeaderLen+IPv4HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:2], 4072)
	binary.BigEndian.PutUint16(udp[2:4], 5353)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	outs, metas := injectAll(t, dp, 2, pkt)
	_, other, otherIf := pmSplit(outs, metas)
	if len(other) != 1 || otherIf[0] != 2 {
		t.Fatalf("%d frame(s) back (drops %v), want one Fragmentation Needed on the uplink", len(other), dropNames(dp))
	}
	f := other[0]
	ip := f[EthHeaderLen:]
	if ip[9] != protoICMP || ip[IPv4HeaderLen] != 3 || ip[IPv4HeaderLen+1] != 4 {
		t.Fatalf("protocol %d type %d code %d, want ICMP 3/4", ip[9], ip[IPv4HeaderLen], ip[IPv4HeaderLen+1])
	}
	if d := beU32(ip[16:20]); d != pmSender {
		t.Errorf("error addressed to %08x, want the sender", d)
	}
	qs, qd, qsp, qdp := quoteOf(f)
	if qs != pmSender || qd != pub || qsp != 4072 || qdp != 5353 {
		t.Errorf("quote %08x:%d -> %08x:%d, want the packet as its sender sent it (%08x:4072 -> %08x:5353)", qs, qsp, qd, qdp, pmSender, pub)
	}
	if q := f[EthHeaderLen+IPv4HeaderLen+8:]; !ChecksumValid(q[:IPv4HeaderLen]) {
		t.Error("quoted IP checksum invalid")
	}
	if !ChecksumValid(ip[:IPv4HeaderLen]) || !icmpChecksumValid(ip[IPv4HeaderLen:]) {
		t.Error("bad checksum in the error")
	}
}

// TestVXLANGatewayPMTUNoErrorAboutAnError: the oversize packet is itself an
// ICMP error. It is dropped and counted, and nothing is sent back (RFC 1812
// 4.3.2.7, RFC 4443 2.4).
func TestVXLANGatewayPMTUNoErrorAboutAnError(t *testing.T) {
	dp, bvi, _ := vxlanGatewayRig(t)
	pmLearnRemote(t, dp, bvi)
	pkt := mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+1500)
	ip := pkt[EthHeaderLen:]
	ip[9] = protoICMP
	ip[IPv4HeaderLen] = 3 // destination unreachable
	binary.BigEndian.PutUint16(ip[10:12], 0)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	outs, _ := injectAll(t, dp, 2, pkt)
	if len(outs) != 0 || dp.PacketTooBig != 0 || dp.Drops[ErrMTUExceeded] != 1 {
		t.Errorf("IPv4: %d frame(s) sent, PacketTooBig %d, drops %v; want silence and mtu-exceeded 1", len(outs), dp.PacketTooBig, dropNames(dp))
	}

	dp, bvi, _ = vxlanGatewayRig(t)
	pmLearnRemote(t, dp, bvi)
	pkt = mkBigV6(pmSender6, pmRemote6, EthHeaderLen+1500)
	ip = pkt[EthHeaderLen:]
	ip[6] = protoICMPv6
	ip[IPv6HeaderLen] = 1 // destination unreachable
	outs, _ = injectAll(t, dp, 2, pkt)
	if len(outs) != 0 || dp.PacketTooBig != 0 || dp.Drops[ErrMTUExceeded] != 1 {
		t.Errorf("IPv6: %d frame(s) sent, PacketTooBig %d, drops %v; want silence and mtu-exceeded 1", len(outs), dp.PacketTooBig, dropNames(dp))
	}
}

// TestVXLANGatewayPMTURateLimit: the errors share the router's 20 a second
// with every other Fragmentation Needed. A packet over the budget is still
// counted for what it is.
func TestVXLANGatewayPMTURateLimit(t *testing.T) {
	dp, bvi, _ := vxlanGatewayRig(t)
	pmLearnRemote(t, dp, bvi)
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	send := func() int {
		outs, _ := injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+1500))
		return len(outs)
	}
	if n := send(); n != 1 {
		t.Fatalf("first packet: %d frame(s) back, want the error", n)
	}
	if n := send(); n != 0 {
		t.Errorf("second packet in the same instant: %d frame(s) back, want none", n)
	}
	now = now.Add(49 * time.Millisecond)
	if n := send(); n != 0 {
		t.Errorf("49 ms later: %d frame(s) back, want none", n)
	}
	now = now.Add(51 * time.Millisecond)
	if n := send(); n != 1 {
		t.Errorf("after the gap: %d frame(s) back, want the error", n)
	}
	if outs, _ := injectAll(t, dp, 2, mkBigV6(pmSender6, pmRemote6, EthHeaderLen+1500)); len(outs) != 0 {
		t.Errorf("an IPv6 packet in the same instant: %d frame(s) back, want none (one budget for both families)", len(outs))
	}
	if dp.Drops[ErrMTUExceeded] != 5 || dp.PacketTooBig != 2 {
		t.Errorf("drops %v, PacketTooBig %d; want mtu-exceeded 5 and 2 errors sent", dropNames(dp), dp.PacketTooBig)
	}
}

// TestVXLANGatewayPMTUNoGatewayAddress: a gateway with no IPv4 address has
// nothing to send the error from. The drop is still counted as what it is.
func TestVXLANGatewayPMTUNoGatewayAddress(t *testing.T) {
	dp, bvi, _ := vxlanGatewayRig(t)
	pmLearnRemote(t, dp, bvi)
	dp.RemoveInterfaceAddr(bvi, pmGw, 24)
	dp.AddRouteV4(pmRemoteHost, 32, pmRemoteHost, bvi)
	outs, _ := injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+1500))
	if len(outs) != 0 || dp.PacketTooBig != 0 || dp.Drops[ErrMTUExceeded] != 1 {
		t.Errorf("%d frame(s) sent, PacketTooBig %d, drops %v; want silence and mtu-exceeded 1", len(outs), dp.PacketTooBig, dropNames(dp))
	}
}

// TestVXLANGatewayPMTU6LinkLocalGateway: a gateway that has only a link-local
// address answers an off-link sender from a global address of the router, as
// every other ICMPv6 error does. A link-local source would not be routable.
func TestVXLANGatewayPMTU6LinkLocalGateway(t *testing.T) {
	dp, bvi, _ := vxlanGatewayRig(t)
	pmLearnRemote(t, dp, bvi)
	dp.RemoveInterfaceAddr6(bvi, pmGw6, 64)
	dp.SetInterfaceAddr6(bvi, IP6{0xfe, 0x80, 15: 1})
	dp.AddRoute6(pmRemote6, 128, pmRemote6, bvi)
	outs, metas := injectAll(t, dp, 2, mkBigV6(pmSender6, pmRemote6, EthHeaderLen+1500))
	_, other, otherIf := pmSplit(outs, metas)
	if len(other) != 1 || otherIf[0] != 2 {
		t.Fatalf("%d frame(s) back (drops %v), want one Packet Too Big on the uplink", len(other), dropNames(dp))
	}
	if src := IP6(other[0][EthHeaderLen+8 : EthHeaderLen+24]); src != pmUplink6 {
		t.Errorf("error sourced from %x, want the router's global address %x", src, pmUplink6)
	}
}
