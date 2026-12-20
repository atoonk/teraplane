package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// The per-packet call is gated on whether any interface clamps: a count, back
// to zero when the last tcp-mss goes, by the setter or with the interface.
func TestTCPMSSGateFollowsTheInterfaces(t *testing.T) {
	dp := ttlRig4(t)
	if dp.hasTCPMSS {
		t.Fatal("on with no tcp-mss")
	}
	dp.SetInterfaceTCPMSS(0, 1400)
	dp.SetInterfaceTCPMSS(1, 1452)
	dp.SetInterfaceTCPMSS(1, 1300) // a change of value is not another interface
	dp.SetInterfaceTCPMSS(0, 0)
	if !dp.hasTCPMSS || dp.tcpMSSIfs != 1 {
		t.Fatalf("one interface clamps: has=%v n=%d", dp.hasTCPMSS, dp.tcpMSSIfs)
	}
	dp.SetInterfaceTCPMSS(1, 0)
	if dp.hasTCPMSS || dp.tcpMSSIfs != 0 {
		t.Fatalf("the last one cleared: has=%v n=%d", dp.hasTCPMSS, dp.tcpMSSIfs)
	}
	// With the interface: a GRE tunnel removed, a BVI detached.
	gre := dp.AddGRETunnel(0xc0000201, 0xc0000202, GREOptions{})
	dp.SetInterfaceTCPMSS(gre, TCPMSSFromMTU)
	dp.RemoveGRETunnel(0xc0000201, 0xc0000202)
	dp.SetInterfaceL2Bridge(0, 1)
	bvi := dp.AddBVI(1, greNbrMAC)
	dp.SetInterfaceTCPMSS(bvi, 1350)
	dp.DetachBVI(1)
	if dp.hasTCPMSS || dp.tcpMSSIfs != 0 || dp.ifs.entries[bvi].tcpMSS != 0 {
		t.Fatalf("after the tunnel and the BVI went: has=%v n=%d bvi=%d", dp.hasTCPMSS, dp.tcpMSSIfs, dp.ifs.entries[bvi].tcpMSS)
	}
	// A VLAN unit removed, a GRE tunnel over IPv6 removed.
	sub := dp.AddInterface(1, 30)
	dp.SetInterfaceTCPMSS(sub, 1400)
	dp.RemoveInterface(sub)
	if dp.hasTCPMSS || dp.tcpMSSIfs != 0 {
		t.Fatalf("after the VLAN unit went: has=%v n=%d", dp.hasTCPMSS, dp.tcpMSSIfs)
	}
	s6, d6 := IP6{0x20, 0x01, 0x0d, 0xb8, 15: 1}, IP6{0x20, 0x01, 0x0d, 0xb8, 15: 2}
	gre6 := dp.AddGRETunnel6(s6, d6, GREOptions{})
	dp.SetInterfaceTCPMSS(gre6, TCPMSSFromMTU)
	dp.RemoveGRETunnel6(s6, d6)
	if dp.hasTCPMSS || dp.tcpMSSIfs != 0 {
		t.Fatalf("after the GRE tunnel over IPv6 went: has=%v n=%d", dp.hasTCPMSS, dp.tcpMSSIfs)
	}
}

// Only the packet's own two interfaces are asked; a clamp counts what it lowered.
func TestTCPMSSAsksAndCounts(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceTCPMSS(1, 1452)
	if !dp.tcpMSSAsks(0, 1) || !dp.tcpMSSAsks(1, 0) || dp.tcpMSSAsks(0, 0) || dp.tcpMSSAsks(0, 9999) {
		t.Fatal("tcpMSSAsks")
	}
	out, _ := inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if synMSS(t, out, false) != 1452 || dp.TCPMSSClamped4 != 1 {
		t.Fatalf("clamped=%d", dp.TCPMSSClamped4)
	}
	out, _ = inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1200)) // already under: not counted
	if synMSS(t, out, false) != 1200 || dp.TCPMSSClamped4 != 1 {
		t.Fatalf("an MSS under the limit was counted: %d", dp.TCPMSSClamped4)
	}
}

// `tcp-mss mtu` on an MTU with no room for a segment gives no limit, never a
// wrapped one, and does not take the other interface's limit away.
func TestTCPMSSFromTinyMTU(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceMTU(1, 32)
	dp.SetInterfaceTCPMSS(1, TCPMSSFromMTU)
	if got := dp.tcpMSSLimit(0, 1, 40); got != 0 {
		t.Fatalf("limit %d from an mtu of 32, want none", got)
	}
	dp.SetInterfaceTCPMSS(0, 1400)
	if got := dp.tcpMSSLimit(0, 1, 40); got != 1400 {
		t.Fatalf("limit %d, want the other interface's 1400", got)
	}
}

// Only forwarded traffic is clamped: a SYN the router itself sends is not.
func TestTCPMSSLeavesLocalOrigin(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceTCPMSS(1, 1290)
	var out []byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = bytes.Clone(b) }
	dp.InjectLocal(mkSYN4(0x0a000001, wan4, 0x02, mssOpt(1460)))
	dp.RunPending()
	dp.TxHook = nil
	if got := synMSS(t, out, false); got != 1460 {
		t.Fatalf("the router's own SYN left with mss %d, want 1460", got)
	}
	fwd, _ := inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if got := synMSS(t, fwd, false); got != 1290 {
		t.Fatalf("a forwarded SYN: mss %d, want 1290", got)
	}
	// IPv6 alike.
	dp6 := ttlRig6(t)
	dp6.SetInterfaceTCPMSS(1, 1290)
	out = nil
	dp6.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = bytes.Clone(b) }
	dp6.InjectLocal(mkSYNFrame6(mac0, lanSrc6, wanDst6, 1440)[EthHeaderLen:])
	dp6.RunPending()
	dp6.TxHook = nil
	if got := synMSS(t, out, true); got != 1440 || dp6.TCPMSSClamped6 != 0 {
		t.Fatalf("IPv6: the router's own SYN left with mss %d, want 1440", got)
	}
}

// mkSYNFrame6Ext is mkSYNFrame6 with extension headers (each 8 or 12 bytes,
// chained in order) between the IPv6 header and TCP.
func mkSYNFrame6Ext(dstMAC [6]byte, src, dst IP6, mss uint16, exts ...uint8) []byte {
	base := mkSYNFrame6(dstMAC, src, dst, mss)
	ip := base[EthHeaderLen:]
	tcp := ip[IPv6HeaderLen:]
	var chain []byte
	for i, nh := range exts {
		next := uint8(protoTCP)
		if i+1 < len(exts) {
			next = exts[i+1]
		}
		if nh == 51 { // AH: next, payload len (in 4-byte words, minus 2), reserved, SPI, seq
			chain = append(chain, next, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1)
		} else { // hop-by-hop / destination options: next, len 0, PadN(4)
			chain = append(chain, next, 0, 1, 4, 0, 0, 0, 0)
		}
	}
	p := append(append(append([]byte(nil), ip[:IPv6HeaderLen]...), chain...), tcp...)
	p[6] = exts[0]
	binary.BigEndian.PutUint16(p[4:6], uint16(len(chain)+len(tcp)))
	return eth(dstMAC, EtherTypeIPv6, p)
}

func mss6At(out []byte, extLen int) uint16 {
	return binary.BigEndian.Uint16(out[EthHeaderLen+IPv6HeaderLen+extLen+22:])
}

// A packet with an authentication header is never rewritten, wherever AH sits
// in the chain (the MSS is inside what it signs); other extension headers are
// walked.
func TestTCPMSSLeavesAH6(t *testing.T) {
	dp := ttlRig6(t)
	dp.SetInterfaceTCPMSS(1, 1311)
	out, _ := inject(t, dp, 0, mkSYNFrame6Ext(mac0, lanSrc6, wanDst6, 1440, 0)) // hop-by-hop only
	if out == nil || mss6At(out, 8) != 1311 {
		t.Fatalf("hop-by-hop then TCP: not clamped (%v)", out != nil)
	}
	for name, exts := range map[string][]uint8{"AH": {51}, "HBH, AH": {0, 51}, "HBH, dst opts, AH": {0, 60, 51}} {
		n := 0
		for _, e := range exts {
			if e == 51 {
				n += 12
			} else {
				n += 8
			}
		}
		out, _ := inject(t, dp, 0, mkSYNFrame6Ext(mac0, lanSrc6, wanDst6, 1440, exts...))
		if out == nil {
			t.Fatalf("%s: not forwarded", name)
		}
		if got := mss6At(out, n); got != 1440 {
			t.Errorf("%s: mss %d, want it left at 1440", name, got)
		}
	}
}

// An mtu taken away restores the interface's own default, not 1500: a GRE
// tunnel's inner MTU, a userspace tunnel's.
func TestSetInterfaceMTUZeroRestoresTheDefault(t *testing.T) {
	dp := ttlRig4(t)
	gre := dp.AddGRETunnel(0xc0000201, 0xc0000202, GREOptions{})
	def := dp.InterfaceMTU(gre)
	if def >= DefaultMTU {
		t.Fatalf("a GRE tunnel's default mtu is %d", def)
	}
	dp.SetInterfaceMTU(gre, 1380)
	dp.SetInterfaceMTU(gre, 0) // the mtu deleted, or a failed commit undone
	if got := dp.InterfaceMTU(gre); got != def {
		t.Fatalf("GRE mtu %d after clearing, want its default %d", got, def)
	}
	dp.SetInterfaceDefaultMTU(1, 1420) // as a wireguard interface is set up
	dp.SetInterfaceMTU(1, 0)
	if got := dp.InterfaceMTU(1); got != 1420 {
		t.Fatalf("mtu %d, want the default 1420", got)
	}
	dp.SetInterfaceMTU(1, 1300)
	dp.SetInterfaceMTU(1, 0)
	if got := dp.InterfaceMTU(1); got != 1420 {
		t.Fatalf("mtu %d after clearing, want 1420", got)
	}
	if got := dp.InterfaceMTU(0); got != DefaultMTU {
		t.Fatalf("an ordinary interface: %d", got)
	}
}

// A SYN whose TTL ends at this router is dropped as it came: not rewritten
// (the Time Exceeded quotes it) and not counted.
func TestTCPMSSLeavesAnExpiringSYN(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceTCPMSS(1, 1300)
	f := mkSYNFrame4(mac0, 0x0a000005, wan4, 1460)
	ip := f[EthHeaderLen:]
	ip[8] = 1
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:], inetChecksum(ip[:20]))
	inject(t, dp, 0, f)
	if dp.TCPMSSClamped4 != 0 {
		t.Fatalf("a SYN that expired here was clamped (%d)", dp.TCPMSSClamped4)
	}
	dp6 := ttlRig6(t)
	dp6.SetInterfaceTCPMSS(1, 1300)
	f6 := mkSYNFrame6(mac0, lanSrc6, wanDst6, 1440)
	f6[EthHeaderLen+7] = 1
	inject(t, dp6, 0, f6)
	if dp6.TCPMSSClamped6 != 0 {
		t.Fatalf("IPv6: a SYN that expired here was clamped (%d)", dp6.TCPMSSClamped6)
	}
}

// Every MSS option is held to the limit, not the first alone: a small one in
// front of a large one (a receiver may take the last) does not pass.
func TestClampTCPMSSEveryOption(t *testing.T) {
	opts := append(append(mssOpt(536), 1), mssOpt(9000)...) // the second at an odd offset
	opts = append(opts, mssOpt(8000)...)
	p := mkSYNIP(0x02, opts)
	if !clampTCPMSS(p[IPv4HeaderLen:], 1400) {
		t.Fatal("not rewritten")
	}
	o := p[IPv4HeaderLen+20:]
	a, b, c := binary.BigEndian.Uint16(o[2:]), binary.BigEndian.Uint16(o[7:]), binary.BigEndian.Uint16(o[11:])
	if a != 536 || b != 1400 || c != 1400 {
		t.Fatalf("mss options %d %d %d, want 536 1400 1400", a, b, c)
	}
	if !tcpCsumOK(p) {
		t.Fatal("TCP checksum no longer verifies")
	}
}

// A SYN that arrives with a TTL of 2 is forwarded, and clamped, by the vector
// path and the scalar one alike (the scalar one clamps after its decrement: a
// TTL test inside the clamp took 2 for expired there).
func TestTCPMSSClampsTTLTwoInBothPaths(t *testing.T) {
	for _, six := range []bool{false, true} {
		for _, scalar := range []bool{false, true} {
			dp, f := ttlRig4(t), mkSYNFrame4(mac0, 0x0a000005, wan4, 1460)
			if six {
				dp, f = ttlRig6(t), mkSYNFrame6(mac0, lanSrc6, wanDst6, 1440)
				f[EthHeaderLen+7] = 2
			} else {
				ip := f[EthHeaderLen:]
				ip[8], ip[10], ip[11] = 2, 0, 0
				binary.BigEndian.PutUint16(ip[10:], inetChecksum(ip[:20]))
			}
			dp.SetInterfaceTCPMSS(1, 1300)
			var out []byte
			if scalar {
				id, _ := dp.Pool.Alloc()
				copy(dp.Pool.Data(id)[Headroom:], f)
				dp.Pool.Meta(id).Reset(Headroom, uint16(len(f)), 0)
				dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = bytes.Clone(b) }
				dp.forwardOne(id, nil)
				dp.RunPending()
			} else {
				out, _ = inject(t, dp, 0, f)
			}
			if got := synMSS(t, out, six); got != 1300 || dp.TCPMSSClamped4+dp.TCPMSSClamped6 != 1 {
				t.Errorf("ipv6=%v scalar=%v: mss %d, counted %d", six, scalar, got, dp.TCPMSSClamped4+dp.TCPMSSClamped6)
			}
		}
	}
}

// An MSS option of the wrong length is not one a receiver takes: it is
// stepped over, and a real one after it is held to the limit.
func TestClampTCPMSSStepsOverABadLength(t *testing.T) {
	opts := append([]byte{2, 6, 0x23, 0x28, 0, 0}, mssOpt(9000)...)
	p := mkSYNIP(0x02, opts)
	if !clampTCPMSS(p[IPv4HeaderLen:], 1400) {
		t.Fatal("not rewritten")
	}
	o := p[IPv4HeaderLen+20:]
	if got := binary.BigEndian.Uint16(o[8:]); got != 1400 || !bytes.Equal(o[:6], opts[:6]) || !tcpCsumOK(p) {
		t.Fatalf("mss %d, bad-length option % x", got, o[:6])
	}
}

// A bare IP-in-IP adjacency (a load balancer's encapsulating backend) has no
// tunnel interface; the 0 in its IfID is not interface 0, whose tcp-mss does
// not apply to a packet that neither entered nor leaves by it.
func TestTCPMSSBareIPIPIsNotInterfaceZero(t *testing.T) {
	dp := ttlRig4(t)
	ttlRig4Back(dp)
	dp.AddTunnelRouteIPIP(0xc6336400, 24, 1, 0x0a000001, 0xcb000002) // outer dst behind if1
	dp.SetInterfaceTCPMSS(0, 1300)
	inject(t, dp, 1, mkSYNFrame4(mac1, 0xcb000009, 0xc6336401, 1460)) // in on if1
	if dp.TCPMSSClamped4 != 0 {
		t.Fatalf("clamped by interface 0's tcp-mss (%d)", dp.TCPMSSClamped4)
	}
	dp.SetInterfaceTCPMSS(1, 1300) // the interface it did enter by still asks
	inject(t, dp, 1, mkSYNFrame4(mac1, 0xcb000009, 0xc6336401, 1460))
	if dp.TCPMSSClamped4 != 1 {
		t.Fatalf("the ingress interface's tcp-mss: clamped %d, want 1", dp.TCPMSSClamped4)
	}
}

// A masquerade whose inside host is in another table than the WAN: the
// returning SYN-ACK has its lookup steered into that table, and m.InputIf no
// longer names the WAN it came in by. The WAN's tcp-mss holds it all the same,
// with or without a tcp-mss on the inside interface.
func TestTCPMSSHoldsANATReturnFromAnotherTable(t *testing.T) {
	for _, inside := range []uint16{0, 1420} {
		for _, fib := range []FibID{0, 1} {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2, IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
			dp.SetPortMAC(0, mac0)
			dp.SetPortMAC(1, mac1)
			dp.BindInterfaceV4Fib(0, fib)
			dp.AddNeighborStatic(0, lanHost, greNbrMAC)
			dp.AddNeighborStatic(1, wanHost, greNbrMAC)
			dp.AddRouteV4(lanHost, 32, lanHost, 0)
			dp.AddRouteV4(wanHost, 32, wanHost, 1)
			if fib != 0 {
				dp.AddRouteV4NextTable(fib, 0, 0, 0)
			}
			dp.SetNAT(NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
				Masquerade: []NATMasqRule{{Name: "tenant", Prefix: lanHost, Mask: 0xffffffff, ExtAddr: natExt, Scoped: true, Table: fib}}})
			dp.SetInterfaceMTU(1, 1380)
			dp.SetInterfaceTCPMSS(1, TCPMSSFromMTU)
			dp.SetInterfaceTCPMSS(0, inside)
			out, _ := inject(t, dp, 0, mkSYNFrame4(mac0, lanHost, wanHost, 1460))
			if synMSS(t, out, false) != 1340 || binary.BigEndian.Uint32(out[26:]) != natExt {
				t.Fatalf("table %d: the outbound SYN: mss %d", fib, synMSS(t, out, false))
			}
			r := mkSYN4(wanHost, natExt, 0x12, mssOpt(1460))
			binary.BigEndian.PutUint16(r[20:], 80)
			copy(r[22:24], out[34:36]) // to the translated source port
			setTCPChecksum(r, r[20:])
			reply, m := inject(t, dp, 1, eth(mac1, EtherTypeIPv4, r))
			if reply == nil || binary.BigEndian.Uint32(reply[30:]) != lanHost || m.OutputIf != 0 {
				t.Fatalf("table %d: the SYN-ACK did not reach the inside host", fib)
			}
			if got := synMSS(t, reply, false); got != 1340 || dp.TCPMSSClamped4 != 2 {
				t.Errorf("table %d, inside tcp-mss %d: the SYN-ACK left with mss %d (counted %d), want the WAN's 1340", fib, inside, got, dp.TCPMSSClamped4)
			}
		}
	}
}
