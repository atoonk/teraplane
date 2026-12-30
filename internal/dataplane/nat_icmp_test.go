package dataplane

// RFC 5508: ICMP error translation (M4, docs/DESIGN-CGNAT.md).
//
// An ICMP error quotes the packet that caused it, so a NAT has two tuples to
// translate. Getting this wrong is not a corner case: it is why traceroute
// stops at the NAT and why path-MTU discovery fails in the worst possible way,
// with a connection that hangs on the first large packet instead of failing.

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

// mkICMPError builds an ICMP error (type/code) quoting a UDP packet
// src:sport -> dst:dport, sent from `from` to `to`.
func mkICMPError(from, to uint32, typ, code byte, qSrc, qDst uint32, qSport, qDport uint16) []byte {
	const quoteLen = IPv4HeaderLen + 8
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+8+quoteLen)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)

	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+8+quoteLen))
	h[8], h[9] = 64, protoICMP
	binary.BigEndian.PutUint32(h[12:16], from)
	binary.BigEndian.PutUint32(h[16:20], to)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))

	icmp := p[EthHeaderLen+IPv4HeaderLen:]
	icmp[0], icmp[1] = typ, code

	// The quoted datagram: IP header + 8 bytes of L4.
	q := icmp[8:]
	q[0] = 0x45
	binary.BigEndian.PutUint16(q[2:4], uint16(IPv4HeaderLen+8))
	q[8], q[9] = 63, protoUDP
	binary.BigEndian.PutUint32(q[12:16], qSrc)
	binary.BigEndian.PutUint32(q[16:20], qDst)
	binary.BigEndian.PutUint16(q[10:12], ChecksumIPv4(q[:IPv4HeaderLen]))
	binary.BigEndian.PutUint16(q[IPv4HeaderLen:], qSport)
	binary.BigEndian.PutUint16(q[IPv4HeaderLen+2:], qDport)
	binary.BigEndian.PutUint16(q[IPv4HeaderLen+4:], 8) // UDP length

	setL3Checksum(icmp)
	return p
}

// quoteOf extracts the quoted tuple from a translated ICMP error.
func quoteOf(pkt []byte) (src, dst uint32, sport, dport uint16) {
	q := pkt[EthHeaderLen+IPv4HeaderLen+8:]
	return binary.BigEndian.Uint32(q[12:16]), binary.BigEndian.Uint32(q[16:20]),
		binary.BigEndian.Uint16(q[IPv4HeaderLen:]), binary.BigEndian.Uint16(q[IPv4HeaderLen+2:])
}

// A "time exceeded" from a router along the path — what traceroute lives on —
// must reach the inside host with BOTH headers restored.
func TestRFC5508_TimeExceededReachesTheInsideHost(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	const router = 0xcb007150 // an intermediate router, not the destination

	// The inside host sends something outbound, establishing the session.
	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 33434))
	if out == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	ext := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

	// A router on the path answers with TTL exceeded, quoting our translated
	// packet as it saw it.
	err := mkICMPError(router, natExt, 11, 0, natExt, wanHost, ext, 33434)
	back, _ := natInject(t, dp, 1, err)
	if back == nil {
		t.Fatalf("ICMP error dropped: %v — traceroute would show nothing past the NAT", dp.Drops)
	}

	ip := back[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if dst := binary.BigEndian.Uint32(ip[16:20]); dst != lanHost {
		t.Fatalf("the error was not delivered to the inside host: %08x", dst)
	}
	if src := binary.BigEndian.Uint32(ip[12:16]); src != router {
		t.Fatalf("the error's source was rewritten to %08x: traceroute would show the wrong hop", src)
	}
	if !ChecksumValid(ip) {
		t.Fatal("outer IP checksum invalid after translation")
	}

	// The quote must describe the packet the INSIDE host sent, or its stack
	// cannot match the error to a socket and discards it.
	qs, qd, qsp, qdp := quoteOf(back)
	if qs != lanHost || qsp != 5000 {
		t.Fatalf("quoted source %08x:%d, want the inside host %08x:5000 — its stack will not "+
			"recognise this error", qs, qsp, lanHost)
	}
	if qd != wanHost || qdp != 33434 {
		t.Fatalf("quoted destination %08x:%d was disturbed", qd, qdp)
	}
	q := back[EthHeaderLen+IPv4HeaderLen+8:]
	if !ChecksumValid(q[:IPv4HeaderLen]) {
		t.Fatal("quoted IP checksum invalid after translation")
	}
	if !icmpChecksumValid(back[EthHeaderLen+IPv4HeaderLen:]) {
		t.Fatal("ICMP checksum invalid: the receiver will discard the error")
	}
	if dp.Nat.ICMPErrTranslated != 1 {
		t.Fatalf("translation not counted: %d", dp.Nat.ICMPErrTranslated)
	}
}

// "Fragmentation needed" is the one that matters most: without it a connection
// hangs on its first large packet rather than failing cleanly.
func TestRFC5508_FragmentationNeededReachesTheInsideHost(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 443))
	ext := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

	err := mkICMPError(0xcb007150, natExt, 3, 4, natExt, wanHost, ext, 443) // dest unreach / frag needed
	back, _ := natInject(t, dp, 1, err)
	if back == nil {
		t.Fatal("PMTUD message dropped: the connection would hang on its first large packet")
	}
	ip := back[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if dst := binary.BigEndian.Uint32(ip[16:20]); dst != lanHost {
		t.Fatalf("not delivered to the inside host: %08x", dst)
	}
	qs, _, qsp, _ := quoteOf(back)
	if qs != lanHost || qsp != 5000 {
		t.Fatalf("quote not restored: %08x:%d", qs, qsp)
	}
}

// An error that belongs to no session is not translated, and is counted rather
// than silently dropped — otherwise a flood of unattributable errors is
// invisible.
func TestRFC5508_UnknownErrorIsNotTranslated(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	err := mkICMPError(0xcb007150, natExt, 11, 0, natExt, wanHost, 9999, 33434)
	natInject(t, dp, 1, err)
	if dp.Nat.ICMPErrTranslated != 0 {
		t.Fatal("an error with no session was translated")
	}
	if dp.Nat.ICMPErrNoSession == 0 {
		t.Fatal("an unattributable ICMP error was not counted")
	}
}

// An inside host answering "port unreachable" must have both its outer source
// and the quoted destination translated, or the remote gets an error about a
// private address it never contacted.
func TestRFC5508_InsideHostErrorIsTranslatedOutbound(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	// Establish a session so the inbound packet the inside host is complaining
	// about has one.
	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 443))
	ext := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

	// The inside host answers an inbound packet with port-unreachable. The
	// quote is that inbound packet: remote -> inside host.
	err := mkICMPError(lanHost, wanHost, 3, 3, wanHost, lanHost, 443, 5000)
	sent, _ := natInject(t, dp, 0, err)
	if sent == nil {
		t.Fatalf("the inside host's error was dropped: %v", dp.Drops)
	}
	ip := sent[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if src := binary.BigEndian.Uint32(ip[12:16]); src != natExt {
		t.Fatalf("outer source %08x is private: the remote learns an address it cannot use", src)
	}
	_, qd, _, qdp := quoteOf(sent)
	if qd != natExt || qdp != ext {
		t.Fatalf("quoted destination %08x:%d, want the public mapping %08x:%d", qd, qdp, natExt, ext)
	}
	if !icmpChecksumValid(sent[EthHeaderLen+IPv4HeaderLen:]) {
		t.Fatal("ICMP checksum invalid after outbound error translation")
	}
}

// Echo requests and replies are NOT errors and must keep going through the
// query path, which keys on the Identifier.
func TestRFC5508_EchoIsNotTreatedAsAnError(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	out, _ := natInject(t, dp, 0, mkICMP(lanHost, wanHost, 8, 0x4242, 1))
	if out == nil {
		t.Fatalf("echo request dropped: %v", dp.Drops)
	}
	if dp.Nat.ICMPErrTranslated != 0 {
		t.Fatal("an echo request was handled by the error path")
	}
	extID := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+4:])
	back, _ := natInject(t, dp, 1, mkICMP(wanHost, natExt, 0, extID, 1))
	if back == nil {
		t.Fatal("echo reply dropped")
	}
	if dp.Nat.ICMPErrTranslated != 0 {
		t.Fatal("an echo reply was handled by the error path")
	}
}

// The router's OWN errors for a translated flow -- Frag Needed when the
// packet is too big for the egress, Time Exceeded when its TTL runs out --
// are raised after nat44 has rewritten the source, so without the reverse
// translation they would go to the pool address and quote a packet the inside
// host never sent: PMTUD hangs on the first large packet and traceroute is
// blind at this hop. Both must reach the inside host with the quote restored,
// exactly as an error arriving from the far side does.
func TestRFC5508_RouterOwnErrorReachesTheInsideHost(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mk            func() []byte
		typ, code     byte
		wantNextHopMT uint16
	}{
		{"frag-needed", func() []byte {
			p := mkBigV4(lanHost, wanHost, true /*DF*/, EthHeaderLen+1600)
			udp := p[EthHeaderLen+IPv4HeaderLen:]
			binary.BigEndian.PutUint16(udp[0:2], 5000)
			binary.BigEndian.PutUint16(udp[2:4], 33434)
			binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
			return p
		}, 3, 4, 1500},
		{"time-exceeded", func() []byte {
			p := mkUDPPol(lanHost, wanHost, 5000, 33434)
			setTTL4(p, 1)
			return p
		}, 11, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp, _ := cgRig(t, 1024)
			dp.SetInterfaceAddr(0, 0x0a000001) // the error's source
			dp.SetInterfaceMTU(1, 1500)
			dp.Clock = func() time.Time { return time.Unix(1000, 0) }

			out, _ := natInject(t, dp, 0, tc.mk())
			if out == nil {
				t.Fatalf("no error emitted: %v", dp.Drops)
			}
			ip := out[EthHeaderLen:]
			if ip[9] != protoICMP {
				t.Fatalf("proto %d, want ICMP", ip[9])
			}
			if src, dst := beU32(ip[12:16]), beU32(ip[16:20]); src != 0x0a000001 || dst != lanHost {
				t.Fatalf("error addressed %08x -> %08x, want 0a000001 -> %08x (the inside host, not the pool)", src, dst, lanHost)
			}
			if !ChecksumValid(ip[:IPv4HeaderLen]) {
				t.Fatal("IP checksum invalid")
			}
			icmp := ip[IPv4HeaderLen:]
			if icmp[0] != tc.typ || icmp[1] != tc.code {
				t.Fatalf("ICMP type/code %d/%d, want %d/%d", icmp[0], icmp[1], tc.typ, tc.code)
			}
			if tc.wantNextHopMT != 0 {
				if nh := binary.BigEndian.Uint16(icmp[6:8]); nh != tc.wantNextHopMT {
					t.Fatalf("next-hop MTU %d, want %d", nh, tc.wantNextHopMT)
				}
			}
			if inetChecksum(icmp) != 0 {
				t.Fatal("ICMP checksum invalid after the reverse translation")
			}
			qs, qd, qsp, qdp := quoteOf(out)
			if qs != lanHost || qd != wanHost || qsp != 5000 || qdp != 33434 {
				t.Fatalf("quote %08x:%d -> %08x:%d, want the packet the host sent (%08x:5000 -> %08x:33434)", qs, qsp, qd, qdp, lanHost, wanHost)
			}
			if q := out[EthHeaderLen+IPv4HeaderLen+8:]; !ChecksumValid(q[:IPv4HeaderLen]) {
				t.Fatal("quoted IP header checksum invalid after the reverse translation")
			}
		})
	}
}

// The return direction: a reply from the far side has had its destination
// restored to the inside host by the time a narrower inside egress refuses
// it, so the router's own Frag Needed (or Time Exceeded) has to quote the
// packet the remote host sent -- addressed to the pool mapping -- or the
// remote can match it to nothing it has, never learns the path MTU, and is
// handed the inside address on top.
func TestRFC5508_RouterOwnErrorReachesTheRemoteHost(t *testing.T) {
	for _, tc := range []struct {
		name          string
		mk            func(ext uint16) []byte
		typ, code     byte
		wantNextHopMT uint16
	}{
		{"frag-needed", func(ext uint16) []byte {
			p := mkBigV4(wanHost, natExt, true /*DF*/, EthHeaderLen+9000)
			udp := p[EthHeaderLen+IPv4HeaderLen:]
			binary.BigEndian.PutUint16(udp[0:2], 33434)
			binary.BigEndian.PutUint16(udp[2:4], ext)
			binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
			return p
		}, 3, 4, 1500},
		{"time-exceeded", func(ext uint16) []byte {
			p := mkUDPPol(wanHost, natExt, 33434, ext)
			setTTL4(p, 1)
			return p
		}, 11, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp, _ := cgRig(t, 1024)
			dp.SetInterfaceAddr(1, routerIP)  // the error's source: the outside port
			dp.SetInterfaceMTU(0, 1500)       // the inside egress is the narrow one
			dp.Pool = NewBufferPool(64, 9344) // holds the jumbo frame
			dp.Clock = func() time.Time { return time.Unix(1000, 0) }

			// The inside host opens the flow; the far side answers big.
			out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 33434))
			if out == nil {
				t.Fatalf("outbound dropped: %v", dp.Drops)
			}
			ext := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

			back, _ := natInject(t, dp, 1, tc.mk(ext))
			if back == nil {
				t.Fatalf("no error emitted: %v", dp.Drops)
			}
			ip := back[EthHeaderLen:]
			if ip[9] != protoICMP {
				t.Fatalf("proto %d, want ICMP", ip[9])
			}
			if src, dst := beU32(ip[12:16]), beU32(ip[16:20]); src != natExt || dst != wanHost {
				t.Fatalf("error addressed %08x -> %08x, want %08x -> %08x (the mapping the remote talks to, toward the remote)", src, dst, natExt, wanHost)
			}
			if !ChecksumValid(ip[:IPv4HeaderLen]) {
				t.Fatal("IP checksum invalid")
			}
			icmp := ip[IPv4HeaderLen:]
			if icmp[0] != tc.typ || icmp[1] != tc.code {
				t.Fatalf("ICMP type/code %d/%d, want %d/%d", icmp[0], icmp[1], tc.typ, tc.code)
			}
			if tc.wantNextHopMT != 0 {
				if nh := binary.BigEndian.Uint16(icmp[6:8]); nh != tc.wantNextHopMT {
					t.Fatalf("next-hop MTU %d, want %d", nh, tc.wantNextHopMT)
				}
			}
			if inetChecksum(icmp) != 0 {
				t.Fatal("ICMP checksum invalid after the translation")
			}
			qs, qd, qsp, qdp := quoteOf(back)
			if qs != wanHost || qd != natExt || qsp != 33434 || qdp != ext {
				t.Fatalf("quote %08x:%d -> %08x:%d, want the packet the remote sent (%08x:33434 -> %08x:%d); a private address here is what the remote cannot match", qs, qsp, qd, qdp, wanHost, natExt, ext)
			}
			if q := back[EthHeaderLen+IPv4HeaderLen+8:]; !ChecksumValid(q[:IPv4HeaderLen]) {
				t.Fatal("quoted IP header checksum invalid after the translation")
			}
		})
	}
}

// mkBigEchoReply builds an oversize DF echo reply src -> dst with Identifier id.
func mkBigEchoReply(src, dst uint32, id uint16, total int) []byte {
	p := mkBigV4(src, dst, true /*DF*/, total)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[9] = protoICMP
	binary.BigEndian.PutUint16(h[10:12], 0)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	icmp := p[EthHeaderLen+IPv4HeaderLen:]
	icmp[0], icmp[1] = 0, 0 // echo reply
	binary.BigEndian.PutUint16(icmp[4:6], id)
	setL3Checksum(icmp)
	return p
}

// The router's own error for an oversize echo REPLY: the quoted echo names the
// flow by its Identifier, not by ports, and the translation has to find the
// session by it and rewrite it to the mapped one.
func TestRFC5508_RouterOwnErrorForEchoReply(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	dp.SetInterfaceAddr(1, routerIP)
	dp.SetInterfaceMTU(0, 1500)
	dp.Pool = NewBufferPool(64, 9344) // holds the jumbo frame
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }

	out, _ := natInject(t, dp, 0, mkICMP(lanHost, wanHost, 8, 0x4142, 1))
	if out == nil {
		t.Fatalf("outbound echo dropped: %v", dp.Drops)
	}
	extID := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+4:])

	back, _ := natInject(t, dp, 1, mkBigEchoReply(wanHost, natExt, extID, EthHeaderLen+9000))
	if back == nil {
		t.Fatalf("no error emitted: %v", dp.Drops)
	}
	ip := back[EthHeaderLen:]
	icmp := ip[IPv4HeaderLen:]
	if ip[9] != protoICMP || icmp[0] != 3 || icmp[1] != 4 {
		t.Fatalf("proto/type/code %d %d/%d, want ICMP Frag Needed", ip[9], icmp[0], icmp[1])
	}
	if src, dst := beU32(ip[12:16]), beU32(ip[16:20]); src != natExt || dst != wanHost {
		t.Fatalf("error addressed %08x -> %08x, want %08x -> %08x", src, dst, natExt, wanHost)
	}
	if inetChecksum(icmp) != 0 {
		t.Fatal("ICMP checksum invalid after the translation")
	}
	q := back[EthHeaderLen+IPv4HeaderLen+8:]
	if qs, qd := beU32(q[12:16]), beU32(q[16:20]); qs != wanHost || qd != natExt {
		t.Fatalf("quote %08x -> %08x, want %08x -> %08x", qs, qd, wanHost, natExt)
	}
	if qid := binary.BigEndian.Uint16(q[IPv4HeaderLen+4:]); qid != extID {
		t.Fatalf("quoted Identifier %#x, want the mapped %#x (the private one is what the remote cannot match)", qid, extID)
	}
	if !ChecksumValid(q[:IPv4HeaderLen]) {
		t.Fatal("quoted IP header checksum invalid after the translation")
	}
}

// The VPC-gateway shape: inside and outside in different tables, so NAT
// steers each direction's lookup into the other table. A router-generated
// error must still leave the way the packet came in (port, L2, source
// address) and be translated for that direction — not for the table the
// lookup was steered into.
func TestRFC5508_RouterOwnErrorUnderVRFSteering(t *testing.T) {
	const (
		vpcHost = 0xac1f0005 // 172.31.0.5, inside host in vpc-a
		vpcGw   = 0xac1f0001 // 172.31.0.1, our address there
		extA    = 0xc6336405 // 198.51.100.5, the pool
		peer    = wanHost    // 203.0.113.9
		wanGw   = 0xcb007101 // 203.0.113.1
		fibA    = FibID(1)
	)
	rig := func(t *testing.T, insideMTU, outsideMTU uint16) *Dataplane {
		dp := NewForwarder(Config{Routes: -1, Outputs: 2, PoolSize: 64, BufSize: 9344,
			IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
		dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1}) // wan outside (default table)
		dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2}) // vpc-a inside
		dp.SetInterfaceAddr(0, routerIP)
		dp.SetInterfaceAddr(1, vpcGw)
		dp.SetInterfaceMTU(0, outsideMTU)
		dp.SetInterfaceMTU(1, insideMTU)
		dp.BindInterfaceV4Fib(1, fibA)
		dp.AddNeighborStatic(1, vpcHost, [6]byte{2, 2, 2, 2, 2, 5})
		dp.AddNeighborStatic(0, wanGw, [6]byte{2, 2, 2, 2, 2, 1})
		dp.AddRouteV4(0xac1f0000, 24, vpcHost, 1) // vpc-a: the inside subnet only, no way out
		dp.AddRouteV4(0xcb007100, 24, wanGw, 0)   // table 0: the peer, via the wan port
		dp.SetNAT(NATConfig{
			Roles: map[uint16]uint8{1: natInside, 0: natOutside},
			Masquerade: []NATMasqRule{{Name: "vpc-a",
				Prefix: 0xac1f0000, Mask: 0xffff0000, ExtAddr: extA, OutIf: 0, HasOutIf: true}},
		})
		dp.Clock = func() time.Time { return time.Unix(1000, 0) }
		return dp
	}
	open := func(t *testing.T, dp *Dataplane) (extPort uint16) {
		out, meta := natInject(t, dp, 1, mkUDPPol(vpcHost, peer, 5000, 33434))
		if out == nil || meta.OutputIf != 0 {
			t.Fatalf("forward not steered out the wan port: out=%v OutputIf=%d drops=%v", out != nil, meta.OutputIf, dp.Drops)
		}
		return binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])
	}
	checkError := func(t *testing.T, back []byte, wantSrc, wantDst uint32) []byte {
		t.Helper()
		if back == nil {
			t.Fatalf("no error emitted")
		}
		ip := back[EthHeaderLen:]
		icmp := ip[IPv4HeaderLen:]
		if ip[9] != protoICMP || icmp[0] != 3 || icmp[1] != 4 {
			t.Fatalf("proto/type/code %d %d/%d, want ICMP Frag Needed", ip[9], icmp[0], icmp[1])
		}
		if src, dst := beU32(ip[12:16]), beU32(ip[16:20]); src != wantSrc || dst != wantDst {
			t.Fatalf("error addressed %08x -> %08x, want %08x -> %08x", src, dst, wantSrc, wantDst)
		}
		if !ChecksumValid(ip[:IPv4HeaderLen]) || inetChecksum(icmp) != 0 {
			t.Fatal("checksum invalid after the translation")
		}
		return back
	}

	t.Run("reply-from-outside-hits-narrow-inside", func(t *testing.T) {
		dp := rig(t, 1500, 9000)
		ext := open(t, dp)
		big := mkBigV4(peer, extA, true, EthHeaderLen+9000)
		udp := big[EthHeaderLen+IPv4HeaderLen:]
		binary.BigEndian.PutUint16(udp[0:2], 33434)
		binary.BigEndian.PutUint16(udp[2:4], ext)
		back, meta := natInject(t, dp, 0, big)
		checkError(t, back, extA, peer)
		if meta.OutputIf != 0 {
			t.Fatalf("error left port %d, want 0: back the way the reply came in, not into the VPC", meta.OutputIf)
		}
		if !bytes.Equal(back[0:6], big[6:12]) {
			t.Fatalf("error sent to %x, want the reply's L2 source %x", back[0:6], big[6:12])
		}
		if qs, qd, qsp, qdp := quoteOf(back); qs != peer || qd != extA || qsp != 33434 || qdp != ext {
			t.Fatalf("quote %08x:%d -> %08x:%d, want %08x:33434 -> %08x:%d", qs, qsp, qd, qdp, peer, extA, ext)
		}
	})

	t.Run("inside-packet-hits-narrow-outside", func(t *testing.T) {
		dp := rig(t, 9000, 1500)
		open(t, dp)
		big := mkBigV4(vpcHost, peer, true, EthHeaderLen+9000)
		udp := big[EthHeaderLen+IPv4HeaderLen:]
		binary.BigEndian.PutUint16(udp[0:2], 5000)
		binary.BigEndian.PutUint16(udp[2:4], 33434)
		back, meta := natInject(t, dp, 1, big)
		checkError(t, back, vpcGw, vpcHost)
		if meta.OutputIf != 1 {
			t.Fatalf("error left port %d, want 1: back to the inside host, not out the wan", meta.OutputIf)
		}
		if qs, qd, qsp, qdp := quoteOf(back); qs != vpcHost || qd != peer || qsp != 5000 || qdp != 33434 {
			t.Fatalf("quote %08x:%d -> %08x:%d, want the packet the host sent (%08x:5000 -> %08x:33434)", qs, qsp, qd, qdp, vpcHost, peer)
		}
	})
}
