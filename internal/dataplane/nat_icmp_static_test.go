package dataplane

// ICMP errors about static-nat and port-forward flows.
//
// These rules keep no session, so the session lookup that translates an error
// for a masquerade flow never finds them. The 1:1 path used to rewrite only the
// outer header and a port forward nothing at all. Seen from a host: a UDP send
// to a closed port behind either rule timed out instead of being refused, and a
// "fragmentation needed" for a published server was delivered to the router.

import (
	"encoding/binary"
	"testing"
	"time"
)

const (
	isServer = 0x0a000006 // 10.0.0.6, behind the port forward
	isPFExt  = 0xc6336409 // 198.51.100.9, the port forward's public address
	isRouter = 0xcb007150 // 203.0.113.80, a router on the outside path
)

// staticErrRig: 1:1 lanHost <-> natExt, and udp isPFExt:5353 -> isServer:53.
// No masquerade rule, so there is no session store to fall back on.
func staticErrRig(t *testing.T) *Dataplane {
	t.Helper()
	dp := natRig(t, NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "one", Internal: lanHost, External: natExt}},
		PortForward: []NATPortForwardRule{{Name: "dns", Proto: protoUDP,
			ExtAddr: isPFExt, ExtPort: 5353, IntAddr: isServer, IntPort: 53}},
	})
	dp.AddNeighborStatic(0, isServer, [6]byte{2, 2, 2, 2, 2, 6})
	return dp
}

// checkICMPError asserts the outer addresses, the quoted tuple and all three
// checksums of a translated error.
func checkICMPError(t *testing.T, pkt []byte, src, dst, qSrc, qDst uint32, qSport, qDport uint16) {
	t.Helper()
	ip := pkt[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if s, d := beU32(ip[12:16]), beU32(ip[16:20]); s != src || d != dst {
		t.Errorf("error addressed %08x -> %08x, want %08x -> %08x", s, d, src, dst)
	}
	if !ChecksumValid(ip) {
		t.Error("outer IP checksum invalid")
	}
	qs, qd, qsp, qdp := quoteOf(pkt)
	if qs != qSrc || qd != qDst || qsp != qSport || qdp != qDport {
		t.Errorf("quote %08x:%d -> %08x:%d, want %08x:%d -> %08x:%d", qs, qsp, qd, qdp, qSrc, qSport, qDst, qDport)
	}
	if q := pkt[EthHeaderLen+IPv4HeaderLen+8:]; !ChecksumValid(q[:IPv4HeaderLen]) {
		t.Error("quoted IP checksum invalid")
	}
	if !icmpChecksumValid(pkt[EthHeaderLen+IPv4HeaderLen:]) {
		t.Error("ICMP checksum invalid: the receiver discards the error")
	}
}

func TestICMPErrorStaticAndPortForward(t *testing.T) {
	for _, tc := range []struct {
		name   string
		port   uint16 // arrival interface: 0 inside, 1 outside
		pkt    []byte
		src    uint32 // expected outer source and destination
		dst    uint32
		qSrc   uint32 // expected quote
		qDst   uint32
		qSport uint16
		qDport uint16
	}{
		// A client outside sent to the port forward; the server's port is closed.
		{"port-forward, server refuses", 0,
			mkICMPError(isServer, wanHost, 3, 3, wanHost, isServer, 4000, 53),
			isPFExt, wanHost, wanHost, isPFExt, 4000, 5353},
		// The same for a 1:1 host: the port in the quote is the host's own.
		{"static, host refuses", 0,
			mkICMPError(lanHost, wanHost, 3, 3, wanHost, lanHost, 4000, 7098),
			natExt, wanHost, wanHost, natExt, 4000, 7098},
		// The 1:1 host sent out; the far end refuses.
		{"static, remote refuses", 1,
			mkICMPError(wanHost, natExt, 3, 3, natExt, wanHost, 4071, 7003),
			wanHost, lanHost, lanHost, wanHost, 4071, 7003},
		// The 1:1 host sent out; a router on the way needs it smaller. The
		// error's own source is that router and must stay.
		{"static, frag needed from a transit router", 1,
			mkICMPError(isRouter, natExt, 3, 4, natExt, wanHost, 4071, 7003),
			isRouter, lanHost, lanHost, wanHost, 4071, 7003},
		// The published server answered a client; a router on the way needs it
		// smaller. The quote names the public address and port.
		{"port-forward, frag needed from a transit router", 1,
			mkICMPError(isRouter, isPFExt, 3, 4, isPFExt, wanHost, 5353, 4072),
			isRouter, isServer, isServer, wanHost, 53, 4072},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := staticErrRig(t)
			out, _ := natInject(t, dp, tc.port, tc.pkt)
			if out == nil {
				t.Fatalf("the error was not forwarded: %v", dp.Drops)
			}
			checkICMPError(t, out, tc.src, tc.dst, tc.qSrc, tc.qDst, tc.qSport, tc.qDport)
			if dp.Nat.ICMPErrTranslated != 1 {
				t.Errorf("ICMPErrTranslated %d, want 1", dp.Nat.ICMPErrTranslated)
			}
		})
	}
}

// The eight bytes quoted from a non-first fragment are payload, not ports. A
// port forward must not read them as its port and rewrite them.
func TestICMPErrorPortForwardLeavesAFragmentQuoteAlone(t *testing.T) {
	dp := staticErrRig(t)
	p := mkICMPError(isServer, wanHost, 3, 3, wanHost, isServer, 4000, 53)
	icmp := p[EthHeaderLen+IPv4HeaderLen:]
	q := icmp[8:]
	binary.BigEndian.PutUint16(q[6:8], 185) // fragment offset: not the first
	q[10], q[11] = 0, 0
	binary.BigEndian.PutUint16(q[10:12], ChecksumIPv4(q[:IPv4HeaderLen]))
	setL3Checksum(icmp)

	out, _ := natInject(t, dp, 0, p)
	if out == nil {
		t.Fatalf("dropped: %v", dp.Drops)
	}
	if _, qd, _, qdp := quoteOf(out); qd != isServer || qdp != 53 {
		t.Fatalf("quote destination %08x:%d: payload bytes were translated as a port", qd, qdp)
	}
}

// An ordinary packet through the same rules is untouched by the error path.
func TestICMPErrorStaticControlEcho(t *testing.T) {
	dp := staticErrRig(t)
	out, _ := natInject(t, dp, 1, mkICMP(wanHost, natExt, 8, 77, 1))
	if out == nil {
		t.Fatalf("echo to the 1:1 address dropped: %v", dp.Drops)
	}
	if d := beU32(out[EthHeaderLen+16 : EthHeaderLen+20]); d != lanHost {
		t.Fatalf("echo delivered to %08x, want %08x", d, lanHost)
	}
	if dp.Nat.ICMPErrTranslated != 0 {
		t.Fatal("an echo was counted as an error")
	}
}

// The router's own errors. A packet has been translated by the time egress
// refuses it, so the error is built from the translated packet and has to be
// translated back the way an error crossing the NAT would be.
func TestICMPErrorStaticRouterOwn(t *testing.T) {
	big := func(src, dst uint32, sport, dport uint16) []byte {
		p := mkBigV4(src, dst, true, EthHeaderLen+1600)
		udp := p[EthHeaderLen+IPv4HeaderLen:]
		binary.BigEndian.PutUint16(udp[0:2], sport)
		binary.BigEndian.PutUint16(udp[2:4], dport)
		binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
		return p
	}
	for _, tc := range []struct {
		name         string
		port         uint16
		pkt          []byte
		dst          uint32
		qSrc, qDst   uint32
		qSport, qDpt uint16
	}{
		{"1:1 host sends too big", 0, big(lanHost, wanHost, 4071, 7003),
			lanHost, lanHost, wanHost, 4071, 7003},
		{"published server answers too big", 0, big(isServer, wanHost, 53, 4072),
			isServer, isServer, wanHost, 53, 4072},
		{"client sends too big to the port forward", 1, big(wanHost, isPFExt, 4072, 5353),
			wanHost, wanHost, isPFExt, 4072, 5353},
		{"client sends too big to the 1:1 address", 1, big(wanHost, natExt, 4072, 7098),
			wanHost, wanHost, natExt, 4072, 7098},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := staticErrRig(t)
			dp.SetInterfaceAddr(0, 0x0a000001)
			dp.SetInterfaceAddr(1, routerIP)
			dp.SetInterfaceMTU(0, 1500)
			dp.SetInterfaceMTU(1, 1500)
			dp.Clock = func() time.Time { return time.Unix(1000, 0) }

			out, _ := natInject(t, dp, tc.port, tc.pkt)
			if out == nil {
				t.Fatalf("no error emitted: %v", dp.Drops)
			}
			ip := out[EthHeaderLen:]
			if ip[9] != protoICMP || ip[IPv4HeaderLen] != 3 || ip[IPv4HeaderLen+1] != 4 {
				t.Fatalf("not a frag-needed: proto %d type %d code %d", ip[9], ip[IPv4HeaderLen], ip[IPv4HeaderLen+1])
			}
			if d := beU32(ip[16:20]); d != tc.dst {
				t.Errorf("error addressed to %08x, want the sender %08x", d, tc.dst)
			}
			if !ChecksumValid(ip[:IPv4HeaderLen]) {
				t.Error("outer IP checksum invalid")
			}
			qs, qd, qsp, qdp := quoteOf(out)
			if qs != tc.qSrc || qd != tc.qDst || qsp != tc.qSport || qdp != tc.qDpt {
				t.Errorf("quote %08x:%d -> %08x:%d, want the packet as its sender sent it (%08x:%d -> %08x:%d)",
					qs, qsp, qd, qdp, tc.qSrc, tc.qSport, tc.qDst, tc.qDpt)
			}
			if q := out[EthHeaderLen+IPv4HeaderLen+8:]; !ChecksumValid(q[:IPv4HeaderLen]) {
				t.Error("quoted IP checksum invalid")
			}
			if inetChecksum(ip[IPv4HeaderLen:]) != 0 {
				t.Error("ICMP checksum invalid")
			}
		})
	}
}

// Hairpin: an inside client dials the port forward's public address and the
// server refuses. The error has two halves to undo: the client's own
// masquerade mapping (a session, found in the quote) and the port forward.
func TestICMPErrorHairpinOntoPortForward(t *testing.T) {
	h := NewCGStore(1024, wholeRange(hsMasq), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		PortForward: []NATPortForwardRule{{Name: "dns", Proto: protoUDP,
			ExtAddr: isPFExt, ExtPort: 5353, IntAddr: isServer, IntPort: 53}},
		Masquerade: []NATMasqRule{{Name: "lan",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: hsMasq}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	dp.AddNeighborStatic(0, isServer, [6]byte{2, 2, 2, 2, 2, 6})

	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, isPFExt, 5000, 5353))
	if out == nil {
		t.Fatalf("hairpinned request dropped: %v", dp.Drops)
	}
	src, dst, sport, dport := tuple(out)
	if src != hsMasq || dst != isServer || dport != 53 {
		t.Fatalf("request %08x:%d -> %08x:%d, want %08x -> %08x:53", src, sport, dst, dport, hsMasq, isServer)
	}
	sessions := dp.Nat.SessCreated

	back, _ := natInject(t, dp, 0, mkICMPError(isServer, hsMasq, 3, 3, hsMasq, isServer, sport, 53))
	if back == nil {
		t.Fatalf("the server's error was not delivered to the client: %v", dp.Drops)
	}
	checkICMPError(t, back, isPFExt, lanHost, lanHost, isPFExt, 5000, 5353)
	if dp.Nat.ICMPErrTranslated != 1 {
		t.Errorf("ICMPErrTranslated %d, want 1", dp.Nat.ICMPErrTranslated)
	}
	if dp.Nat.SessCreated != sessions {
		t.Errorf("the error opened a session of its own (%d -> %d)", sessions, dp.Nat.SessCreated)
	}
	// Both packets were turned back to an inside host.
	if got := dp.Nat.Hairpin + h.st.hairpin.Load(); got != 2 {
		t.Errorf("hairpinned %d, want 2: the request and the error", got)
	}
}
