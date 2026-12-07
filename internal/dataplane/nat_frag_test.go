package dataplane

// A datagram larger than the path MTU crosses the NAT in pieces, and only the
// first piece has ports. These tests send the pieces one by one and require
// every one of them to leave with the addresses the first one was given.

import (
	"encoding/binary"
	"testing"
)

const fragMF = 0x2000 // More Fragments

// asFragment stamps an eth+IPv4 frame with an IP Identification and a
// flags+offset field, and fixes the header checksum.
func asFragment(p []byte, ipID, fragField uint16) []byte {
	binary.BigEndian.PutUint16(p[EthHeaderLen+4:], ipID)
	setFragOffset(p, fragField)
	return p
}

// laterFragment builds a fragment from the middle (more) or the end of a
// datagram: offset 1480, no L4 header, eight payload bytes of 0xa5 that would
// read as ports 42405 if anything parsed them.
func laterFragment(src, dst uint32, proto uint8, ipID uint16, more bool) []byte {
	p := mkL4(src, dst, proto, 0, 0)
	pl := p[EthHeaderLen+IPv4HeaderLen:]
	for i := range pl {
		pl[i] = 0xa5
	}
	f := uint16(185)
	if more {
		f |= fragMF
	}
	return asFragment(p, ipID, f)
}

// fragOut injects a fragment and returns the addresses it left with. It fails
// the test if the fragment was dropped, its IP checksum is wrong, or a later
// fragment's payload was touched.
func fragOut(t *testing.T, dp *Dataplane, port uint16, pkt []byte, what string) (src, dst uint32) {
	t.Helper()
	later := binary.BigEndian.Uint16(pkt[EthHeaderLen+6:])&0x1fff != 0
	out, _ := natInject(t, dp, port, pkt)
	if out == nil {
		t.Fatalf("%s: dropped: %v", what, dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if !ChecksumValid(ip) {
		t.Errorf("%s: IP checksum invalid", what)
	}
	if later {
		for i, b := range out[EthHeaderLen+IPv4HeaderLen:] {
			if b != 0xa5 {
				t.Errorf("%s: payload byte %d rewritten to %#x: a later fragment has no L4 header", what, i, b)
				break
			}
		}
	}
	return beU32(ip[12:16]), beU32(ip[16:20])
}

// The reported case: a host behind masquerade asks a question whose answer
// does not fit in one packet.
func TestFragInboundReplyFollowsFirstFragment(t *testing.T) {
	dp, h := cgRig(t, 1024)

	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 53))
	if out == nil {
		t.Fatalf("query dropped: %v", dp.Drops)
	}
	ext, _, extPort, _ := tuple(out)

	first, _ := natInject(t, dp, 1, asFragment(mkUDPPol(wanHost, ext, 53, extPort), 0x4242, fragMF))
	if first == nil {
		t.Fatalf("first fragment of the reply dropped: %v", dp.Drops)
	}
	if _, dst, _, dport := tuple(first); dst != lanHost || dport != 5000 {
		t.Fatalf("first fragment delivered to %08x:%d, want %08x:5000", dst, dport, lanHost)
	}
	for _, more := range []bool{true, false} {
		src, dst := fragOut(t, dp, 1, laterFragment(wanHost, ext, protoUDP, 0x4242, more), "later fragment of the reply")
		if dst != lanHost {
			t.Fatalf("later fragment (more=%v) addressed to %08x, want the inside host %08x: "+
				"the host receives the first 1480 bytes and nothing else", more, dst, lanHost)
		}
		if src != wanHost {
			t.Fatalf("later fragment source changed to %08x", src)
		}
	}
	if n := h.Active(); n != 1 {
		t.Fatalf("%d sessions, want 1: fragments must not open sessions", n)
	}
}

// Control: a later fragment is tied to ITS datagram. Another datagram's
// fragment (same hosts, another Identification) with no first fragment on
// record is not sent to the inside host, and opens nothing.
func TestFragLaterFragmentOfAnotherDatagramIsNotTranslated(t *testing.T) {
	dp, h := cgRig(t, 1024)
	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 53))
	ext, _, extPort, _ := tuple(out)
	if f, _ := natInject(t, dp, 1, asFragment(mkUDPPol(wanHost, ext, 53, extPort), 0x4242, fragMF)); f == nil {
		t.Fatalf("first fragment dropped: %v", dp.Drops)
	}

	stray, _ := natInject(t, dp, 1, laterFragment(wanHost, ext, protoUDP, 0x4243, false))
	if stray != nil {
		if _, dst, _, _ := tuple(stray); dst == lanHost {
			t.Fatal("a fragment of a datagram whose first fragment was never seen reached the inside host")
		}
	}
	// And a fragment from another remote with the same Identification.
	other, _ := natInject(t, dp, 1, laterFragment(wanHost+1, ext, protoUDP, 0x4242, false))
	if other != nil {
		if _, dst, _, _ := tuple(other); dst == lanHost {
			t.Fatal("a fragment from another source matched on the Identification alone")
		}
	}
	if n := h.Active(); n != 1 {
		t.Fatalf("%d sessions, want 1", n)
	}
}

// ping -s 3000 through masquerade: the request leaves in fragments, the reply
// returns in fragments, and the whole exchange is one session with one
// external Identifier.
func TestFragICMPEchoIsOneSession(t *testing.T) {
	dp, h := cgRig(t, 1024)

	req, _ := natInject(t, dp, 0, asFragment(mkICMP(lanHost, wanHost, 8, 77, 1), 0x1000, fragMF))
	if req == nil {
		t.Fatalf("first fragment of the echo request dropped: %v", dp.Drops)
	}
	ext := beU32(req[EthHeaderLen+12:])
	extID := binary.BigEndian.Uint16(req[EthHeaderLen+IPv4HeaderLen+4:])
	if ext != natExt {
		t.Fatalf("request source %08x, want %08x", ext, natExt)
	}
	used := h.st.ports.used()[ext].Used

	if src, _ := fragOut(t, dp, 0, laterFragment(lanHost, wanHost, protoICMP, 0x1000, false), "later fragment of the request"); src != natExt {
		t.Fatalf("later fragment of the request left with source %08x, want %08x", src, natExt)
	}
	if n := h.Active(); n != 1 {
		t.Fatalf("%d sessions after the request, want 1: the later fragment opened a session of its own "+
			"(inside port 0) and took an external Identifier", n)
	}
	if got := h.st.ports.used()[ext].Used; got != used {
		t.Fatalf("the later fragment allocated %d external ports", got-used)
	}

	rep, _ := natInject(t, dp, 1, asFragment(mkICMP(wanHost, ext, 0, extID, 1), 0x2000, fragMF))
	if rep == nil {
		t.Fatalf("first fragment of the echo reply dropped: %v", dp.Drops)
	}
	if dst := beU32(rep[EthHeaderLen+16:]); dst != lanHost {
		t.Fatalf("reply delivered to %08x, want %08x", dst, lanHost)
	}
	if id := binary.BigEndian.Uint16(rep[EthHeaderLen+IPv4HeaderLen+4:]); id != 77 {
		t.Fatalf("reply Identifier %d, want the host's 77", id)
	}
	if _, dst := fragOut(t, dp, 1, laterFragment(wanHost, ext, protoICMP, 0x2000, false), "later fragment of the reply"); dst != lanHost {
		t.Fatalf("later fragment of the reply addressed to %08x, want %08x", dst, lanHost)
	}
	if n := h.Active(); n != 1 {
		t.Fatalf("%d sessions at the end, want 1", n)
	}
}

// An ICMP fragment with no first fragment on record gets the source address
// and nothing else, as TCP and UDP fragments do.
func TestFragOrphanICMPFragmentOpensNoSession(t *testing.T) {
	dp, h := cgRig(t, 1024)
	src, dst := fragOut(t, dp, 0, laterFragment(lanHost, wanHost, protoICMP, 0x3000, false), "orphan ICMP fragment")
	if src != natExt || dst != wanHost {
		t.Fatalf("orphan fragment left %08x -> %08x, want %08x -> %08x", src, dst, natExt, wanHost)
	}
	if n := h.Active(); n != 0 {
		t.Fatalf("%d sessions: an ICMP fragment without a header opened one", n)
	}
	if got := h.st.ports.used()[natExt].Used; got != 0 {
		t.Fatalf("%d external ports in use", got)
	}
}

// A port forward is keyed by port, so its later fragments have nothing to
// match on in either direction.
func TestFragPortForwardBothWays(t *testing.T) {
	dp := staticErrRig(t)

	in, _ := natInject(t, dp, 1, asFragment(mkUDPPol(wanHost, isPFExt, 4000, 5353), 0x5151, fragMF))
	if in == nil {
		t.Fatalf("first fragment to the port forward dropped: %v", dp.Drops)
	}
	if _, dst, _, dport := tuple(in); dst != isServer || dport != 53 {
		t.Fatalf("first fragment delivered to %08x:%d, want %08x:53", dst, dport, isServer)
	}
	if _, dst := fragOut(t, dp, 1, laterFragment(wanHost, isPFExt, protoUDP, 0x5151, false), "later fragment to the port forward"); dst != isServer {
		t.Fatalf("later fragment addressed to %08x, want the server %08x", dst, isServer)
	}

	back, _ := natInject(t, dp, 0, asFragment(mkUDPPol(isServer, wanHost, 53, 4000), 0x6161, fragMF))
	if back == nil {
		t.Fatalf("first fragment of the server's reply dropped: %v", dp.Drops)
	}
	if src, _, sport, _ := tuple(back); src != isPFExt || sport != 5353 {
		t.Fatalf("reply leaves as %08x:%d, want %08x:5353", src, sport, isPFExt)
	}
	if src, _ := fragOut(t, dp, 0, laterFragment(isServer, wanHost, protoUDP, 0x6161, false), "later fragment of the server's reply"); src != isPFExt {
		t.Fatalf("later fragment of the reply leaves from %08x, want %08x: "+
			"the client cannot reassemble pieces from two addresses", src, isPFExt)
	}

	// Control: the server's own traffic that never matched the forward keeps
	// its address, fragment or not.
	if src, _ := fragOut(t, dp, 0, laterFragment(isServer, wanHost, protoUDP, 0x7171, false), "unrelated fragment from the server"); src != isServer {
		t.Fatalf("an unrelated fragment from the server was translated to %08x", src)
	}

	// The four translated fragments are counted on the rule.
	for _, r := range dp.nat.rules {
		if r.Name == "dns" && r.Hits != 4 {
			t.Fatalf("rule dns counted %d packets, want 4", r.Hits)
		}
	}
}

// A hairpinned request has both addresses rewritten; its later fragments need
// both as well.
func TestFragHairpinRewritesBothAddresses(t *testing.T) {
	dp, _ := hairpinRig(t)

	first, _ := natInject(t, dp, 0, asFragment(mkTCP(hpClient, hpVIP, 5000, 80), 0x0808, fragMF))
	if first == nil {
		t.Fatalf("first fragment of the hairpinned request dropped: %v", dp.Drops)
	}
	if src, dst, _, _ := tuple(first); src != hpVIP || dst != hpServer {
		t.Fatalf("first fragment left %08x -> %08x, want %08x -> %08x", src, dst, hpVIP, hpServer)
	}
	src, dst := fragOut(t, dp, 0, laterFragment(hpClient, hpVIP, protoTCP, 0x0808, false), "later fragment of the hairpinned request")
	if src != hpVIP || dst != hpServer {
		t.Fatalf("later fragment left %08x -> %08x, want %08x -> %08x", src, dst, hpVIP, hpServer)
	}
}

// A session that steers its replies into the subscriber's table steers the
// later fragments too: the outside table has no route to the inside host.
func TestFragReturnVRFSteering(t *testing.T) {
	const (
		vpcHost = 0xac1f0005
		extA    = 0xc6336405
		fibA    = FibID(1)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(2, [6]byte{0x02, 0, 0, 0, 0, 3})
	dp.BindInterfaceV4Fib(0, fibA)
	dp.AddNeighborStatic(0, vpcHost, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(0, wanHost, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xac1f0000, 24, vpcHost, 0)
	dp.AddRouteV4(0xcb007100, 24, wanHost, 0)
	dp.SetNAT(NATConfig{
		Roles:      map[uint16]uint8{0: natInside, 2: natOutside},
		Masquerade: []NATMasqRule{{Name: "vpc-a", Prefix: 0xac1f0000, Mask: 0xffff0000, ExtAddr: extA}},
	})

	out, _ := natInject(t, dp, 0, mkUDPPol(vpcHost, wanHost, 40000, 53))
	if out == nil {
		t.Fatalf("forward dropped: %v", dp.Drops)
	}
	_, _, extPort, _ := tuple(out)

	first, _ := natInject(t, dp, 2, asFragment(mkUDPPol(wanHost, extA, 53, extPort), 0x9191, fragMF))
	if first == nil {
		t.Fatalf("first fragment of the return dropped: %v", dp.Drops)
	}
	if _, dst := fragOut(t, dp, 2, laterFragment(wanHost, extA, protoUDP, 0x9191, false), "later fragment of the return"); dst != vpcHost {
		t.Fatalf("later fragment addressed to %08x, want %08x", dst, vpcHost)
	}
}
