package dataplane

// Traffic between two inside networks, next to NAT rules.
//
// NAT runs before routing, so a masqueraded host that dials another inside
// host at its real address is masqueraded on the way, and the answer comes
// back addressed to the external address. That answer looks exactly like the
// answer to a hairpinned request (one sent to a published address and turned
// back in), and it used to be treated as one: its source was translated too,
// to the port forward's address, the 1:1 external, or the replier's own
// mapping. The client had dialled none of those and dropped it.
//
// The session now records which of the two the request was.

import (
	"testing"
)

const (
	idMasq   = 0xcb007101 // 203.0.113.1: the masquerade external, and the port forwards' address
	idAlias  = 0xc6336407 // 198.51.100.7: the 1:1 external
	idClient = 0x0a00000a // 10.0.0.10: masqueraded
	idPeer   = 0x0a00000b // 10.0.0.11: masqueraded
	idServer = 0x0a000014 // 10.0.0.20: behind tcp 80 and udp 5353 -> 53, masqueraded
	idOne    = 0xac100005 // 172.16.0.5: the 1:1 host, not masqueraded
)

func insideRig(t *testing.T) (*Dataplane, *CGStoreHandle) {
	t.Helper()
	h := NewCGStore(1024, wholeRange(idMasq), map[uint32][]uint16{idMasq: {80, 5353}})
	cfg := NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "one", Internal: idOne, External: idAlias}},
		PortForward: []NATPortForwardRule{
			{Name: "web", Proto: protoTCP, ExtAddr: idMasq, ExtPort: 80, IntAddr: idServer, IntPort: 80},
			{Name: "dns", Proto: protoUDP, ExtAddr: idMasq, ExtPort: 5353, IntAddr: idServer, IntPort: 53},
		},
		Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: idMasq}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	dp.AddRouteV4(0xac100000, 24, 0x0a000005, 0) // the 1:1 host's network, inside
	return dp, h
}

// insideTurn sends one packet in on the inside interface and returns what left.
func insideTurn(t *testing.T, dp *Dataplane, pkt []byte, what string) (src, dst uint32, sport, dport uint16) {
	t.Helper()
	out, _ := natInject(t, dp, 0, pkt)
	if out == nil {
		t.Fatalf("%s: dropped: %v", what, dp.Drops)
	}
	return tuple(out)
}

func wantTuple(t *testing.T, what string, src, dst uint32, sport, dport uint16, wsrc, wdst uint32, wsport, wdport uint16) {
	t.Helper()
	if src != wsrc || sport != wsport || dst != wdst || dport != wdport {
		t.Fatalf("%s: %08x:%d -> %08x:%d, want %08x:%d -> %08x:%d", what, src, sport, dst, dport, wsrc, wsport, wdst, wdport)
	}
}

// A client that dials a port-forwarded server at its inside address gets the
// answer from that address. One that dials the published address still gets it
// from the published address.
func TestInsideDirectToPortForwardedServer(t *testing.T) {
	dp, _ := insideRig(t)

	src, dst, p, dport := insideTurn(t, dp, mkTCP(idClient, idServer, 5000, 80), "direct request")
	if src != idMasq || dst != idServer || dport != 80 {
		t.Fatalf("direct request left as %08x -> %08x:%d, want %08x -> %08x:80", src, dst, dport, idMasq, idServer)
	}
	src, dst, sport, dport := insideTurn(t, dp, mkTCP(idServer, idMasq, 80, p), "answer to the direct request")
	wantTuple(t, "answer to the direct request", src, dst, sport, dport, idServer, idClient, 80, 5000)

	// Control: the hairpin, from another socket of the same client.
	_, dst, p, dport = insideTurn(t, dp, mkTCP(idClient, idMasq, 5001, 80), "hairpinned request")
	if dst != idServer || dport != 80 {
		t.Fatalf("hairpinned request sent to %08x:%d, want %08x:80", dst, dport, idServer)
	}
	src, dst, sport, dport = insideTurn(t, dp, mkTCP(idServer, idMasq, 80, p), "answer to the hairpinned request")
	wantTuple(t, "answer to the hairpinned request", src, dst, sport, dport, idMasq, idClient, 80, 5001)

	// A second answer on it goes the same way.
	src, dst, sport, dport = insideTurn(t, dp, mkTCP(idServer, idMasq, 80, p), "second answer on the hairpinned flow")
	wantTuple(t, "second answer on the hairpinned flow", src, dst, sport, dport, idMasq, idClient, 80, 5001)
}

func TestInsideDirectToPortForwardedServerUDP(t *testing.T) {
	dp, _ := insideRig(t)
	_, _, p, _ := insideTurn(t, dp, mkUDPPol(idClient, idServer, 5000, 53), "direct request")
	src, dst, sport, dport := insideTurn(t, dp, mkUDPPol(idServer, idMasq, 53, p), "answer")
	wantTuple(t, "answer to the direct request", src, dst, sport, dport, idServer, idClient, 53, 5000)

	_, dst, p, dport = insideTurn(t, dp, mkUDPPol(idClient, idMasq, 5001, 5353), "hairpinned request")
	if dst != idServer || dport != 53 {
		t.Fatalf("hairpinned request sent to %08x:%d, want %08x:53", dst, dport, idServer)
	}
	src, dst, sport, dport = insideTurn(t, dp, mkUDPPol(idServer, idMasq, 53, p), "answer")
	wantTuple(t, "answer to the hairpinned request", src, dst, sport, dport, idMasq, idClient, 5353, 5001)
}

// The same for a host behind a 1:1 rule: dialled at its inside address it
// answers from its inside address.
func TestInsideDirectTo1to1Host(t *testing.T) {
	dp, _ := insideRig(t)
	src, _, p, _ := insideTurn(t, dp, mkUDPPol(idClient, idOne, 5000, 7000), "direct request")
	if src != idMasq {
		t.Fatalf("direct request left from %08x, want the masquerade address", src)
	}
	src, dst, sport, dport := insideTurn(t, dp, mkUDPPol(idOne, idMasq, 7000, p), "answer")
	wantTuple(t, "answer to the direct request", src, dst, sport, dport, idOne, idClient, 7000, 5000)

	// Control: the 1:1 external, hairpinned.
	_, dst, p, _ = insideTurn(t, dp, mkUDPPol(idClient, idAlias, 5001, 7000), "hairpinned request")
	if dst != idOne {
		t.Fatalf("hairpinned request sent to %08x, want %08x", dst, idOne)
	}
	src, dst, sport, dport = insideTurn(t, dp, mkUDPPol(idOne, idMasq, 7000, p), "answer")
	wantTuple(t, "answer to the hairpinned request", src, dst, sport, dport, idAlias, idClient, 7000, 5001)

	// Control: the 1:1 host's own traffic to the outside still leaves as the external.
	src, _, _, _ = insideTurn(t, dp, mkUDPPol(idOne, wanHost, 7000, 53), "1:1 host outbound")
	if src != idAlias {
		t.Fatalf("1:1 host left as %08x, want %08x", src, idAlias)
	}
}

// Two masqueraded hosts talking to each other at their real addresses. The
// answer used to be masqueraded as a new flow of the replier's.
func TestInsideDirectBetweenMasqueradedHosts(t *testing.T) {
	dp, h := insideRig(t)
	_, _, p, _ := insideTurn(t, dp, mkUDPPol(idClient, idPeer, 5000, 7000), "request")
	src, dst, sport, dport := insideTurn(t, dp, mkUDPPol(idPeer, idMasq, 7000, p), "answer")
	wantTuple(t, "answer", src, dst, sport, dport, idPeer, idClient, 7000, 5000)
	if n := h.Active(); n != 1 {
		t.Fatalf("%d sessions for one conversation, want 1 (the answer opened its own)", n)
	}

	// ICMP echo between them.
	out, _ := natInject(t, dp, 0, mkICMPEchoReq(idClient, idPeer, 0x77, 1))
	if out == nil {
		t.Fatalf("echo request dropped: %v", dp.Drops)
	}
	extID := beU32(out[EthHeaderLen+IPv4HeaderLen+4:]) >> 16
	back, _ := natInject(t, dp, 0, mkICMPEchoRep(idPeer, idMasq, uint16(extID), 1))
	if back == nil {
		t.Fatalf("echo reply dropped: %v", dp.Drops)
	}
	ip := back[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if s, d := beU32(ip[12:16]), beU32(ip[16:20]); s != idPeer || d != idClient {
		t.Fatalf("echo reply %08x -> %08x, want %08x -> %08x", s, d, idPeer, idClient)
	}
	if id := beU32(back[EthHeaderLen+IPv4HeaderLen+4:]) >> 16; id != 0x77 {
		t.Fatalf("echo reply Identifier %#x, want 0x77", id)
	}
}

// An error about a flow that was sent straight to an inside address comes back
// from that address and quotes it.
func TestInsideDirectICMPError(t *testing.T) {
	dp, _ := insideRig(t)
	_, _, p, _ := insideTurn(t, dp, mkUDPPol(idClient, idOne, 5000, 7001), "request to a closed port")
	out, _ := natInject(t, dp, 0, mkICMPError(idOne, idMasq, 3, 3, idMasq, idOne, p, 7001))
	if out == nil {
		t.Fatalf("port unreachable dropped: %v", dp.Drops)
	}
	checkICMPError(t, out, idOne, idClient, idClient, idOne, 5000, 7001)

	// Control: the error about a hairpinned flow names the published address.
	_, _, p, _ = insideTurn(t, dp, mkUDPPol(idClient, idAlias, 5001, 7001), "hairpinned request to a closed port")
	out, _ = natInject(t, dp, 0, mkICMPError(idOne, idMasq, 3, 3, idMasq, idOne, p, 7001))
	if out == nil {
		t.Fatalf("port unreachable about the hairpinned flow dropped: %v", dp.Drops)
	}
	checkICMPError(t, out, idAlias, idClient, idClient, idAlias, 5001, 7001)
}

// One host reaching another through its dynamic mapping, both ways, twice. The
// answer opens a session of the replier's own, and from then on that session
// is the one that restores the next request: it has to be known as part of the
// hairpin too, or the second request arrives from a private address.
func TestHairpinDynamicRoundTripTwice(t *testing.T) {
	dp, _ := insideRig(t)
	ext := extPortOf(t, dp, mkUDPPol(idPeer, wanHost, 6000, 53))

	var pa uint16
	for round := 1; round <= 2; round++ {
		src, dst, sport, dport := insideTurn(t, dp, mkUDPPol(idClient, idMasq, 7000, ext), "request")
		if round == 1 {
			pa = sport
		}
		if src != idMasq || sport != pa || dst != idPeer || dport != 6000 {
			t.Fatalf("round %d request: %08x:%d -> %08x:%d, want %08x:%d -> %08x:6000", round, src, sport, dst, dport, idMasq, pa, idPeer)
		}
		src, dst, sport, dport = insideTurn(t, dp, mkUDPPol(idPeer, idMasq, 6000, pa), "answer")
		if src != idMasq || sport != ext || dst != idClient || dport != 7000 {
			t.Fatalf("round %d answer: %08x:%d -> %08x:%d, want %08x:%d -> %08x:7000", round, src, sport, dst, dport, idMasq, ext, idClient)
		}
	}
}

// One socket that dials a server both ways is one conversation to the server.
// The answer follows the request that came last.
func TestInsideSameSocketDialsBothWays(t *testing.T) {
	dp, _ := insideRig(t)
	direct := func(step string) {
		t.Helper()
		_, _, p, _ := insideTurn(t, dp, mkTCP(idClient, idServer, 5000, 80), step+": direct request")
		src, dst, sport, dport := insideTurn(t, dp, mkTCP(idServer, idMasq, 80, p), step+": answer")
		wantTuple(t, step+": answer to the direct request", src, dst, sport, dport, idServer, idClient, 80, 5000)
	}
	hairpin := func(step string) {
		t.Helper()
		_, _, p, _ := insideTurn(t, dp, mkTCP(idClient, idMasq, 5000, 80), step+": hairpinned request")
		src, dst, sport, dport := insideTurn(t, dp, mkTCP(idServer, idMasq, 80, p), step+": answer")
		wantTuple(t, step+": answer to the hairpinned request", src, dst, sport, dport, idMasq, idClient, 80, 5000)
	}
	direct("1")
	hairpin("2")
	direct("3")
	hairpin("4")
}

// The masquerade address is usually the outside interface's own address. A
// packet to it is then the router's, except when it names a port that another
// inside host's mapping holds: that is a hairpin, and it used to be handed to
// the router and dropped there.
func TestHairpinDynamicOnTheRoutersOwnAddress(t *testing.T) {
	for _, tc := range []struct {
		name string
		mk   func(src, dst uint32, sport, dport uint16) []byte
	}{{"udp", mkUDPPol}, {"tcp", mkTCP}} {
		t.Run(tc.name, func(t *testing.T) {
			dp, h := insideRig(t)
			dp.SetInterfaceAddr(1, idMasq)
			ext := extPortOf(t, dp, tc.mk(idPeer, wanHost, 6000, 53))

			var pa uint16
			for round := 1; round <= 2; round++ {
				src, dst, sport, dport := insideTurn(t, dp, tc.mk(idClient, idMasq, 7000, ext), "request")
				if round == 1 {
					pa = sport
				}
				wantTuple(t, "request", src, dst, sport, dport, idMasq, idPeer, pa, 6000)
				src, dst, sport, dport = insideTurn(t, dp, tc.mk(idPeer, idMasq, 6000, pa), "answer")
				wantTuple(t, "answer", src, dst, sport, dport, idMasq, idClient, ext, 7000)
			}

			// Everything else addressed to the router stays the router's, and
			// opens no session.
			local := func(what string, pkt []byte) {
				t.Helper()
				before, sessions := dp.Drops[ErrLocal], h.Active()
				if out, _ := natInject(t, dp, 0, pkt); out != nil {
					s, d, sp, dpt := tuple(out)
					t.Fatalf("%s: forwarded as %08x:%d -> %08x:%d, want it delivered to the router", what, s, sp, d, dpt)
				}
				if dp.Drops[ErrLocal] != before+1 {
					t.Fatalf("%s: not delivered locally: %v", what, dp.Drops)
				}
				if n := h.Active(); n != sessions {
					t.Fatalf("%s: opened %d session(s)", what, n-sessions)
				}
			}
			local("a port no mapping holds", tc.mk(idClient, idMasq, 7000, ext+1))
			local("the mapping's owner dialling its own external port", tc.mk(idPeer, idMasq, 6001, ext))
			// An echo request is answered by the router, under the Identifier it came with.
			out, _ := natInject(t, dp, 0, mkICMPEchoReq(idClient, idMasq, 0x55, 1))
			if out == nil {
				t.Fatalf("echo request to the router's address: no reply: %v", dp.Drops)
			}
			ip := out[EthHeaderLen:]
			if s, d, typ, id := beU32(ip[12:16]), beU32(ip[16:20]), ip[IPv4HeaderLen], beU32(ip[IPv4HeaderLen+4:])>>16; s != idMasq || d != idClient || typ != 0 || id != 0x55 {
				t.Fatalf("echo to the router's address: got %08x -> %08x type %d id %#x, want the router's own reply", s, d, typ, id)
			}
			local("a host with no masquerade rule", tc.mk(idOne, idMasq, 7000, ext))
			// A protocol without ports: the peer's GRE session gives it a mapping
			// on the address alone, and GRE to the router's address is still the
			// router's (it may terminate tunnels there).
			if out, _ := natInject(t, dp, 0, mkGRE(idPeer, wanHost)); out == nil {
				t.Fatalf("the peer's outbound GRE dropped: %v", dp.Drops)
			}
			local("GRE, while another host has a GRE mapping", mkGRE(idClient, idMasq))
		})
	}
}
