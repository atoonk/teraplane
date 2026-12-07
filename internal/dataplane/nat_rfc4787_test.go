package dataplane

// RFC 4787 behavior, demonstrated on the wire (M2, docs/DESIGN-CGNAT.md §4.2).
//
// These are the externally observable properties an operator or an application
// can actually check — the same things a STUN client discovers about a NAT it
// is behind — so each test is named for the requirement it demonstrates rather
// than for the function it calls.

import (
	"encoding/binary"
	"testing"
)

// extPortOf drives one packet through and returns the external port it was
// translated to.
func extPortOf(t *testing.T, dp *Dataplane, pkt []byte) uint16 {
	t.Helper()
	out, _ := natInject(t, dp, 0, pkt)
	if out == nil {
		t.Fatalf("outbound packet dropped: %v", dp.Drops)
	}
	return binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])
}

// RFC 4787 REQ-1: endpoint-independent mapping. One inside socket keeps ONE
// external port however many different remotes it talks to. This is the
// property every STUN-based application depends on: the address a client
// learns from one server is the address a third party can use to reach it.
func TestRFC4787_EndpointIndependentMapping(t *testing.T) {
	dp, h := cgRig(t, 1024)
	const remoteA, remoteB, remoteC = wanHost, 0xcb007120, 0xcb007130

	pA := extPortOf(t, dp, mkUDPPol(lanHost, remoteA, 5000, 53))
	pB := extPortOf(t, dp, mkUDPPol(lanHost, remoteB, 5000, 123))
	pC := extPortOf(t, dp, mkUDPPol(lanHost, remoteC, 5000, 443))

	if pA != pB || pB != pC {
		t.Fatalf("one inside socket got three external ports (%d, %d, %d): this is a symmetric NAT, "+
			"and every STUN-based application behind it is broken", pA, pB, pC)
	}
	// Three conversations, one mapping, one port.
	if h.Active() != 3 {
		t.Fatalf("expected 3 sessions, got %d", h.Active())
	}
	if n := h.st.mappings.live(); n != 1 {
		t.Fatalf("expected 1 mapping for 1 inside socket, got %d", n)
	}
	if used := h.st.ports.used()[natExt].Used; used != 1 {
		t.Fatalf("three conversations from one socket consumed %d ports, want 1", used)
	}
}

// A different inside socket gets a different mapping — otherwise return
// traffic would be ambiguous.
func TestRFC4787_DistinctSocketsDistinctMappings(t *testing.T) {
	dp, h := cgRig(t, 1024)
	p1 := extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 5000, 53))
	p2 := extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 5001, 53))    // same host, other port
	p3 := extPortOf(t, dp, mkUDPPol(0x0a000006, wanHost, 5000, 53)) // other host, same port
	if p1 == p2 || p1 == p3 || p2 == p3 {
		t.Fatalf("distinct inside sockets shared an external port: %d %d %d", p1, p2, p3)
	}
	if n := h.st.mappings.live(); n != 3 {
		t.Fatalf("expected 3 mappings, got %d", n)
	}
}

// RFC 4787 REQ-8: endpoint-independent filtering. Once an inside socket has a
// mapping, a packet from a remote it has NEVER contacted is delivered to it.
func TestRFC4787_EndpointIndependentFiltering(t *testing.T) {
	dp, h := cgRig(t, 1024)
	const knownRemote, strangerA = wanHost, uint32(0xcb007140)

	ext := extPortOf(t, dp, mkUDPPol(lanHost, knownRemote, 5000, 53))

	// A remote the inside host has never spoken to, addressing the mapping.
	back, _ := natInject(t, dp, 1, mkUDPPol(strangerA, natExt, 9999, ext))
	if back == nil {
		t.Fatal("EIF: a packet from an unknown remote to a live mapping was dropped")
	}
	ip := back[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if dst := binary.BigEndian.Uint32(ip[16:20]); dst != lanHost {
		t.Fatalf("EIF packet not delivered to the mapping's inside host: %08x", dst)
	}
	if dport := binary.BigEndian.Uint16(back[EthHeaderLen+IPv4HeaderLen+2:]); dport != 5000 {
		t.Fatalf("EIF packet not delivered to the mapping's inside port: %d", dport)
	}
	if h.st.eifAccept.Load() != 1 {
		t.Fatalf("EIF acceptance not counted: %d", h.st.eifAccept.Load())
	}

	// An unsolicited packet to a port with NO mapping is still refused: EIF
	// opens the mapping, not the address.
	before := dp.Nat.DNAT
	natInject(t, dp, 1, mkUDPPol(strangerA, natExt, 9999, ext+1000))
	if dp.Nat.DNAT != before {
		t.Fatal("a packet to an unmapped external port was translated")
	}
}

// With address-dependent filtering the same packet is refused: the operator
// asked for the stricter behavior and gets it.
func TestRFC4787_AddressDependentFilteringRefuses(t *testing.T) {
	dp, h := cgRig(t, 1024)
	h.st.SetFiltering(false)
	ext := extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 5000, 53))

	before := dp.Nat.DNAT
	natInject(t, dp, 1, mkUDPPol(0xcb007140, natExt, 9999, ext))
	if dp.Nat.DNAT != before {
		t.Fatal("address-dependent filtering accepted a packet from an unknown remote")
	}
	// ... while the remote it IS talking to still gets through.
	if back, _ := natInject(t, dp, 1, mkUDPPol(wanHost, natExt, 53, ext)); back == nil {
		t.Fatal("address-dependent filtering dropped the established conversation")
	}
}

// RFC 4787 REQ-9 / REQ-12: hairpinning. An inside host addressing another
// inside host's public mapping is delivered, and the target sees the sender's
// EXTERNAL address — not its private one, which it could not reply to.
func TestRFC4787_Hairpinning(t *testing.T) {
	dp, h := cgRig(t, 1024)
	const hostA, hostB = lanHost, uint32(0x0a000006)

	// B opens a socket, acquiring a public mapping.
	extB := extPortOf(t, dp, mkUDPPol(hostB, wanHost, 6000, 53))

	// A sends to B's PUBLIC address:port.
	out, _ := natInject(t, dp, 0, mkUDPPol(hostA, natExt, 7000, extB))
	if out == nil {
		t.Fatalf("hairpinned packet dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if dst := binary.BigEndian.Uint32(ip[16:20]); dst != hostB {
		t.Fatalf("hairpin destination not translated to the inside host: %08x want %08x", dst, hostB)
	}
	if dport := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+2:]); dport != 6000 {
		t.Fatalf("hairpin destination port wrong: %d want 6000", dport)
	}
	// REQ-12: the source B sees must be A's EXTERNAL address.
	if src := binary.BigEndian.Uint32(ip[12:16]); src != natExt {
		t.Fatalf("hairpinned source is %08x, not the sender's external address %08x: "+
			"B would reply to a private address and the reply would never come back", src, natExt)
	}
	if h.st.hairpin.Load() == 0 {
		t.Fatal("hairpin not counted")
	}
}

// Port preservation (RFC 4787 REQ-4 discussion): a flow keeps its own source
// port when that port is free, which keeps protocols that assume it working.
func TestRFC4787_PortPreservation(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	if p := extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 40000, 53)); p != 40000 {
		t.Fatalf("source port not preserved: 40000 -> %d", p)
	}
	// A collision must still be resolved rather than duplicated.
	if p := extPortOf(t, dp, mkUDPPol(0x0a000006, wanHost, 40000, 53)); p == 40000 {
		t.Fatal("two inside sockets were given the same external port")
	}
}

// Paired pooling (RFC 4787 REQ-2): all of one subscriber's traffic leaves from
// one external address, so a remote sees one identity per subscriber.
func TestRFC4787_PairedPooling(t *testing.T) {
	h := NewCGStore(4096, wholeRange(natExt, natExt+1, natExt+2, natExt+3), nil)
	for host := uint32(0); host < 32; host++ {
		in := lanHost | host<<8
		var addr uint32
		for port := uint16(0); port < 8; port++ {
			se, _ := h.st.create(mkReq(protoUDP, in, 5000+port, wanHost, 53, 0))
			if se == nil {
				t.Fatal("create failed")
			}
			if addr == 0 {
				addr = se.extAddr
			} else if se.extAddr != addr {
				t.Fatalf("subscriber %08x was split across external addresses %08x and %08x",
					in, addr, se.extAddr)
			}
		}
	}
}

// The mapping — and its port — is released only when the LAST conversation on
// it ends. This is the refcount that makes REQ-6 (outbound traffic refreshes
// the mapping) fall out of session lifetime.
func TestRFC4787_MappingOutlivesIndividualSessions(t *testing.T) {
	dp, h := cgRig(t, 1024)
	st := h.st
	st.SetTimeouts(NATTimeoutSet{UDP: 30})

	extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 5000, 53))
	extPortOf(t, dp, mkUDPPol(lanHost, 0xcb007120, 5000, 123))
	if st.mappings.live() != 1 || h.Active() != 2 {
		t.Fatalf("setup: %d mappings, %d sessions", st.mappings.live(), h.Active())
	}

	// Let one conversation age out; the mapping and port must survive.
	var keep *cgSession
	st.eachSession(func(_ uint32, se *cgSession) bool {
		if se.remAddr == 0xcb007120 {
			keep = se
		}
		return true
	})
	if keep == nil {
		t.Fatal("could not find the session to keep alive")
	}
	keep.touch(100, 64)
	sweepAll(st, 100)
	if h.Active() != 1 {
		t.Fatalf("expected 1 session to survive, got %d", h.Active())
	}
	if st.mappings.live() != 1 {
		t.Fatal("the mapping was released while a conversation was still using it")
	}
	if used := st.ports.used()[natExt].Used; used != 1 {
		t.Fatalf("port released early: %d in use", used)
	}

	// Now let the last one go: mapping and port both come back.
	sweepAll(st, 1000)
	if h.Active() != 0 {
		t.Fatalf("%d sessions left", h.Active())
	}
	if st.mappings.live() != 0 {
		t.Fatalf("%d mappings leaked after the last session ended", st.mappings.live())
	}
	if used := st.ports.used()[natExt].Used; used != 0 {
		t.Fatalf("%d ports leaked", used)
	}
}

// The efficiency claim behind EIM, stated as a test: port consumption tracks
// inside SOCKETS, not conversations. This is what lets one public address
// serve far more subscribers than a symmetric NAT can.
func TestRFC4787_PortsScaleWithSocketsNotConversations(t *testing.T) {
	h := NewCGStore(65536, wholeRange(natExt), nil)
	const sockets, remotesPerSocket = 100, 50
	for s := 0; s < sockets; s++ {
		for r := 0; r < remotesPerSocket; r++ {
			se, _ := h.st.create(mkReq(protoUDP, lanHost, uint16(5000+s), wanHost|uint32(r), 53, 0))
			if se == nil {
				t.Fatalf("create failed at socket %d remote %d", s, r)
			}
		}
	}
	if got := h.Active(); got != sockets*remotesPerSocket {
		t.Fatalf("expected %d sessions, got %d", sockets*remotesPerSocket, got)
	}
	used := h.st.ports.used()[natExt].Used
	if used != sockets {
		t.Fatalf("%d conversations from %d sockets consumed %d ports, want %d "+
			"(a symmetric NAT would have used %d)",
			sockets*remotesPerSocket, sockets, used, sockets, sockets*remotesPerSocket)
	}
}
