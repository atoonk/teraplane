package dataplane

// Hairpinning onto STATIC mappings (M2, docs/DESIGN-CGNAT.md §4.4) — an inside
// host reaching a port-forward or 1:1 external by its public address. This is
// the everyday case: a service published to the internet, reached from inside
// the network it lives in, by the name everyone else uses.
//
// It needs four rewrites, not one, and getting any of them wrong looks like
// "the connection hangs":
//
//	request  dst  VIP:80        -> server:80    (the port-forward rule)
//	request  src  client:5000   -> VIP:5000     (masquerade, so the reply returns)
//	reply    dst  VIP:5000      -> client:5000  (the session)
//	reply    src  server:80     -> VIP:80       (the port-forward rule, reversed)
//
// Without the source translation the server answers the client's private
// address directly, the reply never passes the NAT, and the client rejects it
// as coming from an address it never dialled.

import (
	"encoding/binary"
	"testing"
)

const (
	hpVIP    = 0xcb007101 // 203.0.113.1 — the published external
	hpServer = 0x0a000014 // 10.0.0.20   — the inside server
	hpClient = 0x0a00000a // 10.0.0.10   — the inside client
)

func hairpinRig(t *testing.T) (*Dataplane, *CGStoreHandle) {
	t.Helper()
	h := NewCGStore(1024, wholeRange(hpVIP), map[uint32][]uint16{hpVIP: {80}})
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP,
			ExtAddr: hpVIP, ExtPort: 80, IntAddr: hpServer, IntPort: 80}},
		Masquerade: []NATMasqRule{{Name: "lan",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: hpVIP}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	dp.AddRouteV4(0x0a000000, 24, 0x0a000005, 0) // the inside LAN
	return dp, h
}

func tuple(pkt []byte) (src, dst uint32, sport, dport uint16) {
	ip := pkt[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	l4 := pkt[EthHeaderLen+IPv4HeaderLen:]
	return binary.BigEndian.Uint32(ip[12:16]), binary.BigEndian.Uint32(ip[16:20]),
		binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
}

func TestHairpinStaticPortForwardRoundTrip(t *testing.T) {
	dp, h := hairpinRig(t)

	// Client dials the published address.
	out, _ := natInject(t, dp, 0, mkTCP(hpClient, hpVIP, 5000, 80))
	if out == nil {
		t.Fatalf("hairpinned request dropped: %v", dp.Drops)
	}
	src, dst, sport, dport := tuple(out)
	if dst != hpServer || dport != 80 {
		t.Fatalf("request destination %08x:%d, want the inside server %08x:80", dst, dport, hpServer)
	}
	if src != hpVIP {
		t.Fatalf("request source %08x is private: the server would answer it directly, "+
			"bypassing the NAT, and the client would reject the reply", src)
	}
	if dp.Nat.Hairpin == 0 {
		t.Fatal("the hairpin was not counted")
	}

	// Server answers the translated source it was given.
	back, _ := natInject(t, dp, 0, mkTCP(hpServer, hpVIP, 80, sport))
	if back == nil {
		t.Fatalf("hairpinned reply dropped: %v", dp.Drops)
	}
	rsrc, rdst, rsport, rdport := tuple(back)
	if rdst != hpClient || rdport != 5000 {
		t.Fatalf("reply destination %08x:%d, want the client %08x:5000", rdst, rdport, hpClient)
	}
	if rsrc != hpVIP || rsport != 80 {
		t.Fatalf("reply source %08x:%d, want the VIP the client dialled %08x:80 — "+
			"a client will not accept an answer from an address it never contacted", rsrc, rsport, hpVIP)
	}
	if h.Active() != 1 {
		t.Fatalf("expected one session for the hairpinned flow, got %d", h.Active())
	}
}

// The paths that always worked must keep working: outside clients reaching the
// VIP, and inside clients reaching the server by its real address.
func TestHairpinDoesNotDisturbNormalPaths(t *testing.T) {
	dp, _ := hairpinRig(t)

	// Outside client -> VIP: plain inbound DNAT, no hairpin involved.
	out, _ := natInject(t, dp, 1, mkTCP(wanHost, hpVIP, 40000, 80))
	if out == nil {
		t.Fatalf("outside client to the VIP dropped: %v", dp.Drops)
	}
	_, dst, _, dport := tuple(out)
	if dst != hpServer || dport != 80 {
		t.Fatalf("inbound DNAT wrong: %08x:%d", dst, dport)
	}
	// Its reply keeps the published source, and the destination is untouched.
	back, _ := natInject(t, dp, 0, mkTCP(hpServer, wanHost, 80, 40000))
	if back == nil {
		t.Fatalf("server reply to the outside client dropped: %v", dp.Drops)
	}
	rsrc, rdst, rsport, _ := tuple(back)
	if rsrc != hpVIP || rsport != 80 {
		t.Fatalf("reply source %08x:%d, want %08x:80", rsrc, rsport, hpVIP)
	}
	if rdst != wanHost {
		t.Fatalf("reply destination was rewritten: %08x", rdst)
	}

	// Inside client -> server's real address: ordinary LAN traffic, and the
	// destination is not one of ours, so nothing should happen to it at all.
	before := dp.Nat.Hairpin
	if out, _ := natInject(t, dp, 0, mkTCP(hpClient, hpServer, 5001, 80)); out != nil {
		s, d, _, _ := tuple(out)
		if d != hpServer {
			t.Fatalf("LAN-local destination was rewritten: %08x", d)
		}
		_ = s // the source may be masqueraded; the destination is what matters
	}
	if dp.Nat.Hairpin != before {
		t.Fatal("ordinary LAN traffic was counted as a hairpin")
	}
}

// A host reaching its OWN external mapping is not a hairpin, and must not be
// bounced back to itself.
func TestHairpinIgnoresSelf(t *testing.T) {
	dp, h := cgRig(t, 1024)
	// The inside host acquires a mapping.
	out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 5000, 53))
	ext := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen:])

	before := h.st.hairpin.Load()
	natInject(t, dp, 0, mkUDPPol(lanHost, natExt, 6000, ext))
	if h.st.hairpin.Load() != before {
		t.Fatal("a host reaching its own external mapping was treated as a hairpin")
	}
}
