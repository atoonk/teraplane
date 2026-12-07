package dataplane

import (
	"encoding/binary"
	"testing"
)

const (
	hsAlias  = 0xc6124d07 // 198.18.77.7: the server's 1:1 external
	hsMasq   = 0xc6129a01 // 198.18.154.1: what everything else leaves as
	hsServer = 0x0a000014 // 10.0.0.20
	hsClient = 0x0a00000a // 10.0.0.10
)

func hairpinStaticRig(t *testing.T) *Dataplane {
	t.Helper()
	h := NewCGStore(1024, wholeRange(hsMasq), nil)
	cfg := NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "srv", Internal: hsServer, External: hsAlias}},
		Masquerade: []NATMasqRule{{Name: "lan",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: hsMasq}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	dp.AddRouteV4(0x0a000000, 24, 0x0a000005, 0)
	return dp
}

// An inside host reaching another inside host by its 1:1 static external. The
// branch that reflects a 1:1 mapping hung off the `else` of "this packet has
// ports", so TCP and UDP (the only traffic anyone hairpins) never reached it:
// the SYN kept the external as its destination and went nowhere.
func TestHairpinStatic1to1TCPRoundTrip(t *testing.T) {
	dp := hairpinStaticRig(t)

	out, _ := natInject(t, dp, 0, mkTCP(hsClient, hsAlias, 5000, 5305))
	if out == nil {
		t.Fatalf("hairpinned request dropped: %v", dp.Drops)
	}
	src, dst, sport, dport := tuple(out)
	if dst != hsServer || dport != 5305 {
		t.Fatalf("request destination %08x:%d, want the inside server %08x:5305", dst, dport, hsServer)
	}
	if src != hsMasq {
		t.Fatalf("request source %08x: want the masquerade address %08x, so the server answers through the NAT", src, hsMasq)
	}
	if dp.Nat.Hairpin == 0 {
		t.Fatal("the hairpin was not counted")
	}

	back, _ := natInject(t, dp, 0, mkTCP(hsServer, hsMasq, 5305, sport))
	if back == nil {
		t.Fatalf("hairpinned reply dropped: %v", dp.Drops)
	}
	rsrc, rdst, rsport, rdport := tuple(back)
	if rdst != hsClient || rdport != 5000 {
		t.Fatalf("reply destination %08x:%d, want the client %08x:5000", rdst, rdport, hsClient)
	}
	if rsrc != hsAlias || rsport != 5305 {
		t.Fatalf("reply source %08x:%d, want the external the client dialled %08x:5305", rsrc, rsport, hsAlias)
	}
}

// The same round trip for ICMP echo, which did reach the 1:1 branch.
func TestHairpinStatic1to1ICMPRoundTrip(t *testing.T) {
	dp := hairpinStaticRig(t)
	out, _ := natInject(t, dp, 0, mkICMP(hsClient, hsAlias, 8, 77, 1))
	if out == nil {
		t.Fatalf("hairpinned echo dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen:]
	if s, d := binary.BigEndian.Uint32(ip[12:16]), binary.BigEndian.Uint32(ip[16:20]); s != hsMasq || d != hsServer {
		t.Fatalf("echo %08x -> %08x, want %08x -> %08x", s, d, hsMasq, hsServer)
	}
	id := binary.BigEndian.Uint16(ip[IPv4HeaderLen+4:])
	back, _ := natInject(t, dp, 0, mkICMP(hsServer, hsMasq, 0, id, 1))
	if back == nil {
		t.Fatalf("hairpinned echo reply dropped: %v", dp.Drops)
	}
	ip = back[EthHeaderLen:]
	if s, d := binary.BigEndian.Uint32(ip[12:16]), binary.BigEndian.Uint32(ip[16:20]); s != hsAlias || d != hsClient {
		t.Fatalf("echo reply %08x -> %08x, want %08x -> %08x", s, d, hsAlias, hsClient)
	}
	if got := binary.BigEndian.Uint16(ip[IPv4HeaderLen+4:]); got != 77 {
		t.Fatalf("echo reply id %d, want the client's 77", got)
	}
}

// The server's own traffic to its own external is not a hairpin.
func TestHairpinStatic1to1IgnoresSelf(t *testing.T) {
	dp := hairpinStaticRig(t)
	before := dp.Nat.Hairpin
	natInject(t, dp, 0, mkTCP(hsServer, hsAlias, 5000, 5305))
	if dp.Nat.Hairpin != before {
		t.Fatal("a host reaching its own 1:1 external was reflected back to itself")
	}
}

// Two published servers reaching each other by their public addresses: both
// ends are 1:1 rules, so all four rewrites are stateless. This was refused
// outright (any source with a 1:1 rule of its own was treated as "self").
func TestHairpinStatic1to1BetweenTwoStaticHosts(t *testing.T) {
	const srv2, alias2 = 0x0a000015, 0xc6124d08
	h := NewCGStore(1024, wholeRange(hsMasq), nil)
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{
			{Name: "a", Internal: hsServer, External: hsAlias},
			{Name: "b", Internal: srv2, External: alias2},
		},
		Masquerade: []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: hsMasq}},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	dp.AddRouteV4(0x0a000000, 24, 0x0a000005, 0)

	out, _ := natInject(t, dp, 0, mkTCP(srv2, hsAlias, 6000, 25))
	if out == nil {
		t.Fatalf("request dropped: %v", dp.Drops)
	}
	if s, d, _, _ := tuple(out); s != alias2 || d != hsServer {
		t.Fatalf("request %08x -> %08x, want %08x -> %08x", s, d, uint32(alias2), uint32(hsServer))
	}
	back, _ := natInject(t, dp, 0, mkTCP(hsServer, alias2, 25, 6000))
	if back == nil {
		t.Fatalf("reply dropped: %v", dp.Drops)
	}
	if s, d, _, _ := tuple(back); s != hsAlias || d != srv2 {
		t.Fatalf("reply %08x -> %08x, want %08x -> %08x", s, d, uint32(hsAlias), uint32(srv2))
	}
}
