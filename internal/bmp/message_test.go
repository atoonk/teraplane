package bmp

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// The wire format, against messages built the way a sender builds them.

// perPeer builds a Per-Peer Header for tests.
func perPeer(t *testing.T, addr string, as uint32, postPolicy bool) []byte {
	t.Helper()
	b := make([]byte, perPeerHeaderLen)
	a := netip.MustParseAddr(addr)
	if postPolicy {
		b[1] |= peerFlagL
	}
	if a.Is6() {
		b[1] |= peerFlagV
		copy(b[10:26], a.AsSlice())
	} else {
		v := a.As4()
		copy(b[22:26], v[:]) // a v4 peer sits in the last 4 of the 16-byte field
	}
	binary.BigEndian.PutUint32(b[26:30], as)
	return b
}

func TestParseHeader(t *testing.T) {
	good := []byte{3, 0, 0, 0, 50, TypeRouteMonitoring}
	h, err := ParseHeader(good)
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != 3 || h.Length != 50 || h.Type != TypeRouteMonitoring {
		t.Fatalf("parsed %+v", h)
	}
	// A version we do not speak must be refused rather than guessed at.
	if _, err := ParseHeader([]byte{4, 0, 0, 0, 50, 0}); err == nil {
		t.Error("version 4 should be refused")
	}
	// A length below the header itself, or absurdly large, is a corrupt field
	// or a hostile sender. Believing it is the bug.
	if _, err := ParseHeader([]byte{3, 0, 0, 0, 2, 0}); err == nil {
		t.Error("a length shorter than the header should be refused")
	}
	if _, err := ParseHeader([]byte{3, 0xff, 0xff, 0xff, 0xff, 0}); err == nil {
		t.Error("an implausible length should be refused")
	}
	if _, err := ParseHeader([]byte{3, 0, 0}); err == nil {
		t.Error("a truncated header should be refused")
	}
}

// TestParsePerPeer: the peer address is the whole reason BMP is here — it is
// the fact kernel route import can never carry.
func TestParsePerPeer(t *testing.T) {
	p, err := ParsePerPeer(perPeer(t, "198.51.100.3", 64502, true))
	if err != nil {
		t.Fatal(err)
	}
	if p.Address.String() != "198.51.100.3" {
		t.Fatalf("address = %v", p.Address)
	}
	if p.AS != 64502 {
		t.Fatalf("AS = %d", p.AS)
	}
	if !p.PostPolicy {
		t.Error("the L flag was set: this is post-policy")
	}

	p6, err := ParsePerPeer(perPeer(t, "2001:db8::3", 64503, false))
	if err != nil {
		t.Fatal(err)
	}
	if p6.Address.String() != "2001:db8::3" {
		t.Fatalf("v6 address = %v", p6.Address)
	}
	if p6.PostPolicy {
		t.Error("the L flag was clear: this is pre-policy")
	}
	if _, err := ParsePerPeer(make([]byte, 10)); err == nil {
		t.Error("a truncated per-peer header should be refused")
	}
}

// updateBytes builds a real BGP UPDATE the way a peer would send it.
func updateBytes(t *testing.T, withdraw, nlri []*bgp.IPAddrPrefix, attrs []bgp.PathAttributeInterface) []byte {
	t.Helper()
	msg := bgp.NewBGPUpdateMessage(withdraw, attrs, nlri)
	b, err := msg.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRouteMonitoringIPv4(t *testing.T) {
	body := updateBytes(t,
		[]*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(24, "198.51.100.0")},
		[]*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(24, "203.0.113.0")},
		[]bgp.PathAttributeInterface{
			bgp.NewPathAttributeOrigin(0),
			bgp.NewPathAttributeNextHop("198.51.100.3"),
		})
	got, err := ParseRouteMonitoring(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d changes, want 2: %+v", len(got), got)
	}
	byPfx := map[string]bool{}
	for _, c := range got {
		byPfx[c.Prefix.String()] = c.Withdraw
	}
	if w, ok := byPfx["198.51.100.0/24"]; !ok || !w {
		t.Error("198.51.100.0/24 should be a withdrawal")
	}
	if w, ok := byPfx["203.0.113.0/24"]; !ok || w {
		t.Error("203.0.113.0/24 should be an announcement")
	}
}

// TestParseRouteMonitoringIPv6: v6 rides in the path attributes, not the fixed
// NLRI fields, so it is a genuinely different code path.
func TestParseRouteMonitoringIPv6(t *testing.T) {
	reach := bgp.NewPathAttributeMpReachNLRI("2001:db8::3",
		[]bgp.AddrPrefixInterface{bgp.NewIPv6AddrPrefix(48, "2001:db8:1::")})
	// A /48, not a /32: 2001:db8:2::/32 masks to 2001:db8::/32, which would be
	// a fixture that tested the masking rather than the withdrawal.
	unreach := bgp.NewPathAttributeMpUnreachNLRI(
		[]bgp.AddrPrefixInterface{bgp.NewIPv6AddrPrefix(48, "2001:db8:2::")})
	body := updateBytes(t, nil, nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0), reach, unreach,
	})
	got, err := ParseRouteMonitoring(body)
	if err != nil {
		t.Fatal(err)
	}
	byPfx := map[string]bool{}
	for _, c := range got {
		byPfx[c.Prefix.String()] = c.Withdraw
	}
	if w, ok := byPfx["2001:db8:1::/48"]; !ok || w {
		t.Errorf("2001:db8:1::/48 should be an announcement: %+v", got)
	}
	if w, ok := byPfx["2001:db8:2::/48"]; !ok || !w {
		t.Errorf("2001:db8:2::/48 should be a withdrawal: %+v", got)
	}
}

// TestParseRouteMonitoringEndOfRIB: an UPDATE with nothing in it is BGP's
// end-of-RIB marker. It is not an error and it is not a prefix change; it moves
// the settle timer and nothing else.
func TestParseRouteMonitoringEndOfRIB(t *testing.T) {
	got, err := ParseRouteMonitoring(updateBytes(t, nil, nil, nil))
	if err != nil {
		t.Fatalf("end-of-RIB should parse cleanly: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("end-of-RIB carried %d changes", len(got))
	}
}

// TestParseRouteMonitoringGarbage: a malformed payload must be an error, not a
// panic and not a silently empty result that looks like end-of-RIB.
func TestParseRouteMonitoringGarbage(t *testing.T) {
	for _, b := range [][]byte{
		nil,
		{0x00},
		make([]byte, 19), // a plausible length, no valid content
		[]byte("this is not a BGP message at all, not even close"),
	} {
		if _, err := ParseRouteMonitoring(b); err == nil {
			t.Errorf("garbage of %d bytes parsed without error", len(b))
		}
	}
}

// TestPrefixOfIgnoresOtherFamilies: a feed may carry VPN or EVPN routes that
// eligibility says nothing about. They must be skipped, not misread.
func TestPrefixOfIgnoresOtherFamilies(t *testing.T) {
	rd, err := bgp.ParseRouteDistinguisher("65000:1")
	if err != nil {
		t.Fatal(err)
	}
	vpn := bgp.NewLabeledVPNIPAddrPrefix(24, "203.0.113.0", *bgp.NewMPLSLabelStack(100), rd)
	if _, ok := prefixOf(vpn); ok {
		t.Error("a VPN prefix was read as a plain one")
	}
	if _, ok := prefixOf(bgp.NewIPAddrPrefix(24, "203.0.113.0")); !ok {
		t.Error("a plain IPv4 prefix should be read")
	}
	_ = net.IP{}
}
