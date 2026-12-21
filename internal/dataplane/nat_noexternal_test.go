package dataplane

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// A masquerade whose `to interface` has no address now (NoExternal) stays in
// the program and drops what would open a session. It must not let the port
// space choose an address (ExtAddr 0 means "any address of the store"), and
// it must not leave its hosts untranslated or hand them to another rule.
func noExtRig(t *testing.T) (*Dataplane, *CGStoreHandle) {
	t.Helper()
	h := NewCGStore(4096, wholeRange(natExt), nil)
	cfg := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{
			{Name: "a", Prefix: 0x0a000000, Mask: 0xffffff00, NoExternal: true}, // 10.0.0.0/24
			{Name: "b", Prefix: 0x0a010000, Mask: 0xffffff00, ExtAddr: natExt},  // 10.1.0.0/24
		}}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	dp.AddNeighborStatic(0, 0x0a010005, [6]byte{2, 2, 2, 2, 2, 6})
	dp.AddRouteV4(0x0a010000, 24, 0x0a010005, 0)
	return dp, h
}

func TestNATNoExternalDropsNewSessions(t *testing.T) {
	dp, h := noExtRig(t)
	if out, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 4000, 53)); out != nil {
		t.Fatalf("a host of a rule with no address left the router: src %08x", binary.BigEndian.Uint32(out[EthHeaderLen+12:]))
	}
	if dp.Nat.NoExternal != 1 {
		t.Fatalf("NoExternal = %d, want 1", dp.Nat.NoExternal)
	}
	if n := h.Active(); n != 0 {
		t.Fatalf("%d sessions opened for a rule with no address", n)
	}
	// Another rule's hosts are translated as before.
	out, _ := natInject(t, dp, 0, mkUDPPol(0x0a010005, wanHost, 4000, 53))
	if out == nil || binary.BigEndian.Uint32(out[EthHeaderLen+12:]) != natExt {
		t.Fatal("the other rule's host is no longer translated")
	}
}

func TestNATNoExternalDropsFragments(t *testing.T) {
	dp, _ := noExtRig(t)
	if out, _ := natInject(t, dp, 0, laterFragment(lanHost, wanHost, protoUDP, 7, false)); out != nil {
		t.Fatal("a later fragment of a host with no external address was forwarded")
	}
	if dp.Nat.NoExternal != 1 {
		t.Fatalf("NoExternal = %d, want 1", dp.Nat.NoExternal)
	}
}

// A push that moves one rule's external leaves the counters of the rules it
// did not change: a lease that changes every few minutes would otherwise zero
// the hits of every static-nat and port-forward of the box.
func TestSetNATKeepsCountersOfUnchangedRules(t *testing.T) {
	dp, h := noExtRig(t)
	for i := 0; i < 3; i++ {
		natInject(t, dp, 0, mkUDPPol(0x0a010005, wanHost, uint16(4000+i), 53)) // rule b
	}
	hits := func(name string) uint64 {
		for _, r := range dp.NATRuleStats() {
			if r.Name == name {
				return r.Hits
			}
		}
		t.Fatalf("no rule %s", name)
		return 0
	}
	if hits("b") != 3 {
		t.Fatalf("b has %d hits, want 3", hits("b"))
	}
	cfg := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{
			{Name: "a", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt + 1}, // a moved
			{Name: "b", Prefix: 0x0a010000, Mask: 0xffffff00, ExtAddr: natExt},     // b the same
		}}
	cfg.SetCGStore(h)
	dp.SetNAT(cfg)
	if hits("b") != 3 {
		t.Errorf("b has %d hits after a push that did not change it, want 3", hits("b"))
	}
	if hits("a") != 0 {
		t.Errorf("a has %d hits after its external moved", hits("a"))
	}
}

// masqFor walks the rule list for every packet from an inside interface: a
// rule is one cache line, and a flag added to it goes beside the other small
// fields.
func TestNatMasqIsOneCacheLine(t *testing.T) {
	if n := unsafe.Sizeof(natMasq{}); n != 64 {
		t.Fatalf("natMasq is %d bytes, want 64 (it was before noExt)", n)
	}
}
