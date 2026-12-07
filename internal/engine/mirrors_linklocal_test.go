package engine

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A configured link-local address is the interface's alone: a connected
// fe80::/64 in a shared table is a prefix every interface would claim, and
// `redistribute connected` would hand it to peers. The address is programmed
// as a local /128 by the interface lifecycle instead, so no mirror entry --
// connected or local -- may come from it.
func TestMirrorsSkipLinkLocalAddresses(t *testing.T) {
	cfg, err := config.Parse("t", `
interfaces {
    veth0 { driver afpacket; address 2001:db8:a::1/64; address fe80::1/64;
        vlan 100 { address 2001:db8:aa::1/64; address fe80::1/64; }
    }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range mirrorsOf(cfg) {
		if e.Prefix.Addr().IsLinkLocalUnicast() {
			t.Errorf("link-local mirror entry %v (%v) on %v", e.Prefix, e.Source, e.If)
		}
	}
	var globals int
	for _, e := range mirrorsOf(cfg) {
		if e.Prefix.Addr().Is6() {
			globals++
		}
	}
	if globals != 4 { // two addresses, each a connected prefix and a local /128
		t.Errorf("got %d IPv6 mirror entries, want 4 (the two globals)", globals)
	}
}
