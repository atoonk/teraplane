package runner

import (
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A bond member is the netdev AF_XDP actually binds, and validate.go REQUIRES
// it to carry no subinterfaces of its own — the bond owns the L3 config. So
// asking the member "do you have VLANs" always answers no, while `bond0.<vid>`
// tagged frames arrive on it all day. Getting this wrong skips the RX VLAN
// offload reconciliation on every bonded trunk, which is the one topology where
// the operator has most reason to think it is handled.
func TestPortCarriesVLANsSeesThroughABond(t *testing.T) {
	cfg, err := config.Parse("t.conf", `
system { hostname t; }
interfaces {
    plain  { driver afxdp; address 10.0.0.1/24; }
    trunk  { driver afxdp; vlan 2154 { address 10.1.0.1/24; } }
    m0     { driver afxdp; }
    m1     { driver afxdp; }
    n0     { driver afxdp; }
    bond0  { bond { member m0 m1; } vlan 2131 { address 10.2.0.1/24; } }
    bond1  { bond { member n0; } address 10.3.0.1/24; }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, tc := range []struct {
		dev  string
		want bool
		why  string
	}{
		{"plain", false, "no subinterfaces anywhere"},
		{"trunk", true, "its own subinterface"},
		{"m0", true, "a member of a bond that has subinterfaces"},
		{"m1", true, "the other member of that bond"},
		{"n0", false, "a member of a bond with no subinterfaces"},
		{"bond0", true, "the bond itself, for completeness"},
	} {
		if got := portCarriesVLANs(cfg, tc.dev); got != tc.want {
			t.Errorf("portCarriesVLANs(%s) = %v, want %v (%s)", tc.dev, got, tc.want, tc.why)
		}
	}
}
