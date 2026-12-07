package config

import "testing"

// Adding the FIRST 802.1Q subinterface to a live AF_XDP port must reopen it.
// The NIC's RX VLAN offloads are reconciled at bind time, so a card that strips
// tags would otherwise misclassify every frame on the brand-new subinterface to
// the parent port — silently, with no counter, which is the exact failure the
// reconciler exists to prevent. Without the restart the fix has a hole shaped
// like the original bug, reachable through the supported management path.
func TestVLANAddRestartsAFXDPPortOnlyForTheFirst(t *testing.T) {
	conf := func(vlans string) *Config {
		c, err := Parse("t.conf", `
system { hostname t; }
interfaces { eth0 { driver afxdp; `+vlans+` } }
routing { table main { } }
`)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return c
	}
	vlanChange := func(from, to *Config) *Change {
		for _, c := range Diff(from.Effective(), to.Effective()) {
			if c.Kind == KindVLAN && c.Verb == Add {
				return &c
			}
		}
		return nil
	}

	none := conf(`address 10.0.0.1/24;`)
	one := conf(`vlan 2154 { address 10.0.0.1/24; }`)
	two := conf(`vlan 2154 { address 10.0.0.1/24; } vlan 2131 { address 10.1.0.1/24; }`)

	if c := vlanChange(none, one); c == nil || !c.PortRestart {
		t.Fatalf("the first VLAN on an afxdp port must restart it, got %+v", c)
	}
	if c := vlanChange(one, two); c == nil || c.PortRestart {
		t.Fatalf("a second VLAN needs no restart (offloads already off), got %+v", c)
	}

	// afpacket recovers the tag from the kernel, so it never needs this.
	ap := func(vlans string) *Config {
		c, err := Parse("t.conf", `
system { hostname t; }
interfaces { eth0 { driver afpacket; `+vlans+` } }
routing { table main { } }
`)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return c
	}
	if c := vlanChange(ap(`address 10.0.0.1/24;`), ap(`vlan 2154 { address 10.0.0.1/24; }`)); c == nil || c.PortRestart {
		t.Fatalf("an afpacket port must not be restarted for a new VLAN, got %+v", c)
	}
}
