package config

import (
	"strings"
	"testing"
)

// A link-local address names a link, not a host, and nothing in a config
// static route, static neighbor or BGP neighbor says which link. With an
// explicit fe80::/64 on some interface these used to pass validation and
// then resolve through an arbitrary interface -- or, once the RIB stopped
// carrying that connected prefix, through whatever route covered ::/0.
func TestValidateRefusesLinkLocalNextHops(t *testing.T) {
	base := `
interfaces {
    veth0 { driver afpacket; address 2001:db8:a::1/64; address fe80::1/64; }
    veth1 { driver afpacket; address 2001:db8:b::1/64; }
}
`
	for _, c := range []struct{ src, want string }{
		{base + `routing { table main { route ::/0 { next-hop 2001:db8:b::9; } route 2001:db8:99::/48 { next-hop fe80::5; } } }`,
			"route 2001:db8:99::/48: fe80::5 is link-local"},
		{base + `routing { neighbor fe80::5 02:00:00:00:00:05; table main { } }`,
			"neighbor fe80::5: fe80::5 is link-local"},
		{base + `routing { table main { } bgp { local-as 65001; router-id 10.0.0.1; neighbor fe80::2 { peer-as 65002; } } }`,
			"bgp neighbor fe80::2: link-local peering is not supported"},
		{base + `routing { table main { } bgp { local-as 65001; router-id 10.0.0.1; neighbor 2001:db8:a::2 { peer-as 65002; local-address fe80::1; } } }`,
			"local-address fe80::1 is link-local"},
	} {
		cfg, err := Parse("t", c.src)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := Validate(cfg); err == nil || !strings.Contains(problems(err), c.want) {
			t.Errorf("want %q, got: %v", c.want, err)
		}
	}
	// The same global next hop and peer stay accepted.
	ok := base + `routing { table main { route 2001:db8:99::/48 { next-hop 2001:db8:b::9; } }
    bgp { local-as 65001; router-id 10.0.0.1; neighbor 2001:db8:a::2 { peer-as 65002; } } }`
	cfg, err := Parse("t", ok)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Errorf("global next hop and peer refused: %v", err)
	}
}

// fe80::1 as the gateway on every VLAN of a trunk is the convention (each
// unit is its own link), the same way every unit shares the derived one.
// A global stays unique across a port and its units.
func TestValidateLinkLocalIsPerLink(t *testing.T) {
	cfg, err := Parse("t", `
interfaces {
    veth0 { driver afpacket; address fe80::1/64;
        vlan 100 { address 2001:db8:aa::1/64; address fe80::1/64; }
        vlan 101 { address 2001:db8:ab::1/64; address fe80::1/64; }
    }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Errorf("fe80::1/64 on a port and each of its units refused: %v", err)
	}
	cfg, err = Parse("t", `
interfaces {
    veth0 { driver afpacket; address 2001:db8:aa::1/64;
        vlan 100 { address 2001:db8:aa::1/64; }
    }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err == nil || !strings.Contains(problems(err), "duplicate address 2001:db8:aa::1/64") {
		t.Errorf("a global repeated on a unit not refused: %v", err)
	}
}

// These configurations booted on earlier releases -- the explicit fe80::/64
// made the next hop look on-link, and the BGP peer merely sat ACTIVE. Refusing
// them at boot would exit the daemon, which its unit restarts, so an upgrade
// would take every interface, route and session down over one dead route or
// peer. Boot warns and starts; the next commit refuses, with the operator
// watching (see ValidateBoot).
func TestLinkLocalRefusalsAreBootTolerable(t *testing.T) {
	base := `
interfaces {
    veth0 { driver afpacket; address 2001:db8:a::1/64; address fe80::1/64; }
}
`
	for _, c := range []struct{ src, want string }{
		{base + `routing { table main { route 2001:db8:99::/48 { next-hop fe80::5; } } }`,
			"route 2001:db8:99::/48"},
		{base + `routing { neighbor fe80::5 02:00:00:00:00:05; table main { } }`,
			"neighbor fe80::5"},
		{base + `routing { table main { } bgp { local-as 65001; router-id 10.0.0.1; neighbor fe80::2 { peer-as 65002; } } }`,
			"bgp neighbor fe80::2"},
		{base + `routing { table main { } bgp { local-as 65001; router-id 10.0.0.1; neighbor 2001:db8:a::2 { peer-as 65002; local-address fe80::1; } } }`,
			"local-address fe80::1"},
	} {
		cfg, err := Parse("t", c.src)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		warns, err := ValidateBoot(cfg)
		if err != nil {
			t.Errorf("boot refused the whole config: %v", err)
			continue
		}
		var found bool
		for _, w := range warns {
			if strings.Contains(w, c.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("boot warned %v, want one naming %q", warns, c.want)
		}
		if err := Validate(cfg); err == nil {
			t.Errorf("a commit accepted %q", c.want)
		}
	}
	// A next hop that is simply off-link is still a hard refusal at boot:
	// tolerating one rule does not tolerate the whole class.
	cfg, err := Parse("t", base+`routing { table main { route 2001:db8:99::/48 { next-hop 2001:db8:ff::9; } } }`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBoot(cfg); err == nil {
		t.Error("boot accepted an unresolvable global next hop")
	}
}
