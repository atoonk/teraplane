package config

import (
	"strings"
	"testing"
)

// Two routed interfaces on the same connected network in one table is legal
// and silently loses one of them; Warnings must name both.
func TestWarnDuplicateConnected(t *testing.T) {
	cfg := `system { hostname r; }
interfaces {
    eth0 { driver afpacket; address 10.0.2.10/24; }
    eth1 { driver afpacket; address 10.0.2.11/24; }
    eth2 { driver afpacket; address 10.0.2.12/24; table other; }
    eth3 { driver afpacket; address 10.0.2.13/32; }
    eth4 { driver afpacket; address 10.0.2.14/32; }
    inactive: eth5 { driver afpacket; address 10.0.2.15/24; }
    eth7 {
        driver afpacket;
        vlan 10 { address 10.0.3.1/24; }
        vlan 11 { address 10.0.3.2/24; }
    }
}
routing { table main { } table other { } }
`
	c, err := Parse("t", cfg)
	if err != nil {
		t.Fatal(err)
	}
	eff := c.Effective()
	if err := Validate(eff); err != nil {
		t.Fatalf("validate: %v", err)
	}
	var hits []string
	for _, w := range Warnings(eff) {
		if strings.Contains(w, "both carry") {
			hits = append(hits, w)
		}
	}
	if len(hits) != 2 {
		t.Fatalf("want one warning per duplicated network, got %q", hits)
	}
	if w := hits[1]; !strings.Contains(w, "eth7 vlan 10") || !strings.Contains(w, "eth7 vlan 11") {
		t.Errorf("sub-interface duplicate not named: %q", w)
	}
	w := hits[0]
	for _, want := range []string{"eth0", "eth1", "10.0.2.0/24", `"main"`} {
		if !strings.Contains(w, want) {
			t.Errorf("warning %q lacks %q", w, want)
		}
	}
	for _, bad := range []string{"eth2", "eth3", "eth4", "eth5"} {
		if strings.Contains(w, bad) {
			t.Errorf("warning %q names %s, which is not a duplicate", w, bad)
		}
	}
}
