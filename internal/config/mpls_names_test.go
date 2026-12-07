package config

import (
	"strings"
	"testing"
)

// An afpacket port may be a kernel VLAN device, whose name holds a dot
// ("vlan.2154"). The mpls block split every name at its first dot, looked for
// a port called "vlan", and refused the config with "interface does not
// exist": MPLS could not be enabled on such a port at all.
func TestMPLSInterfaceNameWithADot(t *testing.T) {
	const ifaces = `
interfaces {
    vlan.2154 { driver afpacket; address 10.0.0.1/24; vlan 7 { address 10.0.7.1/24; } }
    eno1 { driver afpacket; address 10.1.0.1/24; vlan 100 { address 10.1.100.1/24; } }
}
`
	ok := func(name string, want LogicalIf, wantVLAN bool) {
		t.Helper()
		c, err := Parse("t", ifaces+"mpls { interface "+name+"; }\n")
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if err := Validate(c.Effective()); err != nil {
			t.Errorf("mpls interface %s: refused: %v", name, err)
		}
		if got, hasVLAN := MPLSLogicalIf(c, name); got != want || hasVLAN != wantVLAN {
			t.Errorf("MPLSLogicalIf(%s) = %+v, %v; want %+v, %v", name, got, hasVLAN, want, wantVLAN)
		}
	}
	ok("vlan.2154", LogicalIf{Device: "vlan.2154"}, false)
	ok("vlan.2154.7", LogicalIf{Device: "vlan.2154", VLAN: 7}, true)
	ok("eno1", LogicalIf{Device: "eno1"}, false)
	ok("eno1.100", LogicalIf{Device: "eno1", VLAN: 100}, true)

	refused := func(name, want string) {
		t.Helper()
		c, err := Parse("t", ifaces+"mpls { interface "+name+"; }\n")
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		err = Validate(c.Effective())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("mpls interface %s: got %v, want an error containing %q", name, err, want)
		}
	}
	refused("vlan.2155", "interface does not exist")
	refused("vlan.2154.8", "subinterface does not exist")
	refused("eno1.101", "subinterface does not exist")
	refused("eno9", "interface does not exist")
}
