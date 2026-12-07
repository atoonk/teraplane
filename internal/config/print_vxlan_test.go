package config

import "testing"

// TestVXLANRoundTripPrint guards the print.go fix: the canonical printer must
// render a bridge domain's vxlan{} block, so `show config` shows it and a
// Parse(Print(c)) round-trip (used by rollback-via-text) preserves it.
func TestVXLANRoundTripPrint(t *testing.T) {
	src := `system { hostname h; }
bridge-domains { ov { vxlan { vni 100; local 192.168.49.4; remote 192.168.49.3; } } }
interfaces { eno2 { driver afxdp; vlan 2050 { bridge-domain ov; } address 192.168.49.4/24; } }
`
	c1, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Parse("t", Print(c1))
	if err != nil {
		t.Fatalf("reparse of printed config: %v", err)
	}
	bd := c2.Bridges["ov"]
	if bd == nil || bd.VXLAN == nil {
		t.Fatal("vxlan block dropped on Print/Parse round-trip")
	}
	if bd.VXLAN.VNI != 100 {
		t.Fatalf("vni=%d, want 100", bd.VXLAN.VNI)
	}
	if bd.VXLAN.Local.String() != "192.168.49.4" || len(bd.VXLAN.Remotes) != 1 {
		t.Fatalf("local=%v remotes=%v", bd.VXLAN.Local, bd.VXLAN.Remotes)
	}
}
