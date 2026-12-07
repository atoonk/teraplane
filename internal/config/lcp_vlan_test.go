package config

import (
	"strings"
	"testing"
)

func lcpVlanConf(parent, v2131, v2154 string) string {
	return `interfaces {
    eno2 {
        driver afpacket;
        ` + parent + `
        vlan 2131 { address 198.18.131.1/24; ` + v2131 + ` }
        vlan 2154 { address 198.18.154.1/24; table red; ` + v2154 + ` }
    }
}
routing { table main { } table red { } }`
}

// TestVlanLinuxCPValidation. A VLAN's Linux device is an 802.1Q device stacked
// on the parent interface's TAP, so the parent has to be mirrored too --
// without that there is nothing to stack on and the operator gets a mirror that
// silently never appears.
func TestVlanLinuxCPValidation(t *testing.T) {
	cases := []struct {
		name, text, want string
	}{
		{"both vlans mirrored on a mirrored parent",
			lcpVlanConf("linux-cp on;", "linux-cp on;", "linux-cp on;"), ""},
		{"a vlan mirror without a parent mirror",
			lcpVlanConf("", "linux-cp on;", ""), "requires linux-cp on the parent"},
		{"only the parent mirrored is still fine",
			lcpVlanConf("linux-cp on;", "", ""), ""},
		{"no mirrors at all",
			lcpVlanConf("", "", ""), ""},
		{"a vlan host-if colliding with the parent's tap",
			lcpVlanConf("linux-cp on;", "linux-cp { host-if lcp-eno2; }", ""), "already used by"},
		{"two vlans claiming one host-if",
			lcpVlanConf("linux-cp on;", "linux-cp { host-if lcp-shared; }",
				"linux-cp { host-if lcp-shared; }"), "already used by"},
		{"a host-if that is not a valid Linux name",
			lcpVlanConf("linux-cp on;", "linux-cp { host-if this-name-is-far-too-long; }", ""),
			"not a valid Linux interface name"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.text)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(c.Effective())
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused a workable config: %v", err)
			case tc.want != "" && err == nil:
				t.Errorf("accepted a config that should be refused (%s)", tc.want)
			case tc.want != "" && err != nil && !strings.Contains(err.Error(), tc.want):
				t.Errorf("refused for the wrong reason: got %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestVlanLinuxCPDerivedName: the default device name is the parent's TAP with
// the VID appended, because that is exactly what a Linux 802.1Q device on that
// TAP is called.
func TestVlanLinuxCPDerivedName(t *testing.T) {
	c, err := Parse("t", lcpVlanConf("linux-cp on;", "linux-cp on;", "linux-cp { host-if wan-red; }"))
	if err != nil {
		t.Fatal(err)
	}
	ifc := c.Interfaces["eno2"]
	if got := LinuxCPHostIf("eno2", ifc); got != "lcp-eno2" {
		t.Errorf("parent host-if = %q, want lcp-eno2", got)
	}
	if got := LinuxCPVlanHostIf("eno2", ifc, 2131, ifc.VLANs[2131]); got != "lcp-eno2.2131" {
		t.Errorf("vlan 2131 host-if = %q, want lcp-eno2.2131", got)
	}
	if got := LinuxCPVlanHostIf("eno2", ifc, 2154, ifc.VLANs[2154]); got != "wan-red" {
		t.Errorf("vlan 2154 host-if = %q, want the configured wan-red", got)
	}
	if got := LinuxCPVlanHostIf("eno2", ifc, 9, &Subinterface{}); got != "" {
		t.Errorf("an unmirrored vlan reported host-if %q, want empty", got)
	}
}

// TestVlanLinuxCPRoundTrips: the engine persists the active config as text and
// re-parses it at boot, so a field the printer drops is a field that survives
// exactly until the next restart.
func TestVlanLinuxCPRoundTrips(t *testing.T) {
	c, err := Parse("t", lcpVlanConf("linux-cp on;", "linux-cp on;", "linux-cp { host-if wan-red; }"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse("t", Print(c))
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, Print(c))
	}
	v := again.Interfaces["eno2"].VLANs
	if v[2131].LinuxCP == nil {
		t.Error("vlan 2131 lost its linux-cp through a print/parse round trip")
	}
	if v[2154].LinuxCP == nil || v[2154].LinuxCP.HostIf != "wan-red" {
		t.Errorf("vlan 2154 lost its host-if through a round trip: %+v", v[2154].LinuxCP)
	}
}

// TestVlanLinuxCPIsForcesReplace: the Linux device is built from runner state,
// so toggling it is structural. Without this the commit produced an empty plan
// and nothing happened -- the same trap the interface-level flag already had.
func TestVlanLinuxCPIsForcesReplace(t *testing.T) {
	off, _ := Parse("t", lcpVlanConf("linux-cp on;", "", ""))
	on, _ := Parse("t", lcpVlanConf("linux-cp on;", "linux-cp on;", ""))
	changes := Diff(off.Effective(), on.Effective())
	if len(changes) == 0 {
		t.Fatal("turning on a vlan mirror produced no change: the commit would be a no-op")
	}
	// And an ordinary subinterface edit must NOT become a port replace.
	a, _ := Parse("t", lcpVlanConf("linux-cp on;", "linux-cp on;", ""))
	b, _ := Parse("t", strings.Replace(lcpVlanConf("linux-cp on;", "linux-cp on;", ""),
		"198.18.154.1/24", "198.18.154.2/24", 1))
	for _, ch := range Diff(a.Effective(), b.Effective()) {
		if ch.PortRestart {
			t.Errorf("changing a VLAN address forced a port restart: %s", ch.Path)
		}
	}
}

// TestVlanLinuxCPCloneIsolation: Clone must deep-copy the new pointer. A shared
// one lets an edit to a candidate reach into the active config.
func TestVlanLinuxCPCloneIsolation(t *testing.T) {
	c, err := Parse("t", lcpVlanConf("linux-cp on;", "linux-cp { host-if a; }", ""))
	if err != nil {
		t.Fatal(err)
	}
	clone := c.Clone()
	orig := c.Interfaces["eno2"].VLANs[2131].LinuxCP
	cp := clone.Interfaces["eno2"].VLANs[2131].LinuxCP
	if cp == nil {
		t.Fatal("the clone lost the vlan's linux-cp")
	}
	if orig == cp {
		t.Fatal("the clone SHARES the vlan's linux-cp pointer with the original")
	}
	cp.HostIf = "mutated"
	if orig.HostIf != "a" {
		t.Errorf("editing the clone changed the original: %q", orig.HostIf)
	}
}
