package config

import (
	"net/netip"
	"strings"
	"testing"
)

// evpnConf builds a minimal EVPN domain. lan0 carries linux-cp because EVPN
// requires it: FRR runs on the TAP, and the local VTEP must be an address
// Linux knows about. A config without it is refused (see TestEVPNNeedsLinuxCP).
func evpnConf(vxlanBody string) string {
	return `interfaces {
    lan0 { driver afpacket; address 10.1.0.1/32; linux-cp on; }
}
bridge-domains {
    tenant1 {
        vxlan {
            vni 5000;
            local 10.1.0.1;
            ` + vxlanBody + `
        }
    }
}
routing { table main { } }`
}

// TestEVPNOptIn: `evpn` is what replaces a hand-written remote list, so a
// domain with neither is still refused -- it would build a VNI with no members
// and no way to gain any.
func TestEVPNOptIn(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{"evpn alone is enough", "evpn;", ""},
		{"evpn on", "evpn on;", ""},
		{"static remotes alone are still fine", "remote 10.2.0.2;", ""},
		{"evpn plus static remotes", "remote 10.2.0.2; evpn;", ""},
		{"neither is refused", "", "requires at least one remote, or `evpn`"},
		{"evpn off is neither", "evpn off;", "requires at least one remote, or `evpn`"},
		{"a bad value is named", "evpn maybe;", "expected on|off"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", evpnConf(tc.body))
			if err != nil {
				if tc.want != "" && strings.Contains(err.Error(), tc.want) {
					return // refused at parse, which is where that one belongs
				}
				t.Fatalf("parse: %v", err)
			}
			err = Validate(c.Effective())
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused a workable config: %v", err)
			case tc.want != "" && err == nil:
				t.Errorf("accepted a config that should be refused (%s)", tc.want)
			case tc.want != "" && err != nil && !strings.Contains(err.Error(), tc.want):
				t.Errorf("refused for the wrong reason: %v", err)
			}
		})
	}
}

// TestEVPNTwinNames pins the derived device names. They are derived rather than
// configurable because one name cannot describe three devices; the VNI is
// already unique per domain.
func TestEVPNTwinNames(t *testing.T) {
	br, vx, loc := VXLANTwinNames(5000)
	if br != "br5000" || vx != "vx5000" || loc != "bdl5000" {
		t.Errorf("got %q/%q/%q, want br5000/vx5000/bdl5000", br, vx, loc)
	}
	// The longest possible VNI must still fit Linux's 15-character limit.
	br, vx, loc = VXLANTwinNames(16777215)
	for _, n := range []string{br, vx, loc} {
		if len(n) > 15 {
			t.Errorf("%q is %d characters, over the Linux limit", n, len(n))
		}
	}
}

// TestEVPNTwinCollisions: Teraplane creates and later DELETES these devices, so
// a name that belongs to something else must be refused rather than adopted.
func TestEVPNTwinCollisions(t *testing.T) {
	t.Run("with a configured interface", func(t *testing.T) {
		txt := `interfaces {
    lan0  { driver afpacket; address 10.1.0.1/32; linux-cp on; }
    vx5000 { driver afpacket; address 10.9.0.1/24; }
}
bridge-domains { tenant1 { vxlan { vni 5000; local 10.1.0.1; evpn; } } }
routing { table main { } }`
		c, err := Parse("t", txt)
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(c.Effective()); err == nil ||
			!strings.Contains(err.Error(), "collides with a configured interface") {
			t.Errorf("a twin name colliding with an interface was not refused: %v", err)
		}
	})

	t.Run("with an interface's linux-cp host-if", func(t *testing.T) {
		txt := `interfaces {
    lan0 { driver afpacket; address 10.1.0.1/32; linux-cp { host-if br5000; } }
}
bridge-domains { tenant1 { vxlan { vni 5000; local 10.1.0.1; evpn; } } }
routing { table main { } }`
		c, err := Parse("t", txt)
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(c.Effective()); err == nil ||
			!strings.Contains(err.Error(), "linux-cp host-if") {
			t.Errorf("a twin name colliding with a linux-cp twin was not refused: %v", err)
		}
	})
}

// TestEVPNRoundTripsAndDiffs. The engine persists the active config as text and
// re-parses it at boot, so a flag the printer drops survives exactly until the
// next restart; and a flag the differ ignores makes its own commit a no-op.
func TestEVPNRoundTripsAndDiffs(t *testing.T) {
	on, err := Parse("t", evpnConf("evpn;"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse("t", Print(on))
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, Print(on))
	}
	if !again.Bridges["tenant1"].VXLAN.EVPN {
		t.Error("evpn was lost through a print/parse round trip")
	}

	// The two must differ ONLY in evpn. An earlier version of this test compared
	// "remote, no evpn" against "evpn, no remote", so the differ saw a changed
	// remote list and the assertion passed without the flag being consulted at
	// all -- it survived deleting the very comparison it was meant to pin.
	base, err := Parse("t", evpnConf("remote 10.2.0.2;"))
	if err != nil {
		t.Fatal(err)
	}
	withEVPN, err := Parse("t", evpnConf("remote 10.2.0.2; evpn;"))
	if err != nil {
		t.Fatal(err)
	}
	changes := Diff(base.Effective(), withEVPN.Effective())
	if len(changes) == 0 {
		t.Fatal("turning evpn on produced no change: the commit would be a no-op")
	}
	found := false
	for _, ch := range changes {
		if ch.Kind == KindVXLAN {
			found = true
		}
	}
	if !found {
		t.Errorf("the change is not a KindVXLAN one: %v", changes)
	}
}

// TestEVPNCloneIsolation: VXLANConfig is copied by value into the clone, so the
// new field has to come with it -- a candidate that loses evpn would silently
// tear the twin down on the next commit.
func TestEVPNCloneIsolation(t *testing.T) {
	c, err := Parse("t", evpnConf("evpn;"))
	if err != nil {
		t.Fatal(err)
	}
	clone := c.Clone()
	if !clone.Bridges["tenant1"].VXLAN.EVPN {
		t.Fatal("the clone lost evpn")
	}
	if clone.Bridges["tenant1"].VXLAN == c.Bridges["tenant1"].VXLAN {
		t.Fatal("the clone SHARES the vxlan config pointer with the original")
	}
}

// TestEVPNToggleIsALiveChange. The twin devices are reconciled live by the
// engine, so an evpn toggle must NOT force a port restart: making it one
// rebuilt every TAP and dropped every BGP and OSPF session the router held,
// for a change to one bridge domain. What it must do is produce a KindVXLAN
// change at all -- the engine reconciles from the committed config, and a
// commit that diffs to nothing never runs.
func TestEVPNToggleIsALiveChange(t *testing.T) {
	mk := func(body string) *Config {
		c, err := Parse("t", evpnConf(body))
		if err != nil {
			t.Fatal(err)
		}
		return c.Effective()
	}
	cases := []struct {
		name, from, to string
		mut            func(*Config)
	}{
		{"evpn on", "remote 10.2.0.2;", "remote 10.2.0.2; evpn;", nil},
		{"evpn off", "remote 10.2.0.2; evpn;", "remote 10.2.0.2;", nil},
		{"vni move under evpn", "evpn;", "evpn;",
			func(c *Config) { c.Bridges["tenant1"].VXLAN.VNI = 6000 }},
		{"local move under evpn", "evpn;", "evpn;",
			func(c *Config) { c.Bridges["tenant1"].VXLAN.Local = netip.MustParseAddr("10.1.0.9") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := mk(tc.from), mk(tc.to)
			if tc.mut != nil {
				tc.mut(b)
			}
			chs := Diff(a, b)
			vxlan := false
			for _, ch := range chs {
				if ch.Kind == KindVXLAN {
					vxlan = true
				}
				if ch.PortRestart {
					t.Errorf("%s forces a port restart, which rebuilds every TAP and drops "+
						"every routing session on the box", ch.Path)
				}
			}
			if !vxlan {
				t.Error("no vxlan change diffed: the engine reconciles from the committed " +
					"config, so a commit that diffs to nothing never reconciles the twin")
			}
		})
	}
}

// TestEVPNNeedsLinuxCP: two configs that cannot possibly work, and that every
// show command reports as healthy while EVPN is dead. Both are decidable from
// the config alone, so both are refused at commit time -- they used to be
// warnings in a daemon log at start time, which the operator who caused them
// never reads.
func TestEVPNNeedsLinuxCP(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{
			name: "no linux-cp interface anywhere: FRR has nowhere to run",
			src: `interfaces {
    lan0 { driver afpacket; address 10.1.0.1/32; }
}
bridge-domains { tenant1 { vxlan { vni 5000; local 10.1.0.1; evpn; } } }
routing { table main { } }`,
			want: "FRR has nowhere to run",
		},
		{
			name: "the local VTEP is not on a linux-cp interface",
			src: `interfaces {
    lan0 { driver afpacket; address 10.1.0.1/32; linux-cp on; }
    lan1 { driver afpacket; address 10.4.0.1/32; }
}
bridge-domains { tenant1 { vxlan { vni 5000; local 10.4.0.1; evpn; } } }
routing { table main { } }`,
			want: "cannot source the EVPN session from it",
		},
		{
			name: "a VTEP on a linux-cp VLAN subinterface is fine",
			src: `interfaces {
    lan0 { driver afpacket; linux-cp on; vlan 10 { address 10.1.0.1/32; linux-cp { host-if v10; } } }
}
bridge-domains { tenant1 { vxlan { vni 5000; local 10.1.0.1; evpn; } } }
routing { table main { } }`,
			want: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.src)
			if err != nil {
				t.Fatal(err)
			}
			err = Validate(c.Effective())
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused a workable config: %v", err)
			case tc.want != "" && err == nil:
				t.Errorf("accepted a config where EVPN can never come up (%s)", tc.want)
			case tc.want != "" && err != nil && !strings.Contains(err.Error(), tc.want):
				t.Errorf("refused for the wrong reason: %v", err)
			}
		})
	}
}

// TestEVPNSetPath: the feature's headline knob must be reachable from the path
// editor, not only by editing a file and `config load`.
func TestEVPNSetPath(t *testing.T) {
	base := func(t *testing.T, evpnOn bool) *Config {
		t.Helper()
		c, err := Parse("t", evpnConf("remote 10.2.0.2;"))
		if err != nil {
			t.Fatal(err)
		}
		c.Bridges["tenant1"].VXLAN.EVPN = evpnOn
		return c
	}
	const path = "bridge-domains tenant1 vxlan evpn"
	for _, tc := range []struct {
		name, line  string
		start, want bool
	}{
		{"bare `set ... evpn` turns it on", "set " + path, false, true},
		{"`evpn on`", "set " + path + " on", false, true},
		{"`evpn off`", "set " + path + " off", true, false},
		{"`delete ... evpn`", "delete " + path, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base(t, tc.start)
			if err := ApplySet(c, tc.line); err != nil {
				t.Fatalf("%q: %v", tc.line, err)
			}
			if got := c.Bridges["tenant1"].VXLAN.EVPN; got != tc.want {
				t.Errorf("evpn = %v, want %v", got, tc.want)
			}
		})
	}
	t.Run("a bad value is named", func(t *testing.T) {
		err := ApplySet(base(t, false), "set "+path+" maybe")
		if err == nil || !strings.Contains(err.Error(), "expected on|off") {
			t.Errorf("got %v", err)
		}
	})
	t.Run("the edited config still round-trips and validates", func(t *testing.T) {
		c := base(t, false)
		if err := ApplySet(c, "set "+path); err != nil {
			t.Fatal(err)
		}
		again, err := Parse("t", Print(c))
		if err != nil {
			t.Fatalf("reparse: %v", err)
		}
		if !again.Bridges["tenant1"].VXLAN.EVPN {
			t.Error("evpn set through the path editor was lost on a print/parse round trip")
		}
	})
}
