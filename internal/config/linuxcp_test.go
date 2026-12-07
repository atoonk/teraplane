package config

import "testing"

// TestLinuxCPRoundTrip round-trips the per-interface linux-cp option (on / host-if
// forms), checks the model + default host name, and rejects bad configs.
func TestLinuxCPRoundTrip(t *testing.T) {
	in := `interfaces {
    eno2 { driver afpacket; address 10.0.0.1/24; linux-cp on; }
    eno3 { driver afpacket; address 10.0.1.1/24; linux-cp { host-if wan0; } }
}
routing { table main { } }`
	c, err := Parse("t", in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if c.Interfaces["eno2"].LinuxCP == nil || c.Interfaces["eno2"].LinuxCP.HostIf != "" {
		t.Errorf("eno2 linux-cp: %+v", c.Interfaces["eno2"].LinuxCP)
	}
	if h := LinuxCPHostIf("eno2", c.Interfaces["eno2"]); h != "lcp-eno2" {
		t.Errorf("default host-if: got %q want lcp-eno2", h)
	}
	if c.Interfaces["eno3"].LinuxCP == nil || c.Interfaces["eno3"].LinuxCP.HostIf != "wan0" {
		t.Errorf("eno3 linux-cp: %+v", c.Interfaces["eno3"].LinuxCP)
	}
	out := Print(c)
	c2, err := Parse("t2", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("round-trip not stable:\n%s", out)
	}
	if !contains(out, "linux-cp on;") || !contains(out, "host-if wan0;") {
		t.Errorf("printed config missing linux-cp:\n%s", out)
	}
}

func TestLinuxCPValidation(t *testing.T) {
	bad := map[string]string{
		// host-if collides with a configured interface name
		`interfaces { a { driver afpacket; address 10.0.0.1/24; linux-cp { host-if b; } } b { driver afpacket; address 10.0.1.1/24; } }`: "collides with a configured interface",
		// two interfaces claim the same host-if
		`interfaces { a { driver afpacket; address 10.0.0.1/24; linux-cp { host-if x; } } c { driver afpacket; address 10.0.1.1/24; linux-cp { host-if x; } } }`: "already used by interface",
		// too-long Linux interface name
		`interfaces { a { driver afpacket; address 10.0.0.1/24; linux-cp { host-if thisnameiswaytoolong; } } }`: "not a valid Linux interface name",
	}
	for cfg, want := range bad {
		c, err := Parse("t", cfg)
		if err != nil {
			continue
		}
		if err := Validate(c.Effective()); err == nil || !contains(err.Error(), want) {
			t.Errorf("config %q: got %v, want containing %q", cfg, err, want)
		}
	}
	// on a bridge port -> rejected
	c, _ := Parse("t", `bridge-domains { bd0 { } }
interfaces { a { driver afpacket; bridge-domain bd0; linux-cp on; } }`)
	if err := Validate(c.Effective()); err == nil || !contains(err.Error(), "not supported on a bridge") {
		t.Errorf("linux-cp on a bridge port should be rejected, got: %v", err)
	}
}

// TestLinuxCPDiffIsNotEmpty: adding, renaming, or removing a linux-cp mirror
// must produce a plan. It did not — LinuxCP appeared in neither PortAttrs nor
// the logical diff, so the whole edit diffed to nothing and the commit
// "succeeded" while the TAP set never moved. An empty plan for a real edit is
// the worst shape of all: the operator is told it worked.
func TestLinuxCPDiffIsNotEmpty(t *testing.T) {
	parse := func(t *testing.T, body string) *Config {
		t.Helper()
		c, err := Parse("t", body)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := Validate(c.Effective()); err != nil {
			t.Fatalf("validate: %v", err)
		}
		return c.Effective()
	}
	const tail = "\nrouting { table main { } }"
	none := `interfaces { eno2 { driver afpacket; address 10.0.0.1/24; } }` + tail
	on := `interfaces { eno2 { driver afpacket; address 10.0.0.1/24; linux-cp on; } }` + tail
	named := `interfaces { eno2 { driver afpacket; address 10.0.0.1/24; linux-cp { host-if wan0; } } }` + tail

	cases := []struct{ name, from, to string }{
		{"add", none, on},
		{"remove", on, none},
		{"rename host-if", on, named},
		{"drop host-if", named, on},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			changes := Diff(parse(t, tc.from), parse(t, tc.to))
			if len(changes) == 0 {
				t.Fatal("linux-cp change produced an empty plan: the commit would " +
					"report success and do nothing")
			}
			// It is forces-replace: the TAP is built from runner port state, so
			// the plan must say the port restarts rather than implying a live edit.
			restart := false
			for _, c := range changes {
				if c.PortRestart {
					restart = true
				}
			}
			if !restart {
				t.Errorf("linux-cp change did not mark a port restart: %+v", changes)
			}
		})
	}

	// Control: an unrelated edit must not start restarting ports just because
	// LinuxCP joined PortAttrs.
	if changes := Diff(parse(t, on), parse(t, on)); len(changes) != 0 {
		t.Errorf("identical configs diffed to %d changes: %+v", len(changes), changes)
	}
}
