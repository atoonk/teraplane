package config

import "testing"

// TestDiffDetectsGREKeyChange pins that a change to ONLY a GRE tunnel's key (or
// sequence flag) is detected by Diff and emits a KindTunnel reconcile. Without
// the key in the tunnel summary, a key rotation produced an empty diff, so the
// dataplane kept encapsulating with the old key while show tunnels reported the
// new one.
func TestDiffDetectsGREKeyChange(t *testing.T) {
	mk := func(tunnelLine string) *Config {
		text := `system { hostname t; }
interfaces {
    p0 { driver afpacket; address 10.0.9.1/24; }
    gre1 { tunnel { source 10.0.9.1; destination 10.0.9.2; ` + tunnelLine + ` } }
}
routing { table main { route 10.6.0.0/24 { tunnel gre1; } } }`
		c, err := Parse("t", text)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return c
	}
	hasTunnelChange := func(cs []Change) bool {
		for _, c := range cs {
			if c.Kind == KindTunnel {
				return true
			}
		}
		return false
	}

	old := mk("key 42;")

	// key changed 42 -> 99
	if !hasTunnelChange(Diff(old, mk("key 99;"))) {
		t.Error("a GRE key change (42->99) was not detected as a tunnel change")
	}
	// key added (none -> 42)
	if !hasTunnelChange(Diff(mk(""), old)) {
		t.Error("adding a GRE key was not detected as a tunnel change")
	}
	// sequence toggled on
	if !hasTunnelChange(Diff(old, mk("key 42; sequence;"))) {
		t.Error("enabling GRE sequence was not detected as a tunnel change")
	}
	// no change: identical config yields no tunnel change
	if hasTunnelChange(Diff(old, mk("key 42;"))) {
		t.Error("identical tunnel config spuriously reported a tunnel change")
	}
}

// Adding or removing a GRE tunnel interface is a tunnel change and restarts
// nothing: a tunnel has no port, and the runner creates and removes one on
// running workers. It used to diff as "new port" and close every port on the
// router to add an encapsulation. A real port still restarts.
func TestGREInterfaceAddRemoveIsLive(t *testing.T) {
	mk := func(extra, routes string) *Config {
		text := `system { hostname t; }
interfaces {
    p0 { driver afpacket; address 10.0.9.1/24; ingress-acl guard; }
` + extra + `
}
routing { table main { ` + routes + ` } }
acl { filter guard { term t { protocol tcp; destination-port 23; action deny; } default-action permit; } }`
		c, err := Parse("t", text)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		return c
	}
	base := mk("", "")
	gre := mk(`    gre1 { tunnel { source 10.0.9.1; destination 10.0.9.2; key 7; } mtu 1400; ingress-acl guard; }`,
		`route 10.6.0.0/24 { tunnel gre1; }`)
	port := mk(`    p1 { driver afpacket; address 10.0.8.1/24; }`, "")
	// A tunnel with a control-plane twin needs a TAP, which only a rebuilt
	// runner opens: that one stays a restart.
	greLCP := mk(`    gre1 { tunnel { source 10.0.9.1; destination 10.0.9.2; key 7; } linux-cp on; }`, "")

	check := func(name string, cs []Change) {
		t.Helper()
		tunnel := false
		for _, c := range cs {
			if c.PortRestart {
				t.Errorf("%s: %s %s restarts the ports (%s)", name, c.Kind, c.Path, c.RestartWhy)
			}
			if c.Kind == KindPort {
				t.Errorf("%s: a port change for a tunnel interface: %s", name, c.Path)
			}
			tunnel = tunnel || c.Kind == KindTunnel
		}
		if !tunnel {
			t.Errorf("%s: no tunnel change in the plan: %v", name, cs)
		}
	}
	check("add", Diff(base, gre))
	check("remove", Diff(gre, base))

	// Control: a real port is still a restart, in both directions.
	for name, cs := range map[string][]Change{
		"add port": Diff(base, port), "remove port": Diff(port, base),
		"add tunnel with linux-cp": Diff(base, greLCP), "remove tunnel with linux-cp": Diff(greLCP, base),
	} {
		restart := false
		for _, c := range cs {
			restart = restart || (c.Kind == KindPort && c.PortRestart)
		}
		if !restart {
			t.Errorf("%s: no port restart in the plan: %v", name, cs)
		}
	}
}
