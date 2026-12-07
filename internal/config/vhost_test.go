package config

import (
	"fmt"
	"strings"
	"testing"
)

const vhostSample = `interfaces {
    vm0 {
        driver vhostuser;
        vhost-user { socket /run/teraplane/vm0.sock; }
        mac 02:fe:00:00:00:10;
        address 10.0.1.1/24;
    }
}
routing {
    table main { }
}
`

func TestVhostParseValidateRoundTrip(t *testing.T) {
	cfg, err := Parse("t", vhostSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if v := cfg.Interfaces["vm0"].Vhost; v == nil || v.Socket != "/run/teraplane/vm0.sock" {
		t.Fatalf("vhost socket not parsed: %+v", v)
	}
	text := Print(cfg)
	if !strings.Contains(text, "vhost-user { socket /run/teraplane/vm0.sock; }") {
		t.Fatalf("vhost-user block not printed:\n%s", text)
	}
	cfg2, _ := Parse("canon", text)
	if Print(cfg2) != text {
		t.Fatalf("round-trip not stable:\n%s\n---\n%s", text, Print(cfg2))
	}
}

func TestVhostValidationCatches(t *testing.T) {
	cases := map[string]string{
		// missing block
		`interfaces { a { driver vhostuser; mac 02:fe:00:00:00:10; } }
		 routing { table main { } }`: "requires a vhost-user { socket",
		// missing mac
		`interfaces { a { driver vhostuser; vhost-user { socket /x.sock; } } }
		 routing { table main { } }`: "requires a mac",
		// block on the wrong driver
		`interfaces { a { driver afpacket; vhost-user { socket /x.sock; } address 10.0.0.1/24; } }
		 routing { table main { } }`: "requires driver vhostuser",
		// too many queue pairs
		`interfaces { a { driver vhostuser; vhost-user { socket /x.sock; } mac 02:fe:00:00:00:10; queues 17; } }
		 routing { table main { } }`: "at most 16 queues",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse (%q): %v", want, err)
		}
		if err := Validate(cfg.Effective()); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got: %v", want, err)
		}
	}
}

// TestVhostMultiqueueAccepted proves a vhost-user interface may request N queues.
func TestVhostMultiqueueAccepted(t *testing.T) {
	src := `interfaces { vm0 { driver vhostuser; vhost-user { socket /run/vm0.sock; } mac 02:fe:00:00:00:10; address 10.0.1.1/24; queues 4; } }
	 routing { table main { } }`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if q := cfg.Interfaces["vm0"].Queues; q != 4 {
		t.Fatalf("queues = %d, want 4", q)
	}
}

// TestMQBridgePairValidation pins the multiqueue two-port-bridge acceptance
// rule (§12): exactly two vhost-user interfaces, equal queues, same bridge.
func TestMQBridgePairValidation(t *testing.T) {
	mk := func(q0, q1 int, bd0, bd1 string, extra string) string {
		return `bridge-domains { lan { } lan2 { } }
interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket /r/a.sock; } ` + bd0 + ` queues ` + itoa(q0) + `; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket /r/b.sock; } ` + bd1 + ` queues ` + itoa(q1) + `; }
` + extra + `}
routing { table main { } }`
	}
	ok := func(src string) {
		t.Helper()
		c, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := Validate(c.Effective()); err != nil {
			t.Fatalf("expected valid, got: %v", err)
		}
	}
	bad := func(src, want string) {
		t.Helper()
		c, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := Validate(c.Effective()); err == nil || !contains(err.Error(), want) {
			t.Fatalf("want error %q, got: %v", want, err)
		}
	}
	ok(mk(4, 4, "bridge-domain lan;", "bridge-domain lan;", ""))
	ok(mk(2, 2, "bridge-domain lan;", "bridge-domain lan;", ""))
	// unequal queue counts
	bad(mk(4, 2, "bridge-domain lan;", "bridge-domain lan;", ""), "same queue count")
	// not bridged / different domains
	bad(mk(4, 4, "address 10.0.1.1/24;", "address 10.0.2.1/24;", ""), "same queue count")
	bad(mk(4, 4, "bridge-domain lan;", "bridge-domain lan2;", ""), "same queue count")
	// a third interface
	bad(mk(4, 4, "bridge-domain lan;", "bridge-domain lan;",
		"    vm2 { driver vhostuser; mac 02:fe:00:00:00:12; vhost-user { socket /r/c.sock; } bridge-domain lan; }\n"),
		"same queue count")
}

func itoa(n int) string           { return fmt.Sprintf("%d", n) }
func contains(s, sub string) bool { return strings.Contains(s, sub) }

func TestVhostSetPath(t *testing.T) {
	cfg, _ := Parse("t", "interfaces { }\nrouting { table main { } }\n")
	for _, line := range []string{
		"set interfaces vm0 driver vhostuser",
		"set interfaces vm0 vhost-user socket /run/teraplane/vm0.sock",
		"set interfaces vm0 mac 02:fe:00:00:00:10",
	} {
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	v := cfg.Interfaces["vm0"].Vhost
	if v == nil || v.Socket != "/run/teraplane/vm0.sock" {
		t.Fatalf("vhost socket after set-path: %+v", v)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate after set-path: %v", err)
	}
	if err := ApplySet(cfg, "delete interfaces vm0 vhost-user"); err != nil {
		t.Fatal(err)
	}
	if cfg.Interfaces["vm0"].Vhost != nil {
		t.Fatal("vhost block not cleared by delete")
	}
}

// Changing the vhost-user socket is a socket-defining (port-restart) change, not
// a live one, because the whole port reopens.
func TestVhostSocketIsPortRestart(t *testing.T) {
	base, _ := Parse("t", vhostSample)
	edited := base.Clone()
	edited.Interfaces["vm0"].Vhost.Socket = "/run/teraplane/other.sock"
	cs := Diff(base.Effective(), edited.Effective())
	nc := findKind(cs, KindPort)
	if nc == nil {
		t.Fatalf("socket change did not produce a KindPort restart: %+v", cs)
	}
	if !nc.PortRestart {
		t.Fatal("a vhost-user socket change must be a port restart")
	}
	// an address change on the same interface stays live.
	edited2 := base.Clone()
	edited2.Interfaces["vm0"].Addrs = nil
	cs2 := Diff(base.Effective(), edited2.Effective())
	if findKind(cs2, KindPort) != nil {
		t.Fatal("an address change must not restart the port")
	}
}
