package config

import (
	"strings"
	"testing"
)

const memifSample = `interfaces {
    memif0 {
        driver memif;
        memif { socket /run/teraplane/m0.sock; id 0; role master; mode ethernet; ring-size 1024; buffer-size 2048; secret hunter2; }
        mac 02:fe:00:00:00:10;
        address 10.0.1.1/24;
    }
    memif1 {
        driver memif;
        memif { socket /run/teraplane/m1.sock; id 0; }
        mac 02:fe:00:00:00:11;
        address 10.0.2.1/24;
    }
}
routing {
    table main { }
}
`

func TestMemifParseValidateRoundTrip(t *testing.T) {
	cfg, err := Parse("t", memifSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	m := cfg.Interfaces["memif0"].Memif
	if m == nil || m.Socket != "/run/teraplane/m0.sock" || m.ID != 0 || m.Role != "master" ||
		m.Mode != "ethernet" || m.RingSize != 1024 || m.BufferSize != 2048 || m.Secret != "hunter2" {
		t.Fatalf("memif0 fields: %+v", m)
	}
	if cfg.Interfaces["memif0"].Mac != "02:fe:00:00:00:10" {
		t.Fatalf("memif0 mac: %q", cfg.Interfaces["memif0"].Mac)
	}
	// canonical round-trip stable
	text := Print(cfg)
	if !strings.Contains(text, "memif { socket /run/teraplane/m0.sock;") || !strings.Contains(text, "mac 02:fe:00:00:00:10;") {
		t.Fatalf("memif not printed canonically:\n%s", text)
	}
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if Print(cfg2) != text {
		t.Fatalf("round trip not stable:\n--- a ---\n%s\n--- b ---\n%s", text, Print(cfg2))
	}
}

func TestMemifValidationCatches(t *testing.T) {
	cases := map[string]string{
		// driver memif but no memif block / socket
		`interfaces { m0 { driver memif; mac 02:00:00:00:00:01; } }
		 routing { table main { } }`: "requires a memif { socket",
		// driver memif but no mac
		`interfaces { m0 { driver memif; memif { socket /x.sock; id 0; } } }
		 routing { table main { } }`: "requires a mac",
		// unsupported role
		`interfaces { m0 { driver memif; mac 02:00:00:00:00:01; memif { socket /x.sock; role slave; } } }
		 routing { table main { } }`: "role \"slave\" not supported",
		// unsupported mode
		`interfaces { m0 { driver memif; mac 02:00:00:00:00:01; memif { socket /x.sock; mode ip; } } }
		 routing { table main { } }`: "mode \"ip\" not supported",
		// bad ring size (not power of two)
		`interfaces { m0 { driver memif; mac 02:00:00:00:00:01; memif { socket /x.sock; ring-size 1000; } } }
		 routing { table main { } }`: "ring-size must be a power of two",
		// memif block on a non-memif driver
		`interfaces { a { driver afpacket; memif { socket /x.sock; } } }
		 routing { table main { } }`: "requires driver memif",
		// bad mac format
		`interfaces { m0 { driver memif; mac nope; memif { socket /x.sock; } } }
		 routing { table main { } }`: "bad mac",
		// A multi-queue memif alone has one worker to read its rings.
		`interfaces { m0 { driver memif; queues 2; mac 02:00:00:00:00:01; memif { socket /x.sock; } } }
		 routing { table main { } }`: "needs another interface",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse (%q): %v", want, err)
		}
		err = Validate(cfg.Effective())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %q, got: %v", want, err)
		}
	}
}

// Changing a memif socket-defining attribute must be a port restart (it re-opens
// the listener); a peer connecting is not config and never appears here.
func TestMemifPortRestartOnSocketChange(t *testing.T) {
	base, _ := Parse("t", memifSample)
	edited := base.Clone()
	edited.Interfaces["memif0"].Memif.Socket = "/run/teraplane/other.sock"
	cs := Diff(base.Effective(), edited.Effective())
	nc := findKind(cs, KindPort)
	if nc == nil || !nc.PortRestart {
		t.Fatalf("memif socket change should be a port restart: %+v", nc)
	}
}

func TestMemifSetPath(t *testing.T) {
	cfg, _ := Parse("t", "interfaces { m0 { } }\nrouting { table main { } }\n")
	for _, line := range []string{
		"set interfaces m0 driver memif",
		"set interfaces m0 mac 02:fe:00:00:00:20",
		"set interfaces m0 memif socket /run/teraplane/m0.sock",
		"set interfaces m0 memif id 5",
		"set interfaces m0 memif ring-size 512",
		"set interfaces m0 address 10.0.9.1/24",
	} {
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	m := cfg.Interfaces["m0"].Memif
	if m == nil || m.Socket != "/run/teraplane/m0.sock" || m.ID != 5 || m.RingSize != 512 {
		t.Fatalf("memif after set-path: %+v", m)
	}
	if cfg.Interfaces["m0"].Mac != "02:fe:00:00:00:20" {
		t.Fatalf("mac after set-path: %q", cfg.Interfaces["m0"].Mac)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate after set-path: %v", err)
	}
}
