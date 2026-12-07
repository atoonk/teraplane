package config

import (
	"strings"
	"testing"
)

const mtuSample = `interfaces {
    wan0 {
        driver afpacket;
        mtu 1900;
        address 203.0.113.1/30;
        vlan 100 {
            address 10.0.0.1/24;
            mtu 1400;
        }
    }
}
routing {
    table main { }
}
`

func TestMTUParseValidateRoundTrip(t *testing.T) {
	cfg, err := Parse("t", mtuSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if cfg.Interfaces["wan0"].MTU != 1900 {
		t.Fatalf("wan0 mtu = %d, want 1900", cfg.Interfaces["wan0"].MTU)
	}
	if cfg.Interfaces["wan0"].VLANs[100].MTU != 1400 {
		t.Fatalf("wan0.100 mtu = %d, want 1400", cfg.Interfaces["wan0"].VLANs[100].MTU)
	}
	text := Print(cfg)
	if !strings.Contains(text, "mtu 1900;") || !strings.Contains(text, "mtu 1400;") {
		t.Fatalf("mtu not printed:\n%s", text)
	}
	cfg2, _ := Parse("canon", text)
	if Print(cfg2) != text {
		t.Fatalf("round-trip not stable:\n%s\n---\n%s", text, Print(cfg2))
	}
}

func TestMTUValidationCatches(t *testing.T) {
	cases := map[string]string{
		`interfaces { a { driver afpacket; mtu 40; address 10.0.0.1/24; } }
		 routing { table main { } }`: "mtu 40 out of range",
		`interfaces { a { driver afpacket; mtu 70000; address 10.0.0.1/24; } }
		 routing { table main { } }`: "out of range",
		`interfaces { a { driver afpacket; address 10.0.0.1/24; vlan 5 { mtu 10; address 10.5.0.1/24; } } }
		 routing { table main { } }`: "vlan 5: mtu 10 out of range",
		// one past the largest buffer tier (9344 - 64 - 18)
		`interfaces { a { driver afpacket; mtu 9217; address 10.0.0.1/24; } }
		 routing { table main { } }`: "out of range",
		// below the IPv6 minimum on an interface carrying v6 addresses
		`interfaces { a { driver afpacket; mtu 1200; address 2001:db8::1/64; } }
		 routing { table main { } }`: "below the IPv6 minimum",
		// subinterface INHERITS the parent's too-small MTU and has v6 addresses
		`interfaces { a { driver afpacket; mtu 1200; address 10.0.0.1/24; vlan 5 { address 2001:db8:5::1/64; } } }
		 routing { table main { } }`: "effective mtu 1200 below the IPv6 minimum",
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

func TestMTUSetPath(t *testing.T) {
	cfg, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	for _, line := range []string{
		"set interfaces a mtu 1400",
		"set interfaces a vlan 7 mtu 1600",
	} {
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if cfg.Interfaces["a"].MTU != 1400 || cfg.Interfaces["a"].VLANs[7].MTU != 1600 {
		t.Fatalf("mtu after set-path: %d / %d", cfg.Interfaces["a"].MTU, cfg.Interfaces["a"].VLANs[7].MTU)
	}
	// delete restores default
	if err := ApplySet(cfg, "delete interfaces a mtu"); err != nil {
		t.Fatal(err)
	}
	if cfg.Interfaces["a"].MTU != 0 {
		t.Fatalf("mtu after delete = %d, want 0", cfg.Interfaces["a"].MTU)
	}
}

// An MTU change must be a LIVE update, never a port restart.
func TestMTUChangeIsLive(t *testing.T) {
	base, _ := Parse("t", "interfaces { a { driver afpacket; mtu 1500; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	edited := base.Clone()
	edited.Interfaces["a"].MTU = 1900
	cs := Diff(base.Effective(), edited.Effective())
	nc := findKind(cs, KindMTU)
	if nc == nil {
		t.Fatalf("mtu change did not produce a KindMTU: %+v", cs)
	}
	if nc.PortRestart {
		t.Fatal("mtu change must be live, not a port restart")
	}
	if nc.If == nil || nc.If.MTU != 1900 {
		t.Fatalf("KindMTU payload = %+v, want MTU 1900", nc.If)
	}
}

// An MTU change on a wireguard interface is the one MTU change that costs
// something: the node is rebuilt for the new size and every peer handshakes
// again. The plan line says so, and says it for that interface only.
func TestMTUChangeOnWireguardSaysTheNodeRestarts(t *testing.T) {
	base, err := Parse("t", `interfaces {
    a { driver afpacket; mtu 1500; address 10.0.0.1/24; }
    wg0 { mtu 1420; address 10.9.0.1/24;
          wireguard { private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA="; listen-address 10.0.0.1; listen-port 51820; } }
}
routing { table main { } }
`)
	if err != nil {
		t.Fatal(err)
	}
	edited := base.Clone()
	edited.Interfaces["wg0"].MTU = 1380
	edited.Interfaces["a"].MTU = 1600
	const note = "the wireguard node restarts: peers re-handshake"
	seen := map[string]bool{}
	for _, ch := range Diff(base.Effective(), edited.Effective()) {
		if ch.Kind != KindMTU {
			continue
		}
		seen[ch.Path] = true
		switch has := strings.Contains(ch.New, note); {
		case ch.Path == "mtu wg0" && !has:
			t.Errorf("the plan line for the wireguard MTU does not say the node restarts: %q", ch.New)
		case ch.Path != "mtu wg0" && has:
			t.Errorf("%s is not a wireguard interface and its plan line says a node restarts: %q", ch.Path, ch.New)
		}
		if ch.PortRestart {
			t.Errorf("%s: an MTU change is live, and this one is marked a port restart", ch.Path)
		}
	}
	if !seen["mtu wg0"] || !seen["mtu a"] {
		t.Errorf("the diff did not carry both MTU changes: %v", seen)
	}
}

// A VLAN subinterface inherits the parent's MTU when it doesn't set its own
// (Cisco/Junos semantics). Diffing on the EFFECTIVE value means changing the
// parent MTU emits KindMTU changes for every inheriting subif — but not for a
// subif with an explicit MTU of its own.
func TestMTUInheritance(t *testing.T) {
	src := `interfaces { a { driver afpacket; mtu 1600; address 10.0.0.1/24;
		vlan 5 { address 10.5.0.1/24; }
		vlan 6 { address 10.6.0.1/24; mtu 1400; } } }
routing { table main { } }
`
	base, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	edited := base.Clone()
	edited.Interfaces["a"].MTU = 1900
	cs := Diff(base.Effective(), edited.Effective())
	var got []int
	for _, c := range cs {
		if c.Kind == KindMTU {
			got = append(got, int(c.If.VID))
			if c.If.MTU != 1900 {
				t.Fatalf("vid %d: effective MTU %d, want 1900", c.If.VID, c.If.MTU)
			}
		}
	}
	// main (vid 0) + inheriting vlan 5; vlan 6 has its own 1400 and must NOT change
	if len(got) != 2 || got[0]+got[1] != 5 {
		t.Fatalf("KindMTU for vids %v, want [0 5] (vlan 6 keeps its explicit mtu)", got)
	}
}
