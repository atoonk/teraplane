package config

import (
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"
	"testing"
)

// IRB is modelled as a first-class interface: an `irb` interface with units
// (irb.<n>) that carry L3 config, and a bridge domain that names its gateway
// via `l3-interface` (docs/DESIGN-IRB.md).

const irbSample = `
interfaces {
    eno2 {
        driver afxdp;
        vlan 10 { bridge-domain lan; }
        vlan 11 { bridge-domain lan; }
    }
    irb {
        unit 1000 {
            address 10.0.0.1/24;
            address 2001:db8::1/64;
        }
    }
}

routing {
    table main {
    }
}

bridge-domains {
    lan {
        l3-interface irb.1000;
        mac 02:00:00:00:0a:01;
    }
}
`

// TestIRBParseValidateRoundTrip: the irb interface + l3-interface binding
// parses, validates, and round-trips through the canonical printer.
func TestIRBParseValidateRoundTrip(t *testing.T) {
	cfg, err := Parse("irb", irbSample)
	if err != nil {
		t.Fatal(err)
	}
	irb := cfg.Interfaces["irb"]
	if irb == nil || irb.VLANs[1000] == nil {
		t.Fatalf("irb.1000 missing: %+v", irb)
	}
	if len(irb.VLANs[1000].Addrs) != 2 {
		t.Fatalf("irb unit addresses: %+v", irb.VLANs[1000].Addrs)
	}
	bd := cfg.Bridges["lan"]
	if bd == nil || bd.L3Interface != "irb.1000" {
		t.Fatalf("bridge l3-interface: %+v", bd)
	}
	if bd.MAC == nil || bd.MAC.String() != "02:00:00:00:0a:01" {
		t.Fatalf("mac: %v", bd.MAC)
	}
	// members still bridge (no address on the member interfaces)
	if cfg.Interfaces["eno2"].VLANs[10].Bridge != "lan" {
		t.Fatal("member vlan 10 not bridged")
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	text := Print(cfg)
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("canonical form does not reparse: %v\n%s", err, text)
	}
	if Print(cfg2) != text {
		t.Fatalf("print not idempotent:\n%s\n---\n%s", text, Print(cfg2))
	}
}

// TestIRBServices: NAT and ACLs are ordinary attributes of the irb unit.
func TestIRBServices(t *testing.T) {
	src := `
interfaces {
    eno2 {
        driver afxdp;
        vlan 10 { bridge-domain lan; }
        vlan 20 { address 203.0.113.1/24; nat outside; }
    }
    irb {
        unit 1000 {
            address 10.0.0.1/24;
            nat inside;
            ingress-acl [ guard ];
            egress-acl [ guard ];
        }
    }
}
routing { table main { } }
nat { masquerade m { from 10.0.0.0/24; to 203.0.113.1; } }
acl {
    filter guard {
        default-action permit;
        term drop-telnet { protocol tcp; destination-port 23; action deny; }
    }
}
bridge-domains { lan { l3-interface irb.1000; } }
`
	cfg, err := Parse("irb", src)
	if err != nil {
		t.Fatal(err)
	}
	u := cfg.Interfaces["irb"].VLANs[1000]
	if u.NAT != "inside" || len(u.IngressACL) != 1 || len(u.EgressACL) != 1 {
		t.Fatalf("irb unit services parsed wrong: %+v", u)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("irb unit nat/acl should validate: %v", err)
	}
	text := Print(cfg)
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("canonical form does not reparse: %v\n%s", err, text)
	}
	if Print(cfg2) != text {
		t.Fatalf("print not idempotent:\n%s", text)
	}
}

// TestIRBBadBinding: an l3-interface that doesn't name an existing irb unit
// (or isn't an irb.<n> reference) is rejected.
func TestIRBBadBinding(t *testing.T) {
	for _, ref := range []string{"irb.1000", "eno2", "irb.x"} {
		cfg := New()
		cfg.Interfaces["eno2"] = &Interface{Driver: "afxdp",
			VLANs: map[wire.VLAN]*Subinterface{10: {Bridge: "lan"}}}
		cfg.Bridges["lan"] = &BridgeDomain{L3Interface: ref}
		err := Validate(cfg)
		if err == nil {
			t.Fatalf("l3-interface %q should be rejected (no such irb unit)", ref)
		}
	}
}

// TestIRBRouteViaBVI: a route/neighbor whose next hop is on the irb unit's
// subnet resolves to that unit (Device "irb", the BVI).
func TestIRBRouteViaBVI(t *testing.T) {
	src := `
interfaces {
    eno2 { driver afxdp; vlan 2131 { bridge-domain lan; } }
    irb  { unit 1000 { address 10.0.0.1/24; } }
}
routing {
    table main { route 1.0.0.0/16 { next-hop 10.0.0.9; } }
    neighbor 10.0.0.9 02:00:00:00:00:09;
}
bridge-domains { lan { l3-interface irb.1000; } }
`
	cfg, err := Parse("irb", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("route/neighbor via the irb subnet should validate: %v", err)
	}
	lif, err := ResolveNextHop(cfg, "main", netip.MustParseAddr("10.0.0.9"))
	if err != nil {
		t.Fatalf("resolve via irb unit: %v", err)
	}
	if lif.Device != "irb" || lif.VLAN != 1000 {
		t.Fatalf("next hop resolved to %+v, want irb.1000", lif)
	}
}

// TestIRBSetPath: the CLI/REST set-path form edits the binding and the unit.
func TestIRBSetPath(t *testing.T) {
	cfg := New()
	cfg.Interfaces["eno2"] = &Interface{Driver: "afxdp",
		VLANs: map[wire.VLAN]*Subinterface{10: {Bridge: "lan"}}}
	for _, line := range []string{
		"set interfaces irb unit 1000 address 10.0.0.1/24",
		"set bridge-domains lan l3-interface irb.1000",
	} {
		if err := ApplySetLines(cfg, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if u := cfg.Interfaces["irb"].VLANs[1000]; u == nil || len(u.Addrs) != 1 {
		t.Fatalf("irb unit not set: %+v", cfg.Interfaces["irb"])
	}
	if cfg.Bridges["lan"].L3Interface != "irb.1000" {
		t.Fatalf("l3-interface not set: %+v", cfg.Bridges["lan"])
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

// TestIRBDiff: binding an l3-interface emits one KindIRB change.
func TestIRBDiff(t *testing.T) {
	old := New()
	old.Interfaces["eno2"] = &Interface{Driver: "afxdp",
		VLANs: map[wire.VLAN]*Subinterface{10: {Bridge: "lan"}}}
	old.Interfaces["irb"] = &Interface{VLANs: map[wire.VLAN]*Subinterface{
		1000: {Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}}}}
	old.Bridges["lan"] = &BridgeDomain{}
	new := old.Clone()
	if err := ApplySetLines(new, "set bridge-domains lan l3-interface irb.1000"); err != nil {
		t.Fatal(err)
	}
	cs := Diff(old.Effective(), new.Effective())
	var irb *Change
	for i := range cs {
		if cs[i].Kind == KindIRB {
			irb = &cs[i]
		}
	}
	if irb == nil || irb.Verb != Add || irb.IRB == nil || irb.IRB.L3Interface != "irb.1000" {
		t.Fatalf("KindIRB change wrong: %+v", irb)
	}
}
