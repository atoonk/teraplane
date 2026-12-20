package config

import (
	"net/netip"
	"strings"
	"testing"
)

const natSample = `
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; nat inside; }
    wan0 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat {
    static-nat pin-5 { internal 10.0.0.5; external 198.51.100.5; }
    port-forward web {
        protocol tcp;
        external 203.0.113.1 port 8080;
        internal 10.0.0.80 port 80;
    }
}
`

func TestNATParseValidateRoundTrip(t *testing.T) {
	cfg, err := Parse("t", natSample)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Interfaces["lan0"].NAT != "inside" || cfg.Interfaces["wan0"].NAT != "outside" {
		t.Fatal("interface roles not parsed")
	}
	sn := cfg.NAT.Static["pin-5"]
	if sn == nil || sn.Internal.String() != "10.0.0.5" || sn.External.String() != "198.51.100.5" {
		t.Fatalf("static-nat: %+v", sn)
	}
	pf := cfg.NAT.PortForward["web"]
	if pf == nil || pf.Protocol != "tcp" || pf.ExtPort != 8080 || pf.IntPort != 80 {
		t.Fatalf("port-forward: %+v", pf)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	// canonical round-trip
	text := Print(cfg)
	for _, want := range []string{
		"nat inside;", "nat outside;",
		"static-nat pin-5 { internal 10.0.0.5; external 198.51.100.5; }",
		"port-forward web {", "external 203.0.113.1 port 8080;",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("canonical text missing %q:\n%s", want, text)
		}
	}
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if Print(cfg2) != text {
		t.Fatal("round trip not stable")
	}
}

func TestNATValidationCatchesProblems(t *testing.T) {
	cases := map[string]string{
		// no outside role
		`interfaces { a { driver afpacket; address 10.0.0.1/24; nat inside; } }
		 routing { table main { } }
		 nat { static-nat s { internal 10.0.0.5; external 1.1.1.1; } }`: "no interface is nat outside",
		// duplicate external
		`interfaces { a { driver afpacket; address 10.0.0.1/24; nat inside; }
		              b { driver afpacket; address 2.0.0.1/24; nat outside; } }
		 routing { table main { } }
		 nat { static-nat s1 { internal 10.0.0.5; external 1.1.1.1; }
		       static-nat s2 { internal 10.0.0.6; external 1.1.1.1; } }`: "external 1.1.1.1 already used",
		// port-forward external collides with a 1:1 external
		`interfaces { a { driver afpacket; address 10.0.0.1/24; nat inside; }
		              b { driver afpacket; address 2.0.0.1/24; nat outside; } }
		 routing { table main { } }
		 nat { static-nat s { internal 10.0.0.5; external 1.1.1.1; }
		       port-forward p { protocol tcp; external 1.1.1.1 port 80; internal 10.0.0.6 port 80; } }`: "is a 1:1 static-nat external",
		// nat on a bridged interface
		`interfaces { a { driver afpacket; bridge-domain lan; nat inside; }
		              b { driver afpacket; address 2.0.0.1/24; nat outside; } }
		 routing { table main { } }
		 bridge-domains { lan { } }
		 nat { static-nat s { internal 10.0.0.5; external 1.1.1.1; } }`: "requires a routed",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse %q: %v", want, err)
		}
		err = Validate(cfg)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got: %v", want, err)
		}
	}
}

func TestNATDiffIsLive(t *testing.T) {
	empty, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	withNAT, _ := Parse("t", natSample)

	// The first rule is live, and so is the last: nat44 is switched onto
	// the input arc with the rules (Runner.SetNAT), not built by a restart.
	for _, dir := range [][2]*Config{{empty, withNAT}, {withNAT, empty}} {
		var first *Change
		cs := Diff(dir[0].Effective(), dir[1].Effective())
		for i := range cs {
			if cs[i].Kind == KindNAT {
				first = &cs[i]
			}
		}
		if first == nil || first.PortRestart || first.RestartWhy != "" {
			t.Fatalf("the first and the last NAT rule should be live: %+v", first)
		}
	}
	var natChange *Change
	var cs []Change

	// adding a rule while NAT already on = live
	more := withNAT.Clone()
	more.NAT.Static["pin-6"] = &StaticNAT{
		Internal: mustAddr("10.0.0.6"), External: mustAddr("198.51.100.6")}
	cs = Diff(withNAT.Effective(), more.Effective())
	natChange = nil
	for i := range cs {
		if cs[i].Kind == KindNAT {
			natChange = &cs[i]
		}
	}
	if natChange == nil || natChange.PortRestart {
		t.Fatalf("rule edit while NAT on should be live: %+v", natChange)
	}

	// changing only a role while NAT on = live change, no restart
	roleChg := withNAT.Clone()
	roleChg.Interfaces["lan0"].NAT = "inside" // same — no change
	roleChg.Interfaces["wan0"].NAT = "outside"
	if cs := Diff(withNAT.Effective(), roleChg.Effective()); len(cs) != 0 {
		t.Fatalf("no-op should produce no changes: %+v", cs)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// --- NAT-2: masquerade (stateful PAT) --------------------------------------

const masqSample = `
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; nat inside; }
    wan0 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat {
    masquerade lan-out { from 10.0.0.0/24; to 203.0.113.1; }
}
`

func TestNATMasqueradeParseValidateRoundTrip(t *testing.T) {
	cfg, err := Parse("t", masqSample)
	if err != nil {
		t.Fatal(err)
	}
	m := cfg.NAT.Masquerade["lan-out"]
	if m == nil || len(m.From) != 1 || m.From[0].String() != "10.0.0.0/24" || m.To.String() != "203.0.113.1" {
		t.Fatalf("masquerade not parsed: %+v", m)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid masquerade rejected: %v", err)
	}
	text := Print(cfg)
	if !strings.Contains(text, "masquerade lan-out { from 10.0.0.0/24; to 203.0.113.1; }") {
		t.Fatalf("canonical text missing masquerade:\n%s", text)
	}
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if Print(cfg2) != text {
		t.Fatal("round trip not stable")
	}
}

// TestNATMasqueradeInTable: a table-scoped masquerade parses, validates,
// serializes with its in-table clause, round-trips, and a scope naming a
// non-existent table is rejected.
func TestNATMasqueradeInTable(t *testing.T) {
	src := `interfaces {
	    a { driver afpacket; address 172.31.0.1/24; nat inside; table vpc-a; }
	    w { driver afpacket; address 203.0.113.2/24; nat outside; }
	}
	routing { table main { } table vpc-a { } }
	nat { masquerade m { from 172.31.0.0/16; to 203.0.113.10; in-table vpc-a; } }`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if m := cfg.NAT.Masquerade["m"]; m == nil || m.InTable != "vpc-a" {
		t.Fatalf("in-table not parsed: %+v", cfg.NAT.Masquerade["m"])
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("valid scoped masquerade rejected: %v", err)
	}
	text := Print(cfg)
	if !strings.Contains(text, "masquerade m { from 172.31.0.0/16; to 203.0.113.10; in-table vpc-a; }") {
		t.Fatalf("canonical text missing scoped masquerade:\n%s", text)
	}
	if cfg2, err := Parse("canon", text); err != nil || Print(cfg2) != text {
		t.Fatalf("round trip not stable: %v", err)
	}
	bad := strings.Replace(src, "in-table vpc-a", "in-table nope", 1)
	cfg3, err := Parse("t", bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg3); err == nil || !strings.Contains(err.Error(), `in-table "nope" does not exist`) {
		t.Fatalf("expected unknown-table error, got: %v", err)
	}
}

// TestNATMasqueradeSharedExternalPerVRF: three VPCs may masquerade to one
// shared public IP when scoped to different tables (per-VPC rules, one IP), but
// two rules sharing an external in the SAME scope is a conflict.
func TestNATMasqueradeSharedExternalPerVRF(t *testing.T) {
	ok := `interfaces {
	    a { driver afpacket; address 172.31.0.1/24; table vpc-a; nat inside; }
	    b { driver afpacket; address 172.31.0.1/24; table vpc-b; nat inside; }
	    w { driver afpacket; address 203.0.113.2/24; table wan; nat outside; }
	}
	routing { table vpc-a { } table vpc-b { } table wan { } }
	nat {
	    masquerade va { in-table vpc-a; from 172.31.0.0/24; to 203.0.113.2; }
	    masquerade vb { in-table vpc-b; from 172.31.0.0/24; to 203.0.113.2; }
	}`
	cfg, err := Parse("t", ok)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("shared external across different tables should be valid: %v", err)
	}
	// same external, same (empty) scope => conflict
	bad := `interfaces {
	    a { driver afpacket; address 10.0.0.1/24; nat inside; }
	    w { driver afpacket; address 203.0.113.2/24; nat outside; }
	}
	routing { table main { } }
	nat {
	    masquerade x { from 10.0.0.0/25; to 203.0.113.2; }
	    masquerade y { from 10.0.0.128/25; to 203.0.113.2; }
	}`
	cfg2, err := Parse("t", bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg2); err == nil || !strings.Contains(err.Error(), "already masqueraded") {
		t.Fatalf("same external in same scope should conflict, got: %v", err)
	}
}

func TestNATMasqueradeValidation(t *testing.T) {
	cases := map[string]string{
		// masquerade external collides with a 1:1 static external
		`interfaces { a { driver afpacket; address 10.0.0.1/24; nat inside; }
		              b { driver afpacket; address 2.0.0.1/24; nat outside; } }
		 routing { table main { } }
		 nat { static-nat s { internal 10.0.0.9; external 203.0.113.1; }
		       masquerade m { from 10.0.0.0/24; to 203.0.113.1; } }`: "is a 1:1 static-nat external",
		// masquerade needs an outside role
		`interfaces { a { driver afpacket; address 10.0.0.1/24; nat inside; } }
		 routing { table main { } }
		 nat { masquerade m { from 10.0.0.0/24; to 203.0.113.1; } }`: "no interface is nat outside",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse %q: %v", want, err)
		}
		err = Validate(cfg)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got: %v", want, err)
		}
	}
}

// TestNATMasqueradeMultiQueueOK: as of NAT-4 the shared session table makes
// masquerade multi-queue-safe, so queues > 1 must now validate.
func TestNATMasqueradeMultiQueueOK(t *testing.T) {
	src := `interfaces {
	    w { driver afxdp; queues 4; cores [ 1 2 3 4 ];
	        vlan 10 { address 10.0.0.1/24; nat inside; }
	        vlan 20 { address 203.0.113.1/30; nat outside; } }
	}
	routing { table main { } }
	nat { masquerade m { from 10.0.0.0/24; to 203.0.113.1; } }`
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("multi-queue masquerade should be valid now: %v", err)
	}
}

func TestNATMasqueradeSetPathAndDiff(t *testing.T) {
	base, _ := Parse("t", masqSample)
	// set-path edits (one leaf per call)
	edited := base.Clone()
	if err := ApplySet(edited, "set nat masquerade office from 192.168.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if err := ApplySet(edited, "set nat masquerade office to 203.0.113.1"); err != nil {
		t.Fatal(err)
	}
	m := edited.NAT.Masquerade["office"]
	if m == nil || len(m.From) != 1 || m.From[0].String() != "192.168.0.0/16" || m.To.String() != "203.0.113.1" {
		t.Fatalf("set-path masquerade wrong: %+v", m)
	}
	// adding a masquerade rule while NAT already on = live (no restart)
	cs := Diff(base.Effective(), edited.Effective())
	var nc *Change
	for i := range cs {
		if cs[i].Kind == KindNAT {
			nc = &cs[i]
		}
	}
	if nc == nil || nc.PortRestart {
		t.Fatalf("masquerade edit while NAT on should be live: %+v", nc)
	}

	// enabling masquerade from no NAT is live too: the push builds the store
	empty, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	cs = Diff(empty.Effective(), base.Effective())
	nc = nil
	for i := range cs {
		if cs[i].Kind == KindNAT {
			nc = &cs[i]
		}
	}
	if nc == nil || nc.PortRestart || nc.RestartWhy != "" {
		t.Fatalf("enabling masquerade should be live: %+v", nc)
	}
}

// --- rule composition: what one NAT rule may quietly do to another ----------
//
// Every rule on a box shares one session store and one external port space, so
// a rule can break its neighbour without either one looking wrong on its own.
// These are the compositions where the damage is invisible at runtime, which is
// why they have to be refused at commit time.

// natCompositionConf builds a two-interface config around a nat block.
func natCompositionConf(t *testing.T, natBlock string) *Config {
	t.Helper()
	c, err := Parse("t.conf", `
system { hostname t; }
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24;  nat inside; }
    eth1 { driver afpacket; address 172.16.0.1/24; nat outside; }
}
nat {`+natBlock+`}
routing { table main { } }
`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

// Two deterministic cgnat rules: only the alphabetically first rule's map is
// installed (applyCGNATDeterministic), so the second rule's subscribers get
// ordinary dynamic ports on their own pool. Traffic flows, which is the trap —
// nothing fails, the population simply has no attribution, and `nat logging` is
// refused on the grounds that every rule is deterministic.
func TestNATRefusesTwoDeterministicRules(t *testing.T) {
	err := Validate(natCompositionConf(t, `
    pool p1 { prefix 198.51.100.0/29; }
    pool p2 { prefix 198.51.100.16/29; }
    cgnat a-subs { from 10.200.0.0/27; pool p1; mode deterministic; ports-per-subscriber 2048; }
    cgnat b-subs { from 10.201.0.0/27; pool p2; mode deterministic; ports-per-subscriber 2048; }
`))
	if err == nil || !strings.Contains(err.Error(), "only one rule may use mode deterministic") {
		t.Fatalf("two deterministic rules should be refused, got: %v", err)
	}
	// The remedy the message gives has to actually work: one rule, several
	// `from` prefixes, one pool.
	if err := Validate(natCompositionConf(t, `
    pool p1 { prefix 198.51.100.0/28; }
    cgnat subs { from 10.200.0.0/27; from 10.201.0.0/27; pool p1; mode deterministic; ports-per-subscriber 2048; }
`)); err != nil {
		t.Fatalf("the merge this refusal recommends was itself rejected: %v", err)
	}
}

// A masquerade external inside a cgnat pool. The pool hands out ports on that
// address and so does the masquerade; under deterministic mode the pool's claim
// is total, so the masquerade rule drops every packet and charges it to pool
// exhaustion against a pool reporting no ports used.
func TestNATRefusesMasqueradeExternalInsidePool(t *testing.T) {
	err := Validate(natCompositionConf(t, `
    masquerade branch { from 10.252.0.0/24; to 198.51.100.3; }
    pool public { prefix 198.51.100.0/29; }
    cgnat subs { from 10.200.0.0/27; pool public; mode deterministic; ports-per-subscriber 2048; }
`))
	if err == nil || !strings.Contains(err.Error(), "which masquerade branch translates behind") {
		t.Fatalf("masquerade external inside a pool should be refused, got: %v", err)
	}
	// Outside the pool it is exactly the composition lab 430 runs, and legal.
	if err := Validate(natCompositionConf(t, `
    masquerade branch { from 10.252.0.0/24; to 172.16.0.1; }
    pool public { prefix 198.51.100.0/29; }
    cgnat subs { from 10.200.0.0/27; pool public; mode deterministic; ports-per-subscriber 2048; }
`)); err != nil {
		t.Fatalf("a masquerade external outside the pool must stay legal: %v", err)
	}
}

// A port-forward external inside a deterministic pool publishes a working
// service on a port the deterministic arithmetic assigns to a subscriber, so
// `show nat reverse` names someone who never sent the packet. The validator
// comment claimed this check existed long before the loop did it.
func TestNATRefusesPortForwardExternalInsidePool(t *testing.T) {
	err := Validate(natCompositionConf(t, `
    port-forward web { protocol tcp; external 198.51.100.5 port 8080; internal 10.210.0.20 port 5201; }
    pool public { prefix 198.51.100.0/29; }
    cgnat subs { from 10.200.0.0/24; pool public; mode deterministic; ports-per-subscriber 2016; }
`))
	if err == nil || !strings.Contains(err.Error(), "which port-forward web also claims") {
		t.Fatalf("port-forward external inside a pool should be refused, got: %v", err)
	}
}
