package config

import (
	"reflect"
	"strings"
	"testing"
)

const tcpMSSSample = `interfaces {
    wan0 {
        driver afpacket;
        mtu 1492;
        tcp-mss mtu;
        address 203.0.113.1/30;
        vlan 100 {
            address 10.0.0.1/24;
            tcp-mss 1400;
        }
    }
}
routing {
    table main { }
}
`

func TestTCPMSSParsePrintRoundTrip(t *testing.T) {
	cfg, err := Parse("t", tcpMSSSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got := cfg.Interfaces["wan0"].TCPMSS; got != TCPMSSFromMTU {
		t.Fatalf("wan0 tcp-mss = %d, want TCPMSSFromMTU", got)
	}
	if got := cfg.Interfaces["wan0"].VLANs[100].TCPMSS; got != 1400 {
		t.Fatalf("wan0.100 tcp-mss = %d, want 1400", got)
	}
	text := Print(cfg)
	if !strings.Contains(text, "tcp-mss mtu;") || !strings.Contains(text, "tcp-mss 1400;") {
		t.Fatalf("tcp-mss not printed:\n%s", text)
	}
	cfg2, err := Parse("canon", text)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if !reflect.DeepEqual(cfg.Interfaces["wan0"].TCPMSS, cfg2.Interfaces["wan0"].TCPMSS) || Print(cfg2) != text {
		t.Fatalf("round-trip not stable:\n%s\n---\n%s", text, Print(cfg2))
	}
}

func TestTCPMSSParseRejects(t *testing.T) {
	for _, v := range []string{"535", "9177", "abc", "-1", "0"} {
		src := "interfaces { a { driver afpacket; tcp-mss " + v + "; address 10.0.0.1/24; } }\nrouting { table main { } }\n"
		if _, err := Parse("t", src); err == nil || !strings.Contains(err.Error(), "tcp-mss") {
			t.Errorf("tcp-mss %s: want a tcp-mss parse error, got %v", v, err)
		}
	}
}

func TestTCPMSSSetDelete(t *testing.T) {
	cfg, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	for _, line := range []string{"set interfaces a tcp-mss 1452", "set interfaces a vlan 7 tcp-mss mtu"} {
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
	}
	if a := cfg.Interfaces["a"]; a.TCPMSS != 1452 || a.VLANs[7].TCPMSS != TCPMSSFromMTU {
		t.Fatalf("after set: %d / %d", a.TCPMSS, a.VLANs[7].TCPMSS)
	}
	if err := ApplySet(cfg, "delete interfaces a tcp-mss"); err != nil || cfg.Interfaces["a"].TCPMSS != 0 {
		t.Fatalf("delete: %v, value %d", err, cfg.Interfaces["a"].TCPMSS)
	}
	if err := ApplySet(cfg, "set interfaces a tcp-mss 10"); err == nil {
		t.Fatal("tcp-mss 10 accepted")
	}
}

func TestTCPMSSValidateRefusals(t *testing.T) {
	cases := map[string]string{
		`interfaces { a { driver afpacket; bridge-domain lan; tcp-mss 1452; } }
		 bridge-domains { lan { } }
		 routing { table main { } }`: "tcp-mss",
		`interfaces { a { driver afpacket; vlan 5 { bridge-domain lan; tcp-mss 1452; } } }
		 bridge-domains { lan { } }
		 routing { table main { } }`: "tcp-mss",
		`interfaces {
		    eth0 { driver afpacket; tcp-mss 1452; }
		    eth1 { driver afpacket; }
		    bond0 { bond { member eth0; member eth1; } address 10.0.9.1/24; }
		 }
		 routing { table main { } }`: "tcp-mss",
	}
	for src, want := range cases {
		cfg, err := Parse("t", src)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if err := Validate(cfg.Effective()); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got: %v\n%s", want, err, src)
		}
	}
}

func TestTCPMSSDiffIsLive(t *testing.T) {
	base, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; vlan 100 { address 10.1.0.1/24; } } }\nrouting { table main { } }\n")
	edited := base.Clone()
	edited.Interfaces["a"].TCPMSS = 1452
	edited.Interfaces["a"].VLANs[100].TCPMSS = TCPMSSFromMTU
	var got []Change
	for _, c := range Diff(base.Effective(), edited.Effective()) {
		if c.Kind == KindTCPMSS {
			got = append(got, c)
		}
	}
	if len(got) != 2 {
		t.Fatalf("want 2 KindTCPMSS changes, got %+v", got)
	}
	for _, c := range got {
		if c.PortRestart || c.If == nil {
			t.Fatalf("must be a live change with a payload: %+v", c)
		}
	}
	if got[0].Path != "tcp-mss a" && got[1].Path != "tcp-mss a" {
		t.Fatalf("paths: %q %q", got[0].Path, got[1].Path)
	}
	for _, c := range got {
		switch c.Path {
		case "tcp-mss a":
			if c.If.TCPMSS != 1452 || c.New != "1452" {
				t.Fatalf("a: %+v", c)
			}
		case "tcp-mss a vlan 100":
			if c.If.TCPMSS != TCPMSSFromMTU || c.If.VID != 100 || c.New != "mtu" {
				t.Fatalf("a.100: %+v", c)
			}
		default:
			t.Fatalf("unexpected path %q", c.Path)
		}
	}
	// and back: clearing it is a change to 0, one per interface (a loop over
	// no changes at all would pass a check of the values alone)
	n := 0
	for _, c := range Diff(edited.Effective(), base.Effective()) {
		if c.Kind != KindTCPMSS {
			continue
		}
		n++
		if c.If.TCPMSS != 0 {
			t.Fatalf("clearing carries %d", c.If.TCPMSS)
		}
	}
	if n != 2 {
		t.Fatalf("%d tcp-mss changes clearing two interfaces, want 2", n)
	}
}

// set takes one value and delete none; activate and deactivate are not for it
// (they fell through to the set); a refused line changes nothing.
func TestTCPMSSSetForms(t *testing.T) {
	cfg, err := Parse("t", tcpMSSSample)
	if err != nil {
		t.Fatal(err)
	}
	before := Print(cfg)
	for _, l := range []string{
		"deactivate interfaces wan0 tcp-mss 1300",
		"activate interfaces wan0 tcp-mss 1250",
		"delete interfaces wan0 tcp-mss 1000",
		"set interfaces wan0 tcp-mss",
		"set interfaces wan0 tcp-mss 1300 1400",
	} {
		if err := ApplySet(cfg, l); err == nil {
			t.Errorf("%q accepted", l)
		}
	}
	if Print(cfg) != before {
		t.Fatalf("a refused line changed the config:\n%s", Print(cfg))
	}
	if err := ApplySet(cfg, "delete interfaces wan0 tcp-mss"); err != nil || cfg.Interfaces["wan0"].TCPMSS != 0 {
		t.Fatalf("delete: %v %d", err, cfg.Interfaces["wan0"].TCPMSS)
	}
}

// Given twice it is refused, on an interface and on a unit.
func TestTCPMSSGivenTwice(t *testing.T) {
	for _, text := range []string{
		"interfaces { a { driver afpacket; tcp-mss 1400; tcp-mss mtu; address 10.0.0.1/24; } }\nrouting { table main { } }\n",
		"interfaces { a { driver afpacket; vlan 5 { tcp-mss mtu; tcp-mss 1400; address 10.0.0.1/24; } } }\nrouting { table main { } }\n",
	} {
		if _, err := Parse("t", text); err == nil || !strings.Contains(err.Error(), "tcp-mss: given twice") {
			t.Errorf("%v", err)
		}
	}
}

// tcp-mss goes on an irb unit, not on the bare irb (applied live it landed on
// irb.0); and the bare irb's mtu, which its units inherit, has a range.
func TestTCPMSSOnIRB(t *testing.T) {
	const base = "interfaces { p0 { driver afpacket; bridge-domain lan; } irb { %s unit 0 { address 10.0.0.1/24; %s } } }\nbridge-domains { lan { l3-interface irb.0; } }\nrouting { table main { } }\n"
	mk := func(top, unit string) *Config {
		c, err := Parse("t", strings.Replace(strings.Replace(base, "%s", top, 1), "%s", unit, 1))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := Validate(mk("", "tcp-mss 1350;")); err != nil {
		t.Fatalf("on the unit: %v", err)
	}
	if err := Validate(mk("tcp-mss 1200;", "")); err == nil || !strings.Contains(err.Error(), "tcp-mss goes on a unit") {
		t.Fatalf("on the bare irb: %v", err)
	}
	c := mk("mtu 32;", "")
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "interface irb: mtu 32 out of range") {
		t.Fatalf("irb mtu 32 at commit: %v", err)
	}
	if warn, err := ValidateBoot(c.Effective()); err != nil || len(warn) == 0 {
		t.Fatalf("irb mtu 32 at boot: %q %v, want a warning and a boot", warn, err)
	}
}

func TestTCPMSSDiffNoChangeOnMTUOnly(t *testing.T) {
	base, _ := Parse("t", "interfaces { a { driver afpacket; mtu 1500; tcp-mss mtu; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	edited := base.Clone()
	edited.Interfaces["a"].MTU = 1492
	cs := Diff(base.Effective(), edited.Effective())
	if findKind(cs, KindTCPMSS) != nil || findKind(cs, KindMTU) == nil {
		t.Fatalf("an mtu-only edit: %+v", cs)
	}
}

// The bare irb is no interface: its mtu is what its units inherit. A change of
// it reaches a unit that has no mtu of its own, as that unit's change, and
// never one that has (diffed as an interface it went live to (irb, 0), which
// is unit 0, over that unit's 1300).
func TestIRBParentMTUChangeLeavesAUnitsOwn(t *testing.T) {
	mk := func(parent, unit string) *Config {
		c, err := Parse("t", "interfaces { p0 { driver afpacket; bridge-domain lan; } irb { mtu "+parent+"; unit 0 { address 10.0.0.1/24; "+unit+" tcp-mss mtu; } } }\nbridge-domains { lan { l3-interface irb.0; } }\nrouting { table main { } }\n")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	mtus := func(a, b *Config) (out []string) {
		for _, c := range Diff(a.Effective(), b.Effective()) {
			if c.Kind == KindMTU {
				out = append(out, c.Path+": "+c.Old+" -> "+c.New)
			}
		}
		return out
	}
	if got := mtus(mk("1500", "mtu 1300;"), mk("1450", "mtu 1300;")); len(got) != 0 {
		t.Fatalf("the unit has its own mtu, the parent's change is not its: %q", got)
	}
	got := mtus(mk("1500", ""), mk("1450", ""))
	if len(got) != 1 || !strings.Contains(got[0], "1500 -> 1450") {
		t.Fatalf("a unit that inherits: %q, want its one change", got)
	}
}

// A GRE tunnel's unset mtu is not 1500, and the plan does not say it is.
func TestGREMTUDefaultInThePlan(t *testing.T) {
	mk := func(mtu string) *Config {
		c, err := Parse("t", "interfaces { a { driver afpacket; address 192.0.2.1/24; } g { tunnel { source 192.0.2.1; destination 192.0.2.2; } "+mtu+" } }\nrouting { table main { } }\n")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := findKind(Diff(mk("mtu 1380;").Effective(), mk("").Effective()), KindMTU)
	if c == nil || c.Old != "1380" || strings.Contains(c.New, "default(1500)") || !strings.Contains(c.New, "encapsulation") {
		t.Fatalf("%+v", c)
	}
}

// A unit added with a tcp-mss says so in the plan.
func TestTCPMSSInANewUnitsPlanLine(t *testing.T) {
	base, _ := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\nrouting { table main { } }\n")
	with, err := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; vlan 20 { address 10.20.0.1/24; tcp-mss mtu; } } }\nrouting { table main { } }\n")
	if err != nil {
		t.Fatal(err)
	}
	c := findKind(Diff(base.Effective(), with.Effective()), KindVLAN)
	if c == nil || !strings.Contains(c.New, "tcp-mss=mtu") {
		t.Fatalf("%+v", c)
	}
}

// Only the mtu of the bare irb is kept out of its diff. A table set there is
// diffed as it was before (it must not vanish from the plan); what a table on
// the bare irb should mean is its own open question, not settled here.
func TestIRBParentTableChangeIsStillAChange(t *testing.T) {
	mk := func(top string) *Config {
		c, err := Parse("t", "interfaces { p0 { driver afpacket; bridge-domain lan; } irb { "+top+" unit 0 { address 10.0.0.1/24; } } }\nbridge-domains { lan { l3-interface irb.0; } }\nrouting { table main { } table blue { } }\n")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if cs := Diff(mk("").Effective(), mk("table blue;").Effective()); len(cs) == 0 {
		t.Fatal("a table on the bare irb: no change in the plan")
	}
}
