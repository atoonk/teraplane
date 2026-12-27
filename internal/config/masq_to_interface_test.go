package config

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

// masqIfBase is a router with a WAN in dhcp, a VLAN, a bond and an irb unit in
// dhcp, a WAN with static addresses, and a LAN; body is the nat section.
func masqIfText(body string) string {
	return `system { hostname t; }
interfaces {
    lan { driver afpacket; address 10.0.0.1/24; nat inside; }
    lan2 { driver afpacket; address 10.1.0.1/24; nat inside; }
    wan { driver afpacket; dhcp; nat outside; }
    wan2 { driver afpacket; address 198.51.100.1/24; address 198.51.100.2/24; nat outside; }
    gre0 { tunnel { source 10.0.0.1; destination 10.0.0.9; } nat outside; }
    v6only { driver afpacket; address 2001:db8::1/64; }
    eth0 { driver afpacket; vlan 100 { dhcp; } }
    eth5 { driver afpacket; }
    eth6 { driver afpacket; }
    bond0 { dhcp; bond { member eth5; member eth6; } }
    eth1 { driver afpacket; bridge-domain bd1; }
    irb { unit 10 { dhcp; } }
}
bridge-domains { bd1 { l3-interface irb.10; } }
routing { table main { } table t2 { } }
nat { ` + body + ` }
`
}

func masqIfCfg(t *testing.T, body string) *Config {
	t.Helper()
	c, err := Parse("t", masqIfText(body))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMasqToInterfaceParsePrintRoundTrip(t *testing.T) {
	for _, ref := range []string{"wan", "eth0.100", "bond0", "irb.10", "wan2"} {
		c := masqIfCfg(t, "masquerade lan { from 10.0.0.0/24; to interface "+ref+"; }")
		r := c.NAT.Masquerade["lan"]
		if r.ToInterface != ref || r.To.IsValid() {
			t.Fatalf("%s: %+v", ref, r)
		}
		out := Print(c)
		if !strings.Contains(out, "to interface "+ref+";") {
			t.Fatalf("%s: not printed:\n%s", ref, out)
		}
		c2, err := Parse("t", out)
		if err != nil || Print(c2) != out {
			t.Fatalf("%s: round trip: %v\n%s", ref, err, out)
		}
		if err := Validate(c); err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
	}
}

func TestMasqToTwiceAnyForm(t *testing.T) {
	text := func(a, b string) string {
		return masqIfText("masquerade lan { from 10.0.0.0/24; " + a + "; " + b + "; }")
	}
	_, err := Parse("t", text("to 203.0.113.1", "to interface wan"))
	if err == nil || !strings.Contains(err.Error(), "to: given twice in masquerade lan") {
		t.Fatalf("Parse: %v", err)
	}
	c, notes, err := ParseBoot("t", text("to 203.0.113.1", "to interface wan"))
	if err != nil || len(notes) != 1 {
		t.Fatalf("ParseBoot: %v %v", err, notes)
	}
	if r := c.NAT.Masquerade["lan"]; r.ToInterface != "wan" || r.To.IsValid() {
		t.Fatalf("last one not used: %+v", r)
	}
	c, notes, err = ParseBoot("t", text("to interface wan", "to 203.0.113.1"))
	if err != nil || len(notes) != 1 {
		t.Fatalf("ParseBoot: %v %v", err, notes)
	}
	if r := c.NAT.Masquerade["lan"]; r.ToInterface != "" || r.To != netip.MustParseAddr("203.0.113.1") {
		t.Fatalf("last one not used: %+v", r)
	}
}

func TestMasqJSONShapes(t *testing.T) {
	one := Masquerade{From: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, To: netip.MustParseAddr("203.0.113.1")}
	b, _ := json.Marshal(one)
	if string(b) != `{"from":"10.0.0.0/24","to":"203.0.113.1"}` {
		t.Fatalf("address form changed: %s", b)
	}
	two := Masquerade{From: one.From, ToInterface: "wan"}
	b, _ = json.Marshal(two)
	if string(b) != `{"from":"10.0.0.0/24","to-interface":"wan"}` {
		t.Fatalf("interface form: %s", b)
	}
	var back Masquerade
	if err := json.Unmarshal(b, &back); err != nil || back.ToInterface != "wan" || back.To.IsValid() {
		t.Fatalf("read back: %v %+v", err, back)
	}
	if err := json.Unmarshal([]byte(`{"from":"10.0.0.0/24","to":"203.0.113.1"}`), &back); err != nil || back.To != one.To {
		t.Fatalf("old form: %v %+v", err, back)
	}
	if err := json.Unmarshal([]byte(`{"from":"10.0.0.0/24","to-interface":"wan","bogus":1}`), &back); err == nil {
		t.Fatal("an unknown field is accepted")
	}
}

func TestMasqSetPathToInterface(t *testing.T) {
	c := masqIfCfg(t, "masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }")
	if err := ApplySet(c, "set nat masquerade lan to interface wan"); err != nil {
		t.Fatal(err)
	}
	if r := c.NAT.Masquerade["lan"]; r.ToInterface != "wan" || r.To.IsValid() {
		t.Fatalf("%+v", r)
	}
	if err := ApplySet(c, "set nat masquerade lan to 203.0.113.9"); err != nil {
		t.Fatal(err)
	}
	if r := c.NAT.Masquerade["lan"]; r.ToInterface != "" || r.To != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("%+v", r)
	}
	if err := ApplySet(c, "set nat masquerade lan to interface"); err == nil || !strings.Contains(err.Error(), "name the interface") {
		t.Fatalf("to interface with no name: %v", err)
	}
	if r := c.NAT.Masquerade["lan"]; r.To != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("the refused set changed the rule: %+v", r)
	}
	if err := ApplySet(c, "delete nat masquerade lan to"); err == nil {
		t.Fatal("delete of to accepted")
	}
	// A new rule can be made with the interface form alone.
	if err := ApplySet(c, "set nat masquerade b from 10.1.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if err := ApplySet(c, "set nat masquerade b to interface wan2"); err != nil {
		t.Fatal(err)
	}
	if r := c.NAT.Masquerade["b"]; r.ToInterface != "wan2" {
		t.Fatalf("%+v", r)
	}
}

func TestMasqToInterfaceValidate(t *testing.T) {
	cases := map[string]struct{ body, want string }{
		"ok":     {"masquerade a { from 10.0.0.0/24; to interface wan; }", ""},
		"static": {"masquerade a { from 10.0.0.0/24; to interface wan2; }", ""},
		// A GRE tunnel is unnumbered: nothing to translate behind.
		"gre":      {"masquerade a { from 10.0.0.0/24; to interface gre0; }", "to interface gre0 has no IPv4 address and no dhcp"},
		"missing":  {"masquerade a { from 10.0.0.0/24; to interface nope; }", "to interface nope does not exist"},
		"no vlan":  {"masquerade a { from 10.0.0.0/24; to interface eth0.200; }", "to interface eth0.200 does not exist"},
		"irb bare": {"masquerade a { from 10.0.0.0/24; to interface irb; }", "to interface irb has no IPv4 address and no dhcp"},
		"v6 only":  {"masquerade a { from 10.0.0.0/24; to interface v6only; }", "to interface v6only has no IPv4 address and no dhcp"},
		"same table twice": {"masquerade a { from 10.0.0.0/24; to interface wan; } masquerade b { from 10.1.0.0/24; to interface wan; }",
			"already masqueraded by a in the same table"},
		"two tables": {"masquerade a { from 10.0.0.0/24; in-table main; to interface wan; } masquerade b { from 10.1.0.0/24; in-table t2; to interface wan; }", ""},
		"static clash": {"masquerade a { from 10.0.0.0/24; to 198.51.100.1; } masquerade b { from 10.1.0.0/24; to interface wan2; }",
			"external 198.51.100.1 already masqueraded by a"},
		"static-nat clash": {"static-nat s { internal 10.0.0.5; external 198.51.100.1; } masquerade b { from 10.1.0.0/24; to interface wan2; }",
			"is a 1:1 static-nat external"},
	}
	for name, tc := range cases {
		c := masqIfCfg(t, tc.body)
		err := Validate(c)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	// Both given: only a config built another way can have it.
	c := masqIfCfg(t, "masquerade a { from 10.0.0.0/24; to interface wan; }")
	c.NAT.Masquerade["a"].To = netip.MustParseAddr("203.0.113.1")
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "to and to interface are exclusive") {
		t.Errorf("both: %v", err)
	}
}

func TestMasqToInterfaceReferencedInterfaceGoes(t *testing.T) {
	c := masqIfCfg(t, "masquerade a { from 10.0.0.0/24; to interface wan; }")
	for _, l := range []string{"delete interfaces wan", "deactivate interfaces wan"} {
		d := c.Clone()
		if err := ApplySet(d, l); err != nil {
			t.Fatal(l, err)
		}
		if err := Validate(d); err == nil || !strings.Contains(err.Error(), "masquerade a: to interface wan does not exist") {
			t.Errorf("%s: %v", l, err)
		}
	}
	// dhcp removed: the interface has neither.
	d := c.Clone()
	if err := ApplySet(d, "delete interfaces wan dhcp"); err != nil {
		t.Fatal(err)
	}
	if err := Validate(d); err == nil || !strings.Contains(err.Error(), "to interface wan has no IPv4 address and no dhcp") {
		t.Errorf("dhcp deleted: %v", err)
	}
}

func TestMasqDiffNamesTo(t *testing.T) {
	a := masqIfCfg(t, "masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }")
	b := masqIfCfg(t, "masquerade lan { from 10.0.0.0/24; to interface wan; }")
	has := func(x, y *Config, want string) {
		t.Helper()
		for _, ch := range Diff(x, y) {
			if ch.Kind == KindNAT && strings.Contains(ch.New, want) {
				return
			}
		}
		t.Errorf("no NAT change says %q: %+v", want, Diff(x, y))
	}
	has(a, b, "masquerade lan to 203.0.113.1 -> interface wan")
	has(b, a, "masquerade lan to interface wan -> 203.0.113.1")
}

// A unit 0 is a unit, not the device: VRRPAt reads its group, not the
// device's (IfRef answers both; the reference says which).
func TestVRRPAtUnitZero(t *testing.T) {
	c := &Config{Interfaces: map[string]*Interface{
		"irb": {
			VRRP: map[uint8]*VRRPGroup{1: {}},
			VLANs: map[uint16]*Subinterface{0: {
				Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")},
				VRRP:  map[uint8]*VRRPGroup{7: {}},
			}},
		},
	}}
	if g, lif, _ := VRRPAt(c, "irb.0", 7); g == nil || lif != (LogicalIf{Device: "irb", VLAN: 0}) {
		t.Errorf("irb.0 group 7: %v %v, want the unit's", g, lif)
	}
	if g, _, _ := VRRPAt(c, "irb.0", 1); g != nil {
		t.Error("irb.0 answered with the device's group 1")
	}
	if g, _, _ := VRRPAt(c, "irb", 1); g == nil {
		t.Error("irb group 1: not found")
	}
}

// An interface has a lease or an IPv4 address, never both (the validator
// refuses it), so "the lease, else the configured address" has no case where a
// rule could read both; a v6-only address beside dhcp is not an address for it.
func TestMasqToInterfaceDhcpAndIPv4AreExclusive(t *testing.T) {
	text := func(addr string) string {
		return `interfaces {
    lan { driver afpacket; address 10.0.0.1/24; nat inside; }
    wan { driver afpacket; dhcp; ` + addr + ` nat outside; }
}
routing { table main { } }
nat { masquerade a { from 10.0.0.0/24; to interface wan; } }`
	}
	c, err := Parse("t", text("address 198.51.100.2/24;"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "are exclusive") {
		t.Errorf("dhcp with an IPv4 address: %v", err)
	}
	c, err = Parse("t", text("address 2001:db8::2/64;"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Errorf("dhcp with an IPv6 address: %v", err)
	}
	if got := masqStaticTo(c, c.NAT.Masquerade["a"]); got.IsValid() {
		t.Errorf("masqStaticTo = %s on a leased interface", got)
	}
}
