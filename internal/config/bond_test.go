package config

import (
	"strings"
	"testing"
)

const bondSample = `system { hostname t; }
interfaces {
    eth0 { driver afpacket; }
    eth1 { driver afpacket; }
    eth2 { driver afpacket; }
    bond0 { bond { member eth0; member eth1; } address 10.0.9.1/24; }
}
routing { table main { } }`

func TestBondParse(t *testing.T) {
	c, err := Parse("t", bondSample)
	if err != nil {
		t.Fatal(err)
	}
	b := c.Interfaces["bond0"]
	if b == nil || b.Bond == nil {
		t.Fatal("bond0 not parsed as a bond")
	}
	if len(b.Bond.Members) != 2 || b.Bond.Members[0] != "eth0" || b.Bond.Members[1] != "eth1" {
		t.Fatalf("members = %v, want [eth0 eth1]", b.Bond.Members)
	}
	if b.Driver != "" {
		t.Fatalf("a bond must have no driver, got %q", b.Driver)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("valid bond config rejected: %v", err)
	}
}

// TestBondPrintRoundTrip: the printer must emit the bond block, so a
// print->parse round-trip (candidate persistence, show config) keeps the bond
// (otherwise the interface reparses as driverless and fails validation).
func TestBondPrintRoundTrip(t *testing.T) {
	c, err := Parse("t", bondSample)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := Parse("t2", Print(c))
	if err != nil {
		t.Fatalf("reparse of printed config failed: %v\n%s", err, Print(c))
	}
	b := c2.Interfaces["bond0"]
	if b == nil || b.Bond == nil {
		t.Fatalf("bond lost in print->parse round-trip:\n%s", Print(c))
	}
	if len(b.Bond.Members) != 2 {
		t.Fatalf("members lost in round-trip: %v", b.Bond.Members)
	}
	if err := Validate(c2); err != nil {
		t.Fatalf("round-tripped config fails validation: %v", err)
	}
}

func TestBondValidateRejects(t *testing.T) {
	cases := []struct {
		name, src, want string
	}{
		{"nonexistent member",
			`system{hostname t;} interfaces{ eth0{driver afpacket;} bond0{bond{member eth9;}} } routing{table main{}}`,
			"does not exist"},
		{"member with its own address",
			`system{hostname t;} interfaces{ eth0{driver afpacket; address 10.0.0.1/24;} bond0{bond{member eth0;}} } routing{table main{}}`,
			"must not carry its own address"},
		{"member in two bonds",
			`system{hostname t;} interfaces{ eth0{driver afpacket;} bond0{bond{member eth0;}} bond1{bond{member eth0;}} } routing{table main{}}`,
			"already belongs to bond"},
		{"bond with a driver",
			`system{hostname t;} interfaces{ eth0{driver afpacket;} bond0{driver afpacket; bond{member eth0;}} } routing{table main{}}`,
			"takes no driver"},
		{"empty bond",
			`system{hostname t;} interfaces{ eth0{driver afpacket;} bond0{bond{}} } routing{table main{}}`,
			"at least one member"},
		{"member is virtual",
			`system{hostname t;} interfaces{ eth0{driver afpacket;} lo0{loopback{peer lo1;}} lo1{loopback{peer lo0;}} bond0{bond{member lo0;}} } routing{table main{}}`,
			"must be a physical interface"},
		{"min-links exceeds members",
			`system{hostname t;} interfaces{ eth0{driver afpacket;} eth1{driver afpacket;} bond0{bond{member eth0; member eth1; min-links 3;}} } routing{table main{}}`,
			"min-links 3 exceeds"},
		{"member with its own mac",
			`system{hostname t;} interfaces{ eth0{driver afpacket; mac 02:00:00:00:00:01;} bond0{bond{member eth0;}} } routing{table main{}}`,
			"must not carry"},
		{"member with its own mtu",
			`system{hostname t;} interfaces{ eth0{driver afpacket; mtu 9000;} bond0{bond{member eth0;}} } routing{table main{}}`,
			"must not carry"},
		{"member on a shared-memory driver",
			`system{hostname t;} interfaces{ eth0{driver memif; memif{ id 0; socket /run/x.sock; } mac 02:00:00:00:00:01;} bond0{bond{member eth0;}} } routing{table main{}}`,
			"kernel-netdev"},
		{"member deactivated",
			`system{hostname t;} interfaces{ inactive: eth0{driver afpacket;} bond0{bond{member eth0;}} } routing{table main{}}`,
			"must not be deactivated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.src)
			if err != nil { // some rejects are parse-time; accept either
				if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("parse err %q, want %q", err, tc.want)
				}
				return
			}
			err = Validate(c)
			if err == nil {
				t.Fatalf("%s: config accepted, want rejection containing %q", tc.name, tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: err %q, want %q", tc.name, err, tc.want)
			}
		})
	}
}

// TestBondVLANSubinterfaces: a bond may carry routed 802.1Q subinterfaces
// (bond0.<vid>); a bridged bond subinterface is rejected (not supported yet).
func TestBondVLANSubinterfaces(t *testing.T) {
	routed := `system{hostname t;} interfaces{
		eth0{driver afpacket;} eth1{driver afpacket;}
		bond0{ bond{ member eth0; member eth1; }
			vlan 100 { address 10.0.100.1/24; }
			vlan 200 { address 10.0.200.1/24; } } } routing{table main{}}`
	c, err := Parse("t", routed)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("a bond with routed VLAN subinterfaces was rejected: %v", err)
	}
	if b := c.Interfaces["bond0"]; b == nil || len(b.VLANs) != 2 {
		t.Fatalf("bond VLAN subinterfaces not parsed: %+v", c.Interfaces["bond0"])
	}
	bridged := `system{hostname t;} interfaces{
		eth0{driver afpacket;} eth1{driver afpacket;}
		bond0{ bond{ member eth0; member eth1; } vlan 30 { bridge-domain lan; } } }
		bridge-domains{ lan{} } routing{table main{}}`
	c2, err := Parse("t", bridged)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c2); err == nil || !strings.Contains(err.Error(), "cannot join a bridge domain") {
		t.Fatalf("a bridged bond subinterface should be rejected, got: %v", err)
	}
}

// TestBondBridgeMember: a bond may be a bridge member (L2, pure switching); a
// bridged bond may carry no address or subinterfaces of its own.
func TestBondBridgeMember(t *testing.T) {
	ok := `system{hostname t;} interfaces{
		eth0{driver afpacket;} eth1{driver afpacket;}
		bond0{ bond{ member eth0; member eth1; } bridge-domain lan; } }
		bridge-domains{ lan{} } routing{table main{}}`
	c, err := Parse("t", ok)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("a bridged bond (L2 member) was rejected: %v", err)
	}
	bad := `system{hostname t;} interfaces{
		eth0{driver afpacket;} eth1{driver afpacket;}
		bond0{ bond{ member eth0; member eth1; } bridge-domain lan; address 10.0.5.1/24; } }
		bridge-domains{ lan{} } routing{table main{}}`
	c2, err := Parse("t", bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c2); err == nil || !strings.Contains(err.Error(), "no address") {
		t.Fatalf("a bridged bond with an address should be rejected, got: %v", err)
	}
}

func TestBondSummaryDetectsMemberChange(t *testing.T) {
	mk := func(members string) *Config {
		src := `system{hostname t;} interfaces{
			eth0{driver afpacket;} eth1{driver afpacket;} eth2{driver afpacket;}
			bond0{bond{` + members + `} address 10.0.9.1/24;} } routing{table main{}}`
		c, err := Parse("t", src)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	hasBond := func(cs []Change) bool {
		for _, c := range cs {
			if c.Kind == KindBond {
				return true
			}
		}
		return false
	}
	old := mk("member eth0; member eth1;")
	if !hasBond(Diff(old, mk("member eth0; member eth1; member eth2;"))) {
		t.Error("adding a bond member was not detected as a KindBond change")
	}
	if !hasBond(Diff(old, mk("member eth0;"))) {
		t.Error("removing a bond member was not detected")
	}
	if hasBond(Diff(old, mk("member eth0; member eth1;"))) {
		t.Error("an identical member set spuriously reported a bond change")
	}
}

// TestBondVLANValidated: a bond's subinterfaces get the checks a port's do.
// The bond branch of Validate used to leave the interface loop before the
// per-VLAN rules, so every config below loaded.
func TestBondVLANValidated(t *testing.T) {
	bond := func(body string) string {
		return `system{hostname t;} interfaces{ eth0{driver afpacket;} eth1{driver afpacket;}
		bond0{ bond{ member eth0; member eth1; } ` + body + ` } } routing{table main{}}`
	}
	cases := []struct {
		name, src, want string
	}{
		{"vlan mtu out of range",
			bond(`vlan 5 { mtu 100000; address 10.5.0.1/24; }`),
			"interface bond0 vlan 5: mtu 100000 out of range"},
		{"vlan mtu above the bond's",
			bond(`mtu 1400; vlan 5 { mtu 1500; address 10.5.0.1/24; }`),
			"interface bond0 vlan 5: mtu 1500 exceeds the parent's mtu 1400"},
		{"vlan mtu above a bond left at the default",
			bond(`vlan 5 { mtu 9000; address 10.5.0.1/24; }`),
			"interface bond0 vlan 5: mtu 9000 exceeds the parent's mtu 1500"},
		{"vlan table that does not exist",
			bond(`vlan 5 { table nope; address 10.5.0.1/24; }`),
			`interface bond0 vlan 5: table "nope" does not exist`},
		{"vlan with IPv6 under the IPv6 minimum",
			bond(`vlan 5 { mtu 1000; address 2001:db8::1/64; }`),
			"interface bond0 vlan 5: effective mtu 1000 below the IPv6 minimum"},
		{"vlan inheriting a bond mtu under the IPv6 minimum",
			bond(`mtu 1000; vlan 5 { address 2001:db8::1/64; }`),
			"interface bond0 vlan 5: effective mtu 1000 below the IPv6 minimum"},
		{"the same address on two vlans",
			bond(`vlan 5 { address 10.5.0.1/24; } vlan 6 { address 10.5.0.1/24; }`),
			"interface bond0 vlan 6: duplicate address 10.5.0.1/24"},
		{"the same address on the bond and a vlan",
			bond(`address 10.5.0.1/24; vlan 5 { address 10.5.0.1/24; }`),
			"interface bond0 vlan 5: duplicate address 10.5.0.1/24"},
		{"the same address twice on the bond",
			bond(`address 10.5.0.1/24; address 10.5.0.1/24;`),
			"interface bond0: duplicate address 10.5.0.1/24"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse("t", tc.src)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(c.Effective())
			if err == nil {
				t.Fatalf("accepted, want a refusal containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %q, want %q", err, tc.want)
			}
		})
	}
	// What must still load: a jumbo bond with jumbo and smaller VLANs, a VLAN
	// in a table that exists, and a link-local shared by every VLAN.
	ok := `system{hostname t;} interfaces{ eth0{driver afpacket;} eth1{driver afpacket;}
		bond0{ bond{ member eth0; member eth1; } mtu 9000; address 10.0.0.1/24;
			vlan 5 { mtu 9000; address 10.5.0.1/24; address fe80::1/64; }
			vlan 6 { mtu 1400; table red; address 10.6.0.1/24; address fe80::1/64; }
			vlan 7 { address 2001:db8:7::1/64; } } }
		routing{ table main{} table red{} }`
	c, err := Parse("t", ok)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c.Effective()); err != nil {
		t.Fatalf("a valid bond with VLANs was refused: %v", err)
	}
}

func lacpConfig(t *testing.T, bond string) *Config {
	t.Helper()
	c, err := Parse("t", `system{hostname t;} interfaces{
		eth0{driver afpacket;} eth1{driver afpacket;}
		bond0{bond{member eth0; member eth1; `+bond+`} address 10.0.9.1/24;} } routing{table main{}}`)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The LACP settings parse, validate, print and come back the same.
func TestBondLACPRoundTrip(t *testing.T) {
	c := lacpConfig(t, "lacp passive; lacp-rate slow; lacp-system-priority 100; min-links 2;")
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	b := c.Interfaces["bond0"].Bond
	if b.LACP != LACPPassive || b.LACPRate != LACPSlow || b.LACPSystemPriority != 100 || b.MinLinks != 2 {
		t.Fatalf("parsed %+v", b)
	}
	out := Print(c)
	want := "bond { member eth0; member eth1; lacp passive; lacp-rate slow; lacp-system-priority 100; min-links 2; }"
	if !strings.Contains(out, want) {
		t.Fatalf("printed config lacks %q:\n%s", want, out)
	}
	c2, err := Parse("t2", out)
	if err != nil {
		t.Fatal(err)
	}
	if got := *c2.Interfaces["bond0"].Bond; got.LACP != b.LACP || got.LACPRate != b.LACPRate ||
		got.LACPSystemPriority != b.LACPSystemPriority || got.MinLinks != b.MinLinks {
		t.Fatalf("round trip changed the bond: %+v", got)
	}
	if cs := Diff(c, c2); len(cs) != 0 {
		t.Fatalf("a printed and reparsed config differs from itself: %v", cs)
	}
	// A static bond prints as before: no LACP words at all.
	if out := Print(lacpConfig(t, "")); strings.Contains(out, "lacp") {
		t.Fatalf("a static bond prints LACP settings:\n%s", out)
	}
	// A clone carries the settings.
	if got := *c.Clone().Interfaces["bond0"].Bond; got.LACP != LACPPassive || got.LACPRate != LACPSlow || got.LACPSystemPriority != 100 {
		t.Fatalf("clone lost the LACP settings: %+v", got)
	}
}

func TestBondLACPRejects(t *testing.T) {
	for _, tc := range []struct{ bond, want string }{
		{"lacp on;", "expected active or passive"},
		{"lacp active; lacp-rate medium;", "expected fast or slow"},
		{"lacp active; lacp-system-priority 0;", "expected 1-65535"},
		{"lacp active; lacp-system-priority 65536;", "expected 1-65535"},
		{"lacp-rate fast;", "need `lacp active` or `lacp passive`"},
		{"lacp-system-priority 5;", "need `lacp active` or `lacp passive`"},
	} {
		c, err := Parse("t", `system{hostname t;} interfaces{ eth0{driver afpacket;} bond0{bond{member eth0; `+tc.bond+`}} } routing{table main{}}`)
		if err == nil {
			err = Validate(c)
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: got %v, want an error containing %q", tc.bond, err, tc.want)
		}
	}
	// Values that can only arrive through the API (JSON) are refused too.
	c := lacpConfig(t, "")
	c.Interfaces["bond0"].Bond.LACP = "on"
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "expected active or passive") {
		t.Errorf("lacp \"on\" set in the model: %v", err)
	}
}

// Every bond setting is a live bond change, and none of them restarts a port.
func TestBondSettingsAreLiveChanges(t *testing.T) {
	old := lacpConfig(t, "")
	for _, next := range []string{
		"min-links 2;",
		"lacp active;",
		"lacp active; lacp-rate slow;",
		"lacp active; lacp-system-priority 7;",
	} {
		cs := Diff(old, lacpConfig(t, next))
		if len(cs) != 1 || cs[0].Kind != KindBond {
			t.Errorf("%q: changes %v, want exactly one bond change", next, cs)
		}
	}
	if cs := Diff(lacpConfig(t, "lacp active;"), lacpConfig(t, "lacp passive;")); len(cs) != 1 || cs[0].Kind != KindBond {
		t.Errorf("active to passive: changes %v, want one bond change", cs)
	}
}
