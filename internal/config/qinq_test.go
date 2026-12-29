package config

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/wire"
)

// A routed unit behind two tags is a `vlan` inside a `service-vlan`: the
// container is the outer tag, the unit's `vlan` the inner one. A plain `vlan`
// is exactly one 802.1Q tag, as it always was.
const qinqConf = `
interfaces {
    wan0 {
        driver afpacket;
        vlan 101 { address 198.51.101.1/24; }
        service-vlan 100 {
            # the first customer
            vlan 20 {
                address 192.0.2.1/24;
                mtu 1400;
            }
            inactive: vlan 30 {
                address 192.0.3.1/24;
            }
        }
        # q-tagged
        service-vlan 300 {
            protocol 802.1q;
            vlan 10 { address 192.0.4.1/24; }
        }
        inactive: service-vlan 400 {
            vlan 10 { address 192.0.5.1/24; }
        }
    }
}
`

func TestQinQRoundTrip(t *testing.T) {
	c := mustParse(t, qinqConf)
	ifc := c.Interfaces["wan0"]
	vl := ifc.VLANs
	if len(vl) != 5 || vl[wire.Stacked(100, 20)] == nil || vl[wire.Stacked(100, 30)] == nil || vl[101] == nil ||
		vl[wire.Stacked(300, 10)] == nil || vl[wire.Stacked(400, 10)] == nil {
		t.Fatalf("units = %v", SortedVIDs(vl))
	}
	if s := vl[wire.Stacked(100, 20)]; s.Comment != "the first customer" || s.MTU != 1400 || s.Addrs[0].String() != "192.0.2.1/24" {
		t.Fatalf("100.20 = %+v", s)
	}
	if !vl[wire.Stacked(100, 30)].Inactive || vl[wire.Stacked(100, 20)].Inactive {
		t.Fatal("inactive flags are per pair")
	}
	sv := ifc.ServiceVLANs
	if len(sv) != 3 || sv[100].Protocol != "" || sv[300].Protocol != "802.1q" || sv[300].Comment != "q-tagged" ||
		sv[100].Inactive || !sv[400].Inactive {
		t.Fatalf("service-vlans = %+v %+v %+v", sv[100], sv[300], sv[400])
	}

	out := Print(c)
	want := "        vlan 101 {\n            address 198.51.101.1/24;\n        }\n" +
		"        service-vlan 100 {\n" +
		"            # the first customer\n            vlan 20 {\n                address 192.0.2.1/24;\n                mtu 1400;\n            }\n" +
		"            inactive: vlan 30 {\n                address 192.0.3.1/24;\n            }\n        }\n" +
		"        # q-tagged\n        service-vlan 300 {\n            protocol 802.1q;\n            vlan 10 {\n"
	if !strings.Contains(out, want) {
		t.Fatalf("printed:\n%s\nwant it to contain:\n%s", out, want)
	}
	if !strings.Contains(out, "        inactive: service-vlan 400 {\n") {
		t.Fatalf("an inactive service-vlan is printed inactive:\n%s", out)
	}
	if err := ReadsBack(out); err != nil {
		t.Fatalf("what Print wrote does not read back: %v", err)
	}
	if again := Print(mustParse(t, out)); again != out {
		t.Fatalf("print is not stable:\n%s\n--\n%s", out, again)
	}

	b, err := json.Marshal(c)
	if err != nil || !strings.Contains(string(b), `"100.20":`) || !strings.Contains(string(b), `"101":`) || !strings.Contains(string(b), `"serviceVlans"`) {
		t.Fatalf("json = %s, %v", b, err)
	}
	var back Config
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Interfaces["wan0"].VLANs, vl) || !reflect.DeepEqual(back.Interfaces["wan0"].ServiceVLANs, sv) {
		t.Fatal("JSON round trip changed the units")
	}

	// A pair that arrives as JSON without its container prints under a default
	// one: the daemon reads a candidate back through Print.
	bare := New()
	bare.Interfaces["wan0"] = &Interface{Driver: "afpacket", VLANs: map[wire.VLAN]*Subinterface{
		wire.Stacked(100, 20): {Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}}}
	if p := Print(bare); !strings.Contains(p, "service-vlan 100 {\n            vlan 20 {") {
		t.Fatalf("a pair with no container prints under one:\n%s", p)
	}
	if _, err := Parse("t", Print(bare)); err != nil {
		t.Fatal(err)
	}
	// An empty container and the default protocol both survive and read back.
	e := mustParse(t, "interfaces { wan0 { driver afpacket; service-vlan 7 { protocol 802.1ad; } service-vlan 8 { } } }")
	if p := Print(e); !strings.Contains(p, "service-vlan 7 {\n        }") || !strings.Contains(p, "service-vlan 8 {\n        }") || strings.Contains(p, "protocol") {
		t.Fatalf("protocol 802.1ad is the default and is not printed:\n%s", p)
	}
}

func TestQinQSetPath(t *testing.T) {
	c := &Config{Interfaces: map[string]*Interface{}}
	apply := func(line string) error { return ApplySet(c, line) }
	vl := func() map[wire.VLAN]*Subinterface { return c.Interfaces["wan0"].VLANs }
	sv := func() map[uint16]*ServiceVLAN { return c.Interfaces["wan0"].ServiceVLANs }

	if err := apply("set interfaces wan0 service-vlan 100 vlan 20 address 192.0.2.1/24"); err != nil {
		t.Fatal(err)
	}
	if sv()[100] == nil || vl()[wire.Stacked(100, 20)] == nil || len(vl()) != 1 {
		t.Fatalf("set creates the container and the pair, got %v %v", sv(), SortedVIDs(vl()))
	}
	apply("set interfaces wan0 service-vlan 100 vlan 30 address 192.0.3.1/24")
	apply("set interfaces wan0 service-vlan 101 vlan 20 address 192.0.4.1/24")
	apply("set interfaces wan0 vlan 100 address 198.51.100.1/24")
	if err := apply("set interfaces wan0 service-vlan 100 protocol 802.1q"); err != nil || sv()[100].Protocol != "802.1q" {
		t.Fatalf("protocol: %v", err)
	}
	if err := apply("delete interfaces wan0 service-vlan 100 protocol"); err != nil || sv()[100].Protocol != "" {
		t.Fatalf("delete protocol is back to 802.1ad: %v", err)
	}
	apply("set interfaces wan0 service-vlan 100 protocol 802.1q")
	if err := apply("delete interfaces wan0 service-vlan 100 protocol 802.1q"); err != nil || sv()[100].Protocol != "" {
		t.Fatalf("delete protocol with its value, like the other leaves: %v", err)
	}
	apply("set interfaces wan0 service-vlan 100 protocol 802.1q")
	for _, v := range []string{"802.1ad", "bogus", "802.1q extra"} {
		if err := apply("delete interfaces wan0 service-vlan 100 protocol " + v); err == nil || sv()[100].Protocol != "802.1q" {
			t.Fatalf("delete protocol %s while it is 802.1q: %v, protocol %q: only the value in place is deleted", v, err, sv()[100].Protocol)
		}
	}
	apply("delete interfaces wan0 service-vlan 100 protocol 802.1q")
	if err := apply("delete interfaces wan0 service-vlan 100 protocol 802.1ad"); err != nil || sv()[100].Protocol != "" {
		t.Fatalf("delete protocol 802.1ad, the default in place: %v", err)
	}

	if err := apply("deactivate interfaces wan0 service-vlan 100 vlan 20"); err != nil || !vl()[wire.Stacked(100, 20)].Inactive || sv()[100].Inactive {
		t.Fatalf("deactivate the pair only: %v", err)
	}
	apply("activate interfaces wan0 service-vlan 100 vlan 20")
	if vl()[wire.Stacked(100, 20)].Inactive {
		t.Fatal("activate")
	}
	if err := apply("deactivate interfaces wan0 service-vlan 100"); err != nil || !sv()[100].Inactive || vl()[wire.Stacked(100, 20)].Inactive || vl()[100].Inactive {
		t.Fatalf("deactivate the container: its own flag, not its pairs' nor vlan 100's: %v", err)
	}
	apply("activate interfaces wan0 service-vlan 100")
	if err := apply("delete interfaces wan0 service-vlan 100 vlan 20"); err != nil || vl()[wire.Stacked(100, 20)] != nil || sv()[100] == nil || vl()[wire.Stacked(100, 30)] == nil {
		t.Fatalf("delete one pair keeps the container and the other pair: %v %v", err, SortedVIDs(vl()))
	}
	if err := apply("delete interfaces wan0 service-vlan 100 vlan 20"); err == nil || !strings.Contains(err.Error(), "no vlan 100.20 on wan0") {
		t.Fatalf("delete of an absent pair: %v", err)
	}
	apply("delete interfaces wan0 service-vlan 100 vlan 30")
	if sv()[100] == nil {
		t.Fatal("deleting the last pair leaves the container")
	}
	apply("set interfaces wan0 service-vlan 100 vlan 20 address 192.0.2.1/24")
	if err := apply("delete interfaces wan0 vlan 100"); err != nil || sv()[100] == nil || vl()[wire.Stacked(100, 20)] == nil || vl()[100] != nil {
		t.Fatalf("delete vlan 100 leaves service-vlan 100: %v", err)
	}
	if err := apply("delete interfaces wan0 service-vlan 100"); err != nil || sv()[100] != nil || vl()[wire.Stacked(100, 20)] != nil || vl()[wire.Stacked(101, 20)] == nil {
		t.Fatalf("deleting the container deletes its pairs and no others: %v %v", err, SortedVIDs(vl()))
	}
	if err := apply("delete interfaces wan0 service-vlan 100"); err == nil || !strings.Contains(err.Error(), "no service-vlan 100 on wan0") {
		t.Fatalf("delete of an absent container: %v", err)
	}
	for _, bad := range []string{
		"set interfaces wan0 service-vlan 100 vlan 20 vlan 5 address 192.0.2.9/24", // a third level
		"set interfaces wan0 service-vlan 100 vlan 0 address 192.0.2.9/24",
		"set interfaces wan0 service-vlan 100 vlan 4095 address 192.0.2.9/24",
		"set interfaces wan0 service-vlan 0 vlan 20 address 192.0.2.9/24",
		"set interfaces wan0 service-vlan 4095 vlan 20 address 192.0.2.9/24",
		"set interfaces wan0 service-vlan 100 address 192.0.2.9/24", // none on the container
		"set interfaces wan0 service-vlan 100 mtu 1500",
		"set interfaces wan0 service-vlan 100 protocol 0x9100",
		"set interfaces wan0 service-vlan 100 protocol",
		"set interfaces wan0 vlan 100 vlan 20 address 192.0.2.9/24", // the old spelling
		"set interfaces wan0 vlan 100 service-vlan 20 address 192.0.2.9/24",
		"set interfaces wan0 service-vlan 100 service-vlan 5 vlan 20",
		"set interfaces irb service-vlan 100 vlan 20 address 192.0.2.9/24", // not on an irb
	} {
		if err := apply(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	// A refused statement does not leave the container it named behind.
	for _, bad := range []string{
		"set interfaces wan0 service-vlan 7 mtu 1500",
		"set interfaces wan0 service-vlan 7 protocol 0x9100",
		"set interfaces wan0 service-vlan 7 vlan 20 bogus",
	} {
		if err := apply(bad); err == nil || sv()[7] != nil || vl()[wire.Stacked(7, 20)] != nil {
			t.Errorf("%q: err %v, container left behind: %v, unit left behind: %v", bad, err, sv()[7] != nil, vl()[wire.Stacked(7, 20)] != nil)
		}
	}
}

func TestQinQParseRefuses(t *testing.T) {
	for _, c := range []struct{ name, body, msg string }{
		{"three levels", "service-vlan 100 { vlan 20 { vlan 5 { address 10.0.0.1/24; } } }", `unknown vlan statement "vlan"`},
		{"vlan in vlan", "vlan 100 { vlan 20 { address 10.0.0.1/24; } }", `unknown vlan statement "vlan"`},
		{"duplicate pair", "service-vlan 100 { vlan 20 { address 10.0.0.1/24; } vlan 20 { address 10.0.1.1/24; } }", "duplicate vlan 100.20"},
		{"duplicate container", "service-vlan 100 { } service-vlan 100 { }", "duplicate service-vlan 100"},
		{"customer 0", "service-vlan 100 { vlan 0 { address 10.0.0.1/24; } }", `bad VLAN id "0"`},
		{"customer 4095", "service-vlan 100 { vlan 4095 { address 10.0.0.1/24; } }", `bad VLAN id "4095"`},
		{"service 0", "service-vlan 0 { vlan 20 { address 10.0.0.1/24; } }", `bad service-vlan id "0"`},
		{"service 4095", "service-vlan 4095 { }", `bad service-vlan id "4095"`},
		{"address on the container", "service-vlan 100 { address 10.0.0.1/24; }", `unknown service-vlan statement "address"`},
		{"mtu on the container", "service-vlan 100 { mtu 1500; }", `unknown service-vlan statement "mtu"`},
		{"service-vlan in a service-vlan", "service-vlan 100 { service-vlan 5 { } }", `unknown service-vlan statement "service-vlan"`},
		{"service-vlan in a vlan", "vlan 100 { service-vlan 5 { } }", `unknown vlan statement "service-vlan"`},
		{"unit in a service-vlan", "service-vlan 100 { unit 1 { address 10.0.0.1/24; } }", `unknown service-vlan statement "unit"`},
		{"protocol 0x9100", "service-vlan 100 { protocol 0x9100; }", `protocol: expected 802.1ad or 802.1q, got "0x9100"`},
		{"protocol twice", "service-vlan 100 { protocol 802.1q; protocol 802.1q; }", "protocol: given twice on service-vlan 100"},
		{"no block", "service-vlan 100;", "expected: service-vlan <id> { ... }"},
	} {
		_, err := Parse("t", "interfaces { wan0 { driver afpacket; "+c.body+" } }")
		if err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: error %v, want one containing %q", c.name, err, c.msg)
		}
	}
	_, err := Parse("t", "interfaces { irb { service-vlan 1 { vlan 20 { address 10.0.0.1/24; } } } }")
	if err == nil || !strings.Contains(err.Error(), "service-vlan is not allowed on irb") {
		t.Errorf("a service-vlan on irb: %v", err)
	}
}

// A service-vlan that is deactivated takes its pairs out of the effective
// config; deactivating vlan 100 beside it takes out nothing of it.
func TestQinQEffective(t *testing.T) {
	c := mustParse(t, qinqConf)
	e := c.Effective().Interfaces["wan0"]
	got := SortedVIDs(e.VLANs)
	if len(got) != 3 || got[0] != wire.Stacked(100, 20) || got[1] != 101 || got[2] != wire.Stacked(300, 10) {
		t.Fatalf("effective units = %v: the inactive pair 100.30 and the inactive service-vlan 400 are out", got)
	}
	if e.ServiceVLANs[400] != nil || e.ServiceVLANs[100] == nil {
		t.Fatalf("effective service-vlans = %v", e.ServiceVLANs)
	}
	if len(c.Interfaces["wan0"].VLANs) != 5 || len(c.Interfaces["wan0"].ServiceVLANs) != 3 {
		t.Fatal("Effective changed the source")
	}
	// Both flags are the operator's own: the container's does not touch its pairs'.
	c.Interfaces["wan0"].ServiceVLANs[100].Inactive = true
	if got := SortedVIDs(c.Effective().Interfaces["wan0"].VLANs); len(got) != 2 {
		t.Fatalf("service-vlan 100 inactive: %v", got)
	}
	if c.Interfaces["wan0"].VLANs[wire.Stacked(100, 20)].Inactive {
		t.Fatal("the pair's own flag is kept")
	}
	c = mustParse(t, qinqConf)
	ifc := c.Interfaces["wan0"]
	ifc.VLANs[101].Inactive = true
	if !ifc.UnitInactive(101) || ifc.UnitInactive(wire.Stacked(100, 20)) || !ifc.UnitInactive(wire.Stacked(100, 30)) || !ifc.UnitInactive(wire.Stacked(400, 10)) {
		t.Fatal("UnitInactive: own flag or the container's")
	}
}

// The mark on the outer tag follows the container's protocol and is added only
// where a unit enters the dataplane.
func TestInterfaceTags(t *testing.T) {
	c := mustParse(t, qinqConf)
	ifc := c.Interfaces["wan0"]
	for v, want := range map[wire.VLAN]bool{
		wire.Stacked(100, 20): false, wire.Stacked(300, 10): true, 101: false, 0: false,
	} {
		if got := ifc.Tags(v); got.OuterIs8021Q() != want || got.Compare(v) != 0 || got.IsStacked() != v.IsStacked() {
			t.Errorf("Tags(%v) = %#x, outer 802.1Q %v, want %v", v, uint32(got), got.OuterIs8021Q(), want)
		}
	}
}

func TestResolveIfRef(t *testing.T) {
	c := mustParse(t, `
interfaces {
    wan0 { driver afpacket; service-vlan 100 { vlan 20 { address 10.0.0.1/24; } } }
    vlan.2154 { driver afpacket; service-vlan 7 { vlan 8 { address 10.0.1.1/24; } } }
    irb { unit 0 { address 10.0.2.1/24; } }
}
`)
	for ref, want := range map[string]struct {
		lif LogicalIf
		sub bool
	}{
		"wan0":          {LogicalIf{Device: "wan0"}, false},
		"wan0.100":      {LogicalIf{Device: "wan0", VLAN: 100}, true},
		"wan0.100.20":   {LogicalIf{Device: "wan0", VLAN: wire.Stacked(100, 20)}, true},
		"vlan.2154":     {LogicalIf{Device: "vlan.2154"}, false},
		"vlan.2154.7":   {LogicalIf{Device: "vlan.2154", VLAN: 7}, true},
		"vlan.2154.7.8": {LogicalIf{Device: "vlan.2154", VLAN: wire.Stacked(7, 8)}, true},
		"irb.0":         {LogicalIf{Device: "irb"}, true},
		"nope.1":        {LogicalIf{Device: "nope", VLAN: 1}, true},
		"nope":          {LogicalIf{Device: "nope"}, false},
	} {
		if lif, sub := ResolveIfRef(c, ref); lif != want.lif || sub != want.sub {
			t.Errorf("ResolveIfRef(%q) = %+v, %v; want %+v, %v", ref, lif, sub, want.lif, want.sub)
		}
	}
	// VRRPAt takes the same names.
	c.Interfaces["wan0"].VLANs[wire.Stacked(100, 20)].VRRP = map[uint8]*VRRPGroup{1: {}}
	if g, lif, _ := VRRPAt(c, "wan0.100.20", 1); g == nil || lif.VLAN != wire.Stacked(100, 20) {
		t.Fatalf("VRRPAt(wan0.100.20) = %v, %+v", g, lif)
	}
}

// A pair's mtu: its own, else the port's: a service-vlan has none to give.
func TestQinQInheritsMTU(t *testing.T) {
	c := mustParse(t, `
interfaces { wan0 { driver afpacket; mtu 1600;
    vlan 100 { mtu 1400; }
    service-vlan 100 { vlan 20 { mtu 1500; } vlan 30 { address 10.0.0.1/24; } }
} }
`)
	ifc := c.Interfaces["wan0"]
	for v, want := range map[wire.VLAN]int{
		wire.Stacked(100, 20): 1500, wire.Stacked(100, 30): 1600, 100: 1400,
	} {
		if got := ifc.UnitMTU(v); got != want {
			t.Errorf("UnitMTU(%v) = %d, want %d", v, got, want)
		}
	}
}
