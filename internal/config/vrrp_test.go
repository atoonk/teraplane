package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

const vrrpSample = `system { hostname t; }
interfaces {
    eth0 {
        driver afpacket;
        address 192.0.2.2/24;
        address 2001:db8::2/64;
        vrrp 7 {
            address 192.0.2.1;
            address 2001:db8::1;
            address fe80::1;
            priority 110;
            advertise-interval 0.25;
            preempt off;
            accept off;
        }
        vrrp 3 { address 192.0.2.9; version 2; advertise-interval 2; }
        vlan 55 {
            address 198.51.100.2/24;
            vrrp 7 { address 198.51.100.1; }
        }
    }
}
routing { table main { } }`

// vrrpPrinted is the canonical text of vrrpSample's interface: groups in VRID
// order, each knob on its own line, defaults not written.
const vrrpPrinted = `        vrrp 3 {
            address 192.0.2.9;
            advertise-interval 2;
            version 2;
        }
        vrrp 7 {
            address 192.0.2.1;
            address 2001:db8::1;
            address fe80::1;
            priority 110;
            advertise-interval 0.25;
            preempt off;
            accept off;
        }
        vlan 55 {
            address 198.51.100.2/24;
            vrrp 7 {
                address 198.51.100.1;
            }
        }
`

func addrs(ss ...string) []netip.Addr {
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestVRRPParse(t *testing.T) {
	c := mustParse(t, vrrpSample)
	if err := Validate(c); err != nil {
		t.Fatalf("the sample does not validate: %v", err)
	}
	eth0 := c.Interfaces["eth0"]
	want := map[uint8]*VRRPGroup{
		7: {Addrs: addrs("192.0.2.1", "2001:db8::1", "fe80::1"), Priority: 110, Interval: 25, NoPreempt: true, NoAccept: true},
		3: {Addrs: addrs("192.0.2.9"), Version: 2, Interval: 200},
	}
	if !reflect.DeepEqual(eth0.VRRP, want) {
		t.Fatalf("interface groups:\n got %s\nwant %s", dump(eth0.VRRP), dump(want))
	}
	wantSub := map[uint8]*VRRPGroup{7: {Addrs: addrs("198.51.100.1")}}
	if got := eth0.VLANs[55].VRRP; !reflect.DeepEqual(got, wantSub) {
		t.Fatalf("vlan groups:\n got %s\nwant %s", dump(got), dump(wantSub))
	}
	if !c.HasVRRP() {
		t.Fatal("HasVRRP is false for a config with three groups")
	}
	if mustParse(t, bondSample).HasVRRP() {
		t.Fatal("HasVRRP is true for a config with none")
	}
	// Only the VLAN carries one: HasVRRP has to look there too.
	only := mustParse(t, strings.Replace(strings.Replace(vrrpSample,
		"vrrp 3 { address 192.0.2.9; version 2; advertise-interval 2; }", "", 1),
		"vrrp 7 {\n            address 192.0.2.1;", "vrrp 7 {\n            address 192.0.2.1;", 1))
	delete(only.Interfaces["eth0"].VRRP, 7)
	if len(only.Interfaces["eth0"].VRRP) != 0 || !only.HasVRRP() {
		t.Fatal("HasVRRP misses a group that is only on a VLAN")
	}
	// A deactivated VLAN takes its groups out of the effective config.
	only.Interfaces["eth0"].VLANs[55].Inactive = true
	if only.Effective().HasVRRP() {
		t.Fatal("a deactivated VLAN's group is still in the effective config")
	}
}

func dump(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestVRRPPrintRoundTrip: a commit writes the config file with the printer and
// the daemon boots from it, so what is printed must read back as the same
// groups, and in one canonical form.
func TestVRRPPrintRoundTrip(t *testing.T) {
	c := mustParse(t, vrrpSample)
	text := Print(c)
	if !strings.Contains(text, vrrpPrinted) {
		t.Fatalf("printed form differs. want this inside:\n%s\ngot:\n%s", vrrpPrinted, text)
	}
	back, err := Parse("printed", text)
	if err != nil {
		t.Fatalf("the printed config does not parse: %v\n%s", err, text)
	}
	if !reflect.DeepEqual(back.Interfaces["eth0"], c.Interfaces["eth0"]) {
		t.Fatalf("print and parse changed the interface:\n got %s\nwant %s", dump(back.Interfaces["eth0"]), dump(c.Interfaces["eth0"]))
	}
	if Print(back) != text {
		t.Fatal("the printed form is not stable across a second round trip")
	}
	// What the operator wrote is what is kept, also when it spells a default:
	// `priority 100` and `version 3` survive a commit's write-back.
	spelled := mustParse(t, vrrpConf(`address 192.0.2.2/24; vrrp 7 { address 192.0.2.1; priority 100; advertise-interval 1; version 3; preempt on; accept on; }`))
	if got, want := Print(spelled), `        vrrp 7 {
            address 192.0.2.1;
            priority 100;
            advertise-interval 1;
            version 3;
        }
`; !strings.Contains(got, want) {
		t.Fatalf("explicit defaults: want this inside:\n%s\ngot:\n%s", want, got)
	}
	// JSON is the REST API's form of the same model.
	js, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var fromJSON Config
	if err := json.Unmarshal(js, &fromJSON); err != nil {
		t.Fatalf("JSON does not read back: %v", err)
	}
	if !reflect.DeepEqual(fromJSON.Interfaces["eth0"].VRRP, c.Interfaces["eth0"].VRRP) ||
		!reflect.DeepEqual(fromJSON.Interfaces["eth0"].VLANs[55].VRRP, c.Interfaces["eth0"].VLANs[55].VRRP) {
		t.Fatalf("JSON round trip changed the groups: %s", js)
	}
}

func TestVRRPInterval(t *testing.T) {
	good := map[string]int{
		"1": 100, "0.5": 50, "0.25": 25, "0.07": 7, "0.01": 1, "40.95": 4095,
		"2.5": 250, "3": 300, "255": 25500, "1.0": 100, "01": 100,
	}
	for s, want := range good {
		got, err := parseVRRPInterval(s)
		if err != nil || got != want {
			t.Errorf("parseVRRPInterval(%q) = %d, %v; want %d", s, got, err, want)
		}
	}
	for _, s := range []string{"", "0", "0.0", "0.00", "1.", ".5", "1.234", "-1", "+1", "1e3", "abc", "1.x", "12345", "1,5", "0x10", " 1"} {
		if got, err := parseVRRPInterval(s); err == nil {
			t.Errorf("parseVRRPInterval(%q) = %d, want an error", s, got)
		}
	}
	// Every interval the wire can carry prints and reads back as itself.
	for cs := 1; cs <= VRRPMaxIntervalV2; cs++ {
		s := fmtVRRPInterval(cs)
		if got, err := parseVRRPInterval(s); err != nil || got != cs {
			t.Fatalf("%d centiseconds printed as %q, which reads back as %d (%v)", cs, s, got, err)
		}
	}
	for cs, want := range map[int]string{100: "1", 50: "0.5", 25: "0.25", 7: "0.07", 4095: "40.95", 250: "2.5", 1010: "10.1", 1001: "10.01"} {
		if got := fmtVRRPInterval(cs); got != want {
			t.Errorf("fmtVRRPInterval(%d) = %q, want %q", cs, got, want)
		}
	}
}

func vrrpConf(ifBody string) string {
	return `system { hostname t; }
interfaces {
    eth0 { driver afpacket; ` + ifBody + ` }
    eth1 { driver afpacket; }
    eth2 { driver afpacket; }
    bond0 { bond { member eth1; member eth2; } address 10.9.0.2/24; }
}
routing { table main { } }`
}

func TestVRRPParseRefusals(t *testing.T) {
	for body, want := range map[string]string{
		`vrrp { address 192.0.2.1; }`:                                "expected: vrrp <id>",
		`vrrp 7;`:                                                    "expected: vrrp <id>",
		`vrrp 7 8 { address 192.0.2.1; }`:                            "expected: vrrp <id>",
		`vrrp 0 { address 192.0.2.1; }`:                              `bad vrrp id "0"`,
		`vrrp 256 { address 192.0.2.1; }`:                            `bad vrrp id "256"`,
		`vrrp x { address 192.0.2.1; }`:                              `bad vrrp id "x"`,
		`vrrp 7 { address 192.0.2.1; } vrrp 7 { address ::1; }`:      "duplicate vrrp 7",
		`vrrp 7 { address 192.0.2.1/33; }`:                           "bad vrrp address",
		`vrrp 7 { address 192.0.2.1; follow eth1; }`:                 "expected follow <interface> vrrp <id>",
		`vrrp 7 { address 192.0.2.1; follow eth1 vrrp 0; }`:          `bad vrrp id "0"`,
		`vrrp 7 { follow eth1 vrrp 1; follow eth1 vrrp 2; }`:         "duplicate vrrp follow",
		`vrrp 7 { address fe80::1%eth0; }`:                           "bad vrrp address",
		`vrrp 7 { address banana; }`:                                 "bad vrrp address",
		`vrrp 7 { address 192.0.2.1; address 192.0.2.1; }`:           "duplicate vrrp address 192.0.2.1",
		`vrrp 7 { address 192.0.2.1 192.0.2.2; }`:                    "takes exactly one value",
		`vrrp 7 { address; }`:                                        "takes exactly one value",
		`vrrp 7 { address 192.0.2.1; priority 0; }`:                  `bad vrrp priority "0"`,
		`vrrp 7 { address 192.0.2.1; priority 256; }`:                `bad vrrp priority "256"`,
		`vrrp 7 { address 192.0.2.1; priority high; }`:               `bad vrrp priority "high"`,
		`vrrp 7 { address 192.0.2.1; advertise-interval 0; }`:        "bad advertise-interval",
		`vrrp 7 { address 192.0.2.1; advertise-interval 1s; }`:       "bad advertise-interval",
		`vrrp 7 { address 192.0.2.1; preempt maybe; }`:               "preempt: expected on or off",
		`vrrp 7 { address 192.0.2.1; accept 1; }`:                    "accept: expected on or off",
		`vrrp 7 { address 192.0.2.1; version 4; }`:                   `bad vrrp version "4"`,
		`vrrp 7 { address 192.0.2.1; mtu 1500; }`:                    `unknown vrrp statement "mtu"`,
		`vrrp 7 { address 192.0.2.1; auth { key x; } }`:              `unknown vrrp block "auth"`,
		`vlan 5 { vrrp 0 { address 192.0.2.1; } }`:                   `bad vrrp id "0"`,
		`vlan 5 { vrrp 7 { address a; } }`:                           "bad vrrp address",
		`vlan 5 { vrrp 7 { address ::1; } vrrp 7 { address ::2; } }`: "duplicate vrrp 7",
	} {
		_, err := Parse("t", vrrpConf(body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n   got %v\n  want an error with %q", body, err, want)
		}
	}
	// The spellings that are accepted, and what they mean.
	c := mustParse(t, vrrpConf(`address 192.0.2.2/24; vrrp 1 { address 192.0.2.1; preempt on; accept yes; version 3; priority 255; }
		vrrp 255 { address ::ffff:192.0.2.7; preempt no; accept false; }`))
	g := c.Interfaces["eth0"].VRRP
	if g[1].NoPreempt || g[1].NoAccept || g[1].Version != 3 || g[1].Priority != 255 {
		t.Errorf("on/yes/3/255: %+v", g[1])
	}
	if !g[255].NoPreempt || !g[255].NoAccept || g[255].Addrs[0] != netip.MustParseAddr("192.0.2.7") {
		t.Errorf("no/false, and an IPv4-mapped address stored as IPv4: %+v", g[255])
	}
}

func TestVRRPValidate(t *testing.T) {
	const v4 = "address 192.0.2.2/24; "
	const v6 = "address 2001:db8::2/64; "
	many := func(n int, f func(i int) string) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			b.WriteString("address " + f(i) + "; ")
		}
		return b.String()
	}
	v4n := func(i int) string { return netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i)}).String() }
	v6n := func(i int) string { return netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: byte(100 + i)}).String() }
	for _, tc := range []struct{ body, want string }{
		// accepted
		{v4 + `vrrp 7 { address 192.0.2.1; }`, ""},
		{v4 + `vrrp 7 { address 192.0.2.1; priority 254; advertise-interval 40.95; }`, ""},
		{v4 + `vrrp 7 { address 192.0.2.1; version 2; advertise-interval 255; }`, ""},
		{v4 + v6 + `vrrp 7 { address 192.0.2.1; address 2001:db8::1; address fe80::7; }`, ""},
		{v6 + `vrrp 7 { address 2001:db8::1; }`, ""},
		{`vrrp 7 { address fe80::1; }`, ""}, // a link-local address needs no subnet
		{v4 + `vrrp 7 { address 192.0.2.1; } vrrp 8 { address 192.0.2.3; }`, ""},
		{v4 + `vrrp 7 { ` + many(VRRPMaxAddrs, v4n) + `}`, ""},
		{v4 + v6 + `vrrp 7 { ` + many(VRRPMaxAddrs, v4n) + many(VRRPMaxAddrs, v6n) + `}`, ""},
		{`address 192.0.2.2/31; vrrp 7 { address 192.0.2.3; }`, ""},
		{`address 192.0.2.2/31; address 192.0.2.5/32; vrrp 7 { address 192.0.2.5; }`, ""},
		// the address owner
		{v4 + `vrrp 7 { address 192.0.2.2; }`, ""},
		{v4 + `vrrp 7 { address 192.0.2.2; priority 255; }`, ""},
		{v4 + v6 + `address fe80::2/64; vrrp 7 { address 192.0.2.2; address 2001:db8::2; address fe80::2; }`, ""},
		{v4 + `vrrp 7 { address 192.0.2.2; priority 200; }`, "address owner: priority 255, not 200"},
		{v4 + `vrrp 7 { address 192.0.2.1; priority 255; }`, "priority 255 is the address owner's"},
		{v4 + `vrrp 7 { address 192.0.2.2; address 192.0.2.1; }`, "some of its addresses are the interface's own and some are not"},
		{v4 + `vrrp 7 { address 192.0.2.2; preempt off; }`, "the address owner always preempts and always accepts"},
		{v4 + `vrrp 7 { address 192.0.2.2; accept off; }`, "the address owner always preempts and always accepts"},
		{v6 + `vrrp 7 { address 2001:db8::2; }`, "an IPv6 address owner needs its link-local address"},
		{v6 + `vrrp 7 { address 2001:db8::2; address fe80::9; }`, "some of its addresses are the interface's own and some are not"},
		// addresses
		{v4 + `vrrp 7 { }`, "interface eth0 vrrp 7: needs at least one address"},
		{v4 + `vrrp 7 { address 198.51.100.1; }`, "address 198.51.100.1 is not inside a subnet configured on the interface"},
		{v4 + `vrrp 7 { address 2001:db8::1; }`, "address 2001:db8::1 is not inside a subnet"},
		{v6 + `vrrp 7 { address 192.0.2.1; }`, "address 192.0.2.1 is not inside a subnet"},
		{`vrrp 7 { address 192.0.2.1; }`, "address 192.0.2.1 is not inside a subnet"},
		{v4 + `vrrp 7 { address 192.0.2.0; }`, "address 192.0.2.0 is not inside a subnet"},
		{v4 + `vrrp 7 { address 192.0.2.255; }`, "address 192.0.2.255 is not inside a subnet"},
		{`address 192.0.2.130/25; vrrp 7 { address 192.0.2.127; }`, "address 192.0.2.127 is not inside a subnet"},
		{`address 192.0.2.130/25; vrrp 7 { address 192.0.2.255; }`, "address 192.0.2.255 is not inside a subnet"},
		{`address 192.0.2.130/25; vrrp 7 { address 192.0.2.128; }`, "address 192.0.2.128 is not inside a subnet"},
		{`address 192.0.2.130/25; vrrp 7 { address 192.0.2.254; }`, ""},
		{v6 + `vrrp 7 { address 2001:db8::; }`, "address 2001:db8:: is not inside a subnet"},
		{v6 + `vrrp 7 { address 2001:db8::ffff:ffff:ffff:ffff; }`, ""}, // IPv6 has no broadcast
		{v4 + `vrrp 7 { address 0.0.0.0; }`, "0.0.0.0 cannot be a virtual address"},
		{v4 + `vrrp 7 { address 224.0.0.18; }`, "224.0.0.18 cannot be a virtual address"},
		{v4 + `vrrp 7 { address ff02::12; }`, "ff02::12 cannot be a virtual address"},
		{v4 + `vrrp 7 { address 127.0.0.1; }`, "127.0.0.1 cannot be a virtual address"},
		{v4 + `vrrp 7 { address ::1; }`, "::1 cannot be a virtual address"},
		{v4 + `vrrp 7 { address 192.0.2.1; } vrrp 8 { address 192.0.2.1; }`, "interface eth0 vrrp 8: address 192.0.2.1 is already in vrrp 7"},
		{v4 + `vrrp 7 { ` + many(VRRPMaxAddrs+1, v4n) + `}`, "more than 16 addresses of one family"},
		{v4 + v6 + `vrrp 7 { address 192.0.2.1; ` + many(VRRPMaxAddrs+1, v6n) + `}`, "more than 16 addresses of one family"},
		// version and interval
		{v4 + `vrrp 7 { address 192.0.2.1; advertise-interval 40.96; }`, "advertise-interval 40.96 out of range"},
		{v4 + `vrrp 7 { address 192.0.2.1; version 3; advertise-interval 41; }`, "advertise-interval 41 out of range"},
		{v4 + `vrrp 7 { address 192.0.2.1; version 2; advertise-interval 0.5; }`, "version 2 takes an advertise-interval in whole seconds (1-255), not 0.5"},
		{v4 + `vrrp 7 { address 192.0.2.1; version 2; advertise-interval 256; }`, "version 2 takes an advertise-interval in whole seconds (1-255), not 256"},
		{v4 + v6 + `vrrp 7 { address 192.0.2.1; address 2001:db8::1; version 2; }`, "version 2 carries IPv4 only"},
		// where a virtual router can live
		{v4 + `vlan 9 { address 198.51.100.2/24; vrrp 7 { address 192.0.2.1; } }`, "interface eth0 vlan 9 vrrp 7: address 192.0.2.1 is not inside a subnet"},
		{v4 + `vlan 9 { address 198.51.100.2/24; vrrp 7 { address 198.51.100.1; } } vrrp 7 { address 192.0.2.1; }`, ""},
		{v4 + `vlan 9 { address 198.51.100.2/24; vrrp 7 { address 198.51.100.2; address 198.51.100.3; } }`, "interface eth0 vlan 9 vrrp 7: some of its addresses"},
	} {
		c, err := Parse("t", vrrpConf(tc.body))
		if err != nil {
			t.Errorf("%s\n   does not parse: %v", tc.body, err)
			continue
		}
		err = Validate(c)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s\n   refused: %v", tc.body, err)
		case tc.want != "" && !strings.Contains(problems(err), tc.want):
			t.Errorf("%s\n   got %v\n  want an error with %q", tc.body, problems(err), tc.want)
		}
	}
}

// TestVRRPValidateWhere: a virtual router needs an Ethernet segment with an
// address of the router's on it.
func TestVRRPValidateWhere(t *testing.T) {
	head := "system { hostname t; }\ninterfaces {\n"
	tail := "\n}\nrouting { table main { } }\nbridge-domains { "
	const gw = "bd1 { l3-interface irb.1; }"
	for _, tc := range []struct{ ifs, want, bd string }{
		{`eth1 { driver afpacket; } eth2 { driver afpacket; }
		  bond0 { bond { member eth1; member eth2; } address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } }`, "", ""},
		{`eth1 { driver afpacket; } eth2 { driver afpacket; }
		  bond0 { bond { member eth1; member eth2; } vlan 4 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } }`, "", ""},
		{`eth1 { driver afpacket; vrrp 7 { address fe80::1; } } eth2 { driver afpacket; }
		  bond0 { bond { member eth1; member eth2; } address 10.9.0.2/24; }`,
			"interface eth1: vrrp belongs on bond bond0, which this interface is a member of", ""},
		{`lo1 { loopback { peer lo2; } address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } lo2 { loopback { peer lo1; } }`,
			"interface lo1: vrrp needs an Ethernet interface", ""},
		{`eth0 { driver afpacket; address 10.1.0.1/24; }
		  gre1 { tunnel { source 10.1.0.1; destination 10.1.0.2; } vrrp 7 { address fe80::1; } }`,
			"interface gre1: vrrp needs an Ethernet interface", ""},
		{`eth0 { driver afpacket; bridge-domain bd1; vrrp 7 { address fe80::1; } }`,
			"interface eth0: vrrp is not supported on a bridged interface", ""},
		{`eth0 { driver afpacket; vlan 5 { bridge-domain bd1; vrrp 7 { address fe80::1; } } }`,
			"interface eth0 vlan 5: vrrp is not supported on a bridged interface", ""},
		// The gateway of a bridge domain: an irb unit.
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } }`, "", gw},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; address 2001:db8::2/64; vrrp 7 { address 10.9.0.1; address fe80::1; address 2001:db8::1; } } }`, "", gw},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.8.0.1; } } }`,
			"interface irb unit 1 vrrp 7", gw},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { vrrp 7 { address fe80::1; } unit 1 { address 10.9.0.2/24; } }`,
			"interface irb: vrrp belongs on an irb unit", gw},
		// A unit no bridge domain names is the gateway of nothing.
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } }`,
			"interface irb unit 1: vrrp needs a bridge domain whose l3-interface is irb.1", "bd1 { }"},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; } unit 2 { address 10.8.0.2/24; vrrp 7 { address 10.8.0.1; } } }`,
			"interface irb unit 2: vrrp needs a bridge domain whose l3-interface is irb.2", gw},
		// The domain's own MAC cannot be in the range of the virtual router
		// MACs at all: the gateway takes a frame for such an address only
		// while it is Active for exactly that group, so its own traffic
		// would stop. Whatever the family, whatever the id.
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } }`,
			"bridge domain bd1 has mac 00:00:5e:00:01:07, which is in the range of the virtual router MACs", "bd1 { l3-interface irb.1; mac 00:00:5e:00:01:07; }"},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; address 2001:db8::2/64; vrrp 7 { address 2001:db8::1; } } }`,
			"bridge domain bd1 has mac 00:00:5e:00:02:07, which is in the range", "bd1 { l3-interface irb.1; mac 00:00:5e:00:02:07; }"},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } }`,
			"bridge domain bd1 has mac 00:00:5e:00:02:07, which is in the range", "bd1 { l3-interface irb.1; mac 00:00:5e:00:02:07; }"},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } }`,
			"bridge domain bd1 has mac 00:00:5e:00:01:08, which is in the range", "bd1 { l3-interface irb.1; mac 00:00:5e:00:01:08; }"},
		// One octet off the range is an ordinary address.
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } }`, "", "bd1 { l3-interface irb.1; mac 00:00:5e:00:03:07; }"},
		// An irb unit is tracked through the ports of its domain.
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  eth1 { driver afpacket; address 10.7.0.2/24; vrrp 9 { address 10.7.0.1; track irb.1; } }
		  irb { unit 1 { address 10.9.0.2/24; } }`, "", gw},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  eth1 { driver afpacket; address 10.7.0.2/24; vrrp 9 { address 10.7.0.1; track irb.2; } }
		  irb { unit 1 { address 10.9.0.2/24; } }`,
			"track irb.2: no bridge domain has irb.2 as its l3-interface", gw},
		{`eth0 { driver afpacket; bridge-domain bd1; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; track irb.1; } } }`,
			"track irb.1: that is the interface the virtual router is on", gw},
		{`m0 { driver dpdk; mac 02:00:00:00:00:01; dpdk { device 0000:01:00.0; } bridge-domain bd1; }
		  eth1 { driver afpacket; address 10.7.0.2/24; vrrp 9 { address 10.7.0.1; track irb.1; } }
		  irb { unit 1 { address 10.9.0.2/24; } }`,
			"track irb.1: no port of its bridge domain has a link state to follow", gw},
		// A VXLAN domain's gateway: not yet.
		{`eth0 { driver afpacket; address 10.1.0.1/24; }
		  irb { unit 1 { address 10.9.0.2/24; vrrp 7 { address 10.9.0.1; } } }`,
			"vrrp is not supported on the gateway of a VXLAN bridge domain (bd1)", "bd1 { l3-interface irb.1; vxlan { vni 5000; local 10.1.0.1; remote 10.1.0.2; } }"},
	} {
		bd := tc.bd
		if bd == "" {
			bd = "bd1 { }"
		}
		c, err := Parse("t", head+tc.ifs+tail+bd+" }")
		if err != nil {
			t.Errorf("%s\n   does not parse: %v", tc.ifs, err)
			continue
		}
		err = Validate(c)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s\n   refused: %v", tc.ifs, err)
		case tc.want != "" && !strings.Contains(problems(err), tc.want):
			t.Errorf("%s\n   got %v\n  want an error with %q", tc.ifs, problems(err), tc.want)
		}
	}
	// What only JSON can express: the parser never produces these.
	for want, edit := range map[string]func(g map[uint8]*VRRPGroup){
		"the id must be 1-255":               func(g map[uint8]*VRRPGroup) { g[0] = g[7]; delete(g, 7) },
		"version 5: expected 2 or 3":         func(g map[uint8]*VRRPGroup) { g[7].Version = 5 },
		"priority 300 out of range":          func(g map[uint8]*VRRPGroup) { g[7].Priority = 300 },
		"priority -1 out of range":           func(g map[uint8]*VRRPGroup) { g[7].Priority = -1 },
		"duplicate address 192.0.2.1":        func(g map[uint8]*VRRPGroup) { g[7].Addrs = addrs("192.0.2.1", "192.0.2.1") },
		"cannot be a virtual address":        func(g map[uint8]*VRRPGroup) { g[7].Addrs = []netip.Addr{{}} },
		"fe80::1%eth0 cannot be a virtual":   func(g map[uint8]*VRRPGroup) { g[7].Addrs = addrs("fe80::1%eth0") },
		"::ffff:192.0.2.1 cannot be a virtu": func(g map[uint8]*VRRPGroup) { g[7].Addrs = addrs("::ffff:192.0.2.1") },
		"out of range (0.01-40.95 seconds)":  func(g map[uint8]*VRRPGroup) { g[7].Interval = -5 },
	} {
		c := mustParse(t, vrrpConf(`address 192.0.2.2/24; vrrp 7 { address 192.0.2.1; }`))
		edit(c.Interfaces["eth0"].VRRP)
		if err := Validate(c); !strings.Contains(problems(err), want) {
			t.Errorf("got %v, want an error with %q", problems(err), want)
		}
	}
	c := mustParse(t, vrrpConf(`address 192.0.2.2/24; vrrp 7 { address 192.0.2.1; version 2; }`))
	c.Interfaces["eth0"].VRRP[7].Interval = -100
	if err := Validate(c); !strings.Contains(problems(err), "version 2 takes an advertise-interval in whole seconds") {
		t.Errorf("a negative version 2 interval: %v", problems(err))
	}
}

func TestVRRPEffective(t *testing.T) {
	ifAddrs := []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24"), netip.MustParsePrefix("2001:db8::2/64")}
	g := &VRRPGroup{Addrs: addrs("192.0.2.1", "2001:db8::1", "192.0.2.3")}
	if g.Owner(ifAddrs) || g.EffectivePriority(ifAddrs) != 100 || g.EffectiveInterval() != time.Second || g.EffectiveVersion() != 3 {
		t.Fatalf("defaults: owner %t priority %d interval %v version %d", g.Owner(ifAddrs), g.EffectivePriority(ifAddrs), g.EffectiveInterval(), g.EffectiveVersion())
	}
	if got := g.Family(false); !reflect.DeepEqual(got, addrs("192.0.2.1", "192.0.2.3")) {
		t.Fatalf("Family(v4) = %v", got)
	}
	if got := g.Family(true); !reflect.DeepEqual(got, addrs("2001:db8::1")) {
		t.Fatalf("Family(v6) = %v", got)
	}
	g.Priority, g.Interval, g.Version = 42, 25, 2
	if g.EffectivePriority(ifAddrs) != 42 || g.EffectiveInterval() != 250*time.Millisecond || g.EffectiveVersion() != 2 {
		t.Fatalf("set: priority %d interval %v version %d", g.EffectivePriority(ifAddrs), g.EffectiveInterval(), g.EffectiveVersion())
	}
	g.Version = 3
	if g.EffectiveVersion() != 3 {
		t.Fatal("an explicit version 3 is not 3")
	}
	own := &VRRPGroup{Addrs: addrs("192.0.2.2", "2001:db8::2")}
	if !own.Owner(ifAddrs) || own.EffectivePriority(ifAddrs) != 255 {
		t.Fatalf("the interface's own addresses: owner %t priority %d", own.Owner(ifAddrs), own.EffectivePriority(ifAddrs))
	}
	half := &VRRPGroup{Addrs: addrs("192.0.2.2", "192.0.2.1")}
	if half.Owner(ifAddrs) || half.EffectivePriority(ifAddrs) != 100 {
		t.Fatal("a group that owns one address of two is not the owner")
	}
	if (&VRRPGroup{}).Owner(ifAddrs) {
		t.Fatal("a group with no address owns nothing")
	}
}

// TestVRRPDiff: every statement of a group is one live `vrrp` change, never a
// port restart, and it is sequenced after the addresses it stands on and
// before the deletes.
func TestVRRPDiff(t *testing.T) {
	base := mustParse(t, vrrpSample)
	if d := Diff(base, mustParse(t, vrrpSample)); len(d) != 0 {
		t.Fatalf("no change, yet: %+v", d)
	}
	for _, edit := range [][2]string{
		{"address 192.0.2.1;", "address 192.0.2.4;"},
		{"address 2001:db8::1;", ""},
		{"priority 110;", "priority 111;"},
		{"priority 110;", ""},
		{"advertise-interval 0.25;", "advertise-interval 0.5;"},
		{"preempt off;", ""},
		{"accept off;", ""},
		{"version 2; advertise-interval 2;", "advertise-interval 2;"},
		{"vrrp 3 { address 192.0.2.9; version 2; advertise-interval 2; }", ""},
		{"vrrp 3 {", "vrrp 4 {"},
		{"vrrp 7 { address 198.51.100.1; }", ""},
		{"vrrp 7 { address 198.51.100.1; }", "vrrp 8 { address 198.51.100.1; }"},
		{"vrrp 7 { address 198.51.100.1; }", "vrrp 7 { address 198.51.100.1; address 198.51.100.3; }"},
		{"address fe80::1;\n", "address fe80::1;\n address fe80::2;\n"},
	} {
		if !strings.Contains(vrrpSample, edit[0]) {
			t.Fatalf("the sample has no %q", edit[0])
		}
		next := mustParse(t, strings.Replace(vrrpSample, edit[0], edit[1], 1))
		if err := Validate(next); err != nil {
			t.Fatalf("%q -> %q does not validate: %v", edit[0], edit[1], err)
		}
		for dir, d := range map[string][]Change{"forward": Diff(base, next), "back": Diff(next, base)} {
			if len(d) != 1 || d[0].Kind != KindVRRP || d[0].Verb != Modify || d[0].Path != "vrrp" || d[0].PortRestart || d[0].Old == d[0].New {
				t.Errorf("%q -> %q (%s): want one live vrrp modify, got %+v", edit[0], edit[1], dir, d)
			}
		}
	}
	// Reordering the addresses of a group is a change too: the first IPv6
	// address is the one the advertisement leads with.
	swapped := mustParse(t, strings.Replace(vrrpSample, "address 2001:db8::1;\n            address fe80::1;", "address fe80::1;\n            address 2001:db8::1;", 1))
	if d := Diff(base, swapped); len(d) != 1 || d[0].Kind != KindVRRP {
		t.Errorf("reordered addresses: %+v", d)
	}

	// The same group on another interface, or moved to a VLAN, is a change.
	onEth1 := mustParse(t, vrrpConf(`vrrp 7 { address fe80::1; }`))
	for what, text := range map[string]string{
		"another interface": strings.Replace(vrrpConf(``), "address 10.9.0.2/24;", "address 10.9.0.2/24; vrrp 7 { address fe80::1; }", 1),
		"a VLAN":            vrrpConf(`vlan 9 { vrrp 7 { address fe80::1; } }`),
	} {
		moved := mustParse(t, text)
		if !moved.HasVRRP() || Validate(moved) != nil {
			t.Fatalf("%s: the fixture has no valid group: %v", what, Validate(moved))
		}
		found := false
		for _, c := range Diff(onEth1, moved) {
			found = found || c.Kind == KindVRRP
		}
		if !found {
			t.Errorf("a group moved to %s is no vrrp change: %+v", what, Diff(onEth1, moved))
		}
	}

	// An address of the interface under a router is the router's business:
	// it can be the source of the advertisements, and it can make the router
	// the owner. The address goes on first and comes off last.
	for what, edit := range map[string][2]string{
		"an address more":        {"address 192.0.2.2/24;", "address 192.0.2.2/24; address 192.0.2.3/24;"},
		"another address":        {"address 192.0.2.2/24;", "address 192.0.2.3/24;"},
		"an IPv6 address more":   {"address 2001:db8::2/64;", "address 2001:db8::2/64; address 2001:db8::3/64;"},
		"an address on the VLAN": {"address 198.51.100.2/24;", "address 198.51.100.2/24; address 198.51.100.3/24;"},
	} {
		if !strings.Contains(vrrpSample, edit[0]) {
			t.Fatalf("the sample has no %q", edit[0])
		}
		next := mustParse(t, strings.Replace(vrrpSample, edit[0], edit[1], 1))
		if err := Validate(next); err != nil {
			t.Fatalf("%s does not validate: %v", what, err)
		}
		for dir, d := range map[string][]Change{"forward": Diff(base, next), "back": Diff(next, base)} {
			at := map[Kind]int{}
			for i, c := range d {
				if c.Kind == KindVRRP {
					at[KindVRRP]++
				}
				if c.Kind == KindAddress && c.Verb == Add && at[KindVRRP] != 0 {
					t.Errorf("%s (%s): an address added after the vrrp change: %+v", what, dir, d)
				}
				if c.Kind == KindAddress && c.Verb == Delete && at[KindVRRP] == 0 {
					t.Errorf("%s (%s): an address deleted before the vrrp change (%d): %+v", what, dir, i, d)
				}
			}
			if at[KindVRRP] != 1 {
				t.Errorf("%s (%s): want one vrrp change, got %+v", what, dir, d)
			}
		}
	}
	// An address on an interface that has no router is not.
	for _, c := range Diff(mustParse(t, vrrpConf(``)), mustParse(t, vrrpConf(`address 192.0.2.2/24;`))) {
		if c.Kind == KindVRRP {
			t.Errorf("an address on an interface without vrrp is a vrrp change: %+v", c)
		}
	}

	// A group added with the address it needs: address first.
	bare := mustParse(t, vrrpConf(``))
	full := mustParse(t, vrrpConf(`address 192.0.2.2/24; vrrp 7 { address 192.0.2.1; }`))
	d := Diff(bare, full)
	if len(d) != 2 || d[0].Kind != KindAddress || d[1].Kind != KindVRRP {
		t.Errorf("adding an address and a group on it: %+v", d)
	}
	// And taken away together: the group stops before its address goes.
	d = Diff(full, bare)
	if len(d) != 2 || d[0].Kind != KindVRRP || d[1].Kind != KindAddress || d[1].Verb != Delete {
		t.Errorf("removing a group and its address: %+v", d)
	}
	// A VLAN deleted with its group: the group first.
	noVLAN := mustParse(t, strings.Replace(vrrpSample, `        vlan 55 {
            address 198.51.100.2/24;
            vrrp 7 { address 198.51.100.1; }
        }`, "", 1))
	d = Diff(base, noVLAN)
	if len(d) < 2 || d[0].Kind != KindVRRP {
		t.Errorf("removing a VLAN and its group, the group must stop first: %+v", d)
	}
	for _, c := range d {
		if c.PortRestart {
			t.Errorf("a port restart for %+v", c)
		}
	}
	if rank(KindVRRP) <= rank(KindAddress) || rank(KindVRRP) <= rank(KindBond) || rank(KindVRRP) <= rank(KindVLAN) {
		t.Errorf("vrrp ranks %d: it must come after addresses (%d), bonds (%d) and VLANs (%d)",
			rank(KindVRRP), rank(KindAddress), rank(KindBond), rank(KindVLAN))
	}
	// VRRP is no port attribute.
	if !reflect.DeepEqual(base.Interfaces["eth0"].PortAttrs(), noVLAN.Interfaces["eth0"].PortAttrs()) ||
		!reflect.DeepEqual(bare.Interfaces["eth0"].PortAttrs(), full.Interfaces["eth0"].PortAttrs()) {
		t.Error("a vrrp group changed the port attributes")
	}
}

// TestVRRPClone: the candidate is a clone of the running config, and an edit
// to one must never show in the other.
func TestVRRPClone(t *testing.T) {
	c := mustParse(t, vrrpSample)
	cl := c.Clone()
	if !reflect.DeepEqual(cl.Interfaces["eth0"], c.Interfaces["eth0"]) {
		t.Fatal("the clone differs")
	}
	before := Print(c)
	e := cl.Interfaces["eth0"]
	e.VRRP[7].Priority = 1
	e.VRRP[7].Addrs[0] = netip.MustParseAddr("192.0.2.77")
	e.VRRP[7].Addrs = append(e.VRRP[7].Addrs[:1], addrs("192.0.2.78")...)
	delete(e.VRRP, 3)
	e.VRRP[9] = &VRRPGroup{Addrs: addrs("192.0.2.10")}
	e.VLANs[55].VRRP[7].Addrs[0] = netip.MustParseAddr("198.51.100.77")
	e.VLANs[55].VRRP[8] = &VRRPGroup{Addrs: addrs("198.51.100.8")}
	if Print(c) != before {
		t.Fatalf("editing the clone changed the original:\n%s", Print(c))
	}
	// No group stays no group: nil, not an empty map that prints the same but
	// compares unequal.
	plain := mustParse(t, bondSample).Clone()
	if plain.Interfaces["eth0"].VRRP != nil {
		t.Fatal("the clone of an interface with no vrrp has a non-nil map")
	}
}

func TestVRRPSetPath(t *testing.T) {
	cfg := New()
	lines := `set interfaces eth0 driver afpacket
set interfaces eth0 address 192.0.2.2/24
set interfaces eth0 address 2001:db8::2/64
set interfaces eth0 vrrp 7 address 192.0.2.1
set interfaces eth0 vrrp 7 address 2001:db8::1
set interfaces eth0 vrrp 7 address fe80::1
set interfaces eth0 vrrp 7 address 192.0.2.1
set interfaces eth0 vrrp 7 priority 110
set interfaces eth0 vrrp 7 advertise-interval 0.25
set interfaces eth0 vrrp 7 preempt off
set interfaces eth0 vrrp 7 accept off
set interfaces eth0 vrrp 3 address 192.0.2.9
set interfaces eth0 vrrp 3 version 2
set interfaces eth0 vrrp 3 advertise-interval 2
set interfaces eth0 vlan 55 address 198.51.100.2/24
set interfaces eth0 vlan 55 vrrp 7 address 198.51.100.1`
	if err := ApplySetLines(cfg, lines); err != nil {
		t.Fatalf("apply: %v", err)
	}
	want := mustParse(t, vrrpSample)
	if !reflect.DeepEqual(cfg.Interfaces["eth0"].VRRP, want.Interfaces["eth0"].VRRP) ||
		!reflect.DeepEqual(cfg.Interfaces["eth0"].VLANs[55].VRRP, want.Interfaces["eth0"].VLANs[55].VRRP) {
		t.Fatalf("set lines built\n%s\nand the file form reads as\n%s", Print(cfg), Print(want))
	}
	eth0 := cfg.Interfaces["eth0"]
	for _, bad := range []string{
		"set interfaces eth0 vrrp",
		"set interfaces eth0 vrrp 7",
		"set interfaces eth0 vrrp 0 address 192.0.2.1",
		"set interfaces eth0 vrrp 256 address 192.0.2.1",
		"set interfaces eth0 vrrp 7 address",
		"set interfaces eth0 vrrp 7 address 192.0.2.1/40",
		"set interfaces eth0 vrrp 7 follow eth1",
		"set interfaces eth0 vrrp 7 follow eth1 vrrp x",
		"set interfaces eth0 vrrp 7 address 192.0.2.5 192.0.2.6",
		"set interfaces eth0 vrrp 7 priority 0",
		"set interfaces eth0 vrrp 7 advertise-interval 0",
		"set interfaces eth0 vrrp 7 preempt",
		"set interfaces eth0 vrrp 7 version 1",
		"set interfaces eth0 vrrp 7 mtu 1500",
		"set interfaces eth0 vrrp 9 priority banana",
		"delete interfaces eth0 vrrp 9",
		"delete interfaces eth0 vrrp x",
		"delete interfaces eth0 vrrp 7 address 192.0.2.200",
		"delete interfaces eth0 vrrp 7 address",
		"delete interfaces eth0 vrrp 7 address nope",
		"delete interfaces eth0 vrrp 7 mtu",
		"delete interfaces eth0 vlan 55 vrrp 8",
		"deactivate interfaces eth0 vrrp 7",
		"activate interfaces eth0 vrrp 7",
		"deactivate interfaces eth0 vrrp 7 priority 5",
		"activate interfaces eth0 vrrp 7 address 192.0.2.50",
		"deactivate interfaces eth0 vrrp",
		"activate interfaces eth0 vlan 55 vrrp 7 priority 5",
	} {
		snap := Print(cfg)
		if err := ApplySet(cfg, bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
		if Print(cfg) != snap {
			t.Errorf("the refused %q changed the config:\n%s", bad, Print(cfg))
		}
	}
	if _, made := eth0.VRRP[9]; made {
		t.Error("a refused set left an empty group 9 behind")
	}
	step := func(line string, ok func() bool) {
		t.Helper()
		if err := ApplySet(cfg, line); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		if !ok() {
			t.Fatalf("%s: left %s", line, dump(eth0))
		}
	}
	g := eth0.VRRP[7]
	step("set interfaces eth0 vrrp 7 preempt on", func() bool { return !g.NoPreempt && g.NoAccept })
	step("set interfaces eth0 vrrp 7 accept on", func() bool { return !g.NoAccept })
	step("set interfaces eth0 vrrp 7 priority 200", func() bool { return g.Priority == 200 && len(g.Addrs) == 3 })
	step("delete interfaces eth0 vrrp 7 priority", func() bool { return g.Priority == 0 && g.Interval == 25 })
	step("delete interfaces eth0 vrrp 7 advertise-interval", func() bool { return g.Interval == 0 })
	step("set interfaces eth0 vrrp 7 preempt off", func() bool { return g.NoPreempt })
	step("delete interfaces eth0 vrrp 7 preempt", func() bool { return !g.NoPreempt })
	step("set interfaces eth0 vrrp 7 accept off", func() bool { return g.NoAccept })
	step("delete interfaces eth0 vrrp 7 accept", func() bool { return !g.NoAccept })
	step("delete interfaces eth0 vrrp 3 version", func() bool { return eth0.VRRP[3].Version == 0 && eth0.VRRP[3].Interval == 200 })
	step("delete interfaces eth0 vrrp 7 address 2001:db8::1", func() bool {
		return reflect.DeepEqual(g.Addrs, addrs("192.0.2.1", "fe80::1"))
	})
	step("delete interfaces eth0 vrrp 3", func() bool { return eth0.VRRP[3] == nil && eth0.VRRP[7] != nil })
	step("delete interfaces eth0 vlan 55 vrrp 7", func() bool { return eth0.VLANs[55].VRRP == nil && eth0.VRRP[7] != nil })
	step("set interfaces eth0 vrrp 8 address 192.0.2.8", func() bool { return len(eth0.VRRP) == 2 })
	step("delete interfaces eth0 vrrp", func() bool { return eth0.VRRP == nil })
	// The candidate after all that prints and reads back.
	if _, err := Parse("t", Print(cfg)); err != nil {
		t.Fatalf("the edited config does not read back: %v\n%s", err, Print(cfg))
	}
}

// The checksum statement: parsed, printed, set, deleted, validated, a live
// change, and shown in a plan as it is written.
func TestVRRPChecksum(t *testing.T) {
	const v4 = `address 192.0.2.2/24; `
	base := mustParse(t, vrrpConf(v4+`vrrp 7 { address 192.0.2.1; }`))
	pinned := mustParse(t, vrrpConf(v4+`vrrp 7 { address 192.0.2.1; checksum pseudo-header; }`))
	if g := pinned.Interfaces["eth0"].VRRP[7]; g.Checksum != VRRPChecksumPseudo {
		t.Fatalf("parsed %q", g.Checksum)
	}
	if err := Validate(pinned); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(Print(pinned), "checksum pseudo-header;") || strings.Contains(Print(base), "checksum") {
		t.Errorf("printed:\n%s", Print(pinned))
	}
	again := mustParse(t, Print(pinned))
	if !reflect.DeepEqual(again.Interfaces["eth0"].VRRP, pinned.Interfaces["eth0"].VRRP) {
		t.Error("the printed form does not read back the same")
	}
	d := Diff(base, pinned)
	if len(d) != 1 || d[0].Kind != KindVRRP || d[0].PortRestart {
		t.Fatalf("diff %+v", d)
	}
	if d[0].Old != "eth0 vrrp 7 { address 192.0.2.1; }" || d[0].New != "eth0 vrrp 7 { address 192.0.2.1; checksum pseudo-header; }" {
		t.Errorf("a plan shows %q -> %q", d[0].Old, d[0].New)
	}

	c := mustParse(t, vrrpConf(v4+`vrrp 7 { address 192.0.2.1; }`))
	if err := ApplySetLines(c, "set interfaces eth0 vrrp 7 checksum rfc"); err != nil {
		t.Fatal(err)
	}
	if c.Interfaces["eth0"].VRRP[7].Checksum != VRRPChecksumRFC {
		t.Error("set did not set it")
	}
	if err := ApplySetLines(c, "delete interfaces eth0 vrrp 7 checksum"); err != nil {
		t.Fatal(err)
	}
	if c.Interfaces["eth0"].VRRP[7].Checksum != "" {
		t.Error("delete did not clear it")
	}
	if err := ApplySetLines(c, "set interfaces eth0 vrrp 7 checksum banana"); err == nil ||
		!strings.Contains(err.Error(), `bad vrrp checksum "banana" (rfc or pseudo-header)`) {
		t.Errorf("a bad value: %v", err)
	}

	for body, want := range map[string]string{
		v4 + `vrrp 7 { address 192.0.2.1; version 2; checksum rfc; }`:                                   "checksum is for version 3",
		`address 2001:db8::2/64; vrrp 7 { address 2001:db8::1; checksum rfc; }`:                         "checksum is for IPv4 addresses",
		v4 + `address 2001:db8::2/64; vrrp 7 { address 192.0.2.1; address 2001:db8::1; checksum rfc; }`: "",
	} {
		err := Validate(mustParse(t, vrrpConf(body)))
		if got := problems(err); want == "" && err != nil || want != "" && !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
	}
}

// A virtual router on an irb unit has the link of the ports of its bridge
// domain, so whatever changes that list reconciles the virtual routers: a
// VLAN created in the domain or deleted from it, which is no edit of the
// unit, of the group or of an existing interface's membership.
func TestVRRPDiffFollowsTheBridgePorts(t *testing.T) {
	const head = `interfaces {
		eth0 { driver afpacket; vlan 30 { bridge-domain bd1; } }
		eth1 { driver afpacket; %s }
		eth2 { driver afpacket; address 10.7.0.2/24; vrrp 9 { address 10.7.0.1; %s } }
		irb { unit 1 { address 10.9.0.2/24; %s } }
	}
	bridge-domains { bd1 { l3-interface irb.1; } }`
	parse := func(eth1, track, group string) *Config {
		t.Helper()
		c := mustParse(t, fmt.Sprintf(head, eth1, track, group))
		if err := Validate(c); err != nil {
			t.Fatalf("does not validate: %v", err)
		}
		return c
	}
	has := func(d []Change) bool {
		for _, c := range d {
			if c.Kind == KindVRRP {
				return true
			}
		}
		return false
	}
	const group = "vrrp 7 { address 10.9.0.1; }"
	for what, tc := range map[string]struct {
		track, group string
		want         bool
	}{
		"a virtual router on the unit":  {"", group, true},
		"a router that tracks the unit": {"track irb.1;", "", true},
		"no virtual router near it":     {"", "", false},
	} {
		one, two := parse("", tc.track, tc.group), parse("vlan 30 { bridge-domain bd1; }", tc.track, tc.group)
		if got := has(Diff(one, two)); got != tc.want {
			t.Errorf("%s, a VLAN added to the domain: vrrp change %t, want %t", what, got, tc.want)
		}
		if got := has(Diff(two, one)); got != tc.want {
			t.Errorf("%s, a VLAN deleted from the domain: vrrp change %t, want %t", what, got, tc.want)
		}
		// A second VLAN of a port that is in the domain already adds no link.
		three := parse("vlan 30 { bridge-domain bd1; } vlan 31 { bridge-domain bd1; }", tc.track, tc.group)
		if has(Diff(two, three)) {
			t.Errorf("%s: a VLAN on a port already in the domain reconciled the virtual routers", what)
		}
	}
}

// The MAC table keeps room for a fixed number of the router's own MACs. A
// configuration that needs more is refused, so a virtual router that takes
// over never finds the table full.
func TestVRRPGatewayMACsAreBounded(t *testing.T) {
	build := func(units, groups int) *Config {
		var ifs, bds strings.Builder
		for u := 1; u <= units; u++ {
			fmt.Fprintf(&ifs, "unit %d { address 10.%d.0.2/16; address 2001:db8:%x::2/64;\n", u, u, u)
			for g := 1; g <= groups; g++ {
				fmt.Fprintf(&ifs, "vrrp %d { address 10.%d.1.%d; address fe80::%x:%x; }\n", g, u, g, u, g)
			}
			ifs.WriteString("}\n")
			fmt.Fprintf(&bds, "bd%d { l3-interface irb.%d; }\n", u, u)
			fmt.Fprintf(&ifs, "")
		}
		var ports strings.Builder
		for u := 1; u <= units; u++ {
			fmt.Fprintf(&ports, "eth%d { driver afpacket; bridge-domain bd%d; }\n", u, u)
		}
		return mustParse(t, "interfaces {\n"+ports.String()+"irb {\n"+ifs.String()+"}\n}\nbridge-domains {\n"+bds.String()+"}")
	}
	c := build(8, 255) // 8 gateways and 8 x 510 virtual routers: 4088
	if got := gatewayMACs(c); got != 4088 {
		t.Fatalf("gatewayMACs = %d, want 4088", got)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("4088 gateway MACs refused: %v", err)
	}
	c = build(9, 255) // 4599
	err := Validate(c)
	if err == nil || !strings.Contains(err.Error(), "4599 gateway MACs") {
		t.Fatalf("4599 gateway MACs: %v", err)
	}
}

// The runner binds an l3-interface by its unit number, so "irb.01" is unit 1.
// The VRRP side must find the same domain.
func TestIRBBridgeMatchesByUnitNumber(t *testing.T) {
	c := &Config{Bridges: map[string]*BridgeDomain{"bd1": {L3Interface: "irb.01"}}}
	if n, bd := IRBBridge(c, 1); n != "bd1" || bd == nil {
		t.Fatalf("irb.01 is unit 1: got %q", n)
	}
	if n, _ := IRBBridge(c, 2); n != "" {
		t.Fatalf("unit 2 has no domain: got %q", n)
	}
}

// One tracked interface is one entry however its unit number is written.
func TestVRRPTrackSpellingsOfOneUnit(t *testing.T) {
	c, err := Parse("t", `interfaces {
		a { driver afpacket; bridge-domain bd1; }
		b { driver afpacket; bridge-domain bd2; }
		irb {
			unit 1 { address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; priority 150; track irb.2 decrement 30; track irb.02 decrement 30; } }
			unit 2 { address 198.51.100.2/24; }
		}
	}
	bridge-domains { bd1 { l3-interface irb.1; } bd2 { l3-interface irb.2; } }
	routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "track irb.02: tracked twice") {
		t.Fatalf("irb.2 and irb.02 are one interface: %v", err)
	}
}
