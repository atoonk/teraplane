package config

import (
	"reflect"
	"strings"
	"testing"
)

const bgpFullConf = `
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        cluster-id 10.9.9.9;
        confederation 64999 members 65002 65003;
        filter in {
            deny community blackhole;
            permit 10.0.0.0/8 orlonger as-path "_174_" community 65001:100 then { local-pref 200; next-hop peer-address; }
            permit large-community 65001:1:2 then { set-large-community 65001:0:0; }
            permit 0.0.0.0/0 orlonger;
        }
        filter out {
            permit 203.0.113.0/24 then { med 50; as-prepend 65001 65001; add-community 65001:100 no-export; next-hop self; }
            permit 198.51.100.0/24 then { delete-community 65001:100; next-hop 10.0.0.9; }
        }
        neighbor 10.0.0.2 { peer-as 65001; import in; export out; description "a rack, second row"; route-reflector-client; hold-time 9; connect-retry 5; graceful-restart long-lived; add-path receive send 4; }
        neighbor 10.0.0.3 { peer-as 65100; local-as 65050; allow-own-as 2; as-override; passive; graceful-restart; shutdown "moving to another port"; }
        neighbor 10.0.0.4 { peer-as 65002; max-prefix 100; }
        neighbor 10.0.0.5 { peer-as 65101; shutdown; }
    }
}
`

// Every BGP statement survives being printed and read back, and the same
// config built from `set` lines is the same config.
func TestBGPSettingsRoundTrip(t *testing.T) {
	c, err := Parse("test", bgpFullConf)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	printed := Print(c)
	back, err := Parse("printed", printed)
	if err != nil {
		t.Fatalf("%v\n%s", err, printed)
	}
	if !reflect.DeepEqual(c.Routing.BGP, back.Routing.BGP) {
		t.Fatalf("the printed config is another one:\n%s\nprints as\n%s", printed, Print(back))
	}
	if !reflect.DeepEqual(c.Routing.BGP, c.Clone().Routing.BGP) {
		t.Fatal("Clone loses BGP settings")
	}
	s := New()
	if err := ApplySetLines(s, `
set routing bgp local-as 65001
set routing bgp router-id 10.0.0.1
set routing bgp cluster-id 10.9.9.9
set routing bgp confederation 64999 members 65003 65002
set routing bgp filter in deny community blackhole
set routing bgp filter in permit 10.0.0.0/8 orlonger as-path _174_ community 65001:100 local-pref 200 next-hop peer-address
set routing bgp filter in permit large-community 65001:1:2 set-large-community 65001:0:0
set routing bgp filter in permit 0.0.0.0/0 orlonger
set routing bgp filter out permit 203.0.113.0/24 med 50 as-prepend 65001 65001 add-community 65001:100 no-export next-hop self
set routing bgp filter out permit 198.51.100.0/24 delete-community 65001:100 next-hop 10.0.0.9
set routing bgp neighbor 10.0.0.2 peer-as 65001
set routing bgp neighbor 10.0.0.2 import in
set routing bgp neighbor 10.0.0.2 export out
set routing bgp neighbor 10.0.0.2 description "a rack, second row"
set routing bgp neighbor 10.0.0.2 route-reflector-client
set routing bgp neighbor 10.0.0.2 hold-time 9
set routing bgp neighbor 10.0.0.2 connect-retry 5
set routing bgp neighbor 10.0.0.2 graceful-restart long-lived
set routing bgp neighbor 10.0.0.2 add-path receive send 4
set routing bgp neighbor 10.0.0.3 peer-as 65100
set routing bgp neighbor 10.0.0.3 local-as 65050
set routing bgp neighbor 10.0.0.3 allow-own-as 2
set routing bgp neighbor 10.0.0.3 as-override
set routing bgp neighbor 10.0.0.3 passive
set routing bgp neighbor 10.0.0.3 graceful-restart
set routing bgp neighbor 10.0.0.3 shutdown "moving to another port"
set routing bgp neighbor 10.0.0.4 peer-as 65002
set routing bgp neighbor 10.0.0.4 max-prefix 100
set routing bgp neighbor 10.0.0.5 peer-as 65101
set routing bgp neighbor 10.0.0.5 shutdown
`); err != nil {
		t.Fatal(err)
	}
	if a, b := Print(c), Print(s); a[strings.Index(a, "    bgp {"):] != b[strings.Index(b, "    bgp {"):] {
		t.Fatalf("set lines give another config:\n%s\nwant\n%s", b, a)
	}

	// Each setting can be deleted, which gives back a neighbor without any.
	for _, kw := range bgpNeighborOrder {
		for _, ip := range []string{"10.0.0.2", "10.0.0.3"} {
			if err := ApplySet(s, "delete routing bgp neighbor "+ip+" "+kw); err != nil {
				t.Fatal(err)
			}
		}
	}
	for ip, n := range s.Routing.BGP.Neighbors {
		if l := bgpNeighborLines(n); ip.String() != "10.0.0.5" && len(l) != 0 {
			t.Errorf("%s still has %v", ip, l)
		}
	}
	for _, l := range []string{"cluster-id", "confederation"} {
		if err := ApplySet(s, "delete routing bgp "+l); err != nil {
			t.Fatal(err)
		}
	}
	if l := bgpGlobalLines(s.Routing.BGP); len(l) != 0 {
		t.Errorf("still has %v", l)
	}
	if len(bgpNeighborOrder) != len(bgpNeighborSettings) {
		t.Error("a neighbor setting is not in the print order: it would be lost when the config is written")
	}
}

func TestBGPSettingsRefused(t *testing.T) {
	for in, want := range map[string]string{
		"filter f { permit community 70000:1; }":                                                                    "bad community",
		"filter f { permit community 65001:0100; }":                                                                 "bad community",
		"filter f { permit large-community 1:2; }":                                                                  "bad large-community",
		"filter f { permit community 1:1 community 1:2; }":                                                          "given twice",
		"filter f { permit 10.0.0.0/8 bogus; }":                                                                     "unknown match",
		"filter f { deny 10.0.0.0/8 then { med 1; } }":                                                              "only valid on permit",
		"filter f { permit 10.0.0.0/8 then { add-community; } }":                                                    "expected: add-community",
		"filter f { permit 10.0.0.0/8 then { add-community 1:1 x; } }":                                              "unexpected",
		"filter f { permit 10.0.0.0/8 then { next-hop 0.0.0.0; } }":                                                 "bad next-hop",
		"filter f { permit 10.0.0.0/8 then { next-hop fd00::1; } }":                                                 "different family",
		"filter f { permit 10.0.0.0/8 then { next-hop self; } } neighbor 10.0.0.2 { peer-as 1; import f; }":         "export filters",
		"filter f { permit 10.0.0.0/8 then { next-hop peer-address; } } neighbor 10.0.0.2 { peer-as 1; export f; }": "import filters",
		"neighbor 10.0.0.2 { peer-as 1; hold-time 2; }":                                                             "bad seconds",
		"neighbor 10.0.0.2 { peer-as 1; passive yes; }":                                                             "expected: passive",
		"neighbor 10.0.0.2 { peer-as 1; route-reflector-client; }":                                                  "for iBGP",
		"neighbor 10.0.0.2 { peer-as 65001; as-override; }":                                                         "for eBGP",
		"neighbor 10.0.0.2 { peer-as 1; add-path send 1; }":                                                         "want 2-64",
		"neighbor 10.0.0.2 { peer-as 1; shutdown \"" + strings.Repeat("x", 129) + "\"; }":                           "at most 128",
		"confederation 65001;":                     "is also the local-as",
		"confederation 64999 members 65002 65002;": "listed twice",
		"cluster-id fd00::1;":                      "bad cluster-id",
	} {
		c, err := Parse("test", "interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } } routing { bgp { local-as 65001; router-id 10.0.0.1; "+in+" } }")
		if err == nil {
			err = Validate(c)
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n got %v\nwant %q", in, err, want)
		}
	}
}

// What a change costs: the settings a session is opened with reset it, the rest
// do not.
func TestBGPNeighborResets(t *testing.T) {
	base := func() *BGPNeighbor { return &BGPNeighbor{PeerAS: 1} }
	for _, l := range []string{"local-as 5", "allow-own-as 1", "as-override", "passive", "hold-time 30",
		"connect-retry 9", "graceful-restart", "add-path receive"} {
		n := base()
		if _, err := setBGPNeighbor(n, strings.Fields(l)); err != nil {
			t.Fatal(err)
		}
		if !BGPNeighborResets(base(), n) {
			t.Errorf("%s does not reset the session", l)
		}
	}
	n := base()
	n.Description, n.Shutdown, n.Name, n.Import = "x", true, "y", []string{"f"}
	if BGPNeighborResets(base(), n) {
		t.Error("a description, a shutdown, a name or a filter re-adds the neighbor")
	}
}

// Text in a set line is quoted, for the statements that take text only.
func TestSetLineText(t *testing.T) {
	c := New()
	for line, ok := range map[string]bool{
		`set routing bgp neighbor 10.0.0.2 description "two  words; {x} # y"`: true,
		`set routing bgp neighbor 10.0.0.2 description uplink`:                true,
		`# description "a comment may hold any quote`:                         true,
		`set routing bgp neighbor 10.0.0.2 description two words`:             false,
		`set routing bgp neighbor 10.0.0.2 description ""`:                    false,
		`set routing bgp neighbor 10.0.0.2 description "open`:                 false,
		`set routing bgp neighbor 10.0.0.2 description "a"b`:                  false,
		`set routing bgp neighbor 10.0.0.2 import "a b"`:                      false,
		`set interfaces "eth0" address 10.0.0.1/24`:                           false,
	} {
		if err := ApplySet(c, line); (err == nil) != ok {
			t.Errorf("%s: %v", line, err)
		}
	}
	if err := ApplySet(c, `set routing bgp neighbor 10.0.0.2 description "two  words; {x} # y"`); err != nil {
		t.Fatal(err)
	}
	for _, n := range c.Routing.BGP.Neighbors {
		if n.Description != "two  words; {x} # y" {
			t.Errorf("read %q", n.Description)
		}
	}
}
