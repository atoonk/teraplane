package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const bgpGroupConf = `
interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } }
routing {
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        multipath 4;
        rpki-cache 192.0.2.1 port 3323;
        rpki-cache 2001:db8::1;
        bmp-station 192.0.2.2;
        bmp-station 192.0.2.3 port 5000 local-rib statistics 60;
        filter in { deny rpki invalid; permit 0.0.0.0/0 orlonger rpki valid; }
        filter all { permit 0.0.0.0/0 orlonger; permit ::/0 orlonger; }
        group ix { peer-as 65100; import in; export all; max-prefix 100 threshold 80; family both; hold-time 30; add-path receive; }
        group empty { hold-time 9; }
        neighbor 10.0.0.2 { group ix; }
        neighbor 10.0.0.3 { peer-as 65200; group ix; import all; max-prefix 5; family ipv4; hold-time 10; }
        neighbor 10.0.0.4 { peer-as 65300; group empty; }
    }
}
`

func TestBGPGroupsAndServersRoundTrip(t *testing.T) {
	c, err := Parse("test", bgpGroupConf)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	back, err := Parse("printed", Print(c))
	if err != nil {
		t.Fatalf("%v\n%s", err, Print(c))
	}
	if !reflect.DeepEqual(c.Routing.BGP, back.Routing.BGP) || !reflect.DeepEqual(c.Routing.BGP, c.Clone().Routing.BGP) {
		t.Fatalf("not the same config:\n%s", Print(back))
	}
	s := New()
	if err := ApplySetLines(s, `
set routing bgp local-as 65001
set routing bgp router-id 10.0.0.1
set routing bgp multipath 4
set routing bgp rpki-cache 2001:db8::1
set routing bgp rpki-cache 192.0.2.1 port 3323
set routing bgp bmp-station 192.0.2.3 port 5000 all
set routing bgp bmp-station 192.0.2.3 port 5000 local-rib statistics 60
set routing bgp bmp-station 192.0.2.2 pre-policy
set routing bgp filter in deny rpki invalid
set routing bgp filter in permit 0.0.0.0/0 orlonger rpki valid
set routing bgp filter all permit 0.0.0.0/0 orlonger
set routing bgp filter all permit ::/0 orlonger
set routing bgp group ix peer-as 65100
set routing bgp group ix import in
set routing bgp group ix export all
set routing bgp group ix max-prefix 100 threshold 80
set routing bgp group ix family both
set routing bgp group ix hold-time 30
set routing bgp group ix add-path receive
set routing bgp group empty hold-time 9
set routing bgp neighbor 10.0.0.2 group ix
set routing bgp neighbor 10.0.0.3 peer-as 65200
set routing bgp neighbor 10.0.0.3 group ix
set routing bgp neighbor 10.0.0.3 import all
set routing bgp neighbor 10.0.0.3 max-prefix 5
set routing bgp neighbor 10.0.0.3 family ipv4
set routing bgp neighbor 10.0.0.3 hold-time 10
set routing bgp neighbor 10.0.0.4 peer-as 65300
set routing bgp neighbor 10.0.0.4 group empty
`); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.Routing.BGP, s.Routing.BGP) {
		t.Fatalf("set lines give another config:\n%s", Print(s))
	}

	bg := c.Routing.BGP.Expanded()
	n2, n3 := bg.Neighbors[netip.MustParseAddr("10.0.0.2")], bg.Neighbors[netip.MustParseAddr("10.0.0.3")]
	if n2.PeerAS != 65100 || n2.MaxPrefix != 100 || n2.MaxPrefixThreshold != 80 || n2.Family != "both" || n2.HoldTime != 30 || !n2.AddPathReceive {
		t.Errorf("the neighbor has not what its group says: %+v", n2)
	}
	if n3.PeerAS != 65200 || n3.MaxPrefix != 5 || n3.MaxPrefixThreshold != 0 || n3.Family != "ipv4" || n3.HoldTime != 10 ||
		n3.Import[0] != "all" || n3.Export[0] != "all" || !n3.AddPathReceive {
		t.Errorf("the neighbor's own settings do not win: %+v", n3)
	}
	if c.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")].PeerAS != 0 {
		t.Error("Expanded wrote into the configuration")
	}

	// A change in the group is a change of its neighbors, and says so.
	d := c.Clone()
	d.Routing.BGP.Groups["ix"].HoldTime = 60
	what := strings.Join(bgpChanged(c.Routing.BGP, d.Routing.BGP), ", ")
	if what != "group ix, neighbor 10.0.0.2 (its session resets)" {
		t.Errorf("changed: %s", what)
	}

	for _, l := range []string{"multipath", "rpki-cache 192.0.2.1 port 3323", "rpki-cache 2001:db8::1", "bmp-station 192.0.2.2",
		"bmp-station 192.0.2.3 port 5000", "group ix hold-time", "group ix peer-as", "group ix"} {
		if err := ApplySet(s, "delete routing bgp "+l); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	if b := s.Routing.BGP; b.Multipath || b.MaxPaths != 0 || b.RPKICaches != nil || b.Stations != nil || b.Groups["ix"] != nil {
		t.Errorf("still there: %+v", b)
	}
	if err := Validate(s); err == nil || !strings.Contains(err.Error(), `group "ix" is not defined`) {
		t.Errorf("a neighbor of a deleted group: %v", err)
	}
}

// Every setting a group may have reaches its neighbors. A field added to
// BGPNeighbor and forgotten here fails.
func TestBGPGroupInheritsEverything(t *testing.T) {
	own := map[string]bool{"Name": true, "Description": true, "Table": true, "BFD": true, "Group": true,
		"OtherNextHop": true, "ListenRanges": true, "ListenLimit": true, "Dynamic": true}
	g := &BGPNeighbor{LocalAddress: netip.MustParseAddr("10.0.0.1")}
	v := reflect.ValueOf(g).Elem()
	for i := range v.NumField() {
		if own[v.Type().Field(i).Name] {
			continue
		}
		switch f := v.Field(i); f.Kind() {
		case reflect.Struct: // LocalAddress, set above
		case reflect.Bool:
			f.SetBool(true)
		case reflect.String:
			f.SetString("both")
		case reflect.Slice:
			f.Set(reflect.ValueOf([]string{"f"}))
		default:
			f.SetUint(7)
		}
	}
	if got := (&BGPNeighbor{}).inherit(g); !reflect.DeepEqual(got, g) {
		t.Errorf("a neighbor gets\n%+v\nof its group's\n%+v", got, g)
	}
	full := *g
	if got := full.inherit(&BGPNeighbor{PeerAS: 1, HoldTime: 9, Family: "ipv4", Import: []string{"x"}}); !reflect.DeepEqual(got, g) {
		t.Errorf("the group overrides the neighbor: %+v", got)
	}
}

func TestBGPGroupsAndServersRefused(t *testing.T) {
	for in, want := range map[string]string{
		"neighbor 10.0.0.2 { peer-as 1; group g; }":               "not defined",
		"group g { hold-time 9; } neighbor 10.0.0.2 { group g; }": "peer-as is required",
		"group g { table t; }":                                    "a setting of a neighbor",
		"group g { import x; }":                                   "not defined",
		"group g { peer-as 1; } group g { peer-as 1; }":           "duplicate",
		"neighbor 10.0.0.2 { peer-as 1; family vpn; }":            "expected: family",
		"multipath 1;":                               "want 2-64",
		"rpki-cache 192.0.2.1:323;":                  "expected: rpki-cache <ip>",
		"bmp-station 192.0.2.1 port 1 some;":         "expected: bmp-station",
		"bmp-station 192.0.2.1 port 1 statistics 0;": "bad statistics",
		"filter f { permit rpki maybe; }":            "bad rpki",
		"filter f { permit rpki valid; } neighbor 10.0.0.2 { peer-as 1; export f; }":                                                "for import filters",
		"filter f { permit community 1:1 then { next-hop 10.0.0.9; } } neighbor 10.0.0.2 { peer-as 1; export f; family both; }":     "needs a prefix",
		"filter f { permit ::/0 orlonger then { next-hop peer-address; } } neighbor 10.0.0.2 { peer-as 1; import f; family both; }": "a prefix of that family",
	} {
		c, err := Parse("test", "interfaces { eth0 { driver afpacket; address 10.0.0.1/24; } } routing { table t { } bgp { local-as 65001; router-id 10.0.0.1; "+in+" } }")
		if err == nil {
			err = Validate(c)
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s\n got %v\nwant %q", in, err, want)
		}
	}
}
