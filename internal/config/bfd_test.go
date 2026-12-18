package config

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func mustPfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func bfdCfg(t *testing.T, routing string) *Config {
	t.Helper()
	c, err := Parse("t", "system { hostname t; }\ninterfaces { wan0 { driver afpacket; address 192.0.2.1/30; } }\nrouting {\n"+routing+"\n}")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBFDParsePrint(t *testing.T) {
	c := bfdCfg(t, `
table main {
    route 0.0.0.0/0 { next-hop 192.0.2.2; bfd; }
    route 198.51.100.0/24 { next-hop 192.0.2.2; next-hop 192.0.2.6; bfd { interval 300; multiplier 5; } }
}
bgp {
    local-as 65001; router-id 1.1.1.1;
    neighbor 2001:db8::2 { peer-as 65000; bfd { interval 100; multiplier 3; } }
    neighbor 10.0.0.2 { peer-as 65000; bfd; }
}`)
	t0 := c.Routing.Tables["main"].Routes
	if b := t0[mustPfx("0.0.0.0/0")].BFD; b == nil || *b != (BFDConfig{}) {
		t.Fatalf("bare bfd: %+v", b)
	}
	if b := t0[mustPfx("198.51.100.0/24")].BFD; b == nil || *b != (BFDConfig{300, 5}) {
		t.Fatalf("block bfd: %+v", b)
	}
	out := Print(c)
	for _, want := range []string{"route 0.0.0.0/0 {\n", "bfd;\n", "bfd {\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("print lacks %q:\n%s", want, out)
		}
	}
	c2, err := Parse("t", out)
	if err != nil || Print(c2) != out {
		t.Fatalf("round trip: %v\n%s", err, out)
	}
	n := c2.Routing.BGP.Neighbors
	if n[mustAddr("2001:db8::2")].BFD == nil || n[mustAddr("2001:db8::2")].BFD.IntervalMS != 100 || n[mustAddr("10.0.0.2")].BFD == nil {
		t.Fatalf("neighbors: %+v", n)
	}
	if cl := c2.Clone(); cl.Routing.BGP.Neighbors[mustAddr("10.0.0.2")].BFD == n[mustAddr("10.0.0.2")].BFD ||
		cl.Routing.Tables["main"].Routes[mustPfx("0.0.0.0/0")].BFD == t0[mustPfx("0.0.0.0/0")].BFD {
		t.Fatal("Clone shares a bfd pointer")
	}
	if d := (&BFDConfig{}); d.Interval() != 300*time.Millisecond || d.Mult() != 3 {
		t.Fatalf("defaults: %v %d", d.Interval(), d.Mult())
	}
	if d := (&BFDConfig{50, 255}); d.Interval() != 50*time.Millisecond || d.Mult() != 255 {
		t.Fatalf("explicit: %v %d", d.Interval(), d.Mult())
	}
	for _, bad := range []string{"interval 49", "interval 10001", "multiplier 0", "multiplier 256", "colour 3"} {
		_, err := Parse("t", "routing { table main { route 0.0.0.0/0 { next-hop 192.0.2.2; bfd { "+bad+"; } } } }")
		if err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestBFDSetPaths(t *testing.T) {
	text := bfdCfg(t, `
table main { route 198.51.100.0/24 { next-hop 192.0.2.2; bfd { interval 200; multiplier 4; } } }
bgp { local-as 65001; router-id 1.1.1.1; neighbor 10.0.0.2 { peer-as 65000; bfd { interval 200; } } }`)
	c := bfdCfg(t, `table main { route 198.51.100.0/24 { next-hop 192.0.2.2; } }`)
	for _, l := range []string{
		"set routing table main route 198.51.100.0/24 bfd",
		"set routing table main route 198.51.100.0/24 bfd interval 200",
		"set routing table main route 198.51.100.0/24 bfd multiplier 4",
		"set routing bgp local-as 65001",
		"set routing bgp router-id 1.1.1.1",
		"set routing bgp neighbor 10.0.0.2 peer-as 65000",
		"set routing bgp neighbor 10.0.0.2 bfd interval 200",
	} {
		if err := ApplySet(c, l); err != nil {
			t.Fatal(l, err)
		}
	}
	if Print(c) != Print(text) {
		t.Fatalf("set paths:\n%s\nwant:\n%s", Print(c), Print(text))
	}
	pfx := mustPfx("198.51.100.0/24")
	if err := ApplySet(c, "delete routing table main route 198.51.100.0/24 bfd multiplier"); err != nil ||
		*c.Routing.Tables["main"].Routes[pfx].BFD != (BFDConfig{200, 0}) {
		t.Fatalf("delete leaf: %v", err)
	}
	for _, l := range []string{
		"delete routing table main route 198.51.100.0/24 bfd",
		"delete routing bgp neighbor 10.0.0.2 bfd",
	} {
		if err := ApplySet(c, l); err != nil {
			t.Fatal(l, err)
		}
	}
	if c.Routing.Tables["main"].Routes[pfx].BFD != nil || c.Routing.BGP.Neighbors[mustAddr("10.0.0.2")].BFD != nil {
		t.Fatal("delete left bfd behind")
	}
	if c.Routing.Tables["main"].Routes[pfx].NextHop != mustAddr("192.0.2.2") {
		t.Fatal("bfd path lost the next-hop")
	}
	if err := ApplySet(c, "set routing table main route 198.51.100.0/24 bfd interval 49"); err == nil {
		t.Fatal("interval 49 accepted")
	}
}

// bfd prints with everything else a route can carry: weights, labels, an
// inactive route, a comment; print -> parse -> print is stable and keeps it.
func TestBFDRoundTripRouteAttrs(t *testing.T) {
	c := bfdCfg(t, `
table main {
    # weighted and labelled, watched
    route 198.51.100.0/24 {
        next-hop 192.0.2.2 weight 3 labels [ 100 200 ];
        next-hop 192.0.2.3 weight 1;
        bfd { interval 100; }
    }
    # parked
    inactive: route 203.0.113.0/24 { next-hop 192.0.2.2 labels [ 300 ]; bfd; }
}`)
	out := Print(c)
	for _, want := range []string{"# weighted and labelled, watched\n", "weight 3 labels [ 100 200 ];\n", "interval 100;\n",
		"# parked\n", "inactive: route 203.0.113.0/24", "labels [ 300 ];\n", "bfd;\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("print lacks %q:\n%s", want, out)
		}
	}
	c2, err := Parse("t", out)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, out)
	}
	if again := Print(c2); again != out {
		t.Fatalf("not stable:\n%s\nthen:\n%s", out, again)
	}
	rts := c2.Routing.Tables["main"].Routes
	if r := rts[mustPfx("198.51.100.0/24")]; r.BFD == nil || r.BFD.IntervalMS != 100 || r.Comment == "" || len(r.Labels) == 0 {
		t.Fatalf("weighted route: %+v", r)
	}
	if r := rts[mustPfx("203.0.113.0/24")]; r.BFD == nil || !r.Inactive || r.Comment != "parked" {
		t.Fatalf("inactive route: %+v", r)
	}
}

func TestBFDValidate(t *testing.T) {
	const ifaces = `
wan0 { driver afpacket; address 192.0.2.1/30; }
lcp0 { driver afpacket; address 203.0.113.1/24; linux-cp on; }
lcpv { driver afpacket; linux-cp on; vlan 7 { address 100.64.0.1/24; linux-cp on; } }
irb { unit 10 { address 10.10.0.1/24; address 2001:db8:10::1/64; } }
wan1 { driver afpacket; dhcp; }
wg0 { driver wireguard; address 172.31.0.1/30;
      wireguard { private-key "EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA="; listen-address 192.0.2.1; listen-port 51820; } }
loop0 { loopback { peer loop1; } address 172.31.1.1/31; }
loop1 { loopback { peer loop0; } }`
	mk := func(routing string) *Config {
		c, err := Parse("t", "system { hostname t; }\ninterfaces {"+ifaces+"}\nrouting {"+routing+"}")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	route := func(body string) string { return "table main { route 198.51.100.0/24 { " + body + " } }" }
	bad := map[string]struct{ routing, want string }{
		"discard":       {route("discard; bfd;"), "bfd"},
		"next-table":    {route("next-table blue; bfd;"), "bfd"},
		"tunnel":        {route("tunnel gre0; bfd;"), "bfd"},
		"irb next-hop":  {route("next-hop 10.10.0.2; bfd;"), "irb"},
		"irb6 next-hop": {route("next-hop 2001:db8:10::2; bfd;"), "irb"},
		"lcp next-hop":  {route("next-hop 203.0.113.9; bfd;"), "linux-cp"},
		"lcp vlan hop":  {route("next-hop 100.64.0.9; bfd;"), "linux-cp"},
		"ecmp 2nd hop":  {route("next-hop 192.0.2.2; next-hop 10.10.0.9; bfd;"), "irb"},
		"irb neighbor":  {"bgp { local-as 1; router-id 1.1.1.1; neighbor 10.10.0.2 { peer-as 2; bfd; } }", "irb"},
		"lcp neighbor":  {"bgp { local-as 1; router-id 1.1.1.1; neighbor 203.0.113.2 { peer-as 2; bfd; } }", "linux-cp"},
		"vlan neighbor": {"bgp { local-as 1; router-id 1.1.1.1; neighbor 100.64.0.2 { peer-as 2; bfd; } }", "linux-cp"},
		"wg next-hop":   {route("next-hop 172.31.0.2; bfd;"), "WireGuard interface wg0"},
		"wg neighbor":   {"bgp { local-as 1; router-id 1.1.1.1; neighbor 172.31.0.2 { peer-as 2; bfd; } }", "WireGuard"},
		"loop next-hop": {route("next-hop 172.31.1.0; bfd;"), "loopback interface loop0"},
	}
	for name, tc := range bad {
		if err := Validate(mk(tc.routing)); !strings.Contains(problems(err), tc.want) || !strings.Contains(problems(err), "bfd") {
			t.Errorf("%s: want bfd + %q, got %v", name, tc.want, err)
		}
	}
	// Out of range values, which a parsed file cannot hold but a built config can.
	c := mk(route("next-hop 192.0.2.2; bfd;"))
	for _, b := range []BFDConfig{{49, 0}, {10001, 0}} {
		b := b
		rt := c.Routing.Tables["main"].Routes[mustPfx("198.51.100.0/24")]
		rt.BFD = &b
		c.Routing.Tables["main"].Routes[mustPfx("198.51.100.0/24")] = rt
		if err := Validate(c); !strings.Contains(problems(err), "interval") {
			t.Errorf("%+v: %v", b, err)
		}
	}
	for name, routing := range map[string]string{
		"plain":          route("next-hop 192.0.2.2; bfd;"),
		"no network bgp": "bgp { local-as 1; router-id 1.1.1.1; neighbor 172.16.9.9 { peer-as 2; local-address 192.0.2.1; bfd; } }",
		"no bfd on irb":  route("next-hop 10.10.0.2;"),
		"inactive":       "table main { inactive: route 198.51.100.0/24 { next-hop 10.10.0.2; bfd; } }",
	} {
		if err := Validate(mk(routing)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBFDDiff(t *testing.T) {
	const bgp = "bgp { local-as 65001; router-id 1.1.1.1; neighbor 10.0.0.2 { peer-as 65000; %s } }"
	const rt = "table main { route 198.51.100.0/24 { next-hop 192.0.2.2; %s } }"
	kinds := func(a, b *Config) (k []Kind) {
		for _, c := range Diff(a, b) {
			k = append(k, c.Kind)
		}
		return
	}
	only := func(a, b *Config) {
		t.Helper()
		if k := kinds(a, b); len(k) != 1 || k[0] != KindBFD {
			t.Fatalf("want one KindBFD, got %v", k)
		}
	}
	none := bfdCfg(t, strings.Replace(rt, "%s", "", 1))
	on := bfdCfg(t, strings.Replace(rt, "%s", "bfd;", 1))
	only(none, on)
	only(on, none)
	only(on, bfdCfg(t, strings.Replace(rt, "%s", "bfd { interval 100; }", 1)))
	if k := kinds(on, on.Clone()); len(k) != 0 {
		t.Fatalf("no change gave %v", k)
	}
	if ch := Diff(none, on)[0]; ch.Path != "bfd" || ch.Old == ch.New {
		t.Fatalf("%+v", ch)
	}

	bn := bfdCfg(t, strings.Replace(bgp, "%s", "", 1))
	bo := bfdCfg(t, strings.Replace(bgp, "%s", "bfd { multiplier 5; }", 1))
	only(bn, bo)
	only(bo, bn)
	if BGPNeighborResets(bn.Routing.BGP.Neighbors[mustAddr("10.0.0.2")], bo.Routing.BGP.Neighbors[mustAddr("10.0.0.2")]) {
		t.Fatal("adding bfd resets the BGP session")
	}
}

// The interface a next-hop is on is looked up in the client's own table: the
// same network on a linux-cp interface in another table is no reason to refuse
// bfd on a route in main, and is one in its own table.
func TestBFDValidateOwnTable(t *testing.T) {
	mk := func(routing string) *Config {
		c, err := Parse("t", `system { hostname t; }
interfaces {
    a { driver afpacket; address 192.0.2.1/24; }
    b { driver afpacket; table blue; address 192.0.2.3/24; linux-cp on; }
}
routing { table blue { } `+routing+` }`)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for name, routing := range map[string]string{
		"route in main":    "table main { route 198.51.100.0/24 { next-hop 192.0.2.2; bfd; } }",
		"neighbor in main": "bgp { local-as 1; router-id 1.1.1.1; neighbor 192.0.2.2 { peer-as 2; bfd; } }",
	} {
		if err := Validate(mk(routing)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	err := Validate(mk("table blue { route 198.51.100.0/24 { next-hop 192.0.2.2; bfd; } }"))
	if !strings.Contains(problems(err), "linux-cp") {
		t.Errorf("route in blue, on b: want refused for linux-cp, got %v", err)
	}
}
