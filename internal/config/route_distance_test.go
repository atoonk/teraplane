package config

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func distCfg(t *testing.T, routes string) *Config {
	t.Helper()
	c, err := Parse("t", "system { hostname t; }\ninterfaces { wan0 { driver afpacket; address 192.0.2.1/24; } }\nrouting { table main {\n"+routes+"\n} }")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// `next-hop <ip> distance <n>` parses into per-hop distances, beside weight
// and labels and with bfd, and print -> parse -> print keeps it. A route whose
// next-hops are all at the default carries none and prints as before.
func TestRouteDistanceParsePrint(t *testing.T) {
	c := distCfg(t, `
    route 0.0.0.0/0 {
        next-hop 192.0.2.2 weight 3 labels [ 100 ];
        next-hop 192.0.2.3 weight 1;
        next-hop 192.0.2.6 distance 10;
        bfd;
    }
    route 198.51.100.0/24 { next-hop 192.0.2.2 distance 250; }
    route 203.0.113.0/24 { next-hop 192.0.2.2 distance 1; next-hop 192.0.2.3; }`)
	rts := c.Routing.Tables["main"].Routes
	if d := rts[mustPfx("0.0.0.0/0")].HopDistances(); !slices.Equal(d, []uint16{1, 1, 10}) {
		t.Fatalf("distances %v, want [1 1 10]", d)
	}
	if d := rts[mustPfx("198.51.100.0/24")].HopDistances(); !slices.Equal(d, []uint16{250}) {
		t.Fatalf("single next-hop: distances %v, want [250]", d)
	}
	if r := rts[mustPfx("203.0.113.0/24")]; r.Distances != nil || r.HopDistances() != nil {
		t.Fatalf("all at the default: %+v", r)
	}
	out := Print(c)
	for _, want := range []string{
		"next-hop 192.0.2.2 weight 3 labels [ 100 ];\n",
		"next-hop 192.0.2.3 weight 1;\n",
		"next-hop 192.0.2.6 weight 1 distance 10;\n",
		"route 198.51.100.0/24 { next-hop 192.0.2.2 distance 250; }\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("print lacks %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "distance") != 2 {
		t.Errorf("a default distance is printed:\n%s", out)
	}
	c2, err := Parse("t", out)
	if err != nil {
		t.Fatalf("reparse: %v\n%s", err, out)
	}
	if again := Print(c2); again != out {
		t.Fatalf("not stable:\n%s\nthen:\n%s", out, again)
	}
	// JSON keeps them as numbers, beside the weights.
	js, err := json.Marshal(rts[mustPfx("0.0.0.0/0")])
	var back Route
	if err != nil || !strings.Contains(string(js), `"distances":[1,1,10]`) || json.Unmarshal(js, &back) != nil ||
		!slices.Equal(back.Distances, []uint16{1, 1, 10}) {
		t.Fatalf("json: %s %v", js, err)
	}
	// The set form replaces the next-hops, and their distances with them.
	if err := ApplySet(c2, "set routing table main route 198.51.100.0/24 next-hop 192.0.2.3"); err != nil ||
		c2.Routing.Tables["main"].Routes[mustPfx("198.51.100.0/24")].Distances != nil {
		t.Fatalf("set next-hop kept the distance: %v", err)
	}
	cl := c.Clone()
	cl.Routing.Tables["main"].Routes[mustPfx("0.0.0.0/0")].Distances[2] = 99
	if rts[mustPfx("0.0.0.0/0")].Distances[2] != 10 {
		t.Fatal("Clone shares the distances")
	}
}

func TestRouteDistanceRefused(t *testing.T) {
	for name, body := range map[string]string{
		"zero":       "next-hop 192.0.2.2 distance 0;",
		"over":       "next-hop 192.0.2.2 distance 256;",
		"word":       "next-hop 192.0.2.2 distance low;",
		"no value":   "next-hop 192.0.2.2 distance;",
		"on discard": "discard distance 10;",
	} {
		_, err := Parse("t", "system { hostname t; }\nrouting { table main { route 198.51.100.0/24 { "+body+" } } }")
		if err == nil {
			t.Errorf("%s: %q accepted", name, body)
		}
	}
	// A configuration that did not come through the parser (JSON) is held to
	// the same rules at commit.
	for name, d := range map[string][]uint16{"zero": {1, 0}, "one for two next-hops": {10}} {
		c := distCfg(t, "route 198.51.100.0/24 { next-hop 192.0.2.2; next-hop 192.0.2.3; }")
		rt := c.Routing.Tables["main"].Routes[mustPfx("198.51.100.0/24")]
		rt.Distances = d
		c.Routing.Tables["main"].Routes[mustPfx("198.51.100.0/24")] = rt
		if err := Validate(c); err == nil || !strings.Contains(err.Error(), "distance") {
			t.Errorf("%s: validate says %v", name, err)
		}
	}
}

// A distance is a route change of its own, shown in the plan; writing the
// default out is no change.
func TestRouteDistanceDiff(t *testing.T) {
	mk := func(backup string) *Config {
		return distCfg(t, "route 0.0.0.0/0 { next-hop 192.0.2.2; next-hop 192.0.2.6"+backup+"; }")
	}
	if ch := Diff(mk(""), mk(" distance 1")); len(ch) != 0 {
		t.Fatalf("the default written out is a change: %+v", ch)
	}
	ch := Diff(mk(" distance 10"), mk(" distance 20"))
	if len(ch) != 1 || ch[0].Kind != KindRoute || ch[0].Verb != Modify {
		t.Fatalf("want one route modify, got %+v", ch)
	}
	if !strings.Contains(ch[0].Old, "192.0.2.6 (distance 10)") || !strings.Contains(ch[0].New, "192.0.2.6 (distance 20)") {
		t.Fatalf("plan shows %q -> %q", ch[0].Old, ch[0].New)
	}
	if ch := Diff(mk(""), mk(" distance 10")); len(ch) != 1 || ch[0].Kind != KindRoute {
		t.Fatalf("adding a distance: %+v", ch)
	}
}

// The set form takes the distance of its one next-hop, as the braces do.
func TestRouteDistanceSet(t *testing.T) {
	c := distCfg(t, "")
	if err := ApplySet(c, "set routing table main route 198.51.100.0/24 next-hop 192.0.2.2 distance 250"); err != nil {
		t.Fatal(err)
	}
	rt := c.Routing.Tables["main"].Routes[mustPfx("198.51.100.0/24")]
	if rt.NextHop != netip.MustParseAddr("192.0.2.2") || !slices.Equal(rt.HopDistances(), []uint16{250}) {
		t.Fatalf("set: %+v", rt)
	}
	if !strings.Contains(Print(c), "route 198.51.100.0/24 { next-hop 192.0.2.2 distance 250; }") {
		t.Fatalf("print:\n%s", Print(c))
	}
	for _, bad := range []string{"distance 0", "distance 256", "distance x", "distance", "weight 3"} {
		if err := ApplySet(c, "set routing table main route 198.51.100.0/24 next-hop 192.0.2.2 "+bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A distance needs a next-hop: one on a route without (set programmatically,
// as the JSON API can) is refused, and so is a distance given twice.
func TestRouteDistanceRefusedWithoutANextHop(t *testing.T) {
	c, err := Parse("t", `interfaces { a { driver afpacket; address 192.0.2.1/24; } }
routing { table main { route 198.51.100.0/24 { discard; } } }`)
	if err != nil {
		t.Fatal(err)
	}
	rt := c.Routing.Tables["main"].Routes[netip.MustParsePrefix("198.51.100.0/24")]
	rt.Distances = []uint16{256}
	c.Routing.Tables["main"].Routes[netip.MustParsePrefix("198.51.100.0/24")] = rt
	if err := Validate(c.Effective()); err == nil || !strings.Contains(err.Error(), "a distance is set on a next-hop") {
		t.Fatalf("a discard route with a distance: %v", err)
	}
	if _, err := Parse("t", `routing { table main { route 198.51.100.0/24 { next-hop 192.0.2.2 distance 3 distance 80; } } }`); err == nil ||
		!strings.Contains(err.Error(), "distance given twice") {
		t.Fatalf("a distance given twice: %v", err)
	}
}

// Setting a route's next-hop replaces its next-hops and everything parallel to
// them: the old next-hop's MPLS labels do not stay on the new one.
func TestSetNextHopClearsLabels(t *testing.T) {
	c, err := Parse("t", `routing { table main { route 198.51.100.0/24 { next-hop 192.0.2.2 labels [ 100 ]; } } }`)
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplySet(c, "set routing table main route 198.51.100.0/24 next-hop 192.0.2.3 distance 10"); err != nil {
		t.Fatal(err)
	}
	rt := c.Routing.Tables["main"].Routes[netip.MustParsePrefix("198.51.100.0/24")]
	if rt.Labels != nil || rt.NextHop != netip.MustParseAddr("192.0.2.3") {
		t.Fatalf("after set: %+v", rt)
	}
}
