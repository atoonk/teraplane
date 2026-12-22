package engine

import (
	"net/netip"
	"slices"
	"testing"
)

// The floating route wins its prefix as the RIB has it (staticActiveLocked,
// what `redistribute static` asks). The primary is on an irb unit no bridge
// domain names, so the backup (30) is the route, and it loses to a source at
// 20; binding the unit makes the primary (1) the route, which wins; the
// source going leaves it winning.
func TestFloatingRouteWinsAsTheRIBHasIt(t *testing.T) {
	text := func(bind string) string {
		return `interfaces {
    a { driver afpacket; address 10.2.0.1/24; }
    b { driver afpacket; bridge-domain bd; }
    irb { unit 10 { address 198.51.100.1/24; } }
}
bridge-domains { bd { ` + bind + ` mac 02:00:00:00:10:01; } }
routing { table main { route 203.0.113.0/24 { next-hop 198.51.100.2; next-hop 10.2.0.2 distance 30; } } }`
	}
	g := irbRig(t, text(""))
	float := netip.MustParsePrefix("203.0.113.0/24")
	wins := func() bool {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		return g.e.staticActiveLocked("main", float)
	}
	if !wins() {
		t.Fatal("backup alone: the route does not win")
	}
	if err := g.e.RegisterEphemeral("probe", 20, 0); err != nil {
		t.Fatal(err)
	}
	if err := g.e.EphemeralApplyTable("probe", "main", []EphemeralRoute{{Prefix: float, NextHop: netip.MustParseAddr("10.2.0.9")}}); err != nil {
		t.Fatal(err)
	}
	if wins() {
		t.Fatal("backup (30) against a source at 20: the route wins")
	}
	if err := g.commit(text("l3-interface irb.10;")); err != nil {
		t.Fatal(err)
	}
	if !wins() {
		t.Fatal("primary (1) against a source at 20: the route does not win")
	}
	if err := g.e.EphemeralApplyTable("probe", "main", nil); err != nil {
		t.Fatal(err)
	}
	if !wins() {
		t.Fatal("primary alone: the route does not win")
	}
}

// The case that made the route vanish: a primary whose interface the
// dataplane does not have (an irb unit no bridge domain names) left the
// route with no next hop though its backup was usable. The backup carries it
// now, and binding the unit moves it back to the primary.
func TestFloatingRouteUsesItsBackupWhenThePrimaryIsAbsent(t *testing.T) {
	text := func(bind string) string {
		return `interfaces {
    a { driver afpacket; address 10.2.0.1/24; }
    b { driver afpacket; bridge-domain bd; }
    irb { unit 10 { address 198.51.100.1/24; } }
}
bridge-domains { bd { ` + bind + ` mac 02:00:00:00:10:01; } }
routing { table main { route 203.0.113.0/24 { next-hop 198.51.100.2; next-hop 10.2.0.2 distance 30; } } }`
	}
	g := irbRig(t, text(""))
	has := func(want string) bool {
		return slices.ContainsFunc(g.selection(), func(s string) bool { return s == want })
	}
	if sel := g.selection(); !has("add main 203.0.113.0/24 via 10.2.0.2 (static)") {
		t.Fatalf("primary absent: selection %v, want the backup", sel)
	}
	if err := g.commit(text("l3-interface irb.10;")); err != nil {
		t.Fatal(err)
	}
	if sel := g.selection(); !has("add main 203.0.113.0/24 via 198.51.100.2 (static)") {
		t.Fatalf("primary bound: selection %v, want the primary", sel)
	}
}

// What a table's speaker is handed follows the RIB through the asynchronous
// check: a floating route and a route of one distance above 1 are announced
// while they win and withdrawn while a source at 20 carries their prefix; a
// plain static route is announced throughout.
func TestFloatingAnnouncementFollowsTheRIB(t *testing.T) {
	text := `interfaces {
    a { driver afpacket; address 10.2.0.1/24; }
    b { driver afpacket; bridge-domain bd; }
    irb { unit 10 { address 198.51.100.1/24; } }
}
bridge-domains { bd { mac 02:00:00:00:10:01; } }
routing {
    table main {
        route 203.0.113.0/24 { next-hop 198.51.100.2; next-hop 10.2.0.2 distance 30; }
        route 198.18.0.0/16 { next-hop 10.2.0.2 distance 250; }
        route 192.0.2.0/24 { next-hop 10.2.0.3; }
    }
    bgp { local-as 64500; router-id 10.2.0.1; redistribute static; neighbor 10.2.0.9 { peer-as 65010; } }
}`
	g := irbRig(t, text)
	o := newOriginRig(t, g)
	announced := func(want ...string) { t.Helper(); o.want(t, want...) }
	announced("192.0.2.0/24", "198.18.0.0/16", "203.0.113.0/24")

	if err := g.e.RegisterEphemeral("probe", 20, 0); err != nil {
		t.Fatal(err)
	}
	via := netip.MustParseAddr("10.2.0.9")
	if err := g.e.EphemeralApplyTable("probe", "main", []EphemeralRoute{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), NextHop: via},
		{Prefix: netip.MustParsePrefix("198.18.0.0/16"), NextHop: via},
	}); err != nil {
		t.Fatal(err)
	}
	announced("192.0.2.0/24")

	if err := g.e.EphemeralApplyTable("probe", "main", nil); err != nil {
		t.Fatal(err)
	}
	announced("192.0.2.0/24", "198.18.0.0/16", "203.0.113.0/24")
}
