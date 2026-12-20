package engine

import (
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
)

const floatRoutes = `route 203.0.113.0/24 { next-hop 198.51.100.2; next-hop 10.2.0.2 distance 30; }
        route 192.0.2.0/24 { next-hop 10.2.0.3; }`

// `redistribute static` announces a floating route only while it wins its
// prefix; a route of one distance is announced from the configuration as
// before.
func TestRedistributeFloatingOnlyWhileItWins(t *testing.T) {
	c, err := config.Parse("t", acText("address 198.51.100.1/24;", floatRoutes)+`
routing { bgp { local-as 64500; router-id 10.2.0.1; redistribute static; } }`)
	if err != nil {
		t.Fatal(err)
	}
	listen := []netip.Prefix{netip.MustParsePrefix("10.2.0.1/24")}
	announced := func(wins bool) []string {
		var out []string
		for _, r := range redistributeRoutes(c, "main", listen, nil, nil,
			func(string, netip.Prefix) bool { return wins }) {
			out = append(out, r.Prefix.String())
		}
		slices.Sort(out)
		return out
	}
	if got := announced(true); !slices.Equal(got, []string{"192.0.2.0/24", "203.0.113.0/24"}) {
		t.Fatalf("floating route winning: %v", got)
	}
	if got := announced(false); !slices.Equal(got, []string{"192.0.2.0/24"}) {
		t.Fatalf("floating route not winning: %v", got)
	}
}

// The winners follow the RIB. The primary is on an irb unit no bridge domain
// names, so the backup (30) is the route, and it loses to a source at 20;
// binding the unit makes the primary (1) the route, which wins; the source
// going leaves it winning.
func TestFloatWinnersFollowTheRIB(t *testing.T) {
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
	announce, err := config.Parse("t", text("")+`
routing { bgp { local-as 64500; router-id 10.2.0.1; redistribute static; } }`)
	if err != nil {
		t.Fatal(err)
	}
	winners := func() []netip.Prefix {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		return g.e.floatWinnersLocked(announce.Effective())["main"]
	}
	float := netip.MustParsePrefix("203.0.113.0/24")
	if w := winners(); !slices.Equal(w, []netip.Prefix{float}) {
		t.Fatalf("backup alone: winners %v", w)
	}
	if err := g.e.RegisterEphemeral("probe", 20, 0); err != nil {
		t.Fatal(err)
	}
	if err := g.e.EphemeralApplyTable("probe", "main", []EphemeralRoute{{Prefix: float, NextHop: netip.MustParseAddr("10.2.0.9")}}); err != nil {
		t.Fatal(err)
	}
	if w := winners(); len(w) != 0 {
		t.Fatalf("backup (30) against a source at 20: winners %v, want none", w)
	}
	if err := g.commit(text("l3-interface irb.10;")); err != nil {
		t.Fatal(err)
	}
	if w := winners(); !slices.Equal(w, []netip.Prefix{float}) {
		t.Fatalf("primary (1) against a source at 20: winners %v", w)
	}
	if err := g.e.EphemeralApplyTable("probe", "main", nil); err != nil {
		t.Fatal(err)
	}
	if w := winners(); !slices.Equal(w, []netip.Prefix{float}) {
		t.Fatalf("primary alone: winners %v", w)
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
	var mu sync.Mutex
	var last []string
	g.e.mu.Lock()
	g.e.originateHook = func(_ string, routes []bgp.Route) {
		var ps []string
		for _, r := range routes {
			ps = append(ps, r.Prefix.String())
		}
		slices.Sort(ps)
		mu.Lock()
		last = ps
		mu.Unlock()
	}
	if g.e.bgpMgrs == nil {
		g.e.bgpMgrs = map[string]*bgp.Manager{}
	}
	g.e.bgpMgrs["main"] = &bgp.Manager{} // never called: the hook stands in for it
	g.e.floatCheckLocked(g.e.active.Load().Effective)
	g.e.mu.Unlock()
	t.Cleanup(func() { // before the rig's Close, which would stop the speaker
		g.e.mu.Lock()
		delete(g.e.bgpMgrs, "main")
		g.e.mu.Unlock()
	})
	announced := func(want ...string) {
		t.Helper()
		slices.Sort(want)
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			got := slices.Clone(last)
			mu.Unlock()
			if slices.Equal(got, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("announced %v, want %v", got, want)
			}
		}
	}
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
