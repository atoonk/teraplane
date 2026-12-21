package engine

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// The follow rig: a runs virtual router 10, and b, which has no address of
// its own, has virtual router 20 following it and bringing a subnet in each
// family.
func vfText(follow, routes string) string {
	return `interfaces {
    a { driver afpacket; ` + vrOwn + ` ` + vrGroup + ` }
    b { driver afpacket; ` + follow + ` }
}
routing {
    table main {
        ` + routes + `
    }
}`
}

const vfFollow = "vrrp 20 { address 198.51.100.1/24; address 2001:db8:1::1/64; follow a vrrp 10; }"

var vfIfB = config.LogicalIf{Device: "b"}

// vfRIB reports whether the RIB holds p from src on interface b.
func vfRIB(g *acRig, p string, src string) bool {
	for _, c := range g.e.RIB().Candidates("main") {
		if c.Prefix == netip.MustParsePrefix(p) && c.Source == src && c.If == vfIfB {
			return true
		}
	}
	return false
}

// The subnet a following virtual router brings is a connected route of the
// router for exactly as long as it is Active: in the RIB, where the routing
// protocols find it, and on the worker. A route to the same subnet from
// another source (the one a Backup learns from the Active Router) is behind
// it meanwhile and installed otherwise.
func TestVRRPFollowerSubnetFollowsTheRouterIntoTheRIB(t *testing.T) {
	const routes = "route 198.51.100.0/24 { next-hop 192.0.2.9; } route 2001:db8:1::/64 { next-hop 2001:db8::9; }"
	const static4, static6 = "route 198.51.100.0/24 static via 192.0.2.9 if0", "route 2001:db8:1::/64 static via 2001:db8::9 if0"
	const conn4, conn6 = "route 198.51.100.0/24 connected if1", "route 2001:db8:1::/64 connected if1"
	g := acBoot(t, vfText(vfFollow, routes))
	holds := func() bool {
		st := g.state()
		return vfRIB(g, "198.51.100.0/24", rib.SourceConnected) && vfRIB(g, "2001:db8:1::/64", rib.SourceConnected) &&
			vfRIB(g, "198.51.100.1/32", rib.SourceLocal) && vfRIB(g, "2001:db8:1::1/128", rib.SourceLocal) &&
			vrHas(st, conn4) && vrHas(st, conn6) && !vrHas(st, static4) && !vrHas(st, static6) &&
			vrHas(st, "addr b 198.51.100.1") && vrHas(st, "addr b 2001:db8:1::1")
	}
	gone := func() bool {
		st := g.state()
		for _, c := range g.e.RIB().Candidates("main") {
			if c.If == vfIfB && c.Source != rib.SourceStatic && !c.Prefix.Addr().IsLinkLocalUnicast() {
				return false
			}
		}
		return vrHas(st, static4) && vrHas(st, static6) && !vrHas(st, conn4) && !vrHas(st, conn6) &&
			!vrHas(st, "addr b 198.51.100.1") && !vrHas(st, "addr b 2001:db8:1::1")
	}
	dump := func() string { return strings.Join(g.state(), "\n") }
	if !gone() {
		t.Fatalf("a Backup at boot:\n%s\nRIB: %v", dump(), g.e.RIB().Candidates("main"))
	}
	vrWait(t, "takeover after boot", holds)
	for round := 0; round < 3; round++ {
		stop := vrBetter(g)
		vrWait(t, "yield to a better router", gone)
		stop()
		vrWait(t, "takeover from a silent router", holds)
	}

	// Another length: the old subnet leaves the RIB with the commit.
	if err := g.commit(vfText("vrrp 20 { address 198.51.100.1/25; address 2001:db8:1::1/64; follow a vrrp 10; }", routes)); err != nil {
		t.Fatal(err)
	}
	if vfRIB(g, "198.51.100.0/24", rib.SourceConnected) {
		t.Fatal("the /24 is still a connected route after the commit that made it a /25")
	}
	vrWait(t, "the /25", func() bool {
		st := g.state()
		return vfRIB(g, "198.51.100.0/25", rib.SourceConnected) && vrHas(st, "route 198.51.100.0/25 connected if1") && vrHas(st, static4)
	})

	// The follower removed: nothing of it stays, the static routes are in.
	if err := g.commit(vfText("", routes)); err != nil {
		t.Fatal(err)
	}
	if !gone() {
		t.Fatalf("after the commit that removed the follower:\n%s\nRIB: %v", dump(), g.e.RIB().Candidates("main"))
	}
	if !vrLocal(g, "main", vrVIP4) {
		t.Fatal("the router it followed lost its address with it")
	}
}

// TestRedistributeConnectedFollowsVRRP: the subnet a following virtual router
// brings is announced by `redistribute connected` while the router holds it
// and not otherwise, and never by `redistribute static`. It is in no
// interface's addresses, so the configuration alone cannot say.
func TestRedistributeConnectedFollowsVRRP(t *testing.T) {
	parse := func(kind string) *config.Config {
		c, err := config.Parse("t", `
interfaces {
    eth0 { driver afpacket; address 192.0.2.2/24; address 2001:db8:1::2/64;
           vrrp 10 { address 192.0.2.1; address 2001:db8:1::1; } }
    eth1 { driver afpacket;
           vrrp 20 { address 198.51.100.1/24; address 2001:db8:2::1/64; follow eth0 vrrp 10; } }
}
routing {
    table main { }
    bgp { local-as 64500; router-id 192.0.2.2; redistribute `+kind+`; }
}`)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	listen := []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24"), netip.MustParsePrefix("2001:db8:1::2/64")}
	held := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:2::/64")}
	set := func(c *config.Config, held []netip.Prefix) []string {
		var got []string
		for _, r := range redistributeRoutes(c, "main", listen, held, nil, nil, nil) {
			got = append(got, r.Prefix.String())
		}
		slices.Sort(got)
		return got
	}
	own := []string{"192.0.2.0/24", "2001:db8:1::/64"}
	if got := set(parse("connected"), nil); !slices.Equal(got, own) {
		t.Fatalf("as Backup it originates %v, want %v", got, own)
	}
	want := []string{"192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/64", "2001:db8:2::/64"}
	if got := set(parse("connected"), held); !slices.Equal(got, want) {
		t.Fatalf("as Active it originates %v, want %v", got, want)
	}
	if got := set(parse("static"), held); len(got) != 0 {
		t.Fatalf("redistribute static originates %v", got)
	}
}

// TestVRRPFollowerTakeoverTheEngineNeverSaw: a follower takes over and stands
// down again while the engine's reader waits for the lock (a commit is in
// progress). The reader then finds the set of addresses as it last saw it,
// and the workers have written and removed the subnet's connected route over
// the static route that was in that slot. The static route must be back.
func TestVRRPFollowerTakeoverTheEngineNeverSaw(t *testing.T) {
	const routes = "route 198.51.100.0/24 { next-hop 192.0.2.9; }"
	const static4 = "route 198.51.100.0/24 static via 192.0.2.9 if0"
	const conn4 = "route 198.51.100.0/24 connected if1"
	g := acBoot(t, vfText(vfFollow, routes))
	stop := vrBetter(g)
	vrWait(t, "Backup, with the static route", func() bool {
		st := g.state()
		return vrHas(st, static4) && !vrHas(st, conn4)
	})

	g.e.mu.Lock()
	stop()
	vrWait(t, "the takeover, on the workers", func() bool { return vrHas(g.state(), conn4) })
	stop = vrBetter(g)
	defer stop()
	vrWait(t, "the stand-down, on the workers", func() bool { return !vrHas(g.state(), conn4) })
	g.e.mu.Unlock()

	vrWait(t, "the static route back in its slot", func() bool { return vrHas(g.state(), static4) })
	if vfRIB(g, "198.51.100.0/24", "connected") {
		t.Fatalf("the RIB after the stand-down: %v", g.e.RIB().Candidates("main"))
	}
}

// A static route whose next hop is in the subnet a following virtual router
// brings (the firewall behind a LAN the router has no address on) is taken
// by the configuration, and is in use for exactly as long as the router is
// the Active Router there.
func TestVRRPFollowerSubnetCarriesStaticRoutes(t *testing.T) {
	const routes = "route 10.50.0.0/16 { next-hop 198.51.100.20; } route 2001:db8:50::/48 { next-hop 2001:db8:1::20; }"
	g := acBoot(t, vfText(vfFollow, routes))
	in := func() bool {
		st := g.state()
		return vrHas(st, "route 10.50.0.0/16 static via 198.51.100.20 if1") &&
			vrHas(st, "route 2001:db8:50::/48 static via 2001:db8:1::20 if1")
	}
	out := func() bool {
		for _, l := range g.state() {
			if strings.Contains(l, "10.50.0.0/16") || strings.Contains(l, "2001:db8:50::/48") {
				return false
			}
		}
		return true
	}
	vrWait(t, "takeover after boot", in)
	for round := 0; round < 2; round++ {
		stop := vrBetter(g)
		vrWait(t, "Backup: the routes are out", out)
		stop()
		vrWait(t, "Active again: the routes are back", in)
	}
}
