package engine

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// An address of the interface that becomes the address of a following
// virtual router on it (or the other way round, or beside another address in
// the same subnet) in one commit: the two steps of the commit both write the
// same address and the same connected route, in an order neither knows of.
// Afterwards the worker must have what the RIB says the router has.
func TestVRRPFollowerAddressChangesHands(t *testing.T) {
	const plain = "address 198.51.100.1/24; address 2001:db8:1::1/64;"
	const other = "address 198.51.100.2/24; address 2001:db8:1::2/64;"
	const conn4, conn6 = "route 198.51.100.0/24 connected if1", "route 2001:db8:1::/64 connected if1"
	for _, c := range []struct{ name, from, to string }{
		{"own address to follower", plain, vfFollow},
		{"follower to own address", vfFollow, plain},
		{"other address in the subnet to follower", other, vfFollow},
		{"follower to other address in the subnet", vfFollow, other},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := acBoot(t, vfText(c.from, ""))
			has := func() bool {
				st := g.state()
				return vrHas(st, conn4) && vrHas(st, conn6) &&
					vfRIB(g, "198.51.100.0/24", rib.SourceConnected) && vfRIB(g, "2001:db8:1::/64", rib.SourceConnected)
			}
			// The leader is Active first: a follower that is not yet when
			// the commit runs writes nothing, and the case proves nothing.
			vrWait(t, "the leader Active", func() bool { return vrLocal(g, "main", vrVIP4) })
			vrWait(t, "the subnet before the commit", has)
			if err := g.commit(vfText(c.to, "")); err != nil {
				t.Fatal(err)
			}
			vrWait(t, "the subnet after the commit, on the worker and in the RIB", has)
			addr := "198.51.100.1"
			if c.to == other {
				addr = "198.51.100.2"
			}
			if st := g.state(); !slices.ContainsFunc(st, func(l string) bool { return strings.HasPrefix(l, "addr ") && strings.Contains(l, addr) }) {
				t.Fatalf("the worker does not have %s after the commit: %v", addr, st)
			}
			// And it is still the follower's to take away, or the
			// interface's to keep.
			stop := vrBetter(g)
			defer stop()
			if c.to == vfFollow {
				vrWait(t, "Backup: the subnet is gone", func() bool {
					st := g.state()
					return !vrHas(st, conn4) && !vrHas(st, conn6)
				})
				return
			}
			vrWait(t, "Backup", func() bool { return !vrLocal(g, "main", vrVIP4) })
			if !has() {
				t.Fatalf("the interface's own subnet left with the leader: %v", g.state())
			}
		})
	}
}

// A takeover and a stand-down the engine never saw, during a commit that
// takes the follower out: the configuration no longer says what the workers
// wrote over, and the route that was in that slot must be back all the same.
func TestVRRPFollowerTakeoverMissedWhileItIsDeleted(t *testing.T) {
	const routes = "route 198.51.100.0/24 { next-hop 192.0.2.9; }"
	const static4 = "route 198.51.100.0/24 static via 192.0.2.9 if0"
	const conn4 = "route 198.51.100.0/24 connected if1"
	g := acBoot(t, vfText(vfFollow, routes))
	stop := vrBetter(g)
	vrWait(t, "Backup, with the static route", func() bool {
		st := g.state()
		return vrHas(st, static4) && !vrHas(st, conn4)
	})
	if err := g.e.SetCandidate(vfText("", routes)); err != nil {
		t.Fatal(err)
	}
	g.e.mu.Lock()
	stop()
	vrWait(t, "the takeover, on the workers", func() bool { return vrHas(g.state(), conn4) })
	stop = vrBetter(g)
	defer stop()
	vrWait(t, "the stand-down, on the workers", func() bool { return !vrHas(g.state(), conn4) })
	_, err := g.e.commitLocked(CommitOpts{}, "commit")
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the static route back in its slot", func() bool { return vrHas(g.state(), static4) })
}

// 169.254.0.0/16 on an interface is a subnet like any other: a connected
// route in the RIB as on the worker, and a next hop in it resolves. Brought by
// a following virtual router it comes and goes with that one.
func TestIPv4LinkLocalSubnetIsConnected(t *testing.T) {
	const routes = "route 10.50.0.0/16 { next-hop 169.254.5.20; }"
	const conn, static = "route 169.254.5.0/24 connected if1", "route 10.50.0.0/16 static via 169.254.5.20 if1"
	t.Run("an interface address", func(t *testing.T) {
		g := acBoot(t, vfText("address 169.254.5.1/24;", routes))
		vrWait(t, "connected, and the route through it", func() bool {
			st := g.state()
			return vrHas(st, conn) && vrHas(st, static) && vfRIB(g, "169.254.5.0/24", rib.SourceConnected)
		})
	})
	t.Run("a following virtual router", func(t *testing.T) {
		g := acBoot(t, vfText("", ""))
		if err := g.commit(vfText("vrrp 20 { address 169.254.5.1/24; follow a vrrp 10; }", routes)); err != nil {
			t.Fatal(err)
		}
		vrWait(t, "Active: connected, and the route through it", func() bool {
			st := g.state()
			return vrHas(st, conn) && vrHas(st, static) && vfRIB(g, "169.254.5.0/24", rib.SourceConnected)
		})
		stop := vrBetter(g)
		defer stop()
		vrWait(t, "Backup: both gone", func() bool {
			st := g.state()
			return !vrHas(st, conn) && !vrHas(st, static) && !vfRIB(g, "169.254.5.0/24", rib.SourceConnected)
		})
	})
}

// `redistribute static` does not announce, from a Backup, a route whose
// every next hop is in a subnet a following virtual router brings: the Backup
// has no way to it. The Active Router announces it. A discard route, and one
// with a next hop elsewhere, are announced by both.
func TestRedistributeStaticThroughAFollowersSubnet(t *testing.T) {
	c, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; } }
    b { driver afpacket; vrrp 20 { address 198.51.100.1/24; address 2001:db8:1::1/64; follow a vrrp 10; } }
}
routing {
    table main {
        route 10.50.0.0/16 { next-hop 198.51.100.20; }
        route 10.51.0.0/16 { next-hop 192.0.2.9; }
        route 10.52.0.0/16 { discard; }
        route 10.53.0.0/16 { next-hop 198.51.100.20; next-hop 192.0.2.9; }
        route 2001:db8:50::/48 { next-hop 2001:db8:1::20; }
    }
    bgp { local-as 65001; router-id 192.0.2.2; redistribute static; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	listen := []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24"), netip.MustParsePrefix("2001:db8::2/64")}
	got := func(held []netip.Prefix) string {
		var out []string
		for _, r := range redistributeRoutes(c, "main", listen, held, nil, nil, nil) {
			out = append(out, r.Prefix.String())
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	if g, want := got(nil), "10.51.0.0/16 10.52.0.0/16 10.53.0.0/16"; g != want {
		t.Errorf("Backup announces %q, want %q", g, want)
	}
	held := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:1::/64")}
	if g, want := got(held), "10.50.0.0/16 10.51.0.0/16 10.52.0.0/16 10.53.0.0/16 2001:db8:50::/48"; g != want {
		t.Errorf("Active announces %q, want %q", g, want)
	}
}

// Unit 0 of irb is a unit like its others: the addresses a virtual router on
// it holds are in the RIB, with the subnet a follower there brings.
func TestVRRPMirrorsOnIRBUnitZero(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; } }
    lan { driver afpacket; bridge-domain bd; }
    irb { unit 0 { table blue; address 198.51.100.9/24; vrrp 20 { address 198.51.100.1/24; follow a vrrp 10; } } }
}
bridge-domains { bd { l3-interface irb.0; } }
routing { table main { } table blue { } }`)
	if err != nil {
		t.Fatal(err)
	}
	irb0 := config.LogicalIf{Device: config.IRBDevice}
	e := &Engine{vrrpAddrs: map[config.LogicalIf][]netip.Prefix{irb0: {netip.MustParsePrefix("198.51.100.1/24")}}}
	var got []string
	for _, m := range e.vrrpMirrors(cfg) {
		got = append(got, m.Table+" "+m.Prefix.String()+" "+m.Source)
	}
	slices.Sort(got)
	want := []string{"blue 198.51.100.0/24 " + rib.SourceConnected, "blue 198.51.100.1/32 " + rib.SourceLocal}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := addrsOf(cfg, "irb", 0); len(got) != 1 || got[0].String() != "198.51.100.9/24" {
		t.Fatalf("addrsOf(irb.0) = %v", got)
	}
	if got := tableAt(cfg, "irb", 0); got != "blue" {
		t.Fatalf("tableAt(irb.0) = %q, want blue", got)
	}
}

// 169.254.0.0/16 is not advertised, whether an interface has it or a
// following virtual router brings it: it means nothing beyond its link. A
// static route through it is.
func TestRedistributeLeavesIPv4LinkLocalAtHome(t *testing.T) {
	c, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; } }
    b { driver afpacket; vrrp 20 { address 169.254.5.1/24; follow a vrrp 10; } }
    c { driver afpacket; address 169.254.9.1/24; }
}
routing {
    table main { route 10.50.0.0/16 { next-hop 169.254.5.20; } }
    bgp { local-as 65001; router-id 192.0.2.2; redistribute connected; redistribute static; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	listen := []netip.Prefix{netip.MustParsePrefix("192.0.2.2/24")}
	var got []string
	for _, r := range redistributeRoutes(c, "main", listen, []netip.Prefix{netip.MustParsePrefix("169.254.5.0/24")}, nil, nil, nil) {
		got = append(got, r.Prefix.String())
	}
	slices.Sort(got)
	if g, want := strings.Join(got, " "), "10.50.0.0/16 192.0.2.0/24"; g != want {
		t.Errorf("advertises %q, want %q", g, want)
	}
}
