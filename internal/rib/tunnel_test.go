package rib

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A tunnel route (a static route into a GRE or WireGuard interface) is a
// candidate like any other (docs/DESIGN-RIB.md, "Route kinds"): it competes
// for its prefix by distance, and it is always installable, because a
// point-to-point interface has nothing to resolve and the RIB does not know
// which interfaces exist. A next hop that lies inside one is unresolved, as it
// is inside a next-table route: the RIB does not resolve a next hop through a
// tunnel, and it does not fall back to a shorter route. These tests state all
// of that; TestTunnelDifferential checks it against a second implementation.

func setTunnel(t *testing.T, r *RIB, table, prefix, source, tunnel string) []Op {
	t.Helper()
	ops, err := r.Set(Entry{Table: table, Prefix: pfx(prefix), Source: source, Kind: KindTunnel, Tunnel: tunnel})
	if err != nil {
		t.Fatal(err)
	}
	return ops
}

func TestTunnelLifecycle(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		ops := setTunnel(t, r, "main", "203.0.113.0/24", SourceStatic, "gre1")
		wantOps(t, "set", ops, "add main 203.0.113.0/24 tunnel gre1 (static)")
		if o := ops[0]; o.Kind != KindTunnel || o.Tunnel != "gre1" || o.NextTable != "" || len(o.Paths) != 0 || o.NextHop.IsValid() || o.If.Device != "" {
			t.Fatalf("a tunnel op: %+v", o)
		}
		e := candidate(t, r, "main", "203.0.113.0/24", SourceStatic)
		if e.Status != StatusActive || e.Drop || e.Tunnel != "gre1" || e.ViaPrefix.IsValid() || len(e.Paths) != 0 || e.Distance != DistanceStatic {
			t.Fatalf("candidate: %+v", e)
		}
		if ops := setTunnel(t, r, "main", "203.0.113.0/24", SourceStatic, "gre1"); len(ops) != 0 {
			t.Fatalf("the same tunnel route again produced ops: %v", ops)
		}
		m, ok := r.Lookup("main", ip("203.0.113.9"))
		if !ok || m.Prefix != pfx("203.0.113.0/24") || m.Best.Kind != KindTunnel || m.Best.Tunnel != "gre1" || m.Best.Drop {
			t.Fatalf("lookup: %+v, %v", m, ok)
		}
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "tunnel gre1" {
			t.Fatalf("installed: %s", got)
		}
		wantOps(t, "reinstall", r.ReinstallOps(), "add main 203.0.113.0/24 tunnel gre1 (static)")

		// another interface on the same key is one add: the FIB slot is rewritten
		wantOps(t, "another interface", setTunnel(t, r, "main", "203.0.113.0/24", SourceStatic, "wg0"),
			"add main 203.0.113.0/24 tunnel wg0 (static)")
		if e := candidate(t, r, "main", "203.0.113.0/24", SourceStatic); e.Tunnel != "wg0" || e.Status != StatusActive {
			t.Fatalf("candidate on the other interface: %+v", e)
		}
		wantOps(t, "reinstall after the change", r.ReinstallOps(), "add main 203.0.113.0/24 tunnel wg0 (static)")

		wantOps(t, "delete", r.Delete("main", pfx("203.0.113.0/24"), SourceStatic), "del main 203.0.113.0/24")
		if len(r.tables["main"].installed) != 0 {
			t.Fatalf("still installed: %v", r.tables["main"].installed)
		}
	})
}

// TestInstalledVia: the engine asks for the routes into the tunnels it has just
// created, because the RIB installed them when they were configured and has
// nothing to say when an interface appears. The answer is the installed routes
// into exactly those interfaces, in every table, and nothing else.
func TestInstalledVia(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		if ops := r.InstalledVia([]string{"gre1"}); len(ops) != 0 {
			t.Fatalf("an empty RIB has routes into gre1: %v", ops)
		}
		setTunnel(t, r, "main", "203.0.113.0/24", SourceStatic, "gre1")
		setTunnel(t, r, "main", "2001:db8:1::/48", SourceStatic, "gre1")
		setTunnel(t, r, "red", "203.0.113.0/24", SourceStatic, "gre1")
		setTunnel(t, r, "main", "203.0.114.0/24", SourceStatic, "wg0")
		// routes that are not installed tunnel routes into gre1:
		setTunnel(t, r, "main", "192.0.2.0/24", SourceStatic, "gre1")    // shadowed by the connected route
		setTunnel(t, r, "main", "203.0.115.0/24", "bgp", "gre1")         // shadowed by ...
		setNH(t, r, "main", "203.0.115.0/24", SourceStatic, "192.0.2.1") // ... a nearer next-hop route
		setLeak(t, r, "main", "203.0.116.0/24", SourceStatic, "gre1")    // a leak into a table of that name
		setDiscard(t, r, "main", "203.0.117.0/24", SourceStatic)         // a discard
		setNH(t, r, "main", "203.0.118.0/24", SourceStatic, "192.0.2.1") // a next hop
		setTunnel(t, r, "main", "203.0.119.0/24", SourceStatic, "gre11") // a name gre1 is a prefix of

		wantOps(t, "gre1", r.InstalledVia([]string{"gre1"}),
			"add main 203.0.113.0/24 tunnel gre1 (static)",
			"add main 2001:db8:1::/48 tunnel gre1 (static)",
			"add red 203.0.113.0/24 tunnel gre1 (static)")
		wantOps(t, "wg0", r.InstalledVia([]string{"wg0"}), "add main 203.0.114.0/24 tunnel wg0 (static)")
		if ops := r.InstalledVia([]string{"gre1", "wg0", "gre1"}); len(ops) != 4 {
			t.Fatalf("two interfaces, one named twice: %v", ops)
		}
		for _, none := range [][]string{nil, {}, {"gre2"}, {""}, {"eth0"}, {"red"}} {
			if ops := r.InstalledVia(none); len(ops) != 0 {
				t.Fatalf("InstalledVia(%q) = %v", none, ops)
			}
		}
		for _, o := range r.InstalledVia([]string{"gre1", "wg0", "gre11"}) {
			if !o.Add || o.Kind != KindTunnel || o.Tunnel == "" || len(o.Paths) != 0 {
				t.Fatalf("op %+v", o)
			}
		}
		// in the order every list of ops is in, whatever order the maps gave
		for i := 0; i < 8; i++ {
			got := r.InstalledVia([]string{"gre1", "wg0", "gre11"})
			want := append([]Op(nil), got...)
			sortOps(want)
			if len(got) != 5 {
				t.Fatalf("three interfaces: %v", got)
			}
			for j := range got {
				if got[j].Table != want[j].Table || got[j].Prefix != want[j].Prefix {
					t.Fatalf("InstalledVia is not sorted: %v", got)
				}
			}
		}

		// the shadowed one takes its prefix, and is listed from then on
		r.Delete("main", pfx("203.0.115.0/24"), SourceStatic)
		if ops := r.InstalledVia([]string{"gre1"}); len(ops) != 4 {
			t.Fatalf("after the shadowing route went: %v", ops)
		}
		// asking changes nothing
		before := renderCandidates(r)
		r.InstalledVia([]string{"gre1", "wg0"})
		if after := renderCandidates(r); after != before || r.dirty || r.ntouched != 0 {
			t.Fatalf("InstalledVia changed the RIB")
		}
	})
}

// TestTunnelInterfaceIsNotLookedInto: the RIB installs a tunnel route whatever
// the name is and whether or not such an interface exists; the config layer
// checks the name, and the runner holds the route back until the interface is
// there.
func TestTunnelInterfaceIsNotLookedInto(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		wantOps(t, "a route into an interface nobody has heard of", setTunnel(t, r, "main", "203.0.113.0/24", SourceStatic, "nowhere"),
			"add main 203.0.113.0/24 tunnel nowhere (static)")
		// an interface route's device of the same name is another thing
		wantOps(t, "into the device a connected route is on", setTunnel(t, r, "main", "203.0.114.0/24", SourceStatic, "eth0"),
			"add main 203.0.114.0/24 tunnel eth0 (static)")
		// the same prefix into one interface from two tables
		wantOps(t, "the same prefix in another table", setTunnel(t, r, "red", "203.0.113.0/24", SourceStatic, "nowhere"),
			"add red 203.0.113.0/24 tunnel nowhere (static)")
	})
}

// TestTunnelCompetesByDistance: a tunnel route is one more candidate for its
// prefix. (It used to be written into the FIB beside the RIB, with a claim on
// its slot that made every other source's route for the prefix give way,
// whatever its distance.)
func TestTunnelCompetesByDistance(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		wantOps(t, "bgp first", setNH(t, r, "main", p, "bgp", "192.0.2.1"),
			"add main 203.0.113.0/24 via 192.0.2.1 (bgp)")
		wantOps(t, "static tunnel takes over", setTunnel(t, r, "main", p, SourceStatic, "gre1"),
			"add main 203.0.113.0/24 tunnel gre1 (static)")
		b := candidate(t, r, "main", p, "bgp")
		if b.Status != StatusShadowed || b.ShadowedBy != SourceStatic {
			t.Fatalf("the bgp candidate under a tunnel route: %+v", b)
		}
		if got, _ := r.ActiveSource("main", pfx(p)); got != SourceStatic {
			t.Fatalf("active source %q", got)
		}
		wantOps(t, "tunnel route withdrawn", r.Delete("main", pfx(p), SourceStatic),
			"add main 203.0.113.0/24 via 192.0.2.1 (bgp)")

		// the other way round: a tunnel route from a far source under a static next hop
		const q = "203.0.114.0/24"
		wantOps(t, "bgp tunnel", setTunnel(t, r, "main", q, "bgp", "gre1"), "add main 203.0.114.0/24 tunnel gre1 (bgp)")
		wantOps(t, "static next hop takes over", setNH(t, r, "main", q, SourceStatic, "192.0.2.2"),
			"add main 203.0.114.0/24 via 192.0.2.2 (static)")
		if d := candidate(t, r, "main", q, "bgp"); d.Status != StatusShadowed || d.Tunnel != "gre1" {
			t.Fatalf("the shadowed tunnel route: %+v", d)
		}
		if ops := r.InstalledVia([]string{"gre1"}); len(ops) != 0 {
			t.Fatalf("a shadowed tunnel route is listed as installed: %v", ops)
		}
		wantOps(t, "static withdrawn", r.Delete("main", pfx(q), SourceStatic), "add main 203.0.114.0/24 tunnel gre1 (bgp)")

		// against a discard and against a leak: distance, not kind
		const d = "203.0.116.0/24"
		wantOps(t, "api discard", setDiscard(t, r, "main", d, "api"), "add main 203.0.116.0/24 discard (api)")
		wantOps(t, "static tunnel over the discard", setTunnel(t, r, "main", d, SourceStatic, "gre1"),
			"add main 203.0.116.0/24 tunnel gre1 (static)")
		wantOps(t, "the tunnel route goes", r.Delete("main", pfx(d), SourceStatic), "add main 203.0.116.0/24 discard (api)")
		if ops := setTunnel(t, r, "main", d, "bgp", "gre1"); len(ops) != 0 {
			t.Fatalf("a bgp tunnel route under an api discard produced ops: %v", ops)
		}
		const l = "203.0.117.0/24"
		wantOps(t, "api leak", setLeak(t, r, "main", l, "api", "red"), "add main 203.0.117.0/24 next-table red (api)")
		wantOps(t, "static tunnel over the leak", setTunnel(t, r, "main", l, SourceStatic, "gre1"),
			"add main 203.0.117.0/24 tunnel gre1 (static)")
		wantOps(t, "the tunnel route goes", r.Delete("main", pfx(l), SourceStatic), "add main 203.0.117.0/24 next-table red (api)")

		// a static whose next hop is unresolved does not hold the prefix
		const u = "203.0.115.0/24"
		setNH(t, r, "main", u, SourceStatic, "172.31.0.1")
		wantOps(t, "tunnel under an unresolved static", setTunnel(t, r, "main", u, "bgp", "gre1"),
			"add main 203.0.115.0/24 tunnel gre1 (bgp)")
	})
}

// TestConnectedBeatsTunnelOnItsPrefix: a tunnel route for a prefix an interface
// is addressed in loses to the connected route, and takes the prefix when the
// address goes. (Programmed beside the RIB, it overwrote the connected route's
// slot, and the subnet's own hosts were sent into the tunnel.)
func TestConnectedBeatsTunnelOnItsPrefix(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		if ops := setTunnel(t, r, "main", "192.0.2.0/24", SourceStatic, "gre1"); len(ops) != 0 {
			t.Fatalf("a tunnel route over a connected prefix produced ops: %v", ops)
		}
		d := candidate(t, r, "main", "192.0.2.0/24", SourceStatic)
		if d.Status != StatusShadowed || d.ShadowedBy != SourceConnected {
			t.Fatalf("the tunnel route under a connected route: %+v", d)
		}
		ops := r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}})
		wantOps(t, "address removed", ops, "add main 192.0.2.0/24 tunnel gre1 (static)")
		ops = r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
			{Table: "main", Prefix: pfx("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}})
		wantOps(t, "address back", ops, "del main 192.0.2.0/24 (yields to eth0)")
	})
}

// TestNextHopInsideTunnelIsUnresolved: a next hop that lies inside a tunnel
// route has its longest match in a route that names an interface and no
// neighbour. The RIB does not resolve through it, and does not fall back to a
// shorter route, which would send the traffic where the table's own lookup of
// that address never goes.
func TestNextHopInsideTunnelIsUnresolved(t *testing.T) {
	for _, c := range []struct {
		name, deflt, gw, tun, tunNH, victim, other string
	}{
		{"IPv4", "0.0.0.0/0", "192.0.2.1", "198.18.0.0/24", "198.18.0.1", "203.0.113.7/32", "198.18.1.2"},
		{"IPv6", "::/0", "2001:db8::1", "100::/64", "100::1", "2001:db8:ffff::7/128", "100:0:0:1::1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			eachMode(t, func(t *testing.T, r *RIB) {
				setNH(t, r, "main", c.deflt, SourceStatic, c.gw)
				setNH(t, r, "main", c.victim, "bgp", c.tunNH)
				if got := nextHopsOf(r, "main", c.victim); got != c.gw {
					t.Fatalf("before the tunnel route: %s forwards to %s, want %s", c.victim, got, c.gw)
				}
				ops := setTunnel(t, r, "main", c.tun, SourceStatic, "gre1")
				wantOps(t, "the tunnel route arrives", ops,
					fmt.Sprintf("add main %s tunnel gre1 (static)", c.tun),
					fmt.Sprintf("del main %s", c.victim))
				v := candidate(t, r, "main", c.victim, "bgp")
				want := fmt.Sprintf("next hop %s lies inside tunnel route %s, and a next hop is not resolved through a tunnel", c.tunNH, c.tun)
				if v.Status != StatusUnresolved || v.Reason != want || v.Drop || len(v.Paths) != 0 || v.ViaPrefix.IsValid() {
					t.Fatalf("the route behind the tunnel route: %+v", v)
				}
				// a next hop beside the tunnel route is still the default route's
				setNH(t, r, "main", c.victim, "bgp", c.other)
				if got := nextHopsOf(r, "main", c.victim); got != c.gw {
					t.Fatalf("a next hop outside the tunnel route forwards to %s, want %s", got, c.gw)
				}
				setNH(t, r, "main", c.victim, "bgp", c.tunNH)
				if got := nextHopsOf(r, "main", c.victim); got != "absent" {
					t.Fatalf("back inside the tunnel route: %s", got)
				}
				// the route moves to another interface: still a tunnel route
				setTunnel(t, r, "main", c.tun, SourceStatic, "wg0")
				if got := nextHopsOf(r, "main", c.victim); got != "absent" {
					t.Fatalf("with the route on another interface: %s", got)
				}
				// the tunnel route goes: the route forwards again
				ops = r.Delete("main", pfx(c.tun), SourceStatic)
				wantOps(t, "the tunnel route goes", ops,
					fmt.Sprintf("del main %s", c.tun),
					fmt.Sprintf("add main %s via %s (bgp)", c.victim, c.gw))
				if v := candidate(t, r, "main", c.victim, "bgp"); v.Status != StatusActive || v.ViaPrefix != pfx(c.deflt) || v.Reason != "" {
					t.Fatalf("after the tunnel route: %+v", v)
				}
			})
		})
	}
}

// TestShadowedTunnelStopsNothing: only the installed route of a prefix decides
// what a next hop inside it meets.
func TestShadowedTunnelStopsNothing(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setNH(t, r, "main", "198.18.0.0/24", SourceStatic, "192.0.2.9")
		if ops := setTunnel(t, r, "main", "198.18.0.0/24", "bgp", "gre1"); len(ops) != 0 {
			t.Fatalf("a shadowed tunnel route produced ops: %v", ops)
		}
		setNH(t, r, "main", "203.0.113.0/24", "api", "198.18.0.1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.9" {
			t.Fatalf("a next hop under a shadowed tunnel route: %s", got)
		}
		wantOps(t, "the static goes and the tunnel route takes the prefix", r.Delete("main", pfx("198.18.0.0/24"), SourceStatic),
			"add main 198.18.0.0/24 tunnel gre1 (bgp)", "del main 203.0.113.0/24")
	})
}

// TestConnectedInsideTunnelStillResolves: a next hop on a connected subnet that
// lies inside a shorter tunnel route is on-link. The longest match decides,
// both ways.
func TestConnectedInsideTunnelStillResolves(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setTunnel(t, r, "main", "192.0.0.0/16", SourceStatic, "gre1")
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "192.0.2.1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1" {
			t.Fatalf("a next hop on a connected subnet inside a tunnel route: %s", got)
		}
		// a longer tunnel route inside the connected subnet wins over it
		setTunnel(t, r, "main", "192.0.2.1/32", "api", "gre1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "absent" {
			t.Fatalf("a next hop with its own host route into a tunnel: %s", got)
		}
		// and a route longer than the tunnel route carries a next hop inside it
		setTunnel(t, r, "main", "198.18.0.0/15", SourceStatic, "gre1")
		setNH(t, r, "main", "198.18.7.0/24", SourceStatic, "192.0.2.7")
		setNH(t, r, "main", "203.0.114.0/24", "bgp", "198.18.7.1")
		if got := nextHopsOf(r, "main", "203.0.114.0/24"); got != "192.0.2.7" {
			t.Fatalf("a next hop on a longer route inside a tunnel route: %s", got)
		}
	})
}

// TestECMPMemberInsideTunnelIsLeftOut: of several next hops, the ones inside a
// tunnel route carry nothing and the others carry the route.
func TestECMPMemberInsideTunnelIsLeftOut(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setNH(t, r, "main", "0.0.0.0/0", SourceStatic, "192.0.2.254")
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "192.0.2.1", "198.18.0.1", "192.0.2.2")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1,192.0.2.2,192.0.2.254" {
			t.Fatalf("before the tunnel route: %s", got)
		}
		ops := setTunnel(t, r, "main", "198.18.0.0/15", SourceStatic, "gre1")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.1,192.0.2.2" {
			t.Fatalf("with one member behind a tunnel route: %s", got)
		}
		if len(ops) != 2 {
			t.Fatalf("want the tunnel route and the narrowed route, got %v", ops)
		}
		v := candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Status != StatusActive || v.Drop || v.ViaPrefix != pfx("192.0.2.0/24") {
			t.Fatalf("the narrowed route: %+v", v)
		}
		// the member behind the tunnel route first in the list
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.18.0.1", "192.0.2.2")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.2" || v.ViaPrefix != pfx("192.0.2.0/24") || v.Immediate != ip("192.0.2.2") {
			t.Fatalf("member behind the tunnel route first: %s, %+v", got, v)
		}
		// every member behind the tunnel route: unresolved, and says why
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.18.0.1", "198.19.0.1")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "absent" || v.Status != StatusUnresolved ||
			v.Reason != "none of 2 next hops is resolvable: tunnel route 198.18.0.0/15 covers one of them" {
			t.Fatalf("every member behind the tunnel route: %s, %+v", got, v)
		}
		// one behind a tunnel route and one behind a leak: the reason names the
		// first member's route, whichever kind it is
		setLeak(t, r, "main", "198.19.0.0/16", SourceStatic, "blue")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Status != StatusUnresolved ||
			v.Reason != "none of 2 next hops is resolvable: tunnel route 198.18.0.0/15 covers one of them" {
			t.Fatalf("a member behind a tunnel route, then one behind a leak: %+v", v)
		}
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "198.19.0.1", "198.18.0.1")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Status != StatusUnresolved ||
			v.Reason != "none of 2 next hops is resolvable in this table: next-table route 198.19.0.0/16 covers one of them" {
			t.Fatalf("a member behind a leak, then one behind a tunnel route: %+v", v)
		}
		r.Delete("main", pfx("198.19.0.0/16"), SourceStatic)
		// one behind the tunnel route, one unresolvable: unresolved for the tunnel
		r.Delete("main", pfx("0.0.0.0/0"), SourceStatic)
		setNH(t, r, "main", "203.0.113.0/24", "bgp", "172.31.0.1", "198.18.0.1")
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if v.Status != StatusUnresolved || !strings.Contains(v.Reason, "tunnel route 198.18.0.0/15") {
			t.Fatalf("one member behind the tunnel route and one unresolved: %+v", v)
		}
		// one behind the tunnel route, one inside a discard: the route discards
		setDiscard(t, r, "main", "172.31.0.0/16", SourceStatic)
		v = candidate(t, r, "main", "203.0.113.0/24", "bgp")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "discard" || !v.Drop || v.ViaPrefix != pfx("172.31.0.0/16") {
			t.Fatalf("one member behind the tunnel route and one discarded: %s, %+v", got, v)
		}
	})
}

// TestTunnelStopsAChain: a route that resolves through a route that a tunnel
// route has made unresolved is unresolved too, and follows it back.
func TestTunnelStopsAChain(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		setNH(t, r, "main", "198.18.0.0/16", SourceStatic, "192.0.2.254")
		setNH(t, r, "main", "10.1.0.0/16", "bgp", "198.18.0.1") // through 198.18/16
		setNH(t, r, "main", "10.2.0.0/16", "bgp", "10.1.0.5")   // through 10.1/16
		setNH(t, r, "main", "10.3.0.0/16", "bgp", "10.2.0.5")   // through 10.2/16
		ops := setTunnel(t, r, "main", "198.18.0.1/32", "api", "gre1")
		wantOps(t, "the tunnel route arrives", ops, "add main 198.18.0.1/32 tunnel gre1 (api)",
			"del main 10.1.0.0/16", "del main 10.2.0.0/16", "del main 10.3.0.0/16")
		if v := candidate(t, r, "main", "10.1.0.0/16", "bgp"); v.Status != StatusUnresolved || !strings.Contains(v.Reason, "tunnel route 198.18.0.1/32") {
			t.Fatalf("the route behind the tunnel route: %+v", v)
		}
		// the routes further up have nothing under their next hop at all
		for _, p := range []string{"10.2.0.0/16", "10.3.0.0/16"} {
			if v := candidate(t, r, "main", p, "bgp"); v.Status != StatusUnresolved || strings.Contains(v.Reason, "tunnel") {
				t.Fatalf("%s up the chain: %+v", p, v)
			}
		}
		ops = r.Delete("main", pfx("198.18.0.1/32"), "api")
		if len(ops) != 4 {
			t.Fatalf("want the tunnel route gone and three routes back, got %v", ops)
		}
		for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"} {
			if got := nextHopsOf(r, "main", p); got != "192.0.2.254" {
				t.Fatalf("%s forwards to %s after the tunnel route", p, got)
			}
		}
	})
}

// TestTunnelIsPerTable: a tunnel route in one table is nothing to another.
func TestTunnelIsPerTable(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		r.SyncConnected([]Entry{
			{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
			{Table: "red", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth5"}}})
		for _, tb := range []string{"main", "red"} {
			setNH(t, r, tb, "0.0.0.0/0", SourceStatic, "192.0.2.254")
			setNH(t, r, tb, "203.0.113.0/24", "bgp", "198.18.0.1")
		}
		wantOps(t, "a tunnel route in red", setTunnel(t, r, "red", "198.18.0.0/15", SourceStatic, "gre1"),
			"add red 198.18.0.0/15 tunnel gre1 (static)", "del red 203.0.113.0/24")
		if got := nextHopsOf(r, "main", "203.0.113.0/24"); got != "192.0.2.254" {
			t.Fatalf("main's route after a tunnel route in red: %s", got)
		}
		if m, ok := r.Lookup("main", ip("198.18.0.1")); !ok || m.Best.Kind != KindNextHop {
			t.Fatalf("main's lookup of an address red sends into a tunnel: %+v, %v", m, ok)
		}
	})
}

// TestKindChangeToAndFromTunnel: the same table, prefix and source, moving
// between all four kinds.
func TestKindChangeToAndFromTunnel(t *testing.T) {
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		setNH(t, r, "main", p, SourceStatic, "192.0.2.1")
		wantOps(t, "next hop to tunnel", setTunnel(t, r, "main", p, SourceStatic, "gre1"), "add main 203.0.113.0/24 tunnel gre1 (static)")
		if n := len(r.tables["main"].nh); n != 0 {
			t.Fatalf("the next-hop index still holds %d addresses of a route that is now a tunnel route", n)
		}
		wantOps(t, "tunnel to discard", setDiscard(t, r, "main", p, SourceStatic), "add main 203.0.113.0/24 discard (static)")
		if d := candidate(t, r, "main", p, SourceStatic); !d.Drop || d.Tunnel != "" || d.Kind != KindDiscard {
			t.Fatalf("tunnel to discard: %+v", d)
		}
		wantOps(t, "discard to tunnel", setTunnel(t, r, "main", p, SourceStatic, "gre1"), "add main 203.0.113.0/24 tunnel gre1 (static)")
		if d := candidate(t, r, "main", p, SourceStatic); d.Drop || d.Tunnel != "gre1" {
			t.Fatalf("discard to tunnel: %+v", d)
		}
		wantOps(t, "tunnel to leak", setLeak(t, r, "main", p, SourceStatic, "red"), "add main 203.0.113.0/24 next-table red (static)")
		if d := candidate(t, r, "main", p, SourceStatic); d.Tunnel != "" || d.NextTable != "red" || d.Kind != KindNextTable {
			t.Fatalf("tunnel to leak: %+v", d)
		}
		if in := r.tables["main"].installed[pfx(p)]; in.Tunnel != "" || in.NextTable != "red" {
			t.Fatalf("installed after tunnel to leak: %+v", in)
		}
		wantOps(t, "leak to tunnel", setTunnel(t, r, "main", p, SourceStatic, "gre1"), "add main 203.0.113.0/24 tunnel gre1 (static)")
		if in := r.tables["main"].installed[pfx(p)]; in.Tunnel != "gre1" || in.NextTable != "" {
			t.Fatalf("installed after leak to tunnel: %+v", in)
		}
		wantOps(t, "tunnel to next hop", setNH(t, r, "main", p, SourceStatic, "192.0.2.1"),
			"add main 203.0.113.0/24 via 192.0.2.1 (static)")
		if d := candidate(t, r, "main", p, SourceStatic); d.Kind != KindNextHop || d.Tunnel != "" {
			t.Fatalf("back to a next hop: %+v", d)
		}
		if in := r.tables["main"].installed[pfx(p)]; in.Tunnel != "" || in.Kind != KindNextHop {
			t.Fatalf("installed after tunnel to next hop: %+v", in)
		}
		if n := len(r.tables["main"].nh); n != 1 {
			t.Fatalf("the next-hop index holds %d addresses, want the one next hop", n)
		}
		if ops := r.InstalledVia([]string{"gre1"}); len(ops) != 0 {
			t.Fatalf("a route that was a tunnel route is still listed: %v", ops)
		}

		// a tunnel route to an entry with no next hop at all: unresolved, and gone
		const q = "203.0.114.0/24"
		wantOps(t, "tunnel", setTunnel(t, r, "main", q, "api", "gre1"), "add main 203.0.114.0/24 tunnel gre1 (api)")
		ops, err := r.Set(Entry{Table: "main", Prefix: pfx(q), Source: "api"})
		if err != nil {
			t.Fatal(err)
		}
		wantOps(t, "tunnel to no next hop", ops, "del main 203.0.114.0/24")
		if e := candidate(t, r, "main", q, "api"); e.Status != StatusUnresolved || e.Tunnel != "" {
			t.Fatalf("back to no next hop: %+v", e)
		}

		// a route under which another resolves becomes a tunnel route, and back
		setNH(t, r, "main", "10.1.0.0/16", "bgp", "192.0.2.1")
		setNH(t, r, "main", "10.2.0.0/16", "bgp", "10.1.0.5")
		wantOps(t, "a resolving route becomes a tunnel route", setTunnel(t, r, "main", "10.1.0.0/16", "bgp", "gre1"),
			"add main 10.1.0.0/16 tunnel gre1 (bgp)", "del main 10.2.0.0/16")
		wantOps(t, "and a next-hop route again", setNH(t, r, "main", "10.1.0.0/16", "bgp", "192.0.2.1"),
			"add main 10.1.0.0/16 via 192.0.2.1 (bgp)", "add main 10.2.0.0/16 via 192.0.2.1 (bgp)")
		// a discard a route inherits becomes a tunnel route: the inheriting
		// route goes from discarding to unresolved
		setDiscard(t, r, "main", "10.1.0.0/16", "bgp")
		if got := nextHopsOf(r, "main", "10.2.0.0/16"); got != "discard" {
			t.Fatalf("10.2.0.0/16 under a discard: %s", got)
		}
		wantOps(t, "the discard becomes a tunnel route", setTunnel(t, r, "main", "10.1.0.0/16", "bgp", "gre1"),
			"add main 10.1.0.0/16 tunnel gre1 (bgp)", "del main 10.2.0.0/16")
	})
}

// TestTunnelRefused: a tunnel route that names no interface or a next hop is
// refused, as is an interface on a route of another kind; and the refusal
// leaves the route that was there alone.
func TestTunnelRefused(t *testing.T) {
	tun := func(e Entry) Entry { e.Kind, e.Tunnel = KindTunnel, "gre1"; return e }
	bad := []struct {
		e    Entry
		want string
	}{
		{tun(Entry{NextHop: ip("192.0.2.1")}), "a tunnel route takes no next hop"},
		{tun(Entry{NextHops: []netip.Addr{ip("192.0.2.1"), ip("192.0.2.2")}}), "a tunnel route takes no next hop"},
		{tun(Entry{Weights: []uint16{1}}), "a tunnel route takes no next hop"},
		{tun(Entry{Labels: [][]uint32{{100}}}), "a tunnel route takes no next hop"},
		{tun(Entry{NextHopIf: config.LogicalIf{Device: "eth0"}}), "a tunnel route takes no next hop"},
		{tun(Entry{NextTable: "red"}), "a tunnel route takes no next-table"},
		{Entry{Kind: KindTunnel}, "a tunnel route names no interface"},
		{Entry{Kind: KindDiscard, Tunnel: "gre1"}, "a discard route takes no tunnel"},
		{Entry{Kind: KindNextTable, NextTable: "red", Tunnel: "gre1"}, "a next-table route takes no tunnel"},
		{Entry{NextHop: ip("192.0.2.1"), Tunnel: "gre1"}, "a next-hop route takes no tunnel"},
		{Entry{Tunnel: "gre1"}, "a next-hop route takes no tunnel"},
	}
	eachMode(t, func(t *testing.T, r *RIB) {
		const p = "203.0.113.0/24"
		setNH(t, r, "main", p, SourceStatic, "192.0.2.1")
		setTunnel(t, r, "main", "203.0.114.0/24", SourceStatic, "gre1")
		before, settles := renderCandidates(r), r.settles
		for i, c := range bad {
			for _, on := range []string{p, "203.0.114.0/24"} { // over a next-hop route, and over a tunnel route
				e := c.e
				e.Table, e.Prefix, e.Source = "main", pfx(on), SourceStatic
				ops, err := r.Set(e)
				if err == nil || len(ops) != 0 || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("case %d on %s: Set = %v, %v; want an error with %q", i, on, ops, err, c.want)
				}
				if _, errs := r.Apply([]Change{{Entry: e}}); len(errs) != 1 || errs[0] == nil {
					t.Fatalf("case %d on %s: Apply errors %v", i, on, errs)
				}
				if _, err := r.SyncSource(SourceStatic, []Entry{e}); err == nil {
					t.Fatalf("case %d on %s: SyncSource took it", i, on)
				}
			}
		}
		for _, src := range []string{SourceConnected, SourceLocal} {
			_, err := r.Set(Entry{Table: "main", Prefix: pfx("192.0.9.0/24"), Source: src, Kind: KindTunnel, Tunnel: "gre1",
				If: config.LogicalIf{Device: "eth0"}})
			if err == nil || !strings.Contains(err.Error(), "cannot be a tunnel route") {
				t.Fatalf("a %s tunnel route: %v", src, err)
			}
		}
		if after := renderCandidates(r); after != before {
			t.Fatalf("refused entries changed the candidates.\nbefore:\n%safter:\n%s", before, after)
		}
		if r.settles != settles || r.ntouched != 0 || r.dirty {
			t.Fatalf("refused entries left work behind: settles %d->%d, touched %d, dirty %v", settles, r.settles, r.ntouched, r.dirty)
		}
		if got := nextHopsOf(r, "main", p); got != "192.0.2.1" {
			t.Fatalf("the route under the refused entries: %s", got)
		}
		if got := nextHopsOf(r, "main", "203.0.114.0/24"); got != "tunnel gre1" {
			t.Fatalf("the tunnel route under the refused entries: %s", got)
		}
	})
}

// TestTunnelSettlePath: which tunnel-route changes may skip the full settle. A
// tunnel route has no next hop, so it adds nothing to the index; the prefix it
// sits on is judged as any other prefix is, and a tunnel route that lands over
// a next hop takes the full settle because that next hop's route changes with
// it.
func TestTunnelSettlePath(t *testing.T) {
	r := leafRig(t)
	mustSet(t, r, "main", "10.1.0.0/16", "bgp", "192.0.2.1")
	mustSet(t, r, "main", "10.2.0.0/16", "bgp", "198.18.0.1") // unresolved
	mustSet(t, r, "main", "198.19.0.0/16", SourceStatic, "192.0.2.9")
	mustSet(t, r, "main", "10.4.0.0/16", "bgp", "198.19.0.1") // through 198.19/16
	step := func(what string, wantFast bool, f func()) {
		t.Helper()
		before := r.Stats()
		f()
		after := r.Stats()
		if fast := after.Fast == before.Fast+1; fast != wantFast || after.Fast+after.Full != before.Fast+before.Full+1 {
			t.Errorf("%s: fast %d->%d, full %d->%d (%s)", what, before.Fast, after.Fast, before.Full, after.Full, after.LastFullCause)
		}
	}
	step("a tunnel route that covers no next hop", true, func() { setTunnel(t, r, "main", "203.0.113.0/24", SourceStatic, "gre1") })
	step("its move to another interface", true, func() { setTunnel(t, r, "main", "203.0.113.0/24", SourceStatic, "wg0") })
	step("its change into a leak", true, func() { setLeak(t, r, "main", "203.0.113.0/24", SourceStatic, "red") })
	step("and back", true, func() { setTunnel(t, r, "main", "203.0.113.0/24", SourceStatic, "gre1") })
	step("its removal", true, func() { r.Delete("main", pfx("203.0.113.0/24"), SourceStatic) })
	step("a tunnel route over a next hop on a connected subnet at least as long", true,
		func() { setTunnel(t, r, "main", "192.0.0.0/16", SourceStatic, "gre1") })
	step("a tunnel route over a next hop inside its connected subnet", false,
		func() { setTunnel(t, r, "main", "192.0.2.1/32", SourceStatic, "gre1") })
	if got := nextHopsOf(r, "main", "10.1.0.0/16"); got != "absent" {
		t.Fatalf("10.1.0.0/16 is %s", got)
	}
	step("its removal", false, func() { r.Delete("main", pfx("192.0.2.1/32"), SourceStatic) })
	if got := nextHopsOf(r, "main", "10.1.0.0/16"); got != "192.0.2.1" {
		t.Fatalf("10.1.0.0/16 is %s", got)
	}
	step("a tunnel route over a next hop nothing reaches", false,
		func() { setTunnel(t, r, "main", "198.18.0.0/16", SourceStatic, "gre1") })
	if v := candidate(t, r, "main", "10.2.0.0/16", "bgp"); !strings.Contains(v.Reason, "tunnel route 198.18.0.0/16") {
		t.Fatalf("10.2.0.0/16: %+v", v)
	}
	// the reason a route gives names the kind of the route in its way, so a
	// tunnel route that becomes a leak under a blocked route is a full settle
	step("the tunnel route under a blocked route becomes a leak", false,
		func() { setLeak(t, r, "main", "198.18.0.0/16", SourceStatic, "red") })
	if v := candidate(t, r, "main", "10.2.0.0/16", "bgp"); !strings.Contains(v.Reason, "next-table route 198.18.0.0/16") {
		t.Fatalf("10.2.0.0/16 behind what is now a leak: %+v", v)
	}
	step("and a tunnel route again", false, func() { setTunnel(t, r, "main", "198.18.0.0/16", SourceStatic, "gre1") })
	if v := candidate(t, r, "main", "10.2.0.0/16", "bgp"); !strings.Contains(v.Reason, "tunnel route 198.18.0.0/16") {
		t.Fatalf("10.2.0.0/16 behind a tunnel route again: %+v", v)
	}
	step("its removal", false, func() { r.Delete("main", pfx("198.18.0.0/16"), SourceStatic) })
	if v := candidate(t, r, "main", "10.2.0.0/16", "bgp"); strings.Contains(v.Reason, "tunnel") {
		t.Fatalf("10.2.0.0/16 after the tunnel route: %+v", v)
	}
	// a route another resolves through changes from next hop to tunnel
	step("a resolving route becomes a tunnel route", false, func() { setTunnel(t, r, "main", "198.19.0.0/16", SourceStatic, "gre1") })
	if got := nextHopsOf(r, "main", "10.4.0.0/16"); got != "absent" {
		t.Fatalf("10.4.0.0/16 is %s", got)
	}
	step("the tunnel route moves to another interface under a blocked route", false,
		func() { setTunnel(t, r, "main", "198.19.0.0/16", SourceStatic, "wg0") })
	step("and becomes a next-hop route again", false, func() { mustSet(t, r, "main", "198.19.0.0/16", SourceStatic, "192.0.2.9") })
	if got := nextHopsOf(r, "main", "10.4.0.0/16"); got != "192.0.2.9" {
		t.Fatalf("10.4.0.0/16 is %s", got)
	}
}

// TestTunnelDifferential is TestNextTableDifferential with tunnel routes among
// the routes a next hop stops at: see routeKindDifferential.
func TestTunnelDifferential(t *testing.T) { routeKindDifferential(t, true, true) }

// TestCrossCheckComparesTheTunnel: verify mode compares what the fast path and
// the full settle would each hand the dataplane, and one prefix into two
// interfaces is two different routes.
func TestCrossCheckComparesTheTunnel(t *testing.T) {
	op := func(tunnel string) []Op {
		return []Op{{Add: true, Table: "main", Prefix: pfx("203.0.113.0/24"), Source: SourceStatic, Kind: KindTunnel, Tunnel: tunnel}}
	}
	if d := diffOps(op("gre1"), op("gre1")); d != "" {
		t.Fatalf("equal ops differ: %s", d)
	}
	if diffOps(op("gre1"), op("wg0")) == "" {
		t.Fatal("diffOps does not compare Tunnel")
	}
	in := func(tunnel string) map[netip.Prefix]installed {
		return map[netip.Prefix]installed{pfx("203.0.113.0/24"): {Source: SourceStatic, Kind: KindTunnel, Tunnel: tunnel}}
	}
	if d := diffInstalled(in("gre1"), in("gre1")); d != "" {
		t.Fatalf("equal installed sets differ: %s", d)
	}
	if diffInstalled(in("gre1"), in("wg0")) == "" {
		t.Fatal("diffInstalled does not compare Tunnel")
	}
}
