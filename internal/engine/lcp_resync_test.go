package engine

import (
	"net"
	"net/netip"
	"sort"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// lcpCands lists what both lcp sources hold for a prefix, as "source via
// hop,hop" or "source discard", sorted.
func lcpCands(e *Engine, pfx string) []string {
	want := netip.MustParsePrefix(pfx)
	var out []string
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, en := range e.ribCandidatesAllTablesLocked() {
		if en.Prefix != want || (en.Source != lcpSourceDynamic && en.Source != lcpSourceStatic) {
			continue
		}
		if en.Kind == rib.KindDiscard {
			out = append(out, en.Source+" discard")
			continue
		}
		var hops []string
		for _, h := range en.NextHops {
			hops = append(hops, h.String())
		}
		if len(hops) == 0 {
			hops = []string{en.NextHop.String()}
		}
		sort.Strings(hops)
		s := en.Source + " via"
		for _, h := range hops {
			s += " " + h
		}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func replaced(r netlink.Route) netlink.RouteUpdate {
	return netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, NlFlags: unix.NLM_F_REPLACE, Route: r}
}

// TestLCPReplaceByARouteWeSkipWithdraws: a replace by a `throw` route, by an
// on-link route, and by a route out of some other device all end the gateway
// route that was there, and the kernel sends no deletion for it. The import
// skipped the new route and so kept the old one: the dataplane forwarded on a
// route the kernel had replaced. (A replace by an unreachable or blackhole
// route was a fourth case until those were imported: lcp_discard_test.go.)
func TestLCPReplaceByARouteWeSkipWithdraws(t *testing.T) {
	const pfx = "203.0.113.0/24"
	// A throw route ends the lookup in its table: neither a route to forward
	// on nor a discard, and not imported.
	throw := func() netlink.Route {
		r := kroute(pfx)
		r.LinkIndex, r.Gw, r.Type = 0, nil, unix.RTN_THROW
		return r
	}
	onlink := func() netlink.Route {
		r := kroute(pfx)
		r.Gw = nil
		return r
	}
	elsewhere := func() netlink.Route {
		r := kroute(pfx)
		r.LinkIndex = 5 // not a twin
		return r
	}
	for name, with := range map[string]func() netlink.Route{
		"throw": throw, "on-link": onlink, "another device": elsewhere,
	} {
		t.Run(name, func(t *testing.T) {
			e, m, p := lcpImportRig(t)
			e.lcpRoutes(m, []netlink.RouteUpdate{kupdate(unix.RTM_NEWROUTE, pfx), kupdate(unix.RTM_NEWROUTE, "192.0.2.0/24")})
			e.lcpRoutes(m, []netlink.RouteUpdate{replaced(with())})
			want := []string{"192.0.2.0/24"}
			if r, ps := imported(e, m, p); !sameStrings(r, want) || !sameStrings(ps, want) {
				t.Fatalf("after the replace: RIB %v, pair %v; want only %v", r, ps, want)
			}
		})
	}
	t.Run("the same route appearing without a replace changes nothing", func(t *testing.T) {
		// NLM_F_REPLACE is absent when the kernel added the route beside
		// what it had (another metric, or `ip route add`).
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kupdate(unix.RTM_NEWROUTE, pfx)})
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: throw()}})
		if c := lcpCands(e, pfx); len(c) != 1 {
			t.Fatalf("a throw route added beside ours withdrew it: %v", c)
		}
	})
	t.Run("a replace of another metric or table is another route", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kupdate(unix.RTM_NEWROUTE, pfx)}) // metric 0, table main
		other := throw()
		other.Priority = 200
		e.lcpRoutes(m, []netlink.RouteUpdate{replaced(other)})
		other = throw()
		other.Table = 100
		e.lcpRoutes(m, []netlink.RouteUpdate{replaced(other)})
		if c := lcpCands(e, pfx); len(c) != 1 {
			t.Fatalf("a replace of a different kernel route withdrew ours: %v", c)
		}
	})
	t.Run("add and replace in one burst end where the kernel did", func(t *testing.T) {
		e, m, p := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kupdate(unix.RTM_NEWROUTE, pfx), replaced(throw())})
		if r, ps := imported(e, m, p); len(r) != 0 || len(ps) != 0 {
			t.Fatalf("add then replace-by-throw in one burst left RIB %v, pair %v", r, ps)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{replaced(throw()), replaced(kroute(pfx))})
		if r, ps := imported(e, m, p); len(r) != 1 || len(ps) != 1 {
			t.Fatalf("throw then replaced by a gateway route in one burst left RIB %v, pair %v", r, ps)
		}
	})
	t.Run("an MPLS label route is not the default route", func(t *testing.T) {
		// It has no IP destination, which reads as 0.0.0.0/0.
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{kupdate(unix.RTM_NEWROUTE, "0.0.0.0/0")})
		lbl := netlink.Route{Family: unix.AF_MPLS, LinkIndex: 77, Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_ZEBRA}
		e.lcpRoutes(m, []netlink.RouteUpdate{replaced(lbl)})
		if c := lcpCands(e, "0.0.0.0/0"); len(c) != 1 {
			t.Fatalf("a replaced MPLS label route withdrew the default route: %v", c)
		}
	})
}

// TestLCPReplaceThatChangesSource: a daemon's route replaced by hand
// (`ip route replace`, proto boot) lands under the static source. The daemon's
// candidate has to go with the kernel route it mirrored, or it comes back the
// moment the hand-made route is deleted.
func TestLCPReplaceThatChangesSource(t *testing.T) {
	const pfx = "203.0.113.0/24"
	e, m, p := lcpImportRig(t)
	e.lcpRoutes(m, []netlink.RouteUpdate{kupdate(unix.RTM_NEWROUTE, pfx)}) // proto bgp
	byHand := kroute(pfx)
	byHand.Protocol, byHand.Gw = unix.RTPROT_BOOT, net.ParseIP("10.0.0.3")
	e.lcpRoutes(m, []netlink.RouteUpdate{replaced(byHand)})
	if c := lcpCands(e, pfx); !sameStrings(c, []string{"lcp-static via 10.0.0.3"}) {
		t.Fatalf("after the replace the RIB holds %v, want only the hand-made route", c)
	}
	e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_DELROUTE, Route: byHand}})
	if c := lcpCands(e, pfx); len(c) != 0 {
		t.Fatalf("the kernel has no route and the RIB holds %v", c)
	}
	if _, ps := imported(e, m, p); len(ps) != 0 {
		t.Errorf("the pair still claims %v", ps)
	}
}

// TestLCPFailedImportIsNotClaimed: a route the RIB refused is not counted as
// imported.
func TestLCPFailedImportIsNotClaimed(t *testing.T) {
	e, m, p := lcpImportRig(t)
	p.table = "no-such-table"
	e.lcpRoutes(m, []netlink.RouteUpdate{kupdate(unix.RTM_NEWROUTE, "203.0.113.0/24")})
	if _, ps := imported(e, m, p); len(ps) != 0 {
		t.Fatalf("the pair claims %v, which the RIB refused", ps)
	}
}

func kroute6(pfx string, gw string) netlink.Route {
	_, dst, _ := net.ParseCIDR(pfx)
	return netlink.Route{LinkIndex: 77, Dst: dst, Gw: net.ParseIP(gw),
		Protocol: unix.RTPROT_BIRD, Family: netlink.FAMILY_V6, Table: unix.RT_TABLE_MAIN, Priority: 32}
}

func kmulti6(pfx string, gws ...string) netlink.Route {
	r := kroute6(pfx, "")
	r.LinkIndex, r.Gw = 0, nil
	for _, g := range gws {
		link := 77
		if g == "2001:db8:ffff::1" {
			link = 5 // a hop on a device that is not a twin
		}
		r.MultiPath = append(r.MultiPath, &netlink.NexthopInfo{LinkIndex: link, Gw: net.ParseIP(g)})
	}
	return r
}

// TestLCPIPv6HopByHopDelete: Linux deletes an IPv6 multipath route one hop at
// a time, each as an RTM_DELROUTE naming that hop alone. The first of them
// withdrew the whole prefix.
func TestLCPIPv6HopByHopDelete(t *testing.T) {
	const pfx = "2001:db8:5::/48"
	const a, b, c = "2001:db8:0:a::2", "2001:db8:0:a::3", "2001:db8:0:a::4"
	del := func(gw string) netlink.RouteUpdate {
		return netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: kroute6(pfx, gw)}
	}
	add := func(r netlink.Route) netlink.RouteUpdate {
		return netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r}
	}
	t.Run("each deletion removes its hop and the last removes the route", func(t *testing.T) {
		e, m, p := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{add(kmulti6(pfx, a, b, c))})
		if got := lcpCands(e, pfx); !sameStrings(got, []string{"lcp via " + a + " " + b + " " + c}) {
			t.Fatalf("setup: RIB holds %v", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{del(a)})
		if got := lcpCands(e, pfx); !sameStrings(got, []string{"lcp via " + b + " " + c}) {
			t.Fatalf("after deleting one hop of three the RIB holds %v, want the other two", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{del(c)})
		if got := lcpCands(e, pfx); !sameStrings(got, []string{"lcp via " + b}) {
			t.Fatalf("after deleting two hops of three the RIB holds %v, want the last one", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{del(b)})
		if got := lcpCands(e, pfx); len(got) != 0 {
			t.Fatalf("every hop is deleted and the RIB holds %v", got)
		}
		if _, ps := imported(e, m, p); len(ps) != 0 || len(m.mp6) != 0 {
			t.Errorf("left behind: pair %v, %d hop records", ps, len(m.mp6))
		}
	})
	t.Run("all three in one burst", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{add(kmulti6(pfx, a, b, c)), del(b), del(a), del(c)})
		if got := lcpCands(e, pfx); len(got) != 0 {
			t.Fatalf("the RIB holds %v", got)
		}
	})
	t.Run("a deletion that lists the hops deleted them all", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{add(kmulti6(pfx, a, b))})
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_DELROUTE, Route: kmulti6(pfx, a, b)}})
		if got := lcpCands(e, pfx); len(got) != 0 || len(m.mp6) != 0 {
			t.Fatalf("the RIB holds %v, %d hop records", got, len(m.mp6))
		}
	})
	t.Run("a single-path route is still deleted by its one deletion", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{add(kroute6(pfx, a))})
		e.lcpRoutes(m, []netlink.RouteUpdate{del(a)})
		if got := lcpCands(e, pfx); len(got) != 0 {
			t.Fatalf("the RIB holds %v", got)
		}
	})
	t.Run("what is left on a device that is not ours withdraws the prefix", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		const far = "2001:db8:ffff::1"
		e.lcpRoutes(m, []netlink.RouteUpdate{add(kmulti6(pfx, a, far))})
		if got := lcpCands(e, pfx); !sameStrings(got, []string{"lcp via " + a}) {
			t.Fatalf("setup: RIB holds %v", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{del(a)})
		if got := lcpCands(e, pfx); len(got) != 0 {
			t.Fatalf("our only hop was deleted and the RIB holds %v", got)
		}
	})
	t.Run("a hop that is not on record changes nothing and asks the kernel", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{add(kmulti6(pfx, a, b))})
		e.lcpRoutes(m, []netlink.RouteUpdate{del(c)})
		if got := lcpCands(e, pfx); !sameStrings(got, []string{"lcp via " + a + " " + b}) {
			t.Fatalf("the RIB holds %v, want both hops kept", got)
		}
		if m.sweepWant == "" {
			t.Error("no re-read of the kernel's routes was requested")
		}
	})
	t.Run("a deletion queued before a re-read is not applied to what the re-read found", func(t *testing.T) {
		// The kernel deleted hop a; the dump taken next shows the route with
		// hop b alone; the deletion of a, queued before the dump, arrives
		// after it. It must not be read as deleting the single-path route.
		e, m, _ := lcpImportRig(t)
		e.lcpRoutes(m, []netlink.RouteUpdate{add(kmulti6(pfx, a, b))})
		dump := []netlink.Route{kroute6(pfx, b)}
		e.lcpReconcileRoutes(m, dump, dump)
		if got := lcpCands(e, pfx); !sameStrings(got, []string{"lcp via " + b}) {
			t.Fatalf("after the re-read the RIB holds %v", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{del(a)})
		if got := lcpCands(e, pfx); !sameStrings(got, []string{"lcp via " + b}) {
			t.Fatalf("the late deletion of the other hop left the RIB with %v", got)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{del(b)})
		if got := lcpCands(e, pfx); len(got) != 0 {
			t.Fatalf("the route's own deletion left the RIB with %v", got)
		}
	})
}

// TestLCPDeadHopIsNotAPath: a multipath route keeps a hop whose device went
// down, flagged dead, and the kernel sends nothing when it flags or clears it.
// The hop must not be imported, and a re-read must drop and restore it.
func TestLCPDeadHopIsNotAPath(t *testing.T) {
	const pfx = "203.0.113.5/32"
	e, m, _ := lcpImportRig(t)
	m.byVif[78] = &lcpPair{name: "wan", lif: config.LogicalIf{Device: "wan"}, table: "main", vif: 78,
		routes: map[netip.Prefix]lcpKRoute{}}
	route := func(deadFirst bool) netlink.Route {
		h1 := netlink.NexthopInfo{LinkIndex: 77, Gw: net.ParseIP("10.0.0.2")}
		if deadFirst {
			h1.Flags = unix.RTNH_F_DEAD | unix.RTNH_F_LINKDOWN
		}
		return kmulti(pfx, h1, netlink.NexthopInfo{LinkIndex: 78, Gw: net.ParseIP("10.0.2.2")})
	}
	e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: route(false)}})
	if h, _ := lcpHops(e, pfx); len(h) != 2 {
		t.Fatalf("setup: RIB holds %v", h)
	}
	e.lcpReconcileRoutes(m, []netlink.Route{route(true)}, []netlink.Route{route(true)})
	if h, _ := lcpHops(e, pfx); !sameStrings(h, []string{"10.0.2.2"}) {
		t.Fatalf("with one hop dead the RIB holds %v, want only the live one", h)
	}
	e.lcpReconcileRoutes(m, []netlink.Route{route(false)}, []netlink.Route{route(false)})
	if h, _ := lcpHops(e, pfx); len(h) != 2 {
		t.Fatalf("with the hop alive again the RIB holds %v, want both", h)
	}
	// Deleted with every hop dead (both links went down, and the daemon
	// withdrew the route before a re-read): still deleted.
	gone := route(true)
	gone.MultiPath[1].Flags = unix.RTNH_F_DEAD | unix.RTNH_F_LINKDOWN
	e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_DELROUTE, Route: gone}})
	if h, found := lcpHops(e, pfx); found {
		t.Fatalf("the route was deleted and the RIB holds it via %v", h)
	}
}

// TestLCPLinkStateChangeAsksForASweep: a twin set down loses its IPv4 routes
// with no deletion sent, so the change of state itself has to trigger the
// re-read. The first sighting of a twin is not a change.
func TestLCPLinkStateChangeAsksForASweep(t *testing.T) {
	e, m, _ := lcpImportRig(t)
	const up = unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP
	see := func(index int, flags uint32) string {
		m.sweepWant = ""
		e.lcpLink(m, netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
			Link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: index, Name: "lcp-lan", RawFlags: flags}}})
		return m.sweepWant
	}
	if why := see(77, up); why != "" {
		t.Errorf("the first sighting asked for a sweep: %q", why)
	}
	if why := see(77, up|unix.IFF_PROMISC); why != "" {
		t.Errorf("a flag that is not link state asked for a sweep: %q", why)
	}
	if why := see(77, unix.IFF_BROADCAST); why == "" {
		t.Error("the twin went down and no sweep was asked for")
	}
	if why := see(77, unix.IFF_BROADCAST); why != "" {
		t.Errorf("an update with nothing changed asked for a sweep: %q", why)
	}
	if why := see(77, up); why == "" {
		t.Error("the twin came back up and no sweep was asked for")
	}
	if why := see(5, 0); why != "" {
		t.Errorf("a device that is not a twin asked for a sweep: %q", why)
	}
}

// TestLCPSweeperSpacing: requests coalesce, and the next sweep waits ten times
// as long as the last one took.
func TestLCPSweeperSpacing(t *testing.T) {
	var s lcpSweeper
	now := time.Now()
	if d := s.delay(now); d != lcpSweepDelay {
		t.Errorf("first sweep waits %v, want %v", d, lcpSweepDelay)
	}
	s.lastEnd, s.lastDur = now, 2*time.Second
	if d := s.delay(now); d != 20*time.Second {
		t.Errorf("after a 2 s sweep the next waits %v, want 20 s", d)
	}
	if d := s.delay(now.Add(25 * time.Second)); d != lcpSweepDelay {
		t.Errorf("long after the last sweep the next waits %v, want %v", d, lcpSweepDelay)
	}
	s.lastDur = time.Minute
	if d := s.delay(now); d != time.Minute {
		t.Errorf("the wait is %v, want it capped at a minute", d)
	}
	s.ring("first")
	s.ring("second")
	if why := s.start(); why != "first" || s.t != nil {
		t.Errorf("start returned %q with a timer still set: %v", why, s.t != nil)
	}
	s.ring("third")
	s.cancel()
	if s.t != nil {
		t.Error("cancel left a sweep scheduled")
	}
}
