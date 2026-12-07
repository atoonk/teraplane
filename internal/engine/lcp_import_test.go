package engine

import (
	"net"
	"net/netip"
	"sort"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/config"
)

// lcpImportRig: an engine with the lcp sources registered and a manager
// holding one mirrored pair (TAP ifindex 77) on interface lan, 10.0.0.1/24.
func lcpImportRig(t *testing.T) (*Engine, *lcpManager, *lcpPair) {
	t.Helper()
	e, _ := lbTestEngine(t)
	m := newLCPManager(e, nil)
	p := &lcpPair{name: "lan", lif: config.LogicalIf{Device: "lan"}, table: "main", vif: 77,
		routes: map[netip.Prefix]lcpKRoute{}}
	m.byVif[77] = p
	e.mu.Lock()
	_ = e.registerEphemeralLocked(lcpSourceStatic, lcpDistStatic, 0)
	_ = e.registerEphemeralLocked(lcpSourceDynamic, lcpDistDynamic, 0)
	e.lcp = m
	e.mu.Unlock()
	return e, m, p
}

func kroute(pfx string) netlink.Route {
	_, dst, _ := net.ParseCIDR(pfx)
	return netlink.Route{LinkIndex: 77, Dst: dst, Gw: net.ParseIP("10.0.0.2"),
		Protocol: unix.RTPROT_BGP, Family: netlink.FAMILY_V4, Table: unix.RT_TABLE_MAIN}
}

func kupdate(typ uint16, pfx string) netlink.RouteUpdate {
	return netlink.RouteUpdate{Type: typ, Route: kroute(pfx)}
}

// imported returns the prefixes the lcp source holds in the RIB and the
// pair's own imported set, sorted, for comparison.
func imported(e *Engine, m *lcpManager, p *lcpPair) (ribSet, pairSet []string) {
	e.mu.Lock()
	for _, en := range e.ribCandidatesAllTablesLocked() {
		if en.Source == lcpSourceDynamic {
			ribSet = append(ribSet, en.Prefix.String())
		}
	}
	e.mu.Unlock()
	m.cntMu.Lock()
	for pfx := range p.routes {
		pairSet = append(pairSet, pfx.String())
	}
	m.cntMu.Unlock()
	sort.Strings(ribSet)
	sort.Strings(pairSet)
	return ribSet, pairSet
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestLCPImportBurstInOrder: a burst is one RIB batch, applied in order, so an
// add and a delete of one prefix in the same burst end where the kernel did.
func TestLCPImportBurstInOrder(t *testing.T) {
	e, m, p := lcpImportRig(t)
	e.lcpRoutes(m, []netlink.RouteUpdate{
		kupdate(unix.RTM_NEWROUTE, "203.0.113.0/24"),
		kupdate(unix.RTM_NEWROUTE, "198.51.100.0/24"),
		kupdate(unix.RTM_NEWROUTE, "192.0.2.0/24"),
		kupdate(unix.RTM_DELROUTE, "198.51.100.0/24"),
		kupdate(unix.RTM_NEWROUTE, "100.64.0.0/10"),
	})
	want := []string{"100.64.0.0/10", "192.0.2.0/24", "203.0.113.0/24"}
	r, ps := imported(e, m, p)
	if !sameStrings(r, want) || !sameStrings(ps, want) {
		t.Fatalf("after the burst: RIB %v, pair %v; want %v in both", r, ps, want)
	}
}

// TestLCPResyncWithdrawsWhatTheOverflowLost: after the kernel drops the
// subscription, the deletions in the overflow never arrive. The resync from a
// dump must withdraw what the kernel no longer has and apply what it gained.
func TestLCPResyncWithdrawsWhatTheOverflowLost(t *testing.T) {
	e, m, p := lcpImportRig(t)
	e.lcpRoutes(m, []netlink.RouteUpdate{
		kupdate(unix.RTM_NEWROUTE, "203.0.113.0/24"),
		kupdate(unix.RTM_NEWROUTE, "198.51.100.0/24"),
		kupdate(unix.RTM_NEWROUTE, "192.0.2.0/24"),
	})
	// The kernel now holds 203.0.113.0/24 (kept) and 100.64.0.0/10 (added
	// while the subscription was dead); the other two were withdrawn unseen.
	added, removed := e.lcpReconcileRoutes(m, []netlink.Route{kroute("203.0.113.0/24"), kroute("100.64.0.0/10")})
	if added != 2 || removed != 2 {
		t.Errorf("reconcile reported %d applied, %d withdrawn; want 2 and 2", added, removed)
	}
	want := []string{"100.64.0.0/10", "203.0.113.0/24"}
	r, ps := imported(e, m, p)
	if !sameStrings(r, want) || !sameStrings(ps, want) {
		t.Fatalf("after the resync: RIB %v, pair %v; want %v in both", r, ps, want)
	}
}

// TestLCPResyncTrustsNoSingleDump: a dump taken while the kernel's table churns
// can skip a live route, and the resync runs exactly then. A prefix one dump
// skipped but the other saw must survive; only one both miss is withdrawn.
func TestLCPResyncTrustsNoSingleDump(t *testing.T) {
	e, m, p := lcpImportRig(t)
	e.lcpRoutes(m, []netlink.RouteUpdate{
		kupdate(unix.RTM_NEWROUTE, "203.0.113.0/24"),
		kupdate(unix.RTM_NEWROUTE, "198.51.100.0/24"),
		kupdate(unix.RTM_NEWROUTE, "192.0.2.0/24"),
	})
	d1 := []netlink.Route{kroute("203.0.113.0/24")}                            // skipped 198.51.100.0/24
	d2 := []netlink.Route{kroute("203.0.113.0/24"), kroute("198.51.100.0/24")} // both miss 192.0.2.0/24
	_, removed := e.lcpReconcileRoutes(m, d1, d2)
	want := []string{"198.51.100.0/24", "203.0.113.0/24"}
	r, ps := imported(e, m, p)
	if removed != 1 || !sameStrings(r, want) || !sameStrings(ps, want) {
		t.Fatalf("withdrew %d; RIB %v, pair %v; want 1 withdrawn and %v kept", removed, r, ps, want)
	}
}

// TestLCPReplaceAcrossPairsSurvivesResync is the IX-lab blackhole: zebra first
// installed peer B's prefix via transit (one TAP), then REPLACED it with the
// route server's path (another TAP). A replace notifies the new route and no
// deletion of the old, so the first pair went on claiming the prefix -- and the
// next resync, not finding it on THAT pair in the kernel's dump, withdrew it:
// the table's only candidate, the live route.
func TestLCPReplaceAcrossPairsSurvivesResync(t *testing.T) {
	e, m, ix := lcpImportRig(t) // ix: ifindex 77
	tr := &lcpPair{name: "tr", lif: config.LogicalIf{Device: "lan"}, table: "main", vif: 78,
		routes: map[netip.Prefix]lcpKRoute{}}
	m.byVif[78] = tr
	viaTransit := kroute("45.12.0.0/22")
	viaTransit.LinkIndex, viaTransit.Gw = 78, net.ParseIP("10.0.0.3")
	viaRS := kroute("45.12.0.0/22") // on 77, via 10.0.0.2
	e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: viaTransit}})
	e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: viaRS, NlFlags: unix.NLM_F_REPLACE}})

	m.cntMu.Lock()
	_, stillClaimed := tr.routes[netip.MustParsePrefix("45.12.0.0/22")]
	m.cntMu.Unlock()
	if stillClaimed {
		t.Error("the pair the route was replaced away from still claims it")
	}
	e.lcpReconcileRoutes(m, []netlink.Route{viaRS}, []netlink.Route{viaRS})
	if r, _ := imported(e, m, ix); !sameStrings(r, []string{"45.12.0.0/22"}) {
		t.Fatalf("after the resync the RIB holds %v: the live route was withdrawn as stale", r)
	}
}

// kmulti is an ECMP route as the kernel notifies it: no top-level interface
// and no top-level gateway, one of each per hop.
func kmulti(pfx string, hops ...netlink.NexthopInfo) netlink.Route {
	r := kroute(pfx)
	r.LinkIndex, r.Gw, r.Protocol = 0, nil, unix.RTPROT_ISIS
	for i := range hops {
		r.MultiPath = append(r.MultiPath, &hops[i])
	}
	return r
}

// lcpHops returns the next-hops the lcp source holds for a prefix, sorted.
func lcpHops(e *Engine, pfx string) (hops []string, found bool) {
	want := netip.MustParsePrefix(pfx)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, en := range e.ribCandidatesAllTablesLocked() {
		if en.Source != lcpSourceDynamic || en.Prefix != want {
			continue
		}
		found = true
		for _, h := range en.NextHops {
			hops = append(hops, h.String())
		}
		if len(en.NextHops) == 0 && en.NextHop.IsValid() {
			hops = append(hops, en.NextHop.String())
		}
	}
	sort.Strings(hops)
	return hops, found
}

// TestLCPImportsMultipath: an equal-cost route from a routing daemon (two IS-IS
// or OSPF circuits to one neighbour, two BGP upstreams) arrives with no
// interface of its own. The import looked its pair up by that interface, so the
// route was skipped whole; lab 485 found it the first time a lab ran an IGP
// over two links.
func TestLCPImportsMultipath(t *testing.T) {
	second := func(m *lcpManager) {
		m.byVif[78] = &lcpPair{name: "wan", lif: config.LogicalIf{Device: "wan"}, table: "main", vif: 78,
			routes: map[netip.Prefix]lcpKRoute{}}
	}
	both := kmulti("203.0.113.5/32",
		netlink.NexthopInfo{LinkIndex: 77, Gw: net.ParseIP("10.0.0.2")},
		netlink.NexthopInfo{LinkIndex: 78, Gw: net.ParseIP("10.0.2.2")})

	t.Run("both hops reach the RIB", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		second(m)
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: both}})
		if h, _ := lcpHops(e, "203.0.113.5/32"); !sameStrings(h, []string{"10.0.0.2", "10.0.2.2"}) {
			t.Fatalf("the RIB holds next-hops %v for the ECMP route, want both", h)
		}
	})
	t.Run("a path that becomes two and then none leaves nothing behind", func(t *testing.T) {
		e, m, p := lcpImportRig(t)
		second(m)
		one := kroute("203.0.113.5/32") // single path on 77 via 10.0.0.2
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: one}})
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: both, NlFlags: unix.NLM_F_REPLACE}})
		if h, _ := lcpHops(e, "203.0.113.5/32"); len(h) != 2 {
			t.Fatalf("after the replace the RIB holds %v, want two next-hops", h)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_DELROUTE, Route: both}})
		if h, found := lcpHops(e, "203.0.113.5/32"); found {
			t.Fatalf("the kernel deleted the route and the RIB still holds it via %v", h)
		}
		if _, ps := imported(e, m, p); len(ps) != 0 {
			t.Errorf("the pair still claims %v after the deletion", ps)
		}
	})
	t.Run("a resync neither drops nor withdraws it", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		second(m)
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: both}})
		e.lcpReconcileRoutes(m, []netlink.Route{both}, []netlink.Route{both})
		if h, _ := lcpHops(e, "203.0.113.5/32"); len(h) != 2 {
			t.Fatalf("after the resync the RIB holds %v, want two next-hops", h)
		}
	})
	t.Run("hops out of interfaces that are not ours are left out", func(t *testing.T) {
		e, m, _ := lcpImportRig(t) // only 77 is mirrored
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: kmulti("203.0.113.5/32",
			netlink.NexthopInfo{LinkIndex: 5, Gw: net.ParseIP("192.0.2.1")},
			netlink.NexthopInfo{LinkIndex: 77, Gw: net.ParseIP("10.0.0.2")})}})
		if h, _ := lcpHops(e, "203.0.113.5/32"); !sameStrings(h, []string{"10.0.0.2"}) {
			t.Fatalf("the RIB holds next-hops %v, want only the one on our TAP", h)
		}
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: kmulti("198.51.100.0/24",
			netlink.NexthopInfo{LinkIndex: 5, Gw: net.ParseIP("192.0.2.1")},
			netlink.NexthopInfo{LinkIndex: 6, Gw: net.ParseIP("192.0.2.2")})}})
		if _, found := lcpHops(e, "198.51.100.0/24"); found {
			t.Fatal("a route with no hop on any of our TAPs was imported")
		}
	})
	t.Run("a link-local hop on another interface is not resolved on ours", func(t *testing.T) {
		e, m, _ := lcpImportRig(t)
		second(m)
		r := kmulti("2001:db8:5::5/128",
			netlink.NexthopInfo{LinkIndex: 77, Gw: net.ParseIP("fe80::2")},
			netlink.NexthopInfo{LinkIndex: 78, Gw: net.ParseIP("fe80::3")})
		r.Family = netlink.FAMILY_V6
		e.lcpRoutes(m, []netlink.RouteUpdate{{Type: unix.RTM_NEWROUTE, Route: r}})
		if h, _ := lcpHops(e, "2001:db8:5::5/128"); !sameStrings(h, []string{"fe80::2"}) {
			t.Fatalf("the RIB holds next-hops %v, want only the claiming interface's fe80::2", h)
		}
	})
}
