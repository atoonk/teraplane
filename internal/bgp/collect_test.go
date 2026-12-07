package bgp

import (
	"log/slog"
	"net/netip"
	"testing"

	api "github.com/osrg/gobgp/v3/api"
	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// collectDest is the subtlest code in this package -- per-table best-path
// selection, multipath tie handling, and now the forwarding-eligibility mask --
// and until these tests it had no unit coverage at all, only a lab.

// testPath builds an api.Path for prefix via nextHop, learned from peer.
func testPath(t *testing.T, nextHop, peer string, localPref uint32) *api.Path {
	t.Helper()
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeNextHop(nextHop),
		bgp.NewPathAttributeLocalPref(localPref),
	}
	marshalled, err := apiutil.MarshalPathAttributes(attrs)
	if err != nil {
		t.Fatalf("marshal attributes: %v", err)
	}
	return &api.Path{Pattrs: marshalled, NeighborIp: peer}
}

// testManager builds a Manager with only the fields collectDest reads.
func testManager(neighborTable map[netip.Addr]string) *Manager {
	m := &Manager{neighborTable: neighborTable, neighborIBGP: map[netip.Addr]bool{},
		log: slog.New(slog.DiscardHandler)}
	return m
}

// TestCollectEligibilityCountsEveryAcceptedPath is the core F2 semantic:
// eligibility is not best-path. A peer that advertises a prefix and LOSES
// selection is still a valid forwarding path for it -- overriding that selection
// is the entire point of Intent-Based Forwarding.
func TestCollectEligibilityCountsEveryAcceptedPath(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("198.51.100.1")
	m := testManager(map[netip.Addr]string{a: "", b: ""})
	m.SetEligTargets(map[netip.Addr]uint32{a: 1, b: 2})

	// Both peers advertise it; a wins on local-pref.
	d := &api.Destination{Prefix: "203.0.113.0/24", Paths: []*api.Path{
		testPath(t, "192.0.2.1", "192.0.2.1", 200),
		testPath(t, "198.51.100.1", "198.51.100.1", 100),
	}}
	routes := m.collectDest(d, false, nil)
	if len(routes) != 1 {
		t.Fatalf("got %d routes, want 1 (one per table)", len(routes))
	}
	if routes[0].NextHop != a {
		t.Fatalf("best next-hop = %v, want the higher local-pref %v", routes[0].NextHop, a)
	}
	if got, want := routes[0].EligMask, uint32(1|2); got != want {
		t.Fatalf("EligMask = %#b, want %#b: the losing path still makes its member "+
			"a valid path for this prefix", got, want)
	}
}

// TestCollectEligibilityExcludesAPeerThatDidNotAdvertise: the second half of the
// same rule. A healthy peer that simply does not carry this prefix must not be
// in its mask.
func TestCollectEligibilityExcludesAPeerThatDidNotAdvertise(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("198.51.100.1")
	m := testManager(map[netip.Addr]string{a: "", b: ""})
	m.SetEligTargets(map[netip.Addr]uint32{a: 1, b: 2})

	d := &api.Destination{Prefix: "203.0.113.0/24", Paths: []*api.Path{
		testPath(t, "192.0.2.1", "192.0.2.1", 100),
	}}
	routes := m.collectDest(d, false, nil)
	if got, want := routes[0].EligMask, uint32(1); got != want {
		t.Fatalf("EligMask = %#b, want %#b: b advertised nothing here", got, want)
	}
}

// TestCollectEligibilityExplicitBinding: a member bound by bgp-neighbor matches
// on the PEER that sent the path, not on the path's next-hop -- which is the
// case the inference cannot serve (multihop, loopback peering, next-hop-self
// through a recursive next-hop).
func TestCollectEligibilityExplicitBinding(t *testing.T) {
	peer := netip.MustParseAddr("10.255.0.1") // a loopback peer
	m := testManager(map[netip.Addr]string{peer: ""})
	m.SetEligTargets(map[netip.Addr]uint32{peer: 4})

	// The path's next-hop is nothing like the peer address.
	d := &api.Destination{Prefix: "203.0.113.0/24", Paths: []*api.Path{
		testPath(t, "192.0.2.9", "10.255.0.1", 100),
	}}
	routes := m.collectDest(d, false, nil)
	if got := routes[0].EligMask; got != 4 {
		t.Fatalf("EligMask = %#b, want %#b: the binding is to the peer, not the next-hop", got, 4)
	}
}

// TestCollectEligibilityUnconfiguredIsZero: with no targets set, every route
// carries mask 0 and nothing downstream gates on it.
func TestCollectEligibilityUnconfiguredIsZero(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	m := testManager(map[netip.Addr]string{a: ""})
	d := &api.Destination{Prefix: "203.0.113.0/24", Paths: []*api.Path{
		testPath(t, "192.0.2.1", "192.0.2.1", 100),
	}}
	if got := m.collectDest(d, false, nil)[0].EligMask; got != 0 {
		t.Fatalf("EligMask = %#b with no targets configured, want 0", got)
	}
}

// TestCollectPerTableSelection pins the behaviour the extraction must not have
// broken: one route per routing table, each with that table's best path and its
// own eligibility mask. Taking gobgp's single global best would drop the prefix
// from every VRF but one.
func TestCollectPerTableSelection(t *testing.T) {
	red := netip.MustParseAddr("192.0.2.1")
	blue := netip.MustParseAddr("198.51.100.1")
	m := testManager(map[netip.Addr]string{red: "red", blue: "blue"})
	m.SetEligTargets(map[netip.Addr]uint32{red: 1, blue: 2})

	d := &api.Destination{Prefix: "203.0.113.0/24", Paths: []*api.Path{
		testPath(t, "192.0.2.1", "192.0.2.1", 200),
		testPath(t, "198.51.100.1", "198.51.100.1", 100),
	}}
	routes := m.collectDest(d, false, nil)
	if len(routes) != 2 {
		t.Fatalf("got %d routes, want one per table", len(routes))
	}
	byTable := map[string]Route{}
	for _, r := range routes {
		byTable[r.Table] = r
	}
	if got := byTable["red"].EligMask; got != 1 {
		t.Errorf("table red mask = %#b, want %#b: only its own peer feeds it", got, 1)
	}
	if got := byTable["blue"].EligMask; got != 2 {
		t.Errorf("table blue mask = %#b, want %#b", got, 2)
	}
}

// TestCollectMultipathStillTies: the eligibility accumulation runs alongside the
// multipath tie logic and must not disturb it.
func TestCollectMultipathStillTies(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("198.51.100.1")
	m := testManager(map[netip.Addr]string{a: "", b: ""})
	m.SetEligTargets(map[netip.Addr]uint32{a: 1, b: 2})

	d := &api.Destination{Prefix: "203.0.113.0/24", Paths: []*api.Path{
		testPath(t, "192.0.2.1", "192.0.2.1", 100),
		testPath(t, "198.51.100.1", "198.51.100.1", 100), // ties
	}}
	routes := m.collectDest(d, true, nil)
	if len(routes) != 1 {
		t.Fatalf("got %d routes, want 1", len(routes))
	}
	if len(routes[0].NextHops) != 2 {
		t.Fatalf("NextHops = %v, want both tying paths installed", routes[0].NextHops)
	}
	if got := routes[0].EligMask; got != 1|2 {
		t.Fatalf("EligMask = %#b, want both", got)
	}
}

// selfOriginatedPath builds the api.Path gobgp reports for a route THIS router
// injected: no peer sent it, so NeighborIp holds no parseable address, and the
// next-hop is the unspecified one that makes gobgp fill in each session's own
// local address (engine.redistributeRoutes -> Manager.originate).
//
// gobgp renders the absent peer address by calling String() on a nil net.IP,
// which yields "<nil>"; a path whose Source is nil at all leaves the field
// empty. Both forms are what a self-originated path looks like in the wild.
func selfOriginatedPath(t *testing.T, neighborIP string) *api.Path {
	t.Helper()
	return testPath(t, "0.0.0.0", neighborIP, 100)
}

// TestCollectExcludesSelfOriginated is the RIB-import bug: `redistribute
// connected` puts this router's own prefixes in the global best-path table with
// an UNSPECIFIED next-hop, and collectDest used to hand them to the engine as if
// a peer had sent them. The engine's RIB rightly refuses 0.0.0.0 as a gateway --
// and applies a table's batch all-or-nothing, so that one route stopped the
// genuinely learned ones beside it from installing too. A router with
// `redistribute connected` and a healthy session learned NOTHING.
//
// Both self-originated spellings ride in the same batch as a real peer's route,
// which is the shape pushBest actually produces.
func TestCollectExcludesSelfOriginated(t *testing.T) {
	peer := netip.MustParseAddr("10.9.0.2")
	m := testManager(map[netip.Addr]string{peer: ""})

	// Our own two connected LANs, redistributed, plus the LAN the peer sent us.
	dests := []*api.Destination{
		{Prefix: "10.99.1.0/24", Paths: []*api.Path{selfOriginatedPath(t, "<nil>")}},
		{Prefix: "10.9.0.0/24", Paths: []*api.Path{selfOriginatedPath(t, "")}},
		{Prefix: "10.99.2.0/24", Paths: []*api.Path{testPath(t, "10.9.0.2", "10.9.0.2", 100)}},
	}
	var routes []Route
	for _, d := range dests {
		routes = m.collectDest(d, false, routes)
	}

	if len(routes) != 1 {
		t.Fatalf("got %d routes %v, want only the peer-learned one", len(routes), routes)
	}
	got := routes[0]
	if got.Prefix != netip.MustParsePrefix("10.99.2.0/24") || got.NextHop != peer {
		t.Fatalf("route = %s via %s, want 10.99.2.0/24 via %s", got.Prefix, got.NextHop, peer)
	}
	for _, r := range routes {
		if r.NextHop.IsUnspecified() {
			t.Fatalf("route %s carries the unspecified next-hop: the RIB refuses the "+
				"whole batch and no learned route installs", r.Prefix)
		}
	}
}

// TestCollectSelfOriginatedDoesNotShadowThePeerPath is the same bug at its
// nastiest: the SAME prefix, originated locally AND learned from the peer (both
// routers redistributing an overlapping connected subnet, or an anycast prefix).
// Selection is per table and the self-originated path sorts first, so it used to
// claim the table's slot -- and once poisoned, the batch took the peer's usable
// path down with it. The peer's path must win the slot outright.
func TestCollectSelfOriginatedDoesNotShadowThePeerPath(t *testing.T) {
	peer := netip.MustParseAddr("10.9.0.2")
	m := testManager(map[netip.Addr]string{peer: ""})
	m.SetEligTargets(map[netip.Addr]uint32{peer: 1})

	d := &api.Destination{Prefix: "203.0.113.0/24", Paths: []*api.Path{
		selfOriginatedPath(t, "<nil>"),           // ours, sorts first
		testPath(t, "10.9.0.2", "10.9.0.2", 100), // the peer's
	}}
	routes := m.collectDest(d, false, nil)
	if len(routes) != 1 {
		t.Fatalf("got %d routes, want 1", len(routes))
	}
	if routes[0].NextHop != peer {
		t.Fatalf("next-hop = %s, want the peer's %s: our own path claimed the table slot",
			routes[0].NextHop, peer)
	}
	if got := routes[0].EligMask; got != 1 {
		t.Fatalf("EligMask = %#b, want %#b: the peer does hold a path here", got, 1)
	}
}

// TestCollectDropsUnusableNextHopWithoutKillingTheBatch: the same all-or-nothing
// blast radius, but with the bad path coming from a PEER rather than from our own
// config -- an unspecified next-hop, and an IPv6 next-hop on an IPv4 prefix
// (RFC 5549, which FRR will send if extended-nexthop is negotiated). Neither is
// installable, and neither may cost the usable routes in the same push.
func TestCollectDropsUnusableNextHopWithoutKillingTheBatch(t *testing.T) {
	peer := netip.MustParseAddr("10.9.0.2")
	m := testManager(map[netip.Addr]string{peer: ""})

	// An IPv4 prefix carried in MP_REACH with an IPv6 next-hop.
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeMpReachNLRI("2001:db8::1", []bgp.AddrPrefixInterface{
			bgp.NewIPAddrPrefix(24, "198.51.100.0")}),
		bgp.NewPathAttributeLocalPref(100),
	}
	marshalled, err := apiutil.MarshalPathAttributes(attrs)
	if err != nil {
		t.Fatalf("marshal attributes: %v", err)
	}
	v6nh := &api.Path{Pattrs: marshalled, NeighborIp: "10.9.0.2"}

	dests := []*api.Destination{
		{Prefix: "192.0.2.0/24", Paths: []*api.Path{testPath(t, "0.0.0.0", "10.9.0.2", 100)}},
		{Prefix: "198.51.100.0/24", Paths: []*api.Path{v6nh}},
		{Prefix: "10.99.2.0/24", Paths: []*api.Path{testPath(t, "10.9.0.2", "10.9.0.2", 100)}},
	}
	var routes []Route
	for _, d := range dests {
		routes = m.collectDest(d, false, routes)
	}
	if len(routes) != 1 || routes[0].Prefix != netip.MustParsePrefix("10.99.2.0/24") {
		t.Fatalf("routes = %v, want only the usable 10.99.2.0/24", routes)
	}
}

// TestCollectIPv6LearnedPathSurvives: the next-hop family check that drops an
// IPv4 prefix with an IPv6 next-hop must not touch ordinary IPv6 routing, where
// a v6 prefix carries a v6 next-hop in MP_REACH. A check written the obvious way
// (nh.Is4()) discards every IPv6 route in the table.
func TestCollectIPv6LearnedPathSurvives(t *testing.T) {
	peer := netip.MustParseAddr("2001:db8::2")
	m := testManager(map[netip.Addr]string{peer: ""})
	m.SetEligTargets(map[netip.Addr]uint32{peer: 1})

	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeMpReachNLRI("2001:db8::2", []bgp.AddrPrefixInterface{
			bgp.NewIPv6AddrPrefix(48, "2001:db8:1::")}),
		bgp.NewPathAttributeLocalPref(100),
	}
	marshalled, err := apiutil.MarshalPathAttributes(attrs)
	if err != nil {
		t.Fatalf("marshal attributes: %v", err)
	}
	d := &api.Destination{Prefix: "2001:db8:1::/48", Paths: []*api.Path{
		{Pattrs: marshalled, NeighborIp: "2001:db8::2"}}}

	routes := m.collectDest(d, false, nil)
	if len(routes) != 1 {
		t.Fatalf("got %d routes, want the IPv6 route", len(routes))
	}
	if routes[0].NextHop != peer || routes[0].EligMask != 1 {
		t.Fatalf("route = %s via %s mask %#b, want via %s mask %#b",
			routes[0].Prefix, routes[0].NextHop, routes[0].EligMask, peer, 1)
	}
}

// TestCollectIPv6SelfOriginatedExcluded: the IPv6 half of the import bug. A
// redistributed v6 prefix carries :: as its next-hop for the same reason
// 0.0.0.0 is used on v4, and is just as unusable as a gateway.
func TestCollectIPv6SelfOriginatedExcluded(t *testing.T) {
	m := testManager(map[netip.Addr]string{})
	attrs := []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0),
		bgp.NewPathAttributeMpReachNLRI("::", []bgp.AddrPrefixInterface{
			bgp.NewIPv6AddrPrefix(48, "2001:db8:1::")}),
	}
	marshalled, err := apiutil.MarshalPathAttributes(attrs)
	if err != nil {
		t.Fatalf("marshal attributes: %v", err)
	}
	d := &api.Destination{Prefix: "2001:db8:1::/48", Paths: []*api.Path{
		{Pattrs: marshalled, NeighborIp: "<nil>"}}}
	if routes := m.collectDest(d, false, nil); len(routes) != 0 {
		t.Fatalf("got %v, want nothing: a redistributed v6 prefix is not a learned route", routes)
	}
}

// TestCollectSelfOriginatedAddsNoEligibility: a path that is not a learned path
// cannot make a member eligible either. Eligibility is "a bound member has a
// path to this prefix"; our own redistribution is not such a path, and counting
// it would report a member as having reachability it never advertised.
func TestCollectSelfOriginatedAddsNoEligibility(t *testing.T) {
	peer := netip.MustParseAddr("10.9.0.2")
	m := testManager(map[netip.Addr]string{peer: ""})
	// The unspecified address is a target too, which is how a mask built from a
	// self-originated path would show up.
	m.SetEligTargets(map[netip.Addr]uint32{peer: 1, netip.IPv4Unspecified(): 2})

	d := &api.Destination{Prefix: "10.99.1.0/24", Paths: []*api.Path{
		selfOriginatedPath(t, "<nil>")}}
	if routes := m.collectDest(d, false, nil); len(routes) != 0 {
		t.Fatalf("got %v, want nothing", routes)
	}
}

// TestCollectSelfOriginatedNeverJoinsAMultipathSet: with multipath on, a tying
// path is appended to the best path's next-hop set. A self-originated path ties
// with everything (no AS-path, default local-pref), so if it reached the tie
// logic it would put 0.0.0.0 in the FIB's next-hop set for a prefix that
// otherwise forwards correctly -- half the traffic into a black hole.
func TestCollectSelfOriginatedNeverJoinsAMultipathSet(t *testing.T) {
	a := netip.MustParseAddr("10.9.0.2")
	b := netip.MustParseAddr("10.9.1.2")
	m := testManager(map[netip.Addr]string{a: "", b: ""})

	d := &api.Destination{Prefix: "203.0.113.0/24", Paths: []*api.Path{
		testPath(t, "10.9.0.2", "10.9.0.2", 100),
		selfOriginatedPath(t, "<nil>"), // ties on every compared attribute
		testPath(t, "10.9.1.2", "10.9.1.2", 100),
	}}
	routes := m.collectDest(d, true, nil)
	if len(routes) != 1 {
		t.Fatalf("got %d routes, want 1", len(routes))
	}
	if len(routes[0].NextHops) != 2 {
		t.Fatalf("NextHops = %v, want exactly the two peer paths", routes[0].NextHops)
	}
	for _, nh := range routes[0].NextHops {
		if nh.IsUnspecified() {
			t.Fatalf("NextHops = %v: the unspecified address is in a multipath set",
				routes[0].NextHops)
		}
	}
}
