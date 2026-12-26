package bgp

import (
	"net"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"github.com/osrg/gobgp/v3/pkg/server"
)

// Which of a destination's paths join the best one (docs/DESIGN-IBF.md).
//
// gobgp cannot answer this for us: ListPath marks a second path Best only when
// Path.Equal says so, and Path.Equal requires the same source peer, so two
// upstreams announcing the same prefix are never both flagged. The paths are
// already sorted by gobgp's decision process, so the question here is only
// which of the ones behind the winner TIE with it.
func TestPathTies(t *testing.T) {
	best := pathCompare{localPref: 100, asPathLen: 2, origin: 0}

	same := best
	if !pathTies(best, same) {
		t.Fatal("identical attributes must tie")
	}

	// AS-path LENGTH is what is compared, not its content: two upstreams with
	// different paths of the same length are what multipath is for.
	other := pathCompare{localPref: 100, asPathLen: 2, origin: 0}
	if !pathTies(best, other) {
		t.Fatal("equal-length AS paths from different neighbours must tie")
	}

	for _, tc := range []struct {
		name string
		p    pathCompare
	}{
		{"lower local-pref", pathCompare{localPref: 50, asPathLen: 2}},
		{"higher local-pref", pathCompare{localPref: 200, asPathLen: 2}},
		{"longer AS path", pathCompare{localPref: 100, asPathLen: 3}},
		{"different origin", pathCompare{localPref: 100, asPathLen: 2, origin: 2}},
		{"one has a MED other than 0", pathCompare{localPref: 100, asPathLen: 2, med: 10}},
	} {
		if pathTies(best, tc.p) {
			t.Errorf("%s must not tie with the best path", tc.name)
		}
	}

	// Two paths that both carry the same MED do tie; different MEDs do not.
	a := pathCompare{localPref: 100, asPathLen: 2, med: 10}
	b := pathCompare{localPref: 100, asPathLen: 2, med: 10}
	c := pathCompare{localPref: 100, asPathLen: 2, med: 20}
	if !pathTies(a, b) {
		t.Error("equal MEDs must tie")
	}
	if pathTies(a, c) {
		t.Error("different MEDs must not tie")
	}
}

// A path with no local-pref attribute is treated as 100, the standard default,
// so a path that carries it explicitly at 100 ties with one that omits it.
func TestPathCompareDefaults(t *testing.T) {
	if (pathCompare{localPref: 100}) != (pathCompare{localPref: 100}) {
		t.Fatal("zero value comparison broken")
	}
	explicit := pathCompare{localPref: 100, asPathLen: 1}
	implied := attrsOf(nil) // no attributes at all
	implied.asPathLen = 1
	if !pathTies(explicit, implied) {
		t.Fatalf("an absent local-pref must read as 100: %+v vs %+v", explicit, implied)
	}
}

// An eBGP path and an iBGP one must never be combined into one multipath route.
// The route would be installed at eBGP distance carrying an iBGP next-hop,
// typically a remote loopback that still needs recursive resolution, and the
// ephemeral apply only checks the family.
func TestPathTiesNeverMixesPeerTypes(t *testing.T) {
	ebgp := pathCompare{localPref: 100, asPathLen: 1}
	ibgp := pathCompare{localPref: 100, asPathLen: 1, ibgp: true}
	if pathTies(ebgp, ibgp) {
		t.Fatal("an eBGP path must not tie with an iBGP one, however identical the attributes")
	}
	if !pathTies(ibgp, pathCompare{localPref: 100, asPathLen: 1, ibgp: true}) {
		t.Fatal("two iBGP paths with equal attributes must still tie")
	}
}

// Two providers announce one prefix; one sends MED 0 and the other no MED,
// as FRR and BIRD do by default. Both paths must be used, whichever is first,
// and a MED other than 0 must still keep a path out.
func TestMultipathAbsentMEDIsZero(t *testing.T) {
	pfx := netip.MustParsePrefix("198.51.100.0/24")
	view := func(last byte, med uint32, hasMED bool) pathIn {
		return pathFromView(&server.PathView{
			Neighbor: net.IPv4(192, 0, 2, last), NextHop: net.IPv4(192, 0, 2, last),
			LocalPref: 100, MED: med, HasMED: hasMED,
			ASPath: bgp.NewPathAttributeAsPath([]bgp.AsPathParamInterface{
				bgp.NewAs4PathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{64500 + uint32(last)})}),
		}, true)
	}
	zero, absent, ten := view(1, 0, true), view(2, 0, false), view(3, 10, true)
	for _, tc := range []struct {
		name  string
		paths []pathIn
		want  int
	}{
		{"0 then absent", []pathIn{zero, absent}, 2},
		{"absent then 0", []pathIn{absent, zero}, 2},
		{"absent then 10", []pathIn{absent, ten}, 1},
		{"0, absent and 10", []pathIn{zero, absent, ten}, 2},
	} {
		m := &Manager{}
		routes := m.collectPaths(pfx, tc.paths, true, nil, m.neighborSnapshot())
		if len(routes) != 1 {
			t.Fatalf("%s: %d routes, want 1", tc.name, len(routes))
		}
		if n := len(routes[0].NextHops); n != tc.want {
			t.Errorf("%s: next hops %v, want %d", tc.name, routes[0].NextHops, tc.want)
		}
	}
}
