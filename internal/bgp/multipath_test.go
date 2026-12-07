package bgp

import "testing"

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
		{"one has a MED", pathCompare{localPref: 100, asPathLen: 2, med: 10, hasMED: true}},
	} {
		if pathTies(best, tc.p) {
			t.Errorf("%s must not tie with the best path", tc.name)
		}
	}

	// Two paths that both carry the same MED do tie; different MEDs do not.
	a := pathCompare{localPref: 100, asPathLen: 2, med: 10, hasMED: true}
	b := pathCompare{localPref: 100, asPathLen: 2, med: 10, hasMED: true}
	c := pathCompare{localPref: 100, asPathLen: 2, med: 20, hasMED: true}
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
