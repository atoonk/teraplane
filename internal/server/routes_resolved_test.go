package server

import (
	"testing"

	"github.com/atoonk/teraplane/api"
)

// TestRoutesConnectedReadsResolved: the routes list reports a connected subnet
// and the router's own address as resolved. Neither has a next hop to resolve,
// and both read `false` while the flag was the adjacency's rewrite alone, so
// every healthy interface looked broken in `show routes`. A route through a
// next hop nobody has answered for still reads false: that is the row the
// column exists for.
func TestRoutesConnectedReadsResolved(t *testing.T) {
	ts := tunnelServer(t)
	var routes []api.Route
	getResult(t, ts, "/v1/state/routes?table=main", &routes)
	want := map[string]struct {
		origin   string
		resolved bool
	}{
		"10.1.0.0/24":  {"connected", true},
		"10.1.0.1/32":  {"local", true},
		"10.9.0.0/16":  {"static", true},  // into the tunnel: a finished rewrite
		"10.44.0.0/16": {"static", false}, // via 10.1.0.7, which has no neighbor entry
	}
	seen := 0
	for _, r := range routes {
		w, ok := want[r.Prefix]
		if !ok {
			continue
		}
		seen++
		if r.Origin != w.origin || r.Resolved != w.resolved {
			t.Errorf("%s: origin %q resolved %v, want %q %v", r.Prefix, r.Origin, r.Resolved, w.origin, w.resolved)
		}
	}
	if seen != len(want) {
		t.Errorf("found %d of the %d routes this test names: %+v", seen, len(want), routes)
	}
}
