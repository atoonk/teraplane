package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// staticCommitPerRoute commits n static routes in one commit, then deletes
// them in another, and returns the cost per route of each.
func staticCommitPerRoute(t *testing.T, n int) (load, del time.Duration) {
	t.Helper()
	e := isoEngine(t)
	defer e.Close()
	nh := netip.MustParseAddr("10.1.0.2")
	pfx := func(i int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{20 + byte(i>>16), byte(i >> 8), byte(i), 0}), 24)
	}
	commit := func(what string, fn func(c *config.Config)) time.Duration {
		t.Helper()
		if err := e.EditCandidate(func(c *config.Config) error { fn(c); return nil }); err != nil {
			t.Fatalf("%s: edit: %v", what, err)
		}
		t0 := time.Now()
		if _, err := e.Commit(CommitOpts{Comment: what}); err != nil {
			t.Fatalf("%s: commit: %v", what, err)
		}
		return time.Since(t0)
	}
	l := commit("load", func(c *config.Config) {
		for i := 0; i < n; i++ {
			c.Routing.Tables["main"].Routes[pfx(i)] = config.Route{NextHop: nh}
		}
	})
	if got := len(e.RIB().Candidates("main")); got < n {
		t.Fatalf("after load: %d candidates in the RIB, want at least %d", got, n)
	}
	d := commit("delete all", func(c *config.Config) {
		for i := 0; i < n; i++ {
			delete(c.Routing.Tables["main"].Routes, pfx(i))
		}
	})
	if got := len(e.RIB().Candidates("main")); got >= n {
		t.Fatalf("after delete: %d candidates still in the RIB", got)
	}
	return l / time.Duration(n), d / time.Duration(n)
}

// TestStaticRouteCommitScalesLinearly: a commit of 4000 static routes must cost
// about what eight commits of 500 do. It used to apply the routes one at a
// time, each a full RIB settle plus a walk of every discard and next-table
// route, so the cost per route grew with the number of routes: 0.5 ms a route
// at 500, 4.8 ms at 4000 (19 s for the commit), 20 ms at 16000 (5.5 minutes,
// with the engine lock held throughout). Linear code stays near 1x; that code
// measured 9x. The bound of 4x sits between, and a failing measurement is
// retried twice so one GC pause cannot fail it alone.
func TestStaticRouteCommitScalesLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("times a static-route commit at two sizes")
	}
	const small, large, bound = 500, 4000, 4.0
	ratio := func(sm, lg time.Duration) float64 {
		return float64(lg) / float64(max(int(sm), 1000)) // floor: 1 µs a route
	}
	var sl, sd, ll, ld time.Duration
	for try := 1; try <= 3; try++ {
		sl, sd = staticCommitPerRoute(t, small)
		ll, ld = staticCommitPerRoute(t, large)
		t.Logf("try %d, per route: commit %v at %d, %v at %d; delete %v at %d, %v at %d",
			try, sl, small, ll, large, sd, small, ld, large)
		if ratio(sl, ll) <= bound && ratio(sd, ld) <= bound {
			return
		}
	}
	for _, c := range []struct {
		op     string
		sm, lg time.Duration
	}{{"commit", sl, ll}, {"delete", sd, ld}} {
		if r := ratio(c.sm, c.lg); r > bound {
			t.Errorf("static-route %s cost per route grew %.1fx from %d to %d routes (%v -> %v): "+
				"it scales with the size of the commit, not linearly", c.op, r, small, large, c.sm, c.lg)
		}
	}
}
