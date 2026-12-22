package engine

import (
	"math/rand"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
)

// TestWithdrawObsoleteMatchesNaive checks the linear intersection against
// the plain one, with prefixes that carry several next hops, and that it
// stays linear: 40,000 routes once took four seconds under e.mu.
func TestWithdrawObsoleteMatchesNaive(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	route := func() bgp.Route {
		return bgp.Route{
			Prefix:  netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(rng.Intn(4)), 0}), 24),
			NextHop: netip.AddrFrom4([4]byte{10, 0, 0, byte(1 + rng.Intn(3))}),
		}
	}
	set := func(n int) []bgp.Route {
		var rs []bgp.Route
		for range n {
			rs = append(rs, route())
		}
		slices.SortFunc(rs, compareOrigin)
		return slices.CompactFunc(rs, sameOrigin)
	}
	e := &Engine{}
	var got []bgp.Route
	handed := false
	e.originateHook = func(_ string, rs []bgp.Route) error { got, handed = rs, true; return nil }
	for i := range 2000 {
		prior, want := set(rng.Intn(10)), set(rng.Intn(10))
		var keep []bgp.Route
		for _, r := range prior {
			if slices.ContainsFunc(want, func(w bgp.Route) bool { return sameOrigin(r, w) }) {
				keep = append(keep, r)
			}
		}
		e.originated = map[string][]bgp.Route{tableKey(""): prior}
		got, handed = nil, false
		e.withdrawObsoleteLocked("", nil, want)
		if len(keep) == len(prior) {
			if handed {
				t.Fatalf("case %d: nothing obsolete, yet handed %v", i, got)
			}
			continue
		}
		if !handed || !slices.EqualFunc(got, keep, sameOrigin) {
			t.Fatalf("case %d: prior %v want %v: handed %v (%v), want %v", i, prior, want, got, handed, keep)
		}
	}

	big := make([]bgp.Route, 40000)
	for i := range big {
		big[i] = bgp.Route{
			Prefix:  netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32),
			NextHop: netip.MustParseAddr("192.0.2.1"),
		}
	}
	e.originated = map[string][]bgp.Route{tableKey(""): big}
	start := time.Now()
	e.withdrawObsoleteLocked("", nil, big[1:])
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("40,000 routes took %v; the intersection is no longer linear", d)
	}
}
