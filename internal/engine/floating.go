package engine

// Floating static routes and BGP redistribution.
//
// A static route with a configured distance can lose its prefix to a route of
// another source: one whose next-hops have more than one distance floats from
// group to group (the RIB uses its first group with a next hop on a connected
// subnet, at that group's distance, rib.StaticGroups), and one of a single
// distance above 1 stands behind any source below it (a default at 250 behind
// BGP). `redistribute static` announces such a route only while the RIB has it
// as the prefix's winner: announcing it while another route is used, or while
// it has no usable next hop, announces a path this router does not use, and two
// routers announcing their stand-in defaults to each other would send each
// other the traffic. A static route at distance 1 everywhere is announced from
// the configuration, as it always was.
//
// Which floating routes win changes with the RIB, not with the configuration:
// a BGP push, a lease, BFD, a connected subnet. Every such change rings a bell
// (requestFloatCheck); one check at a time then compares the winners with those last
// announced and re-originates when they differ (floatCheckLocked). The check
// takes the engine lock itself, so it sees the end of whatever sequence of RIB
// changes was running (a BGP push's eBGP and iBGP halves, a lease's connected
// and default routes).

import (
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// floatingRoute says whether rt is a floating static route: next-hops of more
// than one distance, held as groups (floatingEntry).
func floatingRoute(rt config.Route) bool {
	ds := rt.HopDistances()
	return ds != nil && slices.Min(ds) != slices.Max(ds)
}

// announcedWhileWinning says whether `redistribute static` announces rt only
// while it wins its prefix: any route with a configured distance (not 1), so
// one that can lose to another source.
func announcedWhileWinning(rt config.Route) bool { return rt.HopDistances() != nil }

// floatingActiveLocked says whether table's floating static route at pfx is
// the RIB's winner there. Caller holds e.mu.
func (e *Engine) floatingActiveLocked(table string, pfx netip.Prefix) bool {
	src, ok := e.rib.ActiveSource(tableKey(table), pfx)
	return ok && src == rib.SourceStatic
}

// floatWinnersLocked is, per table, the floating static routes that win their
// prefix now; nil when the configuration announces none (no `redistribute
// static`, or no floating route). Caller holds e.mu.
func (e *Engine) floatWinnersLocked(eff *config.Config) map[string][]netip.Prefix {
	bg := eff.Routing.BGP
	if bg == nil || !slices.Contains(bg.Redistribute, "static") {
		return nil
	}
	var out map[string][]netip.Prefix
	for tname := range eff.Routing.Tables {
		if w := e.floatWinnersInLocked(eff, tname); w != nil {
			if out == nil {
				out = map[string][]netip.Prefix{}
			}
			out[tname] = w
		}
	}
	return out
}

// floatWinnersInLocked is one table's floating static routes that win their
// prefix now, sorted; nil for none. Caller holds e.mu.
func (e *Engine) floatWinnersInLocked(eff *config.Config, table string) []netip.Prefix {
	t := eff.Routing.Tables[tableKey(table)]
	if t == nil {
		return nil
	}
	var out []netip.Prefix
	for pfx, rt := range t.Routes {
		if announcedWhileWinning(rt) && e.floatingActiveLocked(table, pfx) {
			out = append(out, pfx)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// originateLocked hands table's speaker the routes it originates, as eff and
// the RIB have them now, and records the floating routes that were among
// them: every origination goes through here, so floatCheckLocked compares
// with what each speaker really has. Caller holds e.mu.
func (e *Engine) originateLocked(eff *config.Config, table string, m *bgp.Manager, listenNets []netip.Prefix) {
	routes := redistributeRoutes(eff, table, listenNets, e.vrrpSubnets(eff, table), e.bfdUsable, e.floatingActiveLocked)
	if e.originateHook != nil {
		e.originateHook(table, routes) // tests: what the speaker would be handed
	} else {
		m.SetOriginated(routes)
	}
	if e.floatAnnounced == nil {
		e.floatAnnounced = map[string][]netip.Prefix{}
	}
	e.floatAnnounced[tableKey(table)] = e.floatWinnersInLocked(eff, table)
}

// floatWatched says whether eff has anything floatCheckLocked would announce.
func floatWatched(eff *config.Config) bool {
	bg := eff.Routing.BGP
	if bg == nil || !slices.Contains(bg.Redistribute, "static") {
		return false
	}
	for _, t := range eff.Routing.Tables {
		for _, rt := range t.Routes {
			if announcedWhileWinning(rt) {
				return true
			}
		}
	}
	return false
}

// requestFloatCheck asks for a check of the floating winners, once: a check already
// waiting covers this change too. Free when nothing floats.
func (e *Engine) requestFloatCheck() {
	if !e.floatWatch.Load() || !e.floatPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.floatPending.Store(false)
		if a := e.active.Load(); a != nil {
			e.floatCheckLocked(a.Effective)
		}
	}()
}

// floatCheckLocked re-originates each table whose winning floating static
// routes are not those its speaker was last handed. eff is the configuration
// in force: a commit passes the one it applies, before it is published.
// Caller holds e.mu.
func (e *Engine) floatCheckLocked(eff *config.Config) {
	e.floatWatch.Store(floatWatched(eff))
	for t, inst := range bgpPlan(eff) {
		m := e.bgpMgrs[t]
		if m == nil {
			continue
		}
		if slices.Equal(e.floatWinnersInLocked(eff, t), e.floatAnnounced[tableKey(t)]) {
			continue
		}
		e.originateLocked(eff, t, m, inst.listenNets)
	}
}
