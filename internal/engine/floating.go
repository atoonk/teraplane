package engine

// Floating static routes and BGP redistribution.
//
// A static route whose next-hops have more than one distance floats: the RIB
// uses its first group with a next hop on a connected subnet, at that group's
// distance (rib.StaticGroups), and it may lose the prefix to a route of another
// source meanwhile (a backup at 30 to eBGP's 20). `redistribute static`
// announces such a route only while the RIB has it as the prefix's winner: a
// floating route exists to stand in for another, and announcing it while that
// other is used, or while it has no usable next hop, would announce a path
// this router does not use.
//
// Which floating routes win changes with the RIB, not with the configuration:
// a BGP push, a lease, BFD, a connected subnet. Every such change rings a bell
// (floatBell); one check at a time then compares the winners with those last
// announced and re-originates when they differ (floatCheckLocked). The check
// takes the engine lock itself, so it sees the end of whatever sequence of RIB
// changes was running (a BGP push's eBGP and iBGP halves, a lease's connected
// and default routes). Routes with one distance are announced from the
// configuration, as they always were.

import (
	"maps"
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// floatingRoute says whether rt is a floating static route: next-hops of more
// than one distance.
func floatingRoute(rt config.Route) bool {
	ds := rt.HopDistances()
	return ds != nil && slices.Min(ds) != slices.Max(ds)
}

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
	for tname, t := range eff.Routing.Tables {
		for pfx, rt := range t.Routes {
			if floatingRoute(rt) && e.floatingActiveLocked(tname, pfx) {
				if out == nil {
					out = map[string][]netip.Prefix{}
				}
				out[tname] = append(out[tname], pfx)
			}
		}
	}
	for _, ps := range out {
		slices.SortFunc(ps, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr())*256 + a.Bits() - b.Bits() })
	}
	return out
}

// floatWatched says whether eff has anything floatCheckLocked would announce.
func floatWatched(eff *config.Config) bool {
	bg := eff.Routing.BGP
	if bg == nil || !slices.Contains(bg.Redistribute, "static") {
		return false
	}
	for _, t := range eff.Routing.Tables {
		for _, rt := range t.Routes {
			if floatingRoute(rt) {
				return true
			}
		}
	}
	return false
}

// floatBell asks for a check of the floating winners, once: a check already
// waiting covers this change too. Free when nothing floats.
func (e *Engine) floatBell() {
	if !e.floatWatch.Load() || !e.floatPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.floatPending.Store(false)
		e.floatCheckLocked()
	}()
}

// floatCheckLocked re-originates the BGP routes when the floating static
// routes that win their prefix are not those announced last. Caller holds
// e.mu.
func (e *Engine) floatCheckLocked() {
	a := e.active.Load()
	if a == nil {
		return
	}
	eff := a.Effective
	e.floatWatch.Store(floatWatched(eff))
	now := e.floatWinnersLocked(eff)
	if maps.EqualFunc(now, e.floatOn, slices.Equal[[]netip.Prefix]) {
		return
	}
	e.floatOn = now
	e.vrrpReoriginateLocked(eff) // every table's speaker, from the RIB as it is now
}
