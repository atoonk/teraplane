package engine

// What the BGP speakers originate follows the RIB, not the configuration.
//
// `redistribute connected` and `redistribute static` say which routes may be
// announced (redistributeRoutes); the RIB says which of them this router has
// now. A connected network is announced while an interface that is up owns it
// (the connected slots the last sync of the links left, e.connSlots), and a
// static route while it wins its prefix (the RIB's active source there is
// static). Announcing the subnet of an interface whose link is down, or a
// route whose next hop is behind it, draws traffic this router drops.
//
// That matters most for a floating static route. One whose next-hops have more
// than one distance floats from group to group (the RIB uses its first group
// with a next hop on a connected subnet, at that group's distance,
// rib.StaticGroups), and one of a single distance above 1 stands behind any
// source below it (a default at 250 behind BGP): announced while another route
// is used, two routers announcing their stand-in defaults to each other would
// send each other the traffic. A discard route is announced while the discard
// is installed, which is always unless another source takes the prefix.
//
// What the RIB has changes with more than the configuration: a link, a BGP
// push, a lease, BFD, VRRP. Each such change calls requestOriginCheck. The
// check runs on its own goroutine once it gets e.mu, compares what each
// speaker would be handed now with what it was last handed, and originates
// again where they differ (originCheckLocked).
//
// Because it waits for e.mu, the check never sees a change half made: a BGP
// push writes its eBGP and iBGP halves under one hold of the lock
// (bgpOnBest), and a commit holds it from its first step to its last. So the
// check runs after the commit, with the configuration that stood and the
// export policies that commit installed; a failed commit has been undone by
// then. Nothing outside a commit's BGP reconcile originates while holding the
// lock for that reason: a sync inside a commit runs before the commit
// installs its policies.

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// staticActiveLocked says whether table's static route at pfx is the RIB's
// winner there: installed, through a next hop that resolves now (or a
// discard). Caller holds e.mu.
func (e *Engine) staticActiveLocked(table string, pfx netip.Prefix) bool {
	src, ok := e.rib.ActiveSource(tableKey(table), pfx)
	return ok && src == rib.SourceStatic
}

// connKey names a connected network: its table and prefix.
type connKey struct {
	table string
	pfx   netip.Prefix
}

// ownedOf is the connected networks of slots that have an owner now: an
// interface that routing may use. Built once per sync of the links
// (feedConnectedLocked), not once per origin check.
func ownedOf(slots []rib.ConnectedSlot) map[connKey]bool {
	owned := make(map[connKey]bool, len(slots))
	for _, s := range slots {
		if s.Active {
			owned[connKey{s.Table, s.Prefix}] = true
		}
	}
	return owned
}

// connectedOwnedLocked says whether a connected network of a table has an
// owner now, as the last sync of the links left the slots (e.connOwned). Not
// the RIB's active source at the prefix: a /32 or /128 subnet shares its
// prefix with the local host route, which stays when the link goes. Caller
// holds e.mu.
func (e *Engine) connectedOwnedLocked(table string, pfx netip.Prefix) bool {
	return e.connOwned[connKey{tableKey(table), pfx.Masked()}]
}

// comparePrefix orders prefixes by address, then length.
func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// originRoutesLocked is what table's speaker originates as eff and the RIB
// have it now, in prefix order. Caller holds e.mu.
func (e *Engine) originRoutesLocked(eff *config.Config, table string, listenNets []netip.Prefix) []bgp.Route {
	routes := redistributeRoutes(eff, table, listenNets, e.vrrpSubnets(eff, table), e.bfdUsable,
		e.staticActiveLocked, e.connectedOwnedLocked)
	slices.SortFunc(routes, compareOrigin)
	return routes
}

// compareOrigin is the order originated routes are kept in: prefix, then
// next hop.
func compareOrigin(a, b bgp.Route) int {
	if c := comparePrefix(a.Prefix, b.Prefix); c != 0 {
		return c
	}
	return a.NextHop.Compare(b.NextHop)
}

// originateLocked hands table's speaker the routes it originates, as eff and
// the RIB have them now (setOriginatedLocked). Caller holds e.mu.
func (e *Engine) originateLocked(eff *config.Config, table string, m *bgp.Manager, listenNets []netip.Prefix) error {
	return e.setOriginatedLocked(table, m, e.originRoutesLocked(eff, table, listenNets))
}

// heldLocked is what table's speaker holds as originated, in compareOrigin
// order: what it reports (bgp.Manager.Originated), which after an
// origination it took in part is not the engine's record; the record for a
// speaker that reports nothing (tests). Caller holds e.mu.
func (e *Engine) heldLocked(table string, m *bgp.Manager) []bgp.Route {
	held, ok := m.Originated()
	if !ok {
		return e.originated[tableKey(table)]
	}
	slices.SortFunc(held, compareOrigin)
	return held
}

// originKeep is the routes of held that are among want (both in
// compareOrigin order), in one pass, and whether any of held is not.
func originKeep(held, want []bgp.Route) (keep []bgp.Route, dropped bool) {
	keep = make([]bgp.Route, 0, len(held))
	j := 0
	for _, r := range held {
		for j < len(want) && compareOrigin(want[j], r) < 0 {
			j++
		}
		if j < len(want) && compareOrigin(want[j], r) == 0 {
			keep = append(keep, r)
		} else {
			dropped = true
		}
	}
	return keep, dropped
}

// setOriginatedLocked hands table's speaker routes and records them: every
// origination goes through here, so originCheckLocked compares with what the
// speaker took. One the speaker refused, in part or whole, leaves the record
// as it was and marks the table stale (e.originStale): the check originates
// there again whatever it compares, and a retry is set (originRetryLocked),
// since no change of the RIB may come to ring it. The error is the
// speaker's. Caller holds e.mu.
func (e *Engine) setOriginatedLocked(table string, m *bgp.Manager, routes []bgp.Route) error {
	var err error
	if e.originateHook != nil {
		err = e.originateHook(table, routes) // tests: what the speaker would be handed
	} else {
		err = m.SetOriginated(routes)
	}
	if e.originated == nil {
		e.originated = map[string][]bgp.Route{}
		e.originStale = map[string]bool{}
	}
	t := tableKey(table)
	if err != nil {
		e.originStale[t] = true
		e.originStaleAny.Store(true)
		if e.originTried == nil {
			e.originTried = map[string][]bgp.Route{}
		}
		e.originTried[t] = routes
		e.originRetryLocked(t, err)
		return err
	}
	delete(e.originTried, t)
	e.logOriginChangeLocked(t, e.originated[t], routes)
	e.originated[t] = routes
	e.originFreshLocked(t)
	return nil
}

// originFreshLocked clears table's stale mark (the speaker took its routes,
// or is gone); with no table stale left, the retry is stopped and the backoff
// starts again from originRetryMin. Caller holds e.mu.
func (e *Engine) originFreshLocked(table string) {
	delete(e.originStale, table)
	if len(e.originStale) > 0 {
		return
	}
	e.originStaleAny.Store(false)
	if e.originRetry != nil {
		e.originRetry.Stop()
		e.originRetry = nil
	}
	e.originBackoff = 0
}

// originRetryLocked sets the one retry of the stale tables, unless it is
// set already: after originRetryMin, doubling with each refusal that follows
// up to originRetryMax. The refusal is logged once per step, when the retry
// is set, not once per attempt: the checks rung meanwhile by other changes
// try too. Caller holds e.mu.
func (e *Engine) originRetryLocked(table string, err error) {
	if e.originRetry != nil {
		return
	}
	e.originBackoff = min(max(2*e.originBackoff, originRetryMin), originRetryMax)
	log := e.bgpLog
	if log == nil {
		log = slog.Default()
	}
	log.Warn("bgp: origination refused, retrying", "table", table, "retry-in", e.originBackoff, "err", err)
	// The callback clears only its own timer: one that fired while e.mu was
	// held may find another set in its place by then (set under e.mu, so
	// before the callback can read it).
	var tm *time.Timer
	tm = time.AfterFunc(e.originBackoff, func() {
		e.mu.Lock()
		if e.originRetry == tm {
			e.originRetry = nil
		}
		e.mu.Unlock()
		e.requestOriginCheck()
	})
	e.originRetry = tm
}

// withdrawObsoleteLocked withdraws from table's speaker every route it holds
// that is not among want, and originates nothing new. A commit calls it
// before the speaker's export policies change: a route that no longer
// qualifies, still in the speaker when an export that now permits it is
// installed, was announced to the peer by the soft reset and withdrawn only
// by the origination after it. The routes that newly qualify wait for that
// origination, under the new policies. What the speaker holds is what it
// reports, not the engine's record, and a table whose last origination was
// refused is handed the intersection even when nothing seems to drop. The
// error is the speaker's refusal; the origination is then stale and retried
// (setOriginatedLocked). Caller holds e.mu.
func (e *Engine) withdrawObsoleteLocked(table string, m *bgp.Manager, want []bgp.Route) error {
	keep, dropped := originKeep(e.heldLocked(table, m), want)
	if !dropped && !e.originStale[tableKey(table)] {
		return nil
	}
	return e.setOriginatedLocked(table, m, keep)
}

// originWatched says whether eff redistributes anything, so has anything
// originCheckLocked would compare.
func originWatched(eff *config.Config) bool {
	bg := eff.Routing.BGP
	return bg != nil && len(bg.Redistribute) > 0
}

// requestOriginCheck asks for a check of what the speakers originate, once: a
// check already waiting covers this change too. Free when nothing is
// redistributed and no speaker is stale: one that refused a withdrawal is
// retried after the last `redistribute` is gone too.
func (e *Engine) requestOriginCheck() {
	if !(e.originWatch.Load() || e.originStaleAny.Load()) || !e.originPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.originPending.Store(false)
		if a := e.active.Load(); a != nil {
			e.originCheckLocked(a.Effective)
		}
	}()
}

// originCheckLocked originates again in each table whose speaker was last
// handed other routes than eff and the RIB give now. eff is the configuration
// in force: a commit passes the one it applies, before it is published, and
// the undo of one that failed rings the bell again with the one restored.
// Only tables with a speaker; with nothing redistributed each compares an
// empty set (a restored configuration that redistributes nothing still
// withdraws what the failed one had originated). The lookups are exact, one
// per configured prefix, never a walk of the RIB. Caller holds e.mu.
func (e *Engine) originCheckLocked(eff *config.Config) {
	e.originWatch.Store(originWatched(eff))
	if len(e.bgpMgrs) == 0 {
		return
	}
	// Whether this pass is the due retry is decided once, before any table
	// is tried: a table refused again in this pass sets the next retry,
	// which must not make the tables after it wait for that one.
	due := e.originRetry == nil
	for t, inst := range bgpPlan(e.bgpEffLocked(eff)) {
		m := e.bgpMgrs[t]
		if m == nil {
			continue
		}
		want := e.originRoutesLocked(eff, t, inst.listenNets)
		if e.originStale[tableKey(t)] {
			// Refused before: tried again when the retry runs, or at once
			// when what is to be handed changed since, never sooner for the
			// same routes (the backoff holds).
			if !due && slices.EqualFunc(want, e.originTried[tableKey(t)], sameOrigin) {
				continue
			}
		} else if slices.EqualFunc(want, e.originated[tableKey(t)], sameOrigin) {
			continue
		}
		_ = e.setOriginatedLocked(t, m, want)
	}
}

// sameOrigin compares two originated routes by what the speaker is handed of
// them (bgp.Manager.SetOriginated): prefix and next-hop.
func sameOrigin(a, b bgp.Route) bool { return a.Prefix == b.Prefix && a.NextHop == b.NextHop }

// originRetryMin and originRetryMax bound the backoff of the retry of an
// origination a speaker refused (originRetryLocked).
var originRetryMin, originRetryMax = 2 * time.Second, 30 * time.Second

// originLogMax is the most prefixes the change log line lists of each kind;
// the rest are counted.
const originLogMax = 10

// logOriginChangeLocked logs, when it differs, what table's speaker is handed
// against what it was handed before (both in compareOrigin order): the
// prefixes withdrawn and announced, up to originLogMax of each. Caller holds
// e.mu.
func (e *Engine) logOriginChangeLocked(table string, was, now []bgp.Route) {
	var gone, came []bgp.Route
	i, j := 0, 0
	for i < len(was) || j < len(now) {
		switch {
		case j == len(now) || (i < len(was) && compareOrigin(was[i], now[j]) < 0):
			gone = append(gone, was[i])
			i++
		case i == len(was) || compareOrigin(was[i], now[j]) > 0:
			came = append(came, now[j])
			j++
		default:
			i++
			j++
		}
	}
	if len(gone) == 0 && len(came) == 0 {
		return
	}
	log := e.bgpLog
	if log == nil {
		log = slog.Default()
	}
	log.Info("bgp: originated routes changed", "table", table,
		"withdrawn", originList(gone), "announced", originList(came))
}

// originList is routes' prefixes as the log shows them: at most originLogMax,
// then how many more.
func originList(routes []bgp.Route) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, r := range routes {
		if i == originLogMax {
			fmt.Fprintf(&b, " (+%d more)", len(routes)-originLogMax)
			break
		}
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(r.Prefix.String())
	}
	b.WriteByte(']')
	return b.String()
}
