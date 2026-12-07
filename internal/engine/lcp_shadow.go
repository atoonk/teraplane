package engine

// Several kernel routes for one prefix.
//
// Linux keys a route by table, prefix and metric, and uses the one with the
// lowest metric: a static route at metric 200 beside a daemon's at metric 20
// is the ordinary way to keep a backup path. The RIB cannot hold both as they
// are: it has one candidate per source and picks between sources by distance,
// so a hand-made backup route would beat the daemon's better one.
//
// So only the route the kernel uses is mirrored into the RIB, and the others
// are kept here, whole, as shadows. Before this, every route notification
// overwrote the import (the route added last won, whatever its metric), and
// the deletion of either route withdrew the prefix while the kernel still
// forwarded on the other.

import (
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/rib"
)

// better reports whether the kernel prefers route k to route o of the same
// prefix: the lower metric. Two kernel tables that map to one RIB table can
// hold the same metric; which the kernel uses is then a matter of its rules,
// and the lower table is taken so that the choice at least never changes.
func (k lcpKRoute) better(o lcpKRoute) bool {
	if k.metric != o.metric {
		return k.metric < o.metric
	}
	return k.table < o.table
}

// lcpClaim names an import: a pair and a prefix.
type lcpClaim struct {
	p   *lcpPair
	pfx netip.Prefix
}

// lcpSettle is one pass of lcpCommit over a burst of edits: it works out, in
// order, what each means for the imported sets and the shadows, and collects
// the RIB edits that result. It runs under e.mu and cntMu.
type lcpSettle struct {
	e   *Engine
	m   *lcpManager
	out []lcpPending
	// fresh indexes the routes this burst has itself put in out. A route that
	// is demoted is read back from the RIB, and the RIB does not have these
	// yet. Built on the first demotion: most bursts have none.
	fresh map[lcpClaim]int
}

func (s *lcpSettle) emit(x lcpPending) {
	s.out = append(s.out, x)
	if s.fresh != nil && !x.c.del {
		s.fresh[lcpClaim{x.p, x.c.route.Prefix}] = len(s.out) - 1
	}
}

// lcpWithdrawal is the RIB edit that removes what q mirrors under key cur.
func lcpWithdrawal(q *lcpPair, pfx netip.Prefix, cur lcpKRoute) lcpPending {
	return lcpPending{p: q, k: cur, c: ephChange{source: cur.source(), del: true, prefix: pfx}}
}

// holder finds the pair that mirrors pfx in p's table, and the kernel route it
// mirrors. p itself nearly always.
func (m *lcpManager) holder(p *lcpPair, pfx netip.Prefix) (*lcpPair, lcpKRoute, bool) {
	if cur, ok := p.routes[pfx]; ok {
		return p, cur, true
	}
	for _, q := range m.byVif {
		if q.table != p.table {
			continue
		}
		if cur, ok := q.routes[pfx]; ok {
			return q, cur, true
		}
	}
	return nil, lcpKRoute{}, false
}

// dropShadow forgets the shadow of kernel route k, if there is one.
func (m *lcpManager) dropShadow(pfx netip.Prefix, k lcpKRoute) bool {
	shs := m.shadow[pfx]
	for i, sh := range shs {
		if !sh.k.same(k) {
			continue
		}
		if len(shs) == 1 {
			delete(m.shadow, pfx)
		} else {
			m.shadow[pfx] = append(shs[:i:i], shs[i+1:]...)
		}
		return true
	}
	return false
}

// takeShadow removes and returns the shadow the kernel would use next for pfx
// in a RIB table.
func (m *lcpManager) takeShadow(table string, pfx netip.Prefix) (lcpPending, bool) {
	best := -1
	shs := m.shadow[pfx]
	for i, sh := range shs {
		if sh.p.table == table && (best < 0 || sh.k.better(shs[best].k)) {
			best = i
		}
	}
	if best < 0 {
		return lcpPending{}, false
	}
	sh := shs[best]
	m.dropShadow(pfx, sh.k)
	return sh, true
}

// end records that the kernel route q mirrored for pfx is over: the import is
// withdrawn by del, and the next route the kernel holds for the prefix, if it
// holds one, takes its place in the same batch.
func (s *lcpSettle) end(q *lcpPair, pfx netip.Prefix, del lcpPending) {
	delete(q.routes, pfx)
	del.p = q
	s.emit(del)
	if sh, ok := s.m.takeShadow(q.table, pfx); ok {
		sh.p.routes[pfx] = sh.k
		s.emit(sh)
	}
}

// demote turns what q mirrors for pfx into a shadow: the kernel now holds a
// route it prefers. The mirrored route is not on record anywhere but the RIB
// (keeping every import twice would cost a full table tens of megabytes for
// the handful of prefixes that ever need it), so it is read back from there.
func (s *lcpSettle) demote(q *lcpPair, pfx netip.Prefix, cur lcpKRoute) {
	if sh, ok := s.mirrored(q, pfx, cur); ok {
		s.m.shadow[pfx] = append(s.m.shadow[pfx], sh)
	} else {
		// Not where it should be. The kernel still has the route, so read it
		// from there: the re-read rebuilds every shadow.
		s.m.sweepWant = "a kernel route with a worse metric was not on record"
	}
	delete(q.routes, pfx)
	s.emit(lcpWithdrawal(q, pfx, cur))
}

func (s *lcpSettle) mirrored(q *lcpPair, pfx netip.Prefix, cur lcpKRoute) (lcpPending, bool) {
	if s.fresh == nil {
		s.fresh = map[lcpClaim]int{}
		for i, o := range s.out {
			if !o.c.del {
				s.fresh[lcpClaim{o.p, o.c.route.Prefix}] = i
			}
		}
	}
	if i, ok := s.fresh[lcpClaim{q, pfx}]; ok && s.out[i].k == cur {
		sh := s.out[i]
		sh.had, sh.replaced = false, false
		return sh, true
	}
	en, ok := s.e.rib.Candidate(q.table, pfx, cur.source())
	if !ok {
		return lcpPending{}, false
	}
	return lcpPending{p: q, k: cur, c: ephChange{source: cur.source(), route: lcpRouteOf(en)}}, true
}

// lcpRouteOf is the import that produced a RIB entry: ephEntry, backwards.
func lcpRouteOf(en rib.Entry) EphemeralRoute {
	if en.Kind == rib.KindDiscard {
		return EphemeralRoute{Prefix: en.Prefix, Metric: en.Metric, Discard: true}
	}
	r := EphemeralRoute{Prefix: en.Prefix, NextHop: en.NextHop, NextHopIf: en.NextHopIf, Metric: en.Metric,
		NextHops: slices.Clone(en.NextHops), Weights: slices.Clone(en.Weights)}
	if len(en.Labels) > 0 {
		r.Labels = slices.Clone(en.Labels[0])
	}
	return r
}

// edit settles one route edit.
func (s *lcpSettle) edit(x lcpPending) {
	m := s.m
	if x.gone {
		// Kernel route x.k was replaced by one linux-cp does not import.
		pfx := x.c.prefix
		m.dropShadow(pfx, x.k)
		for _, q := range m.byVif {
			if cur, ok := q.routes[pfx]; ok && cur.same(x.k) {
				s.end(q, pfx, lcpWithdrawal(q, pfx, cur))
			}
		}
		return
	}
	if x.c.del {
		pfx := x.c.prefix
		if m.dropShadow(pfx, x.k) {
			return // a route the kernel was not using
		}
		q, cur, ok := m.holder(x.p, pfx)
		switch {
		case !ok:
			s.emit(x) // nothing on record: pass the withdrawal on
		case cur.same(x.k):
			s.end(q, pfx, x)
		}
		// Otherwise the kernel deleted some other route of the prefix, and the
		// one that is mirrored is still there.
		return
	}
	pfx := x.c.route.Prefix
	// The same kernel route as it was before this update, if it was a shadow.
	m.dropShadow(pfx, x.k)
	// Find what the table mirrors for the prefix now: one route, on one pair.
	var hold *lcpPair
	var cur lcpKRoute
	clash := false
	for _, q := range m.byVif {
		c, ok := q.routes[pfx]
		if !ok {
			continue
		}
		if q.table != x.p.table {
			// The kernel route q mirrors was replaced by one in another table.
			if x.replaced && c.same(x.k) {
				s.end(q, pfx, lcpWithdrawal(q, pfx, c))
			}
			continue
		}
		clash = clash || hold != nil
		hold, cur = q, c
	}
	switch {
	case hold == nil:
	case clash:
		s.reset(x.p, pfx)
	case cur.same(x.k):
		// The kernel route that is mirrored, replaced or announced again. It
		// lands on the same RIB candidate and overwrites it, unless the
		// source changed. A daemon's route replaced by hand is that case:
		// left alone, the daemon's candidate would come back the moment the
		// hand-made route was deleted.
		if x.replaced && cur.static != x.k.static {
			s.emit(lcpWithdrawal(hold, pfx, cur))
		}
		// The RIB holds one candidate per (table, prefix, source): a route
		// arriving on this pair REPLACED the one the prefix had on another
		// pair in the same table. zebra moves a best path between interfaces
		// with NLM_F_REPLACE, which notifies the new route and no deletion of
		// the old -- so without this the old pair kept claiming the prefix,
		// and a resync, finding the kernel no longer had it THERE, withdrew
		// it: the one RIB candidate, the live route. Measured at the IX lab:
		// peer B's prefix, first installed via transit and then replaced by
		// the route server's path, blackholed on the first resync after a
		// transit flap.
		if hold != x.p {
			delete(hold.routes, pfx)
		}
	case x.k.better(cur):
		s.demote(hold, pfx, cur)
	default:
		// The kernel goes on using the route that is mirrored.
		x.had, x.replaced = false, false
		m.shadow[pfx] = append(m.shadow[pfx], x)
		return
	}
	_, x.had = x.p.routes[pfx]
	x.p.routes[pfx] = x.k
	s.emit(x)
}

// reset clears what p's table has on record for a prefix that two of its
// pairs both claim to mirror. A twin moved into a table where another twin
// had the prefix already leaves that behind (rehomeLCPRoutesLocked), and the
// one RIB candidate cannot say whose route it holds. The caller installs the
// route in hand; the re-read asked for here brings back the rest, in order.
func (s *lcpSettle) reset(p *lcpPair, pfx netip.Prefix) {
	m := s.m
	for _, q := range m.byVif {
		if q.table == p.table {
			delete(q.routes, pfx)
		}
	}
	if shs := slices.DeleteFunc(slices.Clone(m.shadow[pfx]), func(sh lcpPending) bool { return sh.p.table == p.table }); len(shs) == 0 {
		delete(m.shadow, pfx)
	} else {
		m.shadow[pfx] = shs
	}
	s.emit(lcpWithdrawal(p, pfx, lcpKRoute{}))
	s.emit(lcpWithdrawal(p, pfx, lcpKRoute{static: true}))
	m.sweepWant = "two twins of one table mirrored the same prefix"
}
