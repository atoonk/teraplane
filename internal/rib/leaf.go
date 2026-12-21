package rib

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/google/btree"

	"github.com/atoonk/teraplane/internal/config"
)

// The leaf fast path.
//
// settleFull recomputes every table from an empty installed set, so it costs
// the whole RIB however small the change: 5.4 s for one route at a million.
// Almost every change cannot alter any prefix but its own, and for those the
// full settle's answer is known without running it: every other prefix keeps
// what it has, and the changed prefix is scored once against the installed set.
//
// The rule that makes this exact. The only way one prefix's result reaches
// another's is resolve: a candidate of Q looks its next hop up, longest match
// first, and stops at the first connected subnet or installed route. So a
// changed prefix P can matter to Q only if that walk can arrive at P's
// installed entry. P is a LEAF when it cannot, in any state the full settle
// passes through, which is when every next hop inside P (of any candidate in
// the table) has a connected subnet covering it that is at least as long as P.
// The walk then always stops at that subnet, or above it, before it reaches P.
// Connected subnets are the fixed base of every settle (a change to one never
// takes this path, but the scoped settle of scoped.go), so this holds for the
// passes of the settle as well as for its result.
//
// One exception to the stop: resolve skips the candidate's own prefix. A
// non-mirror candidate OF the connected subnet whose next hop lies in that
// subnet (an IX LAN announced back by a member) walks straight past it and on
// down, so a next hop with such a user is not grounded and makes every other
// prefix containing it a non-leaf.
//
// The rule is deliberately stricter than "nothing resolves through P today". A
// next hop inside P that today resolves through a longer INSTALLED route is
// not grounded: that route may itself only be installed because of P (two
// routes can resolve through each other once a third has let the first one
// in), and rescoring P alone would then leave a pair of routes holding each
// other up that a settle from empty would never install. Those changes take
// the full settle, as do changes to source distances. Changes to connected and
// local entries and to links take the scoped settle (scoped.go).
//
// The state needed is a function of the candidates alone: per table, the
// distinct next-hop addresses with a use count and the length of the longest
// connected subnet covering each, ordered so the ones inside a prefix can be
// found without a scan.

// nhRef is the index entry of one distinct next-hop address in a table.
type nhRef struct {
	refs int32 // candidate next hops that name it
	conn int16 // length of the longest connected subnet covering it; -1 none
	// users: the candidates that name it. A change of what the address
	// resolves through reaches their prefixes and no other (scoped.go). A
	// pointer is a quarter of the size of a prefix as a key.
	users map[*Entry]struct{}
}

// resolvesByLPM reports whether resolveNextHop sends this next hop through the
// longest-prefix walk. Link-local IPv6 next hops never take it (they are
// on-link on their interface or unresolved), so no prefix can affect them.
func resolvesByLPM(nh netip.Addr) bool {
	return nh.IsValid() && !(nh.Is6() && nh.IsLinkLocalUnicast())
}

func lessAddr(a, b netip.Addr) bool { return a.Less(b) }

// connLen is the length of the longest prefix covering nh that has a connected
// candidate or an unavailable connected boundary, or -1. Either stops
// recursive resolution at or before this length.
func (t *table) connLen(nh netip.Addr) int16 {
	for l := nh.BitLen(); l >= 0; l-- {
		pfx, err := nh.Prefix(l)
		if err != nil {
			continue
		}
		if len(t.blocked) != 0 && t.blocked[pfx] || t.cands[pfx].get(SourceConnected) != nil {
			return int16(l)
		}
	}
	return -1
}

// refEntry and unrefEntry keep the next-hop index, and the prefixes with a
// scoped next hop per interface (table.scoped), in step with the candidates.
// Every path that stores or removes a candidate goes through one of them.
func (t *table) refEntry(e *Entry) {
	if e.mirror() {
		return
	}
	if e.NextHopIf.Device != "" {
		if t.scoped == nil {
			t.scoped = map[config.LogicalIf]map[netip.Prefix]int32{}
		}
		if t.scoped[e.NextHopIf] == nil {
			t.scoped[e.NextHopIf] = map[netip.Prefix]int32{}
		}
		t.scoped[e.NextHopIf][e.Prefix]++
	}
	for _, nh := range e.allNextHops() {
		if !resolvesByLPM(nh) {
			continue
		}
		a := nh.WithZone("") // resolve is zone-blind (Addr.Prefix drops it)
		ref, ok := t.nh[a]
		if !ok {
			if t.nh == nil {
				t.nh = map[netip.Addr]nhRef{}
				t.nhOrder = btree.NewG[netip.Addr](32, lessAddr)
			}
			ref.conn = t.connLen(a)
			ref.users = map[*Entry]struct{}{}
			t.nhOrder.ReplaceOrInsert(a)
		}
		ref.refs++
		ref.users[e] = struct{}{}
		t.nh[a] = ref
	}
}

func (t *table) unrefEntry(e *Entry) {
	if e.mirror() {
		return
	}
	if lif := e.NextHopIf; lif.Device != "" {
		if t.scoped[lif][e.Prefix]--; t.scoped[lif][e.Prefix] <= 0 {
			delete(t.scoped[lif], e.Prefix)
			if len(t.scoped[lif]) == 0 {
				delete(t.scoped, lif)
			}
		}
	}
	for _, nh := range e.allNextHops() {
		if !resolvesByLPM(nh) {
			continue
		}
		a := nh.WithZone("")
		ref, ok := t.nh[a]
		if !ok {
			continue // unreachable while the index is in step; checked by tests
		}
		if ref.refs--; ref.refs <= 0 {
			delete(t.nh, a)
			t.nhOrder.Delete(a)
			continue
		}
		delete(ref.users, e)
		t.nh[a] = ref
	}
}

// refreshConn recomputes every next hop's covering connected subnet. Called by
// the full settle after a connected candidate changed; nothing else moves it.
func (t *table) refreshConn() {
	for a, ref := range t.nh {
		if c := t.connLen(a); c != ref.conn {
			ref.conn = c
			t.nh[a] = ref
		}
	}
}

// usedBy reports whether a non-mirror candidate of pfx names nh as a next hop.
func (t *table) usedBy(pfx netip.Prefix, nh netip.Addr) bool {
	users := t.nh[nh].users
	for _, e := range t.cands[pfx] {
		if _, ok := users[e]; ok {
			return true
		}
	}
	return false
}

// leaf reports whether a change to pfx's candidates can alter no prefix but
// pfx (see the top of this file). When it is not a leaf, the next hop that
// says so is returned for the operator.
func (t *table) leaf(pfx netip.Prefix) (bool, netip.Addr) {
	if t.nhOrder == nil || t.nhOrder.Len() == 0 {
		return true, netip.Addr{}
	}
	ok, why := true, netip.Addr{}
	bits := pfx.Bits()
	// pfx is masked, so its address is the lowest it contains, and the
	// addresses it contains are one run of the order.
	t.nhOrder.AscendGreaterOrEqual(pfx.Addr(), func(a netip.Addr) bool {
		if !pfx.Contains(a) {
			return false
		}
		conn := int(t.nh[a].conn)
		if conn < bits {
			ok, why = false, a // nothing fixed stops the walk before pfx
			return false
		}
		if c, err := a.Prefix(conn); err == nil && c != pfx && t.usedBy(c, a) {
			ok, why = false, a // a candidate of the subnet itself walks past it
			return false
		}
		return true
	})
	return ok, why
}

// touch records that a non-mirror candidate of pfx changed.
func (r *RIB) touch(t *table, pfx netip.Prefix) {
	if r.dirty {
		return // a full settle is already owed; it covers everything
	}
	if t.touched == nil {
		t.touched = map[netip.Prefix]struct{}{}
	}
	if _, dup := t.touched[pfx]; !dup {
		t.touched[pfx] = struct{}{}
		r.ntouched++
	}
}

func (r *RIB) clearTouched() {
	if r.ntouched == 0 && !r.based {
		return
	}
	for _, t := range r.tables {
		t.touched, t.based, t.connChanged = nil, nil, nil
	}
	r.ntouched, r.based = 0, false
}

// settleIncremental settles what changed without recomputing every table: the
// prefixes that depend on a changed base (scoped.go), or the changed prefixes
// alone when each is a leaf. It returns false, having changed nothing, when it
// cannot, and the caller settles in full.
func (r *RIB) settleIncremental() ([]Op, bool) {
	if r.based {
		return r.settleScoped(), true
	}
	return r.settleLeaves()
}

// settleLeaves is the fast path: when every changed prefix is a leaf, score
// each once against the installed set and report the delta. It changes nothing
// and returns false when any of them is not, and the caller settles in full.
func (r *RIB) settleLeaves() ([]Op, bool) {
	for tname, t := range r.tables {
		for pfx := range t.touched {
			if ok, why := t.leaf(pfx); !ok {
				r.stats.LastFullCause = fmt.Sprintf("%s in table %s covers next hop %s", pfx, tname, why)
				return nil, false
			}
		}
	}
	var ops []Op
	for tname, t := range r.tables {
		for pfx := range t.touched {
			old, had := t.installed[pfx]
			best := r.score(tname, t, pfx, old.Source)
			if best == nil || best.mirror() {
				if had {
					delete(t.installed, pfx)
					ops = append(ops, t.withdraw(tname, pfx, old.Source))
				}
				continue
			}
			want := installedFor(best)
			if !had || !sameInstalled(old, want) {
				t.installed[pfx] = want
				ops = append(ops, want.op(tname, pfx))
			}
		}
	}
	r.stats.Fast++
	r.stats.FastPrefixes += uint64(r.ntouched)
	r.settles++
	r.clearTouched()
	sortOps(ops)
	return ops, true
}

// Stats counts what the settles cost. Full settles are the ones that take the
// engine lock for the size of the table; the counters say how often a real
// router pays that, and for what.
type Stats struct {
	Fast         uint64 // settles answered incrementally: the leaf fast path, or a scoped settle
	FastPrefixes uint64 // prefixes those rescored
	Scoped       uint64 // ... of them, settles of what depends on a changed connected, local or link entry
	Full         uint64 // settles that recomputed every table
	FullBase     uint64 // ... because a source distance changed
	FullResolver uint64 // ... because a changed prefix covers a next hop

	FullTime      time.Duration // total spent in full settles
	LastFull      time.Duration
	MaxFull       time.Duration
	LastFullCause string // the last full settle's reason, for show rib

	NextHops int // distinct next hops tracked across all tables

	VerifyOK       uint64 // debug (SetVerify): fast settles a full settle agreed with
	VerifyMismatch uint64 // ... and ones it did not
}

// Stats returns the settle counters.
func (r *RIB) Stats() Stats {
	s := r.stats
	for _, t := range r.tables {
		s.NextHops += len(t.nh)
	}
	return s
}

// SetVerify turns on the debug cross-check: every settle the fast path answers
// is also computed by the full settle, from the same starting state, and the
// two are compared (FIB delta, installed set, every candidate's status and
// resolved paths). report is called once per checked settle with the number of
// prefixes it rescored and, when they differ, a description; the full settle's
// answer is the one that stands. It costs a full settle and a copy of the
// table per change: for test rigs, never production.
func (r *RIB) SetVerify(report func(prefixes int, mismatch string)) { r.verify = report }

// settleVerified is settle under SetVerify.
func (r *RIB) settleVerified(prior []Op) []Op {
	pre := map[string]map[netip.Prefix]installed{}
	for tname, t := range r.tables {
		m := make(map[netip.Prefix]installed, len(t.installed))
		for p, v := range t.installed {
			m[p] = v
		}
		pre[tname] = m
	}
	n, scoped := r.ntouched, r.based
	fastOps, ok := r.settleIncremental()
	if !ok {
		return r.settleFull(prior, causeResolver)
	}
	if scoped {
		n = r.lastRegion
	}
	fastInst := map[string]map[netip.Prefix]installed{}
	fastCands := map[string][]Entry{}
	for tname, t := range r.tables {
		m := make(map[netip.Prefix]installed, len(t.installed))
		for p, v := range t.installed {
			m[p] = v
		}
		fastInst[tname] = m
		fastCands[tname] = r.Candidates(tname)
	}
	// Put back what the FIB held before the change and let the full settle
	// compute the same step. Its statistics are not the router's.
	for tname, t := range r.tables {
		t.installed = pre[tname]
	}
	saved := r.stats
	r.dirty = true
	fullOps := r.settleFull(nil, causeVerify)
	r.settles--
	saved.VerifyOK, saved.VerifyMismatch = r.stats.VerifyOK, r.stats.VerifyMismatch
	r.stats = saved

	mismatch := diffOps(fastOps, fullOps)
	for tname, t := range r.tables {
		if mismatch != "" {
			break
		}
		if d := diffInstalled(fastInst[tname], t.installed); d != "" {
			mismatch = "table " + tname + " installed: " + d
			break
		}
		mismatch = diffCandidates(fastCands[tname], r.Candidates(tname))
	}
	if mismatch == "" {
		r.stats.VerifyOK++
	} else {
		r.stats.VerifyMismatch++
	}
	r.verify(n, mismatch)
	return dedupeOps(append(prior, fullOps...))
}

// diffOps, diffInstalled and diffCandidates describe the first difference
// between two results, or return "" when there is none. Both op lists are
// sorted (sortOps), so they compare index by index.
func diffOps(a, b []Op) string {
	if len(a) != len(b) {
		return fmt.Sprintf("ops: fast path %v, full settle %v", a, b)
	}
	for i := range a {
		x, y := a[i], b[i]
		same := x.Add == y.Add && x.Table == y.Table && x.Prefix == y.Prefix &&
			x.Source == y.Source && x.Kind == y.Kind && x.NextTable == y.NextTable && x.Tunnel == y.Tunnel && x.Yield == y.Yield &&
			x.NextHop == y.NextHop && x.If == y.If && len(x.Paths) == len(y.Paths)
		for j := 0; same && j < len(x.Paths); j++ {
			same = samePath(x.Paths[j], y.Paths[j])
		}
		if !same {
			return fmt.Sprintf("op %d: fast path %+v, full settle %+v", i, x, y)
		}
	}
	return ""
}

func diffInstalled(a, b map[netip.Prefix]installed) string {
	if len(a) != len(b) {
		return fmt.Sprintf("fast path holds %d routes, full settle %d", len(a), len(b))
	}
	for p, x := range a {
		y, ok := b[p]
		if !ok || !sameInstalled(x, y) || x.NextHop != y.NextHop || x.If != y.If {
			return fmt.Sprintf("%s: fast path %+v, full settle %+v (present %v)", p, x, y, ok)
		}
	}
	return ""
}

func diffCandidates(a, b []Entry) string {
	if len(a) != len(b) {
		return fmt.Sprintf("fast path has %d candidates, full settle %d", len(a), len(b))
	}
	for i := range a {
		x, y := a[i], b[i]
		same := x.Table == y.Table && x.Prefix == y.Prefix && x.Source == y.Source &&
			x.Status == y.Status && x.ShadowedBy == y.ShadowedBy && x.Reason == y.Reason &&
			x.If == y.If && x.Immediate == y.Immediate && x.ViaPrefix == y.ViaPrefix &&
			x.Drop == y.Drop && len(x.Paths) == len(y.Paths)
		for j := 0; same && j < len(x.Paths); j++ {
			same = samePath(x.Paths[j], y.Paths[j])
		}
		if !same {
			return fmt.Sprintf("candidate %s %s %s: fast path %s %q via %s paths %v drop %v, full settle %s %q via %s paths %v drop %v",
				x.Table, x.Prefix, x.Source, x.Status, x.Reason, x.ViaPrefix, x.Paths, x.Drop,
				y.Status, y.Reason, y.ViaPrefix, y.Paths, y.Drop)
		}
	}
	return ""
}
