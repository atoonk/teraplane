package rib

import "net/netip"

// The scoped settle: a change of the base costs what depends on it.
//
// The base is what resolution starts from: the connected subnets, the local
// addresses, which connected prefixes are unavailable (SyncInterfaces) and the
// links of scoped link-local next hops. A change to any of them used to cost
// a full settle of every table, however little it reached: a customer port
// losing its carrier recomputed a million BGP routes that resolve through a
// transit port (6 s under the engine lock, for no FIB change).
//
// A changed base prefix P reaches the rest of its table in two ways only:
//
//   - P's own selection: a mirror candidate of P outranks every route to P,
//     and an unavailable P binds P's own candidates as well;
//   - resolve and onLinkAt: a next hop inside P whose longest-prefix walk
//     arrives at P, before or after the change. A next hop with a longer
//     connected or unavailable subnet stops there and never reaches P, except
//     for the candidate OF that subnet, which skips its own prefix and walks
//     on (leaf.go).
//
// Those prefixes are the seeds. Each seed Q whose installed route changes
// reaches, in turn, the prefixes with a next hop inside Q that nothing fixed
// stops before Q: the rule leaf.go uses to call a change a leaf, followed
// transitively. The closure, the region, is recomputed from empty as the full
// settle recomputes a table: a least fixpoint in passes, against the rest of
// the table, which by construction depends on nothing in the region and keeps
// what it has. A region prefix is scored against the installed routes of the
// rest exactly as the full settle scores it once those have converged.
//
// The region is a function of the candidates, the base and the next-hop index
// (with its users), never of what is installed: an installed route inside the
// region that stops a walk today may be gone once the region is recomputed.
// So it is a superset of what can change, and the cost of a link change is
// what resolves through, or into, the prefixes it changes. A transit port's
// subnet that a million routes resolve through still costs a million.

// base records that the base changed at pfx (conn: its connected candidate or
// its availability) for the next settle.
func (r *RIB) base(t *table, pfx netip.Prefix, conn bool) {
	if conn {
		r.connDirty = true // the full settle, if one is owed, refreshes the index
	}
	if r.dirty {
		return // a full settle is already owed; it covers everything
	}
	if t.based == nil {
		t.based = map[netip.Prefix]struct{}{}
	}
	t.based[pfx] = struct{}{}
	if conn {
		if t.connChanged == nil {
			t.connChanged = map[netip.Prefix]struct{}{}
		}
		t.connChanged[pfx] = struct{}{}
	}
	r.based = true
}

// region returns the prefixes of t whose selection the changes recorded since
// the last settle may alter, and brings the next-hop index's connected
// lengths up to date for the next hops inside the changed connected prefixes
// (the only ones whose length can have moved).
func (t *table) region() map[netip.Prefix]struct{} {
	region := make(map[netip.Prefix]struct{}, len(t.based)+len(t.touched))
	var work []netip.Prefix
	add := func(p netip.Prefix) {
		if _, ok := region[p]; !ok {
			region[p] = struct{}{}
			work = append(work, p)
		}
	}
	for p := range t.based {
		add(p)
	}
	for p := range t.touched {
		add(p)
	}
	for p := range t.connChanged {
		t.inside(p, func(a netip.Addr, ref *nhRef) {
			was := ref.conn
			ref.conn = t.connLen(a)
			// The walk reached p before the change or reaches it after:
			// every user of the address. Otherwise it stops at a longer
			// subnet both times, and only that subnet's own candidate
			// walks past it, down to p: dependants(p) adds it, as p is a
			// seed (a subnet the walk stopped at before and not after is
			// a changed prefix, and a seed, itself).
			if min(was, ref.conn) <= int16(p.Bits()) {
				for u := range ref.users {
					add(u.Prefix)
				}
			}
		})
	}
	for len(work) > 0 {
		q := work[len(work)-1]
		work = work[:len(work)-1]
		t.dependants(q, add)
	}
	return region
}

// inside calls fn for every next hop of the index inside p, in order, and
// stores back what fn changed in its entry.
func (t *table) inside(p netip.Prefix, fn func(a netip.Addr, ref *nhRef)) {
	if t.nhOrder == nil {
		return
	}
	t.nhOrder.AscendGreaterOrEqual(p.Addr(), func(a netip.Addr) bool {
		if !p.Contains(a) {
			return false
		}
		ref := t.nh[a]
		fn(a, &ref)
		t.nh[a] = ref
		return true
	})
}

// dependants calls add for every prefix whose selection can follow q's: the
// users of a next hop inside q that nothing fixed stops before q, and the
// candidate of a connected subnet inside q that walks past its own prefix.
func (t *table) dependants(q netip.Prefix, add func(netip.Prefix)) {
	bits := int16(q.Bits())
	t.inside(q, func(a netip.Addr, ref *nhRef) {
		if ref.conn < bits {
			for u := range ref.users {
				add(u.Prefix)
			}
			return
		}
		if c, err := a.Prefix(int(ref.conn)); err == nil && c != q && t.usedBy(c, a) {
			add(c)
		}
	})
}

// settleScoped settles the changes recorded since the last settle by
// recomputing each table's region alone.
func (r *RIB) settleScoped() []Op {
	var ops []Op
	n := 0
	for tname, t := range r.tables {
		if len(t.based) == 0 && len(t.touched) == 0 {
			continue
		}
		region := t.region()
		n += len(region)
		ops = r.settleRegion(tname, t, region, ops)
	}
	// Every connected change was recorded in a table's connChanged, and
	// region refreshed the next hops inside each.
	r.connDirty = false
	r.lastRegion = n
	r.stats.Fast++
	r.stats.Scoped++
	r.stats.FastPrefixes += uint64(n)
	r.settles++
	r.clearTouched()
	sortOps(ops)
	return ops
}

// settleRegion is settleFull for the prefixes of one table's region: from
// empty, in passes to a fixpoint, against the installed routes of the rest.
func (r *RIB) settleRegion(tname string, t *table, region map[netip.Prefix]struct{}, ops []Op) []Op {
	old := make(map[netip.Prefix]installed)
	for p := range region {
		if in, ok := t.installed[p]; ok {
			old[p] = in
			delete(t.installed, p)
		}
	}
	converged := false
	for pass := 0; pass < 16 && !converged; pass++ {
		changed := false
		for p := range region {
			best := r.score(tname, t, p, old[p].Source)
			if best == nil || best.mirror() {
				if _, has := t.installed[p]; has {
					delete(t.installed, p)
					changed = true
				}
				continue
			}
			want := installedFor(best)
			if cur, has := t.installed[p]; !has || !sameInstalled(cur, want) {
				t.installed[p] = want
				changed = true
			}
		}
		converged = !changed
	}
	if !converged {
		// The last pass changed something: score once more, so the
		// statuses reflect the final set. A pass that changed nothing
		// scored every prefix against it already.
		for p := range region {
			r.score(tname, t, p, old[p].Source)
		}
	}
	for p, o := range old {
		if _, has := t.installed[p]; !has {
			ops = append(ops, t.withdraw(tname, p, o.Source))
		}
	}
	for p := range region {
		n, has := t.installed[p]
		if !has {
			continue
		}
		if o, had := old[p]; !had || !sameInstalled(o, n) {
			ops = append(ops, n.op(tname, p))
		}
	}
	return ops
}
