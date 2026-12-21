package rib

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/config"
)

// Links is one observation of the logical interfaces present in the runner,
// with or without an address.
//
// Nil and empty are different. A nil snapshot is the legacy mode, in which
// nothing follows the links: every interface is usable in every table. An
// empty one says the runner has no interface, so none is usable. An interface
// that is missing from a non-nil snapshot is absent, which is not the same as
// present and ineligible: only a present interface still owns its connected
// prefixes (and blocks them while it is ineligible).
type Links map[config.LogicalIf]Link

// Link is one interface of the snapshot.
type Link struct {
	// Table is the routing table the interface is bound to ("main" for the
	// default one, never empty). An interface is usable in that table alone:
	// a mirror or a scoped next hop that names it in another table finds it
	// unusable there, as if it were ineligible.
	Table string
	// Eligible says routing may use the interface (its link is up and has
	// been for the hold time).
	Eligible bool
	// LossRev is the stamp of the last loss of the interface's link
	// (runner.OperLink.LossRev). The RIB does not read it: it rides here to
	// the workers, which forget what they learned of their neighbors there
	// when it grows, whether or not the link is back by then.
	LossRev uint64
}

func (links Links) usable(table string, lif config.LogicalIf) bool {
	if links == nil {
		return true
	}
	link, ok := links[lif]
	return ok && link.Table == table && link.Eligible
}

// ConnectedSlot tells the address lifecycle which interface should own
// the connected FIB entry. No RIB op is emitted for a mirror-only change.
type ConnectedSlot struct {
	Table  string
	Prefix netip.Prefix
	Owner  config.LogicalIf
	Active bool
}

func compareOwner(a, b config.LogicalIf) int {
	if c := cmp.Compare(a.Device, b.Device); c != 0 {
		return c
	}
	return cmp.Compare(a.VLAN, b.VLAN)
}

// scopedChanged records, for the next settle, the prefixes of the candidates
// whose scoped link-local next hop names an interface the new snapshot makes
// usable or unusable. Usability is per table (a link moved to another table
// is unusable in the one it left), so each table asks about its own scopes.
func (r *RIB) scopedChanged(links Links) {
	for name, t := range r.tables {
		for lif, prefixes := range t.scoped {
			if r.links.usable(name, lif) != links.usable(name, lif) {
				for p := range prefixes {
					r.base(t, p, false)
				}
			}
		}
	}
}

// SyncInterfaces replaces ALL the mirrors and link scopes together. A
// connected prefix may have many owners but has only one SourceConnected
// slot. Keep the others outside the candidate set so an unavailable prefix
// can stop recursion without competing with a route to that destination.
// Local host routes survive carrier loss.
//
// A link reaches the selection in three ways, and only those cost a settle:
// the owner projected for a connected prefix changes (a mirror candidate is
// set or deleted below), a prefix becomes or stops being unavailable (the
// blocked set), or a scoped link-local next hop names the link. A change of
// any other link (a bridge or bond member, an unnumbered port nothing is
// scoped to) is recorded and settles nothing. The settle each of the three
// costs is what depends on the prefixes it changes (scoped.go).
func (r *RIB) SyncInterfaces(mirrors []Entry, links Links) ([]Op, []ConnectedSlot) {
	if (links == nil) != (r.links == nil) || !maps.Equal(r.links, links) {
		// Scoped link-local next hops have no connected prefix to mark.
		r.scopedChanged(links)
		r.links = maps.Clone(links)
	}
	// Every attachment of each connected prefix, usable or not, in owner
	// order. Rebuilt per sync and read only here.
	owners := map[string]map[netip.Prefix][]config.LogicalIf{}
	projected := make([]Entry, 0, len(mirrors))
	for _, m := range mirrors {
		switch m.Source {
		case SourceLocal:
			projected = append(projected, m)
		case SourceConnected:
			r.tbl(m.Table) // the loop below visits every table
			if owners[m.Table] == nil {
				owners[m.Table] = make(map[netip.Prefix][]config.LogicalIf)
			}
			p := m.Prefix.Masked()
			owners[m.Table][p] = append(owners[m.Table][p], m.If)
		}
	}
	var slots []ConnectedSlot
	var replay []Op
	for table, t := range r.tables {
		var blocked map[netip.Prefix]bool
		for p, lifs := range owners[table] {
			slices.SortFunc(lifs, compareOwner)
			slot := ConnectedSlot{Table: table, Prefix: p}
			for _, lif := range lifs {
				if links.usable(table, lif) {
					slot.Owner, slot.Active = lif, true
					projected = append(projected, Entry{Table: table, Prefix: p, If: lif, Source: SourceConnected})
					break
				}
			}
			if !slot.Active {
				if blocked == nil {
					blocked = make(map[netip.Prefix]bool)
				}
				blocked[p] = true
				// A new lease or virtual address may have overwritten
				// an ordinary route on the worker before we learned of
				// both the address and the loss. We never stopped
				// selecting that route. Reassert it once, with any
				// delta from this settle taking precedence.
				if old, ok := t.installed[p]; ok && !t.blocked[p] {
					replay = append(replay, old.op(table, p))
				}
			}
			slots = append(slots, slot)
		}
		// Unavailable -> absent (and the reverse) changes resolution
		// without adding or deleting a single mirror candidate, so nothing
		// else marks the prefix changed: a next hop inside it would keep,
		// or never get, its boundary.
		if !maps.Equal(blocked, t.blocked) {
			for p := range blocked {
				if !t.blocked[p] {
					r.base(t, p, true)
				}
			}
			for p := range t.blocked {
				if !blocked[p] {
					r.base(t, p, true)
				}
			}
			t.blocked = blocked
		}
	}
	return r.syncMirrors(projected, replay), slots
}
