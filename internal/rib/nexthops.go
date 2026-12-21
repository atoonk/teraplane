package rib

import (
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/config"
)

// NextHopsIn is the distinct next hops that the candidates of table name
// inside pfx, in address order, at most max of them: the gateways a route
// may use on a subnet, whichever source has the route and whether it is
// installed or not. Every next hop of a candidate is in, the ECMP legs and
// the standby groups of a floating static too. It reads the next-hop index
// (leaf.go), so it costs the addresses inside pfx and not the routes: a
// thousand prefixes through one gateway are one address.
//
// A link-local IPv6 next hop is in no prefix's index: ScopedNextHops has it.
func (r *RIB) NextHopsIn(table string, pfx netip.Prefix, max int) []netip.Addr {
	t := r.tables[table]
	if t == nil || t.nhOrder == nil || max <= 0 || !pfx.IsValid() {
		return nil
	}
	pfx = pfx.Masked()
	var out []netip.Addr
	t.nhOrder.AscendGreaterOrEqual(pfx.Addr(), func(a netip.Addr) bool {
		if !pfx.Contains(a) || len(out) >= max {
			return false
		}
		out = append(out, a)
		return true
	})
	return out
}

// ScopedNextHops is the distinct link-local next hops that the candidates of
// table scope to lif (Entry.NextHopIf), at most max of them, in address
// order: the gateways on lif no subnet holds.
func (r *RIB) ScopedNextHops(table string, lif config.LogicalIf, max int) []netip.Addr {
	t := r.tables[table]
	if t == nil || max <= 0 {
		return nil
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for p := range t.scoped[lif] {
		for _, e := range t.cands[p] {
			if e.NextHopIf != lif {
				continue
			}
			for _, nh := range e.allNextHops() {
				a := nh.WithZone("")
				if resolvesByLPM(a) || !a.IsValid() || seen[a] {
					continue
				}
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	// In order, and the first max of that order, whatever order the map
	// gave the prefixes in.
	slices.SortFunc(out, netip.Addr.Compare)
	if len(out) > max {
		out = out[:max]
	}
	return out
}
