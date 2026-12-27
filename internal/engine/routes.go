package engine

// The engine↔RIB seam (docs/DESIGN-RIB.md). Static routes and
// connected/local mirrors derive from the effective config; the RIB
// selects; only FIB deltas reach the workers, batched.

import (
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// mirrorsOf derives the connected+local mirror entries from an effective
// config — one connected entry per interface address prefix, one local
// host route per address.
func mirrorsOf(c *config.Config) []rib.Entry {
	var out []rib.Entry
	addLogical := func(lif config.LogicalIf, table string, addrs []netip.Prefix) {
		if table == "" {
			table = "main"
		}
		for _, a := range addrs {
			if a.Addr().Is6() && a.Addr().IsLinkLocalUnicast() {
				// 169.254.0.0/16 is not meant here: a subnet of it on an
				// interface is a connected route like any other (the inside
				// of a cloud VPN tunnel is one), and next hops resolve in it.
				//
				// Link-local belongs to a link, not to a routing table. A
				// connected fe80::/64 here is a prefix every interface would
				// claim: it made a static route with a link-local next hop
				// resolve through an arbitrary one of them (and move when
				// another was configured), and `redistribute connected`
				// advertised it to peers. The address itself is programmed by
				// the interface lifecycle as a local /128, which is where a
				// link-scoped address belongs.
				continue
			}
			out = append(out,
				rib.Entry{Table: table, Prefix: a.Masked(), Source: rib.SourceConnected, If: lif},
				rib.Entry{Table: table, Prefix: netip.PrefixFrom(a.Addr(), a.Addr().BitLen()),
					Source: rib.SourceLocal, If: lif})
		}
	}
	for name, ifc := range c.Interfaces {
		if ifc.Bridge == "" {
			addLogical(config.LogicalIf{Device: name}, ifc.Table, ifc.Addrs)
		}
		for vid, sub := range ifc.VLANs {
			if sub.Bridge == "" {
				addLogical(config.LogicalIf{Device: name, VLAN: vid}, sub.Table, sub.Addrs)
			}
		}
	}
	return out
}

// mirrorsLocked is the whole mirror set for an effective config: what the
// config's interface addresses give (mirrorsOf) and a local entry for each
// address a tailnet assigned to a tailscale interface.
//
// Those addresses are learned at run time and programmed by the runner
// (SetTailscaleAddrs), as a configured address is programmed by the interface
// lifecycle. Without an entry here the RIB did not know the slot was taken: a
// host route for the router's own tailnet address from any other source was
// installed over the local route, and its withdrawal left the address with no
// route at all until the node reported its addresses again. With the entry the
// address outranks every route, as a configured address does, and a route the
// RIB had already installed there is withdrawn with a yield.
//
// Local only, no connected entry: a tailnet address is a host address, and
// its peers are reached by the routes of the `tailscale` source. Caller holds
// e.mu.
func (e *Engine) mirrorsLocked(eff *config.Config) []rib.Entry {
	out := append(mirrorsOf(eff), e.tsMirrors(eff)...)
	// And one for each virtual address this router holds as the Active Router
	// of a VRRP virtual router (vrrp.go): run-time state of the same kind.
	// And the leased addresses of DHCP clients (dhcp.go).
	out = append(out, e.vrrpMirrors(eff)...)
	out = append(out, e.dhcpMirrors(eff)...)
	// Only the interfaces the dataplane has. A next hop resolved onto one it
	// does not have cannot be programmed: during a commit, a subinterface the
	// commit has yet to create; at any time, an irb unit no bridge domain
	// names. Resolving onto it took a route out of the FIB that had a usable
	// path (and, before that, left it on an adjacency the commit then freed).
	// A commit syncs once its interfaces exist and again after its last step
	// (applyAll, commitLocked). So every caller (DHCP, VRRP, tailscale, the
	// BFD candidates, boot and port restart) sees only present interfaces.
	run := e.run.Load()
	if run == nil {
		return out
	}
	present := out[:0]
	for _, m := range out {
		if run.IfPresent(m.If) {
			present = append(present, m)
		}
	}
	return present
}

// tsMirrors is the local entries of the addresses the tailnets assigned to
// the tailscale interfaces of eff. Caller holds e.mu.
func (e *Engine) tsMirrors(eff *config.Config) (out []rib.Entry) {
	for name, addrs := range e.tsAddrs {
		ifc := eff.Interfaces[name]
		if ifc == nil || ifc.Tailscale == nil || ifc.Inactive {
			continue
		}
		table := ifc.Table
		if table == "" {
			table = "main"
		}
		for _, a := range addrs {
			out = append(out, rib.Entry{Table: table,
				Prefix: netip.PrefixFrom(a.Addr(), a.Addr().BitLen()),
				Source: rib.SourceLocal, If: config.LogicalIf{Device: name}})
		}
	}
	return out
}

// floatingRoute says whether rt is a floating static route: next-hops of more
// than one distance, held as groups (floatingEntry).
func floatingRoute(rt config.Route) bool {
	ds := rt.HopDistances()
	return ds != nil && slices.Min(ds) != slices.Max(ds)
}

// staticsOf derives the static-source candidate set from an effective
// config. usable says which next-hops of a route with bfd may be used
// (Engine.bfdUsable); a route without bfd is not asked about.
func staticsOf(c *config.Config, usable func(table string, nh netip.Addr) bool) []rib.Entry {
	var out []rib.Entry
	for tname, t := range c.Routing.Tables {
		for pfx, rt := range t.Routes {
			if e, ok := staticEntry(tname, pfx, rt, usable); ok {
				out = append(out, e)
			}
		}
	}
	return out
}

// Leave carrier selection to the RIB, per path, for both staticEntry
// and floatingEntry. Unlike BFD it depends on the longest resolver, and
// the exact same candidate must recover without another config edit.
//
// staticEntry is a configured route as the RIB holds it. Every configured
// route is held: a next-hop route, and a discard, a next-table leak and a
// route into a tunnel interface each as its own kind. Boot and live commit
// both build their statics here. They used to have a copy each, and the copies
// disagreed: the live one put a tunnel route into the RIB as a next-hop static
// with no next hop, and the boot one left it out.
//
// A route with bfd keeps only its usable next-hops, their weights and labels
// with them; with none it is not held (false), so the prefix falls through to
// a covering route. A route whose next-hops have more than one distance is a
// floating route (floatingEntry); one with a single distance other than 1
// takes that distance.
func staticEntry(table string, pfx netip.Prefix, rt config.Route, usable func(table string, nh netip.Addr) bool) (rib.Entry, bool) {
	if floatingRoute(rt) {
		return floatingEntry(table, pfx, rt, rt.HopDistances(), usable)
	}
	if rt.BFD != nil {
		var ok bool
		if rt, ok = bfdFilter(table, rt, usable); !ok {
			return rib.Entry{}, false
		}
	}
	switch {
	case rt.Tunnel != "":
		return rib.Entry{Table: table, Prefix: pfx, Kind: rib.KindTunnel,
			Tunnel: rt.Tunnel, Source: rib.SourceStatic}, true
	case rt.NextTable != "":
		return rib.Entry{Table: table, Prefix: pfx, Kind: rib.KindNextTable,
			NextTable: rt.NextTable, Source: rib.SourceStatic}, true
	case rt.Discard:
		return rib.Entry{Table: table, Prefix: pfx, Kind: rib.KindDiscard,
			Source: rib.SourceStatic}, true
	}
	var distance uint8 // 0: the static source's
	if ds := rt.HopDistances(); ds != nil {
		distance = uint8(ds[0]) // one distance for every next hop (validated 1..255)
	}
	return rib.Entry{Table: table, Prefix: pfx,
		NextHop: rt.NextHop, NextHops: rt.NextHops, Weights: rt.HopWeights(),
		Labels: rt.HopLabels(), Source: rib.SourceStatic, Distance: distance}, true
}

// floatingEntry is a route whose next hops have more than one distance, as the
// RIB holds it: one group of next hops per distance, lowest first, and the
// RIB uses the first group with a next hop on a connected subnet
// (rib.StaticGroups). It is decided on the configured distances, before BFD, so
// a route whose other groups BFD took away is still a floating route, held to
// the same rule. With bfd, a next hop
// whose session is not usable is left out, and a group left empty with it;
// with no next hop left the route is not held (false).
func floatingEntry(table string, pfx netip.Prefix, rt config.Route, ds []uint16, usable func(table string, nh netip.Addr) bool) (rib.Entry, bool) {
	hops := rt.Hops()
	weights, labels := rt.HopWeights(), rt.HopLabels()
	order := slices.Compact(slices.Sorted(slices.Values(ds))) // the distances, lowest first
	var groups []rib.StaticGroup
	for _, d := range order {
		g := rib.StaticGroup{Distance: uint8(d)}
		for i, h := range hops {
			if ds[i] != d || (rt.BFD != nil && !usable(table, h)) {
				continue
			}
			g.NextHops = append(g.NextHops, h)
			if weights != nil {
				g.Weights = append(g.Weights, weights[i])
			}
			if labels != nil {
				g.Labels = append(g.Labels, labels[i])
			}
		}
		if len(g.NextHops) > 0 {
			groups = append(groups, g)
		}
	}
	if len(groups) == 0 {
		return rib.Entry{}, false
	}
	return rib.Entry{Table: table, Prefix: pfx, Source: rib.SourceStatic,
		Static: &rib.StaticGroups{Groups: groups}}, true
}

// bfdFilter is rt with only its usable next-hops, false when none is.
func bfdFilter(table string, rt config.Route, usable func(table string, nh netip.Addr) bool) (config.Route, bool) {
	hops := rt.Hops()
	keep := make([]int, 0, len(hops))
	for i, h := range hops {
		if usable(table, h) {
			keep = append(keep, i)
		}
	}
	return hopSubset(rt, keep), len(keep) != 0
}

// hopSubset is rt with only the next-hops at the indexes keep (of Hops(), in
// order). Weights, labels and distances are parallel to the hops and go with
// them; one hop left is a single-path route.
func hopSubset(rt config.Route, keep []int) config.Route {
	hops := rt.Hops()
	if len(keep) == 0 || len(keep) == len(hops) {
		return rt
	}
	out := rt
	out.NextHop, out.NextHops, out.Weights, out.Labels, out.Distances = hops[keep[0]], nil, nil, nil, nil
	for _, i := range keep {
		if len(keep) > 1 {
			out.NextHops = append(out.NextHops, hops[i])
		}
		if len(rt.Weights) == len(hops) {
			out.Weights = append(out.Weights, rt.Weights[i])
		}
		if len(rt.Labels) == len(hops) {
			out.Labels = append(out.Labels, rt.Labels[i])
		}
		if len(rt.Distances) == len(hops) {
			out.Distances = append(out.Distances, rt.Distances[i])
		}
	}
	return out
}

// routeKey is a configured route by table and prefix.
type routeKey struct {
	table string
	pfx   netip.Prefix
}

// syncStaticsLocked aligns the static source with eff and returns the FIB
// delta. Every sync of the whole source goes here, so staticsFrom names what
// the RIB's statics were built from. Caller holds e.mu.
func (e *Engine) syncStaticsLocked(eff *config.Config) []rib.Op {
	ops, _ := e.rib.SyncSource(rib.SourceStatic, staticsOf(eff, e.bfdUsable)) // sources pre-registered
	e.staticsFrom, e.staticEdits = eff, nil
	return ops
}

// staticsGivenLocked calls fn for every configured route the RIB's statics
// are built from now (staticsFrom, then staticEdits over it); a deleted one
// is not visited. Caller holds e.mu.
func (e *Engine) staticsGivenLocked(fn func(table string, pfx netip.Prefix, rt config.Route)) {
	if e.staticsFrom != nil {
		for tname, t := range e.staticsFrom.Routing.Tables {
			for pfx, rt := range t.Routes {
				if _, edited := e.staticEdits[routeKey{tname, pfx}]; !edited {
					fn(tname, pfx, rt)
				}
			}
		}
	}
	for k, rt := range e.staticEdits {
		fn(k.table, k.pfx, rt)
	}
}

// routeIn is the route configured for (table, prefix) in c.
func routeIn(c *config.Config, table string, pfx netip.Prefix) (config.Route, bool) {
	t := c.Routing.Tables[table]
	if t == nil {
		return config.Route{}, false
	}
	rt, ok := t.Routes[pfx]
	return rt, ok
}

// syncRoutesFromConfig declaratively aligns every source that follows from
// the configuration (mirrors, statics, and the routes into tailscale
// interfaces) with an effective config and returns the combined FIB delta.
// Used at boot, by revert (resync to old) and when a fresh runner is filled
// after a port restart.
func (e *Engine) syncRoutesFromConfig(eff *config.Config) []rib.Op {
	ops := e.syncConnectedLocked(eff)
	ops = append(ops, e.syncStaticsLocked(eff)...)
	ops = append(ops, e.syncTailscaleRoutesLocked(eff)...)
	return append(ops, e.syncDHCPRoutesLocked(eff)...)
}

// RIB exposes the engine's RIB for read-only observability handlers
// (show rib / route lookup). Handlers must treat results as snapshots.
func (e *Engine) RIB() *ribView { return &ribView{e} }

// ribView serializes reads through the engine lock (the RIB itself is
// not concurrency-safe).
type ribView struct{ e *Engine }

func (v *ribView) Candidates(table string) []rib.Entry {
	v.e.mu.Lock()
	defer v.e.mu.Unlock()
	return v.e.rib.Candidates(table)
}

func (v *ribView) Lookup(table string, ip netip.Addr) (rib.Match, bool) {
	v.e.mu.Lock()
	defer v.e.mu.Unlock()
	return v.e.rib.Lookup(table, ip)
}

// ActiveSources reports, per prefix, the source whose candidate won selection
// and is therefore the one installed in the FIB. Keyed by masked prefix string,
// to match how the state handlers render a FIB entry's prefix.
//
// The dataplane cannot answer this. It infers an origin from the ADJACENCY
// KIND, which only separates connected and local; everything else falls
// through to "static" -- so a BGP-learned route reads as `static` on the row
// an operator stares at while a failover is or is not happening. The RIB is
// where the answer already lives: it keys candidates by source and computes
// which one won.
func (v *ribView) ActiveSources(table string) map[string]string {
	v.e.mu.Lock()
	src := v.e.rib.ActiveSources(table)
	v.e.mu.Unlock()
	// The strings are built outside the lock: at a full table this is the
	// larger half of the work, and nothing else waits for it.
	out := make(map[string]string, len(src))
	for pfx, s := range src {
		out[pfx.String()] = s
	}
	return out
}

// ActiveSource is ActiveSources for one prefix, for the handler that explains
// a single lookup and has no use for the other million.
func (v *ribView) ActiveSource(table string, pfx netip.Prefix) (string, bool) {
	v.e.mu.Lock()
	defer v.e.mu.Unlock()
	return v.e.rib.ActiveSource(table, pfx)
}

// Stats reports how the RIB's settles went: how many were answered for the
// changed prefixes alone and how many recomputed every table, and why.
func (v *ribView) Stats() rib.Stats {
	v.e.mu.Lock()
	defer v.e.mu.Unlock()
	return v.e.rib.Stats()
}
