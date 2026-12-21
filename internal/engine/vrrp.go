package engine

import (
	"maps"
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// VRRP and the RIB.
//
// The runner runs the virtual routers (runner/vrrp.go): it decides when this
// router is the Active Router of one, and puts the virtual addresses on the
// interface then, as a commit puts a configured address there. What it cannot
// do is tell the RIB. Without an entry in the RIB the slot of a virtual
// address is anybody's: a host route for it from any other source is installed
// over the address while the router holds it, and is lost for good when the
// router gives the address up, because the address's own route went with it
// and the RIB believes its route is still there.
//
// So the addresses a router holds as Active Router are local entries in the
// RIB (mirrorsLocked), for as long as it holds them: the same arrangement as
// the addresses a tailnet assigns. The runner rings a bell when the set
// changes, and the engine reads it.
//
// An address that brings its subnet (a following virtual router's `address
// a/len`) brings a connected entry too, for as long as the router holds it:
// the workers have the connected route then and only then, and what
// `redistribute connected` announces follows.

// vrrpAttachLocked makes run the runner whose virtual routers the RIB follows:
// at boot and after every port restart. Caller holds e.mu.
func (e *Engine) vrrpAttachLocked(run *runner.Runner) {
	// The bell first: a router that takes over between the two lines is then
	// either read here or rung for.
	run.SetVRRPHook(e.vrrpBell)
	e.vrrpAddrs, _ = run.VRRPTakeAddrs()
}

// vrrpBell is the runner's doorbell. It runs with the runner's VRRP lock held,
// which a commit takes while it holds e.mu, so it takes no lock and starts at
// most one reader: a second ring before that one has read is the same news.
func (e *Engine) vrrpBell() {
	if e.vrrpPending.CompareAndSwap(false, true) {
		go e.vrrpSync()
	}
}

func (e *Engine) vrrpSync() {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Cleared before the read below: a ring from here on starts a new reader.
	e.vrrpPending.Store(false)
	if e.vrrpClosed {
		return
	}
	e.vrrpSyncLocked(e.active.Load().Effective)
}

// vrrpSyncLocked reads which virtual addresses the runner holds and makes the
// RIB agree. eff is the configuration the mirrors are derived from: the active
// one, or inside a commit the one being applied. Caller holds e.mu.
func (e *Engine) vrrpSyncLocked(eff *config.Config) { e.vrrpSync1Locked(eff, false) }

// vrrpResyncLocked is vrrpSyncLocked for a caller that changed what the
// answer is derived from (the configuration went back to an earlier one):
// the speakers are told again even when the addresses held are the same.
func (e *Engine) vrrpResyncLocked(eff *config.Config) { e.vrrpSync1Locked(eff, true) }

func (e *Engine) vrrpSync1Locked(eff *config.Config, force bool) {
	run := e.run.Load()
	if run == nil {
		return
	}
	now, since := run.VRRPTakeAddrs()
	// An address taken and given up again while this reader waited for the
	// lock is in neither set, and the workers wrote and removed its routes all
	// the same: the slot of a subnet it brought is empty now, whatever route
	// the RIB believes is installed there. The RIB is told of the takeover it
	// missed (the workers are not: they have been through it), and the
	// stand-down below then puts back what belongs in the slot.
	// That works while the configuration still has the virtual router. When
	// this commit removes it, the RIB derives nothing from the address either
	// way and reports no change, so what it has selected at the prefixes the
	// workers emptied is installed again as it is (lost).
	missed := false
	var lost []netip.Prefix
	for lif, ps := range since {
		for _, p := range ps {
			if !slices.Contains(e.vrrpAddrs[lif], p) && !slices.Contains(now[lif], p) {
				lost = append(lost, p.Masked(), netip.PrefixFrom(p.Addr(), p.Addr().BitLen()))
				if !missed {
					e.vrrpAddrs = maps.Clone(e.vrrpAddrs)
					if e.vrrpAddrs == nil {
						e.vrrpAddrs = map[config.LogicalIf][]netip.Prefix{}
					}
					missed = true
				}
				e.vrrpAddrs[lif] = append(slices.Clone(e.vrrpAddrs[lif]), p)
			}
		}
	}
	if missed {
		// This is a historical observation and its delta is discarded.
		// Keep the previous link snapshot: consuming a real link change
		// here would lose its FIB delta before the live sync below.
		e.rib.SyncConnected(e.mirrorsLocked(eff))
	}
	if !missed && sameVRRPAddrs(now, e.vrrpAddrs) {
		if force {
			e.vrrpReoriginateLocked(eff)
		}
		return
	}
	e.vrrpAddrs = now
	ops := e.syncConnectedLocked(eff)
	run.ApplyRoutes(append(ops, e.rib.InstalledAt(lost)...))
	e.publishConnectedEvent("vrrp", nil, ops)
	e.vrrpReoriginateLocked(eff)
	// The subnet a following virtual router brings is a connected network:
	// BFD peers in it resolve, or no longer.
	e.bfdFollowLocked(eff)
}

// vrrpSubnets is the subnets this router has in table because a following
// virtual router there is Active: connected routes that come and go with the
// state, where every other connected route is in the configuration. Caller
// holds e.mu.
func (e *Engine) vrrpSubnets(eff *config.Config, table string) []netip.Prefix {
	var out []netip.Prefix
	for _, m := range e.vrrpMirrors(eff) {
		if m.Source == rib.SourceConnected && m.Table == table {
			out = append(out, m.Prefix)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return out
}

// vrrpReoriginateLocked gives every BGP speaker the set `redistribute
// connected` announces now. A commit computes that set from the configuration;
// a following virtual router changes it between commits, each time it takes
// over or stands down. Without this the subnet it brings would be announced
// from the next commit on, by whichever router that commit found Active, and
// never withdrawn. A BFD session that comes or goes changes what `redistribute
// static` announces the same way (bfdSyncLocked). Caller holds e.mu.
func (e *Engine) vrrpReoriginateLocked(eff *config.Config) {
	if len(e.bgpMgrs) == 0 {
		return
	}
	for t, inst := range bgpPlan(eff) {
		if m := e.bgpMgrs[t]; m != nil {
			e.originateLocked(eff, t, m, inst.listenNets)
		}
	}
}

func sameVRRPAddrs(a, b map[config.LogicalIf][]netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for lif, addrs := range a {
		if other, ok := b[lif]; !ok || !slices.Equal(addrs, other) {
			return false
		}
	}
	return true
}

// vrrpMirrors is the local entries for the virtual addresses this router
// holds, as far as eff still has them: a commit that removes a virtual router,
// an address of one or its interface takes the entry out of the RIB before the
// runner is told, as a commit that removes an address does. Caller holds e.mu.
func (e *Engine) vrrpMirrors(eff *config.Config) []rib.Entry {
	var out []rib.Entry
	for lif, addrs := range e.vrrpAddrs {
		ifc := eff.Interfaces[lif.Device]
		if ifc == nil || ifc.Inactive {
			continue
		}
		// A unit of the interface when it has that one, unit 0 of irb
		// included, which is a unit like its others.
		table, groups := ifc.Table, ifc.VRRP
		if sub := ifc.VLANs[lif.VLAN]; sub != nil {
			if sub.Inactive {
				continue
			}
			table, groups = sub.Table, sub.VRRP
		} else if lif.VLAN != 0 {
			continue
		}
		if table == "" {
			table = "main"
		}
		for _, p := range addrs {
			a := p.Addr()
			configured := false
			for _, g := range groups {
				if !slices.Contains(g.Addrs, a) {
					continue
				}
				// The subnet as the configuration has it now: a commit that
				// changes the length takes the old subnet out here.
				want := a.BitLen()
				if cp, ok := g.Prefix(a); ok && g.Follow != nil {
					want = cp.Bits()
				}
				configured = configured || want == p.Bits()
			}
			if !configured {
				continue
			}
			out = append(out, rib.Entry{Table: table,
				Prefix: netip.PrefixFrom(a, a.BitLen()),
				Source: rib.SourceLocal, If: lif})
			if p.Bits() < a.BitLen() {
				out = append(out, rib.Entry{Table: table, Prefix: p.Masked(),
					Source: rib.SourceConnected, If: lif})
			}
		}
	}
	return out
}
