package engine

import (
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

// vrrpAttachLocked makes run the runner whose virtual routers the RIB follows:
// at boot and after every port restart. Caller holds e.mu.
func (e *Engine) vrrpAttachLocked(run *runner.Runner) {
	// The bell first: a router that takes over between the two lines is then
	// either read here or rung for.
	run.SetVRRPHook(e.vrrpBell)
	e.vrrpAddrs = run.VRRPActiveAddrs()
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
func (e *Engine) vrrpSyncLocked(eff *config.Config) {
	run := e.run.Load()
	if run == nil {
		return
	}
	now := run.VRRPActiveAddrs()
	if sameVRRPAddrs(now, e.vrrpAddrs) {
		return
	}
	e.vrrpAddrs = now
	ops := e.rib.SyncConnected(e.mirrorsLocked(eff))
	run.ApplyRoutes(ops)
	e.publishRouteEvent(rib.SourceLocal, ops)
}

func sameVRRPAddrs(a, b map[config.LogicalIf][]netip.Addr) bool {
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
		table, groups := ifc.Table, ifc.VRRP
		if lif.VLAN != 0 {
			sub := ifc.VLANs[lif.VLAN]
			if sub == nil || sub.Inactive {
				continue
			}
			table, groups = sub.Table, sub.VRRP
		}
		if table == "" {
			table = "main"
		}
		for _, a := range addrs {
			configured := false
			for _, g := range groups {
				configured = configured || slices.Contains(g.Addrs, a)
			}
			if !configured {
				continue
			}
			out = append(out, rib.Entry{Table: table,
				Prefix: netip.PrefixFrom(a, a.BitLen()),
				Source: rib.SourceLocal, If: lif})
		}
	}
	return out
}
