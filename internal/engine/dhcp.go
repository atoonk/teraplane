package engine

import (
	"cmp"
	"log/slog"
	"maps"
	"net/netip"
	"slices"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dhcp"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// DHCP leases and the RIB.
//
// The runner runs the clients (runner/dhcp.go) and puts a leased address on
// its interface, as a commit puts a configured one there. The RIB learns of it
// here, the way it learns of the addresses a VRRP router holds (vrrp.go): the
// runner rings a bell when a lease changes and the engine reads them all.
// Each lease is the connected and local entries of its address
// (mirrorsLocked), and, unless `no-default-route`, a default route through
// the router it names: the source `dhcp`. On an interface with a linux-cp twin
// the lease is written onto the twin as well (lcp_dhcp.go).

const (
	// sourceDHCP is the RIB source of the default routes leases give.
	// Reserved: no ephemeral source may take the name.
	sourceDHCP = "dhcp"
	// distanceDHCP puts a leased default route below every other route for
	// 0.0.0.0/0: one the operator configured or a protocol learned is the
	// better word on where the default goes.
	distanceDHCP = 254
)

// dhcpAttachLocked makes run the runner whose leases the RIB follows: at boot
// and after every port restart; cfg is what the runner was started with.
// Caller holds e.mu.
func (e *Engine) dhcpAttachLocked(run *runner.Runner, cfg *config.Config) {
	// The bell first, as for VRRP: a lease that arrives between the two lines
	// is then either read here or rung for.
	run.SetDHCPHook(e.dhcpBell)
	e.dhcpLeases = run.DHCPLeases()
	// A rule that takes its address from an interface has the lease this
	// runner carried, which the program it was started with may not have had.
	run.RefreshNAT(cfg)
}

// natFollowLocked has the NAT follow the interfaces a masquerade's `to
// interface` names: the runner reads the same leases the RIB mirrors and
// pushes the program again if an address moved. At the end of a commit that
// stands, when a lease changes, and when a runner takes over;
// never inside a commit step, where a lease a changed client has parked is no
// address yet. Caller holds e.mu.
func (e *Engine) natFollowLocked() {
	if run := e.run.Load(); run != nil {
		run.RefreshNAT(e.active.Load().Effective)
	}
}

// dhcpBell is the runner's doorbell. It runs with the runner's DHCP lock held,
// which a commit takes (SetDHCP) while it holds e.mu, so it takes no lock and
// starts at most one reader.
func (e *Engine) dhcpBell() {
	if e.dhcpPending.CompareAndSwap(false, true) {
		lcpAsync(e.dhcpSync)
	}
}

func (e *Engine) dhcpSync() {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Cleared before the read below: a ring from here on starts a new reader.
	e.dhcpPending.Store(false)
	if e.vrrpClosed {
		return
	}
	eff := e.active.Load().Effective
	e.dhcpSyncLocked(eff)
	// The NAT reads the runner's leases only, so it goes before the twins,
	// whose kernel writes may be refused and waited on.
	e.natFollowLocked()
	// The twins follow the leases here, outside a commit, and at the end of
	// one (syncLinuxCPAttrsLocked) or of its undo: not in the middle of one,
	// where the runner keeps the lease until the commit stands and the twin
	// keeps its address with it.
	e.lcpLeasesLocked(e.lcp, eff)
	// And so does the host stack, which holds the leased addresses. (No BGP
	// session can be sourced from one yet: hostaddrs.go.) Whether or not the leases
	// differ from the ones read last: a commit may have read them for the RIB
	// before this ring was answered.
	for _, p := range e.hostAddrsFollowLocked(eff) {
		slog.Warn("after a DHCP lease changed: " + p) // about the host stack or BGP, not about DHCP
	}
}

// dhcpSyncLocked reads the leases the runner holds and makes the RIB agree.
// eff is the configuration the entries are derived from: the active one, or
// inside a commit the one being applied. Caller holds e.mu.
func (e *Engine) dhcpSyncLocked(eff *config.Config) {
	run := e.run.Load()
	if run == nil {
		return
	}
	now := run.DHCPLeases()
	if maps.Equal(now, e.dhcpLeases) {
		return
	}
	e.dhcpLeases = now
	ops := e.syncConnectedLocked(eff)
	run.ApplyRoutes(ops)
	e.publishConnectedEvent("dhcp", nil, ops)
	ops = e.syncDHCPRoutesLocked(eff)
	run.ApplyRoutes(ops)
	e.publishRouteEvent(sourceDHCP, ops)
	// A lease is a connected network: BFD peers in it resolve, or no longer.
	e.bfdFollowLocked(eff)
}

// dhcpConfigured is the dhcp statement of lif in eff, and its table, when the
// interface is there, active and still has one.
func dhcpConfigured(eff *config.Config, lif config.LogicalIf) (*config.DHCPConfig, string) {
	ifc := eff.Interfaces[lif.Device]
	if ifc == nil || ifc.Inactive {
		return nil, ""
	}
	d, table := ifc.DHCP, ifc.Table
	if lif.VLAN != 0 {
		sub := ifc.VLANs[lif.VLAN]
		if sub == nil || sub.Inactive {
			return nil, ""
		}
		d, table = sub.DHCP, sub.Table
	}
	if table == "" {
		table = "main"
	}
	return d, table
}

// dhcpMirrors is the connected and local entries of the leases in use. A
// lease whose `dhcp` statement eff removes stays until the runner has given it
// back, in the table it was in, as long as its interface is still there: the
// RELEASE is routed (runner/dhcp.go), and to a server behind a relay it needs
// the route through the leased network that this entry resolves. The sync
// after the release takes it out. One whose interface goes is taken out at
// once.
//
// When eff also moves that interface to another table, only the local entry
// stays in the table it leaves. A connected entry names its interface as the
// owner of the network in its table, and the interface's link is in the
// table eff binds it to (operLinksLocked): the RIB would hold the network in
// the old table for an owner that is down, and stop every next hop inside it,
// with nothing down. The RELEASE loses nothing by it: the move takes the
// address and its connected route off the workers before the client is
// parked (config.Diff ranks a binding before dhcp; runner.Rebind), so its next
// hop is the one the client last sent by, not one this entry would resolve.
// Caller holds e.mu.
func (e *Engine) dhcpMirrors(eff *config.Config) []rib.Entry {
	var out []rib.Entry
	for lif, l := range e.dhcpLeases {
		d, table := dhcpConfigured(eff, lif)
		owner := true
		if d == nil && lifPresent(eff, lif) {
			if a := e.active.Load(); a != nil && a.Effective != nil {
				bound := table // where eff has the interface, and so its link
				d, table = dhcpConfigured(a.Effective, lif)
				owner = table == bound
			}
		}
		if d == nil {
			continue
		}
		if owner {
			out = append(out, rib.Entry{Table: table, Prefix: l.Addr.Masked(), Source: rib.SourceConnected, If: lif})
		}
		out = append(out, rib.Entry{Table: table, Prefix: netip.PrefixFrom(l.Addr.Addr(), 32), Source: rib.SourceLocal, If: lif})
	}
	return out
}

// dhcpDefault is the lease whose router is the default of a table.
type dhcpDefault struct {
	lif    config.LogicalIf
	table  string
	router netip.Addr
}

// dhcpDefaults is the leases that give a default route: one per table, except
// with no-default-route. A table holds one route per prefix, so where two
// leases claim one the first interface has it, and the next has it once that
// lease goes. First is by device name, then by VLAN ID as a number, the order
// the configuration lists VLANs in: eth0, eth0.2, eth0.100, eth1.
//
// The first is taken whatever the state of its link: with two uplinks in one
// table, the lease of one that is down keeps the default. Two things choose
// with this rule, the RIB (dhcpEntries) and the twins' kernel default
// (lcpLeaseWant, lcp_dhcp.go), and the rule is to change for both together.
//
// They are not given the same leases, so they do not always choose the same
// uplink. The RIB is given every lease; the twins' side only the leases of
// interfaces that have a twin, because a default route in the kernel needs a
// device there. With `eth0 { dhcp; }` and `eth1 { dhcp; linux-cp on; }` in one
// table the RIB's default goes by eth0 and the kernel's by eth1's twin: what
// the router forwards leaves one way and the host's own traffic the other.
//
// The twins' side has one more rule that the RIB has no use for: where the
// twins of two tables sit in one kernel table (a table with no kernel VRF is
// in the kernel's main), the lease of the table that kernel table belongs to
// has the kernel's default before any other, whatever the names
// (lcpLeaseWant). The RIB keeps one default per table and nothing meets there.
func dhcpDefaults(eff *config.Config, leases map[config.LogicalIf]dhcp.Lease) []dhcpDefault {
	lifs := slices.SortedFunc(maps.Keys(leases), func(a, b config.LogicalIf) int {
		return cmp.Or(cmp.Compare(a.Device, b.Device), cmp.Compare(a.VLAN, b.VLAN))
	})
	seen := map[string]bool{}
	var out []dhcpDefault
	for _, lif := range lifs {
		l := leases[lif]
		d, table := dhcpConfigured(eff, lif)
		if d == nil || d.NoDefaultRoute || !l.Router.IsValid() || seen[table] {
			continue
		}
		seen[table] = true
		out = append(out, dhcpDefault{lif, table, l.Router})
	}
	return out
}

// dhcpEntries is the dhcp source for an effective config and the leases: a
// default route through each lease's router, in its interface's table.
func dhcpEntries(eff *config.Config, leases map[config.LogicalIf]dhcp.Lease) []rib.Entry {
	var out []rib.Entry
	for _, d := range dhcpDefaults(eff, leases) {
		out = append(out, rib.Entry{Table: d.table, Prefix: netip.PrefixFrom(netip.IPv4Unspecified(), 0),
			NextHop: d.router, Source: sourceDHCP})
	}
	return out
}

// syncDHCPRoutesLocked aligns the dhcp source with an effective config and the
// leases, and returns the FIB delta. Caller holds e.mu.
func (e *Engine) syncDHCPRoutesLocked(eff *config.Config) []rib.Op {
	ops, err := e.rib.SyncSource(sourceDHCP, dhcpEntries(eff, e.dhcpLeases))
	if err != nil {
		// Not reachable with the entries built above; logged rather than lost.
		slog.Error("dhcp: routes not accepted by the RIB", "err", err)
	}
	return ops
}

// lifPresent reports whether eff has lif as an active interface.
func lifPresent(eff *config.Config, lif config.LogicalIf) bool {
	ifc := eff.Interfaces[lif.Device]
	if ifc == nil || ifc.Inactive {
		return false
	}
	if lif.VLAN == 0 {
		return true
	}
	sub := ifc.VLANs[lif.VLAN]
	return sub != nil && !sub.Inactive
}
