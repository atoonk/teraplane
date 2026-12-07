package engine

// The routes into a tailscale interface, as a RIB source (docs/DESIGN-RIB.md).
//
// Two sets of prefixes leave through a tailscale interface: the tailnet's own
// address ranges, which follow from the configuration alone, and the subnets
// its peers advertise, which the node learns at run time and which count only
// while `accept-routes` is set. Both are rib.KindTunnel routes of the source
// `tailscale`.
//
// They used to be written into the FIB by the node, beside the RIB and unknown
// to it. A FIB slot then had two writers that did not know of each other: a
// static or BGP route for a prefix a peer also advertised was whichever of the
// two was written last, and the RIB resolved a next hop inside the tailnet
// range through the default route, on which a packet to that address is never
// sent.

import (
	"fmt"
	"log/slog"
	"net/netip"
	"sort"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

const (
	// sourceTailscale is the RIB source of the routes into tailscale
	// interfaces. Reserved: no ephemeral source may take the name.
	sourceTailscale = "tailscale"
	// distanceTailscale puts a tailnet route below a static route for the same
	// prefix, which is the operator saying otherwise, and above every routing
	// protocol and every ephemeral source: a prefix a peer advertises and the
	// tailnet's administrator approved is reached through the tunnel, and a
	// BGP path for it must not take the traffic out of the tunnel unencrypted.
	distanceTailscale = 5
)

// tailscaleEntries is the tailscale source for an effective config: for every
// tailscale interface the tailnet ranges, and with accept-routes the subnets
// its node learned (learned, by interface name). The entries are in the table
// the interface is bound to.
//
// Two tailscale interfaces in one table both claim the tailnet ranges, and a
// table holds one route per prefix. The interface whose name sorts first has
// it, here and after every restart, where it used to be whichever node
// reported last.
func tailscaleEntries(c *config.Config, learned map[string][]netip.Prefix) []rib.Entry {
	var names []string
	for name, ifc := range c.Interfaces {
		if ifc.Tailscale != nil && !ifc.Inactive {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	type slot struct {
		table string
		pfx   netip.Prefix
	}
	seen := map[slot]bool{}
	var out []rib.Entry
	for _, name := range names {
		ifc := c.Interfaces[name]
		table := ifc.Table
		if table == "" {
			table = "main"
		}
		add := func(p netip.Prefix) {
			p = p.Masked()
			if seen[slot{table, p}] {
				return
			}
			seen[slot{table, p}] = true
			out = append(out, rib.Entry{Table: table, Prefix: p, Kind: rib.KindTunnel,
				Tunnel: name, Source: sourceTailscale})
		}
		add(config.TailnetV4)
		add(config.TailnetV6)
		if ifc.Tailscale.AcceptRoutes {
			for _, p := range learned[name] {
				add(p)
			}
		}
	}
	return out
}

// syncTailscaleRoutesLocked aligns the tailscale source with an effective
// config and what the nodes have learned, and returns the FIB delta. Caller
// holds e.mu.
func (e *Engine) syncTailscaleRoutesLocked(eff *config.Config) []rib.Op {
	ops, err := e.rib.SyncSource(sourceTailscale, tailscaleEntries(eff, e.tsLearned))
	if err != nil {
		// Not reachable with the entries built above (a masked prefix, a named
		// tunnel, a registered source), and not to be lost if it ever is: the
		// alternative is a tailnet with no routes and nothing saying why.
		slog.Error("tailscale: routes not accepted by the RIB", "err", err)
	}
	return ops
}

// peerSubnets is the set of subnets this node's peers advertise: sorted,
// without duplicates, and without what lies inside the tailnet ranges (a
// peer's own address is covered by them). Whether the set is USED is not
// decided here: that is `accept-routes`, read from the configuration when the
// routes are built, so that a commit which changes it takes effect at the
// commit and not at the node's next status poll.
func (n *tsNode) peerSubnets() []netip.Prefix {
	n.mu.Lock()
	peers := append([]TailscalePeer(nil), n.peers...)
	n.mu.Unlock()
	seen := map[netip.Prefix]bool{}
	out := []netip.Prefix{}
	for _, p := range peers {
		for _, r := range p.Routes {
			pfx, err := netip.ParsePrefix(r)
			if err != nil {
				continue
			}
			pfx = pfx.Masked()
			if config.TailnetV4.Contains(pfx.Addr()) || config.TailnetV6.Contains(pfx.Addr()) {
				continue
			}
			if !seen[pfx] {
				seen[pfx] = true
				out = append(out, pfx)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

// tsSyncRoutes hands the engine the subnets a node's peers advertise, when the
// set changed. It runs on the node's own goroutine after every status poll, so
// it compares against the last set it handed over and does nothing for an
// unchanged one.
//
// The hand-over needs e.mu, and this goroutine is the one
// stopTailscaleNodeLocked waits for while it holds e.mu: the work goes to a
// goroutine of its own, as it does for learned addresses (tsBindLearnedAddrs).
func (e *Engine) tsSyncRoutes(n *tsNode, log *slog.Logger) {
	learned := n.peerSubnets()
	fp := fmt.Sprint(learned)
	n.mu.Lock()
	// A node that has handed over nothing yet has "" here, which no set
	// prints as: its first set is always handed over, an empty one too. That
	// is what replaces the set a previous node of this interface left behind.
	unchanged := fp == n.lastRoutes
	n.lastRoutes = fp
	n.mu.Unlock()
	if unchanged {
		return
	}
	go e.tsInstallLearned(n, n.routeGen.Add(1), learned, log)
}

// tsInstallLearned records the subnets a node learned and installs the routes
// that follow from them.
func (e *Engine) tsInstallLearned(n *tsNode, gen uint64, learned []netip.Prefix, log *slog.Logger) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tsNodes[n.name] != n {
		return // the node was stopped or replaced while we waited for the lock
	}
	if n.routeGen.Load() != gen {
		return // a newer set superseded this one while we waited
	}
	if e.tsLearned == nil {
		e.tsLearned = map[string][]netip.Prefix{}
	}
	e.tsLearned[n.name] = learned
	ops := e.syncTailscaleRoutesLocked(e.active.Load().Effective)
	if run := e.run.Load(); run != nil {
		run.ApplyRoutes(ops)
	}
	e.publishRouteEvent(sourceTailscale, ops) // as every source that changes at run time does
	if log != nil {
		log.Info("tailscale: peer subnets learned", "interface", n.name,
			"subnets", learned, "accept-routes", n.conf().AcceptRoutes)
	}
}

// tsMirrorAddrsLocked records the tailnet addresses a tailscale interface was
// given and makes them local entries in the RIB (mirrorsLocked), so no route
// from another source takes their slots. A route that already had is withdrawn
// here, and the runner puts the address's local route back (rib.Op.Yield).
// Caller holds e.mu.
func (e *Engine) tsMirrorAddrsLocked(name string, addrs []netip.Prefix) {
	if e.tsAddrs == nil {
		e.tsAddrs = map[string][]netip.Prefix{}
	}
	e.tsAddrs[name] = append([]netip.Prefix(nil), addrs...)
	ops := e.rib.SyncConnected(e.mirrorsLocked(e.active.Load().Effective))
	if run := e.run.Load(); run != nil {
		run.ApplyRoutes(ops)
	}
	e.publishRouteEvent(rib.SourceLocal, ops)
}

// forgetTailscaleLearnedLocked drops what the nodes of interfaces that are no
// longer tailscale interfaces had learned, and the addresses they were given. It runs where their nodes are
// stopped for good. A node that is only restarted keeps its set: the routes
// stay in the tables until the new node reports its own, and traffic for a
// peer's subnet does not follow the default route in the meantime. Caller
// holds e.mu.
func (e *Engine) forgetTailscaleLearnedLocked(eff *config.Config) {
	for name := range e.tsLearned {
		if ifc, ok := eff.Interfaces[name]; !ok || ifc.Tailscale == nil || ifc.Inactive {
			delete(e.tsLearned, name)
		}
	}
	for name := range e.tsAddrs {
		if ifc, ok := eff.Interfaces[name]; !ok || ifc.Tailscale == nil || ifc.Inactive {
			delete(e.tsAddrs, name)
		}
	}
}
