package engine

import (
	"net"
	"net/netip"
	"slices"
	"sort"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/vishvananda/netlink"
)

// syncLinuxCPAttrsLocked keeps each twin's MTU and addresses in step with the
// interface config after a commit. Callers hold e.mu.
//
// The twins were given their MTU and addresses once, when the TAP (or the
// 802.1Q device on it) was built, and neither an MTU change nor an address
// change restarts the ports: both apply live to the dataplane only. So after
// `set interfaces eno2 mtu 9000` the dataplane forwarded jumbo frames while the
// twin FRR binds to still said 1500 -- and OSPF puts the interface MTU in its
// DBD, so the neighbour that agreed with the new MTU sat in ExStart. A removed
// address stayed on the twin, where a daemon kept sourcing from it. A newly
// added one never appeared, so a daemon bound to it could not start at all.
//
// Removal is limited to the addresses the OLD config owned and the new one does
// not: anything else on the device (the kernel's fe80:: link-local, an address
// an operator added by hand) is not Teraplane's to delete.
func (e *Engine) syncLinuxCPAttrsLocked(m *lcpManager, old, cfg *config.Config) {
	if m == nil || cfg == nil {
		return
	}
	// Trunk twins before the VLAN devices stacked on them: Linux refuses a
	// VLAN MTU above its parent's, so a raise has to reach the parent first.
	// (A lowered parent clamps its children itself.)
	pairs := make([]*lcpPair, 0, len(m.pairs))
	for _, p := range m.pairs {
		pairs = append(pairs, p)
	}
	sort.Slice(pairs, func(i, j int) bool {
		if (pairs[i].lif.VLAN == 0) != (pairs[j].lif.VLAN == 0) {
			return pairs[i].lif.VLAN == 0
		}
		return pairs[i].name < pairs[j].name
	})
	// What every twin holds now, read once. Asked per twin, the kernel answers
	// with every address in the namespace each time (the link is filtered in
	// userspace), so a commit on a router with N twins read N*N addresses
	// under the engine lock: 15 s at 4000 VLAN twins, for a hostname change.
	// The leases first: what they put on a twin is then in that read, and a
	// leased address deleted by hand comes back below like a configured one.
	// One read serves both, unless the leases took an address off a twin.
	addrs := &lcpAddrRead{}
	e.lcpLeasesReadLocked(m, cfg, addrs)
	held, dumped := addrs.get()
	// haveOf is what a twin holds, from the one read or, when that failed or
	// was interrupted, from a read of the twin alone: an incomplete answer
	// would re-add (and so re-announce) addresses that are there.
	haveOf := func(link netlink.Link) map[netip.Prefix]bool {
		if dumped {
			return held[link.Attrs().Index]
		}
		have := map[netip.Prefix]bool{}
		if cur, err := lcpAddrList(link, netlink.FAMILY_ALL); err == nil {
			for _, a := range cur {
				if pfx, ok := netlinkPrefix(a.IPNet); ok {
					have[pfx] = true
				}
			}
		}
		return have
	}
	type twinAddrs struct {
		p    *lcpPair
		link netlink.Link
		want []netip.Prefix
		have map[netip.Prefix]bool
	}
	var twins []twinAddrs
	// took: an address was removed that had others of the twin in its
	// network. Linux removes the secondaries of a primary with it, and says
	// so only to those who listen: what the twins hold is read again before
	// anything is added, and the leases are gone over once more at the end
	// (the address of a lease can be such a secondary, and its default route
	// goes with it).
	took := false
	for _, p := range pairs {
		dev, vid := p.lif.Device, p.lif.VLAN
		ifc := cfg.Interfaces[dev]
		if ifc == nil || (vid != 0 && ifc.VLANs[vid] == nil) {
			continue // going away; its teardown is not this function's job
		}
		table := ifc.Table
		if vid != 0 {
			table = ifc.VLANs[vid].Table
		}
		if table == "" {
			table = "main"
		}
		if table != p.table {
			e.rehomeLCPRoutesLocked(m, p, table)
		}
		link, err := netlink.LinkByIndex(p.vif)
		if err != nil {
			e.lcpProblem(m.log, "lcp: twin vanished, cannot sync its mtu and addresses",
				"iface", p.name, "host", p.host, "err", err)
			continue
		}
		mtu := mtuAt(cfg, dev, vid)
		if mtu == 0 {
			mtu = 1500
		}
		if link.Attrs().MTU != mtu {
			if err := netlink.LinkSetMTU(link, mtu); err != nil {
				e.lcpProblem(m.log, "lcp: set twin mtu", "iface", p.name, "host", p.host,
					"mtu", mtu, "err", err)
			} else if m.log != nil {
				m.log.Info("lcp: twin mtu follows the interface", "iface", p.name,
					"host", p.host, "from", link.Attrs().MTU, "to", mtu)
			}
		}

		want := addrsOf(cfg, dev, vid)
		if l, ok := e.lcpLeased[p.lif]; ok && l.vif == p.vif && l.addr.IsValid() {
			want = append(slices.Clone(want), l.addr)
		}
		have := haveOf(link)
		if old != nil {
			for _, a := range addrsOf(old, dev, vid) {
				if containsPrefix(want, a) || !have[a] {
					continue
				}
				if err := netlink.AddrDel(link, &netlink.Addr{IPNet: prefixIPNet(a)}); err != nil {
					e.lcpProblem(m.log, "lcp: remove twin address", "iface", p.name,
						"host", p.host, "addr", a, "err", err)
					continue
				}
				for b := range have {
					took = took || a.Addr().Is4() && b != a && b.Addr().Is4() && b.Masked() == a.Masked()
				}
			}
		}
		twins = append(twins, twinAddrs{p, link, want, have})
	}
	if took {
		var err error
		held, err = twinAddrsByLink()
		dumped = err == nil
	}
	for _, t := range twins {
		have := t.have
		if took {
			have = haveOf(t.link)
		}
		for _, a := range t.want {
			if have[a] {
				continue // AddrReplace would re-announce it to every daemon on each commit
			}
			if err := addLinkAddr(t.link, a); err != nil {
				e.lcpProblem(m.log, "lcp: add twin address", "iface", t.p.name,
					"host", t.p.host, "addr", a, "err", err)
			}
		}
	}
	if took {
		// The lease's address is back (it is among want); its default route,
		// and the record of both, are the lease sync's.
		e.lcpLeasesLocked(m, cfg)
	}
}

// lcpAddrList is netlink.AddrList; a test counts the dumps through it.
var lcpAddrList = netlink.AddrList

// twinAddrsByLink is every address in the namespace, by link index, from one
// dump, or why the dump did not complete.
func twinAddrsByLink() (byLink map[int]map[netip.Prefix]bool, err error) {
	all, err := lcpAddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return nil, err
	}
	byLink = map[int]map[netip.Prefix]bool{}
	for _, a := range all {
		pfx, ok := netlinkPrefix(a.IPNet)
		if !ok {
			continue
		}
		m := byLink[a.LinkIndex]
		if m == nil {
			m = map[netip.Prefix]bool{}
			byLink[a.LinkIndex] = m
		}
		m[pfx] = true
	}
	return byLink, nil
}

// rehomeLCPRoutesLocked moves a twin into the table its interface was just
// rebound to, taking the routes already imported through it along. Callers
// hold e.mu.
//
// A table change applies live (a rebind), so the pair kept the table it was
// built with: every route FRR or BIRD then installed on the twin landed in
// the OLD table, unresolved there, while a fresh boot put it in the new one
// and forwarded. The routes already imported are moved rather than re-read
// from Linux: they are still on the device, and Linux will not announce them
// again.
func (e *Engine) rehomeLCPRoutesLocked(m *lcpManager, p *lcpPair, table string) {
	from := p.table
	m.cntMu.Lock()
	mine := make(map[netip.Prefix]bool, len(p.routes))
	for pfx := range p.routes {
		mine[pfx] = true
	}
	// Another twin still in the old table can have imported the same prefix
	// (one RIB entry per table, prefix and source): copy it then, do not move.
	shared := map[netip.Prefix]bool{}
	for _, q := range m.pairs {
		if q == p || q.table != from {
			continue
		}
		for pfx := range q.routes {
			if mine[pfx] {
				shared[pfx] = true
			}
		}
	}
	// Which of a prefix's kernel routes is the one in use is settled per
	// table (lcp_shadow.go), and this twin is changing tables. Where that
	// matters (a prefix with more than one kernel route, or one a twin of
	// the new table mirrors too), have the kernel read again rather than work
	// out here what moved.
	reread := len(m.shadow) > 0
	for _, q := range m.byVif {
		if reread {
			break
		}
		if q == p || q.table != table {
			continue
		}
		for pfx := range q.routes {
			if mine[pfx] {
				reread = true
				break
			}
		}
	}
	p.table = table
	if reread {
		select {
		case m.sweepTrig <- "twin " + p.host + " moved to table " + table:
		default:
		}
	}
	// Which Teraplane table a kernel table's discard routes belong in follows
	// from its twins' tables (lcp_discard.go).
	m.discardTablesChanged("twin " + p.host + " moved to table " + table)
	m.cntMu.Unlock()

	var moved int
	for _, ent := range e.rib.Candidates(from) {
		if !mine[ent.Prefix] || (ent.Source != lcpSourceDynamic && ent.Source != lcpSourceStatic) {
			continue
		}
		if !shared[ent.Prefix] {
			ops := e.rib.Delete(from, ent.Prefix, ent.Source)
			e.run.Load().ApplyRoutes(ops)
			e.publishRouteEvent(ent.Source, ops)
		}
		in := rib.Entry{Table: table, Prefix: ent.Prefix, NextHop: ent.NextHop,
			NextHops: ent.NextHops, Weights: ent.Weights, Labels: ent.Labels,
			NextHopIf: ent.NextHopIf, Kind: ent.Kind, NextTable: ent.NextTable,
			Tunnel: ent.Tunnel, Source: ent.Source, Distance: ent.Distance, Metric: ent.Metric}
		ops, err := e.rib.Set(in)
		if err != nil {
			e.lcpProblem(m.log, "lcp: move an imported route to the twin's new table",
				"iface", p.name, "prefix", ent.Prefix, "table", table, "err", err)
			continue
		}
		e.run.Load().ApplyRoutes(ops)
		e.publishRouteEvent(ent.Source, ops)
		moved++
	}
	if m.log != nil {
		m.log.Info("lcp: twin follows its interface into a new table", "iface", p.name,
			"host", p.host, "from", from, "to", table, "routes", moved)
	}
}

func netlinkPrefix(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	bits, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), bits), true
}

func prefixIPNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func containsPrefix(set []netip.Prefix, p netip.Prefix) bool {
	for _, q := range set {
		if q == p {
			return true
		}
	}
	return false
}
