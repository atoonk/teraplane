package engine

// Kernel discard routes.
//
// `ip route add blackhole P` is how a routing daemon holds the aggregate it
// announces (FRR's `ip route P Null0`, BIRD's `route P blackhole`), and how a
// remotely triggered blackhole lands in the kernel. `unreachable` and
// `prohibit` routes drop the same traffic and answer it with an ICMP error.
// None of them was imported: an import was found by the twin a route leaves
// through, and these leave through nothing. So the dataplane forwarded what
// the kernel dropped, along whatever less specific route covered it: traffic
// for the unused part of an aggregate went back out the default route, where
// the upstream returned it, until its TTL ran out.
//
// All three are imported as a discard route. What stands in for the missing
// twin is the kernel table the route is in: it lands in the Teraplane table of
// the twins that use that kernel table.

import (
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// lcpIsDiscard reports whether a kernel route drops what matches it.
func lcpIsDiscard(r *netlink.Route) bool {
	switch r.Type {
	case unix.RTN_BLACKHOLE, unix.RTN_UNREACHABLE, unix.RTN_PROHIBIT:
		return r.Family == unix.AF_INET || r.Family == unix.AF_INET6
	}
	return false
}

// kernelTable is the kernel table the twin's routes are in: main, or its VRF
// device's. 0 when there is none to name: the twin is gone, or enslaved to
// something that is not a VRF.
func (p *lcpPair) kernelTable() uint32 {
	switch {
	case p.noKTable:
		return 0
	case p.vrfTable != 0:
		return p.vrfTable
	}
	return unix.RT_TABLE_MAIN
}

// discardPair names the pair that holds the discard routes of kernel table kt:
// the twin with the lowest ifindex among those that use the table, so that the
// choice does not move. nil when no twin uses the table, and when the twins
// that do are in different Teraplane tables: nothing then says which of them
// the route is for.
//
// A real pair rather than a stand-in, because everything downstream (the
// imported sets, the shadows, a re-read) is keyed by pair.
func (m *lcpManager) discardPair(kt uint32) *lcpPair {
	m.cntMu.Lock()
	defer m.cntMu.Unlock()
	m.devless = true
	if kt == 0 {
		return nil
	}
	if p, ok := m.ktabs[kt]; ok {
		return p
	}
	var first, other *lcpPair
	for _, q := range m.byVif {
		if q.kernelTable() != kt {
			continue
		}
		switch {
		case first == nil:
			first = q
		case q.table != first.table:
			other = q
		case q.vif < first.vif:
			first = q
		}
	}
	if other != nil {
		if m.log != nil {
			m.log.Warn("lcp: kernel discard routes (blackhole, unreachable, prohibit) are not imported from this kernel table: "+
				"its twins are in different Teraplane tables, and such a route names no interface to tell which it is for. "+
				"Put the twins of each table in a kernel VRF of their own",
				"kernel_table", kt, "twin", first.host, "table", first.table, "other_twin", other.host, "other_table", other.table)
		}
		first = nil
	}
	m.ktabs[kt] = first
	return first
}

// lcpDiscardChange is lcpRouteChange for a discard route.
func lcpDiscardChange(m *lcpManager, u netlink.RouteUpdate) (*lcpPair, ephChange, bool) {
	r := u.Route
	pfx := lcpPrefix(r.Dst, r.Family)
	// A discard default route says what having no default route says, and all
	// it could add here is to override a default from another source: the
	// `unreachable default metric 4278198272` that the kernel's VRF notes have
	// an operator put in every VRF table would silence a default BGP learned
	// natively. Not imported; a replace by one still ends the route replaced.
	if !pfx.IsValid() || pfx.Bits() == 0 {
		return nil, ephChange{}, false
	}
	p := m.discardPair(uint32(r.Table))
	if p == nil {
		return nil, ephChange{}, false
	}
	src := lcpSourceDynamic
	if r.Protocol <= unix.RTPROT_STATIC {
		src = lcpSourceStatic
	}
	if u.Type == unix.RTM_DELROUTE {
		return p, ephChange{source: src, del: true, prefix: pfx}, true
	}
	return p, ephChange{source: src, route: EphemeralRoute{Prefix: pfx, Discard: true}}, true
}

// lcpMasterTable is the routing table of the VRF device with this ifindex.
// known is false when the device could not be read; a master that is not a VRF
// (a bridge, a bond) is known to have none. A variable so that tests need no
// kernel VRF.
var lcpMasterTable = func(ifindex int) (table uint32, known bool) {
	l, err := netlink.LinkByIndex(ifindex)
	if err != nil {
		return 0, false
	}
	if v, ok := l.(*netlink.Vrf); ok {
		return v.Table, true
	}
	return 0, true
}

// lcpMaster records the device a twin was enslaved to, or released from. An
// operator who keeps a kernel VRF per Teraplane table enslaves each twin to
// one (`ip link set lcp-eno2 master vrf-red`), and that is the table a daemon
// then installs the VRF's discard routes in. It reports whether the twin's
// kernel table changed. Runs on the netlink goroutine.
func (m *lcpManager) lcpMaster(p *lcpPair, master int) (moved bool) {
	var vrf uint32
	known := true
	if master != 0 {
		if vrf, known = lcpMasterTable(master); !known {
			vrf = 0
		}
	}
	m.cntMu.Lock()
	defer m.cntMu.Unlock()
	before := p.kernelTable()
	if known {
		p.master = master // otherwise the next link update asks again
	}
	p.vrfTable, p.noKTable = vrf, master != 0 && vrf == 0
	if p.kernelTable() == before {
		return false
	}
	m.discardTablesChanged("twin " + p.host + " changed kernel VRF")
	return true
}

// discardTablesChanged forgets which pair holds each kernel table's discard
// routes, after a twin changed kernel or Teraplane table or went away, and has
// the kernel read again if it holds any such route: the re-read moves them to
// where they now belong, or withdraws them. Callers hold cntMu.
func (m *lcpManager) discardTablesChanged(why string) {
	clear(m.ktabs)
	if !m.devless {
		return
	}
	select {
	case m.sweepTrig <- why:
	default: // a re-read is asked for already
	}
}
