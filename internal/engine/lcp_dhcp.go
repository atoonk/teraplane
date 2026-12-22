package engine

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dhcp"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// DHCP leases on the Linux twins.
//
// An interface with `dhcp` and `linux-cp` takes its address from the lease, and
// the router's own addresses belong on the twin: it answers ARP for them and
// terminates what is addressed to them, and a process on the host sources from
// them. A twin gets the addresses of the configuration (addrsOf), and a lease is
// not one: it arrives at run time, outside any commit. So the engine writes it
// itself, when the runner says a lease changed (dhcpSyncLocked), at every commit
// (syncLinuxCPAttrsLocked) and when the twins are built (startLinuxCPLocked).
//
// What the twin holds for a lease is recorded in e.lcpLeased, and only a
// difference between that and the lease is written: a renewal that keeps the
// address and the router costs no netlink call, and a daemon watching the twin
// is not told of an address it has had for hours.

// lcpRouteList, lcpNow and lcpAsync are netlink.RouteListFiltered, time.Now and
// `go`; a test counts the reads, moves the clock and keeps a re-check on its own
// thread, whose network namespace is the one it made.
var (
	lcpRouteList = netlink.RouteListFiltered
	lcpNow       = time.Now
	lcpAsync     = func(f func()) { go f() } // a test runs it where it stands, in its namespace
)

// A refusal is logged at most once a minute for a twin, and the same one
// again only once an hour: a lease that alternates between two routers does
// not fill the log.
const (
	lcpLeaseWarnEvery  = time.Minute
	lcpLeaseWarnRepeat = time.Hour
)

// lcpLeaseWarned is the last refusal logged for a twin.
type lcpLeaseWarned struct {
	msg string
	at  time.Time
}

// lcpDHCPMetric is the metric of the default route a lease puts on a twin: any
// route an operator or a routing daemon installs (metric 0 and 20 and up to
// 253) is preferred in the kernel, as distance 254 loses in the RIB.
const lcpDHCPMetric = 254

// lcpLease is what a twin holds because of a lease. router is invalid when it
// holds no default route.
type lcpLease struct {
	vif    int // the twin's ifindex: a rebuilt twin is another device and holds nothing
	addr   netip.Prefix
	router netip.Addr
	ktable uint32 // the kernel table of the default route
}

// errLCPNoTable is said when a twin could take the default route of its lease
// but sits in a kernel table teraplane cannot name.
var errLCPNoTable = errors.New("no kernel table to name for the default route (the twin is enslaved to a device that is not a VRF): the address is on the twin, the default route is not")

// lcpLeaseWant is what the leases and eff ask each twin to hold. The default
// route goes on the twin of the lease the RIB would take it from if only the
// leases of twins counted (dhcpDefaults), and on one twin per kernel table: two
// tables of teraplane can be one table of the kernel. A router outside the
// leased network is the RIB's to resolve, and the kernel would refuse it.
// soft is why a twin that wanted a default route does not have one.
func (e *Engine) lcpLeaseWant(m *lcpManager, eff *config.Config, pairs []*lcpPair) (want map[config.LogicalIf]lcpLease, soft map[config.LogicalIf]error) {
	want, soft = map[config.LogicalIf]lcpLease{}, map[config.LogicalIf]error{}
	twinned := map[config.LogicalIf]dhcp.Lease{}
	for _, p := range pairs {
		if l, ok := e.dhcpLeases[p.lif]; ok {
			twinned[p.lif] = l
		}
	}
	routed := map[config.LogicalIf]bool{}
	for _, d := range dhcpDefaults(eff, twinned) {
		routed[d.lif] = true
	}
	taken := map[uint32]bool{}
	for _, p := range pairs {
		l, ok := twinned[p.lif]
		if d, _ := dhcpConfigured(eff, p.lif); !ok || d == nil {
			continue
		}
		w := lcpLease{vif: p.vif, addr: l.Addr}
		if routed[p.lif] {
			m.cntMu.Lock()
			kt := p.kernelTable()
			m.cntMu.Unlock()
			switch {
			case !l.Addr.Masked().Contains(l.Router):
				soft[p.lif] = fmt.Errorf("the router %s is outside the leased network %s: the RIB resolves it, the kernel would refuse the route; the address is on the twin, the default route is not", l.Router, l.Addr.Masked())
			case kt == 0:
				soft[p.lif] = errLCPNoTable
			case !taken[kt]:
				taken[kt] = true
				w.router, w.ktable = l.Router, kt
			}
		}
		want[p.lif] = w
	}
	return want, soft
}

// lcpVerifyLeased drops from cur what the kernel no longer has: the address
// someone deleted, and the default route that went with it or with the twin's
// link going down (Linux flushes a twin's IPv4 routes then and says nothing).
// Two reads when something is recorded, none otherwise, and no write: what
// is still there is not announced again. A read that fails is not believed
// either way.
func lcpVerifyLeased(cur map[*lcpPair]lcpLease) {
	routed, addressed := false, false
	for _, c := range cur {
		routed = routed || c.router.IsValid()
		addressed = addressed || c.addr.IsValid()
	}
	if !addressed {
		return
	}
	held, ok := twinAddrsByLink()
	if ok {
		for p, c := range cur {
			if c.addr.IsValid() && !held[p.vif][c.addr] {
				cur[p] = lcpLease{vif: c.vif} // the routes went with the address
			}
		}
	}
	if !routed {
		return
	}
	rs, err := lcpRouteList(netlink.FAMILY_V4, &netlink.Route{Protocol: unix.RTPROT_DHCP, Table: unix.RT_TABLE_UNSPEC},
		netlink.RT_FILTER_PROTOCOL|netlink.RT_FILTER_TABLE)
	if err != nil {
		return
	}
	type key struct{ vif, table int }
	have := map[key]bool{}
	for i := range rs {
		if lcpOurDefault(&rs[i]) {
			have[key{rs[i].LinkIndex, rs[i].Table}] = true
		}
	}
	for p, c := range cur {
		if c.router.IsValid() && !have[key{p.vif, int(c.ktable)}] {
			c.router, c.ktable = netip.Addr{}, 0
			cur[p] = c
		}
	}
}

// lcpLeasesLocked makes every twin hold what its lease asks, and writes only
// the difference. What the kernel refuses is logged once and not recorded, so
// the next sync (a renewal, a commit) tries again. Caller holds e.mu.
func (e *Engine) lcpLeasesLocked(m *lcpManager, eff *config.Config) {
	if m == nil || eff == nil || len(e.dhcpLeases) == 0 && len(e.lcpLeased) == 0 {
		return // a router with no lease pays nothing at a commit
	}
	pairs := make([]*lcpPair, 0, len(m.pairs))
	m.cntMu.Lock()
	for _, p := range m.pairs {
		if !p.gone { // a twin deleted outside teraplane holds nothing
			pairs = append(pairs, p)
		}
	}
	m.cntMu.Unlock()
	slices.SortFunc(pairs, func(a, b *lcpPair) int {
		return cmp.Or(cmp.Compare(a.lif.Device, b.lif.Device), cmp.Compare(a.lif.VLAN, b.lif.VLAN))
	})
	for lif := range e.lcpLeased { // a twin that went took its addresses with it
		if !slices.ContainsFunc(pairs, func(p *lcpPair) bool { return p.lif == lif }) {
			delete(e.lcpLeased, lif)
			delete(e.lcpLeaseErr, lif)
		}
	}
	want, soft := e.lcpLeaseWant(m, eff, pairs)
	cur := map[*lcpPair]lcpLease{}
	for _, p := range pairs {
		if have, ok := e.lcpLeased[p.lif]; ok && have.vif == p.vif {
			cur[p] = have
		}
	}
	lcpVerifyLeased(cur)
	gone := false // an address left a twin: what the kernel dropped with it is unknown to the RIB
	errs := map[*lcpPair]error{}
	fail := func(p *lcpPair, err error) {
		if errs[p] == nil {
			errs[p] = err
		}
	}
	// What leaves first, so that a renewal with another address never has two
	// and a route never outlives the address it goes through.
	for _, p := range pairs {
		c, w := cur[p], want[p.lif]
		_, wants := want[p.lif]
		if c.router.IsValid() && (!wants || w.router != c.router || w.ktable != c.ktable || w.addr != c.addr) {
			err := netlink.RouteDel(lcpDefaultRoute(p, c))
			if err == nil || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENODEV) {
				c.router, c.ktable = netip.Addr{}, 0
			} else {
				fail(p, fmt.Errorf("remove the default route via %s: %w", c.router, err))
			}
		}
		if c.addr.IsValid() && (!wants || w.addr != c.addr) {
			err := netlink.AddrDel(lcpTwinLink(p), &netlink.Addr{IPNet: prefixIPNet(c.addr)})
			if err == nil || errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENODEV) {
				c.addr, gone = netip.Prefix{}, true
			} else {
				fail(p, fmt.Errorf("remove %s: %w", c.addr, err))
			}
		}
		cur[p] = c
	}
	for _, p := range pairs {
		c, w := cur[p], want[p.lif]
		if _, wants := want[p.lif]; wants && c.addr != w.addr {
			if err := addLinkAddr(lcpTwinLink(p), w.addr); err != nil {
				fail(p, fmt.Errorf("add %s: %w", w.addr, err))
			} else {
				c.addr = w.addr
			}
		}
		// The kernel takes a gateway only on a network the twin has: the route
		// goes in last.
		if w.router.IsValid() && !c.router.IsValid() {
			p.leaseRoute.Store(true) // before the route exists: its notification is skipped (lcpParse)
			if err := netlink.RouteAdd(lcpDefaultRoute(p, w)); err != nil {
				fail(p, fmt.Errorf("add the default route via %s: %w", w.router, err))
			} else {
				c.router, c.ktable = w.router, w.ktable
			}
		}
		if errs[p] == nil {
			errs[p] = soft[p.lif]
		}
		c.vif = p.vif
		old, had := e.lcpLeased[p.lif]
		if c.addr.IsValid() {
			if e.lcpLeased == nil {
				e.lcpLeased = map[config.LogicalIf]lcpLease{}
			}
			e.lcpLeased[p.lif] = c
		} else {
			delete(e.lcpLeased, p.lif)
		}
		e.lcpLeaseReport(m, p, old, had, c, errs[p])
	}
	if gone {
		// Linux drops the IPv4 routes of a twin that loses its last address
		// without one RTM_DELROUTE (an operator's or a daemon's route through
		// the leased network): have the kernel read again.
		select {
		case m.sweepTrig <- "a twin lost its leased address":
		default: // a re-read is asked for already, or nobody reads (a test)
		}
	}
}

// lcpDefaultRoute is the kernel route of a lease's default: as a DHCP client
// installs it, from the protocol it names, so that `ip route` says where it
// came from. Not a replace: a replace of a route linux-cp does not import reads
// as the withdrawal of the prefix it is replacing (lcpParse).
func lcpDefaultRoute(p *lcpPair, l lcpLease) *netlink.Route {
	return &netlink.Route{LinkIndex: p.vif, Gw: l.router.AsSlice(), Table: int(l.ktable),
		Protocol: unix.RTPROT_DHCP, Priority: lcpDHCPMetric}
}

// lcpOurDefault reports whether r has the shape of the default route
// lcpLeasesLocked installs: IPv4, protocol dhcp, metric lcpDHCPMetric. A DHCP
// client of the kernel installs its route with another metric (1024 and up in
// networkd and NetworkManager).
func lcpOurDefault(r *netlink.Route) bool {
	if r.Protocol != unix.RTPROT_DHCP || r.Priority != lcpDHCPMetric || r.Family == netlink.FAMILY_V6 {
		return false
	}
	if r.Dst != nil {
		if ones, _ := r.Dst.Mask.Size(); ones != 0 || !r.Dst.IP.IsUnspecified() || r.Dst.IP.To4() == nil && len(r.Dst.IP) != 0 {
			return false
		}
	}
	return len(r.Gw) == 0 || r.Gw.To4() != nil
}

// lcpLeaseDefault reports whether r is a default route lcpLeasesLocked put on a
// twin. The importer skips it, in a burst, a replace and a dump alike
// (lcpParse): it would come back into the RIB as a route of the daemon on the
// twin, at distance 20 where the lease's own is 254 and `no-default-route`
// could not turn it off, and its withdrawal would take a daemon's own default
// with it. Only a twin that carries a lease's route is concerned.
func lcpLeaseDefault(m *lcpManager, r *netlink.Route) bool {
	p := m.byVif[r.LinkIndex]
	return p != nil && p.leaseRoute.Load() && lcpOurDefault(r)
}

// lcpTwinLink names a twin to netlink by its index.
func lcpTwinLink(p *lcpPair) netlink.Link {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: p.vif, Name: p.host}}
}

// lcpLeaseReport logs what a sync did for one twin: a change at Info, a
// refusal at Warn within the limits above.
func (e *Engine) lcpLeaseReport(m *lcpManager, p *lcpPair, old lcpLease, had bool, now lcpLease, err error) {
	if err != nil {
		msg, at := err.Error(), lcpNow()
		last, seen := e.lcpLeaseErr[p.lif]
		if seen && (at.Sub(last.at) < lcpLeaseWarnEvery || msg == last.msg && at.Sub(last.at) < lcpLeaseWarnRepeat) {
			return
		}
		if e.lcpLeaseErr == nil {
			e.lcpLeaseErr = map[config.LogicalIf]lcpLeaseWarned{}
		}
		e.lcpLeaseErr[p.lif] = lcpLeaseWarned{msg, at}
		if m.log != nil {
			m.log.Warn("lcp: twin follows the dhcp lease", "iface", p.name, "host", p.host, "err", err)
		}
		return
	}
	delete(e.lcpLeaseErr, p.lif)
	if !had || old.vif != p.vif {
		old = lcpLease{} // a rebuilt twin held nothing
	}
	if m.log != nil && old != now {
		m.log.Info("lcp: twin follows the dhcp lease", "iface", p.name, "host", p.host,
			"from", old.addr, "to", now.addr)
	}
}

// lcpLeaseRecheck is lcpLeasesLocked for a twin whose link came back up: Linux
// flushed its IPv4 routes, ours among them, and said nothing. It runs on its
// own goroutine, one at a time: the netlink goroutine rings it.
func (e *Engine) lcpLeaseRecheck(m *lcpManager) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lcpLeaseRecheckPending.Store(false)
	if a := e.active.Load(); a != nil && e.lcp == m {
		e.lcpLeasesLocked(m, a.Effective)
	}
}
