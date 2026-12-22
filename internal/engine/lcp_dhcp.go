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
// itself, in one function, the sync (lcpLeasesLocked), which runs from:
//
//   - dhcpSync (dhcp.go), when the runner's bell says a lease changed. Not
//     from dhcpSyncLocked, which the steps of a commit call as well: a twin is
//     not written in the middle of a commit that can still be undone;
//   - syncLinuxCPAttrsLocked (lcp_attrs.go), at the end of every commit, before
//     the twins' configured addresses are compared, and once more when taking
//     a configured address off a twin took the leased one with it;
//   - revert (engine.go), when a failed commit is undone;
//   - startLinuxCPLocked (lcp.go), when the twins are built;
//   - the retry timer (lcpLeaseRetryLocked), after the kernel refused a write
//     or a read of it failed;
//   - the re-check (lcpLeaseRecheck), which the netlink goroutine rings
//     (lcpLeaseRing, from lcpLink) when the link of a twin with a lease comes
//     back up, and when such a twin is moved to another kernel VRF: the kernel
//     flushed its routes both times, and said nothing.
//
// A twin deleted outside teraplane rings nothing: it is marked gone
// (lcpTwinGone), and holds nothing at the next sync.
//
// What the engine keeps for this, under e.mu, and gives up with the manager
// (stopLinuxCPLocked): e.lcpLeased, what each twin holds for a lease;
// e.lcpLeaseStale, what a twin still holds because the kernel refused to
// remove it; e.lcpLeaseMend, the twins whose configured addresses are to be
// looked at again after an address of a lease was taken off; e.lcpLeaseErr,
// the last warning of each twin; e.lcpLeaseRetry, the timer.
//
// Only a difference between the record and the lease is written. A sync with
// something on record first checks the record against the kernel
// (lcpVerifyLeased: one read of the addresses, one of the dhcp routes), so a
// renewal that keeps the address and the router costs two reads and no
// write: a daemon watching the twin is not told of an address it has had for
// hours.
//
// A write of the sync that the kernel refuses is a warning in the log, held to
// a line a minute for a twin (lcpLeaseReport), and a retry. It never appears in
// the result of a commit: the sync runs from a bell and a timer as well, where
// there is no commit to answer. What a commit reports of a twin's addresses is
// its own attribute sync failing to install a configured one (lcpProblem).

// Seams for tests. lcpLeaseRouteRead is the read of the kernel's dhcp routes: a
// test counts what the kernel answered, or has the read fail. lcpNow is
// time.Now: a test moves the clock. lcpAsync is `go`: a test runs on its own
// thread what would be a goroutine, because only that thread is in the network
// namespace the test made.
var (
	lcpLeaseRouteRead = (*lcpManager).leaseRouteRead
	lcpNow            = time.Now
	lcpAsync          = func(f func()) { go f() } // a test runs it where it stands, in its namespace
)

// lcpLeaseAddrAdd, lcpLeaseAddrDel, lcpLeaseRouteAdd and lcpLeaseRouteDel are
// the four writes of a lease to a twin, and lcpAfterFunc the timer of their
// retry; a test has the kernel refuse one, and fires the timer itself, on its
// own thread.
var (
	lcpLeaseAddrAdd  = addLinkAddr
	lcpLeaseAddrDel  = netlink.AddrDel
	lcpLeaseRouteAdd = netlink.RouteAdd
	lcpLeaseRouteDel = netlink.RouteDel
	lcpAfterFunc     = func(d time.Duration, f func()) lcpTimer { return time.AfterFunc(d, f) }
)

// lcpTimer is what the retry needs of a *time.Timer.
type lcpTimer interface{ Stop() bool }

// A write the kernel refused is tried again after lcpLeaseRetryMin, and after
// twice as long each time it is refused again, up to lcpLeaseRetryMax.
const (
	lcpLeaseRetryMin = 2 * time.Second
	lcpLeaseRetryMax = 30 * time.Second
)

// lcpLeaseHandle opens the netlink socket the dhcp routes are read through, and
// lcpLeaseStrict sets strict checking on it; a test has either fail, and stands
// in for a kernel that has no strict checking.
var (
	lcpLeaseHandle = func() (*netlink.Handle, error) { return netlink.NewHandle(unix.NETLINK_ROUTE) }
	lcpLeaseStrict = func(h *netlink.Handle) error { return h.SetStrictCheck(true) }
)

// lcpRead is how a read of the kernel's dhcp routes ended.
type lcpRead int

const (
	lcpReadOK     lcpRead = iota // the routes are the kernel's dhcp routes, all of them
	lcpReadFailed                // it failed or was interrupted this time: the next may not
	lcpReadNone                  // this kernel cannot be asked (no strict checking): none will
)

// leaseRouteRead is every IPv4 route of protocol dhcp, in every table: one
// request, and the kernel picks them. It does so only for a socket with strict
// checking (Linux 4.20): without it the kernel ignores what a dump asks for
// and answers with every route of every table, a full table of a BGP router
// read under the engine lock at each renewal. The package's own sockets are
// left as they are (strict checking refuses requests the rest of linux-cp
// makes), so the manager keeps a socket of its own for this, opened at the
// first read and closed with it (leaseClose).
//
// A read that cannot be made says which kind: one that failed this time (the
// socket would not open, strict checking was refused for another reason than
// the kernel having none, the dump was interrupted), with the error, after
// which the caller keeps what it recorded, says so and reads again soon; and
// a kernel that has no strict checking, which is said once per linux-cp
// manager and where no read is ever made.
func (m *lcpManager) leaseRouteRead() ([]netlink.Route, lcpRead, error) {
	if m.leaseNoStrict {
		return nil, lcpReadNone, nil
	}
	if m.leaseNL == nil {
		h, err := lcpLeaseHandle()
		if err != nil {
			return nil, lcpReadFailed, fmt.Errorf("open a netlink socket: %w", err) // the next sync opens it
		}
		if err := lcpLeaseStrict(h); err != nil {
			h.Close()
			if !errors.Is(err, unix.ENOPROTOOPT) {
				// Not the kernel saying it has no such option.
				return nil, lcpReadFailed, fmt.Errorf("set strict checking on a netlink socket: %w", err)
			}
			m.leaseNoStrict = true
			if m.log != nil {
				m.log.Warn("lcp: this kernel has no strict checking of netlink dumps (Linux 4.20), so the routes of protocol dhcp cannot be read without reading every route: "+
					"the default route of a lease on a twin is not verified on this kernel. After the twin's link went down and up, or the route was removed by hand, "+
					"it returns only when the lease's address or router or the twin's table changes, or the twin is rebuilt", "err", err)
			}
			return nil, lcpReadNone, nil
		}
		m.leaseNL = h
	}
	// The protocol goes to the kernel in the request's header; the mask names
	// the table alone, and unspecified, so that the library hands over every
	// route the kernel answered with, of every table, unfiltered.
	var rs []netlink.Route
	err := m.leaseNL.RouteListFilteredIter(netlink.FAMILY_V4,
		&netlink.Route{Protocol: unix.RTPROT_DHCP, Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE,
		func(r netlink.Route) bool { rs = append(rs, r); return true })
	if err != nil {
		return nil, lcpReadFailed, fmt.Errorf("dump the routes: %w", err)
	}
	return rs, lcpReadOK, nil
}

// leaseClose closes the socket leaseRouteRead opened. Caller holds e.mu.
func (m *lcpManager) leaseClose() {
	if m.leaseNL != nil {
		m.leaseNL.Close()
		m.leaseNL = nil
	}
}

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
// holds no default route, and addr when the address left the twin and the
// route did not (another address of the twin has the gateway in its network).
//
// An entry of e.lcpLeaseStale is one thing the kernel would not remove: an
// address or a default route, never both. Each is removed, and can be refused
// again, by itself.
type lcpLease struct {
	vif    int // the twin's ifindex: a rebuilt twin is another device and holds nothing
	addr   netip.Prefix
	router netip.Addr
	ktable uint32 // the kernel table of the default route
}

// errLCPNoTable is said when a twin could take the default route of its lease
// but sits in a kernel table teraplane cannot name.
var errLCPNoTable = errors.New("no kernel table to name for the default route (the twin is enslaved to a device that is not a VRF): the address is on the twin, the default route is not")

// lcpKernelTableOwner is the table of teraplane a kernel table belongs to. The
// kernel's main table is teraplane's main: a twin is in it unless an operator
// enslaved it to a kernel VRF, so the twins of every other table of teraplane
// sit there too until they are given one. A VRF's table has no owner that
// anything names (the configuration does not say which kernel VRF goes with
// which table; the twins in it do), so none is claimed for it.
func lcpKernelTableOwner(kt uint32) (table string, ok bool) {
	return "main", kt == unix.RT_TABLE_MAIN
}

// lcpLeaseWant is what the leases and eff ask each twin to hold. ktable is the
// kernel table each twin is in (kernelTable).
//
// A default route is asked for the twin of the lease the RIB would take it
// from if only the leases of twins counted (dhcpDefaults): one per table of
// teraplane. The kernel gets one per kernel table, and two tables of teraplane
// can be one table of the kernel: the twins of a table with no kernel VRF sit
// in the kernel's main table. Of the leases that meet in one kernel table, the
// one of the table that kernel table belongs to (lcpKernelTableOwner) has the
// default, whatever its interface is called: the host's own traffic follows
// the kernel's main table, and that is teraplane's main, not the uplink of
// another table that happens to sort first. Among leases with the same claim
// the first interface has it, as in the RIB, and when the owner's lease ends
// the next takes over.
//
// A router outside the leased network is the RIB's to resolve, and the kernel
// would refuse it. soft is what is said of a twin's default route that no
// retry mends: why a twin that wanted one does not have it, and that a twin
// has it in a kernel table that belongs to another table. It is worked out
// before anything is written, so it speaks of the route that is selected for a
// kernel table, not of one that is installed: the write can still be refused.
func (e *Engine) lcpLeaseWant(eff *config.Config, pairs []*lcpPair, ktable map[*lcpPair]uint32) (want map[config.LogicalIf]lcpLease, soft map[config.LogicalIf]error) {
	want, soft = map[config.LogicalIf]lcpLease{}, map[config.LogicalIf]error{}
	twinned := map[config.LogicalIf]dhcp.Lease{}
	for _, p := range pairs {
		if l, ok := e.dhcpLeases[p.lif]; ok {
			twinned[p.lif] = l
		}
	}
	routed := map[config.LogicalIf]string{} // the table of teraplane each default is for
	for _, d := range dhcpDefaults(eff, twinned) {
		routed[d.lif] = d.table
	}
	owns := func(p *lcpPair) bool {
		owner, ok := lcpKernelTableOwner(ktable[p])
		return ok && owner == routed[p.lif]
	}
	// has is the twin that has the default route of each kernel table.
	has := map[uint32]*lcpPair{}
	for _, p := range pairs {
		l, kt := twinned[p.lif], ktable[p]
		if _, ok := routed[p.lif]; !ok || kt == 0 || !l.Addr.Masked().Contains(l.Router) {
			continue
		}
		if q := has[kt]; q == nil || owns(p) && !owns(q) {
			has[kt] = p
		}
	}
	for _, p := range pairs {
		l, ok := twinned[p.lif]
		if d, _ := dhcpConfigured(eff, p.lif); !ok || d == nil {
			continue
		}
		w := lcpLease{vif: p.vif, addr: l.Addr}
		if table, ok := routed[p.lif]; ok {
			kt := ktable[p]
			owner, owned := lcpKernelTableOwner(kt)
			switch {
			case !l.Addr.Masked().Contains(l.Router):
				soft[p.lif] = fmt.Errorf("the router %s is outside the leased network %s: the RIB resolves it, the kernel would refuse the route; the address is on the twin, the default route is not", l.Router, l.Addr.Masked())
			case kt == 0:
				soft[p.lif] = errLCPNoTable
			case has[kt] != p:
				soft[p.lif] = fmt.Errorf("the default route of table %s is in the RIB and not in the kernel: this twin is in kernel table %d, which has one default route of a lease, and the one selected for it is table %s's, on %s. "+
					"The address is on the twin. For a default route of its own in the kernel, put the twins of table %s in a kernel VRF (ip link set %s master <vrf>)",
					table, kt, routed[has[kt].lif], has[kt].host, table, p.host)
			default:
				w.router, w.ktable = l.Router, kt
				if owned && owner != table {
					soft[p.lif] = fmt.Errorf("the default route of table %s is selected as the default route of kernel table %d, which is table %s's: no lease of table %s gives one, and this twin is in that kernel table for want of a kernel VRF. "+
						"What the host itself sends follows it. To keep it apart, put the twins of table %s in a kernel VRF (ip link set %s master <vrf>)",
						table, kt, owner, owner, table, p.host)
				}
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
// is still there is not announced again.
//
// The route is looked for as it was written, gateway included: a dhcp default
// at the same metric through another gateway, on the same twin and table, is
// somebody else's and does not stand in for ours. The read is of the routes of
// protocol dhcp alone (leaseRouteRead), so a default with a lower metric, which
// is what a route lookup would answer with, hides nothing.
//
// A read that fails is not believed either way: of the addresses or of the
// routes, it leaves the record as it is and is handed back (addrErr,
// routeErr), for the caller to say and to read again by the retry timer.
// A route is dropped from the record only by a read that did not find it: not
// because the read failed, and not because its address left the twin (the
// kernel keeps the route when another address of the twin has the gateway in
// its network). A record that outlives its route costs a deletion the kernel
// answers with "no such route"; a route that outlives its record is never
// removed.
//
// Where the routes cannot be read at all (no strict checking) the record is
// all there is, and it is not second-guessed: a default the kernel flushed
// when the twin's link went down, or with a primary address whose removal
// took the leased one along, stays recorded and missing until the lease or
// the configuration changes what the twin should hold. That is the limit of
// such a kernel, said once per linux-cp manager in the log (leaseRouteRead),
// and no error here.
func lcpVerifyLeased(m *lcpManager, cur map[*lcpPair]lcpLease, addrs *lcpAddrRead) (addrErr, routeErr error) {
	routed, addressed := false, false
	for _, c := range cur {
		routed = routed || c.router.IsValid()
		addressed = addressed || c.addr.IsValid()
	}
	if addressed {
		if held, ok := addrs.get(); ok {
			for p, c := range cur {
				if c.addr.IsValid() && !held[p.vif][c.addr] {
					c.addr = netip.Prefix{}
					cur[p] = c
				}
			}
		} else {
			addrErr = addrs.err
		}
	}
	if !routed {
		return addrErr, nil
	}
	rs, how, err := lcpLeaseRouteRead(m)
	if how != lcpReadOK {
		return addrErr, err // nil where the kernel cannot be asked
	}
	type key struct {
		vif, table int
		gw         netip.Addr
	}
	have := map[key]bool{}
	for i := range rs {
		if gw, ok := netip.AddrFromSlice(rs[i].Gw); ok && lcpOurDefault(&rs[i]) {
			have[key{rs[i].LinkIndex, rs[i].Table, gw.Unmap()}] = true
		}
	}
	for p, c := range cur {
		if c.router.IsValid() && !have[key{p.vif, int(c.ktable), c.router}] {
			c.router, c.ktable = netip.Addr{}, 0
			cur[p] = c
		}
	}
	return addrErr, nil
}

// lcpLeasesLocked makes every twin hold what its lease asks, and writes only
// the difference. What the kernel refuses is logged once and not recorded, and
// tried again: by the next sync (a renewal with another address, a commit), and
// by a timer (lcpLeaseRetryLocked), because a renewal that changes nothing
// rings no bell and a twin would stay without its address or route until the
// next commit. A twin that holds what it should is read (lcpVerifyLeased) and
// not written.
//
// What could not be removed is kept apart (e.lcpLeaseStale) and removed by a
// later sync: the record of what the twin holds now does not forget what it
// still holds from before. Caller holds e.mu.
func (e *Engine) lcpLeasesLocked(m *lcpManager, eff *config.Config) {
	e.lcpLeasesReadLocked(m, eff, &lcpAddrRead{})
}

// lcpAddrRead is one read of every address in the namespace
// (twinAddrsByLink), made when first asked for and shared by the check of the
// leases and the attribute sync of a commit that follows it: a commit reads
// the addresses once, not twice.
type lcpAddrRead struct {
	held map[int]map[netip.Prefix]bool
	ok   bool  // the read completed
	err  error // why it did not
	read bool  // it was made
}

func (r *lcpAddrRead) get() (map[int]map[netip.Prefix]bool, bool) {
	if !r.read {
		r.held, r.err = twinAddrsByLink()
		r.ok, r.read = r.err == nil, true
	}
	return r.held, r.ok
}

// added notes an address written since the read.
func (r *lcpAddrRead) added(vif int, a netip.Prefix) {
	if !r.read || !r.ok {
		return
	}
	if r.held[vif] == nil {
		r.held[vif] = map[netip.Prefix]bool{}
	}
	r.held[vif][a] = true
}

// removed forgets the read: an address that leaves a link can take others
// with it (the secondaries of a primary), so the next one to ask reads again.
func (r *lcpAddrRead) removed() { *r = lcpAddrRead{} }

// lcpLeasesReadLocked is lcpLeasesLocked with the read of the twins'
// addresses handed in, and left as the twins are when it returns. Caller holds
// e.mu.
//
// It works twin by twin through the same phases, in this order:
//
//  1. the twins: those that are there, by name, and the records of those that
//     are not any more forgotten;
//  2. want: what the leases and the configuration ask each twin to hold
//     (lcpLeaseWant);
//  3. adopt: what an earlier sync could not remove and the lease asks for again
//     goes back into what the twin holds (cur); the rest is still to remove;
//  4. remove what was still to remove, before the kernel is read;
//  5. verify: what is on record and not in the kernel is dropped from cur
//     (lcpVerifyLeased), and a read that failed is noted;
//  6. remove what the twin holds and the lease no longer asks for, the route
//     before its address; what the kernel will not remove becomes e.lcpLeaseStale;
//  7. add what the lease asks for and the twin does not hold, the address
//     before its route, and write the record (e.lcpLeased);
//  8. mend: put back the configured addresses the kernel took with an address
//     that was removed;
//  9. report each twin (lcpLeaseReport), ask for a re-read of the kernel's
//     routes if an address left, and set or end the retry.
//
// One function and not nine: the phases share what a sync knows of each twin
// (want, cur, what is owed, the first error, whether anything was refused),
// and each reads what the one before left there.
func (e *Engine) lcpLeasesReadLocked(m *lcpManager, eff *config.Config, addrs *lcpAddrRead) {
	if m == nil || eff == nil {
		return
	}
	if len(e.dhcpLeases) == 0 && len(e.lcpLeased) == 0 && len(e.lcpLeaseStale) == 0 && len(e.lcpLeaseMend) == 0 {
		e.lcpLeaseRetryLocked(m, false)
		return // a router with no lease pays nothing at a commit
	}
	// Phase 1, the twins.
	pairs := make([]*lcpPair, 0, len(m.pairs))
	ktable := make(map[*lcpPair]uint32, len(m.pairs))
	m.cntMu.Lock()
	for _, p := range m.pairs {
		if !p.gone { // a twin deleted outside teraplane holds nothing
			pairs = append(pairs, p)
			ktable[p] = p.kernelTable()
		}
	}
	m.cntMu.Unlock()
	slices.SortFunc(pairs, func(a, b *lcpPair) int {
		return cmp.Or(cmp.Compare(a.lif.Device, b.lif.Device), cmp.Compare(a.lif.VLAN, b.lif.VLAN))
	})
	twin := make(map[config.LogicalIf]bool, len(pairs))
	for _, p := range pairs {
		twin[p.lif] = true
	}
	for lif := range e.lcpLeased { // a twin that went took its addresses with it
		if !twin[lif] {
			delete(e.lcpLeased, lif)
			delete(e.lcpLeaseErr, lif)
		}
	}
	for lif := range e.lcpLeaseStale {
		if !twin[lif] {
			delete(e.lcpLeaseStale, lif)
		}
	}
	for lif := range e.lcpLeaseMend {
		if !twin[lif] {
			delete(e.lcpLeaseMend, lif)
		}
	}
	// Phase 2, want.
	want, soft := e.lcpLeaseWant(eff, pairs, ktable)
	// Phase 3, adopt.
	cur := map[*lcpPair]lcpLease{}
	stale := map[*lcpPair][]lcpLease{}
	for _, p := range pairs {
		c := lcpLease{}
		if have, ok := e.lcpLeased[p.lif]; ok && have.vif == p.vif {
			c = have
		}
		// What an earlier sync could not remove and the lease asks for again
		// is held, not owed: the check below says whether it is still there.
		w, wants := want[p.lif]
		configured := addrsOf(eff, p.lif.Device, p.lif.VLAN)
		for _, s := range e.lcpLeaseStale[p.lif] {
			switch {
			case s.vif != p.vif: // a rebuilt twin holds nothing
			case s.addr.IsValid() && containsPrefix(configured, s.addr):
				// The address is the configuration's now (dhcp became a
				// static address, the same one): it changed owner, and is
				// not the lease's to remove any more.
			case wants && s.addr.IsValid() && s.addr == w.addr && !c.addr.IsValid():
				c.addr = s.addr
			case wants && s.router.IsValid() && s.router == w.router && s.ktable == w.ktable && !c.router.IsValid():
				c.router, c.ktable = s.router, s.ktable
			default:
				stale[p] = append(stale[p], s)
			}
		}
		if c.addr.IsValid() || c.router.IsValid() {
			c.vif = p.vif
			cur[p] = c
		}
	}
	gone := false // an address left a twin: what the kernel dropped with it is unknown to the RIB
	errs := map[*lcpPair]error{}
	refused := false // the kernel refused a write: tried again by the timer
	fail := func(p *lcpPair, err error) {
		refused = true
		if errs[p] == nil {
			errs[p] = err
		}
	}
	// Phase 4, remove what was still to remove.
	// What an earlier sync could not remove leaves before the twins are read:
	// an address that goes can take the twin's other addresses in its network
	// with it (Linux deletes the secondaries of a primary), the one the lease
	// gives now among them, and the read below then says so.
	owed := map[*lcpPair][]lcpLease{}
	// mend notes a twin an address was taken off: the kernel removes the
	// secondaries of a primary with it, and those can be addresses of the
	// configuration, which are put back below.
	mend := func(p *lcpPair) {
		if e.lcpLeaseMend == nil {
			e.lcpLeaseMend = map[config.LogicalIf]bool{}
		}
		e.lcpLeaseMend[p.lif] = true
	}
	for _, p := range pairs {
		for _, s := range stale[p] {
			if s.router.IsValid() {
				if err := lcpLeaseDelRoute(p, s); err != nil {
					fail(p, err)
					owed[p] = append(owed[p], s)
				}
			} else if err := lcpLeaseDelAddr(p, s.addr); err != nil {
				fail(p, err)
				owed[p] = append(owed[p], s)
			} else {
				gone = true
				addrs.removed()
				mend(p)
			}
		}
	}
	// Phase 5, verify.
	// A read that failed leaves the record standing for now, and the timer
	// reads again: without it an address someone deleted or a route the kernel
	// flushed would stay recorded, and missing, until the lease or the
	// configuration changed. It is said for each twin it leaves with something
	// unchecked that the lease still asks for: what leaves below needs no check.
	addrErr, routeErr := lcpVerifyLeased(m, cur, addrs)
	for _, p := range pairs {
		c, w := cur[p], want[p.lif]
		if addrErr != nil && c.addr.IsValid() && c.addr == w.addr {
			fail(p, fmt.Errorf("read the addresses of the twins, so whether %s is still there is not known: %w", c.addr, addrErr))
		}
		if routeErr != nil && c.router.IsValid() && c.router == w.router && c.ktable == w.ktable && c.addr == w.addr {
			fail(p, fmt.Errorf("read the routes of protocol dhcp, so whether the default route via %s is still there is not known: %w", c.router, routeErr))
		}
	}
	// Phase 6, remove.
	// What leaves first, so that a renewal with another address never has two
	// and a route never outlives the address it goes through.
	for _, p := range pairs {
		c := cur[p]
		w, wants := want[p.lif]
		if c.router.IsValid() && (!wants || w.router != c.router || w.ktable != c.ktable || w.addr != c.addr) {
			if err := lcpLeaseDelRoute(p, c); err != nil {
				fail(p, err)
				owed[p] = append(owed[p], lcpLease{vif: p.vif, router: c.router, ktable: c.ktable})
			}
			c.router, c.ktable = netip.Addr{}, 0
		}
		if c.addr.IsValid() && (!wants || w.addr != c.addr) {
			if containsPrefix(addrsOf(eff, p.lif.Device, p.lif.VLAN), c.addr) {
				// The configuration has this very address now: it stays, as
				// the configuration's.
			} else if err := lcpLeaseDelAddr(p, c.addr); err != nil {
				fail(p, err)
				owed[p] = append(owed[p], lcpLease{vif: p.vif, addr: c.addr})
			} else {
				gone = true
				addrs.removed()
				mend(p)
			}
			c.addr = netip.Prefix{}
		}
		cur[p] = c
		if len(owed[p]) == 0 {
			delete(e.lcpLeaseStale, p.lif)
			continue
		}
		if e.lcpLeaseStale == nil {
			e.lcpLeaseStale = map[config.LogicalIf][]lcpLease{}
		}
		e.lcpLeaseStale[p.lif] = owed[p]
	}
	// Phase 7, add.
	// before and held are each twin's record as this sync found and leaves it:
	// what is said of the sync is said once everything in it was tried.
	// back is what the record had all along and this sync wrote again: the
	// address someone deleted, the route the kernel flushed.
	before, held, back := map[*lcpPair]lcpLease{}, map[*lcpPair]lcpLease{}, map[*lcpPair]lcpLease{}
	for _, p := range pairs {
		c := cur[p]
		w, wants := want[p.lif]
		was := e.lcpLeased[p.lif]
		if was.vif != p.vif {
			was = lcpLease{vif: p.vif} // a rebuilt twin held nothing, and so did one with no record
		}
		again := lcpLease{vif: p.vif}
		if wants && c.addr != w.addr {
			if err := lcpLeaseAddrAdd(lcpTwinLink(p), w.addr); err != nil {
				fail(p, fmt.Errorf("add %s: %w", w.addr, err))
			} else {
				c.addr = w.addr
				addrs.added(p.vif, w.addr)
				if was.addr == w.addr {
					again.addr = w.addr
				}
			}
		}
		// The kernel takes a gateway only on a network the twin has: the route
		// goes in last, and not at all while the address is not on the twin.
		// A gateway that another address of the twin happens to reach would
		// take the route without the address the lease gave for it.
		// A route is written only when the record has none: a write the
		// kernel refuses says nothing about a route that is installed, so no
		// refusal ever takes a route out of the record.
		if w.router.IsValid() && !c.router.IsValid() && c.addr == w.addr {
			// Named before the route exists, so that its notification is
			// skipped (lcpParse). The name is taken back when the kernel
			// refuses the route: one of that description is then somebody
			// else's.
			id := lcpLeaseRouteID{w.ktable, w.router}
			fresh := p.leaseRouteClaim(id)
			if err := lcpLeaseRouteAdd(lcpDefaultRoute(p, w)); err != nil {
				if fresh {
					p.leaseRouteDisown(id)
				}
				fail(p, fmt.Errorf("add the default route via %s: %w", w.router, err))
			} else {
				c.router, c.ktable = w.router, w.ktable
				if was.addr == w.addr && was.router == w.router && was.ktable == w.ktable {
					again.router, again.ktable = w.router, w.ktable
				}
			}
		}
		if errs[p] == nil {
			errs[p] = soft[p.lif]
		}
		c.vif = p.vif
		before[p], held[p], back[p] = was, c, again
		if c.addr.IsValid() || c.router.IsValid() {
			if e.lcpLeased == nil {
				e.lcpLeased = map[config.LogicalIf]lcpLease{}
			}
			e.lcpLeased[p.lif] = c
		} else {
			delete(e.lcpLeased, p.lif)
		}
		// A twin with a lease has its link and its VRF followed (lcpLink).
		p.lease.Store(wants || c.addr.IsValid() || c.router.IsValid() || len(e.lcpLeaseStale[p.lif]) > 0)
	}
	// Phase 8, mend.
	// The configured addresses of the twins an address was taken off, now or
	// in a sync that could not finish this: whichever of them the kernel
	// removed with it is put back.
	for _, p := range pairs {
		if !e.lcpLeaseMend[p.lif] {
			continue
		}
		on, ok := addrs.get()
		done := true
		for _, a := range addrsOf(eff, p.lif.Device, p.lif.VLAN) {
			if ok && on[p.vif][a] {
				continue
			}
			if err := lcpLeaseAddrAdd(lcpTwinLink(p), a); err != nil {
				done = false
				fail(p, fmt.Errorf("put back the configured %s, which left with the lease's address: %w", a, err))
				continue
			}
			addrs.added(p.vif, a)
		}
		if done {
			delete(e.lcpLeaseMend, p.lif)
		}
	}
	// Phase 9, report.
	// Said last, and through the one report that holds a refusal to a line a
	// minute: this runs from a timer as well as from a commit, and a refusal
	// repeated by every retry is not a list of problems for the next commit
	// to show.
	for _, p := range pairs {
		e.lcpLeaseReport(m, p, before[p], held[p], back[p], errs[p])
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
	e.lcpLeaseRetryLocked(m, refused)
}

// lcpLeaseDelRoute takes the default route l names off the twin. One that is
// not there is no failure.
func lcpLeaseDelRoute(p *lcpPair, l lcpLease) error {
	err := lcpLeaseRouteDel(lcpDefaultRoute(p, l))
	if err == nil || errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENODEV) {
		return nil
	}
	return fmt.Errorf("remove the default route via %s: %w", l.router, err)
}

// lcpLeaseDelAddr takes a off the twin. One that is not there is no failure.
func lcpLeaseDelAddr(p *lcpPair, a netip.Prefix) error {
	err := lcpLeaseAddrDel(lcpTwinLink(p), &netlink.Addr{IPNet: prefixIPNet(a)})
	if err == nil || errors.Is(err, unix.EADDRNOTAVAIL) || errors.Is(err, unix.ENODEV) {
		return nil
	}
	return fmt.Errorf("remove %s: %w", a, err)
}

// lcpLeaseRetryLocked sets the timer that writes the leases to the twins again
// after the kernel refused a write, or ends it when none was refused. One
// timer for all twins: a refusal while it runs waits for it, and each time it
// fires into another the wait doubles, from lcpLeaseRetryMin to
// lcpLeaseRetryMax. What it writes is worked out again when it fires, from the
// leases and the configuration as they are then. It is stopped with the
// manager (stopLinuxCPLocked: a commit that rebuilds linux-cp, and shutdown),
// and one that fired meanwhile finds another manager and does nothing. Caller
// holds e.mu.
func (e *Engine) lcpLeaseRetryLocked(m *lcpManager, refused bool) {
	if !refused {
		if e.lcpLeaseRetry != nil {
			e.lcpLeaseRetry.Stop()
			e.lcpLeaseRetry = nil
		}
		e.lcpLeaseRetryIn = 0
		return
	}
	if e.lcpLeaseRetry != nil {
		return
	}
	e.lcpLeaseRetryIn = min(max(2*e.lcpLeaseRetryIn, lcpLeaseRetryMin), lcpLeaseRetryMax)
	var own lcpTimer
	own = lcpAfterFunc(e.lcpLeaseRetryIn, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		// Only as the timer that is set: one that fired and was replaced
		// while it waited for the lock leaves the new one alone.
		if e.lcpLeaseRetry != own {
			return
		}
		e.lcpLeaseRetry = nil
		if a := e.active.Load(); a != nil && e.lcp == m {
			e.lcpLeasesLocked(m, a.Effective)
		}
	})
	e.lcpLeaseRetry = own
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

// lcpLeaseRouteID is what tells the default route of a lease from another
// route of its shape (lcpOurDefault) on the same twin: the kernel table it is
// in and its gateway.
type lcpLeaseRouteID struct {
	table uint32
	gw    netip.Addr
}

// lcpLeaseRoutesKept bounds the routes a twin is remembered to have held: a
// lease that moves between routers does not grow the list. A route that is
// kept is skipped by the importer also when another process later creates the
// identical one (same twin, table, gateway, protocol dhcp, metric 254): the two
// cannot be told apart, and the notifications of ours may still be on their
// way.
const lcpLeaseRoutesKept = 16

// leaseRouteClaim names id as a default route of a lease on this twin, and
// reports whether it was not named before. The one written last is at the
// end, and what does not fit leaves from the front. Under e.mu; the importer
// reads the list without it, so each change is a new list.
func (p *lcpPair) leaseRouteClaim(id lcpLeaseRouteID) (fresh bool) {
	var ids []lcpLeaseRouteID
	if old := p.leaseRoutes.Load(); old != nil {
		ids = slices.Clone(*old)
	}
	i := slices.Index(ids, id)
	if i >= 0 {
		ids = slices.Delete(ids, i, i+1)
	}
	ids = append(ids, id)
	if len(ids) > lcpLeaseRoutesKept {
		ids = ids[len(ids)-lcpLeaseRoutesKept:]
	}
	p.leaseRoutes.Store(&ids)
	return i < 0
}

// leaseRouteDisown takes back a claim whose route the kernel refused. Under
// e.mu.
func (p *lcpPair) leaseRouteDisown(id lcpLeaseRouteID) {
	old := p.leaseRoutes.Load()
	if old == nil {
		return
	}
	ids := slices.DeleteFunc(slices.Clone(*old), func(x lcpLeaseRouteID) bool { return x == id })
	p.leaseRoutes.Store(&ids)
}

// lcpLeaseDefault reports whether r is a default route lcpLeasesLocked put on a
// twin. The importer skips it, in a burst, a replace and a dump alike
// (lcpParse): it would come back into the RIB as a route of the daemon on the
// twin, at distance 20 where the lease's own is 254 and `no-default-route`
// could not turn it off, and its withdrawal would take a daemon's own default
// with it.
//
// A route is the lease's by what it is, not by where it is: the shape
// (lcpOurDefault), and the table and gateway of a route this twin was given.
// One the kernel refused is not among those, so a dhcp default at metric 254
// that somebody else puts on the twin, then or later, is imported like any
// other. One that was installed stays named after it is removed, for as long
// as it is among the last lcpLeaseRoutesKept this twin was given: its
// notifications can still be on their way from the kernel.
func lcpLeaseDefault(m *lcpManager, r *netlink.Route) bool {
	p := m.byVif[r.LinkIndex]
	if p == nil || !lcpOurDefault(r) {
		return false
	}
	ids := p.leaseRoutes.Load()
	gw, ok := netip.AddrFromSlice(r.Gw)
	return ids != nil && ok && slices.Contains(*ids, lcpLeaseRouteID{uint32(r.Table), gw.Unmap()})
}

// lcpTwinLink names a twin to netlink by its index.
func lcpTwinLink(p *lcpPair) netlink.Link {
	return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: p.vif, Name: p.host}}
}

// lcpLeaseReport logs what a sync did for one twin. At Info, each with a
// message of its own: a change of what the twin holds for the lease (old is the
// record the sync found, now the one it leaves, both of this twin), and what
// the sync wrote again that the record had all along (back). At Warn, within
// the limits above: what the kernel refused, what could not be read, and why a
// twin that should have a default route has none. A change is logged also
// while a warning stands.
func (e *Engine) lcpLeaseReport(m *lcpManager, p *lcpPair, old, now, back lcpLease, err error) {
	if m.log != nil && old != now {
		m.log.Info(lcpLeaseSaysChanged, "iface", p.name, "host", p.host,
			"from", old.addr, "to", now.addr, "router-from", lcpRouterText(old.router), "router-to", lcpRouterText(now.router))
	}
	if m.log != nil && (back.addr.IsValid() || back.router.IsValid()) {
		m.log.Info(lcpLeaseSaysBack, "iface", p.name, "host", p.host,
			"addr", back.addr, "router", lcpRouterText(back.router))
	}
	if err == nil {
		delete(e.lcpLeaseErr, p.lif)
		return
	}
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
		m.log.Warn(lcpLeaseSaysNot, "iface", p.name, "host", p.host, "err", err)
	}
}

// What lcpLeaseReport says. Lab 574 counts the first two.
const (
	lcpLeaseSaysChanged = "lcp: twin follows the dhcp lease"
	lcpLeaseSaysBack    = "lcp: twin has what the dhcp lease gives again"
	lcpLeaseSaysNot     = "lcp: twin does not follow the dhcp lease"
)

// lcpRouterText is a router for the log: empty when there is none, as an
// address that is none prints.
func lcpRouterText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// lcpLeaseRing asks for lcpLeaseRecheck, once however often it is rung before
// that runs. From the netlink goroutine.
func (e *Engine) lcpLeaseRing(m *lcpManager) {
	if m.leaseRecheckPending.CompareAndSwap(false, true) {
		lcpAsync(func() { e.lcpLeaseRecheck(m) })
	}
}

// lcpLeaseRecheck is lcpLeasesLocked for a twin whose link came back up (Linux
// flushed its IPv4 routes, ours among them, and said nothing) or that moved to
// another kernel table (the same flush, and the default route belongs in the
// new table). It runs on its own goroutine, one at a time: the netlink
// goroutine rings it.
func (e *Engine) lcpLeaseRecheck(m *lcpManager) {
	e.mu.Lock()
	defer e.mu.Unlock()
	// The manager's own flag: a re-check queued for a manager a commit has
	// replaced since must not stand in for one the new manager asks for.
	m.leaseRecheckPending.Store(false)
	if a := e.active.Load(); a != nil && e.lcp == m {
		e.lcpLeasesLocked(m, a.Effective)
	}
}
