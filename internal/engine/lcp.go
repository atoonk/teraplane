package engine

// Linux Control Plane wiring (Phase 1: mirror + punt + inject). For each interface
// with `linux-cp`, teraplane creates a Linux TAP carrying the interface's MAC/MTU/
// addresses, punts the interface's control-plane traffic (ARP/ND, packets for the
// router) to that TAP so an unmodified daemon (FRR/BIRD) owns it, and injects the
// frames the daemon transmits back onto the wire. Teraplane owns the interface
// config; Linux owns routes + neighbors (imported in Phase 2, internal/lcp netlink).
//
// The manager implements dataplane.Punt. It is boot-time in Phase 1 (started once
// after the runner is programmed); live reconcile-on-commit is a follow-up.
//
// A TAGGED TRUNK gets one TAP, with an ordinary Linux 802.1Q device stacked on
// it per opted-in VLAN:
//
//	lcp-eno2            the trunk twin, untagged traffic
//	├── lcp-eno2.2131   VLAN 2131 -> table main
//	└── lcp-eno2.2154   VLAN 2154 -> table red
//
// That shape falls out of what the datapath already does. A punted frame keeps
// its 802.1Q header (ethernet-input advances L3Off past the tag rather than
// stripping it), and TxRaw transmits whatever bytes the TAP produced, so the
// kernel's own VLAN layer can do the demux inbound and the tag insertion
// outbound. Neither the punt nor the inject path knows a tag exists. One TAP
// per VLAN would instead mean strip-and-insert in both, reimplementing per
// interface what Linux does for free.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/tap"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Route sources the netlink listener imports under. Static/boot routes get a lower
// distance than dynamic (BGP/OSPF) ones so a daemon withdrawal can't clobber an
// operator's Linux static; both sit around the embedded speaker's distances.
const (
	lcpSourceStatic  = "lcp-static"
	lcpSourceDynamic = "lcp"
	lcpDistStatic    = 5
	lcpDistDynamic   = 20
)

// lcpPair is one LOGICAL interface <-> Linux device mirror.
//
// A trunk's pair owns the TAP and the two goroutines that pump it. A VLAN's
// pair SHARES that TAP (its Linux device is an 802.1Q device stacked on it) and
// starts no goroutines of its own -- but it carries its own ifID, ifindex and
// VRF, which is what makes punting, route import and neighbour import land on
// the right subinterface without any change to the netlink side.
type lcpPair struct {
	name string           // display name: "eno2" or "eno2.2131"
	lif  config.LogicalIf // the logical interface this mirrors
	ifID uint16
	port uint16
	host string
	// table is the interface's VRF; imported routes land here. A commit that
	// rebinds the interface changes it (rehomeLCPRoutesLocked), so it is
	// written under e.mu AND cntMu: read it under either.
	table string
	vif   int // this device's Linux ifindex (the netlink reverse-map key)
	tap   *tap.TAP
	// mac is the port MAC this device must carry (hasMAC false on a port without
	// one). The netlink listener restores it if the host rewrites it: see lcpLink.
	mac    [6]byte
	hasMAC bool
	// ownsTAP is false for a VLAN pair: the TAP, inCh and stop below belong to
	// its trunk, and closing them here would tear down the trunk's plumbing and
	// every other VLAN on it.
	ownsTAP bool
	// vlanLink is the stacked Linux 802.1Q device (nil for a trunk pair). It is
	// deleted on teardown, BEFORE the TAP it sits on is closed.
	vlanLink netlink.Link
	inCh     chan []byte   // wire -> TAP (punt); a writer goroutine drains to tap.Write
	stop     chan struct{} // closed to stop the writer (the reader stops on tap.Shutdown)
	// writerDone is closed when lcpWriter exits. Teardown waits on it for the
	// same reason as readerDone below: Write checks the shutdown flag and then
	// calls write(2), so a writer between those two lines when Close runs
	// would write to a closed -- possibly already reused -- fd number.
	writerDone chan struct{}
	// readerDone is closed when lcpReader exits. Teardown waits on it between
	// tap.Shutdown and tap.Close: closing an fd a reader still polls hands the
	// fd number to the next open (and before Shutdown existed, an IDLE reader
	// never exited at all -- the in-flight read pinned the tun file, the name
	// stayed claimed, and the rebuild's reopen failed EBUSY, taking the whole
	// control plane down on an ordinary commit).
	readerDone chan struct{}

	// What this mirror imported: `show linux-cp` counts both sets, a resync
	// diffs against them, and routes also remembers WHICH kernel route each
	// prefix mirrors (lcpKRoute), which is how a kernel replace finds the
	// import it ended. Written only by the netlink goroutine (lcpCommit,
	// lcpNeigh), under lcpManager.cntMu; read under it by everyone else. Sets
	// (not counters) so idempotent re-adds don't double-count.
	routes map[netip.Prefix]lcpKRoute
	neighs map[netip.Addr]struct{}

	// linkFlags is the twin's IFF_UP|IFF_RUNNING|IFF_LOWER_UP as the last link
	// update reported it (linkSeen false before the first). A change means the
	// kernel may have dropped routes without saying so: see lcpLink. Touched
	// only by the netlink goroutine.
	linkFlags uint32
	linkSeen  bool

	// link is where the interface's own link state is read from, and
	// carrierOff whether the TAP's carrier was switched off to match
	// (lcp_carrier.go). A trunk pair's only: a VLAN device follows the TAP it
	// is stacked on. link is fixed at start; carrierOff is written at start
	// and then by the netlink goroutine alone.
	link       lcpLinkSrc
	carrierOff bool
	setCarrier func(on bool) error

	// The kernel table the twin's routes are in (kernelTable, lcp_discard.go):
	// master is the device it is enslaved to as last looked up, vrfTable that
	// device's table when it is a VRF, and noKTable is set when there is no
	// table to name. master belongs to the netlink goroutine; the other two
	// are written by it under cntMu.
	master   int
	vrfTable uint32
	noKTable bool

	// leaseRoutes names the default routes of DHCP leases this twin holds or
	// held, the last lcpLeaseRoutesKept of them: what the importer must skip
	// (lcpLeaseDefault, lcp_dhcp.go). Written under e.mu, each change a new
	// list; the netlink goroutine reads it without.
	leaseRoutes atomic.Pointer[[]lcpLeaseRouteID]
	// lease is set while a lease is on this twin or asked onto it: its link
	// and its VRF are then followed for it (lcpLink).
	lease atomic.Bool
	// gone is set when the device was deleted outside teraplane (lcpTwinGone):
	// the twin then holds nothing of a lease. Under cntMu.
	gone bool
}

// lcpKRoute names the kernel route an imported prefix mirrors: Linux keys a
// route by table, prefix and metric, and can hold several for one prefix.
// static is which lcp source the import landed under.
type lcpKRoute struct {
	table  uint32
	metric uint32
	static bool
}

// same reports whether o is the same kernel route, whatever source it took.
func (k lcpKRoute) same(o lcpKRoute) bool { return k.table == o.table && k.metric == o.metric }

func (k lcpKRoute) source() string {
	if k.static {
		return lcpSourceStatic
	}
	return lcpSourceDynamic
}

// lcpManager holds the TAP mirrors, routes punted frames to them, and runs the
// netlink listener that imports the routes/neighbors FRR/BIRD install on the TAPs.
// pairs is built once at boot and thereafter read-only on the hot path (PuntFrame).
type lcpManager struct {
	e      *Engine
	log    *slog.Logger
	pairs  map[uint16]*lcpPair // by logical ifID (the punt key)
	byVif  map[int]*lcpPair    // by TAP Linux ifindex (the netlink key)
	inject chan lcpInject      // all TAP readers funnel here -> a single pump -> TxRawFrames
	done   chan struct{}       // closed to stop everything startLinuxCPLocked started for it
	cntMu  sync.Mutex          // guards the per-pair routes/neighs sets + mplsLabels (observability)
	// mplsSyncMu serializes a whole AF_MPLS dump-and-apply (lcp_mpls.go).
	// The watcher loop and the post-restart replay can both call
	// lcpMplsSync, and two overlapping dumps would otherwise be able to
	// apply out of order, leaving the LFIB holding the OLDER kernel view
	// until some later netlink event happens to shake it loose.
	mplsSyncMu sync.Mutex
	// mplsLabels is the count of kernel LFIB entries currently mirrored
	// (lcp_mpls.go). Under cntMu.
	mplsLabels int
	// twins holds the EVPN twins (lcp_evpn.go), one per opted-in bridge
	// domain. Unlike pairs it is NOT fixed at start: a commit can opt a domain
	// in or out, which must not rebuild the TAPs (that would bounce every
	// routing session on the box for a change to one bridge domain). The set
	// is therefore swapped wholesale -- readers take one atomic load and get a
	// consistent, immutable snapshot; the commit path builds a fresh one. It
	// is never nil after newLCPManager.
	twins atomic.Pointer[evpnTwins]
	// twinFail records why a bridge domain has no twin (build refused or
	// failed), so `show bridge-domains` can say so instead of reporting a
	// domain that looks identical to a healthy idle one.
	twinFailMu sync.Mutex
	twinFail   map[string]string
	// evpnTrig is a doorbell, not a queue: the sync re-reads the whole FDB
	// regardless of how many events rang it.
	evpnTrig chan struct{}
	// evpnSyncMu serializes a whole FDB dump-and-apply, for the same reason
	// as mplsSyncMu.
	evpnSyncMu sync.Mutex

	// mp6 holds the hops of every IPv6 multipath route in the kernel
	// (lcp_resync.go), because Linux deletes those one hop at a time. sweepWant
	// is a pending request to re-read the kernel's routes, with its reason.
	// Both belong to the netlink goroutine alone.
	mp6       map[lcpMPKey]lcpMP
	sweepWant string
	// sweepTrig asks for the same re-read from outside the netlink goroutine,
	// with the reason: the kernel deleted a nexthop object (lcpNexthopWatch),
	// or a commit moved a twin to another table. A doorbell, like evpnTrig.
	sweepTrig chan string

	// leaseNL is the netlink socket the default routes of DHCP leases are
	// read through, with strict checking so that the kernel filters the dump
	// (leaseRouteRead, lcp_dhcp.go); nil until the first read. Under e.mu.
	leaseNL *netlink.Handle
	// leaseNoStrict: the kernel has no strict checking, and no such read is
	// made. Said once by this manager, so once more after each rebuild of
	// linux-cp. Under e.mu.
	leaseNoStrict bool
	// leaseRecheckPending: a twin's link came back up, or its VRF changed,
	// and a re-check of the leases is queued for this manager (lcp_dhcp.go).
	leaseRecheckPending atomic.Bool

	// wires maps a kernel netdev to the trunk pairs whose link it is part of
	// (lcp_carrier.go). Fixed at start.
	wires map[string][]*lcpPair
	// bonds are the trunk pairs of bonds, bondRun the runner they ask about
	// their bundle, and bondTrig that runner's doorbell: a bond's state
	// changed (lcp_carrier.go). bonds is fixed at start.
	bonds    []*lcpPair
	bondRun  atomic.Pointer[runner.Runner]
	bondTrig chan struct{}
	bondOff  func() // removes lcpBondBell from bondRun's bond hooks; written under e.mu
	// ports are the trunk pairs of ports the runner reads the link of itself
	// (dpdk, memif, vhost-user), linkRun the runner they ask, linkTrig its
	// doorbell (a raw reading changed) and linkOff the removal of that
	// doorbell from it (lcp_carrier.go). ports is fixed at start; linkOff is
	// written under e.mu.
	ports    []*lcpPair
	linkRun  atomic.Pointer[runner.Runner]
	linkTrig chan struct{}
	linkOff  func()

	// shadow holds the kernel routes that are NOT mirrored: Linux can hold
	// several routes for one prefix, at different metrics, and uses one
	// (lcp_shadow.go). Each is kept whole, ready to be imported when the route
	// in use goes away. Empty on most routers. Written by the netlink
	// goroutine, under cntMu.
	shadow map[netip.Prefix][]lcpPending

	// ktabs caches, per kernel table, the pair that holds its discard routes
	// (discardPair, lcp_discard.go); a nil entry is a table whose discard
	// routes are not imported. devless is set once the kernel has shown such
	// a route: only then does a twin changing table cost a re-read. Both
	// under cntMu.
	ktabs   map[uint32]*lcpPair
	devless bool
}

// lcpInject is one frame a TAP reader wants injected out a physical port. Every
// reader posts here so a single pump goroutine owns the runner mailbox round-trip
// (TxRawFrames -> ExecOne); multiple goroutines calling that concurrently
// serialize badly on the runner lock (one reader can starve the other).
type lcpInject struct {
	port  uint16
	frame []byte
}

// PuntFrame implements dataplane.Punt: hand a punted frame to its interface's TAP.
// Called from any worker goroutine; copies the frame (the dataplane recycles it)
// and enqueues non-blocking (control traffic; a full queue drops and retransmits).
func (m *lcpManager) PuntFrame(ifID uint16, frame []byte) {
	p := m.pairs[ifID]
	if p == nil {
		return
	}
	cp := append([]byte(nil), frame...)
	select {
	case p.inCh <- cp:
	default:
	}
}

// StartLinuxCP brings up the TAP mirrors for every linux-cp interface and attaches
// the punt sink. Boot-time, idempotent. No-op when no interface is linux-cp.
func (e *Engine) StartLinuxCP(log *slog.Logger) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lcp != nil {
		return nil
	}
	e.lcpLog = log
	e.startLinuxCPLocked(e.active.Load().Effective, e.run.Load(), log)
	e.kernelDropReconcileLocked(e.active.Load().Effective, log)
	// The failures of this build are the boot's. Left in place they were
	// drained by the first commit that did not restart the ports, and
	// reported as that commit's own.
	for _, p := range e.takeLCPProblemsLocked() {
		e.BootProblem(p)
	}
	return nil
}

// startLCPVlansLocked creates the Linux 802.1Q devices for an interface's
// opted-in VLANs, stacked on the trunk's TAP, and registers a pair for each.
//
// Each device is built to match the dataplane subinterface it mirrors: the
// parent port's MAC (which is what the dataplane stamps as the source MAC for a
// subinterface), the subinterface's effective MTU, and the subinterface's own
// addresses -- not the parent's. A device that cannot be finished is removed
// rather than left half-configured, because a netdev that exists but has no
// address is indistinguishable from a working one until a daemon fails on it.
func (e *Engine) startLCPVlansLocked(m *lcpManager, parent *lcpPair, cfg *config.Config,
	name string, ifc *config.Interface, run *runner.Runner, log *slog.Logger) {

	for _, vid := range config.SortedVIDs(ifc.VLANs) { // deterministic device creation order
		sub := ifc.VLANs[vid]
		// A double-tagged unit has no twin yet: validation refuses linux-cp on it.
		if sub == nil || sub.LinuxCP == nil || ifc.UnitInactive(vid) || vid.IsStacked() {
			continue
		}
		host := config.LinuxCPVlanHostIf(name, ifc, vid, sub)
		lif := config.LogicalIf{Device: name, VLAN: vid}
		ifID, ok := run.IfID(lif)
		if !ok {
			if log != nil {
				log.Warn("lcp: vlan is not on this runner, skipping its device",
					"iface", name, "vlan", vid, "host", host)
			}
			continue
		}
		link, err := ensureVlanLink(host, parent.tap.Ifindex(), vid.Outer())
		if err != nil {
			if log != nil {
				log.Warn("lcp: create vlan device", "iface", name, "vlan", vid,
					"host", host, "err", err)
			}
			continue
		}
		// From here on any failure removes the device: half-configured is worse
		// than absent, because absent is visible.
		fail := func(what string, err error) {
			if log != nil {
				log.Warn("lcp: "+what, "iface", name, "vlan", vid, "host", host, "err", err)
			}
			_ = netlink.LinkDel(link)
		}
		mac, hasMAC := run.MACBytes(name)
		if hasMAC {
			if err := netlink.LinkSetHardwareAddr(link, net.HardwareAddr(mac[:])); err != nil {
				fail("set vlan mac", err)
				continue
			}
		}
		mtu := sub.MTU
		if mtu == 0 {
			mtu = ifc.MTU
		}
		if mtu == 0 {
			mtu = 1500
		}
		if err := netlink.LinkSetMTU(link, mtu); err != nil {
			fail("set vlan mtu", err)
			continue
		}
		bad := false
		for _, a := range sub.Addrs {
			if err := addLinkAddr(link, a); err != nil {
				fail("add vlan address", err)
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		if err := tap.DisableDAD(host); err != nil && log != nil {
			// Best effort, as for the TAP itself: a slow first IPv6 session,
			// not a missing interface.
			log.Warn("lcp: vlan device", "iface", name, "vlan", vid, "host", host, "err", err)
		}
		if err := tap.KeepAddrOnDown(host); err != nil && log != nil {
			log.Warn("lcp: vlan device", "iface", name, "vlan", vid, "host", host, "err", err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			fail("vlan device up", err)
			continue
		}
		table := sub.Table
		if table == "" {
			table = "main"
		}
		vp := &lcpPair{
			name: fmt.Sprintf("%s.%s", name, vid), lif: lif, ifID: ifID,
			port: parent.port, host: host, table: table,
			vif: link.Attrs().Index, tap: parent.tap, ownsTAP: false, vlanLink: link,
			mac: mac, hasMAC: hasMAC,
			inCh: parent.inCh, stop: parent.stop,
			routes: map[netip.Prefix]lcpKRoute{}, neighs: map[netip.Addr]struct{}{},
		}
		m.pairs[ifID] = vp
		m.byVif[vp.vif] = vp
		if log != nil {
			log.Info("lcp: vlan mirrored to a Linux 802.1Q device", "iface", name,
				"vlan", vid, "host", host, "on", parent.host, "ifID", ifID,
				"table", table, "vif", vp.vif)
		}
	}
}

// ensureVlanLink returns the 802.1Q device named host on parentIdx with VID vid,
// creating it when absent.
//
// A device of that name may survive a crash, so an existing one is ADOPTED only
// when it is genuinely the device we would have built -- a VLAN, of this VID, on
// this parent. Anything else with the name (someone else's device, a leftover on
// a previous TAP whose ifindex has been recycled) is removed and rebuilt, rather
// than configured as though it were ours.
func ensureVlanLink(host string, parentIdx int, vid uint16) (netlink.Link, error) {
	want := &netlink.Vlan{
		LinkAttrs: netlink.LinkAttrs{Name: host, ParentIndex: parentIdx},
		VlanId:    int(vid), VlanProtocol: netlink.VLAN_PROTOCOL_8021Q,
	}
	existing, err := netlink.LinkByName(host)
	if err == nil {
		if v, ok := existing.(*netlink.Vlan); ok &&
			v.VlanId == int(vid) && v.Attrs().ParentIndex == parentIdx {
			return existing, nil // ours, and correct
		}
		if err := netlink.LinkDel(existing); err != nil {
			return nil, fmt.Errorf("%s exists and is not our vlan device, and could not be removed: %w", host, err)
		}
	}
	if err := netlink.LinkAdd(want); err != nil {
		return nil, err
	}
	return netlink.LinkByName(host)
}

// addLinkAddr puts one address on a link. Replace, not add-and-tolerate-EEXIST:
// when the device was adopted from a previous run its address is already there,
// and AddrAdd's EEXIST emits NO netlink event — so a routing daemon that missed
// the original announcement (it restarted, or its socket buffer overran) never
// learns the address at all. On the physical dual-homed lab that read as a BGP
// failure: zebra had no address for the second twin, FRR could not resolve the
// session's local address to an interface ("nexthop_set failed ... intf
// (Unknown)"), and reset every backup session just after OPEN, while `ip addr`
// showed the address the whole time. AddrReplace on an existing address emits a
// fresh RTM_NEWADDR, so adoption re-announces what it adopts.
//
// IPv6 addresses go on without duplicate address detection. The dataplane
// owns the address on the wire (it answers ND for it), so the TAP's DAD
// proves nothing -- but for the second it runs the address is tentative,
// nothing can bind to it, and a daemon that connects in that window fails
// and waits out its retry timer: measured at the IX lab, FRR's IPv6 sessions
// to the route server came up 50 s after the IPv4 ones ("nexthop_set failed",
// "bgp_getsockname() failed").
func addLinkAddr(link netlink.Link, p netip.Prefix) error {
	addr := &netlink.Addr{IPNet: &net.IPNet{
		IP:   net.IP(p.Addr().AsSlice()),
		Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen()),
	}}
	if p.Addr().Is6() {
		addr.Flags = unix.IFA_F_NODAD
	}
	return netlink.AddrReplace(link, addr)
}

// lcpOpenTAP is openTAP, a variable so a test can build a manager without
// making devices on the host.
var lcpOpenTAP = openTAP

// openTAP opens a TAP, retrying briefly while the kernel is still finishing
// with a device of the same name.
//
// Teardown waits for the old devices to disappear, so this should not normally
// have to retry -- but "the netdev is gone" and "the tun driver has released
// the name" are not the same instant, and the cost of being wrong is the whole
// Linux Control Plane failing to come back after an ordinary commit.
func openTAP(host string) (*tap.TAP, error) {
	// Generous: the bound is here to stop a hang, not to measure how long the
	// kernel takes, and losing the race means the whole Linux Control Plane
	// fails to come back from an ordinary commit.
	deadline := time.Now().Add(10 * time.Second)
	for {
		t, err := tap.Open(host)
		if err == nil || !errors.Is(err, unix.EBUSY) || time.Now().After(deadline) {
			return t, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitLinksGone blocks until none of the named links exist, or until the
// deadline. Best effort: a name still present after the wait is reported and
// the caller carries on, because a stuck teardown must not wedge a commit.
func waitLinksGone(names []string, limit time.Duration, log *slog.Logger) {
	if len(names) == 0 {
		return
	}
	deadline := time.Now().Add(limit)
	for {
		left := names[:0:0]
		for _, n := range names {
			if _, err := netlink.LinkByName(n); err == nil {
				left = append(left, n)
			}
		}
		if len(left) == 0 {
			return
		}
		if time.Now().After(deadline) {
			if log != nil {
				log.Warn("lcp: tap devices still present after teardown; "+
					"the rebuild may fail to claim their names", "devices", left)
			}
			return
		}
		names = left
		time.Sleep(5 * time.Millisecond)
	}
}

// lcpWanted is the set of interfaces that should have a TAP mirror, keyed by
// interface name with the host-side TAP name as the value. Comparing two of
// these is what tells a restart whether the linux-cp topology actually moved.
func lcpWanted(cfg *config.Config) map[string]string {
	out := map[string]string{}
	for name, ifc := range cfg.Interfaces {
		if ifc.LinuxCP == nil {
			continue
		}
		out[name] = config.LinuxCPHostIf(name, ifc)
		// VLAN mirrors are part of the topology: adding, removing or renaming
		// one has to be seen as a move, or its Linux device is never created
		// (or worse, never deleted) and its imported routes never withdrawn.
		for vid, sub := range ifc.VLANs {
			// a double-tagged unit has no twin: validation refuses linux-cp on it
			if sub == nil || sub.LinuxCP == nil || ifc.UnitInactive(vid) || vid.IsStacked() {
				continue
			}
			out[fmt.Sprintf("%s.%s", name, vid)] = config.LinuxCPVlanHostIf(name, ifc, vid, sub)
		}
	}
	// EVPN twins are deliberately NOT part of this comparison. They are
	// standalone netdevices with no relationship to the TAPs, and including
	// them meant that opting one bridge domain into EVPN rebuilt every TAP on
	// the box -- dropping every BGP and OSPF session the router was holding.
	// They get their own reconcile (reconcileEVPNTwinsLocked).
	return out
}

// lcpHave reports the interface -> host-TAP set a running manager represents.
func (m *lcpManager) lcpHave() map[string]string {
	out := map[string]string{}
	if m == nil {
		return out
	}
	for _, p := range m.pairs {
		out[p.name] = p.host
	}
	return out
}

func sameStrMap(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// stopLinuxCPLocked tears the whole Linux Control Plane down: the netlink
// listener, the inject pump, and every TAP. Callers hold e.mu.
func (e *Engine) stopLinuxCPLocked() {
	m := e.lcp
	if m == nil {
		return
	}
	if r := e.run.Load(); r != nil {
		r.SetPuntSink(nil)
		if len(m.bonds) > 0 {
			m.lcpBondDetach()
		}
	}
	m.lcpLinkDetach()
	close(m.done)
	// The EVPN twins first: deleting them is what withdraws this router's EVPN
	// routes from the fabric, and doing it before the TAPs go means bgpd still
	// has a session to withdraw them over.
	m.stopLCPEVPN()
	// VLAN devices next: they are stacked on a TAP, and deleting them after
	// their TAP is closed leaves the kernel holding a device whose parent is
	// gone. A VLAN pair shares its trunk's TAP, inCh and stop, so only the
	// owner closes those -- closing them per pair would tear down the trunk and
	// every other VLAN on it, twice.
	var vlans []string
	for _, p := range m.pairs {
		if p.vlanLink != nil {
			if err := netlink.LinkDel(p.vlanLink); err != nil && m.log != nil {
				m.log.Warn("lcp: delete vlan device", "host", p.host, "err", err)
			}
			vlans = append(vlans, p.host)
		}
	}
	// Wait for them to be GONE, not merely asked to go. A stacked VLAN device
	// holds a reference to the TAP under it, and the kernel releases that
	// asynchronously -- so closing the TAP while they are still unregistering
	// leaves the tun name claimed, and the rebuild's TUNSETIFF fails EBUSY.
	// That took out the entire mirror, trunk twin included, on any commit that
	// touched a VLAN.
	waitLinksGone(vlans, 2*time.Second, m.log)
	// TAPs in three ordered steps. (1) Shutdown wakes every parked reader --
	// closing the fd does NOT: on Linux a blocked tun read pins the file, the
	// name stays claimed, and the rebuild's reopen fails EBUSY. An IDLE tap
	// (no FRR chatter, exactly when an operator reconfigures) hit this every
	// time. (2) Wait for the readers to actually exit, so no fd is closed
	// while a poll may still use it. (3) Close, then wait for the kernel to
	// release the names -- Close only ASKS for the device's removal.
	var owners []*lcpPair
	for _, p := range m.pairs {
		if !p.ownsTAP {
			continue
		}
		close(p.stop)
		p.tap.Shutdown()
		owners = append(owners, p)
	}
	// Wait for BOTH goroutines of every TAP -- the reader parks in poll and is
	// woken by Shutdown, the writer by p.stop; closing under either is the
	// fd-reuse hazard. All of them are already woken by the loop above, so the
	// waits are independent and run CONCURRENTLY against one deadline.
	//
	// Serially, they shared the deadline instead of each having it: one slow
	// TAP consumed the whole budget and every TAP after it got a timeout of
	// zero or less, so its fd was closed under its goroutines with no wait at
	// all -- the protection silently switched itself off for every interface
	// but the first, on exactly the busy box where it matters. Concurrent, the
	// step still ends within the deadline and each TAP gets all of it.
	deadline := time.Now().Add(2 * time.Second)
	var wg sync.WaitGroup
	stuck := make(chan string, 2*len(owners))
	for _, p := range owners {
		for _, done := range []chan struct{}{p.readerDone, p.writerDone} {
			wg.Add(1)
			go func(host string, done chan struct{}) {
				defer wg.Done()
				t := time.NewTimer(time.Until(deadline))
				defer t.Stop()
				select {
				case <-done:
				case <-t.C:
					stuck <- host // bounded: a stuck teardown must not wedge a commit
				}
			}(p.host, done)
		}
	}
	wg.Wait()
	close(stuck)
	for host := range stuck {
		if m.log != nil {
			m.log.Warn("lcp: a tap goroutine did not exit; closing under it", "host", host)
		}
	}
	var closed []string
	for _, p := range owners {
		p.tap.Close()
		closed = append(closed, p.host)
	}
	waitLinksGone(closed, 2*time.Second, m.log)
	e.lcp = nil
	e.lcpLeased, e.lcpLeaseErr, e.lcpLeaseStale, e.lcpLeaseMend = nil, nil, nil, nil // the twins took their addresses with them
	e.lcpLeaseRetryLocked(m, false)                                                  // and there is nothing left to write again
	m.leaseClose()
	// The routes imported through the twins go with them. Linux drops a
	// device's routes when the device goes, but the listener that would have
	// carried those withdrawals is already stopped, so the RIB kept every one:
	// removing `linux-cp` left the daemon's routes forwarding indefinitely, and
	// a rebuild left routes a daemon had since withdrawn. A rebuilt manager
	// re-imports whatever Linux really holds (ListExisting). Writers still
	// queued on e.mu for this manager are refused by lcpRIB.
	// Unregistered, not only flushed: a source left registered with no routes
	// kept listing in /v1/rib/sources after linux-cp was turned off, where a
	// fresh boot of the same config lists none. A rebuild registers them again.
	for _, src := range []string{lcpSourceStatic, lcpSourceDynamic} {
		if e.eph[src] != nil {
			delete(e.eph, src)
		}
		ops := e.rib.FlushSource(src)
		if r := e.run.Load(); r != nil {
			r.ApplyRoutes(ops)
		}
		e.publishRouteEvent(src, ops)
	}
}

// lcpRIB runs fn under e.mu only while m is still the live manager. The netlink
// goroutine of a manager being torn down can be holding an update while the
// teardown holds the lock; applied afterwards it would put back a route the
// teardown just flushed, with nothing left to ever withdraw it.
func (e *Engine) lcpRIB(m *lcpManager, fn func() error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lcp != m {
		return errStaleWriter
	}
	return fn()
}

// lcpTwinGone withdraws what was imported through a twin that disappeared under
// a running manager (`ip link del` by hand). Linux drops the device's IPv4
// routes without a single RTM_DELROUTE, so nothing else would ever withdraw
// them from the RIB.
func (e *Engine) lcpTwinGone(m *lcpManager, p *lcpPair) {
	m.cntMu.Lock()
	ps := make([]lcpPending, 0, 2*len(p.routes))
	for pfx, cur := range p.routes {
		// Both sources, the one on record first: that one ends the import,
		// and lets a route the kernel still has through another twin take
		// over (lcp_shadow.go).
		other := cur
		other.static = !cur.static
		ps = append(ps, lcpWithdrawal(p, pfx, cur), lcpWithdrawal(p, pfx, other))
	}
	// The routes the kernel held in reserve on this twin went with it.
	for pfx, shs := range m.shadow {
		shs = slices.DeleteFunc(slices.Clone(shs), func(sh lcpPending) bool { return sh.p == p })
		if len(shs) == 0 {
			delete(m.shadow, pfx)
		} else {
			m.shadow[pfx] = shs
		}
	}
	// The discard routes of its kernel table were held here, if it was the
	// table's first twin: the re-read hands them to the next.
	p.noKTable, p.gone = true, true
	m.discardTablesChanged("twin " + p.host + " was deleted")
	m.cntMu.Unlock()
	e.lcpCommit(m, ps)
	if m.log != nil {
		m.log.Warn("lcp: twin deleted outside Teraplane; its imported routes are withdrawn until it is rebuilt",
			"iface", p.name, "host", p.host, "routes", len(ps)/2)
	}
}

// newLCPManager builds an empty manager with every map and channel made.
//
// A constructor rather than a literal at the call site because the struct has
// grown several maps, and a field added to the type but missed at the literal
// is a nil map that panics on first write -- which for the EVPN twins meant the
// daemon dying at startup, on a code path no unit test reached. See
// TestLCPManagerIsFullyConstructed.
func newLCPManager(e *Engine, log *slog.Logger) *lcpManager {
	m := &lcpManager{
		e: e, log: log,
		pairs:     map[uint16]*lcpPair{},
		byVif:     map[int]*lcpPair{},
		inject:    make(chan lcpInject, 1024),
		done:      make(chan struct{}),
		evpnTrig:  make(chan struct{}, 1),
		twinFail:  map[string]string{},
		mp6:       map[lcpMPKey]lcpMP{},
		sweepTrig: make(chan string, 1),
		wires:     map[string][]*lcpPair{},
		bondTrig:  make(chan struct{}, 1),
		linkTrig:  make(chan struct{}, 1),
		shadow:    map[netip.Prefix][]lcpPending{},
		ktabs:     map[uint32]*lcpPair{},
	}
	m.twins.Store(newEVPNTwins(nil, nil))
	return m
}

// startLinuxCPLocked builds the TAP mirrors for cfg against run and publishes
// them. Callers hold e.mu and have already torn down any previous manager.
// lcpProblem records a Linux Control Plane build failure for the commit result
// AND logs it. Every caller used to only log; a commit that left the control
// plane down still returned success. Callers hold e.mu.
func (e *Engine) lcpProblem(log *slog.Logger, msg string, args ...any) {
	if log != nil {
		log.Warn(msg, args...)
	}
	detail := msg
	for i := 0; i+1 < len(args); i += 2 {
		detail += fmt.Sprintf(" %v=%v", args[i], args[i+1])
	}
	e.lcpProblems = append(e.lcpProblems, "linux control plane: "+detail)
}

// takeLCPProblemsLocked returns and clears the failures from the last build.
func (e *Engine) takeLCPProblemsLocked() []string {
	out := e.lcpProblems
	e.lcpProblems = nil
	return out
}

func (e *Engine) startLinuxCPLocked(cfg *config.Config, run *runner.Runner, log *slog.Logger) {
	if run == nil || cfg == nil {
		return
	}
	e.lcpProblems = nil // this build's failures, not the last one's
	m := newLCPManager(e, log)
	for name, ifc := range cfg.Interfaces {
		if ifc.LinuxCP == nil {
			continue
		}
		host := config.LinuxCPHostIf(name, ifc)
		t, err := lcpOpenTAP(host)
		if err != nil {
			e.lcpProblem(log, "lcp: open tap", "iface", name, "host", host, "err", err)
			continue
		}
		// No MAC means the runner has no such port; the IfID check below
		// reports that and drops the TAP.
		mac, hasMAC := run.MACBytes(name)
		if hasMAC {
			if err := t.SetMAC(mac); err != nil {
				e.lcpProblem(log, "lcp: set tap mac", "iface", name, "host", host, "err", err)
			}
		}
		mtu := ifc.MTU
		if mtu == 0 {
			mtu = 1500
		}
		t.SetMTU(mtu)
		for _, a := range ifc.Addrs {
			if err := t.AddAddr(a); err != nil && log != nil {
				log.Warn("lcp: add tap address", "host", host, "addr", a, "err", err)
			}
		}
		if err := tap.KeepAddrOnDown(host); err != nil && log != nil {
			// Best effort: without it the twin loses its global IPv6
			// addresses if someone sets it down.
			log.Warn("lcp: tap", "host", host, "err", err)
		}
		// The twin comes up saying what the interface's link says: a daemon
		// that is already running acts on the first state it sees.
		link := lcpLinkOf(cfg, name)
		if ifc.Bond != nil {
			m.bondRun.Store(run)
			link.lacp = m.lcpBondUp(name)
		}
		if link.port != "" {
			m.linkRun.Store(run)
			link.read = m.lcpPortUp(name)
		}
		carrierOff := false
		if up, known := link.state(); known && !up {
			if err := t.SetCarrier(false); err != nil {
				if log != nil {
					log.Warn("lcp: cannot switch the twin's carrier; it does not follow the interface's link",
						"iface", name, "host", host, "err", err)
				}
			} else {
				carrierOff = true
			}
		}
		if err := t.Up(); err != nil && log != nil {
			log.Warn("lcp: tap up", "host", host, "err", err)
		}
		// An interface the runner does not know is skipped, not defaulted. The
		// zero value is a REAL ifID and a real port, so defaulting built a TAP
		// bound to port 0, and m.pairs is keyed by ifID -- two such interfaces
		// collided at key 0 and the loser's TAP plus its two goroutines leaked.
		ifID, ok := run.IfID(config.LogicalIf{Device: name})
		if !ok {
			if log != nil {
				log.Warn("lcp: interface is not on this runner, skipping its TAP",
					"iface", name, "host", host)
			}
			t.Close()
			continue
		}
		port, ok := run.TxPort(name) // a bond's own interface: the dataplane picks the member
		if !ok {
			if log != nil {
				log.Warn("lcp: interface has no physical port, skipping its TAP",
					"iface", name, "host", host)
			}
			t.Close()
			continue
		}
		table := ifc.Table
		if table == "" {
			table = "main"
		}
		p := &lcpPair{
			name: name, lif: config.LogicalIf{Device: name}, ifID: ifID, port: port,
			host: host, table: table, vif: t.Ifindex(), tap: t, ownsTAP: true,
			mac: mac, hasMAC: hasMAC,
			inCh: make(chan []byte, 256), stop: make(chan struct{}),
			readerDone: make(chan struct{}), writerDone: make(chan struct{}),
			routes: map[netip.Prefix]lcpKRoute{}, neighs: map[netip.Addr]struct{}{},
			link: link, carrierOff: carrierOff, setCarrier: t.SetCarrier,
		}
		m.pairs[ifID] = p
		m.byVif[p.vif] = p
		for _, dev := range link.devs {
			m.wires[dev] = append(m.wires[dev], p)
		}
		if link.lacp != nil {
			m.bonds = append(m.bonds, p)
		}
		if link.port != "" {
			m.ports = append(m.ports, p)
		}
		go e.lcpWriter(p)
		go e.lcpReader(m, p)
		if log != nil {
			log.Info("lcp: interface mirrored to a Linux TAP", "iface", name, "host", host, "ifID", ifID, "port", p.port, "vif", p.vif,
				"carrier", !carrierOff, "link-from", strings.Join(link.devs, ","))
		}
		// VLAN mirrors: an 802.1Q device per opted-in subinterface, stacked on
		// the TAP just built. The kernel's VLAN layer then does the tag demux
		// inbound and the tag insertion outbound, which is why neither the punt
		// nor the inject path needs to know about tags at all.
		e.startLCPVlansLocked(m, p, cfg, name, ifc, run, log)
	}
	if len(m.pairs) == 0 {
		// No TAPs means no netlink listener, so nothing would consume an EVPN
		// twin's FDB even if one were built. Say so: a bridge domain with
		// `evpn` and no linux-cp interface anywhere is a config that cannot
		// work, and silence here looks exactly like a working one.
		for name, bd := range cfg.Bridges {
			if bd.VXLAN != nil && bd.VXLAN.EVPN && log != nil {
				log.Warn("lcp: bridge domain asks for evpn but no interface is linux-cp, "+
					"so there is no control plane to learn from", "bridge-domain", name)
			}
		}
		return
	}
	// Register the RIB sources FRR/BIRD routes land under, then start the netlink
	// listener that carries them (and neighbors) in.
	_ = e.registerEphemeralLocked(lcpSourceStatic, lcpDistStatic, 0)
	_ = e.registerEphemeralLocked(lcpSourceDynamic, lcpDistDynamic, 0)
	// The bridge-domain EVPN twins (lcp_evpn.go). Built only once the manager
	// is certain to be published: they are netdevices, and one created for a
	// manager that was then abandoned would be left behind with nothing
	// tracking it.
	e.startLCPEVPNLocked(m, cfg, log)
	e.lcp = m
	e.lcpLeasesLocked(m, cfg) // the leases the runner kept across a restart
	run.SetPuntSink(m)
	m.lcpBondAttach(run)
	m.lcpLinkAttach(run)
	go e.lcpInjectPump(m)
	go e.lcpNetlink(m)
	go e.lcpMplsWatch(m) // AF_MPLS label routes (lcp_mpls.go)
	go e.lcpEVPNWatch(m) // zebra's bridge FDB (lcp_evpn.go)
	go e.lcpAnnounceAgain(m)
}

// replayLinuxCP re-attaches the Linux Control Plane to a fresh runner after a
// port restart: the punt sink lives on the runner (the old one is gone), and
// the netlink MPLS mirror re-syncs its label set (the fresh workers know
// nothing; IP routes are covered by the RIB reinstall).
func (e *Engine) replayLinuxCP(run *runner.Runner, cfg *config.Config) {
	// cfg is a PARAMETER, not e.candidate: on the failed-restart path the
	// runner is rebuilt from the OLD config while the candidate still holds the
	// config that just failed. Reading the candidate there compared the wrong
	// config against the restored runner, so a failed commit could tear down
	// working FRR/BIRD plumbing and rebuild it for interfaces the restored
	// runner does not have.
	if cfg == nil {
		return
	}
	// Which ports are afpacket with a twin can only change with a port
	// restart, so this is the one place the cut needs revisiting. After the
	// rebuild below, so its failures are not cleared by it.
	defer e.kernelDropReconcileLocked(cfg, e.lcpLog)
	want := lcpWanted(cfg)
	// A linux-cp add, remove, or host-name change forces a port restart (it is
	// a PortAttrs field), so this is where those take effect. The TAP set is
	// built from the runner's port/ifID/MAC state, so it cannot be edited in
	// place against a runner that just went away: tear the manager down and
	// rebuild it against the fresh one.
	if !sameStrMap(want, e.lcp.lcpHave()) {
		e.stopLinuxCPLocked()
		if len(want) > 0 {
			e.startLinuxCPLocked(cfg, run, e.lcpLog)
		}
		return
	}
	if e.lcp == nil {
		return
	}
	m := e.lcp
	// A mac change is a PortAttrs field too, and arrives here with the same
	// host names. The pairs pin the MAC (lcpLink puts it back on the device
	// whenever the host changes it), so a stale one would be defended against
	// the operator: rebuild the mirror against the fresh runner instead.
	//
	// So is a driver change (afpacket to memif, say) under the same names and
	// MAC: the twin's carrier is read from somewhere else now (a netdev, or
	// the runner's reading of the port), and the pair, the netdevs it is rung
	// for and the ports the runner rings for are all fixed at start. Kept,
	// the twin would follow a netdev the new driver does not read, or a port
	// reading that is no longer the link.
	for _, p := range m.pairs {
		mac, ok := run.MACBytes(p.lif.Device)
		moved := p.vlanLink == nil && !p.link.sameSource(lcpLinkOf(cfg, p.name)) // a VLAN twin follows its trunk's
		if ok != p.hasMAC || mac != p.mac || moved {
			e.stopLinuxCPLocked()
			e.startLinuxCPLocked(cfg, run, e.lcpLog)
			return
		}
	}
	// Unchanged topology: the pairs still describe the right interfaces, but
	// their port indices came from the retired runner. Refresh them before the
	// punt sink goes live, or TAP->wire would target stale port slots.
	for _, p := range m.pairs {
		if port, ok := run.TxPort(p.lif.Device); ok { // lif, not name: a VLAN's name is "eno2.2131"
			p.port = port
		}
	}
	run.SetPuntSink(m)
	m.lcpBondAttach(run)
	m.lcpLinkAttach(run)
	e.lcpNeighSync(m, run)
	go e.lcpMplsSync(m)
	// Twins first, then sync: the set may have changed with this commit, and a
	// sync against the old set would program a domain that is going away.
	e.reconcileEVPNTwinsLocked(m, cfg)
	// The EVPN layer is per-runner state too: the fresh workers have no
	// tunnels, and the FDB the twins hold is the only record of what they
	// should be. Nothing re-derives it -- the routes were received once.
	go e.lcpEVPNSync(m)
}

// lcpNeighSync re-imports the kernel's neighbor table for every TAP into the
// current runner.
//
// A port restart builds fresh workers that know nothing, and the netlink
// listener is level-triggered on CHANGES: Linux still holds the entry
// REACHABLE, so it has no reason to send another update. With ARP punted to
// the TAP, the dataplane cannot re-resolve it either -- Linux answers from its
// own cache rather than putting a request on the wire. The next-hop would stay
// incomplete until Linux's entry aged out, which reads as "the router stopped
// forwarding after a commit" with nothing in the logs to explain it.
func (e *Engine) lcpNeighSync(m *lcpManager, run *runner.Runner) {
	if m == nil || run == nil {
		return
	}
	for _, p := range m.pairs {
		for _, fam := range []int{unix.AF_INET, unix.AF_INET6} {
			ns, err := netlink.NeighList(p.vif, fam)
			if err != nil {
				if m.log != nil {
					m.log.Debug("lcp: neighbor resync", "host", p.host, "err", err)
				}
				continue
			}
			for _, n := range ns {
				if len(n.HardwareAddr) != 6 ||
					n.State&(unix.NUD_FAILED|unix.NUD_INCOMPLETE|unix.NUD_NONE) != 0 {
					continue
				}
				ip, ok := netip.AddrFromSlice(n.IP)
				if !ok {
					continue
				}
				var mac [6]byte
				copy(mac[:], n.HardwareAddr)
				run.AddLCPNeighbor(p.ifID, ip.Unmap(), mac)
			}
		}
	}
}

// lcpInjectBatch bounds how many queued frames one mailbox round trip carries:
// one frame vector's worth, so the dataplane writes the sink once per batch.
const lcpInjectBatch = dataplane.MaxFrame

// lcpInjectPump owns the single runner-mailbox round-trip for injecting TAP frames
// onto the wire. All TAP readers feed m.inject; this drains it serially.
//
// It blocks for the first frame, then takes whatever else is already queued
// (up to lcpInjectBatch) and injects the lot in one round trip. At a trickle
// every batch is one frame and nothing changes; when the readers outrun the
// round trip (~80 µs post-and-wait to a worker) the batch grows with the
// backlog instead of the backlog growing with the rate. Frame by frame, the
// inject side of linux-cp measured ~12.5 kpps on every driver and direction.
func (e *Engine) lcpInjectPump(m *lcpManager) {
	batch := make([]dataplane.RawFrame, 0, lcpInjectBatch)
	for {
		select {
		case <-m.done:
			return
		case in := <-m.inject:
			batch = append(batch, dataplane.RawFrame{Port: in.port, Data: in.frame})
		drain:
			for len(batch) < lcpInjectBatch {
				select {
				case in2 := <-m.inject:
					batch = append(batch, dataplane.RawFrame{Port: in2.port, Data: in2.frame})
				default:
					break drain
				}
			}
			// Load per batch, not once: a port restart replaces the runner, and
			// a pump holding the old pointer would keep handing FRR/BIRD's
			// transmissions to a stopped runner — the sessions look up on the
			// TAP while nothing reaches the wire.
			if run := e.run.Load(); run != nil {
				run.TxRawFrames(batch)
			}
			// Empty the batch here, and only here: clear drops the frame
			// references so a quiet TAP does not pin the last batch's copies,
			// the reslice resets the length and keeps the capacity.
			clear(batch)
			batch = batch[:0]
		}
	}
}

// lcpWriter drains punted frames onto the TAP (the daemon receives them).
func (e *Engine) lcpWriter(p *lcpPair) {
	defer close(p.writerDone)
	for {
		select {
		case <-p.stop:
			return
		case f := <-p.inCh:
			_, _ = p.tap.Write(f)
		}
	}
}

// lcpReader reads frames the daemon/kernel transmits on the TAP and injects them
// onto the paired physical port (Linux already resolved the destination MAC).
func (e *Engine) lcpReader(m *lcpManager, p *lcpPair) {
	defer close(p.readerDone)
	buf := make([]byte, 65536)
	for {
		n, err := p.tap.Read(buf)
		if err != nil {
			return // TAP closed on teardown
		}
		if n < 14 {
			continue
		}
		select {
		case m.inject <- lcpInject{port: p.port, frame: append([]byte(nil), buf[:n]...)}:
		case <-m.done:
			return
		}
	}
}

// Teardown lives in stopLinuxCPLocked: it detaches the punt sink, closes
// m.done (stops the netlink listener), and shuts down then closes every TAP
// (tap.Shutdown wakes a parked reader; tap.Close alone would not).

// lcpNetlink subscribes to Linux route + neighbor updates (initial dump via
// ListExisting, then live), and imports the ones on our TAPs into the RIB and the
// dataplane neighbor table. This is Half B: FRR/BIRD install routes/neighbors on
// the TAPs, and this carries them into the forwarding plane.
func (e *Engine) lcpNetlink(m *lcpManager) {
	// Big deep channels + a large forced socket receive buffer so a
	// control-plane storm (a daemon dumping/withdrawing its whole table at
	// once) is not dropped by the kernel before we read it -- the netlink lib's
	// read goroutine must never block on a full channel, or the socket
	// overflows with ENOBUFS.
	const nlBuf = 1 << 24 // 16 MiB
	routeCh := make(chan netlink.RouteUpdate, lcpRouteChanLen)
	neighCh := make(chan netlink.NeighUpdate, 65536)
	cberr := func(err error) {
		if m.log != nil {
			m.log.Debug("lcp: netlink", "err", err)
		}
	}
	if err := netlink.RouteSubscribeWithOptions(routeCh, m.done, netlink.RouteSubscribeOptions{
		ListExisting: true, ReceiveBufferSize: nlBuf, ReceiveBufferForceSize: true, ErrorCallback: cberr,
	}); err != nil {
		if m.log != nil {
			m.log.Warn("lcp: route subscribe", "err", err)
		}
		return
	}
	if err := netlink.NeighSubscribeWithOptions(neighCh, m.done, netlink.NeighSubscribeOptions{
		ListExisting: true, ReceiveBufferSize: nlBuf, ReceiveBufferForceSize: true, ErrorCallback: cberr,
	}); err != nil {
		if m.log != nil {
			m.log.Warn("lcp: neigh subscribe", "err", err)
		}
		return
	}
	// Link updates catch a host rewriting a TAP's MAC and a twin changing
	// state (lcpLink); they are handled one at a time because lcpLink takes no
	// engine lock. ListExisting covers a rewrite that landed before this
	// subscription did. Failing to get this subscription must not stop the
	// listener the way the two above do: a nil channel never fires.
	linkCh := make(chan netlink.LinkUpdate, 1024)
	if err := netlink.LinkSubscribeWithOptions(linkCh, m.done, netlink.LinkSubscribeOptions{
		ListExisting: true, ReceiveBufferSize: nlBuf, ReceiveBufferForceSize: true, ErrorCallback: cberr,
	}); err != nil {
		if m.log != nil {
			m.log.Warn("lcp: link subscribe, tap mac guard off, a twin set down keeps its routes, and a twin's carrier does not follow its interface", "err", err)
		}
		linkCh = nil
	}
	go e.lcpNexthopWatch(m)
	if m.log != nil {
		m.log.Info("lcp: netlink listener up", "taps", len(m.pairs))
	}
	// Coalesce a burst: after the first update, drain everything already queued and
	// apply it under ONE engine-lock acquisition, so the read side keeps up with the
	// kernel instead of paying a lock round-trip per route.
	// The library closes a channel when its socket dies (ENOBUFS past the
	// forced buffer). Each of the three is subscribed again and its state read
	// back from the kernel; only when the kernel refuses the new subscription
	// is the channel set to nil (a closed channel is always ready and would
	// spin this loop at full speed).
	dead := func(what string) {
		if m.log != nil {
			m.log.Warn("lcp: netlink subscription closed by the kernel, " + what + " no longer follow the host until linux-cp is rebuilt")
		}
	}
	// A burst is drained up to this many updates and committed with one RIB
	// settle (lcpRoutes). A settle costs the size of the RIB, ~0.4 s at 200k
	// routes, so the cap bounds how many settles a full table pays: zebra
	// installs faster than a settle, and the channel fills behind it.
	routes := make([]netlink.RouteUpdate, 0, 32768)
	neighs := make([]netlink.NeighUpdate, 0, 4096)
	var sweep lcpSweeper
	for {
		// A handler below may have asked for the kernel's routes to be read
		// again (m.sweepWant): schedule it before waiting.
		if m.sweepWant != "" {
			sweep.ring(m.sweepWant)
			m.sweepWant = ""
		}
		select {
		case <-m.done:
			return
		case why := <-m.sweepTrig:
			sweep.ring(why)
		case <-m.bondTrig:
			for _, p := range m.bonds {
				e.lcpCarrier(m, p)
			}
		case <-m.linkTrig:
			e.lcpPortsCarrier(m)
		case <-sweep.t:
			why := sweep.start()
			if e.lcpSweep(m, why) > 0 {
				// Stale routes were found. A sweep that runs while the kernel
				// is still flushing a large table sees part of the flush, so
				// look again until one finds nothing.
				m.sweepWant = "confirming the previous re-read"
			}
			sweep.finish()
		case u, ok := <-routeCh:
			if !ok {
				// The kernel closed the subscription: its socket overflowed
				// (ENOBUFS) during a storm faster than the import. Every update
				// in the overflow is lost, so the dataplane no longer matches
				// the kernel -- measured: a transit withdrawing 220k routes
				// left 154k stale in the FIB, and nothing after it was ever
				// imported. Resubscribe and resync from a dump instead.
				routeCh = e.lcpResubscribeRoutes(m, nlBuf, cberr)
				if routeCh == nil {
					dead("routes")
				}
				sweep.cancel() // the resync just did a sweep's work
				continue
			}
			routes = append(routes[:0], u)
		drainR:
			for len(routes) < cap(routes) {
				select {
				case u2 := <-routeCh:
					routes = append(routes, u2)
				default:
					break drainR
				}
			}
			e.lcpRoutes(m, routes)
		case u, ok := <-neighCh:
			if !ok {
				// The same overflow as the route socket's, and until this was
				// renewed it was final: a next hop that resolved after it was
				// never imported, and its routes stayed unresolved for good.
				neighCh = e.lcpResubscribeNeighs(m, nlBuf, cberr)
				if neighCh == nil {
					dead("neighbors")
				}
				continue
			}
			neighs = append(neighs[:0], u)
		drainN:
			for len(neighs) < cap(neighs) {
				select {
				case u2 := <-neighCh:
					neighs = append(neighs, u2)
				default:
					break drainN
				}
			}
			for _, nu := range neighs {
				e.lcpNeigh(m, nu)
			}
		case u, ok := <-linkCh:
			if !ok {
				linkCh = e.lcpResubscribeLinks(m, nlBuf, cberr)
				if linkCh == nil {
					dead("tap macs and twin link state")
				}
				continue
			}
			e.lcpLink(m, u)
		}
	}
}

// lcpLinkStateFlags are the interface flags whose change can make the kernel
// drop or revive routes without a route notification.
const lcpLinkStateFlags = unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP

// lcpLink follows a mirrored device's link state (a change asks for a sweep),
// switches a twin's carrier with its interface's link, and keeps a twin's MAC
// equal to its port's. systemd-udevd
// processes the TAP's add event asynchronously and, under MACAddressPolicy=
// persistent (the default on recent distributions), assigns a MAC derived from
// the name; when that write lands after our SetMAC, the TAP keeps udev's MAC and
// every frame the kernel sends carries a source address the port never owned --
// a VPC or a MAC-filtering switch drops them, so ARP fails and BGP never comes
// up, on one bring-up in tens. Setting the MAC again is idempotent and the
// resulting update is a no-op here, so this cannot loop.
func (e *Engine) lcpLink(m *lcpManager, u netlink.LinkUpdate) {
	if u.Link != nil {
		// A netdev an interface's link is read from: the twin's carrier
		// follows it (lcp_carrier.go).
		for _, p := range m.wires[u.Link.Attrs().Name] {
			e.lcpCarrier(m, p)
		}
	}
	if u.Header.Type == unix.RTM_DELLINK && u.Link != nil {
		if p := m.byVif[u.Link.Attrs().Index]; p != nil {
			e.lcpTwinGone(m, p)
		}
		return
	}
	if u.Header.Type != unix.RTM_NEWLINK || u.Link == nil {
		return
	}
	attrs := u.Link.Attrs()
	p := m.byVif[attrs.Index]
	if p == nil {
		return
	}
	// A twin going down takes its IPv4 routes with it, and Linux announces
	// none of those removals: `ip link set lcp-X down` (or FRR's `shutdown` on
	// the interface) flushes them without one RTM_DELROUTE, so the dataplane
	// kept forwarding on routes the kernel no longer had. A multipath route
	// loses or regains just the hops on this twin, equally silently. Nothing
	// here says which routes, so the kernel is asked (lcpSweep).
	if f := attrs.RawFlags & lcpLinkStateFlags; !p.linkSeen {
		p.linkSeen, p.linkFlags = true, f
	} else if f != p.linkFlags {
		p.linkFlags = f
		m.sweepWant = "twin " + p.host + " changed link state"
		// The routes the kernel flushed include the default route of a lease:
		// put it back once the link is up again (lcp_dhcp.go).
		if f == lcpLinkStateFlags && p.lease.Load() {
			e.lcpLeaseRing(m)
		}
	}
	// A twin moved to another VRF, or out of one, with no change of its link
	// state: the kernel flushed its routes all the same, and the default route
	// of its lease belongs in the table it is in now.
	if attrs.MasterIndex != p.master && m.lcpMaster(p, attrs.MasterIndex) && p.lease.Load() {
		e.lcpLeaseRing(m)
	}
	if !p.hasMAC {
		return
	}
	// An update without an address is not a rewrite (and the array
	// conversion needs the length).
	if len(attrs.HardwareAddr) != 6 || [6]byte(attrs.HardwareAddr) == p.mac {
		return
	}
	err := netlink.LinkSetHardwareAddr(u.Link, net.HardwareAddr(p.mac[:]))
	if m.log == nil {
		return
	}
	args := []any{"iface", p.name, "host", attrs.Name, "found", attrs.HardwareAddr.String(),
		"want", net.HardwareAddr(p.mac[:]).String()}
	if err != nil {
		m.log.Error("lcp: host rewrote the tap mac and restoring the port mac failed; kernel frames leave with a mac the port does not own",
			append(args, "err", err)...)
		return
	}
	m.log.Warn("lcp: host rewrote the tap mac (udev MACAddressPolicy?), restored the port mac", args...)
}

// lcpRoutes imports a burst of netlink route updates as ONE RIB batch.
//
// It used to import them one at a time, each under its own engine-lock
// acquisition and RIB settle -- and a settle recomputes the whole RIB, so a
// daemon installing a full table made the import quadratic. Measured at the IX
// lab: zebra put a 200k transit table into the kernel in 3 s, and Teraplane
// imported it at ~180 routes/s falling to ~3/s, while every prefix not yet
// imported had no route in the dataplane at all.
//
// The updates are applied in order, so a burst holding an add and a delete of
// one prefix ends where the kernel ended.
func (e *Engine) lcpRoutes(m *lcpManager, us []netlink.RouteUpdate) {
	ps := make([]lcpPending, 0, len(us))
	for _, u := range us {
		// May turn a one-hop deletion into the route that is left, or drop it.
		if !m.lcpMultipath6(&u) {
			continue
		}
		if x, ok := lcpParse(m, u); ok {
			ps = append(ps, x)
		}
	}
	e.lcpCommit(m, ps)
}

// lcpPending is one parsed route edit and the mirror it arrived on.
type lcpPending struct {
	p *lcpPair
	c ephChange
	// k is the kernel route the edit is about.
	k lcpKRoute
	// replaced: the kernel reported the route as REPLACING the one it held
	// under the same table, prefix and metric (NLM_F_REPLACE on the
	// notification, which Linux sets only when a route really was replaced).
	replaced bool
	// gone: the replacement is a route linux-cp does not import, so all the
	// edit says is that whatever mirrored k is over. p is nil.
	gone bool
	// had is lcpCommit's own note: the pair claimed the prefix before this.
	had bool
}

// lcpParse turns one netlink route update into a pending edit.
//
// A replace is the one case where a route linux-cp skips still matters. A
// replace by an on-link route, by a `throw` route, or by a route out of some
// other device ends the gateway route that was there, and the kernel sends no
// deletion for it: the old route stayed in the dataplane and kept forwarding.
func lcpParse(m *lcpManager, u netlink.RouteUpdate) (lcpPending, bool) {
	if lcpLeaseDefault(m, &u.Route) {
		return lcpPending{}, false // ours, not the daemon's (lcp_dhcp.go)
	}
	k := lcpKRoute{table: uint32(u.Table), metric: uint32(u.Priority)}
	replaced := u.Type == unix.RTM_NEWROUTE && u.NlFlags&unix.NLM_F_REPLACE != 0
	if p, c, ok := lcpRouteChange(m, u); ok {
		k.static = c.source == lcpSourceStatic
		return lcpPending{p: p, c: c, k: k, replaced: replaced}, true
	}
	// An MPLS route has no IP destination, and lcpPrefix would read that as
	// the default route.
	if !replaced || u.Family == unix.AF_MPLS {
		return lcpPending{}, false
	}
	pfx := lcpPrefix(u.Dst, u.Family)
	if !pfx.IsValid() {
		return lcpPending{}, false
	}
	return lcpPending{c: ephChange{del: true, prefix: pfx}, k: k, gone: true}, true
}

// lcpCommit applies parsed route edits as one RIB batch and keeps each pair's
// imported set (what `show linux-cp` counts, and what a resync diffs against)
// in step with them. The bursts are applied one after the other.
func (e *Engine) lcpCommit(m *lcpManager, bursts ...[]lcpPending) {
	n := 0
	for _, ps := range bursts {
		n += len(ps)
	}
	if n == 0 {
		return
	}
	s := lcpSettle{e: e, m: m, out: make([]lcpPending, 0, n)}
	var errs []error
	_ = e.lcpRIB(m, func() error {
		// First settle, in order, what each edit means for the imported sets
		// (lcp_shadow.go). It has to happen before the RIB batch and in one
		// pass: whether a replace ended an import, and which of a prefix's
		// kernel routes is the one in use, depend on the edits before it in
		// the same burst.
		m.cntMu.Lock()
		for _, ps := range bursts {
			for _, x := range ps {
				s.edit(x)
			}
		}
		m.cntMu.Unlock()
		if len(s.out) == 0 {
			return nil
		}
		cs := make([]ephChange, len(s.out))
		for i, x := range s.out {
			// p.table is read here, under e.mu: a commit that rebinds the
			// interface moves the pair to its new table under the same lock.
			x.c.table = x.p.table
			cs[i] = x.c
		}
		errs = e.ephemeralBatchLocked(cs)
		return nil
	})
	if errs == nil { // a stale manager, or nothing to apply
		return
	}
	m.cntMu.Lock()
	defer m.cntMu.Unlock()
	for i, x := range s.out {
		if x.c.del || errs[i] == nil {
			continue
		}
		if m.log != nil {
			m.log.Debug("lcp: import route", "prefix", x.c.route.Prefix, "via", x.c.route.NextHop, "err", errs[i])
		}
		// The route did not go in. A prefix the pair had not claimed before
		// is not claimed now; one it had keeps the claim, so a resync still
		// finds the older import.
		if cur, ok := x.p.routes[x.c.route.Prefix]; ok && !x.had && cur == x.k {
			delete(x.p.routes, x.c.route.Prefix)
		}
	}
}

// lcpRouteChanLen is the depth of the route subscription's channel. With the
// socket's forced 16 MiB receive buffer behind it, it is what a daemon's burst
// can run ahead of the import before the kernel drops the subscription.
const lcpRouteChanLen = 65536

// lcpResubscribeRoutes recovers from a route subscription the kernel closed. It
// subscribes again FIRST, then dumps every table: a change landing after the
// subscription is on the new channel, so whatever the dumps get wrong about it
// the channel corrects afterwards. The dumps are reconciled against what each
// pair imported: everything in them is (re)applied, and an imported prefix the
// kernel no longer has is withdrawn -- the deletions the overflow swallowed.
// Returns the new channel, or nil when the kernel would not take a new
// subscription.
func (e *Engine) lcpResubscribeRoutes(m *lcpManager, nlBuf int, cberr func(error)) chan netlink.RouteUpdate {
	ch := make(chan netlink.RouteUpdate, lcpRouteChanLen)
	if err := netlink.RouteSubscribeWithOptions(ch, m.done, netlink.RouteSubscribeOptions{
		ReceiveBufferSize: nlBuf, ReceiveBufferForceSize: true, ErrorCallback: cberr,
	}); err != nil {
		if m.log != nil {
			m.log.Error("lcp: netlink route subscription lost and could not be renewed", "err", err)
		}
		return nil
	}
	// Two dumps, because a dump taken while the table is changing -- and the
	// overflow means it is changing fast -- may skip routes, and not every
	// family says so: a single dump could make a live route look withdrawn.
	// A prefix is withdrawn only when BOTH miss it; one that is really gone
	// is gone from both, and its deletion is on the new channel besides.
	d1, err1 := lcpDumpRoutes()
	d2, err2 := lcpDumpRoutes()
	if err1 != nil || err2 != nil {
		if m.log != nil {
			m.log.Error("lcp: netlink route subscription renewed, but the resync dump failed; "+
				"routes the overflow withdrew may still be in the dataplane", "err", errors.Join(err1, err2))
		}
		return ch
	}
	added, removed := e.lcpReconcileRoutes(m, d1, d2)
	if m.log != nil {
		m.log.Warn("lcp: netlink route subscription overflowed; resubscribed and resynced from a kernel dump",
			"kernel_routes", len(d2), "applied", added, "withdrawn_stale", removed)
	}
	return ch
}

// lcpSweep re-reads the kernel's routes and makes the import match them, for
// the removals and changes Linux makes without a route notification: the IPv4
// routes of a twin set down, the routes of a deleted nexthop object, the hops
// of a multipath route on a link that went down or came back. The same two
// dumps and the same reconcile as the overflow resync, without a new
// subscription. Returns how many stale prefixes it withdrew.
func (e *Engine) lcpSweep(m *lcpManager, why string) (removed int) {
	start := time.Now()
	d1, err1 := lcpDumpRoutes()
	d2, err2 := lcpDumpRoutes()
	if err1 != nil || err2 != nil {
		if m.log != nil {
			m.log.Warn("lcp: could not re-read the kernel's routes; a route Linux removed silently may still be in the dataplane",
				"why", why, "err", errors.Join(err1, err2))
		}
		return 0
	}
	_, removed = e.lcpReconcileRoutes(m, d1, d2)
	if m.log != nil {
		lvl := slog.LevelDebug
		if removed > 0 {
			lvl = slog.LevelInfo
		}
		m.log.Log(context.Background(), lvl, "lcp: re-read the kernel's routes",
			"why", why, "kernel_routes", len(d2), "withdrawn_stale", removed, "took", time.Since(start).Round(time.Millisecond))
	}
	return removed
}

// lcpDumpRoutes lists every table's routes, retrying a dump the kernel marked
// interrupted (the table changed under it) for up to ~2 s.
func lcpDumpRoutes() ([]netlink.Route, error) {
	var err error
	for try := 0; try < 20; try++ {
		var rs []netlink.Route
		rs, err = netlink.RouteListFiltered(netlink.FAMILY_ALL,
			&netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
		if err == nil {
			return rs, nil
		}
		if !errors.Is(err, netlink.ErrDumpInterrupted) {
			return nil, err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return nil, err
}

// lcpAlt names one more kernel route of a prefix a dump already had one for.
type lcpAlt struct {
	t   string
	pfx netip.Prefix
	k   lcpKRoute
}

// lcpReconcileRoutes makes the import match kernel dumps taken in order: every
// route in them is applied, in dump order (idempotent for those already
// imported; a route that changed between dumps ends at its later form), and
// every import whose kernel route NONE of them contains is withdrawn from
// both lcp sources, as a twin's disappearance is (lcpTwinGone). One RIB batch.
func (e *Engine) lcpReconcileRoutes(m *lcpManager, dumps ...[]netlink.Route) (added, removed int) {
	var adds, dels []lcpPending
	// Keyed by TABLE, not pair: the RIB candidate a withdrawal would remove is
	// the table's, so a kernel route on any pair of the table is live,
	// whichever pair claims it (see the replace note in lcpSettle.edit).
	m.cntMu.Lock()
	tableOf := map[*lcpPair]string{}
	for _, p := range m.byVif {
		tableOf[p] = p.table
	}
	m.cntMu.Unlock()
	// seen is the first kernel route the dumps hold for each prefix; more has
	// the others, which few prefixes have.
	seen := map[string]map[netip.Prefix]lcpKRoute{}
	more := map[lcpAlt]struct{}{}
	for _, dump := range dumps {
		for _, r := range dump {
			x, ok := lcpParse(m, netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: r})
			if !ok || x.p == nil {
				continue
			}
			adds = append(adds, x)
			t, pfx := tableOf[x.p], x.c.route.Prefix
			if seen[t] == nil {
				seen[t] = map[netip.Prefix]lcpKRoute{}
			}
			first, dup := seen[t][pfx]
			switch {
			case !dup:
				seen[t][pfx] = x.k
				added++
			case !first.same(x.k):
				more[lcpAlt{t, pfx, lcpKRoute{table: x.k.table, metric: x.k.metric}}] = struct{}{}
			}
		}
	}
	m.cntMu.Lock()
	// The dumps name every route the kernel holds, the ones it is not using
	// included: that record is rebuilt from them.
	clear(m.shadow)
	for _, p := range m.byVif {
		for pfx, cur := range p.routes {
			if first, ok := seen[p.table][pfx]; ok {
				if first.same(cur) {
					continue
				}
				if _, ok := more[lcpAlt{p.table, pfx, lcpKRoute{table: cur.table, metric: cur.metric}}]; ok {
					continue
				}
			}
			// The kernel route this import mirrors is gone. Whatever else the
			// kernel holds for the prefix is in adds, applied after this.
			other := cur
			other.static = !cur.static
			dels = append(dels, lcpWithdrawal(p, pfx, cur), lcpWithdrawal(p, pfx, other))
			removed++
		}
	}
	m.cntMu.Unlock()
	e.lcpCommit(m, dels, adds)
	if len(dumps) > 0 {
		m.lcpMultipath6Reset(dumps[len(dumps)-1])
	}
	return added, removed
}

// lcpRouteChange turns one netlink route update into the RIB edit it asks for.
// It skips routes not egressing one of our TAPs, kernel/connected routes
// (Teraplane already has those), and routes with no gateway (on-link resolution
// is a follow-up). A blackhole, unreachable or prohibit route becomes a
// discard (lcp_discard.go). Static/boot vs dynamic (daemon) routes land under different
// sources so a withdrawal can't clobber a static. The change's table is left
// for the caller to fill under the engine lock.
func lcpRouteChange(m *lcpManager, u netlink.RouteUpdate) (p *lcpPair, c ephChange, ok bool) {
	r := u.Route
	if r.Protocol == unix.RTPROT_KERNEL {
		return nil, c, false
	}
	// Before the device lookup: a discard route has none (IPv4), or names lo
	// (IPv6).
	if lcpIsDiscard(&r) {
		return lcpDiscardChange(m, u)
	}
	p = m.byVif[r.LinkIndex]
	if p == nil {
		// A multipath route has no interface of its own: the kernel sends no
		// RTA_OIF, each hop carries one, and the library leaves LinkIndex 0.
		// Looked up by LinkIndex alone, every ECMP route a daemon installed
		// was skipped right here, before the multipath handling below ever
		// ran -- and so was its deletion and its replacement, which left the
		// single-path route it replaced in the RIB for good (lab 485: two
		// equal-cost IS-IS circuits, and a route that outlived its neighbour).
		// The first hop on one of our TAPs names the pair that claims it: a
		// hop in use if there is one, so that a link-local hop is scoped to
		// an interface that is up.
		for _, nh := range r.MultiPath {
			if q := m.byVif[nh.LinkIndex]; q != nil {
				if p == nil {
					p = q
				}
				if nh.Flags&unix.RTNH_F_DEAD == 0 {
					p = q
					break
				}
			}
		}
	}
	if p == nil {
		return nil, c, false
	}
	pfx := lcpPrefix(r.Dst, r.Family)
	if !pfx.IsValid() {
		return nil, c, false
	}
	// A multipath route (RTA_MULTIPATH: `ip route add ... nexthop via A nexthop
	// via B`, which is how FRR installs a BGP or IGP ECMP route) carries no
	// top-level gateway at all; its hops are in r.MultiPath. Dropping those, as
	// this did before, meant an ECMP route from a routing daemon reached the
	// dataplane not as one path but as NONE, and a multi-homed router quietly
	// forwarded everything over whichever single-path routes remained.
	//
	// Note this depends on the kernel's nexthop compatibility mode
	// (net.ipv4.nexthop_compat_mode=1, the default): with it off, zebra's
	// nexthop-object routes notify with an RTA_NH_ID that the netlink library
	// does not decode, and the route is invisible either way.
	var hops []netip.Addr
	var weights []uint16
	if len(r.MultiPath) > 0 {
		for _, nh := range r.MultiPath {
			a, ok := netip.AddrFromSlice(nh.Gw)
			if !ok {
				continue // an on-link hop: no gateway to resolve (follow-up)
			}
			a = a.Unmap()
			if a.IsUnspecified() || a.Is4() != pfx.Addr().Is4() {
				continue
			}
			// Every hop must egress one of OUR TAPs; a path out of some other
			// kernel interface is not ours to forward.
			if m.byVif[nh.LinkIndex] == nil && nh.LinkIndex != 0 {
				continue
			}
			// A hop whose device is down stays in the route, flagged dead,
			// and the kernel does not use it.
			// A deletion names the route whatever state its hops were in.
			if nh.Flags&unix.RTNH_F_DEAD != 0 && u.Type != unix.RTM_DELROUTE {
				continue
			}
			// A link-local hop means something only on its own interface, and a
			// route carries one such scope (NextHopIf, the claiming pair's). A
			// link-local hop on another interface would be resolved on the wrong
			// link, so it is left out: fewer paths, none of them wrong.
			if a.IsLinkLocalUnicast() && nh.LinkIndex != p.vif {
				continue
			}
			hops = append(hops, a)
			// netlink carries a hop's weight as Hops (weight-1), the kernel's
			// own encoding.
			weights = append(weights, uint16(nh.Hops+1))
		}
		if len(hops) == 0 {
			return nil, c, false
		}
	}
	gw, isAddr := netip.AddrFromSlice(r.Gw)
	if !isAddr {
		if len(hops) == 0 {
			return nil, c, false // on-link / no-gw route: needs interface resolution (follow-up)
		}
		gw = hops[0] // multipath: the first hop stands in for single-path consumers
	}
	gw = gw.Unmap()
	if gw.IsUnspecified() || gw.Is4() != pfx.Addr().Is4() {
		return nil, c, false
	}
	src := lcpSourceDynamic
	if r.Protocol <= unix.RTPROT_STATIC { // KERNEL already excluded above
		src = lcpSourceStatic
	}
	if u.Type == unix.RTM_DELROUTE {
		return p, ephChange{source: src, del: true, prefix: pfx}, true
	}
	// A link-local next-hop (as OSPFv3 and other IPv6 IGPs install: `via fe80::… dev X`)
	// is only reachable on the interface it was learned on. Scope it to the paired
	// interface so the RIB resolves it on-link instead of hunting for a covering subnet.
	var nhIf config.LogicalIf
	if gw.IsLinkLocalUnicast() {
		nhIf = p.lif // the SUBINTERFACE for a VLAN mirror, not just its trunk
	}
	// MPLS imposition (`ip route add ... encap mpls <stack> ...`, as FRR's LDP
	// installs for labelled FECs): the stack rides the route into the RIB.
	var labels []uint32
	if enc, ok := r.Encap.(*netlink.MPLSEncap); ok && enc != nil {
		for _, l := range enc.Labels {
			if l == mplsImplicitNull {
				continue // "push nothing": PHP is the absence of a wire label
			}
			labels = append(labels, uint32(l))
		}
	}
	er := EphemeralRoute{Prefix: pfx, NextHop: gw, NextHopIf: nhIf, Labels: labels}
	if len(hops) > 1 {
		er.NextHops, er.Weights = hops, weights
	}
	return p, ephChange{source: src, route: er}, true
}

// lcpNeigh imports one netlink neighbor update: a resolved next-hop MAC the daemon
// learned on a TAP becomes a static neighbor on the paired interface, so the
// dataplane can forward transit traffic to it.
func (e *Engine) lcpNeigh(m *lcpManager, u netlink.NeighUpdate) {
	n := u.Neigh
	if n.Family == unix.AF_BRIDGE {
		// A bridge FDB update. Only a trigger: the EVPN mirror re-reads the
		// whole table rather than applying this one row (lcp_evpn.go).
		m.lcpEVPNTrigger(n.LinkIndex)
		return
	}
	p := m.byVif[n.LinkIndex]
	if p == nil {
		return
	}
	ip, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return
	}
	ip = ip.Unmap()
	run := e.run.Load()
	if run == nil {
		return
	}
	if u.Type == unix.RTM_DELNEIGH || !lcpNeighResolved(&n) {
		run.DelLCPNeighbor(p.ifID, ip)
		m.cntMu.Lock()
		delete(p.neighs, ip)
		m.cntMu.Unlock()
		return
	}
	var mac [6]byte
	copy(mac[:], n.HardwareAddr)
	run.AddLCPNeighbor(p.ifID, ip, mac)
	m.cntMu.Lock()
	p.neighs[ip] = struct{}{}
	m.cntMu.Unlock()
}

// lcpNeighResolved reports whether a kernel neighbour entry holds a MAC the
// dataplane can forward to.
func lcpNeighResolved(n *netlink.Neigh) bool {
	return len(n.HardwareAddr) == 6 && n.State&(unix.NUD_FAILED|unix.NUD_INCOMPLETE|unix.NUD_NONE) == 0
}

// lcpPrefix builds a netip.Prefix from a netlink route destination (nil = default).
func lcpPrefix(dst *net.IPNet, family int) netip.Prefix {
	if dst == nil { // default route
		if family == unix.AF_INET6 {
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
		}
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	addr, ok := netip.AddrFromSlice(dst.IP)
	if !ok {
		return netip.Prefix{}
	}
	ones, _ := dst.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), ones)
}

// LinuxCPPairInfo is one interface <-> TAP mirror's observable state.
type LinuxCPPairInfo struct {
	Interface string // the dataplane interface
	HostIf    string // the paired Linux TAP name
	Table     string // the VRF imported routes land in ("main" = default)
	Ifindex   int    // the TAP's Linux ifindex
	Up        bool   // the TAP is administratively up
	Routes    int    // routes imported from this interface's daemons
	Neighbors int    // neighbors (resolved next-hop MACs) imported here
}

// LinuxCPEnabled reports whether the Linux Control Plane is running.
func (e *Engine) LinuxCPEnabled() bool { return e.lcp != nil }

// LinuxCPPairs returns a snapshot of every interface <-> TAP mirror, sorted by
// interface name. Empty when the Linux Control Plane is off.
func (e *Engine) LinuxCPPairs() []LinuxCPPairInfo {
	m := e.lcp
	if m == nil {
		return nil
	}
	m.cntMu.Lock()
	out := make([]LinuxCPPairInfo, 0, len(m.pairs))
	for _, p := range m.pairs {
		out = append(out, LinuxCPPairInfo{
			Interface: p.name, HostIf: p.host, Table: p.table, Ifindex: p.vif,
			Up: p.tap != nil && p.tap.IsUp(), Routes: len(p.routes), Neighbors: len(p.neighs),
		})
	}
	m.cntMu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Interface < out[j].Interface })
	return out
}
