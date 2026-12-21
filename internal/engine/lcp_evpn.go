package engine

// Linux Control Plane, EVPN half: mirror the bridge FDB that zebra programs
// from received EVPN routes into the dataplane's VXLAN state.
//
// Teraplane does not parse EVPN NLRI and does not speak EVPN in its own BGP
// speaker. bgpd receives the routes, zebra translates them into ordinary Linux
// state -- FDB entries on a VXLAN netdevice -- and this mirrors that state. It
// is the same contract lcp_mpls.go implements for LDP's label FIB, and it is
// the only mechanism that also carries LOCAL MAC advertisement, which needs the
// same FDB in the opposite direction.
//
// For zebra to have somewhere to put that state, each opted-in bridge domain
// gets a Linux TWIN: a bridge, a VXLAN device carrying the VNI and local VTEP,
// and a dummy port that local MACs are published on. Nothing forwards through
// them -- Teraplane forwards. They exist so zebra has state to own and so the
// operator's frr.conf names something real.
//
// The netlink neighbour subscription in lcp.go already carries AF_BRIDGE
// updates; they are used purely as a TRIGGER. On any FDB event touching a twin,
// and on a periodic tick, the whole FDB is re-dumped and reconciled
// declaratively (level-triggered mark-and-sweep). Withdrawal then costs nothing
// extra -- the entry leaves the dump and the sweep removes it -- and a restart
// rebuilds the complete state rather than replaying a history it never saw.

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// evpnResyncPeriod is the level-triggered safety net: the FDB is re-read this
// often regardless of events, so a lost notification (ENOBUFS on a storm) costs
// at most one period of staleness rather than staying wrong until the next
// unrelated event happens to shake it loose.
const evpnResyncPeriod = 10 * time.Second

// evpnExportPeriod is how often local stations are re-published. It is faster
// than the resync because it is driven by TRAFFIC, not by netlink: a station
// appears in the L2FIB the moment it sends a frame, and nothing notifies us.
// Until it is published, the fabric floods to reach it.
const evpnExportPeriod = 2 * time.Second

// evpnMaxRemoteVTEPs bounds how many remote VTEPs one bridge domain will build
// tunnels to from received routes.
//
// The FDB is fed by BGP, so its size is decided by PEERS, not by us. Each new
// VTEP costs a dataplane interface, and interface ids are uint16 and never
// reused (dataplane.AddVXLANTunnel tombstones on removal) -- so a peer that
// merely FLAPS distinct VTEPs consumes the id space until it wraps into the
// range real ports occupy. A head-end-replication flood list is also O(n) per
// BUM frame, so a very large one is a forwarding cost as well as a memory one.
//
// 512 is far above any real L2 fabric's VTEP count for one VNI and far below
// anything that hurts. Past it the domain keeps the VTEPs it has and says so.
const evpnMaxRemoteVTEPs = 512

// lcpEVPNTwin is one bridge domain's Linux control-plane twin.
type lcpEVPNTwin struct {
	bd    string // the Teraplane bridge domain this mirrors
	vni   uint32
	local netip.Addr // the local VTEP
	// The three devices, in the order they must be DELETED (children first).
	links []netlink.Link
	names []string
	vif   int // the VXLAN device's ifindex: the FDB dump key
	// locVif is the dummy port's ifindex. Local MACs are published THERE
	// rather than on the bridge, so zebra sees them on a bridge port that is
	// not the VXLAN device -- which is what makes it originate Type-2 with our
	// VTEP as next hop instead of treating them as remote.
	locVif int
	// locLink is the same device, kept for the netlink writes.
	locLink netlink.Link
	// refused is how many remote VTEPs the per-domain cap rejected in the
	// most recent FDB scan -- a GAUGE, not a running total. The first cut
	// accumulated across scans, so three VTEPs over the limit read as
	// thousands after an hour and the number never returned to zero after the
	// fabric shrank back under the cap; a counter that only ever grows cannot
	// answer the question the column exists for ("is this domain over the
	// limit NOW?"). It is the one mutable field in an otherwise-immutable
	// twin, which is why it is atomic: the scanner stores it while
	// show bridge-domains loads it.
	refused atomic.Uint64
}

// evpnTwins is an immutable snapshot of the twin set, indexed the three ways
// the hot paths need it. A commit that changes which domains are opted in
// builds a new one and swaps it in; readers never see a half-updated set.
type evpnTwins struct {
	byVif map[int]*lcpEVPNTwin    // VXLAN device ifindex: the FDB dump key
	byLoc map[int]*lcpEVPNTwin    // dummy port ifindex: where local stations go
	byBD  map[string]*lcpEVPNTwin // bridge domain name
	// localAddrs is every address this router owns -- router-global, so it
	// belongs to the snapshot and not to each twin. A VTEP equal to ANY of
	// them means a tunnel pointing back at ourselves, not just one equal to
	// the domain's configured VTEP.
	localAddrs map[netip.Addr]bool
}

func newEVPNTwins(list []*lcpEVPNTwin, localAddrs map[netip.Addr]bool) *evpnTwins {
	t := &evpnTwins{localAddrs: localAddrs,
		byVif: make(map[int]*lcpEVPNTwin, len(list)),
		byLoc: make(map[int]*lcpEVPNTwin, len(list)),
		byBD:  make(map[string]*lcpEVPNTwin, len(list)),
	}
	for _, tw := range list {
		t.byVif[tw.vif] = tw
		t.byLoc[tw.locVif] = tw
		t.byBD[tw.bd] = tw
	}
	return t
}

// reconcileEVPNTwinsLocked makes the live twin set match cfg: it builds the
// twins for newly opted-in domains, tears down the ones that left or whose VNI
// or local VTEP moved, and leaves the rest strictly alone.
//
// It deliberately does NOT touch the TAPs. An earlier version made the twin set
// part of the interface topology comparison, so opting one bridge domain into
// EVPN rebuilt every TAP on the box and dropped every BGP and OSPF session the
// router was holding -- a change to one domain taking out the whole control
// plane. The twins are standalone netdevices; nothing about them requires a TAP
// to move. Callers hold e.mu.
func (e *Engine) reconcileEVPNTwinsLocked(m *lcpManager, cfg *config.Config) {
	if m == nil || cfg == nil {
		return
	}
	cur := m.twins.Load()
	ourAddrs := allLocalAddrs(cfg)

	// Pass 1: decide, touching nothing. A twin is KEPT when its domain still
	// wants exactly the devices it has (same VNI and VTEP); anything else it
	// owns is going away.
	type build struct {
		name string
		vx   *config.VXLANConfig
	}
	var keep []*lcpEVPNTwin
	var removed []*lcpEVPNTwin
	var builds []build
	seen := map[string]bool{}
	for _, name := range sortedBridgeNames(cfg) {
		bd := cfg.Bridges[name]
		if bd.VXLAN == nil || !bd.VXLAN.EVPN {
			continue
		}
		seen[name] = true
		if tw := cur.byBD[name]; tw != nil {
			// Rebuilding a twin that has not moved would make zebra withdraw
			// and re-advertise the VNI for no reason.
			//
			// "Has not moved" is not enough on its own: the devices are
			// ordinary netdevices that anything with CAP_NET_ADMIN can delete,
			// and a twin the router still believes in is a bridge domain
			// reported healthy with no control plane behind it -- the exact
			// shape of failure this file keeps producing. Confirm they are
			// still there; a missing one falls through to remove-and-rebuild.
			if tw.vni == bd.VXLAN.VNI && tw.local == bd.VXLAN.Local && twinDevicesPresent(tw) {
				keep = append(keep, tw)
				continue
			}
			removed = append(removed, tw) // moved, or its devices went away
		}
		builds = append(builds, build{name, bd.VXLAN})
	}
	for bd, tw := range cur.byBD {
		if !seen[bd] {
			removed = append(removed, tw)
		}
	}

	// Pass 2: DELETE BEFORE BUILDING. The device names are derived from the
	// VNI alone, so a domain that moved only its local VTEP rebuilds under the
	// SAME names -- and a delete that ran afterwards, looking devices up by
	// name, found its own alias on the freshly built ones and deleted them.
	// The domain then had no twin, and the published snapshot said it did, so
	// no later commit ever repaired it: EVPN silently dead until a restart.
	// Deleting first also frees a name the next build may need (a bridge
	// domain renamed while keeping its VNI).
	if len(removed) > 0 {
		// UNPUBLISH BEFORE DELETING. The FDB scanner and the local-MAC export
		// run concurrently against the published snapshot; with the old set
		// still visible they would keep programming a twin whose devices are
		// mid-teardown -- and an ifindex the kernel frees here can be reused
		// by the next device created, at which point those writes land on
		// whatever now wears the number. The restructure that moved deletion
		// ahead of the builds silently moved it ahead of this store too.
		m.twins.Store(newEVPNTwins(keep, ourAddrs))
	}
	for _, tw := range removed {
		deleteEVPNTwin(tw, m.log)
		if m.log != nil {
			m.log.Info("lcp: evpn twin removed", "bridge-domain", tw.bd, "devices", tw.names)
		}
	}
	if len(removed) > 0 {
		// "Asked to go" is not "gone", and a build is about to claim these
		// names.
		var gone []string
		for _, tw := range removed {
			gone = append(gone, tw.names...)
		}
		waitLinksGone(gone, 2*time.Second, m.log)
	}

	// Pass 3: build what is missing.
	for _, b := range builds {
		if !config.LinuxCPHasAddr(cfg, b.vx.Local) {
			e.lcpProblem(m.log, "lcp: the local vtep is not an address of any linux-cp "+
				"interface, so FRR has nothing to source the EVPN session from",
				"bridge-domain", b.name, "local", b.vx.Local)
		}
		tw, err := buildEVPNTwin(b.name, b.vx)
		if err != nil {
			// Log only when the reason CHANGES. The resync tick retries a
			// failed build every few seconds, and a device permanently
			// squatting the name would otherwise write the same warning
			// forever -- the retry that makes the twin self-heal must not
			// become the thing that fills the log.
			if m.setTwinFail(b.name, err.Error()) {
				e.lcpProblem(m.log, "lcp: build the evpn twin", "bridge-domain", b.name,
					"vni", b.vx.VNI, "err", err)
			}
			continue
		}
		m.setTwinFail(b.name, "")
		if m.log != nil {
			m.log.Info("lcp: bridge domain mirrored to a Linux EVPN twin",
				"bridge-domain", b.name, "vni", tw.vni, "local", tw.local,
				"devices", tw.names, "vif", tw.vif)
		}
		keep = append(keep, tw)
	}

	// The snapshot carries the router's address set, so a reader takes ONE
	// atomic load and gets both. It used to live per-twin and be written in
	// place on a published twin -- an unsynchronized write racing the FDB
	// reader, inside a structure documented as immutable.
	m.twins.Store(newEVPNTwins(keep, ourAddrs))

	// A domain that left the config takes its failure record with it --
	// otherwise show bridge-domains reports a problem for a domain that no
	// longer exists, forever.
	m.pruneTwinFail(seen)
}

// twinDevicesPresent reports whether all three of a twin's devices still exist
// AND still carry this router's ownership alias -- a name that has been taken
// over by something else is not our twin any more, however present it is.
func twinDevicesPresent(tw *lcpEVPNTwin) bool {
	for _, n := range tw.names {
		l, err := netlink.LinkByName(n)
		if err != nil || l.Attrs().Alias != evpnAliasFor(tw.bd) {
			return false
		}
	}
	return true
}

// startLCPEVPNLocked builds the twins for a freshly started manager.
func (e *Engine) startLCPEVPNLocked(m *lcpManager, cfg *config.Config, log *slog.Logger) {
	e.reconcileEVPNTwinsLocked(m, cfg)
}

// buildEVPNTwin creates br<vni> / vx<vni> / bdl<vni> and enslaves the latter two.
//
// Any failure part-way REMOVES what was made. A twin that exists but is not
// finished is worse than an absent one: zebra will happily adopt a bridge with
// no VXLAN device under it and report a VNI that can never carry traffic, which
// looks like a working configuration in every command an operator would run.
func buildEVPNTwin(bdName string, vx *config.VXLANConfig) (*lcpEVPNTwin, error) {
	brName, vxName, locName := config.VXLANTwinNames(vx.VNI)
	tw := &lcpEVPNTwin{bd: bdName, vni: vx.VNI, local: vx.Local}

	made := []netlink.Link{}
	fail := func(format string, a ...any) (*lcpEVPNTwin, error) {
		for i := len(made) - 1; i >= 0; i-- {
			_ = netlink.LinkDel(made[i])
		}
		return nil, fmt.Errorf(format, a...)
	}

	br, err := ensureEVPNLink(bdName, brName, &netlink.Bridge{
		LinkAttrs: netlink.LinkAttrs{Name: brName},
	})
	if err != nil {
		return fail("%s: %w", brName, err)
	}
	made = append(made, br)

	// nolearning: the kernel bridge must NOT learn remote MACs off decapsulated
	// frames, because nothing is decapsulated here -- the twin carries control
	// state only, and a learned entry would be indistinguishable from one zebra
	// installed from a received route.
	vxl, err := ensureEVPNLink(bdName, vxName, &netlink.Vxlan{
		LinkAttrs: netlink.LinkAttrs{Name: vxName, MTU: 1500},
		VxlanId:   int(vx.VNI),
		SrcAddr:   net.IP(vx.Local.AsSlice()),
		Port:      4789,
		Learning:  false,
	})
	if err != nil {
		return fail("%s: %w", vxName, err)
	}
	made = append(made, vxl)

	// The local-MAC port. Local MACs are published here rather than on the
	// bridge itself so zebra sees them on a bridge port that is not the VXLAN
	// device, which is what makes it originate Type-2 with our VTEP as next hop
	// instead of treating them as remote.
	loc, err := ensureEVPNLink(bdName, locName, &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{Name: locName},
	})
	if err != nil {
		return fail("%s: %w", locName, err)
	}
	made = append(made, loc)

	for _, l := range []netlink.Link{vxl, loc} {
		if err := netlink.LinkSetMaster(l, br); err != nil {
			return fail("enslave %s to %s: %w", l.Attrs().Name, brName, err)
		}
	}
	for _, l := range []netlink.Link{vxl, loc, br} {
		if err := netlink.LinkSetUp(l); err != nil {
			return fail("%s up: %w", l.Attrs().Name, err)
		}
	}

	// Re-read the VXLAN device: its ifindex is the key every FDB entry is
	// matched on, and an adopted device's is not the one we asked for.
	vxl, err = netlink.LinkByName(vxName)
	if err != nil {
		return fail("%s reappeared without an ifindex: %w", vxName, err)
	}
	// Children first: a bridge cannot be removed while it has ports.
	tw.links = []netlink.Link{vxl, loc, br}
	// names is the DISPLAY/comparison order (bridge first), deliberately not
	// the deletion order above: lcpWanted builds the same string from config
	// alone, and the two are compared to decide whether the topology moved.
	tw.names = []string{brName, vxName, locName}
	tw.vif = vxl.Attrs().Index
	tw.locVif = loc.Attrs().Index
	tw.locLink = loc
	return tw, nil
}

// evpnOwnerAlias is stamped on every device this router creates for a twin, and
// is what makes ownership decidable across a restart.
//
// Teraplane DELETES these devices on teardown, and the names are derived from
// the VNI -- so a host that already has an unrelated `br5000` must not have it
// adopted at start and destroyed at shutdown. Matching on device TYPE is not
// enough for a bridge or a dummy: every bridge looks like every other bridge.
//
// The safe rule is never to delete by name at all, only the device this process
// created. A handle does not survive a crash, so the marker stands in for that
// record: present means we made it, absent means hands off.
const evpnOwnerAlias = "teraplane-evpn"

// evpnAliasFor is the marker's full value, naming the domain so an operator
// reading `ip -d link` knows what a stray device belonged to.
func evpnAliasFor(bd string) string { return evpnOwnerAlias + ":" + bd }

// ensureEVPNLink creates want, or adopts an existing device of that name when
// it is genuinely one of ours -- carrying our ownership marker AND matching
// what we would have built.
//
// A device of that name that is NOT ours is refused, not removed. Deleting it
// is the one mistake with a consequence outside this process: it is somebody
// else's interface, and the operator would find it gone with no explanation.
// A stale device of OURS is removed and rebuilt (a VXLAN's VNI and local VTEP
// are not editable in place).
func ensureEVPNLink(bd, name string, want netlink.Link) (netlink.Link, error) {
	existing, err := netlink.LinkByName(name)
	if err == nil {
		mine := existing.Attrs().Alias == evpnAliasFor(bd)
		switch {
		case mine && evpnLinkMatches(existing, want):
			return existing, nil // ours, and already correct
		case mine:
			// Ours but stale (a VNI or local VTEP move across a restart).
			if err := netlink.LinkDel(existing); err != nil {
				return nil, fmt.Errorf("%s is our stale device and could not be removed: %w", name, err)
			}
		default:
			return nil, fmt.Errorf("%s already exists and is not ours (alias %q, not %q); "+
				"refusing to touch it -- rename it, or give this bridge domain a different vni",
				name, existing.Attrs().Alias, evpnAliasFor(bd))
		}
	}
	if err := netlink.LinkAdd(want); err != nil {
		return nil, err
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, err
	}
	// Stamp ownership BEFORE the caller configures anything: a crash between
	// create and stamp would otherwise leave a device we made but will not
	// recognise, and the next start would refuse its own leftovers.
	if err := netlink.LinkSetAlias(link, evpnAliasFor(bd)); err != nil {
		_ = netlink.LinkDel(link)
		return nil, fmt.Errorf("%s: could not stamp ownership: %w", name, err)
	}
	return netlink.LinkByName(name)
}

// evpnLinkMatches reports whether an existing device of OURS is still the one
// want describes. Ownership is checked by the caller; this is only the "is it
// still configured the way we would build it" half.
func evpnLinkMatches(existing, want netlink.Link) bool {
	switch w := want.(type) {
	case *netlink.Bridge:
		_, ok := existing.(*netlink.Bridge)
		return ok
	case *netlink.Dummy:
		_, ok := existing.(*netlink.Dummy)
		return ok
	case *netlink.Vxlan:
		v, ok := existing.(*netlink.Vxlan)
		return ok && v.VxlanId == w.VxlanId && v.SrcAddr.Equal(w.SrcAddr) &&
			v.Port == w.Port && v.Learning == w.Learning
	}
	return false
}

// stopLCPEVPN removes every twin. Deleting the devices is what withdraws our
// EVPN routes from the fabric: zebra sees the VNI disappear and bgpd unadvertises.
func (m *lcpManager) stopLCPEVPN() {
	cur := m.twins.Load()
	m.twins.Store(newEVPNTwins(nil, nil))
	var gone []string
	for _, tw := range cur.byBD {
		gone = append(gone, deleteEVPNTwin(tw, m.log)...)
	}
	// Same reason as the VLAN devices: "asked to go" is not "gone", and the next
	// start has to be able to claim these names.
	waitLinksGone(gone, 2*time.Second, m.log)
}

// deleteEVPNTwin removes one twin's devices and reports the names it deleted.
//
// Ownership is re-checked at teardown rather than trusted from the handle:
// between start and stop the name may have been taken over by something else,
// and deleting that is the one mistake with consequences outside this process.
func deleteEVPNTwin(tw *lcpEVPNTwin, log *slog.Logger) []string {
	var gone []string
	for _, l := range tw.links { // children before the bridge they are on
		name := l.Attrs().Name
		cur, err := netlink.LinkByName(name)
		if err != nil {
			continue // already gone
		}
		if cur.Attrs().Alias != evpnAliasFor(tw.bd) {
			if log != nil {
				log.Warn("lcp: not deleting an evpn twin device that is no longer ours",
					"device", name, "alias", cur.Attrs().Alias)
			}
			continue
		}
		if err := netlink.LinkDel(cur); err != nil && log != nil {
			log.Warn("lcp: delete evpn twin device", "device", name, "err", err)
		}
		gone = append(gone, name)
	}
	return gone
}

// --- the FDB mirror ---------------------------------------------------------

// lcpEVPNWatch re-syncs the FDB on every event burst and on a periodic tick.
// Runs until m.done closes. The trigger channel is fed by lcpNeigh.
func (e *Engine) lcpEVPNWatch(m *lcpManager) {
	tick := time.NewTicker(evpnResyncPeriod)
	defer tick.Stop()
	exp := time.NewTicker(evpnExportPeriod)
	defer exp.Stop()
	e.lcpEVPNSync(m) // the subscription is already open, so this leaves no gap
	for {
		select {
		case <-m.done:
			return
		case <-m.evpnTrig:
			// Let the rest of a burst (a session coming up with a few hundred
			// MACs behind it) land before dumping once for all of it.
			time.Sleep(50 * time.Millisecond)
			drainTrigger(m.evpnTrig)
			e.lcpEVPNSync(m)
		case <-tick.C:
			e.superviseEVPNTwins(m)
			e.lcpEVPNSync(m)
		case <-exp.C:
			e.lcpEVPNExport(m)
		}
	}
}

// superviseEVPNTwins runs on the resync tick and is the only thing that gets a
// broken twin back on its own. It re-runs the reconcile when a domain's build
// is recorded as failed, or when a live twin's devices have gone missing.
//
// Without it neither failure self-heals. A refused build told the operator to
// remove the conflicting device; they did, and nothing happened until some
// unrelated commit -- the resync tick re-read the FDB forever but nothing ever
// re-attempted the build. A twin someone deleted was worse: the router went on
// reporting the domain as up, because the reconcile only compared the config
// to its own snapshot and never asked the kernel.
//
// Cheap enough to run on every tick: three LinkByName per EVPN domain, and it
// returns immediately when there is nothing to do.
func (e *Engine) superviseEVPNTwins(m *lcpManager) {
	m.twinFailMu.Lock()
	work := len(m.twinFail) > 0
	m.twinFailMu.Unlock()
	if !work {
		for _, tw := range m.twins.Load().byBD {
			if !twinDevicesPresent(tw) {
				work = true
				break
			}
		}
	}
	if !work {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lcp != m {
		return // superseded by a port restart; the new manager reconciles itself
	}
	// The reconcile reports failures through lcpProblem, whose list a COMMIT
	// drains into its API response. A background retry has no response to
	// carry them, and a build that keeps failing would otherwise append one
	// problem per tick until the next commit flushed hundreds of stale lines
	// at whoever runs it. The failure stays visible where it belongs:
	// twinFail, which show bridge-domains reads.
	mark := len(e.lcpProblems)
	e.reconcileEVPNTwinsLocked(m, e.candidateOrActiveEffective())
	e.lcpProblems = e.lcpProblems[:mark]
}

// --- local MAC advertisement ------------------------------------------------

// lcpEVPNExport publishes this router's local stations onto each twin's dummy
// port, where zebra picks them up and bgpd originates Type-2 for them.
//
// Declarative, like the inbound half: the desired set is computed fresh, the
// published set is read back from the kernel, and the difference is applied. A
// station that ages out of the L2FIB simply stops being desired and is
// withdrawn on the next pass -- nothing has to notice it went.
func (e *Engine) lcpEVPNExport(m *lcpManager) {
	// The same lock as the inbound sync: both walk the FDB, and the export
	// writes to it. Serializing them keeps a read-back from seeing half of
	// another pass's writes.
	m.evpnSyncMu.Lock()
	defer m.evpnSyncMu.Unlock()
	run := e.run.Load()
	if run == nil {
		return
	}
	fdb, err := netlink.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		if m.log != nil {
			m.log.Debug("lcp: bridge fdb dump (export)", "err", err)
		}
		return
	}
	snap := m.twins.Load()
	published := map[int]map[[6]byte]bool{}
	for i := range fdb {
		tw := snap.byLoc[fdb[i].LinkIndex]
		if tw == nil || !evpnIsOurs(fdb[i]) {
			continue
		}
		var mac [6]byte
		copy(mac[:], fdb[i].HardwareAddr)
		if published[tw.locVif] == nil {
			published[tw.locVif] = map[[6]byte]bool{}
		}
		// The kernel returns each bridge entry twice, once per VLAN view. A
		// set, not a count, so the duplicate is not a second station.
		published[tw.locVif][mac] = true
	}

	// One MAC-table snapshot for every domain: L2Fib is a fan-out to every
	// worker, and this runs on a timer whether or not anything changed.
	names := make([]string, 0, len(snap.byBD))
	for bd := range snap.byBD {
		names = append(names, bd)
	}
	local := run.EVPNLocalMACsBatch(names)
	for _, tw := range snap.byBD {
		have := published[tw.locVif]
		want := map[[6]byte]bool{}
		for _, mac := range local[tw.bd] {
			want[mac] = true
		}
		var added, removed int
		for mac := range want {
			if have[mac] {
				continue
			}
			if err := evpnPublishMAC(tw.locLink, mac, true); err != nil {
				if m.log != nil {
					m.log.Debug("lcp: publish local mac", "bridge-domain", tw.bd,
						"mac", net.HardwareAddr(mac[:]), "err", err)
				}
				continue
			}
			added++
		}
		for mac := range have {
			if want[mac] {
				continue
			}
			if err := evpnPublishMAC(tw.locLink, mac, false); err != nil {
				if m.log != nil {
					m.log.Debug("lcp: withdraw local mac", "bridge-domain", tw.bd,
						"mac", net.HardwareAddr(mac[:]), "err", err)
				}
				continue
			}
			removed++
		}
		if (added > 0 || removed > 0) && m.log != nil {
			m.log.Debug("lcp: local stations republished", "bridge-domain", tw.bd,
				"advertised", len(want), "added", added, "withdrawn", removed)
		}
	}
}

// evpnIsOurs reports whether an FDB row on a twin's dummy port is one WE
// published, and may therefore be withdrawn.
//
// It is a bridge-side entry with NUD_NOARP and not NUD_PERMANENT -- which is
// exactly what `bridge fdb add ... master static` writes, measured.
//
// Two different bitfields are in play and they are easy to conflate. Neigh.Flags
// holds NTF_* (SELF, MASTER, EXT_LEARNED): WHOSE table the row is about -- the
// device's own (`self`) or the bridge's (`master`). Neigh.State holds NUD_*
// (PERMANENT, NOARP, REACHABLE): what kind of entry it is.
//
// So `n.Flags&NTF_SELF == 0` means "not a self entry", i.e. a bridge-side one.
// The kernel does not set NTF_MASTER on a dump, which is why absence of SELF is
// the test rather than presence of MASTER.
//
// The STATE is what carries the weight here. Everything else the kernel puts on
// that device -- the port's own address, and the multicast groups it joins --
// is PERMANENT, and sweeping any of it would tear the port off the bridge every
// pass. The flags check says what kind of row this is about; on a dummy port
// nothing observed needs it.
func evpnIsOurs(n netlink.Neigh) bool {
	return n.Flags&unix.NTF_SELF == 0 &&
		n.State&unix.NUD_NOARP != 0 && n.State&unix.NUD_PERMANENT == 0 &&
		len(n.HardwareAddr) == 6
}

// evpnPublishMAC adds or removes one local station on a twin's dummy port.
func evpnPublishMAC(link netlink.Link, mac [6]byte, add bool) error {
	n := &netlink.Neigh{
		LinkIndex:    link.Attrs().Index,
		Family:       unix.AF_BRIDGE,
		State:        unix.NUD_NOARP, // `static`, NOT `permanent`: see evpnIsOurs
		Flags:        unix.NTF_MASTER,
		HardwareAddr: net.HardwareAddr(mac[:]),
	}
	if add {
		return netlink.NeighAppend(n)
	}
	err := netlink.NeighDel(n)
	if errors.Is(err, unix.ENOENT) {
		return nil // already gone
	}
	return err
}

func drainTrigger(ch chan struct{}) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

// lcpEVPNTrigger asks for a re-sync. Non-blocking: the channel is a doorbell,
// not a queue, because the sync reads the whole FDB regardless of how many
// events prompted it.
func (m *lcpManager) lcpEVPNTrigger(linkIndex int) {
	if m.twins.Load().byVif[linkIndex] == nil {
		return
	}
	select {
	case m.evpnTrig <- struct{}{}:
	default:
	}
}

// lcpEVPNSync reads the kernel's whole bridge FDB and hands each twin's learned
// state to the runner as that bridge domain's EVPN layer.
func (e *Engine) lcpEVPNSync(m *lcpManager) {
	// Dump and apply as one unit, for the same reason as the MPLS mirror: two
	// overlapping dumps can otherwise apply out of order and leave the older
	// kernel view programmed. The runner is loaded inside the lock because a
	// port restart swaps it.
	m.evpnSyncMu.Lock()
	defer m.evpnSyncMu.Unlock()
	run := e.run.Load()
	if run == nil {
		return
	}
	tw := m.twins.Load()
	out, macs, err := evpnScan(tw)
	if err != nil {
		if m.log != nil {
			m.log.Debug("lcp: bridge fdb dump", "err", err)
		}
		return
	}
	run.SetLcpEVPN(out)
	// An irb unit whose domain gained its first remote VTEP or lost its
	// last is re-derived (operirb.go).
	e.noteEVPNTunnels(out)
	if m.log != nil {
		m.log.Debug("lcp: evpn fdb synced", "domains", len(out), "remote-macs", macs)
	}
}

// EVPNTwinInfo is one bridge domain's Linux-twin state, for `show
// bridge-domains`. Without it a domain whose twin is missing looks exactly
// like a healthy one with a quiet fabric: both report `learned none`.
type EVPNTwinInfo struct {
	Devices []string // br/vx/bdl, in display order
	Up      bool     // the twin exists and this router owns it
	Problem string   // why not, when Up is false
	Refused int      // remote VTEPs rejected by the per-domain cap
}

// EVPNTwins reports the twin state per bridge domain. Safe from any goroutine.
func (e *Engine) EVPNTwins() map[string]EVPNTwinInfo {
	e.mu.Lock()
	m := e.lcp
	e.mu.Unlock()
	if m == nil {
		return nil
	}
	out := map[string]EVPNTwinInfo{}
	snap := m.twins.Load()
	for bd, tw := range snap.byBD {
		out[bd] = EVPNTwinInfo{Devices: tw.names, Up: true,
			Refused: int(tw.refused.Load())}
	}
	// Domains whose twin could not be built are the whole point: they have no
	// entry above, so their failure is carried separately.
	m.twinFailMu.Lock()
	for bd, why := range m.twinFail {
		if _, ok := out[bd]; !ok {
			out[bd] = EVPNTwinInfo{Problem: why}
		}
	}
	m.twinFailMu.Unlock()
	return out
}

// evpnScan reads the kernel's whole bridge FDB and turns the rows on our twins
// into per-bridge-domain EVPN state. Split from lcpEVPNSync so a test can drive
// the real netlink path -- the dump, the attribute parsing and the filter -- on
// real devices without an engine or a dataplane behind it.
func evpnScan(snap *evpnTwins) (map[string]runner.LcpEVPNDomain, int, error) {
	// Dumped unfiltered and matched by ifindex in Go. The kernel's AF_BRIDGE
	// dump path reads the request header as an ifinfomsg rather than an ndmsg,
	// so a per-link filter is not portable; the FDB is small enough that the
	// distinction is not worth depending on.
	fdb, err := netlink.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		return nil, 0, err
	}
	out := make(map[string]runner.LcpEVPNDomain, len(snap.byBD))
	for name := range snap.byBD {
		out[name] = runner.LcpEVPNDomain{
			Tunnels: map[netip.Addr]bool{},
			MACs:    map[[6]byte]netip.Addr{},
		}
	}
	macs := 0
	capped := map[string]int{}
	for i := range fdb {
		tw := snap.byVif[fdb[i].LinkIndex]
		if tw == nil {
			continue
		}
		ent, ok := evpnClassify(fdb[i], tw.local, snap.localAddrs)
		if !ok {
			continue
		}
		d := out[tw.bd]
		// The flood list is bounded: its size is decided by peers, not by us.
		// A VTEP already present is always accepted (the cap must not make an
		// existing tunnel flap); only NEW ones past the limit are refused.
		if !d.Tunnels[ent.VTEP] && len(d.Tunnels) >= evpnMaxRemoteVTEPs {
			capped[tw.bd]++
			continue
		}
		// Both route types reference a remote VTEP, and the tunnel set is their
		// UNION. Reconciling against Type-3 alone would tear down a tunnel that
		// unicast Type-2 entries still point at.
		d.Tunnels[ent.VTEP] = true
		if !ent.Type3 {
			// A station that appears behind two VTEPs at once is a MAC move
			// caught mid-flight, or a duplicate. Last row wins, and the next
			// sync settles it -- the dump is a snapshot, not a stream, so
			// there is no ordering to preserve between rows of one dump.
			d.MACs[ent.MAC] = ent.VTEP
			macs++
		}
	}
	// Publish the per-scan refusal gauge -- including the return to zero when
	// the fabric shrinks back under the limit -- and warn once per CHANGE, not
	// once per scan: the resync runs every few seconds and a steady overload
	// would otherwise write the same line to the log forever.
	for bd, tw := range snap.byBD {
		n := uint64(capped[bd])
		if tw.refused.Swap(n) != n && n > 0 {
			slog.Warn("lcp: refusing remote VTEPs past the per-domain limit; the fabric is "+
				"advertising more than this router will build tunnels to",
				"bridge-domain", bd, "limit", evpnMaxRemoteVTEPs, "refused", n)
		}
	}
	return out, macs, nil
}

// evpnEntry is one FDB row understood as an EVPN route.
type evpnEntry struct {
	MAC   [6]byte
	VTEP  netip.Addr
	Type3 bool // the all-zero MAC: an IMET flood-list member, not a station
}

// evpnClassify decides whether one FDB row is an EVPN route for us, and which.
//
// The filter is what FRR was MEASURED to write, not what it might be expected
// to. The two route types carry DIFFERENT flags:
//
//	Type-3:  00:00:00:00:00:00 dst 10.2.0.2 self permanent      <- NO extern_learn
//	Type-2:  02:00:00:00:00:22 dst 10.2.0.2 self extern_learn   <- NOT permanent
//
// so a filter demanding either flag silently consumes nothing of the other
// kind. What they share is `self` and a non-zero dst -- and that is also what
// the noise on the same device lacks. The dst is the discriminator that carries
// the weight: a bridge-side entry (the device's own MAC, or a learned station)
// is `master` with no dst at all. `self` is checked too, as the flag that says
// the entry is about the VXLAN device itself rather than about the bridge.
//
// The caller has already established that the row is on a device we own.
func evpnClassify(n netlink.Neigh, local netip.Addr, ours map[netip.Addr]bool) (evpnEntry, bool) {
	if n.Flags&unix.NTF_SELF == 0 {
		return evpnEntry{}, false
	}
	vtep, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return evpnEntry{}, false
	}
	vtep = vtep.Unmap()
	switch {
	case !vtep.IsValid(), vtep.IsUnspecified(), vtep.IsMulticast():
		return evpnEntry{}, false
	case !vtep.Is4():
		// The dataplane's tunnels are IPv4-only (AddVXLANTunnel takes a v4
		// VTEP pair). An IPv6 underlay is a first-release exclusion, and
		// silently truncating one would build a tunnel to the wrong place.
		return evpnEntry{}, false
	case vtep.IsLoopback(), vtep.IsLinkLocalUnicast():
		// Not routable as an underlay destination by anyone. A tunnel to one
		// is at best a black hole and at worst a local loop.
		return evpnEntry{}, false
	case vtep == local, ours[vtep]:
		// Ourselves. The configured VTEP is the obvious case, but ANY address
		// this router owns is one: the far end of such a tunnel is us, so the
		// encapsulated frame comes straight back, decapsulates, and re-enters
		// the domain -- a loop that looks like a working flood list. A peer
		// choosing the address decides which of our interfaces it points at,
		// which is why the whole set is checked and not just one.
		return evpnEntry{}, false
	}
	if len(n.HardwareAddr) != 6 {
		return evpnEntry{}, false
	}
	var e evpnEntry
	copy(e.MAC[:], n.HardwareAddr)
	e.VTEP = vtep
	if e.MAC == ([6]byte{}) {
		e.Type3 = true
		return e, true
	}
	if e.MAC[0]&1 == 1 {
		// A group MAC cannot be a station. EVPN never advertises one as Type-2;
		// something else put it there.
		return evpnEntry{}, false
	}
	return e, true
}

// sortedBridgeNames orders bridge domains so twin creation is deterministic.
func sortedBridgeNames(cfg *config.Config) []string {
	out := make([]string, 0, len(cfg.Bridges))
	for n := range cfg.Bridges {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// allLocalAddrs is every address this router configures, across interfaces and
// their VLAN subinterfaces. Used to refuse a remote VTEP that is really us.
func allLocalAddrs(cfg *config.Config) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, ifc := range cfg.Interfaces {
		for _, a := range ifc.Addrs {
			out[a.Addr()] = true
		}
		for _, sub := range ifc.VLANs {
			if sub == nil {
				continue
			}
			for _, a := range sub.Addrs {
				out[a.Addr()] = true
			}
		}
	}
	return out
}

// pruneTwinFail drops failure records for domains not in the given set (the
// EVPN-enabled domains of the config just reconciled).
func (m *lcpManager) pruneTwinFail(live map[string]bool) {
	m.twinFailMu.Lock()
	defer m.twinFailMu.Unlock()
	for bd := range m.twinFail {
		if !live[bd] {
			delete(m.twinFail, bd)
		}
	}
}

// setTwinFail records (or clears, with an empty why) why a domain has no twin.
// Reports whether that CHANGED anything, so a caller on the retry path can log
// a new failure without logging a continuing one on every tick.
func (m *lcpManager) setTwinFail(bd, why string) bool {
	m.twinFailMu.Lock()
	defer m.twinFailMu.Unlock()
	if m.twinFail == nil {
		m.twinFail = map[string]string{}
	}
	prev, had := m.twinFail[bd]
	if why == "" {
		delete(m.twinFail, bd)
		return had
	}
	m.twinFail[bd] = why
	return !had || prev != why
}
