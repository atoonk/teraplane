package runner

import (
	"fmt"
	"log/slog"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"golang.org/x/sys/unix"
)

// Where the link of each followed port is read from, and what the device
// under it is. Every port the monitor follows has exactly one source:
//
//	netdev  a kernel netdev, read by netlink (link.go): afpacket,
//	        afpacketmmap, afxdp, mlx5, and dpdk wherever packetio reports a
//	        kernel netdev under the device (Info.KernelIfIndex: a bifurcated
//	        ConnectX, a net_af_packet vdev over a veth), whatever the
//	        interface is called;
//	pmd     a dpdk device the kernel has no netdev for (vfio, uio): the
//	        PMD's own link (Device.Link), polled;
//	memif   the peer connected (memif.Port.LinkState), polled;
//	vhost   queue pair 0 ready (vhostuser.Port.LinkState), polled;
//	bond    the bundle: whether the bond has a member to send on, as the
//	        bond monitor works it out (syncBond, bondsync.go) from its
//	        members' readings here and from LACP. Not read: given to the
//	        machine each time it is worked out (bondFeed).
//
// A dpdk virtual device with no kernel netdev under it (net_null, net_ring)
// has no link to read: its machine is unsupportedDriver, eligible by policy.
//
// The polled sources are read by two goroutines of their own (pollLinks),
// every linkPollEvery, with no runner lock held, and the reads are given to
// the machines under linkMu like the netlink monitor's. One reads the peers
// (memif, vhost-user: an atomic load each); the other reads the PMDs, a call
// into the driver that may block, and publishes each read before the next
// (pollPass). A PMD that hangs so holds up the other PMDs and nothing else: a
// peer that goes away is withdrawn and rung meanwhile, and neither the start
// nor the stop waits on it for longer than linkPMDJoin. Each port is read by
// one of them only, one read at a time. The monitor's goroutine stays the one
// owner of the machines' deadlines (operService): a read that a machine is
// owed on a polled port is handed to the pollers (linkWatch.owed) and not
// asked for again until its poller has answered it.

// linkSource is where a port's link is read from.
type linkSource uint8

const (
	linkSrcNetdev      linkSource = iota // netlink, by ifindex
	linkSrcPMD                           // dpdk Device.Link
	linkSrcMemif                         // memif LinkState
	linkSrcVhost                         // vhost-user LinkState
	linkSrcUnsupported                   // nothing to read: a virtual PMD with no carrier
	linkSrcBond                          // a bond's bundle, given by the bond monitor
)

func (s linkSource) String() string {
	switch s {
	case linkSrcNetdev:
		return "netdev"
	case linkSrcPMD:
		return "pmd"
	case linkSrcMemif:
		return "memif"
	case linkSrcVhost:
		return "vhost"
	case linkSrcUnsupported:
		return "unsupported"
	case linkSrcBond:
		return "bond"
	}
	return fmt.Sprintf("linkSource(%d)", uint8(s))
}

// linkIdentityKind is what kind of thing a linkIdentity names.
type linkIdentityKind uint8

const (
	linkIDNone   linkIdentityKind = iota // nothing: never the same as anything
	linkIDNetdev                         // a kernel netdev, by ifindex
	linkIDDpdk                           // a dpdk device with no netdev, by its canonical device string
	linkIDMemif                          // a memif socket and interface id
	linkIDVhost                          // a vhost-user socket
	linkIDBond                           // a bond, by its name and how it aggregates which members
)

// linkIdentity is the device under a port, as far as what is known of it may
// cross a port restart: the next runner goes on from a port's evidence only
// when it opened the same identity (and, for a netdev, one not deleted since:
// the gone latch, which is the carry's own). The fields are by kind:
//
//	netdev  ifindex
//	dpdk    device: the PCI address in its canonical form, and the devargs
//	memif   device: the socket path; id: the interface id
//	vhost   device: the socket path
//	bond    device: the bond's name, its members in order, its LACP mode
//	        and its min-links (bondIdentity)
//
// Two identities are the same when they are equal and name something. Each
// runner hands on its own (operHandOver, linkHandOver), so a port opened on A,
// then on B, then on A again starts the third time from B's, which is not A's:
// A's evidence is not brought back.
type linkIdentity struct {
	kind    linkIdentityKind
	ifindex int
	device  string
	id      uint32
}

func (a linkIdentity) same(b linkIdentity) bool { return a.kind != linkIDNone && a == b }

func (a linkIdentity) String() string {
	switch a.kind {
	case linkIDNetdev:
		return fmt.Sprintf("ifindex %d", a.ifindex)
	case linkIDDpdk:
		return "dpdk " + a.device
	case linkIDMemif:
		return fmt.Sprintf("memif %s id %d", a.device, a.id)
	case linkIDVhost:
		return "vhost " + a.device
	case linkIDBond:
		return "bond " + a.device
	}
	return "none"
}

// linkNetdev is the identity of the netdev at ifindex index.
func linkNetdev(index int) linkIdentity { return linkIdentity{kind: linkIDNetdev, ifindex: index} }

// pciBDF is a PCI address with or without its domain.
var pciBDF = regexp.MustCompile(`^(?:[0-9a-fA-F]{4}:)?[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$`)

// dpdkCanonicalDevice is a dpdk device string in one spelling: a PCI address
// with its domain and in lower case (03:00.0 and 0000:03:00.0 are one
// device), followed by its arguments as written, and the devargs. Anything
// that is not a PCI address is kept as written.
func dpdkCanonicalDevice(device, devargs string) string {
	head, args, _ := strings.Cut(device, ",")
	if pciBDF.MatchString(head) {
		head = strings.ToLower(head)
		if strings.Count(head, ":") == 1 {
			head = "0000:" + head
		}
	}
	out := head
	if args != "" {
		out += "," + args
	}
	if devargs != "" {
		out += "|" + devargs
	}
	return out
}

// linkPoll is one read of a polled source: the link up or not, the
// connection generation of a memif or vhost-user port (0 for a PMD), or the
// error that kept the read from answering. Any error is no answer: a PMD's
// ErrLinkUnknown, and packetio.ErrClosed of a device closed under the read,
// say nothing of the link.
type linkPoll struct {
	up    bool
	gen   uint64
	speed uint32 // Mbit/s, where the source says it (a PMD)
	err   error
}

// linkPoller reads a polled source. It is called with no runner lock held,
// from the poller's goroutine only.
type linkPoller interface{ pollLink() linkPoll }

// linkStater is the memif and vhost-user ports' LinkState.
type linkStater interface{ LinkState() (up bool, gen uint64) }

type statePoller struct{ s linkStater }

func (p statePoller) pollLink() linkPoll {
	up, gen := p.s.LinkState()
	return linkPoll{up: up, gen: gen}
}

// dpdkLink is what the link follower needs of an open dpdk device, recorded
// by the opener (openDpdkDevice) under mapMu: what was opened, the netdev the
// kernel has under it (0 for none), and the read of its link.
type dpdkLink struct {
	device, devargs string // as handed to Open
	driver          string // the PMD
	kernelIfIndex   int    // packetio Info.KernelIfIndex
	read            func() (up bool, speedMbps uint32, err error)
}

// markLinkOpen records that the backend open of port name begins now: the
// physical restart its grace runs from (operAttachLocked).
func (r *Runner) markLinkOpen(name string) {
	now := linkNow()
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if r.linkOpenAt == nil {
		r.linkOpenAt = map[string]time.Time{}
	}
	r.linkOpenAt[name] = now
}

// forgetDpdk forgets an open dpdk device before it is closed: DPDK reuses
// port ids, so a read through a stale handle could otherwise answer for
// whatever port was opened next.
func (r *Runner) forgetDpdk(name string) {
	r.dpdkDevs.Delete(name)
	r.mapMu.Lock()
	delete(r.dpdkLinks, name)
	r.mapMu.Unlock()
}

type pmdPoller struct {
	read func() (bool, uint32, error)
}

func (p pmdPoller) pollLink() linkPoll {
	up, speed, err := p.read()
	return linkPoll{up: up, speed: speed, err: err}
}

// driverWatchesOf is the ports to follow that linkWatchOf does not: dpdk,
// memif and vhost-user, each with the source it is read from. The dpdk source
// is what packetio says the device is, never a guess from the interface's
// name: a netdev under it is followed through netlink, by its ifindex; a PCI
// device the kernel has none for, by its PMD; and a virtual device with
// neither has no link signal.
func (r *Runner) driverWatchesOf(cfg *config.Config) []*linkWatch {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	var out []*linkWatch
	for _, name := range slices.Sorted(maps.Keys(cfg.Interfaces)) {
		ifc := cfg.Interfaces[name]
		if _, opened := r.Ports[name]; !opened {
			continue
		}
		w := &linkWatch{name: name, driver: ifc.Driver}
		switch ifc.Driver {
		case "dpdk":
			l, ok := r.dpdkLinks[name]
			if !ok {
				continue
			}
			switch {
			case l.kernelIfIndex != 0:
				w.src, w.index, w.id = linkSrcNetdev, l.kernelIfIndex, linkNetdev(l.kernelIfIndex)
			case ifc.DPDK.IsVdev():
				w.src, w.id = linkSrcUnsupported, linkIdentity{kind: linkIDDpdk, device: dpdkCanonicalDevice(l.device, l.devargs)}
			default:
				w.src, w.poll, w.kdrv = linkSrcPMD, pmdPoller{l.read}, l.driver
				w.id = linkIdentity{kind: linkIDDpdk, device: dpdkCanonicalDevice(l.device, l.devargs)}
			}
		case "memif":
			p := r.memifPorts[name]
			if p == nil || ifc.Memif == nil {
				continue
			}
			w.src, w.poll = linkSrcMemif, statePoller{p}
			w.id = linkIdentity{kind: linkIDMemif, device: filepath.Clean(ifc.Memif.Socket), id: ifc.Memif.ID}
		case "vhostuser":
			p := r.vhostPorts[name]
			if p == nil || ifc.Vhost == nil {
				continue
			}
			w.src, w.poll = linkSrcVhost, statePoller{p}
			w.id = linkIdentity{kind: linkIDVhost, device: filepath.Clean(ifc.Vhost.Socket)}
		default:
			continue
		}
		out = append(out, w)
	}
	return out
}

// netdevDriverOf is the kernel driver of a netdev (ethtool's driver name:
// veth, ixgbe, mlx5_core), or "" when it cannot be read. A variable for the
// tests.
var netdevDriverOf = func(dev string) string {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(fd)
	info, err := unix.IoctlGetEthtoolDrvinfo(fd, dev)
	if err != nil {
		return ""
	}
	return unix.ByteSliceToString(info.Driver[:])
}

// linkGentleDrivers are the kernel drivers an AF_XDP bind leaves the link of
// alone: virtual devices, whose carrier is the peer's or nobody's. Every
// other driver, and one that cannot be read, is taken for a NIC whose bind
// resets it (ixgbe darkens its link for 4-6 s).
var linkGentleDrivers = map[string]bool{"veth": true, "dummy": true, "tun": true, "virtio_net": true}

// operGraceFor is the restart grace of a port as this attachment opened it:
// how long a link that goes dark as the port is opened again is taken for the
// restart's own doing (openingOf, operOpening.grace).
func operGraceFor(w *linkWatch) time.Duration { return openingOf(w).grace() }

// operOpening is how a port was opened, as far as its restart grace goes: the
// source, the driver and the driver under it, and for a bond whether it is
// LACP and how its members were opened. The runner that replaces another is
// handed this, not a length (operCarried): what a close may have left dark is
// worked out by the policy of the runner that asks.
type operOpening struct {
	src          linkSource
	driver, kdrv string
	lacp         bool          // a bond: LACP
	members      []operOpening // a bond: its members that are followed
}

// openingOf is how w was opened.
func openingOf(w *linkWatch) operOpening {
	if w.src == linkSrcBond && w.bondOpened != nil {
		return *w.bondOpened
	}
	return operOpening{src: w.src, driver: w.driver, kdrv: w.kdrv}
}

// grace is the restart grace of an opening (the constants beside
// operBindOnset). Only an opening that can darken the link has one:
//
//	AF_PACKET, mlx5, and dpdk over a kernel netdev: none (they open without
//	  touching the link);
//	AF_XDP: operGraceAFXDP on a NIC whose bind resets it, and on one whose
//	  kernel driver is not known; none on a virtual device (linkGentleDrivers);
//	a dpdk PMD (the device is started again): operGracePMD, none, whatever
//	  the PMD: on a NIC Open has waited for the carrier, and a virtual PMD's
//	  link is a peer's or nobody's;
//	memif and vhost-user (the peer reconnects to the socket listened on
//	  again): operGracePeer, always. It ends at the first read of the peer
//	  ready (peerReady): the reconnect is the whole of the dark it is for;
//	a bond: the longest of its members' (bondWatchesOf), and at least
//	  operGraceLACP for an LACP bond, whose bundle is down from its opening
//	  until the partner has agreed again.
func (o operOpening) grace() time.Duration {
	switch o.src {
	case linkSrcPMD:
		return operGracePMD
	case linkSrcMemif, linkSrcVhost:
		return operGracePeer
	case linkSrcBond:
		var g time.Duration
		if o.lacp {
			g = operGraceLACP
		}
		for _, m := range o.members {
			g = max(g, m.grace())
		}
		return g
	case linkSrcNetdev:
		if o.driver == "afxdp" && !linkGentleDrivers[o.kdrv] {
			return operGraceAFXDP
		}
	}
	return 0
}

// linkPollEvery is how often the polled sources are read. A PMD read is one
// call into the driver, a memif or vhost-user read one atomic load. A
// variable for the tests.
var linkPollEvery = 100 * time.Millisecond

// linkPollTicker is a poller's clock: a channel that is ready every
// linkPollEvery, and its stop. Each poller has its own. A variable for the
// tests, which drive the pollers by their kick.
var linkPollTicker = func() (<-chan time.Time, func()) {
	t := time.NewTicker(linkPollEvery)
	return t.C, t.Stop
}

// pollLinks reads one class of the polled sources (pollPass: the peers, or
// the PMDs when blocking) until stop is closed: at every tick
// (linkPollTicker, made by the caller), and at once when the monitor hands it
// a read a machine is owed (kick). No read is started once stop is closed.
func (r *Runner) pollLinks(stop, kick <-chan struct{}, tick <-chan time.Time, done func(), blocking bool) {
	defer done()
	for {
		if linkStopping(stop) {
			return
		}
		select {
		case <-stop:
			return
		case <-tick:
		case <-kick:
		}
		r.pollPass(stop, blocking)
	}
}

// pollBlocks is whether a read of w's source is a call that may block: any
// polled source but a memif or vhost-user peer, whose read is an atomic load.
func pollBlocks(w *linkWatch) bool { return w.src != linkSrcMemif && w.src != linkSrcVhost }

// pollRound reads every polled source once: the peers, then the PMDs
// (pollPass). The pollers' goroutines each make their own half of it.
func (r *Runner) pollRound(stop <-chan struct{}) {
	r.pollPass(stop, false)
	r.pollPass(stop, true)
}

// pollPass reads the polled sources of one class once, in the order of the
// port names, and gives each read to its port (linkPolled): the peers, or
// with blocking the sources whose read may block (pollBlocks). The reads are
// made with no lock held. What a read of a source that may block changed is
// published (operRing) before the next such read begins, so one that hangs
// keeps no change made before it from the engine.
func (r *Runner) pollPass(stop <-chan struct{}, blocking bool) {
	r.linkMu.Lock()
	var ws []*linkWatch
	for _, name := range slices.Sorted(maps.Keys(r.linkWatches)) {
		if w := r.linkWatches[name]; w.poll != nil && pollBlocks(w) == blocking {
			ws = append(ws, w)
		}
	}
	r.linkMu.Unlock()
	for _, w := range ws {
		if linkStopping(stop) {
			break
		}
		p := w.poll.pollLink()
		r.linkPolled(w, p, linkNow())
		if blocking {
			r.operRing()
		}
	}
	r.operRing()
}

// linkPolled records one read of a polled source. A read that worked is the
// link up or down; one that did not is no answer, and decides nothing.
//
// A memif or vhost-user port whose connection generation changed between two
// reads that both said up lost its peer in between, unseen: that is a loss
// for what the workers learned of their neighbors there (OperLink.LossRev),
// though routing never saw the link down. Any change of the generation is a
// new peer, which does not inherit the up hold its predecessor was waiting
// out (reconnected): its own begins at its first read up.
//
// The scheduler is woken (operKick) when the read answered one it handed over,
// or brought what the machine waits for next forward: it waits for the
// earliest deadline there is, and one that moved later only wakes it early,
// to find nothing due and wait again. A read up that begins an up hold is
// such a read; one that only keeps the evidence fresh is not.
func (r *Runner) linkPolled(w *linkWatch, p linkPoll, now time.Time) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if r.linkStopped || r.linkWatches[w.name] != w {
		return
	}
	m, now := r.operMachineLocked(w.name, now)
	var beforeAt time.Time
	var beforeKind operDue
	if m != nil {
		beforeAt, beforeKind = m.nextDeadline()
	}
	answered := w.owed
	w.owed = false
	w.observedAt = now
	if p.err != nil {
		if !w.unreadable {
			slog.Warn("link poller: cannot read a port's link, its link is unknown until a read works", "interface", w.name, "source", w.src, "err", p.err)
			r.linkRawChangedLocked()
		}
		w.unreadable = true
		w.readErrors++
		if m != nil {
			r.operNoteLocked(m, m.readFailed(now))
		}
	} else {
		if w.unreadable {
			w.unreadable = false
			r.linkRawChangedLocked()
			slog.Info("link poller: a port's link can be read again", "interface", w.name, "source", w.src)
		}
		w.speed = p.speed
		w.read, w.lastGoodAt = true, now
		newConn := (w.src == linkSrcMemif || w.src == linkSrcVhost) && w.genRead && p.gen != w.gen
		missed := newConn && w.lastUp && p.up
		w.gen, w.genRead, w.lastUp = p.gen, true, p.up
		r.linkRecordLocked(w, p.up, now)
		if m != nil {
			if newConn {
				r.operNoteLocked(m, m.reconnected(now))
			}
			if missed {
				slog.Info("link poller: a port's peer went away and came back between two reads", "interface", w.name, "source", w.src)
				r.operLostLocked(m)
			}
			state, reason := OperUp, OperReasonNone
			if !p.up {
				state, reason = OperDown, OperReasonCarrier
				if w.src == linkSrcMemif || w.src == linkSrcVhost {
					reason = OperReasonDisconnected
				}
			}
			r.operNoteLocked(m, m.observe(now, state, reason))
			if p.up && (w.src == linkSrcMemif || w.src == linkSrcVhost) {
				r.operNoteLocked(m, m.peerReady(now))
			}
		}
	}
	if m == nil {
		return
	}
	if at, kind := m.nextDeadline(); answered || kind != operDueNone && (beforeKind == operDueNone || at.Before(beforeAt)) {
		r.operKick()
	}
}

// operKick wakes the monitor's goroutine, the owner of the machines'
// deadlines, to look at them again: one wake for any number of kicks before
// it looks.
func (r *Runner) operKick() {
	select {
	case r.operWake <- struct{}{}:
	default:
	}
}

// pollKick hands the pollers a read that a machine is owed: one pass of each
// at once, for any number of kicks before it starts.
func (r *Runner) pollKick() {
	for _, k := range []chan struct{}{r.linkPollKick, r.linkPMDKick} {
		select {
		case k <- struct{}{}:
		default:
		}
	}
}

// bondIdentity is what a bond's evidence is carried across a port restart
// by: the bond by its name, with the members it aggregates, in order, and
// how (LACP mode, min-links). A bond that aggregates other members, or
// aggregates them otherwise, is another bundle, and starts from nothing.
func bondIdentity(name string, ap bondApplied) linkIdentity {
	return linkIdentity{kind: linkIDBond, device: fmt.Sprintf("%s members %s lacp %q min-links %d",
		name, strings.Join(ap.members, ","), ap.lacp, ap.minLinks)}
}

// bondWatchesOf is the bonds to follow, one machine each, beside ports, the
// ports already to be followed. A bond's machine is given the bundle (bondFeed)
// and damps it: its members' own machines decide nothing for routing, a
// member is no routed interface, so a bond's loss and recovery are damped
// once, at the bundle. Its grace is the longest of its members' and, for an
// LACP bond, at least operGraceLACP (operGraceFor).
func (r *Runner) bondWatchesOf(ports []*linkWatch) []*linkWatch {
	byName := make(map[string]*linkWatch, len(ports))
	for _, w := range ports {
		byName[w.name] = w
	}
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	var out []*linkWatch
	for _, name := range slices.Sorted(maps.Keys(r.bonds)) {
		ap := r.bonds[name]
		o := &operOpening{src: linkSrcBond, driver: "bond", lacp: ap.lacp != ""}
		for _, m := range ap.members {
			if mw := byName[m]; mw != nil {
				o.members = append(o.members, openingOf(mw))
			}
		}
		w := &linkWatch{name: name, driver: "bond", src: linkSrcBond, id: bondIdentity(name, ap), bondOpened: o}
		out = append(out, w)
	}
	return out
}
