package runner

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The link of a port on a kernel netdev, as the kernel reports it. The state
// is here, in the runner, for whatever has to react to it. Nothing on the
// packet path reads it.
//
// The state is always a read of the device (RTM_GETLINK by ifindex), never
// what a notification carried. The monitor subscribes to the kernel's link
// notifications (netlink RTMGRP_LINK), and one about a followed device is a
// hint to read that device now: a carrier lost or regained is known as it
// happens, and an update that sat in a queue cannot put an old state over a
// newer reading. Every device is also read again every linkReconcileEvery,
// subscription or not, and at once when the subscription is lost, so a
// notification that never arrived (an overflow, a message the library
// skipped, a subscription the kernel refused) is a delay, not a wrong state.
//
// A port is the device it was opened on, and that is an ifindex: AF_PACKET and
// AF_XDP sockets stay bound to it through a rename, and lose it for good when
// it is deleted. Moving it to another namespace is a deletion here too (the
// kernel says RTM_DELLINK), even if it comes back with the same index. So the
// monitor follows each port by the ifindex it opened, not by name: a rename
// is the same device (its new name is kept, for the reader of a log), and
// once the device is deleted the port is down until it is opened again (a
// port restart), whatever appears under its name or index later.
//
// Known limit: a device deleted and created again with the same index (`ip
// link add ... index N`, or a move out of the namespace and back) between two
// reads, with no RTM_DELLINK delivered for it (no subscription then, or an
// overflow), reads as the port's: an index alone cannot tell, and a netdev's
// identity (linkIdentity) is its index.

// LinkState is a port's link as the monitor reports it (Runner.Link).
type LinkState uint8

const (
	// LinkStateUnknown is a link that is not known: the ports are not open, or
	// the netdev cannot be read (LinkStatus.Reason says which).
	LinkStateUnknown LinkState = iota
	LinkStateUp
	LinkStateDown
)

// LinkReason is why a port's link is down or unknown when it is not its
// carrier.
type LinkReason uint8

const (
	LinkReasonNone       LinkReason = iota
	LinkReasonGone                  // down: the netdev the port opened was deleted
	LinkReasonNotOpen               // unknown: the ports are not open
	LinkReasonUnreadable            // unknown: the netdev cannot be read now
)

// LinkStatus is a port's link: its state, since when (zero when unknown), and
// why, when that is not the carrier.
type LinkStatus struct {
	State  LinkState
	Since  time.Time
	Reason LinkReason
}

// linkRaw is one read of a device: what the kernel said, nothing worked out.
type linkRaw struct {
	dev   string // its name now
	flags uint32 // IFF_*
	oper  netlink.LinkOperState
}

// up is whether a device that reads so can carry frames: operstate up, or
// the kernel's "unknown" (operUp), on a device that is administratively up.
func (l linkRaw) up() bool {
	return l.flags&unix.IFF_UP != 0 && operUp(l.oper)
}

// linkWatch is a followed port, keyed by its name, the source its link is
// read from (linksource.go), and what the reads of it said.
//
// A netdev is known by its index alone (linkIdentity). Each start of the
// monitor is one attachment (operAttachments); within one, the gone latch is
// the whole of the identity check, and the known limit above stands.
type linkWatch struct {
	name, driver string       // the configured interface
	src          linkSource   // where its link is read from
	id           linkIdentity // the device under it, for what crosses a port restart
	index        int          // netdev: the device the port was opened on
	dev          string       // that device's name when the port was opened
	devNow       string       // its name at the last read that worked: a rename is the same device
	gone         bool         // the device was deleted: down until the port is opened again
	unreadable   bool         // the last read of it failed: unknown until one works
	kdrv         string       // the driver under it: a netdev's kernel driver (operGraceFor), read as the monitor starts, or a dpdk PMD's name

	// A polled source (pollLinks): the read, and what the last one said of
	// the connection generation. owed is a read a machine is owed, handed to
	// the poller and not answered yet: the monitor does not hand it again.
	poll    linkPoller
	gen     uint64
	genRead bool
	lastUp  bool
	owed    bool
	speed   uint32 // the link speed the last read that worked gave, in Mbit/s (a PMD's; 0 for none)

	// A bond (linkSrcBond): its bundle as the bond monitor last worked it
	// out (bondFeed), which is what its machine is given whenever it wants a
	// read, and how it was opened (bondWatchesOf): its LACP mode and how its
	// followed members were, which its restart grace is worked out from
	// (operGraceFor). bundleKnown false is no answer: none of its members
	// could be read.
	bundleUp, bundleKnown bool
	bundleWhy             OperReason
	bondOpened            *operOpening
	// owed, for a bond, is a fresh look of the bond its machine waits for
	// (bondStaleLocked).

	// downs counts the losses recorded of the port (linkRecordLocked): a
	// bond that finds it moved between two of its looks knows its member
	// was lost in between, though both looks read it up.
	downs uint64

	read       bool      // a read worked
	observedAt time.Time // the last read, failed or not
	lastGoodAt time.Time // the last read that worked: a failed one leaves it
	readErrors uint64    // reads that failed
}

// linkReading is a port's link as last seen.
type linkReading struct {
	up    bool
	since time.Time // when the change that made it so was seen
}

// linkCarried is what a runner stopping for a port restart hands the next one
// of a port's link. Two things, each with its own life:
//
//   - the state the event stream was last given (noted: queued for it, by this
//     runner or one before), which is what the next runner's first reading is
//     noted against. The stream is the port's, and goes on whatever device the
//     port is opened on;
//   - a reading of a device (linkReading), which is the device's: read says
//     there is one and that it is of the device id names. The next runner
//     keeps its time only for that same device (continues).
//
// id is the device the runner handing over had the port open on, read or
// not (linkIdentity: an ifindex, a dpdk device, a memif or vhost-user
// socket). A runner that opened the port on another device than the one it
// was handed a reading of hands on no reading, whether it read its own device
// or not (handedOn): the chain of readings of one device ended when that
// runner opened another, and a later runner back on the first device does not
// pick it up again.
type linkCarried struct {
	linkReading              // meaningful only when read
	noted       bool         // the state the event stream was last given
	id          linkIdentity // the device the port was open on
	read        bool         // linkReading is a reading of the device id names
	gone        bool         // that device was deleted: the reading is of no device the next runner can open
}

// continues is whether a runner that opened the port on the device id goes
// on from the carried reading: there is one, it is of that device, and the
// device was not deleted (an index is used again).
func (c linkCarried) continues(id linkIdentity) bool {
	return c.read && !c.gone && c.id.same(id)
}

// handedOn is what a runner that had the port open on the device id and
// never read it hands on of what it was handed: all of it for the same device
// (the deletion too), and for another device the stream's state alone, with
// its own identity and no reading.
func (c linkCarried) handedOn(id linkIdentity) linkCarried {
	if c.id.same(id) {
		return c
	}
	return linkCarried{noted: c.noted, id: id}
}

// linkNoteGap is how often one port's link changes are logged and noted at
// most. A port that flaps faster has the changes between counted into the
// next line, and its last state is always noted: a flap storm must not drown
// the log (journald would drop everything of the daemon's) or push every other
// subsystem's notices out of the shared queue.
const linkNoteGap = time.Second

// linkNoter is one port's logging and noting of changes (linkNoteGap). A port
// has one once a change of it was noted.
type linkNoter struct {
	last       time.Time   // when a change was last logged and noted
	noted      bool        // the state last noted
	suppressed int         // changes since then, not logged
	timer      *time.Timer // the pending note of the last state, if any
}

// LinkChange is a port's link changing, for the event stream (DrainNotices).
type LinkChange struct {
	Interface, Driver string
	Up                bool
}

// linkWatchOf is the netdevs to follow, by the ifindex each port was opened
// on: every opened port that config.LinkOf reads from a netdev, except dpdk,
// whose source is what packetio says the device is (driverWatchesOf), not
// what its name finds. A port with no ifindex is not one that was opened on a
// netdev.
func linkWatchOf(cfg *config.Config, ports map[string]uint16, pif []int) map[int]*linkWatch {
	out := map[int]*linkWatch{}
	for name, ifc := range cfg.Interfaces {
		_, dev := config.LinkOf(cfg, name)
		port, ok := ports[name]
		if dev == "" || ifc.Driver == "dpdk" || !ok || int(port) >= len(pif) || pif[port] == 0 {
			continue
		}
		out[pif[port]] = &linkWatch{name: name, driver: ifc.Driver, index: pif[port], dev: dev, id: linkNetdev(pif[port])}
	}
	return out
}

// operUp reads a netdev's operational state the way VRRP and the forwarding
// monitor read operstate: up, or the kernel's "unknown" (a driver that does
// not report carrier). A bond reads its members here too (bondMemberLink).
func operUp(s netlink.LinkOperState) bool {
	return s == netlink.OperUp || s == netlink.OperUnknown
}

// linkSeen records a read of the device at ifindex index, for every port on
// it. A device that is not one a port was opened on is not followed. Once
// deleted, a port's device stays down, whatever answers at its index.
func (r *Runner) linkSeen(index int, raw linkRaw, now time.Time) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	for _, w := range r.netdevWatchesLocked(index) {
		r.linkSeenLocked(w, index, raw, now)
	}
}

// netdevWatchesLocked is the ports followed on the netdev at ifindex index
// and not gone, in the order of their names. Caller holds linkMu.
func (r *Runner) netdevWatchesLocked(index int) []*linkWatch {
	var out []*linkWatch
	for _, name := range r.linkByIndex[index] {
		if w := r.linkWatches[name]; w != nil && !w.gone {
			out = append(out, w)
		}
	}
	return out
}

func (r *Runner) linkSeenLocked(w *linkWatch, index int, raw linkRaw, now time.Time) {
	if w.unreadable {
		w.unreadable = false
		r.linkRawChangedLocked()
		slog.Info("link monitor: a port's netdev can be read again", "interface", w.name, "ifindex", index)
	}
	if raw.dev != "" && raw.dev != w.devNow {
		if was := cmp.Or(w.devNow, w.dev); was != "" && was != raw.dev {
			slog.Info("link monitor: a port's netdev was renamed, still the port's", "interface", w.name, "ifindex", index, "from", was, "to", raw.dev)
		}
		w.devNow = raw.dev
	}
	up := raw.up()
	w.read = true
	w.observedAt, w.lastGoodAt = now, now
	r.linkRecordLocked(w, up, now)
	r.operSeenLocked(w.name, raw, now)
}

// linkDeleted records that the device at ifindex index is no more: the port
// is down, for good (the gone latch), and what it read last stays for the
// record.
func (r *Runner) linkDeleted(index int, now time.Time) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	for _, w := range r.netdevWatchesLocked(index) {
		if w.unreadable {
			r.linkRawChangedLocked()
		}
		w.gone, w.unreadable = true, false
		w.observedAt = now
		r.linkRecordLocked(w, false, now)
		r.operDeletedLocked(w.name, now)
	}
}

// linkUnreadable records that the device at ifindex index could not be read:
// its link is unknown until a read works. Not knowing is not a change, so
// nothing is noted, and the reading it had is kept for when it is known
// again. Logged when it starts, not at every read that fails after it.
func (r *Runner) linkUnreadable(index int, now time.Time, err error) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	for _, w := range r.netdevWatchesLocked(index) {
		if !w.unreadable {
			slog.Warn("link monitor: cannot read a port's netdev, its link is unknown until a read works", "interface", w.name, "ifindex", index, "err", err)
			r.linkRawChangedLocked()
		}
		w.unreadable = true
		w.observedAt = now
		w.readErrors++
		r.operUnreadableLocked(w.name, now)
	}
}

// linkRecordLocked sets a port's link. A runner's first reading of a port
// follows on from the runner it replaced (linkCarry): a reading that did not
// change keeps when it last did, and it is noted when it differs from the
// state the event stream was last given. The time is the device's, so it is
// kept only for the device it was read from: a port opened again on another
// device under the same name starts its own, while the stream, which is the
// port's, goes on. A device that was deleted is never the one opened now,
// even when what was opened has its name and its index (an index is used
// again): its reading and time end with it. So does a reading that passed
// through a runner which had the port open on another device
// (linkCarried.continues). With nothing carried, the first reading is where
// the stream starts. Caller holds linkMu.
func (r *Runner) linkRecordLocked(w *linkWatch, up bool, now time.Time) {
	was, seen := r.link[w.name]
	if seen && was.up == up {
		return
	}
	r.linkRawChangedLocked() // also wakes the bond monitor (runWatches), for a bond this port is a member of
	if !up {
		w.downs++
	}
	if r.link == nil {
		r.link = map[string]linkReading{}
	}
	if !seen {
		c, carried := r.linkCarry[w.name]
		r.link[w.name] = linkReading{up: up, since: now}
		if carried && c.up == up && c.continues(w.id) {
			r.link[w.name] = c.linkReading
		}
		if carried && c.noted != up {
			r.linkNoteLocked(w, up, now)
		}
		return
	}
	r.link[w.name] = linkReading{up: up, since: now}
	r.linkNoteLocked(w, up, now)
}

// linkNoteLocked logs and notes a change, at most once per linkNoteGap per
// port; the state a port is left in after a burst is noted when the gap ends.
// Every followed port is noted here, whatever its source: the event stream
// has a port's link changes from this one publisher. Caller holds linkMu
// (note takes only noteMu).
func (r *Runner) linkNoteLocked(w *linkWatch, up bool, now time.Time) {
	if r.linkNoters == nil {
		r.linkNoters = map[string]*linkNoter{}
	}
	n := r.linkNoters[w.name]
	if n == nil {
		n = &linkNoter{}
		r.linkNoters[w.name] = n
	}
	if n.timer == nil && now.Sub(n.last) >= linkNoteGap {
		n.last, n.noted = now, up
		slog.Info("link changed", "interface", w.name, "driver", w.driver, "up", up)
		r.note(LinkChange{Interface: w.name, Driver: w.driver, Up: up})
		return
	}
	n.suppressed++
	if n.timer == nil {
		wait := max(linkNoteGap-now.Sub(n.last), 0)
		name, driver := w.name, w.driver
		n.timer = time.AfterFunc(wait, func() { r.linkNoteFlush(name, driver) })
	}
}

// linkNoteFlush notes the state a port was left in after changes that came too
// fast to note one by one, if it is not the one noted last.
func (r *Runner) linkNoteFlush(name, driver string) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	n := r.linkNoters[name]
	if r.linkStopped { // Stop cancelled this timer, but it had already fired
		return
	}
	n.timer = nil
	cur := r.link[name] // a port with a noter has a reading
	if cur.up != n.noted {
		n.last, n.noted = time.Now(), cur.up
		slog.Info("link changed", "interface", name, "driver", driver, "up", cur.up, "changes", n.suppressed)
		r.note(LinkChange{Interface: name, Driver: driver, Up: cur.up})
	} else if n.suppressed > 0 {
		slog.Info("link flapped", "interface", name, "driver", driver, "up", cur.up, "changes", n.suppressed)
	}
	n.suppressed = 0
}

// Link is the link of a configured interface as the link monitor last saw it;
// ok is false for one it does not follow. Once the monitor has stopped (a
// port restart in progress, or a restart whose restore also failed and left
// this runner with no port open) a port it followed is unknown: its last
// reading is no longer a fact, and the port is not down either.
func (r *Runner) Link(name string) (s LinkStatus, ok bool) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	return r.linkLocked(name)
}

// linkLocked is Link. Caller holds linkMu.
func (r *Runner) linkLocked(name string) (s LinkStatus, ok bool) {
	w := r.linkWatches[name]
	reading, seen := r.link[name]
	if w != nil && (w.src == linkSrcUnsupported || w.src == linkSrcBond) {
		w = nil // nothing to read; a bond's bundle is read by its own rule (BondSends, BondLACPUp)
	}
	switch {
	case w == nil:
		return LinkStatus{}, false
	case r.linkStopped:
		return LinkStatus{State: LinkStateUnknown, Reason: LinkReasonNotOpen}, true
	case w.unreadable || !seen:
		return LinkStatus{State: LinkStateUnknown, Reason: LinkReasonUnreadable}, true
	case reading.up:
		return LinkStatus{State: LinkStateUp, Since: reading.since}, true
	case w.gone:
		return LinkStatus{State: LinkStateDown, Since: reading.since, Reason: LinkReasonGone}, true
	}
	return LinkStatus{State: LinkStateDown, Since: reading.since}, true
}

// linkHandOver stops this runner's link monitor and returns, for the runner
// that replaces it on a port restart (DHCPCarry carries them), its link
// readings with the state the event stream was last given of each, and the
// link notes not yet drained. A reading of a device that was deleted is
// handed on as such (linkCarried.gone): the next runner notes against it, and
// takes neither the reading nor its time for the device it opened.
//
// The monitor stops first, so nothing is seen or noted after the snapshot: a
// change from here on is the next runner's to find, against the snapshot. The
// notes are taken out of this runner's queue under the lock DrainNotices
// takes, so each is delivered once: by the sampler from this runner, or by the
// next, which queues them again first thing (takeLinkCarry). Other subsystems'
// notices are left where they are. If no runner starts (the restart and its
// restore both failed), KeepLinkNotes puts them back.
//
// Known limit: a link that goes down and comes back while no monitor runs
// (from here until the next runner's first reading, a commit's port restart)
// leaves no event.
func (r *Runner) linkHandOver() (map[string]linkCarried, []LinkChange) {
	r.stopLinkMonitor()
	var owed []LinkChange
	for _, n := range r.takeNotes(func(n any) bool { _, ok := n.(LinkChange); return ok }) {
		owed = append(owed, n.(LinkChange))
	}
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	out := make(map[string]linkCarried, len(r.link))
	for k, v := range r.link {
		c := linkCarried{linkReading: v, noted: v.up}
		if w := r.linkWatches[k]; w != nil { // a port with a reading has a watch
			c.id, c.read, c.gone = w.id, true, w.gone
		}
		if n := r.linkNoters[k]; n != nil {
			c.noted = n.noted
		} else if old, ok := r.linkCarry[k]; ok {
			c.noted = old.noted // nothing noted here: the stream has what the last runner gave it
		}
		out[k] = c
	}
	// A port this runner followed but never read (unreadable throughout)
	// keeps what the runner before it handed on, as far as that is about the
	// device this runner opened: on another device the reading ends here,
	// though nothing was read (linkCarried.handedOn). Only such a port: one
	// the configuration no longer has is not followed, and its history ends
	// here, or a port added again later on a new netdev would inherit it.
	for _, w := range r.linkWatches {
		if _, ok := out[w.name]; ok {
			continue
		}
		if c, ok := r.linkCarry[w.name]; ok {
			out[w.name] = c.handedOn(w.id)
		}
	}
	return out, owed
}

// takeLinkCarry is StartCarrying's part of the link hand-over: what the
// stopping runner saw and noted, and its undrained notes queued here ahead of
// this runner's own (StartCarrying calls it before any monitor starts). The
// carry is read, never written: a Start that fails leaves it whole for the
// restore.
func (r *Runner) takeLinkCarry(links map[string]linkCarried, owed []LinkChange) {
	r.linkMu.Lock()
	r.linkCarry = links
	r.linkMu.Unlock()
	for _, n := range owed {
		r.note(n)
	}
}

// KeepLinkNotes queues again the link notes this runner handed over
// (DHCPHandOver), for a port restart that started no runner: the restart and
// the restore of the previous configuration both failed, and the sampler goes
// on draining this one.
func (r *Runner) KeepLinkNotes(c *DHCPCarry) {
	if c == nil {
		return
	}
	for _, n := range c.linkOwed {
		r.note(n)
	}
}

// startLinkMonitor reads every port's link now, so the state is there when
// Start returns, then follows the kernel's link notifications and polls the
// sources that have none. Nothing to do on a runner without such a port.
// Start calls it once, after the workers; Stop ends it.
func (r *Runner) startLinkMonitor(cfg *config.Config) {
	r.mapMu.RLock()
	nd := linkWatchOf(cfg, r.Ports, r.portIfIndexes())
	r.mapMu.RUnlock()
	ws := make([]*linkWatch, 0, len(nd))
	for _, w := range nd {
		ws = append(ws, w)
	}
	ws = append(ws, r.driverWatchesOf(cfg)...)
	for _, w := range ws {
		if w.src == linkSrcNetdev && w.driver == "afxdp" {
			w.kdrv = netdevDriverOf(cmp.Or(w.dev, w.name))
		}
	}
	ws = append(ws, r.bondWatchesOf(ws)...)
	r.runWatches(ws)
}

// runLinkMonitor is startLinkMonitor for a given set of netdevs, by ifindex
// (the tests give their own).
func (r *Runner) runLinkMonitor(w map[int]*linkWatch) {
	ws := make([]*linkWatch, 0, len(w))
	for i, x := range w {
		if x.index == 0 {
			x.index = i
		}
		if x.id.kind == linkIDNone {
			x.id = linkNetdev(x.index)
		}
		ws = append(ws, x)
	}
	r.runWatches(ws)
}

// runWatches follows the ports ws: their machines are made, every one is read
// once, and then the monitor (netdevs, and the owner of every deadline) and
// the pollers (every other source: the peers, and the PMDs on their own when
// there are any) run until Stop, which joins them all. A runner with only
// polled ports runs the monitor too: it owns the deadlines, and subscribes to
// nothing.
//
// The bonds are worked out from those first reads before anything is said to
// have started (bondFirst), and the hook is not rung for the reads before
// that (operQuiet): a bond whose members are all down at boot is out of
// routing in the first answer anyone is told of, never routed for the moment
// it takes the bond monitor to look.
func (r *Runner) runWatches(ws []*linkWatch) {
	if len(ws) == 0 {
		return
	}
	r.linkMu.Lock()
	r.linkWatches = make(map[string]*linkWatch, len(ws))
	r.linkByIndex = map[int][]string{}
	for _, w := range ws {
		r.addWatchLocked(w)
	}
	r.operWake = make(chan struct{}, 1)
	r.linkPollKick = make(chan struct{}, 1)
	r.linkPMDKick = make(chan struct{}, 1)
	if r.bondWake == nil {
		r.bondWake = make(chan struct{}, 1)
	}
	r.operAttachLocked(linkNow())
	r.linkMu.Unlock()
	// A change of any port's raw reading wakes the bond monitor: a bond is
	// worked out again then, not at its next poll. The hook only rings.
	r.OnLinkChange(r.bondKick)
	stop := make(chan struct{})
	blocking := slices.ContainsFunc(ws, func(w *linkWatch) bool { return w.poll != nil && pollBlocks(w) })
	r.operQuiet.Store(true) // nothing is rung for until the bonds are worked out too
	r.linkReadAll(nil)      // in Start, before there is a monitor to stop
	r.pollPass(nil, false)
	var first <-chan struct{}
	if blocking {
		first = r.pmdFirstPass(stop)
	}
	r.bondFirst()
	r.operQuiet.Store(false)
	r.operStarted()
	tick, done := linkPollTicker()
	r.linkWG.Add(2)
	r.linkMu.Lock()
	r.linkStop = stop
	if blocking {
		r.linkPMDDone = make(chan struct{})
	}
	pmdDone := r.linkPMDDone
	r.linkMu.Unlock()
	go r.monitorLinks(stop)
	go func() {
		defer r.linkWG.Done()
		r.pollLinks(stop, r.linkPollKick, tick, done, false)
	}()
	if blocking {
		ptick, pdone := linkPollTicker()
		go func() {
			defer close(pmdDone)
			select {
			case <-first: // the PMDs are read by one goroutine at a time
			case <-stop:
				pdone()
				return
			}
			r.pollLinks(stop, r.linkPMDKick, ptick, pdone, true)
		}()
	}
}

// linkPMDJoin is how long the start waits for the first read of the PMDs,
// and the stop for the PMD poller to end. A PMD read is a call into the
// driver (packetio Device.Link) that nothing can interrupt, and one that
// never returns must not hold up a commit or a shutdown: past this the
// start goes on with the ports it has not read unread (eligible until a
// read says otherwise, as any port not read yet), and the stop leaves the
// poller behind. What that read answers later is the port's read while the
// monitor runs, and is ignored once it has stopped (linkPolled: a runner
// that stopped records nothing). The device itself is not freed under it:
// packetio's Close waits for a Link call in progress, so a read that truly
// hangs holds up the device's Close too, which is logged here. A variable
// for the tests.
var linkPMDJoin = 2 * time.Second

// pmdFirstPass is the start's read of every PMD (pollPass), waited for up to
// linkPMDJoin. It returns what is closed once the pass is done: the PMD
// poller does not read before that, so a PMD is never read twice at once.
func (r *Runner) pmdFirstPass(stop <-chan struct{}) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.pollPass(stop, true)
	}()
	select {
	case <-done:
	case <-time.After(linkPMDJoin):
		slog.Warn("link poller: a PMD's link read has not answered; starting with its port unread until it does", "waited", linkPMDJoin)
	}
	return done
}

// addWatchLocked files w under its name, and under its ifindex when it is
// read from a netdev. Several ports may be on one netdev (a dpdk vdev and
// an afpacket port on one veth): one read of it is given to each. Caller
// holds linkMu.
func (r *Runner) addWatchLocked(w *linkWatch) {
	r.linkWatches[w.name] = w
	if w.src == linkSrcNetdev {
		r.linkByIndex[w.index] = append(r.linkByIndex[w.index], w.name)
		slices.Sort(r.linkByIndex[w.index])
	}
}

// stopLinkMonitor ends the monitor and any pending note (Stop), and returns
// once the monitor is done: nothing is read, recorded or noted after it, which
// is what the hand-over takes its snapshot on (linkHandOver). The monitor is
// done after the read it is in, if it is in one, at most (linkRequestTimeout
// bounds that): no read is started once the stop is asked for (linkStopping).
// The PMD poller is waited for up to linkPMDJoin, and left behind after that
// (a driver call cannot be interrupted): it records nothing once this returns.
// What the monitor was told and had not read is not lost for that: a deletion
// announced to it, taken or still queued, is recorded before it is done
// (linkGoneUnread), so the snapshot has it. A second call does nothing.
//
// The ports' machines are told nothing here. On a port restart they were told
// closed just before (operRestarting). On an ordinary Stop they are not: they
// go on saying TxReady as they last had it, of ports that are being closed.
// Nothing acts on TxReady yet; when the transmit gate does (the next phase),
// this is where a Stop says closed to every machine, before the monitor ends.
func (r *Runner) stopLinkMonitor() {
	r.linkMu.Lock()
	stop := r.linkStop
	r.linkStop = nil
	r.linkMu.Unlock()
	if stop != nil {
		close(stop)
		r.linkWG.Wait()
		r.linkMu.Lock()
		pmd := r.linkPMDDone
		r.linkMu.Unlock()
		if pmd != nil {
			select {
			case <-pmd:
			case <-time.After(linkPMDJoin):
				slog.Warn("link monitor: a PMD's link read has not answered at stop; it is left behind and what it answers is ignored, "+
					"and the device's close waits for it", "waited", linkPMDJoin)
			}
		}
	}
	r.linkMu.Lock()
	r.linkStopped = true
	for _, n := range r.linkNoters {
		if n.timer != nil {
			n.timer.Stop()
			n.timer = nil
		}
	}
	r.linkMu.Unlock()
}

// linkReadAll reads every followed device that is not gone: at start, after
// every (re)subscription, when a subscription is lost, and every
// linkReconcileEvery. It reports whether a read failed, for the monitor to
// read again sooner than that (monitorLinks). The round ends where it is when
// stop is closed: the devices left are not read (linkStopping). The devices
// are read in the order of their ifindex, the same in every round.
func (r *Runner) linkReadAll(stop <-chan struct{}) (failed bool) {
	r.linkMu.Lock()
	idx := make([]int, 0, len(r.linkByIndex))
	for i := range r.linkByIndex {
		if len(r.netdevWatchesLocked(i)) > 0 {
			idx = append(idx, i)
		}
	}
	r.linkMu.Unlock()
	slices.Sort(idx)
	for _, i := range idx {
		if linkStopping(stop) {
			break
		}
		failed = r.linkRead(i, false) || failed
	}
	return failed
}

// linkStopping is whether the monitor was asked to stop (stop is closed; nil
// is a round nothing can stop). It is asked before every read of a device: a
// round is as many requests to the kernel as there are devices, one after the
// other, and Stop, which waits for the monitor, must wait for one of them at
// most and not for the rest of the round.
func linkStopping(stop <-chan struct{}) bool {
	select {
	case <-stop:
		return true
	default:
		return false
	}
}

// linkNow is the clock a read is timed by; a variable for the tests to set.
var linkNow = time.Now

// linkRead reads the device at ifindex index from the kernel and records what
// it says; deleted is that the kernel announced its deletion (RTM_DELLINK).
// It reports whether the read failed.
//
// What a read says is timed when that read is done, each read by itself: a
// request the kernel was slow to answer must not put an earlier time on the
// reads made after it in the same round, nor on its own answer.
//
// A device the kernel has none of at that index (ENODEV) is deleted. One that
// cannot be read is unknown (linkUnreadable), not down, not deleted and not
// its last reading: a failure to read (out of file descriptors, a reply that
// is not the one asked for) says nothing about the device.
//
// An announced deletion is read too, and the read is expected to find
// nothing. When it finds a device, or fails, the port is gone all the same:
// the subscription began after the port was opened, so the device deleted at
// this index was the port's, and what answers there now is another one (a
// device made at that index, or this one back from another namespace, where
// the port's sockets did not follow it).
func (r *Runner) linkRead(index int, deleted bool) (failed bool) {
	defer r.operRing() // with no lock held: what is recorded below may have changed a decision
	raw, gone, err := readOper(index)
	now := linkNow()
	switch {
	case gone:
		r.linkDeleted(index, now)
	case deleted:
		slog.Warn("link monitor: a port's netdev was deleted and its index is in use again; the port stays down until it is opened again", "ifindex", index, "dev", raw.dev, "err", err)
		r.linkDeleted(index, now)
	case err != nil:
		r.linkUnreadable(index, now, err)
		return true
	default:
		r.linkSeen(index, raw, now)
	}
	return false
}

// readOper reads the device at ifindex index: what it says, or gone when the
// kernel has no such device; a variable for the tests to answer in its place.
var readOper = readLinkOper

// readLinkOper asks the kernel for one device, as netlink.LinkByIndex does
// but without the VF list: LinkByIndex asks for it (RTEXT_FILTER_VF), and the
// reply of a physical function with a couple of hundred VFs outgrows the
// library's 64 KiB receive buffer and cannot be read at all. Gone is the
// kernel's ENODEV and nothing else.
func readLinkOper(index int) (raw linkRaw, gone bool, err error) {
	msgs, err := linkRequest(index)
	if errors.Is(err, unix.ENODEV) {
		return linkRaw{}, true, nil
	}
	if err != nil {
		return linkRaw{}, false, err
	}
	raw, err = linkReply(index, msgs)
	return raw, false, err
}

// linkRequestTimeout is how long one send, and one receive, of a read of a
// device may take. The request is synchronous: the monitor does nothing else
// while it waits (no other read, no notification, and Stop waits for it, the
// one request and none after: linkStopping), and
// the library's own socket would wait 60 s (nl.SocketTimeoutTv). A request
// that takes this long is a read that failed (EAGAIN): the port is unknown,
// and it is read again. A variable for the tests to shorten.
//
// The reply is two receives at most (the device, then the acknowledgement),
// so one read is bounded by three times this, not by linkReconcileEvery:
// that is how often a round of reads is started, and a round takes as long
// as its reads do.
var linkRequestTimeout = 3 * time.Second

// linkSocket opens the socket of one read of a device: the library's, with
// linkRequestTimeout on it in place of its default.
func linkSocket() (*nl.NetlinkSocket, error) {
	s, err := nl.Subscribe(unix.NETLINK_ROUTE) // no group: a socket for requests
	if err != nil {
		return nil, err
	}
	tv := unix.NsecToTimeval(linkRequestTimeout.Nanoseconds())
	_ = s.SetSendTimeout(&tv) // neither fails: the library keeps the value
	_ = s.SetReceiveTimeout(&tv)
	return s, nil
}

// linkRequest sends the request for the device at ifindex index and returns
// the link messages of the reply; a variable for the tests to answer in the
// kernel's place.
var linkRequest = func(index int) ([][]byte, error) {
	s, err := linkSocket()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_ACK)
	// The request's own socket, or the library opens one with its timeout.
	req.Sockets = map[int]*nl.SocketHandle{unix.NETLINK_ROUTE: {Socket: s}}
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	req.AddData(msg)
	// Only RTM_NEWLINK messages are returned: a reply of another type is a
	// reply with nothing in it, which linkReply refuses.
	return req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWLINK)
}

// linkReply is the device in the kernel's answer to a request for the one at
// ifindex index. The answer to that is one message about that device with its
// operstate in it; anything else (none, several, another device, no
// operstate, attributes that do not fit the message) is an error, and never
// "no such device": the kernel says that with ENODEV. It takes the three
// fields the monitor uses and leaves the rest of the message unparsed.
func linkReply(index int, msgs [][]byte) (linkRaw, error) {
	if len(msgs) != 1 {
		return linkRaw{}, fmt.Errorf("%d link messages in the reply for ifindex %d, want 1", len(msgs), index)
	}
	m := msgs[0]
	if len(m) < unix.SizeofIfInfomsg {
		return linkRaw{}, fmt.Errorf("a link message of %d bytes in the reply for ifindex %d", len(m), index)
	}
	ifi := nl.DeserializeIfInfomsg(m)
	if int(ifi.Index) != index {
		return linkRaw{}, fmt.Errorf("the reply for ifindex %d is about ifindex %d", index, ifi.Index)
	}
	raw, hasOper := linkRaw{flags: ifi.Flags}, false
	err := linkAttrs(m[ifi.Len():], func(attr uint16, value []byte) {
		switch attr {
		case unix.IFLA_IFNAME:
			raw.dev = string(bytes.TrimRight(value, "\x00"))
		case unix.IFLA_OPERSTATE:
			if len(value) > 0 {
				raw.oper, hasOper = netlink.LinkOperState(value[0]), true
			}
		}
	})
	if err != nil {
		return linkRaw{}, fmt.Errorf("the reply for ifindex %d: %w", index, err)
	}
	if !hasOper {
		return linkRaw{}, fmt.Errorf("the reply for ifindex %d has no operstate", index)
	}
	return raw, nil
}

// linkAttrs calls each for every attribute in b, the attributes of a link
// message, with its type and value. Every attribute has to be whole in b,
// header, value and the padding to the next one: one that is not is an error,
// and so is what is left after the last. The kernel pads every attribute, the
// last one too.
//
// The library's nl.ParseRouteAttr is not used: it checks an attribute's
// length against the buffer and then steps over the padded length unchecked,
// and panics on a last attribute whose padding is not there.
func linkAttrs(b []byte, each func(attr uint16, value []byte)) error {
	native := nl.NativeEndian()
	for off := 0; len(b) > 0; {
		if len(b) < unix.SizeofRtAttr {
			return fmt.Errorf("%d bytes after the last attribute, at offset %d", len(b), off)
		}
		n, attr := int(native.Uint16(b[0:2])), native.Uint16(b[2:4])
		padded := (n + unix.RTA_ALIGNTO - 1) &^ (unix.RTA_ALIGNTO - 1)
		if n < unix.SizeofRtAttr || padded > len(b) {
			return fmt.Errorf("attribute %d at offset %d says %d bytes (%d padded), %d are left", attr, off, n, padded, len(b))
		}
		each(attr, b[unix.SizeofRtAttr:n])
		b, off = b[padded:], off+padded
	}
	return nil
}

// Reading again after a read failed: first after linkRetryMin, then twice as
// long each time up to linkRetryMax, until a read works. The periodic read
// (linkReconcileEvery) comes on top, so the longer waits are cut short by it.
// linkRetryMin is a variable for the tests to shorten.
var linkRetryMin = time.Second

const linkRetryMax = 30 * time.Second

// linkReconcileEvery is how often every followed device is read whatever the
// subscription says or does not say: a notification that never came (the
// library skips messages it cannot take, a subscription can be refused for a
// long time) costs this much, and the time the reads take, at most. It is an
// interval between rounds, not a bound on one: the reads are synchronous, one
// after the other, each bounded by linkRequestTimeout. A variable for the
// tests to shorten.
var linkReconcileEvery = 5 * time.Second

// linkResubscribeEvery is how long after a subscription was refused or lost
// the next one is tried. A variable for the tests to shorten.
var linkResubscribeEvery = time.Second

// linkNoForcedBuffer is set once SO_RCVBUFFORCE was refused (EPERM): it needs
// CAP_NET_ADMIN in the initial user namespace, which a daemon in a
// user-namespaced container does not have. Process-wide, because every
// runner (one per port restart) would ask again, and the library leaks the
// socket each time setting the buffer fails.
var linkNoForcedBuffer atomic.Bool

// linkSubscribe subscribes ch to the kernel's link notifications until done
// is closed; a variable for the tests to be the kernel.
//
// A subscription belongs to one attachment generation: the monitor of one
// runner makes it after that runner's ports are opened and ends it (done
// closed, the channel drained) before the runner hands over, so what is
// queued on it is about the devices that runner opened. This must hold for
// whatever comes next: a notification queued for a previous runner is never
// applied to a new runner's watch. It would be a hint about another
// attachment at best, and at worst an RTM_DELLINK of the device that was at
// the index before, latching gone a port that was opened since. A
// subscription that is ever shared across runners has to carry the
// generation it was made in, and drop what is older.
var linkSubscribe = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, forceBuffer bool) error {
	return netlink.LinkSubscribeWithOptions(ch, done, netlink.LinkSubscribeOptions{
		// The library reports messages it skips (another sender) and a
		// socket that died; the second also closes the channel, which the
		// monitor handles. As the linux-cp subscriptions do.
		ErrorCallback: func(err error) {
			slog.Debug("link monitor: netlink", "err", err)
		},
		ReceiveBufferSize:      1 << 22,
		ReceiveBufferForceSize: forceBuffer,
	})
}

// linkHint takes a notification for what it is, a hint that a followed device
// is to be read again: dirty gets its ifindex, and whether a deletion was
// announced for it. The state in the update is not used: it is as old as the
// update, and a read made since may be newer.
//
// A deletion is announced by the device's own message and by no other: an
// RTM_DELLINK whose family is AF_UNSPEC. The port is gone for good on that
// word alone (linkRead, linkGoneUnread), and its routes with it, so nothing
// else is taken for it. A message of another family is about something of
// that family on the device, which lives on: its RTM_DELLINK is a hint to
// read like any other, and the read says whether the device is there.
func (r *Runner) linkHint(u netlink.LinkUpdate, dirty map[int]bool) {
	// A bridge's notifications (AF_BRIDGE) are about the port's membership
	// in it, and are not even a hint: leaving the bridge is an RTM_DELLINK
	// there while the device lives on, unchanged.
	if u.Link == nil || u.IfInfomsg.Family == unix.AF_BRIDGE {
		return
	}
	index := u.Link.Attrs().Index
	r.linkMu.Lock()
	followed := len(r.netdevWatchesLocked(index)) > 0
	r.linkMu.Unlock()
	if followed {
		deleted := u.Header.Type == unix.RTM_DELLINK && u.IfInfomsg.Family == unix.AF_UNSPEC
		dirty[index] = dirty[index] || deleted
	}
}

// linkHints takes the update first and every one queued behind it on ch
// (linkHint), so a burst about one device is one read of it. It stops at what
// is queued now, at most a channel's worth: a storm does not keep the reads
// waiting.
func (r *Runner) linkHints(first netlink.LinkUpdate, ch <-chan netlink.LinkUpdate, dirty map[int]bool) {
	r.linkHint(first, dirty)
	for range cap(ch) {
		select {
		case u, ok := <-ch:
			if !ok { // closed: the monitor's own receive sees it next
				return
			}
			r.linkHint(u, dirty)
		default:
			return
		}
	}
}

// linkReadDirty reads each device a notification named (linkHints), once, and
// empties dirty. It reports whether a read failed. Like linkReadAll, it reads
// no further device once stop is closed; what the notifications said of the
// devices left is not thrown away with them (linkGoneUnread). And like it,
// it reads them in the order of their ifindex: which device a round reads
// first, and which ones a stop leaves unread, is the same every time.
func (r *Runner) linkReadDirty(dirty map[int]bool, stop <-chan struct{}) (failed bool) {
	for _, index := range slices.Sorted(maps.Keys(dirty)) {
		if linkStopping(stop) {
			break
		}
		failed = r.linkRead(index, dirty[index]) || failed
		delete(dirty, index)
	}
	r.linkGoneUnread(dirty)
	return failed
}

// linkGoneUnread is what is done, when the monitor stops, about the devices
// that notifications named and that will not be read any more: one whose
// deletion was announced is gone, with no read, and the rest are left as they
// were last read (a change of theirs is the next runner's to find). It
// empties dirty.
//
// The announcement is enough. A read after it only ever confirms it: the port
// is gone whatever the read finds (linkRead), because the subscription is
// this runner's own and began after its ports were opened, so the device
// deleted at that index was the port's. Without this, a deletion the monitor
// had already been told of would be lost to a Stop that came before the read,
// and the next runner would take what opened at that index for the device it
// had a reading of, with that reading's time.
func (r *Runner) linkGoneUnread(dirty map[int]bool) {
	now := linkNow()
	for index, deleted := range dirty {
		if deleted {
			slog.Info("link monitor: a port's netdev was deleted as the monitor stopped; the port is down until it is opened again", "ifindex", index)
			r.linkDeleted(index, now)
		}
	}
	clear(dirty)
	r.operRing()
}

// monitorLinks keeps the readings current until stop is closed. It reads:
//   - a device a notification is about, when it arrives (linkHints);
//   - every device after subscribing, so a change between the read before
//     and the first notification is not lost;
//   - every device at once when the subscription is lost (the socket died:
//     ENOBUFS, an overflow), without waiting for the next one;
//   - every device each linkReconcileEvery, with or without a subscription;
//   - every device again after a read failed (linkRetryMin), since a failure
//     can pass with nothing to say so;
//   - a device whose machine has a decision waiting on a read, when that read
//     is due (operWait, operService).
//
// It is also the one owner of every machine's deadlines, a polled port's too:
// a read one of those is owed is handed to the poller (operService), and the
// poller wakes it (operWake) when it has answered, or when a read it made
// moved a deadline. A runner with no netdev to follow subscribes to nothing.
//
// A subscription refused or lost is tried again every linkResubscribeEvery;
// the reads do not wait for it.
//
// Once stop is closed no read is started: a round under way ends after the
// read it is in (linkStopping), and the loop takes the stop before anything
// else that is ready. A deletion that was announced and not read by then is
// still taken (linkGoneUnread): of a device a notification already taken
// named, and of one in a notification still queued on the subscription.
//
// Every subscription's done is closed, and its channel drained until the
// library closes it: closing done closes the socket, and the library's reader
// only exits (and closes the channel) once it is not blocked on a full
// channel. What is drained is looked at for deletions and for nothing else:
// the rest are hints to read, and nothing is read any more.
func (r *Runner) monitorLinks(stop <-chan struct{}) {
	defer r.linkWG.Done()
	var (
		ch      chan netlink.LinkUpdate // the subscription; nil (never ready) without one
		done    chan struct{}
		resub   <-chan time.Time // when to subscribe again
		retry   <-chan time.Time // when to read again after a read failed
		backoff = linkRetryMin
		warned  bool
		dirty   = map[int]bool{}
	)
	end := func() {
		if done != nil {
			close(done)
			for u := range ch {
				if u.Header.Type == unix.RTM_DELLINK {
					r.linkHint(u, dirty) // a followed device's own deletion, not a bridge's or another family's
				}
			}
			r.linkGoneUnread(dirty)
			ch, done = nil, nil
		}
	}
	defer end()
	subscribe := func() {
		for {
			c, d := make(chan netlink.LinkUpdate, 256), make(chan struct{})
			force := !linkNoForcedBuffer.Load()
			err := linkSubscribe(c, d, force)
			if err == nil {
				ch, done, resub = c, d, nil
				if warned {
					warned = false
					slog.Info("link monitor: subscribed to link changes")
				}
				return
			}
			close(d)
			if force && errors.Is(err, unix.EPERM) {
				linkNoForcedBuffer.Store(true)
				slog.Debug("link monitor: no forced receive buffer, using the default limit", "err", err)
				continue
			}
			if !warned {
				warned = true
				slog.Warn("link monitor: cannot subscribe to link changes, reading the links periodically and retrying", "every", linkReconcileEvery, "err", err)
			}
			resub = time.After(linkResubscribeEvery)
			return
		}
	}
	readAll := func() {
		if r.linkReadAll(stop) {
			retry = time.After(backoff)
			backoff = min(2*backoff, linkRetryMax)
		} else {
			retry, backoff = nil, linkRetryMin
		}
	}
	r.linkMu.Lock()
	netdevs := len(r.linkByIndex) > 0
	wake := r.operWake
	r.linkMu.Unlock()
	if netdevs {
		subscribe()
		readAll()
	}
	tick := time.NewTicker(linkReconcileEvery)
	defer tick.Stop()
	for {
		if linkStopping(stop) { // first: select takes any case that is ready
			return
		}
		select {
		case <-stop:
			return
		case <-wake:
			// A deadline moved: looked at again by operWait above.
		case <-r.operWait():
			if r.operService(stop) && retry == nil {
				retry = time.After(backoff)
				backoff = min(2*backoff, linkRetryMax)
			}
		case <-retry:
			readAll()
		case <-tick.C:
			if netdevs {
				readAll()
			}
		case <-resub:
			if subscribe(); ch != nil {
				readAll()
			}
		case u, ok := <-ch:
			if !ok {
				slog.Warn("link monitor: netlink subscription closed, reading the links and resubscribing")
				end()
				readAll()
				resub = time.After(linkResubscribeEvery)
				continue
			}
			r.linkHints(u, ch, dirty)
			if r.linkReadDirty(dirty, stop) && retry == nil {
				retry = time.After(backoff)
				backoff = min(2*backoff, linkRetryMax)
			}
		}
	}
}
