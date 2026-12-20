package runner

import (
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// The link of a port on a kernel netdev, as the kernel reports it. The monitor
// subscribes to the kernel's link notifications (netlink RTMGRP_LINK), so a
// carrier lost or regained is known as it happens, not at the next poll, and
// the state is here, in the runner, for whatever has to react to it. Nothing
// on the packet path reads it.
//
// A port is the device it was opened on, and that is an ifindex: AF_PACKET and
// AF_XDP sockets stay bound to it through a rename, and lose it for good when
// it is deleted. Moving it to another namespace is a deletion here too (the
// kernel says RTM_DELLINK), even if it comes back with the same index. So the
// monitor follows each port by the ifindex it opened, not by name, and once
// that device is deleted the port is down until it is opened again (a port
// restart), whatever appears under its name or index later.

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

// linkWatch is the port a followed device (the ifindex it is keyed by) was
// opened for.
type linkWatch struct {
	name, driver string // the configured interface
	gone         bool   // the device was deleted: down until the port is opened again
	unreadable   bool   // the last read of it failed: unknown until one works
}

// linkReading is a port's link as last seen.
type linkReading struct {
	up    bool
	since time.Time // when the change that made it so was seen
}

// linkCarried is what a runner stopping for a port restart hands the next one
// of a port's link: the reading, and the state the event stream was last given
// (queued for it, by this runner or one before), which is what the next
// runner's first reading is noted against.
type linkCarried struct {
	linkReading
	noted bool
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

// linkWatchOf is the devices to follow, by the ifindex each port was opened on:
// every opened port that config.LinkOf reads from a netdev, except dpdk (its
// link is the PMD's, read at open). A port with no ifindex is not one that was
// opened on a netdev.
func linkWatchOf(cfg *config.Config, ports map[string]uint16, pif []int) map[int]*linkWatch {
	out := map[int]*linkWatch{}
	for name, ifc := range cfg.Interfaces {
		_, dev := config.LinkOf(cfg, name)
		port, ok := ports[name]
		if dev == "" || ifc.Driver == "dpdk" || !ok || int(port) >= len(pif) || pif[port] == 0 {
			continue
		}
		out[pif[port]] = &linkWatch{name: name, driver: ifc.Driver}
	}
	return out
}

// operUp reads a netdev's operational state the way VRRP and the forwarding
// monitor read operstate: up, or the kernel's "unknown" (a driver that does
// not report carrier). The bond monitor reads only "up" as up (runner.go
// linkUp): a member whose driver reports unknown is down to the bond and up
// here.
func operUp(s netlink.LinkOperState) bool {
	return s == netlink.OperUp || s == netlink.OperUnknown
}

// linkObserved records what the kernel says of the device at ifindex index:
// up or not, or deleted. A device that is not one a port was opened on is not
// followed. Once deleted, a port's device stays down.
func (r *Runner) linkObserved(index int, up, deleted bool, now time.Time) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	w := r.linkWatches[index]
	if w == nil {
		return
	}
	w.unreadable = false
	if deleted {
		w.gone = true
	}
	r.linkRecordLocked(w, up && !w.gone, now)
}

// linkUnreadable records that the device at ifindex index could not be read:
// its link is unknown until a read works. Not knowing is not a change, so
// nothing is noted, and the reading it had is kept for when it is known
// again.
func (r *Runner) linkUnreadable(index int) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if w := r.linkWatches[index]; w != nil && !w.gone {
		w.unreadable = true
	}
}

// linkRecordLocked sets a port's link. A runner's first reading of a port
// follows on from the runner it replaced (linkCarry): a reading that did not
// change keeps when it last did, and it is noted when it differs from the
// state the event stream was last given. With nothing carried, the first
// reading is where the stream starts. Caller holds linkMu.
func (r *Runner) linkRecordLocked(w *linkWatch, up bool, now time.Time) {
	was, seen := r.link[w.name]
	if seen && was.up == up {
		return
	}
	if r.link == nil {
		r.link = map[string]linkReading{}
	}
	if !seen {
		c, carried := r.linkCarry[w.name]
		r.link[w.name] = linkReading{up: up, since: now}
		if carried && c.up == up {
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
// Caller holds linkMu (note takes only noteMu).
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
	var w *linkWatch
	for _, x := range r.linkWatches {
		if x.name == name {
			w = x
			break
		}
	}
	reading, seen := r.link[name]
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
// link notes not yet drained.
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
		if n := r.linkNoters[k]; n != nil {
			c.noted = n.noted
		} else if old, ok := r.linkCarry[k]; ok {
			c.noted = old.noted // nothing noted here: the stream has what the last runner gave it
		}
		out[k] = c
	}
	// A port this runner followed but never read (unreadable throughout)
	// keeps what the runner before it handed on. Only such a port: one the
	// configuration no longer has is not followed, and its history ends
	// here, or a port added again later on a new netdev would inherit it.
	for _, w := range r.linkWatches {
		if _, ok := out[w.name]; ok {
			continue
		}
		if c, ok := r.linkCarry[w.name]; ok {
			out[w.name] = c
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
// Start returns, then follows the kernel's link notifications. Nothing to do
// on a runner without such a port. Start calls it once, after the workers;
// Stop ends it.
func (r *Runner) startLinkMonitor(cfg *config.Config) {
	r.mapMu.RLock()
	w := linkWatchOf(cfg, r.Ports, r.portIfIndexes())
	r.mapMu.RUnlock()
	r.runLinkMonitor(w)
}

// runLinkMonitor is startLinkMonitor for a given set of devices (the tests
// give their own).
func (r *Runner) runLinkMonitor(w map[int]*linkWatch) {
	if len(w) == 0 {
		return
	}
	r.linkMu.Lock()
	r.linkWatches = w
	r.linkMu.Unlock()
	r.linkReadAll(time.Now())
	stop := make(chan struct{})
	r.linkWG.Add(1)
	r.linkMu.Lock()
	r.linkStop = stop
	r.linkMu.Unlock()
	go r.monitorLinks(stop)
}

// stopLinkMonitor ends the monitor and any pending note (Stop). A second call
// does nothing.
func (r *Runner) stopLinkMonitor() {
	r.linkMu.Lock()
	stop := r.linkStop
	r.linkStop = nil
	r.linkMu.Unlock()
	if stop != nil {
		close(stop)
		r.linkWG.Wait()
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

// linkReadAll reads every followed device from the kernel by the ifindex its
// port opened: at start and after every (re)subscription, which is how an
// overflow is recovered. A device that is gone is deleted, as a notification
// would have said. One that cannot be read is unknown (linkUnreadable), not
// down and not its last reading: a failure to read (out of file descriptors,
// a reply the library cannot take) says nothing about the carrier. It reports
// whether a read failed, for the monitor to read again (monitorLinks): a
// failure can pass with nothing to say so.
//
// Known limits:
//   - A device deleted and created again with the same index while no
//     subscription saw it reads as the port's: an index alone cannot tell.
//     The windows are the start, before the first subscription; a
//     subscription that failed, until the next one; and an overflow, until
//     the resubscription. Re-creating at an index takes `ip link add ...
//     index N` or a move into the namespace.
//   - After a re-read, updates the subscription queued before it are older
//     than it, and can note a change the re-read already undid, for a moment.
//
// The state is for display today; before routes follow it, both need a
// stronger check of the device or a rule for them.
func (r *Runner) linkReadAll(now time.Time) (failed bool) {
	r.linkMu.Lock()
	idx := make([]int, 0, len(r.linkWatches))
	for i, w := range r.linkWatches {
		if !w.gone {
			idx = append(idx, i)
		}
	}
	r.linkMu.Unlock()
	for _, i := range idx {
		oper, gone, err := readOper(i)
		switch {
		case gone:
			r.linkObserved(i, false, true, now)
		case err != nil:
			slog.Warn("link monitor: cannot read a port's netdev, its link is unknown until a read works", "ifindex", i, "err", err)
			r.linkUnreadable(i)
			failed = true
		default:
			r.linkObserved(i, operUp(oper), false, now)
		}
	}
	return failed
}

// readOper is the operational state of the device at ifindex index, or gone
// when there is none; a variable for the tests to make it fail.
var readOper = readLinkOper

// readLinkOper asks the kernel for one device, as netlink.LinkByIndex does
// but without the VF list: LinkByIndex asks for it (RTEXT_FILTER_VF), and the
// reply of a physical function with a couple of hundred VFs outgrows the
// library's 64 KiB receive buffer and cannot be read at all.
func readLinkOper(index int) (oper netlink.LinkOperState, gone bool, err error) {
	req := nl.NewNetlinkRequest(unix.RTM_GETLINK, unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	msg.Index = int32(index)
	req.AddData(msg)
	msgs, err := req.Execute(unix.NETLINK_ROUTE, 0)
	if errors.Is(err, unix.ENODEV) {
		return 0, true, nil
	}
	if err != nil {
		return 0, false, err
	}
	if len(msgs) != 1 {
		return 0, len(msgs) == 0, nil
	}
	l, err := netlink.LinkDeserialize(nil, msgs[0])
	if err != nil {
		return 0, false, err
	}
	return l.Attrs().OperState, false, nil
}

// Reading again after a read failed: first after linkRetryMin, then twice as
// long each time up to linkRetryMax, until a read works.
const (
	linkRetryMin = time.Second
	linkRetryMax = 30 * time.Second
)

// linkNoForcedBuffer is set once SO_RCVBUFFORCE was refused (EPERM): it needs
// CAP_NET_ADMIN in the initial user namespace, which a daemon in a
// user-namespaced container does not have. Process-wide, because every
// runner (one per port restart) would ask again, and the library leaks the
// socket each time setting the buffer fails.
var linkNoForcedBuffer atomic.Bool

// monitorLinks subscribes, re-reads everything, applies each update, and when
// the channel closes (the socket died: ENOBUFS) subscribes again after a
// second; a refused subscription is retried every second. Returns when stop is
// closed.
//
// Every subscription's done is closed, and its channel drained until the
// library closes it: closing done closes the socket, and the library's reader
// only exits (and closes the channel) once it is not blocked on a full
// channel.
func (r *Runner) monitorLinks(stop <-chan struct{}) {
	defer r.linkWG.Done()
	pause := func() bool { // false when stop was closed
		select {
		case <-stop:
			return false
		case <-time.After(time.Second):
			return true
		}
	}
	end := func(done chan struct{}, ch chan netlink.LinkUpdate) {
		close(done)
		for range ch {
		}
	}
	warned := false
	for {
		ch := make(chan netlink.LinkUpdate, 256)
		done := make(chan struct{})
		force := !linkNoForcedBuffer.Load()
		err := netlink.LinkSubscribeWithOptions(ch, done, netlink.LinkSubscribeOptions{
			// The library reports messages it skips (another sender) and a
			// socket that died; the second also closes the channel, which
			// is handled below. As the linux-cp subscriptions do.
			ErrorCallback: func(err error) {
				slog.Debug("link monitor: netlink", "err", err)
			},
			ReceiveBufferSize:      1 << 22,
			ReceiveBufferForceSize: force,
		})
		if err != nil {
			close(done)
			if force && errors.Is(err, unix.EPERM) {
				linkNoForcedBuffer.Store(true)
				slog.Debug("link monitor: no forced receive buffer, using the default limit", "err", err)
				continue
			}
			if !warned {
				warned = true
				slog.Warn("link monitor: cannot subscribe to link changes, retrying every second", "err", err)
			}
			if !pause() {
				return
			}
			continue
		}
		if warned {
			warned = false
			slog.Info("link monitor: subscribed to link changes")
		}
		// After subscribing: a change between the read and the first update is not lost.
		var retry <-chan time.Time
		backoff := linkRetryMin
		if r.linkReadAll(time.Now()) {
			retry = time.After(backoff)
		}
	updates:
		for {
			select {
			case <-stop:
				end(done, ch)
				return
			case <-retry:
				retry = nil
				if r.linkReadAll(time.Now()) {
					backoff = min(2*backoff, linkRetryMax)
					retry = time.After(backoff)
				} else {
					backoff = linkRetryMin
				}
			case u, ok := <-ch:
				if !ok {
					break updates
				}
				// A bridge's notifications (AF_BRIDGE) are about the port's
				// membership in it: leaving the bridge is an RTM_DELLINK
				// there while the device lives on.
				if u.Link == nil || u.IfInfomsg.Family == unix.AF_BRIDGE {
					continue
				}
				at := u.Link.Attrs()
				r.linkObserved(at.Index, operUp(at.OperState), u.Header.Type == unix.RTM_DELLINK, time.Now())
			}
		}
		end(done, ch)
		slog.Warn("link monitor: netlink subscription closed, resubscribing")
		if !pause() {
			return
		}
	}
}
