package runner

import (
	"errors"
	"log/slog"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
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
// it is deleted (or moved to another namespace and back, which keeps the
// index). So the monitor follows each port by the ifindex it opened, not by
// name, and once that device is deleted the port is down until it is opened
// again (a port restart), whatever appears under its name or index later.

// linkWatch is the device a port was opened on.
type linkWatch struct {
	name, driver string // the configured interface
	gone         bool   // the device was deleted: down until the port is opened again
}

// linkReading is a port's link as last seen.
type linkReading struct {
	up    bool
	since time.Time // when the change that made it so was seen
}

// linkCarried is what a runner stopping for a port restart hands the next one
// of a port's link: the reading, and the state last noted (sent to the event
// stream). A change whose note was still waiting (linkNoteGap) is owed: the
// next runner notes it.
type linkCarried struct {
	linkReading
	noted, hasNoted bool
}

// linkNoteGap is how often one port's link changes are logged and noted at
// most. A port that flaps faster has the changes between counted into the
// next line, and its last state is always noted: a flap storm must not drown
// the log (journald would drop everything of the daemon's) or push every other
// subsystem's notices out of the shared queue.
const linkNoteGap = time.Second

// linkNotes is one port's logging and noting of changes (linkNoteGap).
type linkNotes struct {
	last       time.Time   // when a change was last logged and noted
	noted      bool        // the state last noted
	has        bool        // something was noted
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
// monitor read operstate: up, or unknown (a driver that does not report
// carrier). The bond monitor reads only "up" as up (runner.go linkUp): a
// member whose driver reports unknown is down to the bond and up here.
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
	if deleted {
		w.gone = true
	}
	r.linkRecordLocked(w, up && !w.gone, now)
}

// linkRecordLocked sets a port's link. A runner's first reading of a port is a
// change only against what the runner it replaced last saw (linkCarry), so a
// link that went down during a port restart is still reported, and one that
// did not change keeps when it last did. Caller holds linkMu.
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
		if !carried {
			r.link[w.name] = linkReading{up: up, since: now}
			return
		}
		if c.up == up {
			r.link[w.name] = c.linkReading
			if c.hasNoted && c.noted != up {
				r.linkNoteLocked(w, up, now) // owed: the last runner's note was still waiting
			}
			return
		}
	}
	r.link[w.name] = linkReading{up: up, since: now}
	// What must react to a link (routes following it) is to be told here, on
	// every change and not only those noted: it runs on the monitor
	// goroutine, which Stop waits for, and Stop runs under the engine's lock
	// on a port restart, so it must not block or take engine locks. Ring a
	// bell and return.
	r.linkNoteLocked(w, up, now)
}

// linkNoteLocked logs and notes a change, at most once per linkNoteGap per
// port; the state a port is left in after a burst is noted when the gap ends.
// Caller holds linkMu (note takes only noteMu).
func (r *Runner) linkNoteLocked(w *linkWatch, up bool, now time.Time) {
	if r.linkNotes == nil {
		r.linkNotes = map[string]*linkNotes{}
	}
	n := r.linkNotes[w.name]
	if n == nil {
		n = &linkNotes{}
		r.linkNotes[w.name] = n
	}
	if n.timer == nil && now.Sub(n.last) >= linkNoteGap {
		n.last, n.noted, n.has = now, up, true
		slog.Info("link changed", "interface", w.name, "driver", w.driver, "up", up)
		r.note(LinkChange{Interface: w.name, Driver: w.driver, Up: up})
		return
	}
	n.suppressed++
	if n.timer == nil && !r.linkStopped {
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
	n := r.linkNotes[name]
	if n == nil || r.linkStopped {
		return
	}
	n.timer = nil
	cur, ok := r.link[name]
	if ok && (!n.has || cur.up != n.noted) {
		now := time.Now()
		n.last, n.noted, n.has = now, cur.up, true
		slog.Info("link changed", "interface", name, "driver", driver, "up", cur.up, "changes", n.suppressed)
		r.note(LinkChange{Interface: name, Driver: driver, Up: cur.up})
	} else if n.suppressed > 0 {
		slog.Info("link flapped", "interface", name, "driver", driver, "up", cur.up, "changes", n.suppressed)
	}
	n.suppressed = 0
}

// LinkState is the link of a configured interface as the link monitor last
// saw it; ok is false for one it does not follow.
func (r *Runner) LinkState(name string) (up bool, since time.Time, ok bool) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	s, ok := r.link[name]
	return s.up, s.since, ok
}

// linkHandOver is the link readings of a runner stopping for a port restart,
// the states it last noted, and the link notes not yet drained, for the one
// that replaces it (DHCPCarry carries them). The notes are taken out of this
// runner's queue under the same lock DrainNotices takes, so each is delivered
// once: by the sampler from this runner, or from the next, which queues them
// again first thing (StartCarrying). Without that, a change noted after the
// sampler's last drain went with this runner, and the next one, finding it
// already noted, said nothing.
func (r *Runner) linkHandOver() (map[string]linkCarried, []LinkChange) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	var owed []LinkChange
	r.noteMu.Lock()
	kept := r.notes[:0]
	for _, n := range r.notes {
		if c, ok := n.(LinkChange); ok {
			owed = append(owed, c)
			continue
		}
		kept = append(kept, n)
	}
	r.notes = kept
	r.noteMu.Unlock()
	out := make(map[string]linkCarried, len(r.link))
	for k, v := range r.link {
		c := linkCarried{linkReading: v}
		if n := r.linkNotes[k]; n != nil && n.has {
			c.noted, c.hasNoted = n.noted, true
		}
		out[k] = c
	}
	return out, owed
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

// runLinkMonitor starts following the devices in w (startLinkMonitor).
func (r *Runner) runLinkMonitor(w map[int]*linkWatch) {
	if len(w) == 0 {
		return
	}
	r.linkMu.Lock()
	r.linkWatches = w
	r.linkMu.Unlock()
	r.linkReadAll(time.Now())
	r.linkStop = make(chan struct{})
	r.linkWG.Add(1)
	go r.monitorLinks(r.linkStop)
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
	for _, n := range r.linkNotes {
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
// would have said.
//
// Known limit: a device deleted and created again with the same index while
// the subscription was down (an overflow) reads as the port's: an index alone
// cannot tell. The state is for display today; before routes follow it, that
// gap needs a stronger check of the device or a rule for it.
func (r *Runner) linkReadAll(now time.Time) {
	r.linkMu.Lock()
	idx := make([]int, 0, len(r.linkWatches))
	for i, w := range r.linkWatches {
		if !w.gone {
			idx = append(idx, i)
		}
	}
	r.linkMu.Unlock()
	for _, i := range idx {
		a, err := netlink.LinkByIndex(i)
		var gone netlink.LinkNotFoundError
		if errors.As(err, &gone) {
			r.linkObserved(i, false, true, now)
			continue
		}
		if err != nil {
			// Not knowing is not the device being gone: keep what was seen.
			slog.Warn("link monitor: cannot read a port's netdev", "ifindex", i, "err", err)
			continue
		}
		r.linkObserved(i, operUp(a.Attrs().OperState), false, now)
	}
}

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
	for {
		ch := make(chan netlink.LinkUpdate, 256)
		done := make(chan struct{})
		err := netlink.LinkSubscribeWithOptions(ch, done, netlink.LinkSubscribeOptions{
			// The library reports messages it skips (another sender) and a
			// socket that died; the second also closes the channel, which
			// is handled below. As the linux-cp subscriptions do.
			ErrorCallback: func(err error) {
				slog.Debug("link monitor: netlink", "err", err)
			},
			ReceiveBufferSize:      1 << 22,
			ReceiveBufferForceSize: true,
		})
		if err != nil {
			close(done)
			slog.Warn("link monitor: cannot subscribe to link changes, retrying", "err", err)
			if !pause() {
				return
			}
			continue
		}
		// After subscribing: a change between the read and the first update is not lost.
		r.linkReadAll(time.Now())
	updates:
		for {
			select {
			case <-stop:
				end(done, ch)
				return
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
