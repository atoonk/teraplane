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

// linkWatch is a netdev whose carrier is a port's link.
type linkWatch struct {
	name, driver string // the configured interface
	index        int    // the ifindex the port was opened on
}

// linkSeen is a port's link as last seen.
type linkSeen struct {
	up    bool
	since time.Time // when the change that made it so was seen
}

// LinkChange is a port's link changing, for the event stream (DrainNotices).
type LinkChange struct {
	Interface, Driver string
	Up                bool
}

// linkWatchOf is the netdevs to follow, by netdev name: every opened port that
// config.LinkOf reads from a netdev, except dpdk (its link is the PMD's, read
// at open). A port with no ifindex is not one that was opened on a netdev.
func linkWatchOf(cfg *config.Config, ports map[string]uint16, pif []int) map[string]linkWatch {
	out := map[string]linkWatch{}
	for name, ifc := range cfg.Interfaces {
		_, dev := config.LinkOf(cfg, name)
		port, ok := ports[name]
		if dev == "" || ifc.Driver == "dpdk" || !ok || int(port) >= len(pif) || pif[port] == 0 {
			continue
		}
		out[dev] = linkWatch{name: name, driver: ifc.Driver, index: pif[port]}
	}
	return out
}

// operUp reads a netdev's operational state the way VRRP and the forwarding
// monitor read operstate: up, or unknown (a driver that does not report carrier).
func operUp(s netlink.LinkOperState) bool {
	return s == netlink.OperUp || s == netlink.OperUnknown
}

// linkSeen records what the kernel says of netdev dev: ifindex index (0 for a
// device that is gone), up or not, at now. A device that is not the one the
// port was opened on is down. The first reading of a port is its state, not a
// change; a change is logged and noted.
func (r *Runner) linkSeen(dev string, index int, up bool, now time.Time) {
	r.linkMu.Lock()
	w, ok := r.linkWatches[dev]
	if !ok {
		r.linkMu.Unlock()
		return
	}
	up = up && index == w.index
	was, seen := r.link[w.name]
	if seen && was.up == up {
		r.linkMu.Unlock()
		return
	}
	if r.link == nil {
		r.link = map[string]linkSeen{}
	}
	r.link[w.name] = linkSeen{up: up, since: now}
	r.linkMu.Unlock()
	if !seen {
		return
	}
	// The next change, routes following the link, rings its hook here.
	slog.Info("link changed", "interface", w.name, "driver", w.driver, "up", up)
	r.note(LinkChange{Interface: w.name, Driver: w.driver, Up: up})
}

// LinkState is the link of a configured interface as the link monitor last
// saw it; ok is false for one it does not follow.
func (r *Runner) LinkState(name string) (up bool, since time.Time, ok bool) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	s, ok := r.link[name]
	return s.up, s.since, ok
}

// startLinkMonitor reads every port's link now, so the state is there when
// Start returns, then follows the kernel's link notifications. Nothing to do
// on a runner without such a port. Start calls it after the workers; Stop ends it.
func (r *Runner) startLinkMonitor(cfg *config.Config) {
	r.mapMu.RLock()
	w := linkWatchOf(cfg, r.Ports, r.portIfIndexes())
	r.mapMu.RUnlock()
	if len(w) == 0 || r.linkStop != nil {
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

// linkReadAll reads every followed netdev from the kernel: at start and after
// every (re)subscription, which is how an overflow is recovered.
func (r *Runner) linkReadAll(now time.Time) {
	r.linkMu.Lock()
	devs := make([]string, 0, len(r.linkWatches))
	for dev := range r.linkWatches {
		devs = append(devs, dev)
	}
	r.linkMu.Unlock()
	for _, dev := range devs {
		a, err := netlink.LinkByName(dev)
		var gone netlink.LinkNotFoundError
		if errors.As(err, &gone) {
			r.linkSeen(dev, 0, false, now)
			continue
		}
		if err != nil {
			// Not knowing is not the device being gone: keep what was seen.
			slog.Warn("link monitor: cannot read a port's netdev", "netdev", dev, "err", err)
			continue
		}
		at := a.Attrs()
		r.linkSeen(dev, at.Index, operUp(at.OperState), now)
	}
}

// monitorLinks subscribes, re-reads everything, applies each update, and when
// the channel closes (the socket died: ENOBUFS) subscribes again after a
// second; a refused subscription is retried every second. Each subscription has
// its own done channel: the library closes a subscription's socket only when
// that is closed, so a dead one must not be left to Stop. Returns when stop is
// closed.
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
	for {
		ch := make(chan netlink.LinkUpdate, 256)
		done := make(chan struct{})
		err := netlink.LinkSubscribeWithOptions(ch, done, netlink.LinkSubscribeOptions{
			ErrorCallback: func(err error) {
				select {
				case <-stop: // the socket closed under it by Stop
				default:
					slog.Warn("link monitor: netlink", "err", err)
				}
			},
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
				close(done)
				return
			case u, ok := <-ch:
				if !ok {
					break updates
				}
				if u.Link == nil {
					continue
				}
				at := u.Link.Attrs()
				if u.Header.Type == unix.RTM_DELLINK {
					r.linkSeen(at.Name, 0, false, time.Now())
				} else {
					r.linkSeen(at.Name, at.Index, operUp(at.OperState), time.Now())
				}
			}
		}
		close(done)
		slog.Warn("link monitor: netlink subscription closed, resubscribing")
		if !pause() {
			return
		}
	}
}
