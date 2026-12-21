package runner

import (
	"os"
	"strings"

	"github.com/atoonk/teraplane/internal/config"
)

// The raw link of a port, for whatever outside routing reacts to it: VRRP,
// the linux-cp twin's carrier, a DHCP RELEASE that waits for a link, the
// announcements owed to a link that comes up, the API.
//
// Two answers about a port's link come out of the monitor, and each consumer
// takes the one that fits it:
//
//   - the raw reading (LinkReading, Link): what the last read of the port's
//     source said, from the moment it said it. A link that goes down reads
//     down at once and one that comes back reads up at once;
//   - the eligibility (OperEligible, OperLinks): whether routing may use
//     the port, damped. IBF forwarding takes this one, as routing does.
//
// Every followed port has one raw reading, whatever its source (linksource.go):
// a netdev by netlink, a dpdk PCI device by its PMD, a dpdk virtual device by
// the netdev under it, a memif or vhost-user port by its peer.
//
// A reading is known, or not: not read yet, the last read failed, or the
// monitor stopped (a port restart). Unknown is never down and never up. Each
// consumer says what it does with one, by its own rule.

// LinkReading is the raw reading of the port name: up or not, whether it is
// known at all, and the link speed in Mbit/s where the source says it (a dpdk
// PMD; 0 for every other source, and for a PMD that does not say). known is
// false for a port the monitor does not follow (a bond, an irb, a tunnel, a
// dpdk virtual device with nothing to read, a name it does not know), for one
// not read yet or whose last read failed, and for every port once the monitor
// has stopped. up and speedMbps mean nothing then.
func (r *Runner) LinkReading(name string) (up, known bool, speedMbps uint32) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	s, ok := r.linkLocked(name)
	if !ok || s.State == LinkStateUnknown {
		return false, false, 0
	}
	if s.State == LinkStateUp {
		speedMbps = r.linkWatches[name].speed
	}
	return s.State == LinkStateUp, true, speedMbps
}

// linkRawChangedLocked records that a port's raw reading changed: up, down,
// known or not. The hooks are rung once no lock is held (linkRing). Caller
// holds linkMu.
func (r *Runner) linkRawChangedLocked() { r.linkRawBell.Store(true) }

// linkRing rings every link hook if a raw reading changed since they last
// rang. The caller holds no runner lock.
func (r *Runner) linkRing() {
	if !r.linkRawBell.Swap(false) {
		return
	}
	r.linkHookMu.Lock()
	hooks := make([]func(), 0, len(r.linkHooks))
	for _, fn := range r.linkHooks {
		hooks = append(hooks, fn)
	}
	r.linkHookMu.Unlock()
	for _, fn := range hooks {
		fn()
	}
}

// OnLinkChange registers fn to be called after the raw reading of a port
// (LinkReading) changed, and returns its removal. Any number can be set.
//
// fn runs with no runner lock held, on the link monitor's or the poller's
// goroutine, after the read that changed something: it is a doorbell (a send
// that does not block), and whoever it wakes reads LinkReading. It must not
// block or wait for anything, since the monitor reads no link while it runs.
// A change made before fn was set is not rung for: whoever sets it reads once
// afterwards. Rings are coalesced: one may stand for several changes, of
// several ports, and a ring with nothing changed for the reader is possible.
func (r *Runner) OnLinkChange(fn func()) (remove func()) {
	r.linkHookMu.Lock()
	defer r.linkHookMu.Unlock()
	if r.linkHooks == nil {
		r.linkHooks = map[uint64]func(){}
	}
	r.linkHookSeq++
	id := r.linkHookSeq
	r.linkHooks[id] = fn
	return func() {
		r.linkHookMu.Lock()
		defer r.linkHookMu.Unlock()
		delete(r.linkHooks, id)
	}
}

// portLinkAt is the raw link of an interface where l says it is read (a bond
// aside: each consumer reads a bundle by its own rule). A port the runner
// reads itself (l.Port: dpdk, memif, vhost-user) is its reading. A kernel
// netdev (l.Netdev) is the monitor's reading of it where it has one, and the
// kernel's operstate as read now where it has not (a netdev the monitor does
// not follow, one it cannot read now, a port restart): up for "up" and for
// "unknown", which is a device that does not report carrier. known is false
// for a port with no known reading, a netdev that cannot be read, and an
// empty l: each consumer says what it does then.
func (r *Runner) portLinkAt(l config.Link) (up, known bool) {
	switch {
	case l.Port != "":
		up, known, _ = r.LinkReading(l.Port)
		return up, known
	case l.Netdev != "":
		if up, known, _ = r.LinkReading(l.Netdev); known {
			return up, true
		}
		if r.linkState != nil { // the tests' stand-in for the kernel
			return r.linkState(l.Netdev), true
		}
		b, err := os.ReadFile("/sys/class/net/" + l.Netdev + "/operstate")
		if err != nil {
			return false, false
		}
		s := strings.TrimSpace(string(b))
		return s == "up" || s == "unknown", true
	}
	return false, false
}
