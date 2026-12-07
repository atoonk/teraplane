package pktio

import (
	"time"

	"golang.org/x/sys/unix"
)

// Receive hold: batching for a queue that wakes its reader for every packet.
//
// AF_PACKET's default ring hands packets over a block at a time, and a block
// closes when it is full or a millisecond old. That millisecond is the 3 to
// 5 ms a pod-to-pod ping costs, and it is also free batching: at 130,000
// packets a second a block is about forty packets, taken in one wake and sent
// in one sendmmsg. The low-latency ring (packetio's afpacket.WithLowLatency)
// removes the wait and with it the batch. Measured on two nodes with a
// 1400-byte UDP flood crossing between them, the node that forwards packet by
// packet spends about 40% more CPU per packet and gives the next hop 2.4
// times the interrupts, and two fifths less arrives at the ceiling.
//
// So the batch is put back here, where the worker can see the load, and only
// under load: a port that carried Rate packets or more in the last
// millisecond is read at most once per Hold. Between reads its descriptor is
// left out of the idle wait, since a ready ring would end the wait at once,
// and the wait ends at the port's deadline. Three things keep the hold from
// costing what it is there to save:
//
//   - A port below the rate is never held. A ping, a DNS lookup, an idle
//     connection's keepalive: read the moment they arrive.
//   - A hold ends early when a batch is already waiting (Batch packets, or one
//     segmentation super-frame, which is a batch by itself and has a sender
//     waiting on its acknowledgement).
//   - Only the port is held, never the worker. Every other port and every
//     wake descriptor still ends the wait immediately.
//
// The hold is measured from the last read that took packets, not from a
// packet's arrival, so a port whose worker is already too busy to come back
// within Hold is never delayed: the batch has formed without help.

// HoldConfig is the receive hold for a MultiPort's low-latency ports.
type HoldConfig struct {
	// Hold is the longest a port's packets wait for company. Zero turns the
	// hold off: every port is read on every sweep.
	Hold time.Duration
	// Rate is how many packets a port must have carried in the last
	// millisecond to be held at all.
	Rate int
	// Batch is how many waiting packets end a hold early.
	Batch int
}

// DefaultHold is the hold the runner applies when nothing overrides it.
//
// Hold is in the range NICs moderate their interrupts by default. Rate is the
// rate at which that hold collects a batch worth the wait: 100 packets a
// millisecond is ten in 100 microseconds.
//
// Measured on two KVM nodes (eleven runs a cell, 1400-byte UDP between pods
// on different nodes), against the default ring's 2.49 Gbit/s received from
// an unlimited sender and 1.1% lost at 2.5 Gbit/s offered:
//
//	no hold        1.5 Gbit/s, and a quarter lost at 2.5 offered
//	50 us, 16      2.29 Gbit/s, 2.8% lost
//	100 us, 32     2.49 Gbit/s, 0.8% lost
//	200 us, 64     no better than 100
//
// The hold length made no measurable difference to bulk TCP or to HTTP at 1
// to 256 connections. What it costs is latency on a port that is itself busy:
// a ping sharing a port with a 1.5 Gbit/s stream took 0.20 ms at 50
// microseconds and 0.28 ms at 100, where the default ring takes 5.2 ms.
var DefaultHold = HoldConfig{Hold: 100 * time.Microsecond, Rate: 100, Batch: 32}

// holdWindow is the period the packet rate is measured over.
const holdWindow = int64(time.Millisecond)

// batchWaiter is the question a low-latency receive queue can answer without
// being read: is a batch of n packets waiting?
type batchWaiter interface{ Waiting(n int) bool }

// rxHold is one port's hold state. Worker goroutine only.
type rxHold struct {
	// waiter is set by Port.HoldUnderLoad; nil means the port is never held.
	waiter batchWaiter
	// lastRx is when a sweep last took packets from the port.
	lastRx int64
	// winStart and winN count the packets of the window in progress; hot is
	// the verdict on the window before it.
	winStart int64
	winN     int
	hot      bool
	// until is the deadline of a hold in force, zero when the last sweep read
	// the port. Wait leaves the port out of its set until then.
	until int64
	// pfd is the port's index in the MultiPort's poll set, or -1.
	pfd int
}

// HoldUnderLoad marks the port as one whose receive queue is ready from its
// first packet, so the MultiPort it belongs to may hold its reads under load
// (HoldConfig). It reports whether the queue can be asked what is waiting; a
// queue that cannot is never held.
func (p *Port) HoldUnderLoad() bool {
	if w, ok := p.rxq.(batchWaiter); ok {
		p.hold.waiter = w
		return true
	}
	return false
}

// Holds reports whether the port is subject to the receive hold.
func (p *Port) Holds() bool { return p.hold.waiter != nil }

// held decides whether this sweep leaves the port alone, and records the
// deadline if so.
func (h *rxHold) held(now int64, c *HoldConfig) bool {
	h.until = 0
	if !h.hot {
		return false
	}
	deadline := h.lastRx + int64(c.Hold)
	if now >= deadline || h.waiter.Waiting(c.Batch) {
		return false
	}
	h.until = deadline
	return true
}

// took records a read of n packets at now, and closes the rate window if it
// has run its length.
func (h *rxHold) took(now int64, n int, c *HoldConfig) {
	if h.winStart == 0 {
		// The first window opens at the port's first packet, not at the
		// daemon's start: a pod plugged in an hour later would otherwise have
		// its first burst averaged over the hour.
		h.winStart = now
	}
	if el := now - h.winStart; el >= holdWindow {
		// Rate packets per window, scaled to however long the window really
		// ran: a port that was silent for a second has not carried its last
		// hundred packets at a hundred a millisecond.
		h.hot = int64(h.winN)*holdWindow >= int64(c.Rate)*el
		h.winStart, h.winN = now, 0
	}
	h.winN += n
	h.lastRx = now
}

// monoBase anchors monotonic time; mono is nanoseconds since it.
var monoBase = time.Now()

func mono() int64 { return int64(time.Since(monoBase)) }

// waitHeld is Wait when the last sweep held at least one port: park on
// everything else until something is readable or the earliest hold runs out.
// It reports true in both cases, because both mean there is something to
// sweep.
func (mp *MultiPort) waitHeld(d time.Duration) bool {
	now := mono()
	var until int64
	for _, p := range mp.RX {
		if p == nil || p.hold.until == 0 || p.hold.pfd < 0 {
			continue
		}
		if p.hold.until <= now {
			return true // a hold already ran out
		}
		if until == 0 || p.hold.until < until {
			until = p.hold.until
		}
	}
	if until == 0 {
		return poll(mp.pfds, d)
	}
	if !mp.slackSet {
		// A thread's timers are allowed to fire late by its timer slack, 50
		// microseconds by default: as long as the hold itself. The worker is
		// locked to its thread, so this is set once.
		mp.slackSet = true
		_ = unix.Prctl(unix.PR_SET_TIMERSLACK, 1, 0, 0, 0)
	}
	// poll(2) ignores a negative descriptor. A held port's ring is ready, and
	// a ready descriptor in the set would end the wait before it began.
	for _, p := range mp.RX {
		if p != nil && p.hold.until != 0 && p.hold.pfd >= 0 {
			mp.pfds[p.hold.pfd].Fd = -1
		}
	}
	ns := until - now
	expires := true
	if int64(d) < ns {
		ns, expires = int64(d), false
	}
	woken := ppoll(mp.pfds, ns)
	for _, p := range mp.RX {
		if p != nil && p.hold.until != 0 && p.hold.pfd >= 0 {
			mp.pfds[p.hold.pfd].Fd = int32(p.fd)
		}
	}
	return woken || expires
}

// ppoll is poll with a timeout finer than a millisecond.
func ppoll(pfds []unix.PollFd, ns int64) bool {
	for i := range pfds {
		pfds[i].Revents = 0
	}
	if ns < 1 {
		ns = 1
	}
	// The kernel writes the time left back into ts, so a retry after a signal
	// waits out the remainder and not the whole interval again.
	ts := unix.NsecToTimespec(ns)
	n, err := unix.Ppoll(pfds, &ts, nil)
	for err == unix.EINTR {
		n, err = unix.Ppoll(pfds, &ts, nil)
	}
	return err == nil && n > 0
}
