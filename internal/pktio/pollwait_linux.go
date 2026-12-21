package pktio

import (
	"log/slog"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

// A port's descriptor reports more than readable data. When an AF_PACKET
// port's interface is set down, the kernel leaves ENETDOWN pending on the
// socket, and poll reports POLLERR on it until the error is read. A wait that
// takes POLLERR for readiness returns at once, finds nothing to sweep, and
// polls again: a worker measured at about 294,000 wakeups in 250 ms, a whole
// core, for as long as the link stayed down. So every wait here hands what
// poll said about a port, besides POLLIN, to the queue (packetio's
// SocketEvents), which reads the error and says whether it was a link going
// down; and the wait goes on.

// socketEventer is the queue that can answer for what poll reported on its
// descriptor besides readable data (packetio's afpacket RxQueue).
type socketEventer interface{ SocketEvents(revents int16) error }

// pollEvents deals with what poll reported on this port's descriptor. ready
// says there is something to sweep; keep is false when the descriptor is to
// be left out of the rest of this wait, because what it reports does not go
// away when read (a hung-up or closed socket, an error the backend does not
// know) and would otherwise end every poll at once.
func (p *Port) pollEvents(revents int16) (ready, keep bool) {
	if revents&^unix.POLLIN == 0 {
		return revents != 0, true
	}
	if p.sockEv == nil {
		// A backend that cannot say what the error was. Leave it out of the
		// rest of this wait rather than spin on it; the next wait looks again.
		p.noteSocketError(nil, revents)
		return revents&unix.POLLIN != 0, false
	}
	if err := p.sockEv.SocketEvents(revents); err != nil {
		p.noteSocketError(err, revents)
		return revents&unix.POLLIN != 0, false
	}
	// The link went down (counted by the backend as net_down), or an error a
	// transmit already took: nothing to sweep unless data came with it.
	return revents&unix.POLLIN != 0, true
}

// noteSocketError counts a descriptor event that is not a link going down,
// and says the first one for the port: one wait in each is then a whole
// timeout long rather than a spin, which is a port that has stopped
// receiving, and somebody should hear why.
func (p *Port) noteSocketError(err error, revents int16) {
	p.RxSocketErrors++
	if p.RxSocketErrors == 1 {
		slog.Warn("pktio: the receive descriptor reports an error; it is left out of each "+
			"wait until it clears", "interface", p.ifName, "queue", p.queue,
			"revents", revents, "err", err)
	}
}

// PollPorts parks on pfds until a wake descriptor or a port with something to
// sweep is readable, or d passes; it reports whether it was woken. ports[i] is
// the Port whose receive descriptor pfds[i] is, or nil for a wake descriptor;
// ports may be shorter than pfds, and the descriptors past it are wake
// descriptors. A caller outside this package (the runner's worker over
// several drivers) builds its own set. A port whose only news is a link gone down does not end the
// wait: it goes on for what is left of d. A port left out for the rest of the
// wait (pollEvents) has its descriptor set to -1, which poll ignores, and put
// back before this returns.
func PollPorts(pfds []unix.PollFd, ports []*Port, d time.Duration) bool {
	if d < time.Microsecond {
		d = time.Microsecond
	}
	deadline := mono() + int64(d)
	var left []int     // indices set to -1 for the rest of this wait
	var forgiven []int // indices whose report the port answered for once
	defer func() {
		for _, i := range left {
			pfds[i].Fd = int32(ports[i].fd)
		}
	}()
	for {
		for i := range pfds {
			pfds[i].Revents = 0
		}
		ns := deadline - mono()
		if ns <= 0 {
			return false
		}
		// The kernel writes the time left back into ts, so a retry after a
		// signal waits out the remainder and not the whole interval again.
		ts := unix.NsecToTimespec(ns)
		n, err := unix.Ppoll(pfds, &ts, nil)
		for err == unix.EINTR {
			n, err = unix.Ppoll(pfds, &ts, nil)
		}
		if err != nil || n <= 0 {
			return false
		}
		woken := false
		for i := range pfds {
			ev := pfds[i].Revents
			if ev == 0 {
				continue
			}
			var p *Port
			if i < len(ports) {
				p = ports[i]
			}
			if p == nil {
				woken = true
				continue
			}
			ready, keep := p.pollEvents(ev)
			if ready {
				woken = true
			}
			if keep && ev&^unix.POLLIN != 0 {
				// Answered for, and so read and cleared: a second report
				// in the same wait is a condition the answer did not
				// clear, and is left out like an error rather than polled
				// on until the deadline.
				if slices.Contains(forgiven, i) {
					keep = false
				} else {
					forgiven = append(forgiven, i)
				}
			}
			if !keep {
				pfds[i].Fd = -1
				left = append(left, i)
			}
		}
		if woken {
			return true
		}
	}
}
