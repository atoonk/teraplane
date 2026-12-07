//go:build linux

// Package eventfd provides a coalesced worker wakeup: an eventfd a forwarding
// worker can park on together with its packet ports, so queued work from
// another goroutine wakes it immediately.
//
// Without it a worker sleeping on its ports alone has only bad options when a
// userspace queue also feeds it: skip the port sweep to service the queue (the
// kernel's RX ring then overflows silently), or sleep on the ports and let
// queued work wait out the poll timeout. Sharing one wait removes the choice.
//
// Signalling is COALESCED: the eventfd is written only on the transition from
// "no pending work" to "work pending", so a burst of packets costs one write,
// not one per packet. Two consumers today: the tunnel device's inbound queue
// (internal/tundev) and the runner's outer-transport TX queue.
package eventfd

import (
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Wakeup is one coalesced eventfd. All methods tolerate a nil receiver, so a
// consumer whose eventfd creation failed can call them unconditionally and
// simply degrade to polling.
type Wakeup struct {
	fd      int
	pending atomic.Bool
}

// New creates a coalesced eventfd wakeup.
func New() (*Wakeup, error) {
	fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return &Wakeup{fd: fd}, nil
}

// Signal wakes a parked worker. Cheap and idempotent while work is pending.
func (w *Wakeup) Signal() {
	if w == nil || w.pending.Swap(true) {
		return // already signalled and not yet drained
	}
	var one [8]byte
	one[7] = 1
	unix.Write(w.fd, one[:])
}

// Clear re-arms the wakeup; the worker calls it BEFORE draining so a racing
// producer re-signals rather than being lost.
func (w *Wakeup) Clear() {
	if w == nil || !w.pending.Swap(false) {
		return
	}
	var buf [8]byte
	unix.Read(w.fd, buf[:]) // non-blocking; EAGAIN is fine
}

// FD is the pollable descriptor to add to the worker's wait set; -1 when the
// wakeup is nil (unavailable) or closed.
func (w *Wakeup) FD() int {
	if w == nil {
		return -1
	}
	return w.fd
}

// Close releases the descriptor.
func (w *Wakeup) Close() {
	if w != nil && w.fd >= 0 {
		unix.Close(w.fd)
		w.fd = -1
	}
}
