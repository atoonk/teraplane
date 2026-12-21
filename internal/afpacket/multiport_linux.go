package afpacket

import (
	"syscall"
	"time"
	"unsafe"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// MultiPort bundles several Handles into one dataplane Source/Sink so a
// single graph instance can route between interfaces:
//
//   - Read sweeps all ports non-blocking (round-robin start so no port
//     starves), building one mixed frame with per-packet InputIf; when every
//     port is idle it parks in ppoll(2) until any becomes readable.
//   - Write splits the frame into runs of equal OutputIf (the metadata the
//     ip4-rewrite adjacency set) and sends each run out its port with one
//     sendmmsg.
type MultiPort struct {
	Ports []*Handle

	rr   int
	pfds []pollFD
	// pfdHandles[i] is the Handle whose socket pfds[i] is; the wake
	// descriptors after the ports have none.
	pfdHandles []*Handle

	// PollTimeout bounds the idle ppoll wait. It caps how long a worker parks
	// before it next drains its command mailbox, so it is the latency floor for
	// locally-originated TX (host stack injection, ARP, ping) when RX is idle.
	// Default DefaultPollTimeout; the runner may lower it (TERAPLANE_AFPACKET_RX_US).
	PollTimeout time.Duration

	Polls uint64 // idle ppoll waits
	Drops uint64 // packets whose OutputIf named no port

	// extraFDs are non-port descriptors added to the idle wait (AddWaitFD), so
	// a userspace queue feeding this worker (a tunnel terminator) can wake it
	// the moment it has work. Without this the worker sleeps on the ports alone
	// and either starves that queue or, if it skips the port sweep to service
	// it, starves the ports: the kernel's RX ring then overflows silently.
	extraFDs []int32
}

// DefaultPollTimeout is the idle ppoll cap. 1ms keeps locally-originated TX
// latency low (was 100ms, which starved host-stack downloads) at a negligible
// idle-CPU cost; a busy forwarding port rarely reaches the wait at all.
const DefaultPollTimeout = time.Millisecond

type pollFD struct {
	fd      int32
	events  int16
	revents int16
}

const pollIN = 0x1

var (
	_ dataplane.Source = (*MultiPort)(nil)
	_ dataplane.Sink   = (*MultiPort)(nil)
)

// NewMultiPort assembles ports; each Handle's Port field is set to its index
// so InputIf/OutputIf and adjacency OutIf agree.
func NewMultiPort(ports ...*Handle) *MultiPort {
	mp := &MultiPort{Ports: ports, PollTimeout: DefaultPollTimeout}
	for i, h := range ports {
		h.Port = uint16(i)
		mp.pfds = append(mp.pfds, pollFD{fd: int32(h.fd), events: pollIN})
		mp.pfdHandles = append(mp.pfdHandles, h)
	}
	return mp
}

// Read implements dataplane.Source across all ports.
func (mp *MultiPort) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if n := mp.sweep(dp, f, max); n > 0 {
		return n
	}
	if !mp.wait(mp.PollTimeout) {
		return 0
	}
	return mp.sweep(dp, f, max)
}

// Sweep is one non-blocking pass over every port. Exported so a caller that
// also services its own queue can interleave the two without ever blocking on
// one while the other has work (see runner's tunnel ingress).
func (mp *MultiPort) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return mp.sweep(dp, f, max)
}

// Wait parks until any port, or any descriptor added with AddWaitFD, is
// readable. Exported for the same reason as Sweep.
func (mp *MultiPort) Wait(d time.Duration) bool { return mp.wait(d) }

// WaitTimeout is the configured idle cap (DefaultPollTimeout when unset, so a
// literal-constructed MultiPort never waits with a zero timeout).
func (mp *MultiPort) WaitTimeout() time.Duration {
	if mp.PollTimeout > 0 {
		return mp.PollTimeout
	}
	return DefaultPollTimeout
}

// AddWaitFD adds a descriptor to the idle wait set, so work arriving on it
// wakes this worker exactly like a packet on a port.
func (mp *MultiPort) AddWaitFD(fd int) {
	for _, e := range mp.extraFDs {
		if e == int32(fd) {
			return
		}
	}
	mp.extraFDs = append(mp.extraFDs, int32(fd))
	mp.pfds = append(mp.pfds, pollFD{fd: int32(fd), events: pollIN})
	mp.pfdHandles = append(mp.pfdHandles, nil)
}

// sweep does one non-blocking read pass over every port. Tombstoned slots
// (hot-removed ports, AddPort/RemovePort) are nil and skipped.
func (mp *MultiPort) sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	total := 0
	np := len(mp.Ports)
	for i := 0; i < np && total < max; i++ {
		h := mp.Ports[(mp.rr+i)%np]
		if h == nil {
			continue
		}
		total += h.readBatch(dp, f, max-total, msgDontWait)
	}
	mp.rr++
	return total
}

// wait parks in ppoll until any port is readable; false on timeout/signal.
// A port whose only news is its link gone down does not end the wait (see
// Handle.socketEvents): it goes on for what is left of d.
func (mp *MultiPort) wait(d time.Duration) bool {
	mp.Polls++
	if len(mp.pfds) == 0 { // all ports hot-removed: nothing to poll
		time.Sleep(d)
		return false
	}
	deadline := time.Now().Add(d)
	var left []int     // descriptors set to -1 for the rest of this wait
	var answered []int // descriptors whose report was read once already
	defer func() {
		for _, i := range left {
			mp.pfds[i].fd = int32(mp.pfdHandles[i].fd)
		}
	}()
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		ts := syscall.NsecToTimespec(rem.Nanoseconds())
		for i := range mp.pfds {
			mp.pfds[i].revents = 0
		}
		n, _, errno := syscall.Syscall6(sysPpoll,
			uintptr(unsafe.Pointer(&mp.pfds[0])), uintptr(len(mp.pfds)),
			uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
		for errno == syscall.EINTR { // a signal is not a timeout: park again
			n, _, errno = syscall.Syscall6(sysPpoll,
				uintptr(unsafe.Pointer(&mp.pfds[0])), uintptr(len(mp.pfds)),
				uintptr(unsafe.Pointer(&ts)), 0, 0, 0)
		}
		if errno != 0 || int(n) <= 0 {
			return false
		}
		woken := false
		for i := range mp.pfds {
			ev := mp.pfds[i].revents
			if ev == 0 {
				continue
			}
			var h *Handle
			if i < len(mp.pfdHandles) {
				h = mp.pfdHandles[i]
			}
			if h == nil || ev&^pollIN == 0 {
				woken = true
				continue
			}
			if ev&pollIN != 0 {
				woken = true
			}
			keep := h.socketEvents(ev)
			if keep {
				// Read and cleared: a second report in the same wait is a
				// condition reading does not clear, left out rather than
				// polled on until the deadline.
				for _, j := range answered {
					if j == i {
						keep = false
					}
				}
				answered = append(answered, i)
			}
			if !keep {
				mp.pfds[i].fd = -1
				left = append(left, i)
			}
		}
		if woken {
			return true
		}
	}
}

// AddPort installs a handle in the given slot (hot-plug; docs/DESIGN-K8S-CNI.md
// M0). Port slot == Ports index is a hard invariant (Write dispatches by
// OutputIf), so removed slots are tombstoned and reused, never compacted.
// MUST run on the worker goroutine (runner mailbox) — Read/Write/wait only
// ever run there, so mutating Ports/pfds between batches is race-free.
func (mp *MultiPort) AddPort(h *Handle, slot uint16) {
	for int(slot) >= len(mp.Ports) {
		mp.Ports = append(mp.Ports, nil)
	}
	h.Port = slot
	mp.Ports[slot] = h
	mp.rebuildPfds()
}

// RemovePort tombstones a slot and drops its fd from the poll set. The caller
// closes the Handle AFTER this returns (a closed fd left in ppoll returns
// POLLNVAL instantly and busy-loops the worker). MUST run on the worker.
func (mp *MultiPort) RemovePort(slot uint16) {
	if int(slot) < len(mp.Ports) {
		mp.Ports[slot] = nil
		mp.rebuildPfds()
	}
}

// FreeSlot returns the lowest tombstoned slot, or len(Ports) (append) if none.
func (mp *MultiPort) FreeSlot() uint16 {
	for i, h := range mp.Ports {
		if h == nil {
			return uint16(i)
		}
	}
	return uint16(len(mp.Ports))
}

func (mp *MultiPort) rebuildPfds() {
	mp.pfds = mp.pfds[:0]
	mp.pfdHandles = mp.pfdHandles[:0]
	for _, h := range mp.Ports {
		if h != nil {
			mp.pfds = append(mp.pfds, pollFD{fd: int32(h.fd), events: pollIN})
			mp.pfdHandles = append(mp.pfdHandles, h)
		}
	}
	// Port hot-plug must not silently drop the non-port wakeups (AddWaitFD):
	// losing one would put the worker back to sleeping on the ports alone.
	for _, fd := range mp.extraFDs {
		mp.pfds = append(mp.pfds, pollFD{fd: fd, events: pollIN})
		mp.pfdHandles = append(mp.pfdHandles, nil)
	}
}

// Write implements dataplane.Sink: per-OutputIf runs, one sendmmsg per run.
func (mp *MultiPort) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	pool := dp.Pool
	i := 0
	for i < f.N {
		port := pool.Meta(f.Buffers[i]).OutputIf
		j := i + 1
		for j < f.N && pool.Meta(f.Buffers[j]).OutputIf == port {
			j++
		}
		if int(port) < len(mp.Ports) && mp.Ports[port] != nil {
			mp.Ports[port].writeIDs(dp, f.Buffers[i:j])
		} else { // misconfigured adjacency or hot-removed port: count and free
			mp.Drops += uint64(j - i)
			// FreeChainN, not FreeN: a GSO super-frame dropped here would
			// otherwise leak its tails and put a head with a live link back on
			// the free list, which a later recycle would transmit.
			pool.FreeChainN(f.Buffers[i:j])
		}
		i = j
	}
}

// Close closes every port (idempotent per Handle).
func (mp *MultiPort) Close() error {
	var first error
	for _, h := range mp.Ports {
		if h == nil {
			continue
		}
		if err := h.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Stats sums the per-port counters.
func (mp *MultiPort) Stats() (rxPkts, txPkts, rxBytes, txBytes uint64) {
	for _, h := range mp.Ports {
		if h == nil {
			continue
		}
		rxPkts += h.RxPackets
		txPkts += h.TxPackets
		rxBytes += h.RxBytes
		txBytes += h.TxBytes
	}
	return
}
