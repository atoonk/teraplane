package pktio

import (
	"log/slog"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/packetio"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// DefaultPollTimeout caps the idle wait. It bounds the latency of work that
// arrives without waking a descriptor -- locally-originated ARP and ping --
// and matches internal/afpacket's 1ms for the same reason: unix.Poll rounds to
// whole milliseconds, and anything latency-critical arrives on a wake FD.
const DefaultPollTimeout = time.Millisecond

// spinBudget is how long Wait sweeps before yielding, for a set with a port
// that has no descriptor to sleep on. Short, because the alternative to
// sleeping is burning the core: long enough to catch a packet already on its
// way, not long enough to spin a worker at idle.
const spinBudget = 50 * time.Microsecond

// MultiPort bundles Ports into one dataplane Source/Sink: a non-blocking
// round-robin sweep, one combined park when every port is idle, and
// per-OutputIf transmit runs. It mirrors internal/afpacket's MultiPort,
// including the hot-plug seam the ephemeral-port path needs.
type MultiPort struct {
	// Ports is the transmit set, indexed by dataplane port: Write dispatches
	// a frame's OutputIf into Ports[OutputIf]. A nil slot is a removed port.
	Ports []*Port
	// RX is the set this worker sweeps -- the queues it alone consumes.
	RX []*Port

	rr     int
	vector int    // what the ports were last told their worker's vectors are; 0: not yet
	Drops  uint64 // packets whose OutputIf named no port

	// PollTimeout caps the idle wait; zero means DefaultPollTimeout.
	PollTimeout time.Duration

	extraFDs []int32
	pfds     []unix.PollFd
	// pfdPorts is the Port behind each of the first entries of pfds, the
	// receive descriptors; the wake descriptors after them have none.
	pfdPorts []*Port
	// blocking is false when any port's backend cannot sleep on a descriptor,
	// which turns Wait into sweep-and-yield for the whole set, or into no wait
	// at all when such a port receives (idlePoll).
	blocking bool
	// idlePoll is whether a port in RX must be polled (refresh).
	idlePoll bool

	// Hold batches the reads of low-latency ports under load; see
	// rxhold_linux.go. Set before the worker starts. The zero value holds
	// nothing, and so does a set with no port marked Port.HoldUnderLoad.
	Hold HoldConfig
	// anyHeld is whether the last sweep held a port, which is what sends
	// Wait down the path that knows about deadlines.
	anyHeld  bool
	slackSet bool
}

var (
	_ dataplane.Source = (*MultiPort)(nil)
	_ dataplane.Sink   = (*MultiPort)(nil)
)

// NewMultiPort assembles ports; each Port's logical id is its index, and the
// worker sweeps every one of them.
func NewMultiPort(ports ...*Port) *MultiPort {
	mp := &MultiPort{Ports: ports, RX: ports}
	for i, p := range ports {
		p.Port = uint16(i)
		// Say which port, and why. A backend that CLAIMS it can block but
		// cannot name a descriptor has silently cost us the real park:
		// every idle wait then spins instead, which shows up as CPU per
		// packet and nowhere else. That happened once already -- the
		// adapter was built against a packetio without the Fd accessor,
		// and nothing said so.
		if p.fd < 0 && p.caps.BlockingPoll {
			slog.Warn("pktio: backend can block but exposes no poll fd; "+
				"idle waits will spin instead of parking",
				"interface", p.ifName, "backend", p.caps.Backend)
		}
	}
	mp.refresh()
	return mp
}

// AddPort hot-plugs a port into a slot: the ephemeral-port seam. It assumes
// the single-worker shape NewMultiPort builds, where the sweep set IS the
// transmit set; a caller that split RX from Ports has no hot-plug story here.
// MUST run on the worker goroutine (the runner's Exec mailbox), never
// concurrently with Read/Wait.
func (mp *MultiPort) AddPort(p *Port, slot uint16) {
	for int(slot) >= len(mp.Ports) {
		mp.Ports = append(mp.Ports, nil)
	}
	p.Port = slot
	mp.Ports[slot] = p
	mp.RX = mp.Ports // appending may have moved the backing array
	mp.pfds = nil    // Wait rebuilds lazily
	mp.refresh()
}

// RemovePort tombstones a slot and drops its descriptor from the poll set.
// The caller closes the Port AFTER this returns -- a closed fd left in poll
// returns POLLNVAL instantly and busy-loops the worker. MUST run on the
// worker goroutine.
func (mp *MultiPort) RemovePort(slot uint16) {
	if int(slot) < len(mp.Ports) {
		mp.Ports[slot] = nil
		mp.RX = mp.Ports
		mp.pfds = nil
		mp.refresh()
	}
}

// IdlePolls reports whether Wait never sleeps.
func (mp *MultiPort) IdlePolls() bool { return mp.idlePoll }

// refresh works out from the ports that are there how Wait waits, and tells them
// how many they are.
func (mp *MultiPort) refresh() {
	mp.idlePoll, mp.blocking = false, true
	for _, p := range mp.Ports {
		if p != nil && !p.Blocking() {
			mp.blocking = false
		}
	}
	n := 0
	for _, p := range mp.RX {
		if p != nil && p.Receives() {
			n++
		}
		if p != nil && p.MustPoll() {
			mp.idlePoll = true
		}
	}
	copying := false
	for _, p := range mp.RX {
		if p != nil && p.Receives() && !p.SharesMemory() {
			copying = true
		}
	}
	for _, ports := range [2][]*Port{mp.Ports, mp.RX} { // those that only send have a use for it too: sendUnit
		for _, p := range ports {
			if p != nil {
				p.SharesWorker(n)
				p.BesideCopying(copying)
			}
		}
	}
	mp.vector = 0 // the next sweep tells them all
}

// FreeSlot returns the lowest tombstoned slot, or len(Ports) (append) if none.
func (mp *MultiPort) FreeSlot() uint16 {
	for i, p := range mp.Ports {
		if p == nil {
			return uint16(i)
		}
	}
	return uint16(len(mp.Ports))
}

// Blocking reports whether the idle wait parks on the ports' descriptors. It
// is false when any backend has none to sleep on (mlx5, DPDK). A set that
// receives from such a port does not wait at all (IdlePolls).
func (mp *MultiPort) Blocking() bool { return mp.blocking }

// Read implements dataplane.Source across all ports.
func (mp *MultiPort) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if n := mp.sweep(dp, f, max); n > 0 {
		return n
	}
	if !mp.Wait(mp.WaitTimeout()) {
		return 0
	}
	return mp.sweep(dp, f, max)
}

// Sweep is the non-blocking read across all ports.
func (mp *MultiPort) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return mp.sweep(dp, f, max)
}

func (mp *MultiPort) sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if v := f.N + max; v != mp.vector { // once, and after the set has changed
		mp.vector = v
		for _, ports := range [2][]*Port{mp.Ports, mp.RX} {
			for _, p := range ports {
				if p != nil {
					p.WorkerVector(v)
				}
			}
		}
	}
	total := 0
	np := len(mp.RX)
	if np == 0 {
		return 0
	}
	// The hold needs a wait that can end at a deadline, which a set that
	// spins instead of parking does not have.
	holding := mp.Hold.Hold > 0 && mp.blocking
	mp.anyHeld = false
	var now int64
	for i := 0; i < np && total < max; i++ {
		p := mp.RX[(mp.rr+i)%np]
		if p == nil {
			continue
		}
		if i == np-1 && np > moreCallPorts {
			p.ReadLast()
		}
		if !holding || p.hold.waiter == nil {
			total += p.readBatch(dp, f, max-total)
			continue
		}
		if now == 0 {
			now = mono()
		}
		if p.hold.held(now, &mp.Hold) {
			p.RxHolds++
			mp.anyHeld = true
			continue
		}
		n := p.readBatch(dp, f, max-total)
		if n > 0 {
			p.hold.took(now, n, &mp.Hold)
		}
		total += n
	}
	mp.rr++
	return total
}

// WaitTimeout returns the idle wait cap.
func (mp *MultiPort) WaitTimeout() time.Duration {
	if mp.PollTimeout > 0 {
		return mp.PollTimeout
	}
	return DefaultPollTimeout
}

// AddWaitFD includes a descriptor in the idle wait set. Idempotent, like the
// afpacket implementation: re-registering a device must not duplicate wakeups.
// Called on the worker goroutine, never concurrently with Wait.
func (mp *MultiPort) AddWaitFD(fd int) {
	for _, f := range mp.extraFDs {
		if f == int32(fd) {
			return
		}
	}
	mp.extraFDs = append(mp.extraFDs, int32(fd))
	mp.pfds = nil // rebuild lazily
}

// Wait parks until any port or wake FD is readable, or the timeout passes.
// Reports whether it was woken (vs timed out). It does not wait for a set
// with a port that must be polled, as with Port.Wait.
func (mp *MultiPort) Wait(d time.Duration) bool {
	if mp.idlePoll {
		return false
	}
	if !mp.blocking {
		// A port here has no descriptor and need not be polled: it only
		// transmits. Sweeping is the caller's job, so this only has to not
		// burn the core: a bounded spin catches a packet already arriving,
		// then the wake FDs still get a real park so a posted command is not
		// left waiting out the timeout.
		return mp.spinThenPark(d)
	}
	if mp.pfds == nil {
		mp.pfds = make([]unix.PollFd, 0, len(mp.RX)+len(mp.extraFDs))
		mp.pfdPorts = mp.pfdPorts[:0]
		for _, p := range mp.RX {
			if p == nil {
				continue
			}
			p.hold.pfd = -1
			if p.fd < 0 {
				continue
			}
			p.hold.pfd = len(mp.pfds)
			mp.pfds = append(mp.pfds, unix.PollFd{Fd: int32(p.fd), Events: unix.POLLIN})
			mp.pfdPorts = append(mp.pfdPorts, p)
		}
		for _, fd := range mp.extraFDs {
			mp.pfds = append(mp.pfds, unix.PollFd{Fd: fd, Events: unix.POLLIN})
		}
	}
	if mp.anyHeld {
		return mp.waitHeld(d)
	}
	return PollPorts(mp.pfds, mp.pfdPorts, MsRound(d))
}

// spinThenPark is the wait for backends that cannot sleep on a queue: look for
// work for spinBudget, then park on the wake descriptors alone for whatever is
// left, so the worker's mailbox still interrupts the idle wait immediately.
func (mp *MultiPort) spinThenPark(d time.Duration) bool {
	deadline := time.Now().Add(min(d, spinBudget))
	for time.Now().Before(deadline) {
		for _, p := range mp.RX {
			if p != nil && p.Pending() {
				return true
			}
		}
	}
	if rest := d - spinBudget; rest > 0 && len(mp.extraFDs) > 0 {
		pf := make([]unix.PollFd, 0, len(mp.extraFDs))
		for _, fd := range mp.extraFDs {
			pf = append(pf, unix.PollFd{Fd: fd, Events: unix.POLLIN})
		}
		return poll(pf, rest)
	}
	return false
}

// waitFDs parks on wake descriptors alone, or in the queue's own Poll when
// there are none. No port descriptor is in fds: a port's goes through
// PollPorts, which knows what to do with an error it reports.
func waitFDs(fds []int32, rxq packetio.RxQueue, d time.Duration) bool {
	if len(fds) == 0 {
		if rxq == nil {
			return false
		}
		n, err := rxq.Poll(d)
		return err == nil && n > 0
	}
	pf := make([]unix.PollFd, 0, len(fds))
	for _, fd := range fds {
		pf = append(pf, unix.PollFd{Fd: fd, Events: unix.POLLIN})
	}
	return poll(pf, d)
}

// MsRound is the timeout poll(2) waited for when it took one in whole
// milliseconds: d cut to the millisecond, and never less than one.
func MsRound(d time.Duration) time.Duration {
	if ms := d / time.Millisecond; ms > 0 {
		return ms * time.Millisecond
	}
	return time.Millisecond
}

// poll is unix.Poll with the EINTR retry, for a set of wake descriptors only:
// a port's receive descriptor goes through PollPorts.
func poll(pfds []unix.PollFd, d time.Duration) bool {
	for i := range pfds {
		pfds[i].Revents = 0
	}
	ms := int(d / time.Millisecond)
	if ms <= 0 {
		ms = 1
	}
	n, err := unix.Poll(pfds, ms)
	for err == unix.EINTR {
		n, err = unix.Poll(pfds, ms)
	}
	return err == nil && n > 0
}

// Write implements dataplane.Sink: per-OutputIf runs, one transmit batch each.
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
		} else {
			// Misconfigured adjacency or a hot-removed port. FreeChainN, not
			// FreeN: a GSO super-frame dropped here would otherwise leak its
			// tails and put a head with a live link back on the free list.
			mp.Drops += uint64(j - i)
			pool.FreeChainN(f.Buffers[i:j])
		}
		i = j
	}
}

// WritePlain implements dataplane.PlainSink.
func (mp *MultiPort) WritePlain(dp *dataplane.Dataplane, port uint16, ids []dataplane.BufferID) {
	if int(port) >= len(mp.Ports) || mp.Ports[port] == nil { // see Write
		mp.Drops += uint64(len(ids))
		dp.Pool.FreeChainN(ids)
		return
	}
	mp.Ports[port].WritePlain(dp, port, ids)
}

// Close closes every port.
func (mp *MultiPort) Close() error {
	var first error
	for _, p := range mp.Ports {
		if p == nil {
			continue
		}
		if err := p.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Stats sums per-port counters.
func (mp *MultiPort) Stats() (rxPkts, txPkts, rxBytes, txBytes uint64) {
	for _, p := range mp.Ports {
		if p == nil {
			continue
		}
		rxPkts += p.RxPackets
		txPkts += p.TxPackets
		rxBytes += p.RxBytes
		txBytes += p.TxBytes
	}
	return
}
