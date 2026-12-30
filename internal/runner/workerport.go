package runner

// workerPort: one worker's view of every physical interface, whatever driver
// each one uses. It is what a worker drives in the multi-interface topology
// (config.PlanQueues): the ports it TRANSMITS on, one per dataplane port,
// and among them the queues it alone SWEEPS.
//
// There used to be one of these per driver (afxdp.MultiPort, pktio.MultiPort,
// vhostuser.MultiPort, the afxdp+vhost mixedPort) and a router with two
// kinds of NIC could not be assembled from any of them. The members differ
// in exactly two ways, and both are behind the queueMember interface: how
// a queue is read without blocking, and how a worker waits for it -- an fd
// to sleep on (AF_XDP, AF_PACKET, a vhost kick eventfd) or nothing at all.
// With nothing, the worker spins briefly and then parks on the descriptors it
// does have (memif), or does not park (mlx5, DPDK: MustPoll). Transmit
// is the same for all of them: the member takes a run of buffers and owns them
// from there.
//
// The invariant that keeps this lock-free is the planner's, not this
// file's: every receive queue here has exactly one worker, and a transmit
// queue is either one worker's own or a sharedMember, whose Write takes a
// lock. A member appears in rx only on the worker that owns its receive
// ring; a queue that more workers transmit on than own it (an interface
// narrower than the worker count, on a driver whose socket is one queue
// both ways) is in every one of their ports as the same sharedMember.

import (
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/pktio"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// queueMember is one queue of one interface as a worker drives it.
type queueMember interface {
	dataplane.Sink
	// Sweep is one non-blocking read of the receive ring into f.
	Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int
	// Blocking reports whether WaitFDs names a descriptor that packet
	// arrival raises. A member that answers false has to be polled by
	// Pending.
	Blocking() bool
	// WaitFDs appends the descriptors a parked worker polls for this queue.
	WaitFDs(dst []int32) []int32
	// ArmWait arms wake-on-work where the backend needs arming (a vhost
	// queue's kick), and reports whether sleeping is safe: false means work
	// arrived between the sweep and now, or that nothing would wake the worker
	// for it, so the worker must not park.
	ArmWait() bool
	// Pending reports whether the receive ring has work, for a member that
	// cannot be slept on.
	Pending() bool
	// MustPoll reports whether a sleeping worker loses packets on this queue:
	// a NIC fills its ring and nothing wakes the worker (mlx5, DPDK). It is
	// narrower than !Blocking(): a memif cannot be slept on either, but its
	// peer runs on the same host and wants the CPU an idle worker leaves.
	MustPoll() bool
}

// afxdpMember adapts an AF_XDP socket. The socket is one queue in both
// directions and its fd is raised on receive.
type afxdpMember struct{ *afxdp.Port }

func (m afxdpMember) Blocking() bool              { return true }
func (m afxdpMember) WaitFDs(dst []int32) []int32 { return append(dst, int32(m.FD())) }
func (m afxdpMember) ArmWait() bool               { return true }
func (m afxdpMember) Pending() bool               { return false }
func (m afxdpMember) MustPoll() bool              { return false }

// pktioMember adapts a packetio queue pair: AF_PACKET (fd), mlx5 or DPDK
// (no fd -- Pending polls the completion queue).
type pktioMember struct{ *pktio.Port }

func (m pktioMember) Blocking() bool { return m.Port.Blocking() }
func (m pktioMember) ArmWait() bool  { return !m.MustPoll() } // mlx5 and DPDK have nothing to arm

// vhostMember adapts one virtio queue pair. Its Read is non-blocking by
// construction; the kick eventfd is what a parked worker waits on, and it
// has to be ARMED, which is the one member whose ArmWait can say no.
type vhostMember struct{ *vhostuser.Port }

func (m vhostMember) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return m.Read(dp, f, max)
}
func (m vhostMember) Blocking() bool { return true }
func (m vhostMember) Pending() bool  { return false }
func (m vhostMember) MustPoll() bool { return false }

// memifMember adapts a memif master: a single-queue interface (*memif.Port,
// one ring pair) or one queue of a multi-queue one (*memif.Queue, ring pair
// q). There is no descriptor to sleep on (the peer's interrupts are not
// armed), so its owner polls Pending. Its transmit side (M2S ring, tail
// cursor, kick fd) is disjoint from its receive side (S2M ring, rx cursor),
// so it can be a sharedMember like an XSK.
type memifMember struct{ memifRings }

// memifRings is what memif.Port and memif.Queue have in common.
type memifRings interface {
	dataplane.Source
	dataplane.Sink
	Pending() bool
}

var (
	_ memifRings = (*memif.Port)(nil)
	_ memifRings = (*memif.Queue)(nil)
)

func (m memifMember) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	return m.Read(dp, f, max)
}
func (m memifMember) Blocking() bool              { return false }
func (m memifMember) WaitFDs(dst []int32) []int32 { return dst }
func (m memifMember) ArmWait() bool               { return true }
func (m memifMember) MustPoll() bool              { return false }

// sharedMember is a transmit queue reachable from more than one worker
// (config.QueuePlan.Shared), behind a per-queue lock. Only Write is serialized.
// Receive stays with the one owner, unlocked, because a socket's transmit and
// receive sides touch disjoint state: the TX ring, completion ring and transmit
// frame pool on one side, the RX ring, fill ring and receive frame pool on the
// other (go-afxdp in copy mode, which is what a multi-interface topology opens;
// a virtio queue pair's two vrings; memif's M2S and S2M rings; mlx5's
// per-direction pools). What the lock costs is paid on the narrow interface's
// egress, by the workers that collide there, and nowhere else.
//
// One sharedMember per shared queue, held by every worker that transmits
// on it; the lock is the queue's, not the worker's.
type sharedMember struct {
	queueMember
	mu *queueLock
}

// queueLock is a spinlock, not a parking mutex. Workers are pinned threads that
// busy-poll anyway, and a write holds the lock for one batch -- a few
// microseconds -- so a waiter that parks in the kernel and is woken per
// hand-off leaves the ring idle between writers (measured: 16 mlx5 workers
// sharing one memif ring under sync.Mutex used three cores of sixteen and moved
// 37 Mpps, fewer than four workers did; spinning, the same ring moved 63 Mpps
// -- RESULTS-MLX5.md). Test-and-test-and-set so waiters spin on a shared line
// rather than hammering it with CAS.
//
// The spin is bounded because the dedicated-core assumption is not
// enforced: with more workers than cores, or `cores` unset on a busy box,
// the holder can be preempted mid-batch, and a waiter that never yields
// then burns its whole timeslice keeping the holder off the CPU. After
// spinLimit reads (a few microseconds, longer than a batch write) the
// waiter gives its core up for one scheduling round and comes back. On a
// pinned worker with a running holder the yield is never reached, so the
// rig numbers above are the pure spinlock's -- the local benchmark is
// unchanged by the bound. What it buys is the oversubscribed case:
// TestQueueLockPinnedThreads (8 threads on one cpu) uses the CPU time of the
// work alone with the yield, and three to five times that without.
//
// The yield is sched_yield(2) rather than runtime.Gosched: a worker holds
// its OS thread (Worker.run calls LockOSThread), so what has to be given
// up is the CPU, not the P. RawSyscall because it cannot block -- telling
// the runtime about it would cost more than the call.
type queueLock struct{ v atomic.Int32 }

const spinLimit = 4096

func (l *queueLock) Lock() {
	for !l.v.CompareAndSwap(0, 1) {
		for n := 0; l.v.Load() != 0; n++ {
			if n == spinLimit {
				_, _, _ = unix.RawSyscall(unix.SYS_SCHED_YIELD, 0, 0, 0)
				n = 0
			}
		}
	}
}

func (l *queueLock) Unlock() { l.v.Store(0) }

func (m sharedMember) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	m.mu.Lock()
	m.queueMember.Write(dp, f)
	m.mu.Unlock()
}

// pinner is a member whose backend places the goroutine that first drives
// its queue (go-afxdp's autoPin; the same placement mlx5 makes by thread).
// With shared transmit queues "first" could be a worker that only writes
// there, so the sweeping owner claims its queues before its first sweep.
type pinner interface{ Pin() }

func (m afxdpMember) Pin() { m.Port.Pin() }

// workerPort is a worker's port set: a dataplane Source (the rx sweep and
// the idle wait) and Sink (the per-OutputIf transmit demux).
type workerPort struct {
	// ports is indexed by dataplane port: Write dispatches a frame's
	// OutputIf into ports[OutputIf]. Every worker reaches every port.
	ports []queueMember
	// rx is the subset this worker sweeps -- the queues it alone consumes.
	// An interface with fewer receive queues than there are workers is
	// absent from the higher workers' rx while still in their ports.
	rx []queueMember
	// spinning is true when some rx member has no descriptor to sleep on.
	spinning bool
	// mustPoll is true when some rx member loses packets while the worker
	// sleeps (queueMember.MustPoll): Wait then returns at once.
	mustPoll bool

	rr    int
	Drops uint64 // frames whose OutputIf named no port

	// extraFDs are non-port descriptors folded into the idle wait
	// (AddWaitFD): the worker's control-plane wake eventfd, a tunnel
	// queue's eventfd.
	extraFDs []int32
	fds      []int32
	pfds     []unix.PollFd
	// fdPorts[i] is the packetio port whose receive descriptor fds[i] is,
	// nil for any other descriptor: what poll reports on a port's
	// descriptor besides data is the port's to answer (pktio.PollPorts).
	fdPorts []*pktio.Port
	out     dataplane.Frame // scratch for one run; no member retains it

	// byPort[p] collects a mixed frame's packets for port p, so each port
	// gets one Write per frame (see Write); touched lists the ports filled.
	// Allocated on the first mixed frame.
	byPort  []dataplane.Frame
	touched []uint16
}

var (
	_ dataplane.Source = (*workerPort)(nil)
	_ dataplane.Sink   = (*workerPort)(nil)
	_ pollSource       = (*workerPort)(nil)
)

// newWorkerPort builds the set. ports is by dataplane port index; rx is the
// subset (any order) this worker owns for receive.
func newWorkerPort(ports, rx []queueMember) *workerPort {
	wp := &workerPort{ports: ports, rx: rx}
	for _, m := range rx {
		if !m.Blocking() {
			wp.spinning = true
		}
		if m.MustPoll() {
			wp.mustPoll = true
		}
		if p, ok := m.(pktioMember); ok {
			p.SharesWorker(len(rx))
		}
	}
	return wp
}

// IdlePolls reports whether Wait never sleeps.
func (wp *workerPort) IdlePolls() bool { return wp.mustPoll }

// pin places the worker where its owned queues' backends want it, before
// any other worker can touch those queues' transmit side. First owned queue
// wins, as with the backends' own first-touch placement; the later ones
// find the thread placed and leave it.
func (wp *workerPort) pin() {
	for _, m := range wp.rx {
		if p, ok := m.(pinner); ok {
			p.Pin()
		}
	}
}

// Read implements dataplane.Source: sweep everything once; if nothing had
// work, park until any owned queue (or wake FD) has some, then sweep again.
func (wp *workerPort) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if n := wp.Sweep(dp, f, max); n > 0 {
		return n
	}
	if !wp.Wait(wp.WaitTimeout()) {
		return 0
	}
	return wp.Sweep(dp, f, max)
}

// Sweep is one non-blocking pass over the owned queues, starting one
// further along each call so no queue is always last to the vector.
func (wp *workerPort) Sweep(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	total := 0
	n := len(wp.rx)
	for i := 0; i < n && total < max; i++ {
		m := wp.rx[(wp.rr+i)%n]
		if i == n-1 {
			if p, ok := m.(pktioMember); ok {
				p.ReadLast()
			}
		}
		total += m.Sweep(dp, f, max-total)
	}
	wp.rr++
	return total
}

// WaitTimeout is the idle wait cap: how long a worker parks before it drains
// its mailbox again, i.e. the latency floor for locally-originated transmit
// when receive is idle and no wake FD fires. One millisecond, the finest
// poll(2) resolves; anything latency-critical arrives through a wake FD.
func (wp *workerPort) WaitTimeout() time.Duration { return pktio.DefaultPollTimeout }

// AddWaitFD includes a descriptor in the idle wait set. Idempotent; worker
// goroutine only, never concurrent with Wait.
func (wp *workerPort) AddWaitFD(fd int) {
	for _, f := range wp.extraFDs {
		if f == int32(fd) {
			return
		}
	}
	wp.extraFDs = append(wp.extraFDs, int32(fd))
}

// Wait parks until an owned queue or a wake FD has work, or d passes; it
// reports whether it was woken rather than timed out.
//
// The descriptor set is rebuilt on every call rather than cached: a vhost
// guest that reconnects gets NEW kick eventfds, and a cached set would sleep
// on those of a dead device while the live one kicks unheard. Arming comes
// first, and a member that refuses to be armed ends the wait before it
// starts -- work that landed between the sweep and now would otherwise sit
// for the whole timeout.
//
// A worker with a queue that must be polled does not wait: it goes round its
// loop, which serves its mailbox and tunnels and sweeps every queue again. It
// arms nothing either, so a vhost guest is spared its kicks.
//
// A member with no descriptor (memif) cannot raise a poll. When there is one
// of those, the worker sweeps their Pending for a short budget first, then
// parks on the descriptors it does have for what is left. A packet arriving
// on the fd-less queue during that park waits out the remainder, at most
// WaitTimeout; under load the sweep never comes up empty and none of this
// runs.
func (wp *workerPort) Wait(d time.Duration) bool {
	if wp.mustPoll {
		return false
	}
	wp.fds = wp.fds[:0]
	wp.fdPorts = wp.fdPorts[:0]
	for _, m := range wp.rx {
		if !m.ArmWait() {
			return true
		}
		n := len(wp.fds)
		wp.fds = m.WaitFDs(wp.fds)
		var pp *pktio.Port
		if pm, ok := m.(pktioMember); ok {
			pp = pm.Port
		}
		for range wp.fds[n:] {
			wp.fdPorts = append(wp.fdPorts, pp)
		}
	}
	wp.fds = append(wp.fds, wp.extraFDs...)
	if wp.spinning {
		deadline := time.Now().Add(min(d, spinBudget))
		for time.Now().Before(deadline) {
			for _, m := range wp.rx {
				if !m.Blocking() && m.Pending() {
					return true
				}
			}
		}
		d -= spinBudget
		if d <= 0 || len(wp.fds) == 0 {
			return false
		}
	}
	if len(wp.fds) == 0 {
		return false
	}
	wp.pfds = wp.pfds[:0]
	for _, fd := range wp.fds {
		wp.pfds = append(wp.pfds, unix.PollFd{Fd: fd, Events: unix.POLLIN})
	}
	// Poll's whole milliseconds, at least one, as before this went through
	// PollPorts.
	return pktio.PollPorts(wp.pfds, wp.fdPorts, pktio.MsRound(d))
}

// spinBudget is how long Wait polls fd-less members before parking. Long
// enough to catch a packet already on its way, short enough not to spin a
// core at idle. The same figure pktio uses for the same reason.
const spinBudget = 50 * time.Microsecond

// Close implements the Source/Sink contract. Members are closed by
// Runner.closeAll, which registered each at open; closing them here as well
// would double-close descriptors.
func (wp *workerPort) Close() error { return nil }

// Write implements dataplane.Sink: one member write per port the frame
// touches (a frame for several ports is regrouped by writeByPort). A member's
// Write takes ownership of the buffers it is handed and frees them, so
// nothing here frees a delivered buffer. Packets whose OutputIf names no port
// are counted and freed as chains -- FreeChainN, not FreeN, because a GSO
// super-frame dropped here would otherwise leak its tails.
func (wp *workerPort) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	pool := dp.Pool
	if f.N == 0 {
		return
	}
	// The common frame is all one port: one scan finds that, and a frame that
	// is not goes to writeByPort from the first port change.
	port := pool.Meta(f.Buffers[0]).OutputIf
	j := 1
	for j < f.N && pool.Meta(f.Buffers[j]).OutputIf == port {
		j++
	}
	if j < f.N {
		wp.writeByPort(dp, f)
		return
	}
	if int(port) >= len(wp.ports) || wp.ports[port] == nil {
		wp.Drops += uint64(f.N)
		pool.FreeChainN(f.Buffers[:f.N])
		f.N = 0
		return
	}
	wp.out.N = copy(wp.out.Buffers[:], f.Buffers[:f.N])
	wp.ports[port].Write(dp, &wp.out)
	f.N = 0
}

// writeByPort hands each port ONE frame with all of f's packets for it, in
// their original order. Writing per run of consecutive same-port packets
// (the single-port path above) is right when a frame is all one port, but a
// frame whose flows go to several ports interleaves them, the runs shrink to
// a packet or two, and each run pays a port's whole per-write cost: a shared
// queue's lock, a memif kick syscall, an XSK sendto. Measured on the
// Frankfurt pair: 16 AF_XDP workers delivering to two memif sinks moved 3.5
// Mpps against 35 into one, with 74% of their time spinning on the sinks'
// locks. Order within a port is kept, so a flow's packets are not reordered;
// only packets for different ports, which share no order, are regrouped.
func (wp *workerPort) writeByPort(dp *dataplane.Dataplane, f *dataplane.Frame) {
	pool := dp.Pool
	if wp.byPort == nil {
		wp.byPort = make([]dataplane.Frame, len(wp.ports))
		wp.touched = make([]uint16, 0, len(wp.ports))
	}
	wp.touched = wp.touched[:0]
	for i := 0; i < f.N; i++ {
		id := f.Buffers[i]
		port := pool.Meta(id).OutputIf
		if int(port) >= len(wp.ports) || wp.ports[port] == nil {
			wp.Drops++
			pool.FreeChainN(f.Buffers[i : i+1])
			continue
		}
		b := &wp.byPort[port]
		if b.N == 0 {
			wp.touched = append(wp.touched, port)
		}
		b.Buffers[b.N] = id
		b.N++
	}
	for _, port := range wp.touched {
		b := &wp.byPort[port]
		wp.ports[port].Write(dp, b)
		b.N = 0
	}
	f.N = 0
}
