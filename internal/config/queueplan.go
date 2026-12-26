package config

// Queue placement: which worker owns which NIC queue, decided once from the
// config and used by BOTH validation and the runner. One function, so what is
// refused at commit time and what is built at start cannot drift apart.
//
// The model: an RX queue is owned by exactly one thread, while a TX queue is
// REACHABLE from a set of threads, and a TX queue reachable from more than one
// is "shared" -- a property derived from the assignment, never declared by the
// operator.
//
// A topology is W workers over interfaces of possibly different drivers and
// queue counts. Interface i has R_i receive queues and opens T_i transmit
// queues; worker k alone sweeps receive queue k of every interface that has
// one (k < R_i), and transmits on transmit queue k mod T_i of every
// interface. W is the widest R_i. The exception is a narrower interface whose
// transmit queues are shared anyway (memif, vhost-user, a narrower AF_XDP
// port): its receive queues are dealt out round-robin (rxOwners), so a dozen
// one-queue memifs do not all land on worker 0. The placement is rxq k and txq k on
// the same thread, which needs no lock, wherever an interface
// has a transmit queue per worker, and `txq = thread % n_tx_queues` under a
// per-queue lock where it has not.
//
// How many transmit queues an interface has is the driver's business
// (queueModel). Some open them independently of their receive queues
// (txIndependent): a 4-queue port beside a 16-queue one simply opens 16
// transmit queues, one per worker, and nothing is shared. A driver whose
// socket is one queue in both directions (AF_XDP, a vhost-user queue pair)
// opens R_i, so a narrower interface of that kind has W - R_i workers
// transmitting on queues that belong to another worker's socket. Those
// queues are Shared, and the runner serializes writes to them; the cost is
// a lock on the narrower interface's egress and nowhere else. It is why an
// unequal mix of NICs builds with the queues each takes by default, rather than
// needing the operator to narrow the wide one to match the narrow one.

import (
	"fmt"
	"sort"
)

// queueModel is what the planner knows about a driver's queues.
type queueModel struct {
	// multiQueue: the driver can open more than one receive queue.
	multiQueue bool
	// txIndependent: transmit queues are opened separately from receive
	// queues, so an interface can offer one transmit queue per worker no
	// matter how many receive queues it has.
	txIndependent bool
	// maxTx caps the transmit queues a txIndependent driver can open; zero
	// means as many as there are workers.
	maxTx int
	// polls: nothing wakes a worker for a packet on one of its receive
	// queues, so the worker polls all the time and needs a CPU of its own.
	polls bool
}

// queueModels is the per-driver table. A driver absent here cannot take part
// in a multi-worker or mixed-driver topology at all.
var queueModels = map[string]queueModel{
	// One XSK socket is bound to one NIC queue and is that queue's transmit
	// ring too.
	"afxdp": {multiQueue: true},
	// packetio's mlx5 backend opens send queues and receive queues separately
	// (up to 64 send queues, four rings per forwarder queue: 16 workers).
	"mlx5": {multiQueue: true, txIndependent: true, maxTx: mlx5MaxQueues, polls: true},
	// packetio's dpdk backend: the same shape as mlx5 (transmit queues are
	// opened independently of receive queues), capped by pinned memory.
	"dpdk": {multiQueue: true, txIndependent: true, maxTx: dpdkMaxQueues, polls: true},
	// A guest queue pair: virtio's TX and RX vrings come together.
	"vhostuser": {multiQueue: true},
	// One receive socket (or a fanout group) and as many transmit sockets as
	// there are workers: sendmmsg is synchronous, so a per-worker socket is
	// a transmit queue with no state to share.
	"afpacket": {txIndependent: true},
	// A ring pair per queue (`queues N`; the peer opens up to N of them).
	// With one, beside a wider interface its transmit ring is shared by
	// every worker -- the memif-beside-NIC shape used for container and
	// VRF chaining. With one per worker nothing is shared.
	"memif": {multiQueue: true},
}

// queueModelFor is the model for one interface: the driver's, except that a
// dpdk VIRTUAL device is a queue-pair driver whatever the backend can do
// with a NIC. net_af_packet and net_tap hand the kernel a socket or fd per
// pair and let it spread packets across ALL of them by hash (PACKET_FANOUT,
// IFF_MULTI_QUEUE), so a pair opened for its transmit side alone is a
// receive queue nobody sweeps -- half the traffic gone, silently. Beside a
// wider interface such a port shares the transmit queues it has, as AF_XDP
// does. Found by lab 436: IPv6 forwarded and IPv4 did not, by hash.
func queueModelFor(ifc *Interface) queueModel {
	if ifc.Driver == "dpdk" && ifc.DPDK.IsVdev() {
		return queueModel{multiQueue: true, polls: true}
	}
	return queueModels[ifc.Driver]
}

// DriverPolls reports whether a worker with a receive queue of this driver polls
// all the time.
func DriverPolls(driver string) bool { return queueModels[driver].polls }

// QueueRef names one hardware queue of one interface.
type QueueRef struct {
	Iface string
	Queue int
}

func (q QueueRef) String() string { return fmt.Sprintf("%s:q%d", q.Iface, q.Queue) }

// IfacePlan is one interface's part in the topology.
type IfacePlan struct {
	Name   string
	Driver string
	// RxQueues is how many receive queues the interface opens; worker k
	// sweeps queue k for k < RxQueues.
	RxQueues int
	// TxQueues is how many transmit queues it opens: one per worker for a
	// driver that can, otherwise RxQueues. Worker k transmits on queue
	// k mod TxQueues, so an interface with fewer than W has shared queues.
	TxQueues int
}

// WorkerPlan is one worker's placement.
type WorkerPlan struct {
	// RX are the queues this worker ALONE sweeps: their RX rings and fill
	// rings have exactly one consumer.
	RX []QueueRef
	// TX has one entry per physical port, in Ifaces order: the queue this
	// worker transmits on for that port. A worker can reach every port.
	TX []QueueRef
	// Core is the CPU to pin to, or -1.
	Core int
}

// QueuePlan is the complete placement for a multi-worker or mixed-driver
// topology over several interfaces.
type QueuePlan struct {
	// Ifaces are the physical interfaces in sorted name order; the index is
	// the dataplane port number.
	Ifaces  []IfacePlan
	Workers []WorkerPlan
	// Shared is every TX queue reachable from more than one worker: the
	// queues whose writes the runner must serialize. Derived from the
	// assignment, never configured.
	Shared map[QueueRef]bool
}

// Names returns the interface names in port order.
func (p *QueuePlan) Names() []string {
	out := make([]string, len(p.Ifaces))
	for i, ifp := range p.Ifaces {
		out[i] = ifp.Name
	}
	return out
}

// PlanQueues decides the placement for c.
//
// It returns (nil, nil) when the config is not that topology at all: fewer
// than two physical interfaces, one driver with queues 1 everywhere (the
// single-worker path, which also carries hot-plug), or the vhost-user
// two-port bridge, which keeps its own branch. It returns an error when the
// config ASKS for the topology but in a shape that cannot be built safely;
// the message names what to change.
func PlanQueues(c *Config) (*QueuePlan, error) {
	var names []string
	for _, n := range sortedKeys(c.Interfaces) {
		if isVirtualIf(n, c.Interfaces[n]) {
			continue // no socket, no queue
		}
		names = append(names, n)
	}
	if len(names) < 2 {
		return nil, nil
	}
	multi, mixed := false, false
	for _, n := range names {
		if c.Interfaces[n].Queues > 1 {
			multi = true
		}
		if c.Interfaces[n].Driver != c.Interfaces[names[0]].Driver {
			mixed = true
		}
	}
	if !multi && !mixed {
		return nil, nil
	}
	if mqBridgePairOK(c) {
		return nil, nil // the vhost two-port bridge keeps its own topology
	}

	// Every interface must be a driver the planner has a model for. A vhost
	// config landing here with several vhost interfaces is one that missed
	// the two-port bridge's rules, and the message has to say what those
	// are -- a generic refusal would send the operator away from a topology
	// that exists.
	for _, n := range names {
		d := c.Interfaces[n].Driver
		if _, ok := queueModels[d]; ok {
			continue
		}
		return nil, fmt.Errorf("interface %s: driver %s cannot be combined with other drivers "+
			"or run beside a multi-queue interface (afxdp, mlx5, dpdk, afpacket, vhostuser and memif can)", n, d)
	}
	if !mixed && c.Interfaces[names[0]].Driver == "vhostuser" {
		for _, n := range names {
			if c.Interfaces[n].Queues > 1 {
				return nil, fmt.Errorf("queues > 1 across several vhost-user interfaces requires "+
					"exactly two of them with the same queue count bridged into the same domain "+
					"(multiqueue two-port bridging); interface %s does not fit that shape", n)
			}
		}
	}

	// W is the widest interface. A narrower one opens a transmit queue per
	// worker if its driver can, and otherwise shares the ones it has.
	plan := &QueuePlan{Shared: map[QueueRef]bool{}}
	w, widest := 1, names[0]
	for _, n := range names {
		if q := queuesOr1(c.Interfaces[n].Queues); q > w {
			w, widest = q, n
		}
	}
	for _, n := range names {
		ifc := c.Interfaces[n]
		m := queueModelFor(ifc)
		ip := IfacePlan{Name: n, Driver: ifc.Driver, RxQueues: queuesOr1(ifc.Queues)}
		switch {
		case m.txIndependent:
			if m.maxTx > 0 && w > m.maxTx {
				return nil, fmt.Errorf("interface %s (%s) can open at most %d transmit queues, "+
					"one per worker, but %s has queues %d; lower %s to %d",
					n, ifc.Driver, m.maxTx, widest, w, widest, m.maxTx)
			}
			ip.TxQueues = w
		default:
			ip.TxQueues = ip.RxQueues
		}
		plan.Ifaces = append(plan.Ifaces, ip)
	}

	// Worker pinning must agree. Cores is a per-WORKER property in this
	// topology -- worker k serves queue k of every interface -- so two
	// interfaces with different core lists are asking for the same worker to
	// be on two CPUs. Refused rather than letting the first sorted interface
	// silently win, which is what reading one list would do.
	cores := c.Interfaces[names[0]].Cores
	for _, n := range names[1:] {
		if !equalInts(cores, c.Interfaces[n].Cores) {
			return nil, fmt.Errorf("interface %s pins cores %v but %s pins cores %v: in a "+
				"multi-interface topology worker k serves queue k of every interface, so "+
				"all interfaces must carry the same `cores` list (or none)",
				n, c.Interfaces[n].Cores, names[0], cores)
		}
	}

	rxOwner, rotated := rxOwners(plan.Ifaces, w)
	txOwners := map[QueueRef]int{}
	for k := 0; k < w; k++ {
		wp := WorkerPlan{Core: -1}
		if k < len(cores) {
			wp.Core = cores[k]
		}
		for _, ip := range plan.Ifaces {
			for q := 0; q < ip.RxQueues; q++ {
				if rxOwner[QueueRef{Iface: ip.Name, Queue: q}] == k {
					wp.RX = append(wp.RX, QueueRef{Iface: ip.Name, Queue: q})
				}
			}
			ref := QueueRef{Iface: ip.Name, Queue: k % ip.TxQueues}
			wp.TX = append(wp.TX, ref)
			txOwners[ref]++
		}
		plan.Workers = append(plan.Workers, wp)
	}
	for ref, owners := range txOwners {
		if owners > 1 {
			plan.Shared[ref] = true
		}
	}
	// A rotated interface's queue may be swept by a worker that is not its
	// transmitter. Shared is what tells a backend whose receive path touches
	// transmit state (AF_XDP's completion reap) to stay off it, and puts its
	// writes under the lock, so every such queue is Shared even where one
	// worker alone transmits on it.
	for _, ip := range plan.Ifaces {
		if !rotated[ip.Name] {
			continue
		}
		for q := 0; q < ip.TxQueues; q++ {
			plan.Shared[QueueRef{Iface: ip.Name, Queue: q}] = true
		}
	}
	return plan, nil
}

// rxOwners decides which worker sweeps each receive queue.
//
// Receive queue q of an interface as wide as the topology, or of one whose
// transmit queues are its own per worker (txIndependent: queue q's transmit
// side belongs to worker q alone, unlocked, so its receive side stays there
// too), is worker q's.
//
// A narrower interface whose transmit queues are shared (memif, vhost-user,
// a narrower AF_XDP port) is dealt out round-robin instead, continuing
// across such interfaces. Its transmit side is already written by several
// workers under the queue's lock, and its receive side touches disjoint
// state (see runner.sharedMember), so who sweeps it is free. Pinning every
// such queue on worker q put all of them on worker 0: eight memif
// generators beside a 16-queue NIC shared one worker while fifteen idled
// (measured on the Frankfurt pair, 2026-11-11).
//
// It also returns which interfaces were dealt out: PlanQueues marks all of
// their queues Shared, since a worker may now sweep a queue it does not
// transmit on.
func rxOwners(ifaces []IfacePlan, w int) (map[QueueRef]int, map[string]bool) {
	owner := map[QueueRef]int{}
	rotated := map[string]bool{}
	next := 0
	for _, ip := range ifaces {
		m := queueModels[ip.Driver]
		rotate := ip.RxQueues < w && ip.TxQueues < w && !m.txIndependent
		rotated[ip.Name] = rotate
		for q := 0; q < ip.RxQueues; q++ {
			ref := QueueRef{Iface: ip.Name, Queue: q}
			if rotate {
				owner[ref] = next % w
				next++
			} else {
				owner[ref] = q
			}
		}
	}
	return owner, rotated
}

// SharedQueues lists the shared TX queues in a stable order, for a log line
// or a test.
func (p *QueuePlan) SharedQueues() []string {
	var s []string
	for ref := range p.Shared {
		s = append(s, ref.String())
	}
	sort.Strings(s)
	return s
}

// queuesOr1 reads an interface's queue count the way the runner does: unset
// means one. Without this a message would say "queues 0", which is not a
// value anyone configured.
func queuesOr1(q int) int {
	if q < 1 {
		return 1
	}
	return q
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// hasDriver reports whether any non-virtual interface uses the driver.
func hasDriver(c *Config, driver string) bool {
	for name, ifc := range c.Interfaces {
		if !isVirtualIf(name, ifc) && ifc.Driver == driver {
			return true
		}
	}
	return false
}
