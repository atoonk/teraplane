package runner

// The multi-interface topology: N interfaces of any driver mix, W workers,
// where worker k alone sweeps receive queue k of every interface that has
// one (a narrow interface with shared transmit queues, such as a memif, is
// dealt round-robin instead) and transmits on transmit queue k of every
// interface. Which queues a
// worker owns is config.PlanQueues' decision -- the same function validation
// runs -- and nothing here re-derives placement: a config that reaches this
// code has already been found buildable.
//
// The placement pairs rxq k with txq k on one thread, which needs no lock, and
// takes txq = thread mod n_tx_queues under a lock when there are fewer, over
// interfaces that need not agree on a driver or a queue count. A driver that
// opens its transmit queues independently of its receive queues (mlx5,
// AF_PACKET) gives every worker its own: a 4-queue port beside a 16-queue one
// opens 16 transmit queues. One whose socket is one queue both ways (AF_XDP,
// vhost-user) cannot, and its queues are then shared -- the planner says which,
// and each is wrapped once in a sharedMember so that every worker writing there
// takes the same lock.
//
// It replaces two earlier assemblies: the AF_XDP-only multi-interface
// multi-queue path and the single-worker AF_XDP + vhost-user mixed port.
// Both were this topology with a driver restriction.

import (
	"fmt"
	"log/slog"
	"slices"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/pktio"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// startMultiIface opens every interface's queues and builds one worker per
// plan entry. defaulted names the interfaces whose queue count Start filled
// in from the NIC rather than the operator; newDP is Start's dataplane
// constructor (outputs, pool).
func (r *Runner) startMultiIface(cfg *config.Config, plan *config.QueuePlan,
	defaulted map[string]int, newDP func(int, *dataplane.BufferPool) *dataplane.Dataplane) error {

	// Preflight BEFORE any socket exists, for every AF_XDP interface whose
	// width the operator wrote: it must already be that wide. Nothing
	// configured is narrowed, because narrowing one interface to match a
	// worker count derived from another is how a NIC silently loses three
	// quarters of its RSS; and a veth created without `numrxqueues` fails
	// here rather than after the fleet open turns into a confusing "bound 1
	// queues, want 4". A count Start took from the NIC itself is different:
	// it is the NIC's width already, or the NIC's width capped, and capping
	// means binding the first N queues and steering the rest to them -- the
	// reconcile the single-interface path has always done.
	for _, ip := range plan.Ifaces {
		if ip.Driver == "afxdp" && defaulted[ip.Name] == 0 {
			if err := afxdp.PreflightQueues(ip.Name, ip.RxQueues); err != nil {
				return err
			}
		}
	}

	// ports[i][q] is interface i's queue q: a receive+transmit pair for
	// q < RxQueues, transmit-only above that. Interface order is plan.Ifaces,
	// which is sorted -- the same order r.Ports numbers the dataplane ports
	// in and each member stamps on its receive metadata.
	ports := make([][]queueMember, len(plan.Ifaces))
	r.portGSO = make([]uint8, len(plan.Ifaces))
	// Open order is not port order: a dpdk PCI device has to be the first
	// dpdk device this process opens (dpdkOpenOrder), so those come first.
	names := make([]string, len(plan.Ifaces))
	for i, ip := range plan.Ifaces {
		names[i] = ip.Name
	}
	sharing := 0
	if ownQueues(plan) {
		sharing = len(plan.Workers)
	}
	if err := r.shareDpdkMemory(cfg, sharing); err != nil {
		return err
	}
	for _, i := range dpdkOpenOrder(cfg, names) {
		ip := plan.Ifaces[i]
		ms, gso, err := r.openPlanIface(cfg, ip, uint16(i))
		if err != nil {
			return err
		}
		ports[i] = ms
		r.portGSO[i] = gso
	}
	r.awaitDpdkLinks()
	if inplaceEnabled() {
		// A worker's Dataplane has ONE buffer pool, and with several
		// interfaces it would face several UMEMs; a pool bound to one socket
		// must not feed another socket's rings.
		slog.Info("afxdp in-place mode is not used across several interfaces: a worker has one "+
			"buffer pool but one UMEM per interface", "interfaces", plan.Names())
	}
	index := map[string]int{}
	for i, ip := range plan.Ifaces {
		index[ip.Name] = i
	}
	resolve := func(ref config.QueueRef) (queueMember, error) {
		i, ok := index[ref.Iface]
		if !ok {
			return nil, fmt.Errorf("queue plan names %s, which is not one of the opened interfaces %v",
				ref, plan.Names())
		}
		if ref.Queue < 0 || ref.Queue >= len(ports[i]) {
			return nil, fmt.Errorf("queue plan names %s, outside the %d queues opened", ref, len(ports[i]))
		}
		return ports[i][ref.Queue], nil
	}
	// One lock per shared queue, built once and handed to every worker that
	// transmits there. The owner's receive side keeps the bare member.
	shared := map[config.QueueRef]sharedMember{}
	for ref := range plan.Shared {
		m, err := resolve(ref)
		if err != nil {
			return err
		}
		// A backend whose receive path reaps transmit completions has to be
		// told, or the owner's sweep races the other workers' locked writes.
		if a, ok := m.(afxdpMember); ok {
			if err := a.ShareTX(); err != nil {
				return err
			}
		}
		shared[ref] = sharedMember{queueMember: m, mu: new(queueLock)}
	}
	if len(shared) > 0 {
		slog.Info("multi-interface topology: transmit queues shared between workers, writes serialized",
			"queues", plan.SharedQueues())
	}

	// How many workers carry the tunnel duties: the ingress drain and, with
	// them, the outer-transport TX shards. This was computed only for the
	// single-interface multi-queue shape, so every router with a LAN port and
	// a WAN port -- the ordinary site-to-site shape this feature is for --
	// kept the ONE shard the field defaults to: all encrypted output funnelled
	// through worker 0's queue and out a single NIC transmit queue, while
	// ingress and decryption ran N-way parallel. Measured on the EC2 pair with
	// four tunnels: 100% of the outer transmits left on queue 0, and a third
	// of a 1 Mpps offered load never reached the wire.
	if len(tunnelTermIfNames(cfg)) > 0 && len(plan.Workers) > 1 {
		want := tunnelShardsEnv() // 0 = auto: one shard per worker
		if want == 0 {
			want = len(plan.Workers)
		}
		r.tunnelShardN = clampShards(minInt(want, len(plan.Workers)))
	}
	for k, wp := range plan.Workers {
		tx := make([]queueMember, len(plan.Ifaces))
		for _, ref := range wp.TX {
			m, err := resolve(ref)
			if err != nil {
				return err
			}
			if sm, ok := shared[ref]; ok {
				m = sm
			}
			tx[index[ref.Iface]] = m
		}
		for i, m := range tx {
			if m == nil {
				return fmt.Errorf("worker %d cannot transmit on %s: the queue plan gave it no queue there",
					k, plan.Ifaces[i].Name)
			}
		}
		// RX is built from the plan, not from tx: a worker that owns fewer
		// receive queues than it can transmit on gets the narrower sweep.
		rx := make([]queueMember, 0, len(wp.RX))
		for _, ref := range wp.RX {
			m, err := resolve(ref)
			if err != nil {
				return err
			}
			rx = append(rx, m)
		}
		mp := newWorkerPort(tx, rx)

		dp := newDP(len(plan.Ifaces), r.workerPool(k))
		if err := r.program(dp, cfg); err != nil {
			return err
		}
		dp.Sink = r.wrapSink(cfg, mp)
		// Distinct worker ids: sinks shared across workers pick per-worker
		// scratch by this index, so leaving them all at 0 puts every worker
		// back on one buffer.
		dp.SetWorkerID(k)
		r.attachDPI(dp) // after SetWorkerID: each worker owns its own classifier
		w := newWorker(k, dp, r.wrapSource(cfg, mp, k), wp.Core)
		w.queues = queueNames(wp)
		r.Workers = append(r.Workers, w)
	}
	slog.Info("multi-interface topology", "interfaces", describePlan(plan),
		"workers", len(plan.Workers))
	return nil
}

// ownQueues reports whether each worker has the queues with its own number, and nobody else has them.
func ownQueues(plan *config.QueuePlan) bool {
	for k, w := range plan.Workers {
		for _, ref := range append(slices.Clone(w.RX), w.TX...) {
			if ref.Queue != k {
				return false
			}
		}
	}
	return len(plan.Shared) == 0
}

// openPlanIface opens one interface as the plan describes it and returns its
// queues as worker members, indexed by queue, plus whether its egress can
// carry a buffer chain (GSO passthrough).
// The mask it returns is the dataplane.GSOCap* set of super-frame types the
// interface's transmitter carries intact.
func (r *Runner) openPlanIface(cfg *config.Config, ip config.IfacePlan, port uint16) ([]queueMember, uint8, error) {
	var ports []ioPort
	var err error
	switch ip.Driver {
	case "afxdp", "vhostuser":
		// One socket (or queue pair) is one queue in both directions; the
		// planner never asks these for more transmit queues than receive.
		if ip.TxQueues != ip.RxQueues {
			return nil, 0, fmt.Errorf("interface %s (%s): the queue plan asks for %d receive and %d "+
				"transmit queues, which this driver cannot separate", ip.Name, ip.Driver, ip.RxQueues, ip.TxQueues)
		}
		// In-place mode is asked for as false here, not filtered afterwards:
		// see startMultiIface.
		ports, err = r.openMultiQueue(cfg, ip.Name, ip.RxQueues, port, false)
	case "mlx5":
		ports, err = r.openMlx5Queues(cfg, ip.Name, ip.RxQueues, ip.TxQueues, port)
	case "dpdk":
		ports, err = r.openDpdkQueues(cfg, ip.Name, ip.RxQueues, ip.TxQueues, port)
	case "afpacket":
		ports, err = r.openPktioAFPQueues(cfg, ip.Name, ip.RxQueues, ip.TxQueues, port)
	case "memif":
		if ip.TxQueues != ip.RxQueues {
			return nil, 0, fmt.Errorf("interface %s (memif): the queue plan asks for %d receive and %d "+
				"transmit queues; a memif queue is one ring pair", ip.Name, ip.RxQueues, ip.TxQueues)
		}
		var mp *memif.Port
		if mp, err = r.openMemif(cfg, ip.Name); err == nil {
			mp.SetPort(port) // stamped on received frames' InputIf
			if ip.RxQueues == 1 {
				ports = []ioPort{mp}
			} else {
				for q := 0; q < ip.RxQueues; q++ {
					ports = append(ports, mp.Queue(q))
				}
			}
		}
	default:
		return nil, 0, fmt.Errorf("interface %s: driver %s cannot take part in a multi-interface "+
			"topology", ip.Name, ip.Driver)
	}
	if err != nil {
		return nil, 0, err
	}
	ms := make([]queueMember, len(ports))
	var gso uint8
	for q, p := range ports {
		switch p := p.(type) {
		case *afxdp.Port:
			// An XSK socket sends one UMEM frame per packet and cannot carry
			// a chain: super-frames are software-segmented before this egress.
			ms[q] = afxdpMember{p}
		case *pktio.Port:
			// Ask the port rather than assume: a device opened without
			// offload, or a backend without it (mlx5), answers false; a
			// netdev narrows it to the types it segments (afpacketGSOTypes).
			ms[q] = pktioMember{p}
			if q == 0 {
				gso = afpacketGSOTypes(ip.Name, p.GSOEnabled())
				warnUDPGSOReceive(ip.Name, p.GSOEnabled())
			}
		case *vhostuser.Port:
			// vhost egress is chain-aware and capability-gates per guest.
			ms[q] = vhostMember{p}
			gso = dataplane.GSOCapAll
		case *memif.Port:
			// memif v1 carries no chain on transmit (master.go writeIDs).
			ms[q] = memifMember{p}
		case *memif.Queue:
			ms[q] = memifMember{p}
		default:
			return nil, 0, fmt.Errorf("interface %s queue %d is a %T, which no worker knows how to drive",
				ip.Name, q, p)
		}
	}
	return ms, gso, nil
}

// queueNames renders a worker's RX ownership for `show workers`.
func queueNames(wp config.WorkerPlan) []string {
	out := make([]string, 0, len(wp.RX))
	for _, ref := range wp.RX {
		out = append(out, ref.String())
	}
	return out
}

// describePlan renders the interfaces for the startup log.
func describePlan(plan *config.QueuePlan) []string {
	out := make([]string, 0, len(plan.Ifaces))
	for _, ip := range plan.Ifaces {
		out = append(out, fmt.Sprintf("%s(%s rx %d tx %d)", ip.Name, ip.Driver, ip.RxQueues, ip.TxQueues))
	}
	return out
}
