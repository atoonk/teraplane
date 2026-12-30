//go:build linux && cgo && mlx5

package runner

// The mlx5 driver: ConnectX queues driven straight from userspace through
// packetio's Direct Verbs backend, with the kernel's netdev left in place.
//
// This is the third backend behind internal/pktio's neutral adapter, and it
// is the one the adapter was built for: nothing here touches the datapath.
// The adapter already branches on CAPABILITIES rather than on backend names,
// and mlx5 answers three of them differently from AF_PACKET --
// BlockingPoll=false (there is no descriptor to sleep on, so its worker polls
// all the time; workeridle.go), Offload=false (no GSO
// passthrough, so super-frames are segmented in software before egress), and
// GatherTx=false (the NIC reads frame memory by DMA long after the call
// returns, so a packet has to be copied into the registered region first).
// Each of those paths already exists and is exercised by the other backends.
//
// The build tag is why this file exists at all: the Direct Verbs backend is
// cgo against libibverbs/libmlx5, and the default build of this tree is
// pure Go. `make build MLX5=1` produces a binary that can open these
// devices; every other build refuses the driver with an error that says so
// (mlx5_absent.go).

import (
	"fmt"
	"log/slog"

	"github.com/atoonk/packetio"
	pktmlx5 "github.com/atoonk/packetio/mlx5"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/pktio"
)

func init() { compiledDrivers["mlx5"] = true }

// openMlx5Queues opens ONE device with rx receive queues and tx transmit
// queues and hands back tx ports: port q is queue pair q for q < rx and a
// transmit-only queue above that. Workers own one each, RSS spreads the
// traffic between the receive queues, and a worker with no receive queue on
// this interface still has its own transmit queue -- which is what lets an
// mlx5 port sit beside a wider one without any worker sharing a queue.
//
// The device is opened once and closed once, by the runner, after every
// worker that drives one of its queues has stopped -- which is why the ports
// are built with NewPortOnQueue and close nothing themselves.
func (r *Runner) openMlx5Queues(cfg *config.Config, name string, rx, tx int, port uint16) ([]ioPort, error) {
	dev, err := r.openMlx5Device(cfg, name, rx, tx)
	if err != nil {
		return nil, err
	}
	if n := dev.NumRxQueues(); n < rx {
		dev.Close()
		return nil, fmt.Errorf("mlx5 %s: asked for %d receive queues and the device made %d",
			name, rx, n)
	}
	if n := dev.NumTxQueues(); n < tx {
		dev.Close()
		return nil, fmt.Errorf("mlx5 %s: asked for %d transmit queues and the device made %d",
			name, tx, n)
	}
	r.closeAll = append(r.closeAll, dev.Close)
	out := make([]ioPort, tx)
	ports := make([]*pktio.Port, tx)
	for q := 0; q < tx; q++ {
		p := pktio.NewPortOnQueue(name, dev, q)
		p.Port = port
		ports[q] = p
		out[q] = p
		// Without this the fastest datapath in the tree reports no transmit
		// drops and no oversize at all: those readers work off r.pktioPorts.
		r.trackPktioPort(port, p)
	}
	if err := r.checkPortFrame(cfg, name, "mlx5", ports[0].MaxFrame()); err != nil {
		return nil, err
	}
	r.logPktioStatsAtClose(ports)
	caps := dev.Capabilities()
	slog.Info("mlx5 via packetio (multi-queue)", "interface", name, "rx_queues", rx, "tx_queues", tx,
		"backend", caps.Backend, "max_frame", ports[0].MaxFrame(),
		"offload", ports[0].GSOEnabled(), "rss", caps.RSS,
		// False means every worker spins instead of sleeping: expected here,
		// and the reason this many cores read as busy with no traffic.
		"parks_on_fd", caps.BlockingPoll,
		// Promiscuous steering takes this port's receive path away from the
		// kernel entirely. Said at startup because it is not recoverable
		// remotely if it is pointed at the wrong NIC.
		"steering", "promiscuous (the kernel gets nothing on this port)")
	return out, nil
}

// openMlx5Device opens the NIC. Steering and the tag-aware header length are
// derived from the config rather than configured, exactly as the AF_XDP path
// derives them.
func (r *Runner) openMlx5Device(cfg *config.Config, name string, rx, tx int) (*pktmlx5.Device, error) {
	// The kernel still owns the port's MTU on a bifurcated NIC: what the
	// card accepts off the wire follows the netdev, steering rule or not.
	if err := r.ensureNetdevMTU(name, portMaxMTU(cfg, name)); err != nil {
		return nil, fmt.Errorf("mlx5 %w", err)
	}
	// Promiscuous: every frame the port sees, with the graph deciding what is
	// for it. Steering by destination MAC would be tighter, but a MAC match
	// cannot express the solicited-node multicast RANGE that IPv6 neighbour
	// discovery needs, so it silently breaks ND.
	//
	// Understand what this costs, because it is NOT what AF_PACKET does. An
	// AF_PACKET socket is a tap: the kernel still gets every packet, so the
	// netdev's own address, its routes and an SSH session on it keep working.
	// A Direct Verbs flow rule is a STEAL -- what it matches is redirected to
	// userspace and the kernel never sees it -- and a promiscuous rule matches
	// everything. Point this driver at a NIC that also carries management and
	// the box goes unreachable until the daemon stops (the rule is torn down
	// on Close). That is the price of a datapath the kernel cannot slow down,
	// and it is why the interface this opens is logged.
	opts := []pktmlx5.Option{
		pktmlx5.WithRxQueues(rx),
		pktmlx5.WithTxQueues(tx),
		pktmlx5.WithSteering(packetio.SteeringFilter{Promiscuous: true}),
		// One frame per packet, never a chain: the frame follows the pool
		// tier so the port carries whatever the pool can. Capabilities
		// report the frame less the receive headroom; checked at open.
		pktmlx5.WithFrameSize(tierFrameSize(r.poolBufSize)),
	}
	if portCarriesVLANs(cfg, name) {
		// A tagged frame puts the L3 header four bytes further in, and the
		// device inlines a fixed number of header bytes into the work queue
		// entry. Telling it the true header length keeps the inline copy from
		// cutting a tagged packet mid-header.
		opts = append(opts, pktmlx5.WithEthernetHeaderLen(18))
	}
	if config.AnyCores(cfg) {
		// Worker.run puts the workers there. packetio would move them to CPUs of its
		// own choice as soon as they use a queue, also one of an interface that has no
		// list itself.
		opts = append(opts, pktmlx5.WithoutAffinity())
	}
	dev, err := pktmlx5.Open(name, opts...)
	if err != nil {
		return nil, fmt.Errorf("mlx5 %s: %w", name, err)
	}
	return dev, nil
}

// openMultiMlx5 opens one ConnectX device per interface and bundles them into
// the adapter's MultiPort.
func (r *Runner) openMultiMlx5(cfg *config.Config, ifNames []string) (ioPort, error) {
	// One queue pair per interface, and only queue 0 is driven: pktio.NewPort
	// binds queue 0. Start reaches this only when every interface says
	// `queues 1`; any wider shape is the planner's and goes through
	// openMlx5Queues, where every queue has a worker.
	ports := make([]*pktio.Port, len(ifNames))
	const queues = 1
	for i, n := range ifNames {
		dev, err := r.openMlx5Device(cfg, n, queues, queues)
		if err != nil {
			for _, q := range ports[:i] {
				q.Close()
			}
			return nil, err
		}
		p := pktio.NewPort(n, dev)
		ports[i] = p
		r.trackPktioPort(uint16(i), p) // TxDrops/RxOversize/KernelRxDrops
		r.closeAll = append(r.closeAll, p.Close)
		if err := r.checkPortFrame(cfg, n, "mlx5", p.MaxFrame()); err != nil {
			for _, q := range ports[:i+1] {
				q.Close()
			}
			return nil, err
		}
	}
	r.logPktioStatsAtClose(ports)
	mp := pktio.NewMultiPort(ports...)
	// No GSO passthrough on this backend: a super-frame is segmented in
	// software before it reaches the wire. Stated rather than left to a nil
	// slice, so the guarantee survives a refactor.
	r.portGSO = make([]uint8, len(ports))
	slog.Info("mlx5 via packetio", "interfaces", ifNames,
		"backend", ports[0].Backend(), "queues", queues,
		"max_frame", ports[0].MaxFrame(), "offload", ports[0].GSOEnabled(),
		// False here means the worker spins instead of sleeping: expected on
		// this backend, and the reason a core reads as busy at idle.
		"parks_on_fd", mp.Blocking())
	return mp, nil
}
