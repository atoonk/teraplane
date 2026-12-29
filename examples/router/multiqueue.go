package main

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// runMultiQueue is the Stage C scaling architecture:
//
//	RX queue i -> XSK socket i -> OS-thread-pinned worker i -> private Dataplane i
//
// Shared-nothing: each worker owns its buffer pool, FIB copy, graph, and
// counters; nothing in the hot path is shared or locked. Statistics are
// read once, after the workers stop.
func runMultiQueue(cfg multiQueueConfig) {
	ports, closeFleet, err := afxdp.OpenMulti(cfg.iface, cfg.queues, afxdp.Config{
		ZeroCopy:        cfg.zeroCopy,
		TxReuseRxFrames: cfg.umemPool, // in-place TX needs completion routing by region
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer closeFleet()
	if zc, err := ports[0].ZeroCopy(); err == nil {
		fmt.Printf("  %s: %d queues, zero-copy=%v\n", cfg.iface, cfg.queues, zc)
	}

	// one private forwarder per queue, identically configured. NB: dynamic
	// ARP converges reliably only on queue 0 (RSS hashes non-IP frames
	// there), so multi-queue runs should install static -neigh entries;
	// see docs/DESIGN-ARP.md.
	ifi, err := net.InterfaceByName(cfg.iface)
	if err != nil || len(ifi.HardwareAddr) != 6 {
		fmt.Fprintf(os.Stderr, "no MAC for %s: %v\n", cfg.iface, err)
		os.Exit(1)
	}
	var mac [6]byte
	copy(mac[:], ifi.HardwareAddr)

	dps := make([]*dataplane.Dataplane, cfg.queues)
	for i := range dps {
		var pool *dataplane.BufferPool
		if cfg.umemPool {
			pool = ports[i].UmemPool() // zero-copy RX: the UMEM is the pool
		}
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1, Pool: pool})
		dp.SetPortMAC(0, mac)
		ifID := uint16(0)
		if cfg.vlan != 0 {
			ifID = dp.AddInterface(0, wire.VLAN(cfg.vlan)) // 802.1Q subinterface
		}
		for _, a := range cfg.addrs {
			if a.v6 {
				dp.SetInterfaceAddr6(ifID, a.ip6)
				dp.AddConnected6(mask6CLI(a.ip6, a.plen), a.plen, ifID)
			} else {
				dp.SetInterfaceAddr(ifID, a.ip)
				dp.AddConnectedV4(a.ip&plenMaskCLI(a.plen), a.plen, ifID)
			}
		}
		for _, ne := range cfg.neighs {
			if ne.v6 {
				dp.AddNeighbor6Static(ifID, ne.ip6, ne.mac)
			} else {
				dp.AddNeighborStatic(ifID, ne.ip, ne.mac)
			}
		}
		for _, rt := range cfg.routes {
			if rt.v6 {
				dp.AddRoute6(rt.prefix6, rt.plen, rt.nexthop6, ifID)
			} else {
				dp.AddRouteV4(rt.prefix, rt.plen, rt.nexthop, ifID)
			}
		}
		ports[i].Port = 0 // single physical port; OutputIf 0 everywhere
		dp.Sink = ports[i]
		dps[i] = dp
	}
	dps[0].SendGratuitousArp(0) // announce once, via queue 0's worker

	stop := make(chan struct{})
	done := make(chan int, cfg.queues)
	start := time.Now()
	for i := 0; i < cfg.queues; i++ {
		go func(i int) {
			// pin the worker's OS thread: workers on distinct physical
			// cores, leaving the IRQ cores (set by the harness) alone
			runtime.LockOSThread()
			if len(cfg.workerCores) > i {
				var set unix.CPUSet
				set.Set(cfg.workerCores[i])
				unix.SchedSetaffinity(0, &set)
			}
			dp, port := dps[i], ports[i]
			run := dp.RunVector
			if cfg.scalar {
				run = dp.RunScalar
			}
			iter := 0
			lastSweep := time.Now()
			for {
				select {
				case <-stop:
					done <- i
					return
				default:
				}
				run(port, cfg.frameSize, 16*cfg.frameSize)
				if iter++; iter&0x3ff == 0 {
					now := time.Now()
					dp.NeighborTick(now) // coarse neighbor aging
					dp.NeighborTick6(now)
					if now.Sub(lastSweep) >= time.Minute {
						dp.BridgeTick() // MAC aging
						lastSweep = now
					}
				}
			}
		}(i)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	var tick <-chan time.Time
	if cfg.statsEvery > 0 {
		t := time.NewTicker(cfg.statsEvery)
		defer t.Stop()
		tick = t.C
	}
	var deadline <-chan time.Time
	if cfg.duration > 0 {
		deadline = time.After(cfg.duration)
	}
	var lastTx uint64
	lastT := start
wait:
	for {
		select {
		case <-deadline:
			break wait
		case <-sig:
			break wait
		case now := <-tick:
			// racy reads of per-worker counters — fine for progress display
			var tx uint64
			for _, dp := range dps {
				tx += dp.TxPackets
			}
			fmt.Printf("  ... %.3f Mpps\n", float64(tx-lastTx)/now.Sub(lastT).Seconds()/1e6)
			lastTx, lastT = tx, now
		}
	}
	close(stop)
	for i := 0; i < cfg.queues; i++ {
		<-done
	}
	elapsed := time.Since(start)

	// aggregate after the workers have stopped — no hot-path sharing
	var rx, tx, rxB, txB, drops uint64
	fmt.Printf("\nio afxdp multi-queue: %d workers, %s elapsed\n", cfg.queues, elapsed.Round(time.Millisecond))
	for i, dp := range dps {
		p := ports[i]
		var d uint64
		for _, c := range dp.Drops {
			d += c
		}
		st, _ := p.Stats() // library-counted syscalls (poll/sendto), not our estimate
		fmt.Printf("  q%d: rx %d, fwd %d, drop %d; kicks %d (%.1f pkts/kick, %d suppressed), polls %d (%.1f pkts/poll), tx-dropped %d\n",
			i, dp.RxPackets, dp.TxPackets, d,
			st.Kicks, safeDiv(p.TxPackets, st.Kicks), st.KicksSuppressed,
			st.Polls, st.PacketsPerPoll(), p.TxDropped)
		rx += dp.RxPackets
		tx += dp.TxPackets
		rxB += p.RxBytes
		txB += p.TxBytes
		drops += d
	}
	fmt.Printf("TOTAL rx %d pkts (%d bytes), forwarded %d pkts (%d bytes), drops %d, %.3f Mpps avg\n",
		rx, rxB, tx, txB, drops, float64(tx)/elapsed.Seconds()/1e6)
}

func safeDiv(a, b uint64) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}

type multiQueueConfig struct {
	iface       string
	queues      int
	zeroCopy    bool
	vlan        uint16 // 802.1Q subinterface id (0 = untagged)
	addrs       []ifAddr
	routes      []routeEntry
	neighs      []neighEntry
	umemPool    bool
	scalar      bool
	frameSize   int
	duration    time.Duration
	statsEvery  time.Duration
	workerCores []int
}
