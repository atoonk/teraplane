// Command tsswarm runs many real tailnet nodes in one process and drives load
// through them, so a subnet router can be measured against a client fleet
// without a machine (or a tailnet account) per client.
//
// Every node is a userspace tsnet server: a real WireGuard peer with its own
// keys, doing a real handshake against whatever control plane it is pointed at.
// Nothing here needs root, a TUN device, or the internet, because the intended
// control plane is the lab one (test/tailscale/localcontrol), which hands out
// addresses and routes over plain HTTP and needs no credentials.
//
// It exists because the interesting question about a Teraplane gateway is not
// how fast one flow goes, it is whether N clients each keep their rate or split
// a fixed pool. Answering that needs N real peers, and twenty machines is a
// silly way to get them.
//
// Two halves, usually one of each:
//
//	tsswarm serve -listen :9001
//	    Behind the router. Accepts TCP and discards, counting bytes. Not
//	    iperf3 on purpose: this campaign has twice been misled by iperf3's
//	    congestion control and socket buffers, and a sink that only counts
//	    has nothing to be misled by.
//
//	tsswarm load -control http://10.0.0.1:9911 -n 20 -target 10.77.0.10:9001
//	    The fleet. Brings up N nodes, streams through the tunnel from each,
//	    and reports per-node and aggregate throughput.
//
// The per-node numbers are the point. An aggregate alone cannot tell "every
// client got its share" from "one client got everything".
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"net/netip"

	"github.com/atoonk/teraplane/internal/tsconn"
	"github.com/atoonk/teraplane/internal/tungen"
	"github.com/atoonk/teraplane/internal/xdpudp"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"

	wgdevice "github.com/tailscale/wireguard-go/device"
	"tailscale.com/types/logger"
	"tailscale.com/types/views"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	// Tailscale normally marks its own sockets and routes them through a
	// dedicated table, so a node cannot accidentally send its tunnel traffic
	// back down its own tunnel. Against a lab control plane on a directly
	// reachable LAN that protection is exactly what breaks us: the marked
	// socket does not take the LAN route, so the node registers and then never
	// receives its netmap. It fails only on a machine with more than one route
	// to the control plane, which is why it worked on the same host and hung
	// across the lab. The e2e harness and localcontrol both do this too.
	netns.SetEnabled(false)

	// Optional pprof endpoint for profiling a generator/sink under load
	// (TSSWARM_DEBUG_ADDR=:6060). Off unless set; costs nothing otherwise.
	if addr := os.Getenv("TSSWARM_DEBUG_ADDR"); addr != "" {
		go func() {
			log.Printf("pprof on %s: %v", addr, http.ListenAndServe(addr, nil))
		}()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(ctx, os.Args[2:])
	case "load":
		err = load(ctx, os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tsswarm:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `tsswarm: many tailnet clients in one process

  tsswarm serve -listen :9001
      Byte sink to run behind the subnet router.

  tsswarm load -control URL -n N -target HOST:PORT [-duration 30s]
      Bring up N tailnet nodes and stream through the tunnel from each.

Run "tsswarm <command> -h" for the flags of either.
`)
}

// serve is the far end: accept, read, discard, count. With -push it becomes
// the sender instead, so the same pair of processes measures the reverse
// direction: through a gateway, download is the direction where the GATEWAY
// encrypts, and it exercises a completely different half of the datapath than
// upload does.
func serve(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tsswarm serve", flag.ContinueOnError)
	listen := fs.String("listen", ":9001", "address to accept TCP on")
	push := fs.Bool("push", false, "send to every client instead of receiving (pair with load -download)")
	pushPPS := fs.Float64("push-pps", 0, "push: datagrams per second PER CLIENT (0 = unpaced, as fast as the box can). Unpaced pushing makes offered load a property of whatever else the box is doing, so two arms of an A/B are never handed the same input; it also floods a tunnel during session setup, which is when handshakes are most fragile. Set this for any measurement you intend to compare")
	size := fs.Int("size", 1200, "push: UDP datagram payload bytes")
	spread := fs.Int("spread", 1, "also listen on the next K-1 ports (pair with load -port-spread)")
	readers := fs.Int("readers", 4, "UDP reader sockets per port (SO_REUSEPORT); 1 is the old single-socket sink")
	rcvbuf := fs.Int("rcvbuf", 64<<20, "SO_RCVBUF per UDP socket in bytes (needs net.core.rmem_max at least this high)")
	afxdpIface := fs.String("afxdp", "", "count arriving datagrams via AF_XDP on this PARENT NIC (e.g. eno2) instead of the kernel UDP stack; empty = kernel path (default). Uncaps the ~1.6-1.7M pps kernel sink; needs root, ONE per box")
	afxdpQueues := fs.Int("afxdp-queues", 0, "afxdp: NIC RX queues to bind (0 = all)")
	afxdpZC := fs.Bool("afxdp-zc", false, "afxdp: require native zero-copy (fail otherwise)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *readers < 1 {
		*readers = 1
	}
	if *afxdpIface != "" && *push {
		return fmt.Errorf("serve -afxdp is receive-only and cannot be combined with -push")
	}

	addrs, err := spreadPorts([]string{*listen}, *spread)
	if err != nil {
		return err
	}

	var conns, bytes, pkts atomic.Int64
	var lns []net.Listener
	var ucs []net.PacketConn
	for _, a := range addrs {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			return err
		}
		defer ln.Close()
		lns = append(lns, ln)
		// The UDP side of the same port, for the pps-focused mode. Datagrams
		// are counted individually because that is the whole point: a byte
		// counter cannot tell 100k small packets from 8k big ones, and the
		// small ones are where forwarding limits live.
		// One socket per reader, all on the same port via SO_REUSEPORT, so the
		// kernel hashes arriving datagrams across them and each has its own
		// receive queue drained by its own goroutine.
		//
		// The single-socket sink was measured dropping 5.98M datagrams in one
		// 25s run (RcvbufErrors on the sink box) while the router under test
		// was delivering them fine: at that point the benchmark is reporting
		// the sink's ceiling, not the router's. This is the same shape as the
		// bug it was measuring -- one queue, one reader, one datagram per
		// syscall -- so it gets the same fix.
		for range *readers {
			uc, err := listenUDPReuse(ctx, a, *rcvbuf)
			if err != nil {
				return err
			}
			defer uc.Close()
			ucs = append(ucs, uc)
		}
	}

	for _, uc := range ucs {
		go func(uc net.PacketConn) {
			buf := make([]byte, 65536)
			// In push mode a client's first datagram is its hello; blast
			// datagrams back at that address until the run ends. Otherwise just
			// count what arrives.
			pushing := make(map[string]bool)
			for {
				n, from, err := uc.ReadFrom(buf)
				if err != nil {
					return
				}
				if !*push {
					bytes.Add(int64(n))
					pkts.Add(1)
					continue
				}
				if pushing[from.String()] {
					continue
				}
				pushing[from.String()] = true
				go func(to net.Addr) {
					out := make([]byte, *size)
					// Per-client pacer: the rate is per destination, so N
					// clients offer N x push-pps in aggregate, which is the
					// number an A/B wants to hold constant across arms.
					pace := &pacer{perSec: *pushPPS}
					for ctx.Err() == nil {
						pace.reserve(1)
						n, err := uc.WriteTo(out, to)
						if err != nil {
							return
						}
						bytes.Add(int64(n))
						pkts.Add(1)
					}
				}(from)
			}
		}(uc)
	}

	// AF_XDP receive mode: steal the sink's UDP ports to userspace and count
	// there, uncapping the kernel UDP stack (~1.6-1.7M pps). The forwarded inner
	// traffic is plain UDP (the router already decrypted it), so this is pure
	// counting, no WireGuard. The kernel TCP+UDP listeners above STAY: TCP mode
	// still works, and the idle kernel UDP sockets keep the rig's
	// `ss -lun | grep 9001` check green (XDP steals inbound before the kernel).
	if *afxdpIface != "" {
		ports := make([]uint16, 0, len(addrs))
		for _, a := range addrs {
			_, ps, err := net.SplitHostPort(a)
			if err != nil {
				return err
			}
			p, err := strconv.Atoi(ps)
			if err != nil {
				return err
			}
			ports = append(ports, uint16(p))
		}
		plane, err := xdpudp.Open(xdpudp.Config{
			Iface: *afxdpIface, Ports: ports, Queues: *afxdpQueues,
			ZeroCopy: *afxdpZC, ReceiveHeavy: true,
			Logf: func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
		})
		if err != nil {
			return err
		}
		for _, p := range ports {
			plane.ClaimUDPPort(p, func(payload []byte, _ uint32, _ uint16, _ uint32, _ int) {
				bytes.Add(int64(len(payload))) // payload bytes == kernel ReadFrom n
				pkts.Add(1)
			})
		}
		defer plane.Close()
		go func() {
			<-ctx.Done()
			plane.Close()
		}()
		fmt.Fprintf(os.Stderr, "tsswarm serve: AF_XDP receive on %s, %d ports stolen\n", *afxdpIface, len(ports))
	}

	fmt.Fprintf(os.Stderr, "tsswarm serve: listening on %s x%d ports (tcp+udp), %d udp readers/port, rcvbuf %d MB\n",
		*listen, len(addrs), *readers, *rcvbuf>>20)
	go func() {
		<-ctx.Done()
		for _, ln := range lns {
			ln.Close()
		}
		for _, uc := range ucs {
			uc.Close()
		}
	}()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		var last, lastP int64
		for range t.C {
			b, p := bytes.Load(), pkts.Load()
			fmt.Fprintf(os.Stderr, "  %d conns  %.3f Gbit/s  %.0f kpps\n",
				conns.Load(), float64(b-last)*8/1e9, float64(p-lastP)/1e3)
			last, lastP = b, p
		}
	}()

	acceptLoop := func(ln net.Listener) error {
		for {
			c, err := ln.Accept()
			if err != nil {
				return err
			}
			conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				defer conns.Add(-1)
				buf := make([]byte, 128<<10)
				for {
					var n int
					var err error
					if *push {
						n, err = c.Write(buf)
					} else {
						n, err = c.Read(buf)
					}
					bytes.Add(int64(n))
					if err != nil {
						return
					}
				}
			}(c)
		}
	}
	for _, ln := range lns[1:] {
		go func(ln net.Listener) { _ = acceptLoop(ln) }(ln)
	}
	err = acceptLoop(lns[0])
	if ctx.Err() != nil {
		fmt.Fprintf(os.Stderr, "tsswarm serve: %d bytes, %d datagrams total\n",
			bytes.Load(), pkts.Load())
		return nil
	}
	return err
}

// plainCfg is the no-WireGuard baseline arm: plain UDP straight at the sink over
// AF_XDP, no tsnet involved.
type plainCfg struct {
	iface, srcIP, nextHop, nextHopMAC, target, pps string
	vlan                                           uint16
	size, flows, workers, queues                   int
	zc                                             bool
	dur                                            time.Duration
}

// plainBlast measures what the SAME router does with the SAME sink and packet
// size when WireGuard is not in the path. It is the denominator of the
// "WireGuard tax": tunnel pps / plain pps on identical config.
//
// Frames are addressed to the router's dataplane MAC (-next-hop) but carry the
// sink's IP as destination, so the router forwards them through the normal
// ip4-input -> lookup -> rewrite -> tx path, spread across its RSS queues by the
// source-port fan-out (-plain-flows).
func plainBlast(ctx context.Context, cfg plainCfg) error {
	if cfg.iface == "" || cfg.srcIP == "" || cfg.nextHop == "" || cfg.target == "" {
		return fmt.Errorf("-plain requires -afxdp, -transport-ip, -next-hop and -target")
	}
	src, err := netip.ParseAddr(cfg.srcIP)
	if err != nil || !src.Is4() {
		return fmt.Errorf("-transport-ip %q: need an IPv4 address", cfg.srcIP)
	}
	hop, err := netip.ParseAddr(cfg.nextHop)
	if err != nil || !hop.Is4() {
		return fmt.Errorf("-next-hop %q: need an IPv4 address", cfg.nextHop)
	}
	dst, err := netip.ParseAddrPort(cfg.target)
	if err != nil || !dst.Addr().Is4() {
		return fmt.Errorf("-target %q: need an IPv4 host:port", cfg.target)
	}
	pps, err := parseRate(cfg.pps)
	if err != nil {
		return fmt.Errorf("-pps: %w", err)
	}
	if cfg.flows < 1 {
		cfg.flows = 1
	}
	if cfg.workers < 1 {
		cfg.workers = 1
	}

	var hopMAC [6]byte
	if cfg.nextHopMAC != "" {
		hw, err := net.ParseMAC(cfg.nextHopMAC)
		if err != nil || len(hw) != 6 {
			return fmt.Errorf("-next-hop-mac %q: %v", cfg.nextHopMAC, err)
		}
		copy(hopMAC[:], hw)
	}
	plane, err := xdpudp.Open(xdpudp.Config{
		Iface: cfg.iface, VLAN: cfg.vlan, SrcIP: src, NextHop: hop, NextHopMAC: hopMAC,
		TXOnly: true, Queues: cfg.queues, TxFrames: 3072, ZeroCopy: cfg.zc,
		Logf: func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	})
	if err != nil {
		return err
	}
	defer plane.Close()

	// Wait for the gateway MAC before starting. The nudge goes out through the
	// kernel, but the router owns eno2 via AF_XDP, so resolution can take a
	// moment; blasting first would just tally millions of TxNoMAC drops that look
	// exactly like packet loss.
	if !plane.WaitNextHop(hop, 15*time.Second) {
		return fmt.Errorf("could not resolve next hop %s (is the router up and on this VLAN? try: ping %s)", hop, hop)
	}
	fmt.Fprintf(os.Stderr, "tsswarm plain: %d workers x %d flows, %dB payload to %s via %s for %s (pace %s/worker)\n",
		cfg.workers, cfg.flows, cfg.size, dst, hop, cfg.dur, cfg.pps)

	payload := make([]byte, cfg.size)
	copy(payload, []byte("PLAIN"))
	runCtx, cancel := context.WithTimeout(ctx, cfg.dur)
	defer cancel()

	var wg sync.WaitGroup
	for w := 0; w < cfg.workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			// Each worker owns a disjoint slice of the source-port space so the
			// router's RSS spreads the load and no two workers share a flow.
			p := &pacer{perSec: pps}
			batch := make([][]byte, 32)
			for i := range batch {
				batch[i] = payload
			}
			port := uint16(20000 + w*cfg.flows)
			span := uint16(cfg.flows)
			i := uint16(0)
			for runCtx.Err() == nil {
				if pps > 0 {
					p.reserve(float64(len(batch)))
				}
				s := netip.AddrPortFrom(src, port+(i%span))
				i++
				if err := plane.QueueUDPBatch(s, dst, batch); err != nil {
					return
				}
			}
		}(w)
	}
	wg.Wait()

	secs := cfg.dur.Seconds()
	// Report what the plane actually put on the TX ring, NOT the batches we
	// handed it: a batch dropped for an unresolved next hop is not "sent".
	n := plane.TxPacketsQueued()
	fmt.Fprintln(os.Stderr, plane.StatsLine())
	fmt.Fprintf(os.Stderr, "aggregate %.3f Gbit/s plain  (%.0f kpps sent, %d datagrams)\n",
		float64(n)*float64(cfg.size+46)*8/secs/1e9, float64(n)/secs/1e3, n)
	return nil
}

// nodeResult is one client's share of the run.
type nodeResult struct {
	Name    string  `json:"name"`
	Addr    string  `json:"addr"`
	Bytes   int64   `json:"bytes"`
	Pkts    int64   `json:"pkts,omitempty"` // UDP mode: datagrams sent
	Seconds float64 `json:"seconds"`
	Gbps    float64 `json:"gbps"`
	Kpps    float64 `json:"kpps,omitempty"` // UDP mode: datagrams/sec sent
	Err     string  `json:"error,omitempty"`
}

func load(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tsswarm load", flag.ContinueOnError)
	control := fs.String("control", "", "control plane URL (bin/localcontrol prints one)")
	n := fs.Int("n", 4, "number of tailnet nodes to bring up")
	prefix := fs.String("prefix", "swarm", "hostname prefix; nodes are <prefix>-0, <prefix>-1, ...")
	target := fs.String("target", "", "host:port to stream to, behind the subnet router")
	dur := fs.Duration("duration", 30*time.Second, "how long to stream once every node is up")
	upConc := fs.Int("up-concurrency", 8, "nodes to bring up at once (handshakes are not free)")
	upTimeout := fs.Duration("up-timeout", 3*time.Minute, "deadline for a single node to come up")
	stateDir := fs.String("state", "", "state directory (default: a temp dir, nodes ephemeral)")
	idle := fs.Bool("idle", false, "bring the nodes up and hold them, sending nothing")
	verbose := fs.Bool("verbose", false, "log each node's tailscale internals (noisy; for diagnosing a fleet that will not come up)")
	udp := fs.Bool("udp", false, "blast UDP datagrams instead of streaming TCP: the packets-per-second test. Compare sent datagrams against the sink's received count for loss")
	size := fs.Int("size", 1200, "udp: datagram payload bytes")
	download := fs.Bool("download", false, "receive instead of send (pair with serve -push): the direction where the gateway encrypts")
	ppsS := fs.String("pps", "0", "PER-CLIENT send pace in packets/sec (k/m ok); 0 = blast as fast as the tunnel accepts")
	bpsS := fs.String("bps", "0", "PER-CLIENT send pace in bits/sec (k/m/g ok); 0 = unpaced")
	count := fs.Int64("count", 0, "stop each client after sending this many packets (0 = run for -duration)")
	targets := fs.String("targets", "", "comma-separated host:port list; each client round-robins across all of them (overrides -target)")
	portSpread := fs.Int("port-spread", 1, "also target the next K-1 ports of every target (one address, many ports; the sink needs a matching -spread)")
	asJSON := fs.Bool("json", false, "emit results as JSON")
	afxdpIface := fs.String("afxdp", "", "run every client's OUTER WireGuard/UDP over AF_XDP on this PARENT NIC (e.g. eno2) instead of kernel sockets; empty = kernel path (default). ONE tsswarm per box; needs root. Makes 'sent' honest under load")
	afxdpQueues := fs.Int("afxdp-queues", 0, "afxdp: NIC RX queues to bind (0 = all)")
	afxdpZC := fs.Bool("afxdp-zc", false, "afxdp: require native zero-copy (fail otherwise)")
	xdpVLAN := fs.Int("vlan", 0, "afxdp: 802.1Q VID to tag TX frames with (0 = untagged; the rig uses 2131)")
	transportIP := fs.String("transport-ip", "", "afxdp: this box's IPv4 on the VLAN, the source/endpoint address peers reach the clients on (required with -afxdp)")
	portBase := fs.Int("port-base", 41000, "afxdp: first outer UDP port; client i uses base+i (must stay below 65536 and be free)")
	inject := fs.Bool("inject", false, "originate load via a custom tun.Device that injects pre-crafted inner IP/UDP packets straight into wireguard-go, bypassing the gVisor netstack (the router's no-TUN design, applied to the generator). Faithful WireGuard load, no client netstack. Implies -udp semantics")
	plain := fs.Bool("plain", false, "NO WIREGUARD: blast plain UDP straight at -target over AF_XDP (no tsnet, no clients, no control plane). The no-tunnel baseline arm for measuring the WireGuard tax on the same router/sink. Requires -afxdp, -transport-ip and -next-hop")
	nextHop := fs.String("next-hop", "", "plain: L3 gateway to address the frames to (the router's dataplane IP, e.g. 192.168.0.11); -target stays the real destination behind it")
	nextHopMAC := fs.String("next-hop-mac", "", "pin the router/gateway MAC (e.g. 3c:ec:ef:b4:c4:3e) instead of resolving it via kernel ARP + netlink. Applies to BOTH the plain arm and the -afxdp tunnel transport. Recommended on the rig: an unresolved MAC silently drops every outer batch (TxNoMAC) and the clients fall back to DERP, which looks exactly like the router losing packets")
	plainFlows := fs.Int("plain-flows", 64, "plain: distinct source ports (flow spread for the router's RSS/queues)")
	plainProcs := fs.Int("plain-workers", 8, "plain: blaster goroutines")
	requireDirect := fs.Duration("require-direct", 45*time.Second, "before loading, wait up to this long for EVERY client to have a DIRECT (non-DERP) path to the target, like `tailscale ping --until-direct`. A DERP-relayed fleet measures nothing about the router under test. 0 disables the gate")
	allowDERP := fs.Bool("allow-derp", false, "proceed even if some clients are still on DERP when -require-direct expires (default: abort, because the numbers would be meaningless)")
	rxShards := fs.Int("rx-shards", 1, "afxdp: tsconn receive shards per client (= wireguard-go receive goroutines; power of two, max 16). Control arm for receiver scaling")
	rxFast := fs.Bool("rx-fastpath", false, "afxdp: decrypt inbound WireGuard transport inline on the delivery worker and COUNT+DROP the plaintext (the router's RX fastpath with a counting sink). Replay, allowed-IPs and liveness stay real; wireguard-go's queues, sequential receiver and the netstack are bypassed. Makes the fleet a high-PPS sink that cannot contaminate router TX benchmarks; default off = stock receive path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// The plain arm has nothing to do with tailnets: no control plane, no clients,
	// no WireGuard. It is the no-tunnel baseline for the same router and sink, so
	// it short-circuits before any tsnet setup.
	if *plain {
		return plainBlast(ctx, plainCfg{
			iface: *afxdpIface, vlan: uint16(*xdpVLAN), srcIP: *transportIP,
			nextHop: *nextHop, nextHopMAC: *nextHopMAC, target: *target, size: *size,
			flows: *plainFlows, workers: *plainProcs, queues: *afxdpQueues,
			zc: *afxdpZC, pps: *ppsS, dur: *dur,
		})
	}
	if *control == "" {
		return fmt.Errorf("-control is required")
	}
	if *target == "" && *targets == "" && !*idle {
		return fmt.Errorf("-target or -targets is required unless -idle")
	}
	if *n <= 0 {
		return fmt.Errorf("-n must be positive")
	}

	dir := *stateDir
	if dir == "" {
		var err error
		if dir, err = os.MkdirTemp("", "tsswarm"); err != nil {
			return err
		}
		defer os.RemoveAll(dir)
	}

	// AF_XDP outer transport (optional). Set up BEFORE bringUp: attaching XDP
	// bounces the link, which would sever in-flight control connections.
	var xt *xdpTransport
	if *afxdpIface != "" {
		var err error
		xt, err = setupXDPTransport(*afxdpIface, *transportIP, *nextHopMAC, *xdpVLAN, *portBase, *n, *afxdpQueues, *afxdpZC)
		if xt != nil {
			xt.rxShards = *rxShards
			xt.rxFast = *rxFast
		}
		if err != nil {
			return err
		}
		defer xt.close()
	}

	// Inject mode: a custom tun.Device per client originates the load with no
	// gVisor netstack (the router's no-TUN design applied to the generator).
	var im *injectMgr
	if *inject {
		im = &injectMgr{devs: make([]*tungen.Device, *n), srcs: make([]netip.Addr, *n), mtu: 1280}
	}

	// Each tsnet node carries its own magicsock sockets, DERP conn, netstack
	// and state files, so a fleet needs far more descriptors than the 1024 soft
	// limit systemd hands a service by default. Past ~16 nodes that limit is
	// silently fatal to the DATA path while the control plane still comes up:
	// the fleet reports itself healthy and even "direct", and forwards nothing
	// (measured n=32 on the SAO rig: gate 32/32 direct, router NIC 12k pps).
	// Raise our own soft limit toward the hard limit instead of depending on
	// however we were launched.
	raiseFDLimit(*n)

	fmt.Fprintf(os.Stderr, "tsswarm: bringing up %d nodes against %s\n", *n, *control)
	started := time.Now()
	nodes, err := bringUp(ctx, *n, *prefix, *control, dir, *upConc, *upTimeout, *verbose, xt, im)
	defer func() {
		for _, s := range nodes {
			if s != nil {
				s.Close()
			}
		}
	}()
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "tsswarm: %d nodes up in %.1fs\n", len(nodes), time.Since(started).Seconds())

	// Honesty gate: never measure a DERP-relayed fleet (see waitDirect).
	if *requireDirect > 0 && !*idle {
		peerHost, _, _ := strings.Cut(*target, ":")
		if peer, perr := netip.ParseAddr(peerHost); perr == nil {
			t0 := time.Now()
			ok, bad := waitDirect(ctx, nodes, peer, *requireDirect)
			fmt.Fprintf(os.Stderr, "tsswarm: %d/%d clients DIRECT to %s in %.1fs\n",
				ok, len(nodes), peer, time.Since(t0).Seconds())
			if ok < len(nodes) {
				for _, b := range bad {
					fmt.Fprintln(os.Stderr, b)
				}
				if !*allowDERP {
					return fmt.Errorf("only %d/%d clients have a direct path (use -allow-derp to measure anyway, but the result would be about DERP, not the router)", ok, len(nodes))
				}
			}
		}
	}

	if *idle {
		// Print the addresses the control plane handed out. "Up" only means the
		// node started; an address is proof it registered and was admitted.
		for i, s := range nodes {
			addr, ok := nodeAddr(s)
			if !ok {
				addr = "(no address yet)"
			}
			fmt.Printf("%s-%d\t%s\n", *prefix, i, addr)
		}
		fmt.Fprintln(os.Stderr, "tsswarm: idle, holding nodes up (Ctrl-C to stop)")
		<-ctx.Done()
		return nil
	}

	pps, err := parseRate(*ppsS)
	if err != nil {
		return fmt.Errorf("-pps: %w", err)
	}
	bps, err := parseRate(*bpsS)
	if err != nil {
		return fmt.Errorf("-bps: %w", err)
	}
	if pps > 0 && bps > 0 {
		return fmt.Errorf("set only one of -pps / -bps")
	}
	tlist := []string{*target}
	if *targets != "" {
		tlist = strings.Split(*targets, ",")
	}
	tlist, err = spreadPorts(tlist, *portSpread)
	if err != nil {
		return err
	}

	var results []nodeResult
	if *inject {
		results = injectRun(ctx, nodes, im, *prefix, tlist[0], *size, pps, *count, *dur)
	} else {
		results = stream(ctx, nodes, *prefix, streamCfg{
			targets: tlist, dur: *dur, udp: *udp, size: *size, download: *download,
			pps: pps, bps: bps, count: *count,
		})
	}
	// A NEW stderr line (the rig greps for aggregate/nodes-up/datagrams on other
	// lines, all untouched). TxStalls/TxNoMAC make transport loss visible right
	// next to the "sent" total, which is the whole reason this transport exists.
	if xt != nil {
		fmt.Fprintln(os.Stderr, xt.plane.StatsLine())
	}
	return report(results, *asJSON, *udp)
}

// xdpTransport carries the shared AF_XDP dataplane and the per-client addressing
// needed to bind each tsnet node to it.
type xdpTransport struct {
	rxShards int  // tsconn shards per client (0/1 = single)
	rxFast   bool // enable the inline decrypt+count RX fastpath

	plane   *xdpudp.Plane
	addr    netip.Addr // -transport-ip: source/endpoint address for every client
	base    uint16     // first outer UDP port; client i uses base+i
	reserve []*net.UDPConn
}

func (xt *xdpTransport) close() {
	if xt == nil {
		return
	}
	for _, c := range xt.reserve {
		c.Close()
	}
	xt.plane.Close()
}

// setupXDPTransport opens one AF_XDP fleet for the whole fleet of clients and
// reserves each client's outer port in the kernel. The reservation is the cheap
// defense against the silent failure mode: with a PacketListener set, magicsock
// has no kernel fallback, so a port collision leaves a client on a dead
// blockForeverConn with no error. A kernel bind that fails here is a LOUD fatal
// instead; on success the sockets sit idle (XDP steals inbound first) but stop
// the kernel handing those ports to anyone else.
func setupXDPTransport(iface, transportIP, nextHopMAC string, vlan, portBase, n, queues int, zc bool) (*xdpTransport, error) {
	addr, err := netip.ParseAddr(transportIP)
	if err != nil || !addr.Is4() {
		return nil, fmt.Errorf("-afxdp requires a valid IPv4 -transport-ip, got %q", transportIP)
	}
	// Pinning the peer MAC removes the kernel-ARP + netlink resolution the
	// transport otherwise depends on. Unresolved, QueueUDPBatch silently drops
	// every outer batch (TxNoMAC) and the clients quietly fall back to DERP.
	var pinned [6]byte
	if nextHopMAC != "" {
		hw, err := net.ParseMAC(nextHopMAC)
		if err != nil || len(hw) != 6 {
			return nil, fmt.Errorf("-next-hop-mac %q: %v", nextHopMAC, err)
		}
		copy(pinned[:], hw)
	}
	if portBase <= 0 || portBase+n > 65536 {
		return nil, fmt.Errorf("-port-base %d + %d clients overflows the port range", portBase, n)
	}
	ports := make([]uint16, n)
	reserve := make([]*net.UDPConn, 0, n)
	for i := 0; i < n; i++ {
		p := uint16(portBase + i)
		ports[i] = p
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: addr.AsSlice(), Port: int(p)})
		if err != nil {
			for _, r := range reserve {
				r.Close()
			}
			return nil, fmt.Errorf("outer port %d is not free (another process owns it?): %w", p, err)
		}
		reserve = append(reserve, c)
	}
	plane, err := xdpudp.Open(xdpudp.Config{
		Iface: iface, VLAN: uint16(vlan), SrcIP: addr, Ports: ports,
		Queues: queues, TxFrames: 3072, ZeroCopy: zc,
		NextHopMAC: pinned,
		Logf:       func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) },
	})
	if err != nil {
		for _, r := range reserve {
			r.Close()
		}
		return nil, err
	}
	// Round-87 client-side disco probe: expose the fleet's disco rx/tx +
	// freshness on the same debug mux pprof uses (TSSWARM_DEBUG_ADDR). One
	// handler for the process; the -inject fleet shares this plane.
	if os.Getenv("TSSWARM_DEBUG_ADDR") != "" {
		http.HandleFunc("/debug/disco", func(w http.ResponseWriter, _ *http.Request) {
			rx, tx, age := plane.DiscoStats()
			fmt.Fprintf(w, "disco_rx=%d disco_tx=%d rx_age_ms=%d rx_pkts=%d\n",
				rx, tx, age, plane.RxPkts.Load())
		})
	}
	return &xdpTransport{plane: plane, addr: addr, base: uint16(portBase), reserve: reserve}, nil
}

// parseRate reads "250k", "1.5m", "2g" as a per-second rate.
func parseRate(s string) (float64, error) {
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "k"), strings.HasSuffix(s, "K"):
		mult, s = 1e3, s[:len(s)-1]
	case strings.HasSuffix(s, "m"), strings.HasSuffix(s, "M"):
		mult, s = 1e6, s[:len(s)-1]
	case strings.HasSuffix(s, "g"), strings.HasSuffix(s, "G"):
		mult, s = 1e9, s[:len(s)-1]
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("bad rate %q", s)
	}
	return v * mult, nil
}

// spreadPorts expands every host:port into host:port..port+k-1, so one sink
// address becomes many flows (RSS, ECMP and NAT all key on the tuple).
func spreadPorts(targets []string, k int) ([]string, error) {
	if k <= 1 {
		return targets, nil
	}
	var out []string
	for _, t := range targets {
		host, ps, err := net.SplitHostPort(strings.TrimSpace(t))
		if err != nil {
			return nil, fmt.Errorf("target %q: %w", t, err)
		}
		base, err := strconv.Atoi(ps)
		if err != nil {
			return nil, fmt.Errorf("target %q: bad port: %w", t, err)
		}
		for i := 0; i < k; i++ {
			out = append(out, net.JoinHostPort(host, strconv.Itoa(base+i)))
		}
	}
	return out, nil
}

// pacer schedules cumulative work against a fixed start, the same deadline
// design as teractl's traffic generator: no drift, no banked bursts.
type pacer struct {
	start  time.Time
	units  float64
	perSec float64
}

func (p *pacer) reserve(n float64) {
	if p.perSec <= 0 {
		return
	}
	if p.start.IsZero() {
		p.start = time.Now()
	}
	p.units += n
	due := p.start.Add(time.Duration(p.units / p.perSec * float64(time.Second)))
	if d := time.Until(due); d > 0 {
		time.Sleep(d)
	}
}

// bringUp starts n tsnet nodes, at most conc at a time. A node that fails to
// come up is fatal rather than skipped: a fleet of unknown size measures
// nothing, and silently running 17 of 20 clients is how a fairness result
// becomes a fiction.
// countSink is the benchmark PlaintextSink: the RX fastpath hands it decrypted
// inner packets and it counts and drops them. The WireGuard session state
// (replay window, liveness, rekey) was already updated by tryDecrypt before
// the sink is called; what a real node would do next -- filter + netstack
// delivery -- is exactly the per-packet cost a load-test sink must not pay.
type countSink struct {
	pkts  atomic.Uint64
	bytes atomic.Uint64
}

func (cs *countSink) count(b []byte) { cs.pkts.Add(1); cs.bytes.Add(uint64(len(b))) }

func (cs *countSink) InjectInnerOne(srcHash uint32, pkt []byte) { cs.count(pkt) }
func (cs *countSink) InjectDirect(worker uint32, pkt []byte)    { cs.count(pkt) }
func (cs *countSink) InjectToWorker(worker uint32, pkt []byte)  { cs.count(pkt) }

// rxFastReg collects every client's listener+sink for /debug/rxfast: the
// per-client decrypt ledger, and the owner-punt count that proves (or refutes)
// stable queue->keypair ownership.
var rxFastReg struct {
	mu    sync.Mutex
	names []string
	tsls  []*tsconn.Listener
	sinks []*countSink
}

func init() {
	http.HandleFunc("/debug/rxfast", func(w http.ResponseWriter, _ *http.Request) {
		rxFastReg.mu.Lock()
		defer rxFastReg.mu.Unlock()
		var tp, td, tpn, to uint64
		for i, tsl := range rxFastReg.tsls {
			dec, punt, failed, replayed, unallowed := tsl.FastPathStats()
			op := tsl.FastPathOwnerPunts()
			sunk := rxFastReg.sinks[i].pkts.Load()
			fmt.Fprintf(w, "client=%s decrypted=%d sunk=%d punted=%d owner_punt=%d failed=%d replayed=%d unallowed=%d\n",
				rxFastReg.names[i], dec, sunk, punt, op, failed, replayed, unallowed)
			tp += sunk
			td += dec
			tpn += punt
			to += op
		}
		fmt.Fprintf(w, "TOTAL decrypted=%d sunk=%d punted=%d owner_punt=%d\n", td, tp, tpn, to)
	})
}

// peeripsReg holds the live tsnet servers so /debug/peerips can dump each
// client's CURRENT netmap-level view of its peers' AllowedIPs -- the ground
// truth to compare the wg-level rejections against.
var peeripsReg struct {
	mu    sync.Mutex
	names []string
	srvs  []*tsnet.Server
}

func init() {
	http.HandleFunc("/debug/peerips", func(w http.ResponseWriter, r *http.Request) {
		peeripsReg.mu.Lock()
		names := append([]string(nil), peeripsReg.names...)
		srvs := append([]*tsnet.Server(nil), peeripsReg.srvs...)
		peeripsReg.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		for i, s := range srvs {
			if i > 2 && r.URL.Query().Get("all") == "" {
				fmt.Fprintf(w, "... (%d more; ?all=1)\n", len(srvs)-i)
				return
			}
			lc, err := s.LocalClient()
			if err != nil {
				fmt.Fprintf(w, "%s: %v\n", names[i], err)
				continue
			}
			st, err := lc.Status(ctx)
			if err != nil {
				fmt.Fprintf(w, "%s: %v\n", names[i], err)
				continue
			}
			for _, ps := range st.Peer {
				fmt.Fprintf(w, "%s peer=%s allowedips=%v primaryroutes=%v\n",
					names[i], ps.HostName, ps.AllowedIPs.AsSlice(), ps.PrimaryRoutes.AsSlice())
			}
		}
	})
}

func bringUp(ctx context.Context, n int, prefix, control, dir string, conc int, timeout time.Duration, verbose bool, xt *xdpTransport, im *injectMgr) ([]*tsnet.Server, error) {
	if conc <= 0 {
		conc = 1
	}
	nodes := make([]*tsnet.Server, n)
	errs := make([]error, n)
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	var up atomic.Int64

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			name := fmt.Sprintf("%s-%d", prefix, i)
			logf := logger.Discard
			if verbose {
				logf = func(format string, a ...any) { log.Printf(name+": "+format, a...) }
			}
			s := &tsnet.Server{
				Hostname:   name,
				Dir:        filepath.Join(dir, name),
				ControlURL: control,
				Ephemeral:  true,
				Logf:       logf,
			}
			// AF_XDP outer transport: a unique, stable port per client (magicsock
			// caches endpoints; port 0 is refused by tsconn) and a per-client
			// Listener over the ONE shared dataplane (the Listener keeps only its
			// last conn, so N clients need N Listeners).
			var tsl *tsconn.Listener
			if xt != nil {
				s.Port = xt.base + uint16(i)
				shards := xt.rxShards
				if shards < 1 {
					shards = 1
				}
				tsl = &tsconn.Listener{DP: xt.plane, Addr: xt.addr, RxShards: shards}
				s.PacketListener = tsl
			}
			// Inject mode: our own tun.Device originates the load (no netstack).
			if im != nil {
				dev := tungen.New(tungen.Config{Name: fmt.Sprintf("gen%d", i), MTU: im.mtu})
				s.Tun = dev
				im.devs[i] = dev
			}
			nodeCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			if _, err := s.Up(nodeCtx); err != nil {
				errs[i] = fmt.Errorf("%s: up: %w", name, err)
				s.Close()
				return
			}
			// Without accept-routes a node ignores the subnet the router
			// advertises and every connection goes nowhere.
			lc, err := s.LocalClient()
			if err != nil {
				errs[i] = fmt.Errorf("%s: local client: %w", name, err)
				s.Close()
				return
			}
			if _, err := lc.EditPrefs(nodeCtx, &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true,
			}); err != nil {
				errs[i] = fmt.Errorf("%s: accept-routes: %w", name, err)
				s.Close()
				return
			}
			// With a custom PacketListener, Tailscale can't discover this node's
			// endpoint from a kernel socket, so publish it explicitly or peers
			// only ever learn a DERP path and the direct AF_XDP path never forms.
			if xt != nil {
				ms, ok := s.Sys().MagicSock.GetOK()
				if !ok {
					errs[i] = fmt.Errorf("%s: magicsock not available for static endpoint", name)
					s.Close()
					return
				}
				ms.SetStaticEndpoints(views.SliceOf([]netip.AddrPort{
					netip.AddrPortFrom(xt.addr, xt.base+uint16(i)),
				}))
			}
			// Benchmark RX fastpath: decrypt inline in the plane's delivery
			// worker, count and drop. Same wiring teraplane uses
			// (internal/engine/tailscale.go enableWGFastPath): the keypair
			// observer is the only way the fastpath learns transport keys, so
			// without it every packet would silently punt to the slow path.
			if xt != nil && xt.rxFast {
				sink := &countSink{}
				fp := tsl.EnableFastPath(sink)
				wired := false
				if fp != nil {
					if eng, ok := s.Sys().Engine.GetOK(); ok {
						if ks, ok := eng.(interface {
							SetWGKeypairFunc(func(*wgdevice.Device, *wgdevice.Keypair, wgdevice.KeypairEvent))
						}); ok {
							ks.SetWGKeypairFunc(fp.OnKeypair)
							wired = true
						}
					}
				}
				if !wired {
					errs[i] = fmt.Errorf("%s: -rx-fastpath: engine lacks SetWGKeypairFunc (fork mismatch?)", name)
					s.Close()
					return
				}
				rxFastReg.mu.Lock()
				rxFastReg.names = append(rxFastReg.names, name)
				rxFastReg.tsls = append(rxFastReg.tsls, tsl)
				rxFastReg.sinks = append(rxFastReg.sinks, sink)
				rxFastReg.mu.Unlock()
			}
			peeripsReg.mu.Lock()
			peeripsReg.names = append(peeripsReg.names, name)
			peeripsReg.srvs = append(peeripsReg.srvs, s)
			peeripsReg.mu.Unlock()
			// Capture the node's inner address; the injector sources packets
			// from it (it must be in the peer's allowedips or the router drops).
			if im != nil {
				ip4, _ := s.TailscaleIPs()
				im.srcs[i] = ip4
			}
			nodes[i] = s
			if c := up.Add(1); c%10 == 0 || int(c) == n {
				fmt.Fprintf(os.Stderr, "  %d/%d up\n", c, n)
			}
		}(i)
	}
	wg.Wait()

	for _, err := range errs {
		if err != nil {
			return nodes, err
		}
	}
	return nodes, nil
}

// injectMgr holds the per-client custom tun.Devices for inject mode. index i
// matches node i; srcs[i] is that node's inner (tailnet) address, known only
// after Up.
type injectMgr struct {
	devs []*tungen.Device
	srcs []netip.Addr
	mtu  int
}

// injectRun starts every client's injector, lets them run for dur, and reports
// per-node sent/received straight from the tun.Devices (the honest "sent": every
// counted packet was handed to wireguard to encrypt). No s.Dial, no netstack.
func injectRun(ctx context.Context, nodes []*tsnet.Server, im *injectMgr, prefix, target string, size int, pps float64, count int64, dur time.Duration) []nodeResult {
	dstAP, err := netip.ParseAddrPort(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tsswarm: inject: bad -target %q: %v\n", target, err)
		return nil
	}
	fmt.Fprintf(os.Stderr, "tsswarm: inject %d clients to %s for %s (pace pps=%.0f per client, no netstack)\n",
		len(nodes), target, dur, pps)
	// The inner UDP payload is the tunnel-inner analog of -size: keep the same
	// on-the-wire inner datagram size the netstack path would have produced.
	payload := size
	if payload < 4 {
		payload = 4
	}
	for i, dev := range im.devs {
		if dev == nil || !im.srcs[i].IsValid() {
			continue
		}
		dev.Start(netip.AddrPortFrom(im.srcs[i], 40000), dstAP, payload, pps, uint64(count))
	}
	select {
	case <-time.After(dur):
	case <-ctx.Done():
	}
	secs := dur.Seconds()
	results := make([]nodeResult, len(nodes))
	for i, dev := range im.devs {
		name := fmt.Sprintf("%s-%d", prefix, i)
		if dev == nil {
			results[i] = nodeResult{Name: name, Err: "no injector"}
			continue
		}
		sent := dev.Sent()
		results[i] = nodeResult{
			Name: name, Addr: im.srcs[i].String(),
			Pkts: int64(sent), Bytes: int64(sent) * int64(payload),
			Seconds: secs, Kpps: float64(sent) / secs / 1e3,
			Gbps: float64(sent) * float64(payload) * 8 / secs / 1e9,
		}
	}
	return results
}

// streamCfg is one load run's shape.
type streamCfg struct {
	targets  []string // host:port list; senders round-robin, downloaders split by node
	dur      time.Duration
	udp      bool
	size     int
	download bool
	pps, bps float64 // per-client pace; 0 = unpaced
	count    int64   // per-client packet cap; 0 = until dur
}

// stream runs one sender per node for dur, all starting together, and returns
// each node's byte (and, for UDP, datagram) count.
//
// TCP is the bits test: the stack fills the path with MTU-sized segments. UDP
// with a small -size is the packets test: every Write is one datagram end to
// end, so the gateway does per-packet work at whatever rate the fleet offers,
// and the sink's received count against the sent count here is the loss.
func stream(ctx context.Context, nodes []*tsnet.Server, prefix string, cfg streamCfg) []nodeResult {
	runCtx, cancel := context.WithTimeout(ctx, cfg.dur)
	defer cancel()

	network := "tcp"
	if cfg.udp {
		network = "udp"
	}

	results := make([]nodeResult, len(nodes))
	var wg sync.WaitGroup
	// Dial before the clock starts, so a slow first connection is not charged
	// to the node as low throughput. A sender dials every target and
	// round-robins; a downloader takes one target by node index (reading N
	// conns from one goroutine would serialize on the slowest).
	conns := make([][]net.Conn, len(nodes))
	for i, s := range nodes {
		results[i].Name = fmt.Sprintf("%s-%d", prefix, i)
		if ip4, ok := nodeAddr(s); ok {
			results[i].Addr = ip4
		}
		want := cfg.targets
		if cfg.download {
			want = cfg.targets[i%len(cfg.targets) : i%len(cfg.targets)+1]
		}
		for _, t := range want {
			// Bounded, because a tailnet dial to an unreachable target does not
			// fail: it retries inside the tunnel forever. An unbounded dial here
			// hung the whole run with no output at all, which reads exactly like
			// a slow gateway instead of a broken route.
			dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			c, err := s.Dial(dialCtx, network, t)
			cancel()
			if err != nil {
				results[i].Err = err.Error()
				conns[i] = nil
				break
			}
			conns[i] = append(conns[i], c)
		}
	}
	defer func() {
		for _, cs := range conns {
			for _, c := range cs {
				c.Close()
			}
		}
	}()

	fmt.Fprintf(os.Stderr, "tsswarm: %s to %d target(s) for %s (pace pps=%.0f bps=%.0f count=%d per client)\n",
		network, len(cfg.targets), cfg.dur, cfg.pps, cfg.bps, cfg.count)
	start := time.Now()
	for i := range nodes {
		if len(conns[i]) == 0 {
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			bufSize := 128 << 10
			if cfg.udp {
				bufSize = cfg.size
			}
			buf := make([]byte, bufSize)
			if cfg.download {
				// Downloading: the server pushes. Over UDP it needs to learn our
				// address first, so say hello; a TCP accept is hello enough. The
				// read deadline is how the loop ends: the server keeps pushing
				// until it dies, so EOF never comes.
				c := conns[i][0]
				if cfg.udp {
					_, _ = c.Write([]byte("hi"))
				}
				var got, pkts int64
				_ = c.SetReadDeadline(time.Now().Add(cfg.dur))
				for runCtx.Err() == nil {
					n, err := c.Read(buf)
					got += int64(n)
					pkts++
					if err != nil {
						break
					}
				}
				results[i].Bytes = got
				if cfg.udp {
					results[i].Pkts = pkts
				}
				return
			}
			// The deadline is the loop's real exit: a UDP write into a full
			// tunnel queue can block indefinitely, and a blocked write does not
			// observe the context, so without this one saturated node hangs the
			// whole fleet's report.
			deadline := time.Now().Add(cfg.dur)
			for _, c := range conns[i] {
				_ = c.SetWriteDeadline(deadline)
			}
			pace := &pacer{perSec: cfg.pps}
			if cfg.bps > 0 {
				pace.perSec = cfg.bps / 8 // meter bytes
			}
			var sent, pkts int64
			for runCtx.Err() == nil && (cfg.count == 0 || pkts < cfg.count) {
				if cfg.bps > 0 {
					pace.reserve(float64(len(buf)))
				} else {
					pace.reserve(1)
				}
				c := conns[i][pkts%int64(len(conns[i]))]
				n, err := c.Write(buf)
				sent += int64(n)
				pkts++
				if err != nil {
					if runCtx.Err() == nil && !os.IsTimeout(err) {
						results[i].Err = err.Error()
					}
					break
				}
			}
			results[i].Bytes = sent
			if cfg.udp {
				results[i].Pkts = pkts
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()
	for i := range results {
		results[i].Seconds = elapsed
		if elapsed > 0 {
			results[i].Gbps = float64(results[i].Bytes) * 8 / elapsed / 1e9
			if cfg.udp {
				results[i].Kpps = float64(results[i].Pkts) / elapsed / 1e3
			}
		}
	}
	return results
}

func nodeAddr(s *tsnet.Server) (string, bool) {
	ip4, _ := s.TailscaleIPs()
	if ip4.IsValid() {
		return ip4.String(), true
	}
	return "", false
}

// report prints the per-node breakdown and the fairness spread. The spread is
// the number worth reading: a gateway that multiplies keeps every client near
// the same rate, and one that does not shows a wide gap between fastest and
// slowest while the total stays flat.
func report(results []nodeResult, asJSON, udp bool) error {
	var total, totalKpps float64
	var totalPkts int64
	var failed int
	rates := make([]float64, 0, len(results))
	for _, r := range results {
		total += r.Gbps
		totalKpps += r.Kpps
		totalPkts += r.Pkts
		if r.Err != "" {
			failed++
			continue
		}
		rates = append(rates, r.Gbps)
	}
	sort.Float64s(rates)

	summary := map[string]any{
		"nodes": len(results), "failed": failed,
		"aggregateGbps": total, "perNode": results,
	}
	if udp {
		summary["aggregateKpps"] = totalKpps
		summary["sentPkts"] = totalPkts
	}
	if len(rates) > 0 {
		summary["slowestGbps"] = rates[0]
		summary["fastestGbps"] = rates[len(rates)-1]
		summary["medianGbps"] = rates[len(rates)/2]
		summary["meanGbps"] = total / float64(len(rates))
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}

	fmt.Printf("\n%-14s %-16s %10s\n", "node", "tailnet addr", "Gbit/s")
	for _, r := range results {
		if r.Err != "" {
			fmt.Printf("%-14s %-16s %10s  %s\n", r.Name, r.Addr, "-", r.Err)
			continue
		}
		fmt.Printf("%-14s %-16s %10.3f\n", r.Name, r.Addr, r.Gbps)
	}
	fmt.Printf("\naggregate %.3f Gbit/s across %d nodes", total, len(rates))
	if udp {
		fmt.Printf("  (%.0f kpps sent, %d datagrams: check the sink's count for loss)", totalKpps, totalPkts)
	}
	if failed > 0 {
		fmt.Printf(" (%d failed)", failed)
	}
	fmt.Println()
	if len(rates) > 1 {
		fmt.Printf("per node  slowest %.3f  median %.3f  fastest %.3f  (spread %.2fx)\n",
			rates[0], rates[len(rates)/2], rates[len(rates)-1], spread(rates))
	}
	return nil
}

func spread(sorted []float64) float64 {
	if len(sorted) == 0 || sorted[0] <= 0 {
		return 0
	}
	return sorted[len(sorted)-1] / sorted[0]
}

// listenUDPReuse opens a UDP socket with SO_REUSEPORT so several sockets can
// share one port, and with an explicit receive buffer.
//
// Both matter for a sink that has to absorb over a million packets per second.
// SO_REUSEPORT is what lets the kernel spread datagrams over several receive
// queues instead of one; the buffer is what absorbs the burst between a
// reader's syscalls. Linux silently caps the buffer at net.core.rmem_max, so a
// sink that still drops should check that sysctl before believing its own
// -rcvbuf.
func listenUDPReuse(ctx context.Context, addr string, rcvbuf int) (net.PacketConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			}); err != nil {
				return err
			}
			return serr
		},
	}
	uc, err := lc.ListenPacket(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	if c, ok := uc.(*net.UDPConn); ok && rcvbuf > 0 {
		// Best effort: an undersized buffer costs throughput, not correctness,
		// and the run should still happen so the drop counters can say so.
		_ = c.SetReadBuffer(rcvbuf)
	}
	return uc, nil
}

// waitDirect blocks until every node has a DIRECT (non-DERP) path to peer, or
// the deadline passes. It is the rig's honesty gate: a fleet that silently
// relays through DERP produces a "sent" number with no relation to the router
// under test (measured 2.5 Gbit/s "aggregate" while the router's NIC saw 13
// pps). Modelled on `tailscale ping --until-direct`.
//
// Returns the nodes that reached a direct path and a one-line-per-straggler
// diagnosis for the ones that did not.
func waitDirect(ctx context.Context, nodes []*tsnet.Server, peer netip.Addr, timeout time.Duration) (int, []string) {
	direct := make([]bool, len(nodes))
	last := make([]string, len(nodes))
	deadline := time.Now().Add(timeout)
	for {
		var wg sync.WaitGroup
		for i, s := range nodes {
			if s == nil || direct[i] {
				continue
			}
			wg.Add(1)
			go func(i int, s *tsnet.Server) {
				defer wg.Done()
				lc, err := s.LocalClient()
				if err != nil {
					last[i] = "local client: " + err.Error()
					return
				}
				pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				pr, err := lc.Ping(pctx, peer, tailcfg.PingDisco)
				cancel()
				switch {
				case err != nil:
					last[i] = "ping: " + err.Error()
				case pr == nil:
					last[i] = "ping: no result"
				case pr.Err != "":
					last[i] = "ping: " + pr.Err
				case pr.Endpoint != "" && pr.DERPRegionID == 0:
					// The disco ping found a direct endpoint, but that is not
					// the same as magicsock USING it for data: a ping can be
					// answered directly while the data path still relays
					// (observed on the rig: 32/32 "direct" while the router's
					// NIC saw 15 pps). Require the peer's CurAddr, which is
					// the address magicsock is actually sending to.
					sctx, scancel := context.WithTimeout(ctx, 3*time.Second)
					st, serr := lc.Status(sctx)
					scancel()
					// Match the peer the ping actually reached (pr.NodeName):
					// with N clients in one process the sibling nodes are peers
					// too, and any of them having a direct path would otherwise
					// pass the gate while the ROUTER stayed relayed.
					cur := ""
					if serr == nil && st != nil {
						for _, ps := range st.Peer {
							if ps == nil {
								continue
							}
							if pr.NodeName != "" && !strings.HasPrefix(ps.DNSName, pr.NodeName) && ps.HostName != pr.NodeName {
								continue
							}
							cur = ps.CurAddr
							break
						}
					}
					if cur == "" {
						last[i] = "ping direct via " + pr.Endpoint + " but data path still relayed (no CurAddr)"
						break
					}
					direct[i] = true
					last[i] = "direct " + cur
				case pr.DERPRegionID != 0:
					// Say WHY it is still on DERP: the usual cause is that the
					// peer's endpoints never reached this node's netmap, so
					// there is nothing to probe. Print what we actually know.
					eps := "netmap: <unavailable>"
					sctx, scancel := context.WithTimeout(ctx, 3*time.Second)
					st, serr := lc.Status(sctx)
					scancel()
					if serr == nil && st != nil {
						var b strings.Builder
						fmt.Fprintf(&b, "peers=%d", len(st.Peer))
						for _, ps := range st.Peer {
							if ps == nil {
								continue
							}
							fmt.Fprintf(&b, " | %s addrs=%v cur=%q relay=%q",
								ps.HostName, ps.Addrs, ps.CurAddr, ps.Relay)
						}
						eps = b.String()
					} else if serr != nil {
						eps = "netmap: " + serr.Error()
					}
					last[i] = fmt.Sprintf("DERP region %d; %s", pr.DERPRegionID, eps)
				default:
					last[i] = "no endpoint yet"
				}
			}(i, s)
		}
		wg.Wait()
		n := 0
		for _, d := range direct {
			if d {
				n++
			}
		}
		if n == len(nodes) || time.Now().After(deadline) || ctx.Err() != nil {
			var bad []string
			for i := range nodes {
				if !direct[i] {
					bad = append(bad, fmt.Sprintf("  node %d: %s", i, last[i]))
				}
			}
			return n, bad
		}
		select {
		case <-ctx.Done():
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// raiseFDLimit lifts RLIMIT_NOFILE to cover n nodes (best effort, never fatal).
func raiseFDLimit(n int) {
	want := uint64(n)*64 + 4096
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return
	}
	if lim.Cur >= want {
		return
	}
	target := want
	if target > lim.Max {
		target = lim.Max
	}
	old := lim.Cur
	lim.Cur = target
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		fmt.Fprintf(os.Stderr, "tsswarm: WARNING open-file limit is %d and could not be raised (want %d for %d nodes); "+
			"the fleet may come up and silently carry no data: %v\n", old, want, n, err)
		return
	}
	fmt.Fprintf(os.Stderr, "tsswarm: raised open-file limit %d -> %d for %d nodes\n", old, target, n)
}
