// Router: an IPv4 router over AF_PACKET / PACKET_MMAP / AF_XDP — the
// teraplane dataplane standing in for the kernel's forwarding plane. Ports
// carry our interface addresses; static routes name next-hop IPs whose
// MACs resolve via ARP in the graph (arp-input / ip4-arp nodes), with
// -neigh available for static entries. Requires root.
//
//	sudo go run ./examples/router -io afxdp -xdp-zerocopy \
//	    -port eno2@2131,10.2.0.1,10.3.0.1 \
//	    -route 1.0.0.0/16,10.2.0.2 -route 10.3.0.0/16,10.3.0.2
//
// scripts/wire-bench.sh and scale-bench.sh drive this on the 10G rig.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"net"
	"os"
	"os/signal"
	"runtime/pprof"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/afxdp"
	"github.com/atoonk/teraplane/internal/dataplane"
)

type ifAddr struct {
	ip   uint32 // v4
	ip6  dataplane.IP6
	v6   bool
	plen uint8
}

type portConfig struct {
	iface string
	vlan  uint16 // 0 = untagged; iface@vid = 802.1Q subinterface
	addrs []ifAddr
}

type portFlags []portConfig

func (p *portFlags) String() string { return fmt.Sprint(*p) }

// -port iface[@vid],ip[/16][,ip...] — bind an interface, assign our
// address(es). Next-hop MACs are no longer configured here: they resolve
// via ARP (or -neigh for static entries).
func (p *portFlags) Set(v string) error {
	parts := strings.Split(v, ",")
	if len(parts) < 2 {
		return fmt.Errorf("want iface[@vid],ipaddr[,ipaddr...], got %q", v)
	}
	pc := portConfig{iface: parts[0]}
	if at := strings.IndexByte(parts[0], '@'); at >= 0 {
		vid, err := strconv.Atoi(parts[0][at+1:])
		if err != nil || vid < 1 || vid > 4094 {
			return fmt.Errorf("bad VLAN id in %q", parts[0])
		}
		pc.iface = parts[0][:at]
		pc.vlan = uint16(vid)
	}
	for _, s := range parts[1:] {
		plen := -1
		if i := strings.IndexByte(s, '/'); i >= 0 {
			n, err := strconv.Atoi(s[i+1:])
			if err != nil {
				return fmt.Errorf("bad prefix length in %q", s)
			}
			plen = n
			s = s[:i]
		}
		ip := net.ParseIP(s)
		if ip == nil {
			return fmt.Errorf("bad IP address %q", s)
		}
		if v4 := ip.To4(); v4 != nil {
			if plen < 0 {
				plen = 16 // rig-compatible default
			}
			pc.addrs = append(pc.addrs, ifAddr{ip: binary.BigEndian.Uint32(v4), plen: uint8(plen)})
		} else {
			if plen < 0 {
				plen = 64
			}
			var a dataplane.IP6
			copy(a[:], ip.To16())
			pc.addrs = append(pc.addrs, ifAddr{ip6: a, v6: true, plen: uint8(plen)})
		}
	}
	*p = append(*p, pc)
	return nil
}

type routeEntry struct {
	v6       bool
	prefix   uint32
	prefix6  dataplane.IP6
	plen     uint8
	nexthop  uint32
	nexthop6 dataplane.IP6
}

type routeFlags []routeEntry

func (r *routeFlags) String() string { return fmt.Sprint(*r) }

// -route cidr,nexthopIP — static route (any prefix length) via a next-hop
// IP; the egress interface is the one whose connected subnet contains the
// next hop. IPv4 and IPv6 are distinguished by the address form.
func (r *routeFlags) Set(v string) error {
	parts := strings.Split(v, ",")
	if len(parts) != 2 {
		return fmt.Errorf("want cidr,nexthopIP, got %q", v)
	}
	_, ipnet, err := net.ParseCIDR(parts[0])
	if err != nil {
		return err
	}
	nh := net.ParseIP(parts[1])
	if nh == nil {
		return fmt.Errorf("bad next-hop %q", parts[1])
	}
	ones, _ := ipnet.Mask.Size()
	if nh4 := nh.To4(); nh4 != nil && ipnet.IP.To4() != nil {
		*r = append(*r, routeEntry{prefix: binary.BigEndian.Uint32(ipnet.IP.To4()),
			plen: uint8(ones), nexthop: binary.BigEndian.Uint32(nh4)})
	} else {
		var pfx, nha dataplane.IP6
		copy(pfx[:], ipnet.IP.To16())
		copy(nha[:], nh.To16())
		*r = append(*r, routeEntry{v6: true, prefix6: pfx, plen: uint8(ones), nexthop6: nha})
	}
	return nil
}

type l2Entry struct {
	iface string
	vlan  uint16
	bd    uint32
}

type l2Flags []l2Entry

func (l *l2Flags) String() string { return fmt.Sprint(*l) }

// -l2 iface[@vid],bd — put an interface (or 802.1Q subinterface) into a
// bridge domain: all its traffic is L2-switched with MAC learning.
func (l *l2Flags) Set(v string) error {
	parts := strings.Split(v, ",")
	if len(parts) != 2 {
		return fmt.Errorf("want iface[@vid],bridgeDomain, got %q", v)
	}
	e := l2Entry{iface: parts[0]}
	if at := strings.IndexByte(parts[0], '@'); at >= 0 {
		vid, err := strconv.Atoi(parts[0][at+1:])
		if err != nil || vid < 1 || vid > 4094 {
			return fmt.Errorf("bad VLAN id in %q", parts[0])
		}
		e.iface = parts[0][:at]
		e.vlan = uint16(vid)
	}
	bd, err := strconv.Atoi(parts[1])
	if err != nil || bd < 1 {
		return fmt.Errorf("bad bridge domain %q", parts[1])
	}
	e.bd = uint32(bd)
	*l = append(*l, e)
	return nil
}

type neighEntry struct {
	v6  bool
	ip  uint32
	ip6 dataplane.IP6
	mac [6]byte
}

type neighFlags []neighEntry

func (n *neighFlags) String() string { return fmt.Sprint(*n) }

// -neigh ip,mac — static neighbor (testing/operational override), v4 or v6.
func (n *neighFlags) Set(v string) error {
	parts := strings.Split(v, ",")
	if len(parts) != 2 {
		return fmt.Errorf("want ip,mac, got %q", v)
	}
	ip := net.ParseIP(parts[0])
	if ip == nil {
		return fmt.Errorf("bad IP %q", parts[0])
	}
	mac, err := net.ParseMAC(parts[1])
	if err != nil || len(mac) != 6 {
		return fmt.Errorf("bad MAC %q", parts[1])
	}
	var e neighEntry
	if v4 := ip.To4(); v4 != nil {
		e.ip = binary.BigEndian.Uint32(v4)
	} else {
		e.v6 = true
		copy(e.ip6[:], ip.To16())
	}
	copy(e.mac[:], mac)
	*n = append(*n, e)
	return nil
}

func fmtIP(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip))
}

func plenMaskCLI(plen uint8) uint32 {
	if plen == 0 {
		return 0
	}
	return ^uint32(0) << (32 - plen)
}

func mask6CLI(p dataplane.IP6, plen uint8) dataplane.IP6 {
	var out dataplane.IP6
	full := int(plen) / 8
	copy(out[:full], p[:full])
	if full < 16 && plen%8 != 0 {
		out[full] = p[full] & (0xff << (8 - plen%8))
	}
	return out
}

func main() {
	var ports portFlags
	var routes routeFlags
	var neighs neighFlags
	var l2ports l2Flags
	flag.Var(&ports, "port", "iface[@vid],ipaddr[,ipaddr...] (repeat per port)")
	flag.Var(&routes, "route", "static route as cidr16,nexthopIP; the next-hop MAC resolves via ARP (repeatable)")
	flag.Var(&neighs, "neigh", "static neighbor entry as ip,mac (repeatable)")
	flag.Var(&l2ports, "l2", "L2 bridge port as iface[@vid],bridgeDomain (repeatable; MACs learned)")
	ioBackend := flag.String("io", "afpacket", "I/O backend: afpacket (PACKET_MMAP RX ring + sendmmsg TX) | afxdp (XSK rings; add -xdp-generic on veth)")
	xdpGeneric := flag.Bool("xdp-generic", false, "afxdp: force generic/SKB mode (virtual devices)")
	xdpZeroCopy := flag.Bool("xdp-zerocopy", false, "afxdp: require native zero-copy, fail otherwise")
	queues := flag.Int("queues", 1, "afxdp: RX queues = XSK sockets = pinned workers, each with a private dataplane")
	umemPool := flag.Bool("umem-pool", false, "afxdp multi-queue: zero-copy RX, where the dataplane pool IS the UMEM (no RX copy)")
	forceMQ := flag.Bool("force-mq", false, "afxdp: use the multi-queue runner even at -queues 1 (A/B benchmarking)")
	workerCores := flag.String("worker-cores", "1,2,3,4", "afxdp multi-queue: cores for workers, in queue order")
	mode := flag.String("mode", "vector", "scalar|vector")
	frameSize := flag.Int("frame-size", 256, "packets per frame / syscall batch")
	duration := flag.Duration("duration", 0, "stop after this long (0 = until interrupt)")
	statsEvery := flag.Duration("stats-interval", 0, "periodic stats print interval")
	cpuProfile := flag.String("cpuprofile", "", "write CPU profile to file")
	flag.Parse()
	if len(l2ports) == 0 && (len(ports) < 1 || len(routes) == 0) {
		fmt.Fprintln(os.Stderr, "need at least one -port (iface[@vid],ipaddr) and one -route (cidr16,nexthop), or -l2 bridge ports")
		os.Exit(2)
	}

	// Multi-queue scaling mode: single physical port, N queue workers.
	// -umem-pool also routes through here at -queues 1 (it needs the
	// per-worker pool wiring).
	if *queues > 1 || *umemPool || *forceMQ {
		if *ioBackend != "afxdp" || len(ports) != 1 {
			fmt.Fprintln(os.Stderr, "-queues > 1 / -umem-pool require -io afxdp and exactly one -port")
			os.Exit(2)
		}
		mq := multiQueueConfig{
			iface:      ports[0].iface,
			queues:     *queues,
			zeroCopy:   *xdpZeroCopy,
			vlan:       ports[0].vlan,
			addrs:      ports[0].addrs,
			umemPool:   *umemPool,
			statsEvery: *statsEvery,
			scalar:     *mode == "scalar",
			frameSize:  *frameSize,
			duration:   *duration,
		}
		for _, c := range strings.Split(*workerCores, ",") {
			n, err := strconv.Atoi(strings.TrimSpace(c))
			if err != nil {
				fmt.Fprintln(os.Stderr, "bad -worker-cores")
				os.Exit(2)
			}
			mq.workerCores = append(mq.workerCores, n)
		}
		mq.routes = routes
		mq.neighs = neighs
		runMultiQueue(mq)
		return
	}

	// physical ports: the routed -port list (1:1 with its indexes), plus
	// any -l2 interfaces not already among them
	physIfaces := make([]string, len(ports))
	for i, pc := range ports {
		physIfaces[i] = pc.iface
	}
	physIdx := func(name string) uint16 {
		for i, n := range physIfaces {
			if n == name {
				return uint16(i)
			}
		}
		physIfaces = append(physIfaces, name)
		return uint16(len(physIfaces) - 1)
	}
	l2Phys := make([]uint16, len(l2ports))
	for i, le := range l2ports {
		l2Phys[i] = physIdx(le.iface)
	}

	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: len(physIfaces)})
	// interface for each port: the port's untagged main interface (created
	// by NewForwarder) or an 802.1Q subinterface
	ifIDs := make([]uint16, len(ports))
	for i, pc := range ports {
		ifi, err := net.InterfaceByName(pc.iface)
		if err != nil || len(ifi.HardwareAddr) != 6 {
			fmt.Fprintf(os.Stderr, "no MAC for %s: %v\n", pc.iface, err)
			os.Exit(1)
		}
		var mac [6]byte
		copy(mac[:], ifi.HardwareAddr)
		dp.SetPortMAC(uint16(i), mac)
		ifIDs[i] = uint16(i)
		if pc.vlan != 0 {
			ifIDs[i] = dp.AddInterface(uint16(i), wire.VLAN(pc.vlan))
		}
		for _, a := range pc.addrs {
			// address + connected route: on-link hosts resolve via glean
			if a.v6 {
				dp.SetInterfaceAddr6(ifIDs[i], a.ip6)
				dp.AddConnected6(mask6CLI(a.ip6, a.plen), a.plen, ifIDs[i])
				fmt.Printf("port %d: %s vlan %d addr %s/%d (if %d, connected v6)\n",
					i, pc.iface, pc.vlan, net.IP(a.ip6[:]), a.plen, ifIDs[i])
			} else {
				dp.SetInterfaceAddr(ifIDs[i], a.ip)
				dp.AddConnectedV4(a.ip&plenMaskCLI(a.plen), a.plen, ifIDs[i])
				fmt.Printf("port %d: %s vlan %d addr %s/%d (if %d, connected)\n",
					i, pc.iface, pc.vlan, fmtIP(a.ip), a.plen, ifIDs[i])
			}
		}
	}
	// egress interface = the one whose connected subnet contains the next hop
	findIf := func(nh uint32) (uint16, bool) {
		for i := range ports {
			for _, a := range ports[i].addrs {
				if !a.v6 && a.ip&plenMaskCLI(a.plen) == nh&plenMaskCLI(a.plen) {
					return ifIDs[i], true
				}
			}
		}
		return 0, false
	}
	findIf6 := func(nh dataplane.IP6) (uint16, bool) {
		for i := range ports {
			for _, a := range ports[i].addrs {
				if a.v6 && mask6CLI(a.ip6, a.plen) == mask6CLI(nh, a.plen) {
					return ifIDs[i], true
				}
			}
		}
		return 0, false
	}
	for _, rt := range routes {
		if rt.v6 {
			ifID, ok := findIf6(rt.nexthop6)
			if !ok {
				fmt.Fprintf(os.Stderr, "route via %s: next hop not on a connected subnet\n", net.IP(rt.nexthop6[:]))
				os.Exit(2)
			}
			dp.AddRoute6(rt.prefix6, rt.plen, rt.nexthop6, ifID)
			fmt.Printf("route: %s/%d via %s (if %d)\n", net.IP(rt.prefix6[:]), rt.plen, net.IP(rt.nexthop6[:]), ifID)
		} else {
			ifID, ok := findIf(rt.nexthop)
			if !ok {
				fmt.Fprintf(os.Stderr, "route via %s: next hop not on a connected subnet\n", fmtIP(rt.nexthop))
				os.Exit(2)
			}
			dp.AddRouteV4(rt.prefix, rt.plen, rt.nexthop, ifID)
			fmt.Printf("route: %s/%d via %s (if %d)\n", fmtIP(rt.prefix), rt.plen, fmtIP(rt.nexthop), ifID)
		}
	}
	for _, ne := range neighs {
		if ne.v6 {
			ifID, ok := findIf6(ne.ip6)
			if !ok {
				fmt.Fprintf(os.Stderr, "neighbor %s: not on a connected subnet\n", net.IP(ne.ip6[:]))
				os.Exit(2)
			}
			dp.AddNeighbor6Static(ifID, ne.ip6, ne.mac)
		} else {
			ifID, ok := findIf(ne.ip)
			if !ok {
				fmt.Fprintf(os.Stderr, "neighbor %s: not on a connected subnet\n", fmtIP(ne.ip))
				os.Exit(2)
			}
			dp.AddNeighborStatic(ifID, ne.ip, ne.mac)
		}
	}
	for _, ifID := range ifIDs {
		dp.SendGratuitousArp(ifID) // announce v4 addresses
		dp.SendUnsolicitedNA(ifID) // announce v6 addresses
	}
	// L2 bridge ports: bind (sub)interfaces into their bridge domains
	for i, le := range l2ports {
		port := l2Phys[i]
		ifID := port // untagged main interface, id == port
		if le.vlan != 0 {
			ifID = dp.AddInterface(port, wire.VLAN(le.vlan))
		}
		dp.SetInterfaceL2Bridge(ifID, dataplane.BdID(le.bd))
		fmt.Printf("l2: %s vlan %d -> bridge domain %d (if %d)\n",
			le.iface, le.vlan, le.bd, ifID)
	}

	// backend selection: both MultiPorts implement Source and Sink; the
	// graph is identical either way.
	var mp interface {
		dataplane.Source
		dataplane.Sink
		Stats() (rxPkts, txPkts, rxBytes, txBytes uint64)
	}
	var printBackend func()
	switch *ioBackend {
	case "afpacket":
		handles := make([]*afpacket.Handle, len(physIfaces))
		for i, name := range physIfaces {
			h, err := afpacket.Open(name)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			handles[i] = h
		}
		m := afpacket.NewMultiPort(handles...)
		mp = m
		printBackend = func() {
			fmt.Printf("backend afpacket: %d idle polls\n", m.Polls)
		}
	case "afxdp":
		prts := make([]*afxdp.Port, len(physIfaces))
		for i, name := range physIfaces {
			p, err := afxdp.Open(name, afxdp.Config{
				Generic: *xdpGeneric, ZeroCopy: *xdpZeroCopy})
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			prts[i] = p
			if zc, err := p.ZeroCopy(); err == nil {
				fmt.Printf("  %s: zero-copy=%v\n", name, zc)
			}
		}
		m := afxdp.NewMultiPort(prts...)
		mp = m
		printBackend = func() {
			for i, p := range m.Ports {
				// Syscall counts come from the library, which counts the actual
				// poll(2)/sendto(2) calls rather than our approximation of them.
				st, _ := p.Stats()
				fmt.Printf("  port %d (%s): rx %d pkts (%d oversize); tx %d pkts / %d kicks (%.1f pkts/kick, %d suppressed, %d tx-dropped); %d polls (%.1f pkts/poll)\n",
					i, p.Name(), p.RxPackets, p.RxOversize,
					p.TxPackets, st.Kicks, safeDiv(p.TxPackets, st.Kicks), st.KicksSuppressed,
					p.TxDropped, st.Polls, st.PacketsPerPoll())
			}
		}
	default:
		fmt.Fprintln(os.Stderr, "-io must be afpacket or afxdp")
		os.Exit(2)
	}
	defer mp.Close()
	dp.Sink = mp

	run := dp.RunVector
	if *mode == "scalar" {
		run = dp.RunScalar
	}

	if *cpuProfile != "" {
		f, err := os.Create(*cpuProfile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pprof.StartCPUProfile(f)
		defer pprof.StopCPUProfile()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	start := time.Now()
	var deadline time.Time
	if *duration > 0 {
		deadline = start.Add(*duration)
	}
	lastPrint := start
	var lastRx uint64
	iter := 0
	lastSweep := time.Now()
	for {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			break
		}
		select {
		case <-sig:
			goto out
		default:
		}
		run(mp, *frameSize, 16**frameSize)
		if iter++; iter&0x3ff == 0 {
			now := time.Now()
			dp.NeighborTick(now) // coarse neighbor aging
			dp.NeighborTick6(now)
			if now.Sub(lastSweep) >= time.Minute {
				dp.BridgeTick() // MAC aging: ~2 min with 1-min epochs
				lastSweep = now
			}
		}
		if *statsEvery > 0 {
			if now := time.Now(); now.Sub(lastPrint) >= *statsEvery {
				pps := float64(dp.RxPackets-lastRx) / now.Sub(lastPrint).Seconds()
				fmt.Printf("  ... %.3f Mpps\n", pps/1e6)
				lastPrint, lastRx = now, dp.RxPackets
			}
		}
	}
out:
	elapsed := time.Since(start)
	rxP, txP, rxB, txB := mp.Stats()
	fmt.Printf("\nio %s, mode %s, frame %d, %s elapsed\n", *ioBackend, *mode, *frameSize, elapsed.Round(time.Millisecond))
	printBackend()
	fmt.Printf("rx %d pkts (%d bytes), forwarded %d pkts (%d bytes), %.3f Mpps avg\n",
		rxP, rxB, txP, txB, float64(txP)/elapsed.Seconds()/1e6)
	dropped := uint64(0)
	for code, c := range dp.Drops {
		if c > 0 {
			fmt.Printf("drop %-14s %d\n", dataplane.ErrorNames[code], c)
			dropped += c
		}
	}
	if a := dp.Arp; a != (dataplane.ArpStats{}) {
		fmt.Printf("arp: %d req sent, %d replies sent, learned %d replies / %d reqs, %d gratuitous, %d not-for-us, %d malformed\n",
			a.RequestsSent, a.RepliesSent, a.RepliesLearned, a.RequestsLearned,
			a.Gratuitous, a.NotForUs, a.Malformed)
	}
	if nbs := dp.Neighbors(); len(nbs) > 0 {
		fmt.Println("neighbors:")
		for _, nb := range nbs {
			fmt.Printf("  if%d %-15s %s %s\n", nb.IfID, fmtIP(nb.IP),
				net.HardwareAddr(nb.MAC[:]), dataplane.NeighborStateNames[nb.State])
		}
	}
	if *mode == "vector" {
		fmt.Printf("\n%-16s %12s %14s %8s\n", "Node", "Calls", "Vectors", "Vec/Call")
		for i := range dp.Nodes {
			n := &dp.Nodes[i]
			if n.Calls > 0 {
				fmt.Printf("%-16s %12d %14d %8.1f\n", n.Name, n.Calls, n.Vectors,
					float64(n.Vectors)/float64(n.Calls))
			}
		}
	}
}
