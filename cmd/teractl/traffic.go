package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/trafficgen"
)

// traffic is a self-contained load generator + sink, independent of the daemon.
// It blasts self-validating UDP frames (or replays a pcap) at a paced rate and
// counts what a sink receives (loss/dup/reorder). Backends: afpacket (any netdev
// incl. veth), memif (attach to a running daemon), and afxdp (zero-copy line
// rate, optionally multi-queue).
func traffic(ctx context.Context, c *client.Client, args []string, asJSON bool) error {
	if len(args) < 1 {
		return fmt.Errorf("traffic gen|sink|capture ...")
	}
	switch args[0] {
	case "gen":
		return trafficGen(ctx, args[1:], asJSON)
	case "sink":
		return trafficSink(ctx, args[1:], asJSON)
	case "capture":
		return trafficCapture(ctx, c, args[1:])
	}
	return fmt.Errorf("unknown traffic subcommand %q (gen|sink|capture)", args[0])
}

// trafficCapture streams a live pcap of packets on one interface from the daemon
// to a file or stdout (for piping into tcpdump/Wireshark). Unlike gen/sink it
// talks to the running daemon over the management socket.
func trafficCapture(ctx context.Context, c *client.Client, rest []string) error {
	fs := flag.NewFlagSet("traffic capture", flag.ContinueOnError)
	iface := fs.String("i", "", "interface to capture on (required)")
	count := fs.Int("count", 0, "number of packets to capture (required)")
	dir := fs.String("dir", "both", "direction: in | out | both")
	proto := fs.String("proto", "", "filter by protocol: icmp | tcp | udp | icmp6 | arp")
	host := fs.String("host", "", "filter by host IP (source or destination)")
	port := fs.Int("port", 0, "filter by TCP/UDP port (source or destination)")
	outPath := fs.String("o", "-", "output .pcap file, or - for stdout (pipe into tcpdump -r -)")
	maxwait := fs.Int("maxwait", 10, "max seconds to wait for count packets")
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if *iface == "" || *count <= 0 {
		return fmt.Errorf("usage: traffic capture -i <iface> -count <n> [-dir in|out|both] " +
			"[-proto icmp|tcp|udp|icmp6|arp] [-host IP] [-port N] [-o file|-] [-maxwait s]")
	}
	q := url.Values{}
	q.Set("iface", *iface)
	q.Set("count", strconv.Itoa(*count))
	q.Set("dir", *dir)
	q.Set("maxwait", strconv.Itoa(*maxwait))
	if *proto != "" {
		q.Set("proto", *proto)
	}
	if *host != "" {
		q.Set("host", *host)
	}
	if *port != 0 {
		q.Set("port", strconv.Itoa(*port))
	}

	w := io.Writer(os.Stdout)
	if *outPath != "" && *outPath != "-" {
		f, err := os.Create(*outPath)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
		fmt.Fprintf(os.Stderr, "capturing up to %d packet(s) on %s -> %s\n", *count, *iface, *outPath)
	}
	return c.Capture(ctx, q, w)
}

func trafficGen(ctx context.Context, rest []string, asJSON bool) error {
	fs := flag.NewFlagSet("traffic gen", flag.ContinueOnError)
	backend := fs.String("backend", "afpacket", "afpacket|memif|afxdp|dpdk")
	socket := fs.String("socket", "", "memif master socket (backend memif)")
	id := fs.Int("id", 0, "memif interface id")
	queues := fs.Int("queues", 1, "afxdp: NIC queues to drive in parallel (0 = all); memif: ring pairs to open")
	workers := fs.Int("workers", 1, "afpacket: parallel generator sockets/goroutines (raises the pps ceiling on one interface)")
	ppsS := fs.String("pps", "0", "target packets/sec, 0=unlimited (k/m/g ok)")
	bpsS := fs.String("bps", "0", "target bits/sec, 0=unlimited (k/m/g ok)")
	size := fs.Int("size", 64, "frame bytes (incl. Ethernet header)")
	flows := fs.Int("flows", 1024, "distinct flows (src IP + sequence stream)")
	dstMAC := fs.String("dst-mac", "ff:ff:ff:ff:ff:ff", "destination MAC (a DUT ingress, or broadcast on a direct link)")
	srcMAC := fs.String("src-mac", "", "source MAC (default: the interface's own)")
	dstIP := fs.String("dst-ip", "10.0.0.2", "destination IPv4")
	dstScatter := fs.Int("dst-scatter", 0, "spread dst across dst-ip..+N-1 addresses (exercise a large FIB); 0 = fixed")
	srcIP := fs.String("src-ip", "10.0.0.1", "base source IPv4 (per-flow = base+flow)")
	sport := fs.Int("sport", 12345, "UDP source port")
	sportScatter := fs.Int("sport-scatter", 0, "walk the source port across sport..sport+N-1; sessions through a stateful device = flows x N")
	dport := fs.Int("dport", 53, "UDP/TCP destination port")
	proto := fs.String("proto", "udp", "udp | tcp | icmp. TCP walks each tuple SYN -> data -> FIN so a stateful device transitions; ICMP varies the echo identifier, which is what a NAT keys its ICMP sessions on")
	newSubs := fs.Float64("new-subscribers-per-sec", 0, "slide the source-address window at about this rate, so a stateful device sees hosts arrive and go quiet. Churning ports alone never lets a per-host resource (a CGNAT subscriber record, its port block) be released")
	newFlows := fs.Float64("new-flows-per-sec", 0, "produce previously-unseen 5-tuples at about this rate. 0 (the default) emits a FIXED set of flows x sport-scatter tuples forever, which measures steady-state forwarding rather than churn")
	ttl := fs.Int("ttl", 64, "IPv4 TTL / IPv6 hop limit")
	family := fs.Int("family", 4, "IP family: 4 or 6 (for 6, pass IPv6 -dst-ip/-src-ip)")
	pcapFile := fs.String("pcap", "", "replay this .pcap (Ethernet frames) verbatim instead of synthetic UDP")
	loop := fs.Bool("loop", true, "pcap: loop the capture (false = one pass, then stop)")
	dur := fs.Duration("duration", 10*time.Second, "run time (0 = until Ctrl-C)")
	interval := fs.Duration("interval", time.Second, "progress interval")
	zerocopy := fs.Bool("zerocopy", false, "afxdp: require native zero-copy")
	affinity := fs.Bool("affinity", false, "afxdp: pin each queue's transmit worker onto that queue's interrupt CPU. Off by default: the worker builds packets as well as sending them, and sharing one CPU with the interrupt costs about two thirds of the offered rate")
	vlan := fs.Int("vlan", 0, "802.1Q VLAN id to tag frames with (0 = untagged; needed to cross a VLAN trunk)")
	latency := fs.Bool("latency", false, "stamp a departure timestamp in every packet so the sink reports one-way delay")
	batch := fs.Int("batch", 0, "frames per send call (default 256). Lower it for latency runs: a full batch leaves in one burst, and the tail of that burst queues behind its own head")
	if err := fs.Parse(tailFlags(rest)); err != nil {
		return err
	}
	pos := positional(rest)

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
	dmac, err := parseMAC(*dstMAC)
	if err != nil {
		return fmt.Errorf("-dst-mac: %w", err)
	}
	pnum, err := trafficgen.ProtoNumber(*proto)
	if err != nil {
		return fmt.Errorf("-proto: %w", err)
	}
	if pnum != trafficgen.ProtoUDP && *family == 6 {
		return fmt.Errorf("-proto %s is IPv4 only", *proto)
	}
	if pnum != trafficgen.ProtoUDP && *pcapFile != "" {
		return fmt.Errorf("-proto and -pcap are mutually exclusive: a replay goes out verbatim")
	}
	if *newFlows < 0 {
		return fmt.Errorf("-new-flows-per-sec must not be negative")
	}
	cfg := trafficgen.GenConfig{
		PacketSize: *size, Flows: *flows, DstMAC: dmac, Family: byte(*family),
		SrcPort: uint16(*sport), SrcPortScatter: *sportScatter, DstPort: uint16(*dport),
		TTL: byte(*ttl), VLAN: uint16(*vlan), DstScatter: *dstScatter, PPS: pps, BPS: bps, Duration: *dur,
		Stamp: *latency, Batch: *batch, Proto: pnum, NewFlowsPerSec: *newFlows, NewSubscribersPerSec: *newSubs,
	}
	if *family == 6 {
		d6 := net.ParseIP(*dstIP)
		s6 := net.ParseIP(*srcIP)
		if d6 == nil || d6.To4() != nil || s6 == nil || s6.To4() != nil {
			return fmt.Errorf("-family 6 needs IPv6 -dst-ip/-src-ip (got %q / %q)", *dstIP, *srcIP)
		}
		copy(cfg.DstIP6[:], d6.To16())
		copy(cfg.SrcIP6[:], s6.To16())
	} else {
		if cfg.DstIP, err = parseIP4(*dstIP); err != nil {
			return err
		}
		if cfg.SrcIP, err = parseIP4(*srcIP); err != nil {
			return err
		}
	}
	if *pcapFile != "" {
		if *latency {
			return fmt.Errorf("-latency needs synthetic packets to stamp; a replayed capture goes out verbatim")
		}
		if cfg.Frames, err = trafficgen.ReadPcap(*pcapFile); err != nil {
			return err
		}
	}
	cfg.Loop = *loop
	setSrcMAC := func(iface string) error {
		var macErr error
		cfg.SrcMAC, macErr = ifaceMAC(iface)
		if macErr != nil && *srcMAC == "" {
			// Every backend here writes into a kernel socket, so a name with
			// no netdev is going to fail a few lines further down anyway --
			// but it used to get there with a zero source MAC quietly in
			// place, which is what a vfio-bound dpdk port looks like. Say
			// which part is missing instead.
			return fmt.Errorf("%s: %w (a port with no kernel netdev -- a vfio-bound dpdk device, "+
				"memif or vhost-user -- cannot be used here; give -src-mac and an interface the "+
				"kernel has, or generate from the far side)", iface, macErr)
		}
		if *srcMAC != "" {
			m, err := parseMAC(*srcMAC)
			if err != nil {
				return fmt.Errorf("-src-mac: %w", err)
			}
			cfg.SrcMAC = m
		}
		return nil
	}

	var g trafficgen.GenRunner
	var closer func() error
	var where, via string
	switch *backend {
	case "afpacket":
		if len(pos) != 1 {
			return fmt.Errorf("traffic gen <iface> [flags]")
		}
		if err := setSrcMAC(pos[0]); err != nil {
			return err
		}
		if *workers <= 1 {
			b, err := trafficgen.OpenAFPacket(pos[0], 0)
			if err != nil {
				return err
			}
			g, closer, where, via = trafficgen.NewGenerator(cfg, b), b.Close, pos[0], "afpacket"
			break
		}
		// N parallel TX sockets on the same interface, each its own goroutine
		// and core: the single-goroutine stamp+sendmmsg loop is the pps wall,
		// and the kernel's veth/NIC xmit is per-socket, so this scales the
		// generator until the LINK (or the DUT) is the limit rather than us.
		txs := make([]trafficgen.TxBackend, *workers)
		bks := make([]*trafficgen.AFPacketBackend, *workers)
		for i := range txs {
			b, err := trafficgen.OpenAFPacket(pos[0], 0)
			if err != nil {
				return err
			}
			txs[i], bks[i] = b, b
		}
		closer = func() error {
			for _, b := range bks {
				b.Close()
			}
			return nil
		}
		g, where, via = trafficgen.NewMultiGen(cfg, txs), pos[0], fmt.Sprintf("afpacket %dw", *workers)
	case "memif":
		if *socket == "" {
			return fmt.Errorf("backend memif needs -socket <master.sock>")
		}
		cfg.SrcMAC = [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
		if *srcMAC != "" {
			if cfg.SrcMAC, err = parseMAC(*srcMAC); err != nil {
				return fmt.Errorf("-src-mac: %w", err)
			}
		}
		b, err := trafficgen.OpenMemif(*socket, uint32(*id), *queues)
		if err != nil {
			return err
		}
		g, closer, where, via = trafficgen.NewGenerator(cfg, b), b.Close, *socket, "memif"
	case "afxdp":
		if len(pos) != 1 {
			return fmt.Errorf("traffic gen <iface> -backend afxdp [flags]")
		}
		if err := setSrcMAC(pos[0]); err != nil {
			return err
		}
		warnAFXDPAttach(pos[0], *zerocopy)
		fl, err := trafficgen.OpenAFXDPFleet(pos[0], false, *zerocopy, *affinity, *queues)
		if err != nil {
			return err
		}
		g, closer, where, via = trafficgen.NewMultiGen(cfg, fl.TxBackends()), fl.Close, pos[0], fmt.Sprintf("afxdp %dq", fl.NumQueues())
		// The placement is only observable after the workers have sent, and it
		// is the difference between 38 Mpps and line rate, so report it rather
		// than leaving the operator to infer it from /proc.
		go func() {
			select {
			case <-ctx.Done():
			case <-time.After(3 * time.Second):
				fmt.Fprintf(os.Stderr, "afxdp: worker CPUs %v (-1 = unpinned)\n", fl.PinnedCPUs())
			}
		}()
	case "dpdk":
		// A port the kernel need not own: a PCI address (vfio-bound) or the
		// kernel's name for a bifurcated one. The card's own MAC is the source
		// unless -src-mac says otherwise, since there may be no netdev to ask.
		if len(pos) != 1 {
			return fmt.Errorf("traffic gen <pci-address|iface> -backend dpdk [flags]")
		}
		fl, err := trafficgen.OpenDPDKFleet(pos[0], *queues, *affinity)
		if err != nil {
			return err
		}
		cfg.SrcMAC = fl.MAC()
		if *srcMAC != "" {
			if cfg.SrcMAC, err = parseMAC(*srcMAC); err != nil {
				fl.Close()
				return fmt.Errorf("-src-mac: %w", err)
			}
		}
		g, closer, where, via = trafficgen.NewMultiGen(cfg, fl.TxBackends()), fl.Close, pos[0], fmt.Sprintf("dpdk %s %dq", fl.Driver(), fl.NumQueues())
		go func() {
			select {
			case <-ctx.Done():
			case <-time.After(3 * time.Second):
				fmt.Fprintf(os.Stderr, "dpdk: worker CPUs %v (-1 = unpinned)\n", fl.PinnedCPUs())
			}
		}()
	default:
		return fmt.Errorf("unknown backend %q (afpacket|memif|afxdp|dpdk)", *backend)
	}
	defer closer()

	desc := fmt.Sprintf("size=%d flows=%d family=%d", *size, *flows, *family)
	if len(cfg.Frames) > 0 {
		desc = fmt.Sprintf("replay %s (%d frames, loop=%v)", *pcapFile, len(cfg.Frames), *loop)
	}
	fmt.Fprintf(os.Stderr, "traffic gen: %s via %s  %s  rate=%s  (Ctrl-C to stop)\n",
		where, via, desc, rateLabel(pps, bps))
	done := make(chan struct{})
	go progress(ctx, done, *interval, "TX", g.Sent, g.Bytes)
	start := time.Now()
	runErr := g.Run(ctx)
	close(done)
	elapsed := time.Since(start).Seconds()

	if asJSON {
		return printJSON(map[string]any{
			"sentPackets": g.Sent(), "sentBytes": g.Bytes(),
			"seconds": elapsed, "mpps": rate(g.Sent(), elapsed) / 1e6,
			"gbps": rate(g.Bytes(), elapsed) * 8 / 1e9,
		})
	}
	fmt.Printf("sent %d packets, %d bytes in %.1fs  (%.3f Mpps, %.3f Gbps)\n",
		g.Sent(), g.Bytes(), elapsed, rate(g.Sent(), elapsed)/1e6, rate(g.Bytes(), elapsed)*8/1e9)
	return runErr
}

func trafficSink(ctx context.Context, rest []string, asJSON bool) error {
	fs := flag.NewFlagSet("traffic sink", flag.ContinueOnError)
	backend := fs.String("backend", "afpacket", "afpacket|memif|afxdp")
	socket := fs.String("socket", "", "memif master socket (backend memif)")
	id := fs.Int("id", 0, "memif interface id")
	queues := fs.Int("queues", 1, "afxdp: NIC queues to drive in parallel (0 = all); memif: ring pairs to open")
	dur := fs.Duration("duration", 0, "run time (0 = until Ctrl-C)")
	interval := fs.Duration("interval", time.Second, "progress interval")
	zerocopy := fs.Bool("zerocopy", false, "afxdp: require native zero-copy")
	if err := fs.Parse(tailFlags(rest)); err != nil {
		return err
	}
	pos := positional(rest)

	var s trafficgen.SinkRunner
	var closer func() error
	var where, via string
	switch *backend {
	case "afpacket":
		if len(pos) != 1 {
			return fmt.Errorf("traffic sink <iface> [flags]")
		}
		b, err := trafficgen.OpenAFPacket(pos[0], 200*time.Millisecond)
		if err != nil {
			return err
		}
		s, closer, where, via = trafficgen.NewSink(b), b.Close, pos[0], "afpacket"
	case "memif":
		if *socket == "" {
			return fmt.Errorf("backend memif needs -socket <master.sock>")
		}
		b, err := trafficgen.OpenMemif(*socket, uint32(*id), *queues)
		if err != nil {
			return err
		}
		s, closer, where, via = trafficgen.NewSink(b), b.Close, *socket, "memif"
	case "afxdp":
		if len(pos) != 1 {
			return fmt.Errorf("traffic sink <iface> -backend afxdp [flags]")
		}
		warnAFXDPAttach(pos[0], *zerocopy)
		fl, err := trafficgen.OpenAFXDPFleet(pos[0], true, *zerocopy, true, *queues)
		if err != nil {
			return err
		}
		s, closer, where, via = trafficgen.NewMultiSink(fl.RxBackends()), fl.Close, pos[0], fmt.Sprintf("afxdp %dq", fl.NumQueues())
	default:
		return fmt.Errorf("unknown backend %q (afpacket|memif|afxdp)", *backend)
	}
	defer closer()

	fmt.Fprintf(os.Stderr, "traffic sink: %s via %s  (Ctrl-C to stop)\n", where, via)
	done := make(chan struct{})
	go progress(ctx, done, *interval, "RX", s.Received, s.Bytes)
	runErr := s.Run(ctx, *dur)
	close(done)

	// Average the rate over the window traffic actually flowed (first frame to
	// last), not the whole sink runtime — otherwise idle time before the
	// generator started or after it stopped drags the average down.
	secs := s.ActiveSeconds()
	if secs <= 0 {
		secs = 1
	}
	lat := s.Latency()
	if asJSON {
		out := map[string]any{
			"recvPackets": s.Received(), "recvBytes": s.Bytes(),
			"loss": s.Loss(), "dup": s.Dup(), "reorder": s.Reorder(), "corrupt": s.Corrupt(),
			"activeSeconds": s.ActiveSeconds(), "mpps": rate(s.Received(), secs) / 1e6,
			"gbps": rate(s.Bytes(), secs) * 8 / 1e9,
		}
		// Only present when the generator stamped timestamps, so a consumer can
		// tell "no latency data" from "zero latency".
		if lat.Measured() {
			out["latency"] = map[string]any{
				"samples": lat.Count, "clockSkewed": lat.Skewed(),
				"minNs": lat.Min.Nanoseconds(), "p50Ns": lat.P50.Nanoseconds(),
				"p95Ns": lat.P95.Nanoseconds(), "p99Ns": lat.P99.Nanoseconds(),
				"p999Ns": lat.P999.Nanoseconds(), "maxNs": lat.Max.Nanoseconds(),
			}
		}
		return printJSON(out)
	}
	fmt.Printf("recv %d packets, %d bytes in %.1fs active  (%.3f Mpps, %.3f Gbps)\n",
		s.Received(), s.Bytes(), s.ActiveSeconds(), rate(s.Received(), secs)/1e6, rate(s.Bytes(), secs)*8/1e9)
	fmt.Printf("loss=%d  dup=%d  reorder=%d  corrupt=%d\n", s.Loss(), s.Dup(), s.Reorder(), s.Corrupt())
	if lat.Measured() {
		fmt.Printf("latency  min %v  p50 %v  p95 %v  p99 %v  p99.9 %v  max %v  (%d samples)\n",
			lat.Min, lat.P50, lat.P95, lat.P99, lat.P999, lat.Max, lat.Count)
		if lat.Skewed() {
			fmt.Printf("         %d packets arrived before they were sent: the two clocks disagree, so every\n"+
				"         figure above carries that offset. The spread (p99 against min) is still good.\n", lat.Negative)
		}
	}
	return runErr
}

// warnAFXDPAttach tells the user why the next few seconds look frozen: attaching
// the XDP program bounces the link (longer with zero-copy), and teractl waits
// for it to come back before counting.
func warnAFXDPAttach(iface string, zeroCopy bool) {
	zc := ""
	if zeroCopy {
		zc = " (zero-copy)"
	}
	fmt.Fprintf(os.Stderr, "afxdp: attaching XDP program to %s%s. The link will flap; waiting up to 20s for it to come back up...\n", iface, zc)
}

// progress prints an instantaneous rate line (delta since the last tick) to
// stderr every interval until done or ctx is cancelled.
func progress(ctx context.Context, done <-chan struct{}, interval time.Duration, label string, pkts, bytes func() uint64) {
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	var lastP, lastB uint64
	lastT := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case now := <-t.C:
			p, b := pkts(), bytes()
			dt := now.Sub(lastT).Seconds()
			if dt <= 0 {
				continue
			}
			fmt.Fprintf(os.Stderr, "%s  %12d pkts  %8.3f Mpps  %7.3f Gbps\n",
				label, p, float64(p-lastP)/dt/1e6, float64(b-lastB)*8/dt/1e9)
			lastP, lastB, lastT = p, b, now
		}
	}
}

func rate(n uint64, seconds float64) float64 {
	if seconds <= 0 {
		return 0
	}
	return float64(n) / seconds
}

func rateLabel(pps, bps uint64) string {
	switch {
	case pps > 0:
		return fmt.Sprintf("%d pps", pps)
	case bps > 0:
		return fmt.Sprintf("%d bps", bps)
	}
	return "unlimited"
}

// parseRate parses "1000", "100k", "1.5m", "10g" (k/m/g = ×1000, decimal).
func parseRate(s string) (uint64, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "g"):
		mult, s = 1e9, s[:len(s)-1]
	case strings.HasSuffix(s, "m"):
		mult, s = 1e6, s[:len(s)-1]
	case strings.HasSuffix(s, "k"):
		mult, s = 1e3, s[:len(s)-1]
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return 0, err
	}
	return uint64(v * mult), nil
}

func parseMAC(s string) ([6]byte, error) {
	var m [6]byte
	hw, err := net.ParseMAC(s)
	if err != nil {
		return m, err
	}
	if len(hw) != 6 {
		return m, fmt.Errorf("not a 6-byte MAC: %s", s)
	}
	copy(m[:], hw)
	return m, nil
}

func ifaceMAC(name string) ([6]byte, error) {
	var m [6]byte
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return m, err
	}
	if len(ifi.HardwareAddr) != 6 {
		return m, fmt.Errorf("interface %s has no MAC", name)
	}
	copy(m[:], ifi.HardwareAddr)
	return m, nil
}

func parseIP4(s string) (uint32, error) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return 0, fmt.Errorf("bad IP %q", s)
	}
	v4 := ip.To4()
	if v4 == nil {
		return 0, fmt.Errorf("not an IPv4 address: %s", s)
	}
	return binary.BigEndian.Uint32(v4), nil
}
