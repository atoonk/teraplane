// memstack-loadgen: a traffic generator + sink built on the memstack SDK,
// demonstrating the fast tier at each API layer. The point of the ladder is
// honesty about where cycles go: memif itself is ~20 Mpps; what an app sees
// depends on which layer it talks to.
//
//	-mode raw   level 1: the app builds Ethernet/IP/UDP frames itself and uses
//	            SendFrames / Config.RawTap. The embedded netstack still answers
//	            ARP, so the daemon resolves the app without static neighbors,
//	            and ResolveLinkAddr gives the app its next-hop MAC. This is the
//	            packet-engine (CNF) shape.
//	-mode udp   level 2: ordinary sockets; every datagram traverses the
//	            netstack UDP path. This is the relinked-app shape.
//
// (level-2 TCP is measured by examples/memstack-demo /bulk.)
//
//	loadgen sink  -socket /run/m1.sock -addr 10.244.1.2/24 -gw 10.244.1.1 -mode raw
//	loadgen blast -socket /run/m0.sock -addr 10.244.0.2/24 -gw 10.244.0.1 -mode raw \
//	    -dst 10.244.1.2 -size 64 -duration 10s
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/internal/memstack"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: memstack-loadgen blast|sink [flags]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	socket := fs.String("socket", "", "memif master socket path")
	id := fs.Uint("id", 0, "memif interface id")
	addrS := fs.String("addr", "", "this app's address, e.g. 10.244.0.2/24")
	gwS := fs.String("gw", "", "gateway (the daemon's interface address)")
	mode := fs.String("mode", "raw", "raw | udp")
	dstS := fs.String("dst", "", "blast: destination IP")
	size := fs.Int("size", 64, "blast: frame bytes incl. Ethernet header")
	burst := fs.Int("burst", 256, "blast raw: frames per SendFrames call")
	dur := fs.Duration("duration", 10*time.Second, "run time")
	dportF := fs.Int("dport", 7777, "UDP destination port (blast sends to it, sink counts it)")
	pps := fs.Int("pps", 0, "blast raw: target packets/sec (0 = unlimited)")
	fs.Parse(os.Args[2:])
	dport := uint16(*dportF)

	addr, err := netip.ParsePrefix(*addrS)
	if err != nil {
		die("-addr: %v", err)
	}
	gw, err := netip.ParseAddr(*gwS)
	if err != nil {
		die("-gw: %v", err)
	}

	var rx atomic.Uint64
	cfg := memstack.Config{Socket: *socket, ID: uint32(*id), Addr: addr, Gateway: gw, BusyPoll: true}
	if os.Args[1] == "sink" && *mode == "raw" {
		// level-1 RX: count our UDP flow before the netstack sees it; ARP and
		// everything else still fall through to the stack.
		cfg.RawTap = func(f []byte) bool {
			if len(f) >= 42 && f[12] == 0x08 && f[13] == 0x00 && f[23] == 17 &&
				binary.BigEndian.Uint16(f[36:38]) == dport {
				rx.Add(1)
				return true
			}
			return false
		}
	}
	n, err := memstack.Attach(cfg)
	if err != nil {
		die("attach: %v", err)
	}
	defer n.Close()
	fmt.Fprintf(os.Stderr, "%s attached %s via %s mode=%s\n", os.Args[1], addr, *socket, *mode)

	switch os.Args[1] {
	case "sink":
		sink(n, *mode, &rx, *dur, dport)
	case "blast":
		dst, err := netip.ParseAddr(*dstS)
		if err != nil {
			die("-dst: %v", err)
		}
		blast(n, *mode, addr.Addr(), gw, dst, *size, *burst, *dur, dport, *pps)
	default:
		die("unknown role %q", os.Args[1])
	}
}

func sink(n *memstack.Net, mode string, rx *atomic.Uint64, dur time.Duration, dport uint16) {
	if mode == "udp" {
		// level-2 RX: a bound UDP socket; every datagram traverses the netstack.
		l, err := n.ListenUDP(dport)
		if err != nil {
			die("listen udp: %v", err)
		}
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, _, err := l.ReadFrom(buf); err != nil {
					return
				}
				rx.Add(1)
			}
		}()
	}
	stop := time.After(dur + 5*time.Second)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	tick := time.NewTicker(time.Second)
	last := uint64(0)
	for {
		select {
		case <-tick.C:
			cur := rx.Load()
			fmt.Printf("RX %12d pkts  %8.3f Mpps\n", cur, float64(cur-last)/1e6)
			last = cur
		case <-stop:
			fmt.Printf("total RX %d pkts\n", rx.Load())
			return
		case <-sig:
			fmt.Printf("total RX %d pkts\n", rx.Load())
			return
		}
	}
}

func blast(n *memstack.Net, mode string, src netip.Addr, gw, dst netip.Addr, size, burst int, dur time.Duration, dport uint16, pps int) {
	end := time.Now().Add(dur)
	sent := uint64(0)
	t0 := time.Now()
	switch mode {
	case "udp":
		c, err := n.DialUDP(netip.AddrPortFrom(dst, dport))
		if err != nil {
			die("dial udp: %v", err)
		}
		payload := make([]byte, max(size-42, 1)) // approximate wire size
		for time.Now().Before(end) {
			for i := 0; i < 64; i++ { // check the clock every 64 writes
				if _, err := c.Write(payload); err != nil {
					die("write: %v", err)
				}
				sent++
			}
		}
	case "raw":
		gwMAC, err := n.ResolveLinkAddr(gw, 3*time.Second)
		if err != nil {
			die("resolve gw: %v", err)
		}
		fmt.Fprintf(os.Stderr, "gw %s is %s (resolved by the embedded netstack's ARP)\n", gw, gwMAC)
		tmpl := buildUDPFrame(gwMAC, n.MAC(), src, dst, size, dport)
		for time.Now().Before(end) {
			got := n.SendFrames(burst, func(_ int, buf []byte) int {
				return copy(buf, tmpl)
			})
			sent += uint64(got)
			if got == 0 {
				// ring momentarily full: let the poller/peer make progress
				continue
			}
			if pps > 0 {
				// paced by busy-wait, burst-granular: sleeping would bunch
				// frames into ring-sized line-rate slams (observed: 2048-slot
				// rings overflow through the chain); spinning keeps the
				// inter-burst gap smooth at the cost of the gen's own core.
				for float64(sent)/time.Since(t0).Seconds() > float64(pps) {
					runtime.Gosched()
				}
			}
		}
	default:
		die("unknown mode %q", mode)
	}
	el := time.Since(t0)
	fmt.Printf("TX %d pkts in %v  (%.3f Mpps, %.2f Gbit/s)\n",
		sent, el.Round(time.Millisecond), float64(sent)/el.Seconds()/1e6,
		float64(sent)*float64(size)*8/el.Seconds()/1e9)
}

// buildUDPFrame crafts eth/ipv4/udp with a valid IP checksum (UDP csum 0).
func buildUDPFrame(dstMAC, srcMAC net.HardwareAddr, src, dst netip.Addr, size int, dport uint16) []byte {
	if size < 42 {
		size = 42
	}
	f := make([]byte, size)
	copy(f[0:6], dstMAC)
	copy(f[6:12], srcMAC)
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ip := f[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(size-14))
	ip[8] = 64
	ip[9] = 17
	s4, d4 := src.As4(), dst.As4()
	copy(ip[12:16], s4[:])
	copy(ip[16:20], d4[:])
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))
	binary.BigEndian.PutUint16(f[34:36], 12345)
	binary.BigEndian.PutUint16(f[36:38], dport)
	binary.BigEndian.PutUint16(f[38:40], uint16(size-34))
	return f
}

func ipChecksum(h []byte) uint16 {
	var s uint32
	for i := 0; i < len(h); i += 2 {
		if i == 10 {
			continue
		}
		s += uint32(binary.BigEndian.Uint16(h[i : i+2]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func die(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+f+"\n", a...)
	os.Exit(1)
}
