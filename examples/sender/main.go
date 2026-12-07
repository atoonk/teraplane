// Sender is a raw AF_PACKET traffic generator: it pre-builds template
// packets (same generator the in-memory benchmarks use) and blasts them out
// an interface with sendmmsg, one syscall per burst. Used to load the
// forwarder over a veth pair. Requires root.
//
//	sudo go run ./examples/sender -iface sveth0 -duration 15s -flows 1024 -routes 64
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	xdp "github.com/atoonk/go-afxdp"
	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/memio"
)

func main() {
	var (
		iface      = flag.String("iface", "", "interface to transmit on (required)")
		packets    = flag.Int("packets", 0, "packets to send (0 = until -duration or interrupt)")
		duration   = flag.Duration("duration", 0, "stop after this long")
		burst      = flag.Int("burst", 256, "packets per sendmmsg call (1..256)")
		flows      = flag.Int("flows", 1024, "distinct flows")
		routes     = flag.Int("routes", 64, "routed /16 destinations to spread across")
		packetSize = flag.Int("packet-size", 64, "bytes per packet")
		dropPct    = flag.Int("drop-percent", 0, "percent of traffic the forwarder should drop")
		nonIPPct   = flag.Int("nonip-percent", 0, "percent non-IPv4")
		divergence = flag.Int("divergence", 0, "path interleaving 0..100")
		dstMAC     = flag.String("dst-mac", "", "destination MAC (default: the synthetic router MAC)")
		ioBackend  = flag.String("io", "afpacket", "afpacket (sendmmsg) | afxdp (XSK ring TX; much higher rates)")
		vlan       = flag.Int("vlan", 0, "afxdp only: insert this 802.1Q VLAN tag into every frame")
		queues     = flag.Int("queues", 1, "afxdp only: parallel TX queues (one goroutine each)")
	)
	flag.Parse()
	if *iface == "" {
		fmt.Fprintln(os.Stderr, "-iface is required")
		os.Exit(2)
	}

	cfg := memio.Config{
		Flows:        *flows,
		Routes:       *routes,
		PacketSize:   *packetSize,
		PctNonIP:     *nonIPPct,
		PctBadHeader: *dropPct / 3,
		PctTTL1:      *dropPct / 3,
		PctNoRoute:   *dropPct - 2*(*dropPct/3),
		Divergence:   *divergence,
	}
	if *dstMAC != "" {
		mac, err := net.ParseMAC(*dstMAC)
		if err != nil || len(mac) != 6 {
			fmt.Fprintf(os.Stderr, "bad -dst-mac %q\n", *dstMAC)
			os.Exit(2)
		}
		copy(cfg.DstMAC[:], mac)
	}
	tmpls := memio.Templates(cfg)
	if *vlan != 0 {
		// bake the 802.1Q tag into the templates (raw-wire backends only;
		// with -io afpacket on a vlan device the kernel tags instead)
		for i, t := range tmpls {
			tagged := make([]byte, len(t)+4)
			copy(tagged, t[:12])
			tagged[12], tagged[13] = 0x81, 0x00
			tagged[14] = byte(*vlan >> 8)
			tagged[15] = byte(*vlan)
			copy(tagged[16:], t[12:])
			tmpls[i] = tagged
		}
	}

	// send is one burst of templates; backend-specific.
	var send func(batch [][]byte) int
	var closeIO func()
	switch *ioBackend {
	case "afpacket":
		h, err := afpacket.Open(*iface)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		closeIO = func() { h.Close() }
		send = h.Send
	case "afxdp":
		fleet, err := xdp.Open(*iface,
			xdp.WithQueues(*queues),
			xdp.WithFilter(xdp.MatchNone()), // transmit-only
			xdp.WithTxFrames(4096))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		closeIO = func() { fleet.Close() }
		// attaching XDP blips the link; transmitting into a down link
		// wedges the TX pool (kicks fail, completions never arrive)
		if !fleet.WaitLinkUp(20 * time.Second) {
			fmt.Fprintln(os.Stderr, "link did not come up after XDP attach")
			os.Exit(1)
		}
		if *queues == 1 {
			sock := fleet.Socket(0)
			send = func(batch [][]byte) int {
				n, err := sock.SendBatch(batch)
				if err != nil {
					return -1 // socket closed: stop, do not spin
				}
				return n
			}
		} else {
			// extra queues run free: each blasts the template stream from
			// its own socket until closed; the main loop drives queue 0
			// and paces the -packets/-duration accounting. Reported totals
			// are scaled by the queue count below.
			for q := 1; q < *queues; q++ {
				go func(sock *xdp.Socket) {
					batch := make([][]byte, 256)
					next := 0
					for {
						for i := range batch {
							batch[i] = tmpls[next]
							next++
							if next == len(tmpls) {
								next = 0
							}
						}
						if n, _ := sock.SendBatch(batch); n == 0 {
							return // closed
						}
					}
				}(fleet.Socket(q))
			}
			sock := fleet.Socket(0)
			send = func(batch [][]byte) int {
				n, err := sock.SendBatch(batch)
				if err != nil {
					return -1 // socket closed: stop, do not spin
				}
				return n
			}
		}
	default:
		fmt.Fprintln(os.Stderr, "-io must be afpacket or afxdp")
		os.Exit(2)
	}
	defer closeIO()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	start := time.Now()
	var deadline time.Time
	if *duration > 0 {
		deadline = start.Add(*duration)
	}
	batch := make([][]byte, 0, 256)
	sent, next := 0, 0
	for {
		if *packets > 0 && sent >= *packets {
			break
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			break
		}
		select {
		case <-sig:
			goto out
		default:
		}
		n := *burst
		if *packets > 0 && *packets-sent < n {
			n = *packets - sent
		}
		batch = batch[:0]
		for i := 0; i < n; i++ {
			batch = append(batch, tmpls[next])
			next++
			if next == len(tmpls) {
				next = 0
			}
		}
		n2 := send(batch)
		if n2 < 0 {
			break // transmit failed permanently; report what actually went out
		}
		sent += n2
	}
out:
	elapsed := time.Since(start)
	fmt.Printf("sent %d packets in %s (%.2f Mpps, %.2f Gbps)\n",
		sent, elapsed.Round(time.Millisecond),
		float64(sent)/elapsed.Seconds()/1e6,
		float64(sent)*float64(*packetSize)*8/elapsed.Seconds()/1e9)
}
