// xdpsink is the Stage C destination-side packet counter: an AF_XDP
// receive-and-drop sink (adapted from go-afxdp's examples/drop) that takes
// every packet on the interface into userspace and discards it, so the
// destination kernel's network stack never caps or distorts the delivered
// packet rate. One goroutine per RX queue; per-queue counters; NIC-level
// rx_missed tracked so "wire faster than sink" is visible rather than
// silent. Requires root.
//
//	xdpsink -iface eno2 -queues 4 -duration 20s
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	xdp "github.com/atoonk/go-afxdp"
)

func main() {
	iface := flag.String("iface", "", "interface to sink (required)")
	queues := flag.Int("queues", 0, "RX queues to bind (0 = all)")
	duration := flag.Duration("duration", 0, "stop after this long (0 = until interrupt)")
	interval := flag.Duration("interval", time.Second, "progress print interval (0 = quiet)")
	flag.Parse()
	if *iface == "" {
		fmt.Fprintln(os.Stderr, "-iface is required")
		os.Exit(2)
	}

	fleet, err := xdp.Open(*iface,
		xdp.WithFilter(xdp.MatchAll()),
		xdp.WithQueues(*queues),
		xdp.WithReceiveHeavy(),
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer fleet.Close()
	if !fleet.WaitLinkUp(20 * time.Second) {
		fmt.Fprintln(os.Stderr, "warning: link not up after XDP attach")
	}

	nq := fleet.NumQueues()
	pkts := make([]atomic.Uint64, nq)
	bytes := make([]atomic.Uint64, nq)
	for i, sock := range fleet.Sockets() {
		go func(i int, sock *xdp.Socket) {
			for {
				sock.Fill(sock.NumFreeFillSlots())
				n, err := sock.Poll(-1)
				if err != nil {
					return
				}
				descs := sock.Receive(n)
				var b uint64
				for _, d := range descs {
					b += uint64(d.Len)
				}
				pkts[i].Add(uint64(len(descs)))
				bytes[i].Add(b)
				sock.Recycle(descs)
			}
		}(i, sock)
	}

	missed0 := nicMissed(*iface)
	start := time.Now()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	var tick <-chan time.Time
	if *interval > 0 {
		t := time.NewTicker(*interval)
		defer t.Stop()
		tick = t.C
	}
	var deadline <-chan time.Time
	if *duration > 0 {
		deadline = time.After(*duration)
	}
	var lastTotal uint64
	lastT := start
loop:
	for {
		select {
		case <-sig:
			break loop
		case <-deadline:
			break loop
		case now := <-tick:
			var tot uint64
			for i := range pkts {
				tot += pkts[i].Load()
			}
			fmt.Printf("  %.3f Mpps\n", float64(tot-lastTotal)/now.Sub(lastT).Seconds()/1e6)
			lastTotal, lastT = tot, now
		}
	}
	elapsed := time.Since(start)

	var totP, totB uint64
	perQ := make([]string, nq)
	for i := range pkts {
		p := pkts[i].Load()
		totP += p
		totB += bytes[i].Load()
		perQ[i] = fmt.Sprintf("q%d=%d", i, p)
	}
	missed := nicMissed(*iface) - missed0
	// machine-readable summary line for the harness:
	fmt.Printf("SINK pkts=%d bytes=%d mpps=%.3f nic_missed=%d queues=%d elapsed=%.1fs [%s]\n",
		totP, totB, float64(totP)/elapsed.Seconds()/1e6, missed, nq,
		elapsed.Seconds(), strings.Join(perQ, " "))
}

// nicMissed reads rx_missed_errors: packets the wire delivered but the NIC
// dropped because RX descriptors ran out — i.e. this sink not keeping up.
func nicMissed(iface string) uint64 {
	out, err := exec.Command("ethtool", "-S", iface).Output()
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 2 && (f[0] == "rx_missed_errors:" || f[0] == "rx_missed:") {
			v, _ := strconv.ParseUint(f[1], 10, 64)
			return v
		}
	}
	return 0
}
