// Receiver counts packets arriving on an interface via batched AF_PACKET
// reads, reporting rate once per second. It also checks whether packets look
// forwarder-rewritten (IPv4 TTL 63). Requires root.
//
//	sudo go run ./examples/receiver -iface dveth0
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
)

func main() {
	var (
		iface    = flag.String("iface", "", "interface to receive on (required)")
		duration = flag.Duration("duration", 0, "stop after this long (0 = until interrupt)")
	)
	flag.Parse()
	if *iface == "" {
		fmt.Fprintln(os.Stderr, "-iface is required")
		os.Exit(2)
	}
	h, err := afpacket.Open(*iface)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer h.Close()
	h.SetTimeout(200 * time.Millisecond)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	bufs := make([][]byte, 256)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	lens := make([]int, 256)

	start := time.Now()
	var deadline time.Time
	if *duration > 0 {
		deadline = start.Add(*duration)
	}
	total, bytes, rewritten := uint64(0), uint64(0), uint64(0)
	lastPrint, lastTotal := start, uint64(0)
	for {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			break
		}
		select {
		case <-sig:
			goto out
		default:
		}
		n := h.Receive(bufs, lens)
		for i := 0; i < n; i++ {
			total++
			bytes += uint64(lens[i])
			p := bufs[i]
			if lens[i] >= 34 && p[12] == 0x08 && p[13] == 0x00 && p[14+8] == 63 {
				rewritten++
			}
		}
		if now := time.Now(); now.Sub(lastPrint) >= time.Second {
			pps := float64(total-lastTotal) / now.Sub(lastPrint).Seconds()
			fmt.Printf("  %.2f Mpps (total %d, rewritten %d)\n", pps/1e6, total, rewritten)
			lastPrint, lastTotal = now, total
		}
	}
out:
	elapsed := time.Since(start)
	fmt.Printf("received %d packets (%d bytes) in %s: %.2f Mpps avg, %d TTL-rewritten\n",
		total, bytes, elapsed.Round(time.Millisecond),
		float64(total)/elapsed.Seconds()/1e6, rewritten)
}
