// Command forwarder runs the in-memory IPv4 forwarding pipeline in scalar or
// vector mode and reports throughput, per-node statistics, and drop counters.
//
// Example:
//
//	go run ./cmd/forwarder -mode vector -packets 10000000 -frame-size 256 -flows 1024
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"runtime/pprof"
	"strings"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

func main() {
	var (
		mode       = flag.String("mode", "vector", "scalar|vector")
		packets    = flag.Int("packets", 10_000_000, "packets to process")
		frameSize  = flag.Int("frame-size", 256, "packets per input frame (1..256)")
		packetSize = flag.Int("packet-size", 64, "bytes per packet (>= 34)")
		flows      = flag.Int("flows", 1024, "distinct flows")
		routes     = flag.Int("routes", 64, "installed /16 routes")
		outputs    = flag.Int("outputs", 4, "output interfaces")
		dropPct    = flag.Int("drop-percent", 0, "percent of traffic that gets dropped (split across bad-header/ttl/no-route)")
		nonIPPct   = flag.Int("nonip-percent", 0, "percent of traffic that is non-IPv4")
		divergence = flag.Int("divergence", 0, "path interleaving 0 (sorted runs) .. 100 (shuffled)")
		poolSize   = flag.Int("pool", 8192, "packet buffers in the pool")
		statsEvery = flag.Duration("stats-interval", 0, "periodic stats print interval (0 = off)")
		traceN     = flag.Int("trace", 0, "record the graph path of the first N packets")
		cpuProfile = flag.String("cpuprofile", "", "write CPU profile to file")
		memProfile = flag.String("memprofile", "", "write heap profile to file")
		rxIface    = flag.String("rx-iface", "", "AF_PACKET receive interface (default: in-memory traffic)")
		txIface    = flag.String("tx-iface", "", "AF_PACKET transmit interface (default: same as -rx-iface)")
		duration   = flag.Duration("duration", 0, "stop after this long (useful with -rx-iface; 0 = packet-count limit only)")
	)
	flag.Parse()
	if *mode != "scalar" && *mode != "vector" {
		fmt.Fprintln(os.Stderr, "-mode must be scalar or vector")
		os.Exit(2)
	}
	if most := dataplane.MinBufSize - dataplane.Headroom; *rxIface == "" && *packetSize > most {
		fmt.Fprintf(os.Stderr, "-packet-size %d is more than a buffer has room for, which is %d\n", *packetSize, most)
		os.Exit(2)
	}

	dp := dataplane.NewForwarder(dataplane.Config{
		PoolSize: *poolSize,
		Routes:   *routes,
		Outputs:  *outputs,
	})
	var src dataplane.Source
	live := *rxIface != ""
	if live {
		rxh, err := afpacket.Open(*rxIface)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer rxh.Close()
		rxh.SetTimeout(500 * time.Millisecond)
		src = rxh
		txName := *txIface
		if txName == "" || txName == *rxIface {
			dp.Sink = rxh
		} else {
			txh, err := afpacket.Open(txName)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			defer txh.Close()
			dp.Sink = txh
		}
	} else {
		src = memio.New(memio.Config{
			Flows:        *flows,
			Routes:       *routes,
			PacketSize:   *packetSize,
			PctNonIP:     *nonIPPct,
			PctBadHeader: *dropPct / 3,
			PctTTL1:      *dropPct / 3,
			PctNoRoute:   *dropPct - 2*(*dropPct/3),
			Divergence:   *divergence,
		})
	}
	if *traceN > 0 {
		dp.ArmTrace(*traceN)
	}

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

	var msBefore runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&msBefore)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)

	start := time.Now()
	var deadline time.Time
	if *duration > 0 {
		deadline = start.Add(*duration)
	}
	lastPrint, lastPkts := start, 0
	done := 0
	chunk := 1 << 16
	if live {
		chunk = 16 * *frameSize // keep deadline/signal checks responsive at low rates
	}
	for {
		if *packets > 0 && done >= *packets {
			break
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			break
		}
		select {
		case <-sig:
			goto summary
		default:
		}
		want := chunk
		if *packets > 0 {
			if r := *packets - done; r < want {
				want = r
			}
		}
		n := run(src, *frameSize, want)
		if n == 0 {
			if !live {
				break // in-memory source dry (pool exhaustion)
			}
			continue // idle interface: re-check deadline/signal
		}
		done += n
		if *statsEvery > 0 {
			if now := time.Now(); now.Sub(lastPrint) >= *statsEvery {
				pps := float64(done-lastPkts) / now.Sub(lastPrint).Seconds()
				fmt.Printf("  ... %s packets, %.2f Mpps\n", commas(done), pps/1e6)
				lastPrint, lastPkts = now, done
			}
		}
	}
summary:
	elapsed := time.Since(start)

	var msAfter runtime.MemStats
	runtime.ReadMemStats(&msAfter)

	if *memProfile != "" {
		f, err := os.Create(*memProfile)
		if err == nil {
			pprof.WriteHeapProfile(f)
			f.Close()
		}
	}

	dropped := uint64(0)
	for _, d := range dp.Drops {
		dropped += d
	}
	pps := float64(done) / elapsed.Seconds()

	fmt.Printf("\n")
	fmt.Printf("Mode:        %14s\n", *mode)
	fmt.Printf("Packets:     %14s\n", commas(done))
	fmt.Printf("Forwarded:   %14s\n", commas(int(dp.TxPackets)))
	fmt.Printf("Dropped:     %14s\n", commas(int(dropped)))
	fmt.Printf("Frame size:  %14d\n", *frameSize)
	fmt.Printf("Packet size: %14d\n", *packetSize)
	fmt.Printf("Elapsed:     %14s\n", elapsed.Round(time.Millisecond))
	fmt.Printf("Throughput:  %11.2f Mpps\n", pps/1e6)
	fmt.Printf("Bandwidth:   %11.2f Gbps (forwarded, excl. preamble/IFG)\n",
		float64(dp.TxBytes)*8/elapsed.Seconds()/1e9)
	fmt.Printf("Allocations: %14s (%s bytes) during run\n",
		commas(int(msAfter.Mallocs-msBefore.Mallocs)),
		commas(int(msAfter.TotalAlloc-msBefore.TotalAlloc)))

	if *mode == "vector" {
		fmt.Printf("\n%-16s %14s %14s %14s\n", "Node", "Calls", "Vectors", "Vectors/Call")
		for i := range dp.Nodes {
			n := &dp.Nodes[i]
			if n.Calls == 0 {
				continue
			}
			fmt.Printf("%-16s %14s %14s %14.1f\n",
				n.Name, commas(int(n.Calls)), commas(int(n.Vectors)),
				float64(n.Vectors)/float64(n.Calls))
		}
	}

	if dropped > 0 {
		fmt.Printf("\nDrops by reason:\n")
		for code, c := range dp.Drops {
			if c > 0 {
				fmt.Printf("  %-14s %14s\n", dataplane.ErrorNames[code], commas(int(c)))
			}
		}
	}
	if nonzero(dp.TxPerIf) > 1 {
		fmt.Printf("\nPackets per output interface:\n")
		for i, c := range dp.TxPerIf {
			if c > 0 {
				fmt.Printf("  if%-3d %14s\n", i, commas(int(c)))
			}
		}
	}
	if len(dp.Traces) > 0 {
		fmt.Printf("\nPacket traces:\n")
		for i, t := range dp.Traces {
			fmt.Printf("  pkt %d: %s\n", i, strings.Join(t, " -> "))
		}
	}
}

func nonzero(v []uint64) int {
	n := 0
	for _, c := range v {
		if c > 0 {
			n++
		}
	}
	return n
}

func commas(n int) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	pre := len(s) % 3
	if pre > 0 {
		b.WriteString(s[:pre])
	}
	for i := pre; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}
