// Package benchmarks holds the end-to-end scalar-vs-vector comparisons.
// Per-stage microbenchmarks and design probes live in internal/dataplane's
// own bench files (they need unexported helpers).
//
// One benchmark op == one packet, so ns/op is nanoseconds per packet; the
// Mpps metric is derived from the same numbers. Template generation happens
// in setup, outside the timed region; the timed region includes the source's
// template->buffer copy ("RX DMA"), identically for both modes.
package benchmarks

import (
	"fmt"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

const pktSize = 64

type pattern struct {
	name    string
	routes  int
	outputs int
	cfg     memio.Config
}

// The drop/proto mix used by the homogeneous-vs-divergent pair: 60% of
// packets forward, 40% leave the happy path at four different nodes.
func mixCfg(divergence int) memio.Config {
	return memio.Config{
		Flows: 1024, Routes: 64, PacketSize: pktSize,
		PctNonIP: 10, PctBadHeader: 10, PctTTL1: 10, PctNoRoute: 10,
		Divergence: divergence,
	}
}

var patterns = []pattern{
	// 1. every packet: same route, same output, same path
	{"uniform", 1, 1, memio.Config{Flows: 256, Routes: 1, PacketSize: pktSize}},
	// 2. several routes and output interfaces, all forwarded
	{"multiroute", 64, 8, memio.Config{Flows: 1024, Routes: 64, PacketSize: pktSize}},
	// 3. IPv4 + 20% non-IPv4, interleaved
	{"mixedproto", 64, 8, memio.Config{Flows: 1024, Routes: 64, PacketSize: pktSize,
		PctNonIP: 20, Divergence: 100}},
	// 4. forwarded + 20% drops spread over three drop points, interleaved
	{"drops", 64, 8, memio.Config{Flows: 1024, Routes: 64, PacketSize: pktSize,
		PctBadHeader: 5, PctTTL1: 5, PctNoRoute: 10, Divergence: 100}},
	// 5. many distinct flows over many routes (FIB/data cache pressure)
	{"manyflows", 4096, 8, memio.Config{Flows: 65536, Routes: 4096, PacketSize: pktSize,
		Templates: 65536}},
	// 7. worst-case mix arranged in homogeneous runs (best case for batching)
	{"mix-sorted", 64, 8, mixCfg(0)},
	// 8. same mix fully interleaved (worst case for batching)
	{"mix-shuffled", 64, 8, mixCfg(100)},
}

func runPipeline(b *testing.B, mode string, frameSize int, p pattern) {
	dp := dataplane.NewForwarder(dataplane.Config{Routes: p.routes, Outputs: p.outputs})
	src := memio.New(p.cfg)
	run := dp.RunVector
	if mode == "scalar" {
		run = dp.RunScalar
	}
	run(src, frameSize, 20_000) // warmup: frame/pending pools, caches
	b.ReportAllocs()
	b.ResetTimer()
	if n := run(src, frameSize, b.N); n != b.N {
		b.Fatalf("processed %d of %d packets", n, b.N)
	}
	b.StopTimer()
	reportRates(b, b.N, pktSize)
}

// reportRates emits networking-dialect throughput: Mpps and Gbps (bits/s of
// L2 frame bytes — no preamble/IFG), instead of testing's bytes-based MB/s.
func reportRates(b *testing.B, pkts int, frameBytes int64) {
	s := b.Elapsed().Seconds()
	b.ReportMetric(float64(pkts)/s/1e6, "Mpps")
	b.ReportMetric(float64(pkts)*float64(frameBytes)*8/s/1e9, "Gbps")
}

// BenchmarkScalar: full pipeline, packet at a time, per traffic pattern.
func BenchmarkScalar(b *testing.B) {
	for _, p := range patterns {
		b.Run(p.name, func(b *testing.B) { runPipeline(b, "scalar", 256, p) })
	}
}

// BenchmarkVector: full pipeline through the graph, frame at a time.
func BenchmarkVector(b *testing.B) {
	for _, p := range patterns {
		b.Run(p.name, func(b *testing.B) { runPipeline(b, "vector", 256, p) })
	}
}

// BenchmarkFrameSize sweeps the input frame size for both modes on a
// single-path pattern and on the divergent mix, to locate the crossover
// where batching starts (and stops) paying.
func BenchmarkFrameSize(b *testing.B) {
	sweep := []pattern{patterns[0], patterns[6]} // uniform, mix-shuffled
	for _, mode := range []string{"scalar", "vector"} {
		for _, p := range sweep {
			for _, fs := range []int{1, 4, 8, 16, 32, 64, 128, 256} {
				b.Run(fmt.Sprintf("%s/%s/frame=%d", mode, p.name, fs), func(b *testing.B) {
					runPipeline(b, mode, fs, p)
				})
			}
		}
	}
}

// BenchmarkSinkInterface quantifies the cost of the per-frame Sink interface
// indirection against the built-in direct tx path (same counting work).
func BenchmarkSinkInterface(b *testing.B) {
	p := patterns[1] // multiroute, all forwarded
	b.Run("builtin-direct", func(b *testing.B) { runPipeline(b, "vector", 256, p) })
	b.Run("interface-sink", func(b *testing.B) {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: p.routes, Outputs: p.outputs})
		dp.Sink = &memio.CountSink{}
		src := memio.New(p.cfg)
		dp.RunVector(src, 256, 20_000)
		b.ReportAllocs()
		b.ResetTimer()
		if n := dp.RunVector(src, 256, b.N); n != b.N {
			b.Fatalf("processed %d of %d packets", n, b.N)
		}
		b.StopTimer()
		reportRates(b, b.N, pktSize)
	})
}
