// stageprofile drives the forwarding graph in-memory (no NIC) with the gated
// per-node cycle profiler on, and reports overhead-corrected cycles/packet per
// stage across a frame-size sweep. This is experiment E1 of the K8s-datapath
// investigation (docs/RESULTS-K8S-DATAPATH): exact USERSPACE per-stage
// attribution, isolated from kernel/boundary/copy (which E2 measures on the
// real veth path).
//
// Methodology guards:
//   - the profiler calibrates and subtracts the empty-bracket (two rdtsc)
//     cost per node dispatch (reported as overhead/dispatch);
//   - a `noop` config inserts empty feature nodes to measure the pure
//     per-frame DISPATCH cost (Fn call + nexts array + EnqueueByNext) with no
//     node body, i.e. the floor any stage pays;
//   - the frame-size sweep validates that corrected cycles/packet DECREASE and
//     CONVERGE as batching amortizes the per-frame overhead. Single-packet
//     frames are the unamortized worst case, not a result.
//
// Usage:
//
//	stageprofile -config uniform -frames 1,4,16,64,256 -pktsize 64 -csv out.csv
//
//	configs: uniform | multiroute | noop | noop3   (bare forward + N empty nodes)
package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/memio"
)

// noopFeature is an empty feature node: it classifies every packet to
// NextForward and does nothing else, so its measured cost is the pure
// per-frame dispatch overhead (the Fn call + the nexts array + EnqueueByNext),
// amortized over the frame.
func noopFeature(name string) dataplane.Feature {
	return dataplane.Feature{Name: name, Fn: func(dp *dataplane.Dataplane, n *dataplane.Node, in *dataplane.Frame) {
		var nexts [dataplane.MaxFrame]uint8 // all zero == NextForward
		dp.EnqueueByNext(n, in, &nexts)
	}}
}

type variant struct {
	name     string
	routes   int
	outputs  int
	features []dataplane.Feature
	src      memio.Config
}

func buildVariant(name string, pktSize int) variant {
	switch name {
	case "uniform": // one route, one output, one path: best case for batching
		return variant{name, 1, 1, nil, memio.Config{Flows: 256, Routes: 1, PacketSize: pktSize}}
	case "multiroute": // 64 routes / 8 outputs, all forwarded
		return variant{name, 64, 8, nil, memio.Config{Flows: 1024, Routes: 64, PacketSize: pktSize}}
	case "noop": // uniform + one empty feature node (measures 1x dispatch overhead)
		return variant{name, 1, 1, []dataplane.Feature{noopFeature("noop-1")},
			memio.Config{Flows: 256, Routes: 1, PacketSize: pktSize}}
	case "noop3": // uniform + three empty nodes (dispatch overhead should scale ~linearly)
		return variant{name, 1, 1,
			[]dataplane.Feature{noopFeature("noop-1"), noopFeature("noop-2"), noopFeature("noop-3")},
			memio.Config{Flows: 256, Routes: 1, PacketSize: pktSize}}
	default:
		fmt.Fprintf(os.Stderr, "unknown config %q (uniform|multiroute|noop|noop3)\n", name)
		os.Exit(2)
		return variant{}
	}
}

func main() {
	cfgName := flag.String("config", "uniform", "uniform | multiroute | noop | noop3")
	framesArg := flag.String("frames", "1,4,16,64,256", "comma-separated frame sizes to sweep")
	pktSize := flag.Int("pktsize", 64, "L2 frame bytes")
	packets := flag.Int("packets", 20_000_000, "packets per measurement window")
	warmup := flag.Int("warmup", 2_000_000, "warmup packets before each window")
	csvPath := flag.String("csv", "", "append per-stage rows to this CSV (optional)")
	// E1a feature-cost budget (see features.go); when -features is set the run
	// drives the real feature nodes instead of the bare-graph memio sweep.
	features := flag.String("features", "", "comma list of feature nodes to profile: acl,nat,lb,policy (empty = bare-graph mode)")
	traffic := flag.String("traffic", "routed", "feature mode: routed | vip (vip makes lb4 hit)")
	aclRules := flag.Int("acl-rules", 64, "feature mode: ACL rules to scan per packet")
	lbBackends := flag.Int("lb-backends", 8, "feature mode: LB backends behind the VIP")
	flows := flag.Int("flows", 1024, "feature mode: distinct flows (NAT/conntrack session diversity)")
	flag.Parse()
	if most := dataplane.MinBufSize - dataplane.Headroom; *pktSize > most {
		fmt.Fprintf(os.Stderr, "-pktsize %d is more than a buffer has room for, which is %d\n", *pktSize, most)
		os.Exit(2)
	}

	if *features != "" {
		var frames []int
		for _, s := range strings.Split(*framesArg, ",") {
			if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && v > 0 {
				frames = append(frames, v)
			}
		}
		if len(frames) == 0 {
			frames = []int{256}
		}
		runFeatures(featOpts{
			set: parseFeatureSet(*features), traffic: *traffic,
			aclRules: *aclRules, lbBackends: *lbBackends, flows: *flows,
			pktSize: *pktSize, frames: frames, packets: *packets, warmup: *warmup,
		})
		return
	}

	var frames []int
	for _, s := range strings.Split(*framesArg, ",") {
		if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && v > 0 {
			frames = append(frames, v)
		}
	}

	var w *csv.Writer
	if *csvPath != "" {
		f, err := os.Create(*csvPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		defer f.Close()
		w = csv.NewWriter(f)
		defer w.Flush()
		_ = w.Write([]string{"config", "pktsize", "framesize", "stage", "cycles_per_pkt", "vectors", "unit", "overhead_per_dispatch"})
	}

	v := buildVariant(*cfgName, *pktSize)
	fmt.Printf("# E1 in-memory per-stage attribution  config=%s pktsize=%d packets=%d\n",
		v.name, *pktSize, *packets)
	fmt.Printf("# cycles/packet (overhead-corrected). Watch it fall + converge as framesize grows.\n\n")

	for _, fs := range frames {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: v.routes, Outputs: v.outputs, IPv4Features: v.features})
		src := memio.New(v.src)

		dp.RunVector(src, fs, *warmup) // warm frame/pending pools + caches
		dp.ArmProfiling()
		dp.ResetGraphCounters()
		got := dp.RunVector(src, fs, *packets)
		dp.DisarmProfiling()

		prof := dp.StageProfile()
		var total float64
		for _, s := range prof {
			total += s.CyclesPerVec
		}
		fmt.Printf("== framesize=%-3d  (%d packets, overhead/dispatch=%d %s) ==\n",
			fs, got, dp.ProfileOverhead(), profUnit(prof))
		fmt.Printf("  %-18s %12s  %10s\n", "stage", "cyc/pkt", "vectors")
		for _, s := range prof {
			fmt.Printf("  %-18s %12.1f  %10d\n", s.Name, s.CyclesPerVec, s.Vectors)
			if w != nil {
				_ = w.Write([]string{v.name, strconv.Itoa(*pktSize), strconv.Itoa(fs), s.Name,
					fmt.Sprintf("%.2f", s.CyclesPerVec), strconv.FormatUint(s.Vectors, 10),
					s.Unit, strconv.FormatUint(dp.ProfileOverhead(), 10)})
			}
		}
		fmt.Printf("  %-18s %12.1f  (sum of stages)\n\n", "TOTAL", total)
	}
}

func profUnit(p []dataplane.StageStat) string {
	if len(p) > 0 {
		return p[0].Unit
	}
	return "?"
}
