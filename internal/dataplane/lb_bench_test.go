package dataplane

// Load-balancer throughput benchmarks (docs/DESIGN-LB.md, P7). These drive the
// FULL datapath in memory (EthernetInput -> ip4-input -> lb4 -> ip4-rewrite ->
// tx) over a synthetic all-to-VIP packet source, so the numbers are per-packet
// wall-clock for one worker on one core, minimum-size (64 B) frames — the worst
// case for per-packet overhead. We measure:
//
//   Baseline   plain L3 forward, no lb4 in the graph          (reference)
//   NoMatch    lb4 present, traffic NOT for a VIP             (pass-through cost)
//   Hit        traffic to the VIP, established flows          (steady state)
//   Backends N steady state with N backends                  (Maglev is O(1))
//
// The delta Hit-vs-Baseline is what the balancer costs; NoMatch-vs-Baseline is
// what merely having it configured costs traffic that isn't load-balanced.

import (
	"testing"
)

const lbBenchRouteDst = 0xcb007164 // 203.0.113.100 (a plain-routed, non-VIP dst)

// lbBenchSrc is a dataplane.Source that replays a fixed set of pre-built frames.
type lbBenchSrc struct {
	tmpls [][]byte
	next  int
}

func (s *lbBenchSrc) Read(dp *Dataplane, f *Frame, max int) int {
	n := 0
	for n < max {
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		t := s.tmpls[s.next]
		s.next++
		if s.next == len(s.tmpls) {
			s.next = 0
		}
		copy(dp.Pool.Data(id)[Headroom:], t)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(t)), 0)
		f.Buffers[f.N] = id
		f.N++
		n++
	}
	return n
}

func (s *lbBenchSrc) Close() error { return nil }

// lbBenchSource builds `flows` distinct 64-byte TCP frames to dst:port, one per
// source port (a distinct 5-tuple, so they spread across backends and each pins
// its own flow-cache slot).
func lbBenchSource(dst uint32, port uint16, flows int) *lbBenchSrc {
	s := &lbBenchSrc{tmpls: make([][]byte, flows)}
	for i := 0; i < flows; i++ {
		s.tmpls[i] = padTo(mkL4(lbClient, dst, protoTCP, uint16(20000+i), port), 64)
	}
	return s
}

// lbBenchDP builds a one-worker forwarder. With lb=true it installs a VIP with
// nBackends DSR-L2 backends (all neighbor-resolved on port 0); it always installs
// a plain route for lbBenchRouteDst so the Baseline/NoMatch paths can forward.
func lbBenchDP(lb bool, nBackends int) *Dataplane {
	var feats []Feature
	if lb {
		feats = []Feature{LBFeature(), LBRevFeature()}
	}
	d := NewForwarder(Config{Routes: -1, Outputs: 2, IPv4Features: feats})
	d.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	d.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	d.TxHook = func(BufferID, *PacketBuffer, []byte) {}

	// plain route target (for Baseline / NoMatch): 203.0.113.0/24 via a gw on port 1
	gw, gwMAC := uint32(0xcb007109), [6]byte{2, 2, 2, 2, 3, 9}
	d.AddNeighborStatic(1, gw, gwMAC)
	d.AddRouteV4(0xcb007100, 24, gw, 1)

	if lb {
		bes := make([]LBBackendConfig, nBackends)
		for i := 0; i < nBackends; i++ {
			addr := uint32(0x0a000011 + i) // 10.0.0.17+i, all on port 0's segment
			d.AddNeighborStatic(0, addr, [6]byte{2, 2, 2, 2, byte(i >> 8), byte(i)})
			bes[i] = LBBackendConfig{Addr: addr, Weight: 1, IfID: 0}
		}
		d.SetLB(LBConfig{VIPs: []LBVIPConfig{{
			Addr: lbVIP4, Proto: protoTCP, Port: 80, Mode: LBModeDSRL2, Backends: bes}}})
	}
	return d
}

func runLBBench(b *testing.B, d *Dataplane, src *lbBenchSrc) {
	const per = 256 // packets per burst (a full vector)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.RunVector(src, per, per)
	}
	b.StopTimer()
	if d.TxPackets == 0 {
		b.Fatal("nothing forwarded")
	}
	pkts := float64(per) * float64(b.N)
	b.ReportMetric(pkts/b.Elapsed().Seconds()/1e6, "Mpkt/s")
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/pkts, "ns/pkt")
}

// BenchmarkLBBaseline: plain L3 forward, no lb4 node in the graph.
func BenchmarkLBBaseline(b *testing.B) {
	runLBBench(b, lbBenchDP(false, 0), lbBenchSource(lbBenchRouteDst, 80, 256))
}

// BenchmarkLBNoMatch: lb4 is configured but the traffic is not for the VIP, so
// it pays only the per-packet "is this a VIP?" reject before normal routing.
func BenchmarkLBNoMatch(b *testing.B) {
	runLBBench(b, lbBenchDP(true, 16), lbBenchSource(lbBenchRouteDst, 80, 256))
}

// BenchmarkLBHit: traffic to the VIP, established flows (flow-cache hits) — the
// steady-state per-packet cost of load balancing.
func BenchmarkLBHit(b *testing.B) {
	runLBBench(b, lbBenchDP(true, 16), lbBenchSource(lbVIP4, 80, 256))
}

// backend-count scaling: the Maglev table lookup is O(1), so throughput should
// not fall as the backend pool grows.
func BenchmarkLBHitBackends4(b *testing.B) {
	runLBBench(b, lbBenchDP(true, 4), lbBenchSource(lbVIP4, 80, 256))
}
func BenchmarkLBHitBackends64(b *testing.B) {
	runLBBench(b, lbBenchDP(true, 64), lbBenchSource(lbVIP4, 80, 256))
}
func BenchmarkLBHitBackends256(b *testing.B) {
	runLBBench(b, lbBenchDP(true, 256), lbBenchSource(lbVIP4, 80, 256))
}
