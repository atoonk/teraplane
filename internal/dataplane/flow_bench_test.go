package dataplane

import (
	"fmt"
	"testing"
	"time"
)

// Gate G1 (docs/DESIGN-DPI.md §10): flow lookup+touch at 1M resident flows
// must stay under 20 ns, and create under 300 ns with zero allocations. The
// CGNAT store's equivalents are 7.8 ns and 196 ns; this table carries an
// extra generic indirection (recIndex is parameterized over the record and its
// keyer), and these benchmarks are what keep that from silently costing
// anything.

func fillFlows(b *testing.B, n int) (*flowTable, []sessKey) {
	b.Helper()
	ft := newFlowTable(uint32(n*2), 1_000_000)
	keys := make([]sessKey, n)
	for i := 0; i < n; i++ {
		// Spread across addresses and ports so the index is not a hot line.
		k := makeSessKey(flowProtoTCP,
			0x0a000000+uint32(i&0xffff), 0x0b000000+uint32(i>>16),
			uint16(1024+i%40000), 443, 0)
		keys[i] = k
		if ft.create(k, 1, 10, tcpFlagSYN, true) == idxNil {
			b.Fatalf("create %d refused", i)
		}
	}
	return ft, keys
}

func benchLookup(b *testing.B, n int) {
	ft, keys := fillFlows(b, n)
	mask := len(keys) - 1
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := keys[i&mask]
		idx, rev, sh, ok := ft.lookup(k)
		if !ok {
			b.Fatal("miss")
		}
		ft.touch(ft.at(idx), idx, 11, 64, rev)
		ft.release(sh)
	}
}

func BenchmarkFlowLookup1k(b *testing.B)  { benchLookup(b, 1024) }
func BenchmarkFlowLookup64k(b *testing.B) { benchLookup(b, 65536) }
func BenchmarkFlowLookup1M(b *testing.B)  { benchLookup(b, 1<<20) }

// The two lookup shapes measure different machines, and conflating them is how
// a gate ends up written against a number nothing can hit (see
// RESULTS-DPI-M1.md). This one re-probes a single key at 1M resident flows, so
// its lines stay in L1: it measures the instruction count of a probe. The
// scattered benchmarks above walk the whole key space and measure the memory
// system, which is what the datapath actually pays. CGNAT's equivalents are
// BenchmarkCGStoreLookupHit (7.5 ns) and BenchmarkCGFindScattered (58.8 ns).
func BenchmarkFlowLookupHot1M(b *testing.B) {
	ft, keys := fillFlows(b, 1<<20)
	k := keys[len(keys)/2]
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idx, rev, sh, ok := ft.lookup(k)
		if !ok {
			b.Fatal("miss")
		}
		ft.touch(ft.at(idx), idx, 11, 64, rev)
		ft.release(sh)
	}
}

// The reverse direction is the same single probe — no direction branching, no
// second table. If this diverges from the forward number the dual-key design
// has regressed into something else.
func BenchmarkFlowLookupReverse1M(b *testing.B) {
	ft, keys := fillFlows(b, 1<<20)
	rev := make([]sessKey, len(keys))
	for i, k := range keys {
		rev[i] = k.reversed()
	}
	mask := len(rev) - 1
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		idx, r, sh, ok := ft.lookup(rev[i&mask])
		if !ok || !r {
			b.Fatal("reverse miss")
		}
		ft.touch(ft.at(idx), idx, 11, 64, r)
		ft.release(sh)
	}
}

// A miss is the create path's first step, so it must also be cheap.
func BenchmarkFlowLookupMiss1M(b *testing.B) {
	ft, _ := fillFlows(b, 1<<20)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := makeSessKey(flowProtoUDP, 0x7f000000+uint32(i), 0x7f000001, uint16(i), 9999, 0)
		if _, _, _, ok := ft.lookup(k); ok {
			b.Fatal("unexpected hit")
		}
	}
}

func BenchmarkFlowCreate(b *testing.B) {
	ft := newFlowTable(uint32(b.N)+16, 1_000_000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		k := makeSessKey(flowProtoTCP, 0x0a000000+uint32(i), 0x0b000001, uint16(1024+i%40000), 443, 0)
		if ft.create(k, 1, 10, tcpFlagSYN, true) == idxNil {
			b.Fatalf("create %d refused", i)
		}
	}
}

// The steady-state datapath sweep is called once per vector by every worker;
// it must cost approximately nothing when there is nothing to do.
func BenchmarkFlowSweepIdle(b *testing.B) {
	ft, _ := fillFlows(b, 65536)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ft.sweepBudget(1_000_001)
	}
}

// Verify is control-plane only, but a walk that stalls forwarding for a second
// is unusable on a live box (the nat_verify.go lesson). Reported per table
// size so the cost is visible rather than assumed.
func BenchmarkFlowVerify(b *testing.B) {
	for _, n := range []int{1 << 10, 1 << 14, 1 << 18} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			ft, _ := fillFlows(b, n)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if v := ft.Verify(); len(v) != 0 {
					b.Fatalf("violations: %s", v[0])
				}
			}
		})
	}
}

// Gate G2: what flow tracking costs, measured the way the datapath actually
// runs it — a full 256-packet frame through AclInputFn, not aclEval in a
// single-packet loop. That distinction is not pedantry: the node stamps the
// wall clock ONCE per frame, and an earlier version of this benchmark called
// aclEval directly, so every packet fell back to a live time.Now(). The
// profile was 40% time.runtimeNow and the "cost of flow tracking" was mostly
// the cost of measuring it wrong.
func benchACLNode(b *testing.B, track bool, flows int) {
	cfg := ingress1([]ACLSpec{{
		Name:       "f",
		Rules:      []ACLRuleSpec{dport("web", protoTCP, 443, true)},
		HasDefault: true, DefaultPermit: true,
	}})
	cfg.TrackFlows = track
	dp := aclRigB(b, cfg)
	if track {
		// The epoch must be the REAL clock: the node stamps real time per
		// vector, so a fake epoch puts every pre-populated flow decades past
		// its deadline and the benchmark measures flow CREATION instead of the
		// established path it claims to. (Caught by insertNew showing up at 9%
		// of a profile that should have had none.)
		h := NewFlowTable(uint32(flows)*2+1024, time.Now().Unix())
		dp.InitFlowsFromHandle(h)
		nowSec := h.ft.nowSec(time.Now().Unix())
		for i := 0; i < flows; i++ {
			k := makeSessKey(flowProtoTCP, 0x0a000000+uint32(i), 0x0b000001, uint16(1024+i%40000), 443, 0)
			h.ft.create(k, 0, nowSec, tcpFlagSYN, true)
		}
	}
	// One frame of distinct flows, refilled in place each iteration.
	const n = MaxFrame
	var f Frame
	f.N = n
	pkts := make([][]byte, n)
	for i := range pkts {
		// The packet keys must MATCH the pre-populated flows exactly, or the
		// benchmark measures creation rather than the established path. (An
		// earlier version OR-ed the address with 1 while the population did
		// not, so half of every run was flow creation — invisible until a
		// profile showed insertNew where there should have been none.)
		pkts[i] = mkL4(0x0a000000+uint32(i%flows), 0x0b000001, protoTCP, uint16(1024+(i%flows)%40000), 443)
		id, allocOK := dp.Pool.Alloc()
		if !allocOK {
			b.Fatal("pool exhausted")
		}
		f.Buffers[i] = id
	}
	nid, ok := dp.NodeByName("acl-input")
	if !ok {
		b.Fatal("acl-input node missing")
	}
	node := &dp.Nodes[nid]
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < n; j++ {
			id := f.Buffers[j]
			m := &dp.Pool.meta[id]
			copy(dp.Pool.Data(id)[Headroom:], pkts[j])
			m.Reset(Headroom, uint16(len(pkts[j])), 0)
			m.L3Off = EthHeaderLen
		}
		AclInputFn(dp, node, &f)
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*n), "ns/pkt")
}

func BenchmarkACLNodeUntracked(b *testing.B)  { benchACLNode(b, false, 1024) }
func BenchmarkACLNodeTracked64k(b *testing.B) { benchACLNode(b, true, 65536) }
func BenchmarkACLNodeTracked1M(b *testing.B)  { benchACLNode(b, true, 1<<20) }

// aclRigB is aclRig for benchmarks (aclRig takes *testing.T).
func aclRigB(b *testing.B, c ACLConfig) *Dataplane {
	b.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features:       []Feature{{Name: "acl-input", Fn: AclInputFn}},
		IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.AddNeighborStatic(1, 0x0b000001, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0b000000, 24, 0x0b000001, 1)
	dp.SetACL(c)
	return dp
}
