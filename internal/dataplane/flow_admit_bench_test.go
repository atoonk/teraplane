package dataplane

import (
	"testing"
	"time"
)

// What admission costs (flow_admit.go), per packet. Each benchmark runs a full
// vector through the whole graph, from ethernet-input to tx, and can be
// compared with a version that has no admission. FlowPassed, in the file
// beside this one, is the step at the exit alone.

type admitBench struct {
	dp   *Dataplane
	h    *FlowHandle
	pkts [][]byte
}

const admitBenchFlows = 65536

// newAdmitBench is the router of the tests, with n conversations of UDP from
// the inside to dst.
func newAdmitBench(b *testing.B, at map[uint16]ACLAttach, n int, dst uint32, dport uint16) *admitBench {
	b.Helper()
	dp := admitForwarder()
	dp.SetFeature("nat44", false)
	dp.SetFeature("lb4", false)
	dp.SetFeature("lb4-rev", false)
	dp.SetACL(admitACL(nil, at))
	h := NewFlowTable(4*admitBenchFlows, time.Now().Unix())
	dp.InitFlowsFromHandle(h)
	r := &admitBench{dp: dp, h: h}
	for i := 0; i < n; i++ {
		r.pkts = append(r.pkts, mkUDPPol(uint32(0x0a000000+i), dst, uint16(1024+i%40000), dport))
	}
	return r
}

// record creates the conversations' records, admitted or not.
func (r *admitBench) record(admitted bool) {
	now := r.h.ft.nowSec(time.Now().Unix())
	for _, p := range r.pkts {
		src, dst, sport, dport := tuple(p)
		idx := r.h.ft.create(makeSessKey(protoUDP, src, dst, sport, dport, 0), 0, now, 0, false)
		if admitted {
			r.h.ft.at(idx).state.Or(flowStAdmitted)
		}
	}
}

// vector sends 256 packets, the n-th slice of the conversations.
func (r *admitBench) vector(n int) {
	f := r.dp.GetFrame()
	for j := 0; j < MaxFrame; j++ {
		pkt := r.pkts[(n*MaxFrame+j)%len(r.pkts)]
		id, _ := r.dp.Pool.Alloc()
		copy(r.dp.Pool.Data(id)[Headroom:], pkt)
		r.dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
		f.Buffers[j] = id
	}
	f.N = MaxFrame
	r.dp.SendFrame(r.dp.EthernetInput, f)
	r.dp.RunPending()
}

func (r *admitBench) run(b *testing.B, pass bool) {
	b.Helper()
	for i := 0; i < len(r.pkts)/MaxFrame; i++ { // sessions and records exist
		r.vector(i)
	}
	before := r.dp.TxPackets
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.vector(i)
	}
	b.StopTimer()
	r.report(b, before, pass)
}

// report checks that every packet sent did what the benchmark is about.
func (r *admitBench) report(b *testing.B, before uint64, pass bool) {
	b.Helper()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*MaxFrame), "ns/pkt")
	want := uint64(0)
	if pass {
		want = uint64(b.N * MaxFrame)
	}
	if got := r.dp.TxPackets - before; got != want {
		b.Fatalf("%d packets left, want exactly %d (drops %v)", got, want, r.dp.Drops)
	}
}

// Established packets through a stateful output filter.
func BenchmarkAdmitGraphOutputFilter(b *testing.B) {
	r := newAdmitBench(b, map[uint16]ACLAttach{0: aclIn("open-in"), 1: aclOut("open")}, admitBenchFlows, aWan, 53)
	r.record(true)
	r.run(b, true)
}

// Established packets out of an interface with no output filter, on a router
// that has one elsewhere.
func BenchmarkAdmitGraphNoOutputFilter(b *testing.B) {
	r := newAdmitBench(b, elsewhere(map[uint16]ACLAttach{0: aclIn("open-in")}), admitBenchFlows, aWan, 53)
	r.record(true)
	r.run(b, true)
}

// The same, on a router with a DNAT service none of the traffic is for.
func BenchmarkAdmitGraphDNATUnrelated(b *testing.B) {
	r := newAdmitBench(b, elsewhere(map[uint16]ACLAttach{0: aclIn("open-in")}), admitBenchFlows, aWan, 53)
	r.record(true)
	r.dnat()
	r.run(b, true)
}

// Established packets of clients to the DNAT service.
func BenchmarkAdmitGraphDNAT(b *testing.B) {
	r := newAdmitBench(b, elsewhere(map[uint16]ACLAttach{0: aclIn("open-in")}), 4096, natExt, 53)
	r.dnat()
	r.run(b, true)
}

func (r *admitBench) dnat() {
	r.dp.SetFeature("lb4", true)
	r.dp.SetFeature("lb4-rev", true)
	r.dp.SetLB(LBConfig{VIPs: []LBVIPConfig{{Addr: natExt, Proto: protoUDP, Port: 53, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: aWan, Weight: 1}}}}})
}

func (r *admitBench) nat() {
	r.dp.SetFeature("nat44", true)
	store := NewCGStore(65536, wholeRange(natExt), map[uint32][]uint16{natExt: {53}})
	nat := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		PortForward: []NATPortForwardRule{{Name: "dns", Proto: protoUDP, ExtAddr: natExt, ExtPort: 53, IntAddr: hpServer, IntPort: 53}},
		Masquerade:  []NATMasqRule{{Name: "lan", Prefix: 0x0a000000, Mask: 0xffff0000, ExtAddr: natExt}}}
	nat.SetCGStore(store)
	r.dp.SetNAT(nat)
}

// Established packets of subscribers behind a CGNAT.
func BenchmarkAdmitGraphCGNAT(b *testing.B) {
	r := newAdmitBench(b, elsewhere(map[uint16]ACLAttach{0: aclIn("open-in")}), 4096, aWan, 53)
	r.nat()
	r.run(b, true)
}

// Established packets from one inside host to another's published address.
func BenchmarkAdmitGraphHairpin(b *testing.B) {
	r := newAdmitBench(b, elsewhere(map[uint16]ACLAttach{0: aclIn("open-in")}), 4096, natExt, 53)
	r.nat()
	r.run(b, true)
}

// Established packets on a router with input filters only.
func BenchmarkAdmitGraphInputOnly(b *testing.B) {
	r := newAdmitBench(b, map[uint16]ACLAttach{0: aclIn("open-in")}, admitBenchFlows, aWan, 53)
	r.record(true)
	r.run(b, true)
}

// Openers the output refuses, over and over.
func BenchmarkAdmitGraphRefusedOpeners(b *testing.B) {
	r := newAdmitBench(b, map[uint16]ACLAttach{0: aclIn("open-in"), 1: aclOut("none")}, admitBenchFlows, aWan, 53)
	r.run(b, false)
}

// The first packet of a conversation, each time: the record is made at the
// input and admitted at the exit.
func BenchmarkAdmitGraphNewConversations(b *testing.B) {
	r := newAdmitBench(b, elsewhere(map[uint16]ACLAttach{0: aclIn("open-in")}), admitBenchFlows, aWan, 53)
	before := r.dp.TxPackets
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if i != 0 && i%(admitBenchFlows/MaxFrame) == 0 {
			b.StopTimer()
			r.h.Clear(FlowFilter{}, time.Now().Unix())
			b.StartTimer()
		}
		r.vector(i)
	}
	b.StopTimer()
	r.report(b, before, true)
}

// Packets no interface tracks.
func BenchmarkAdmitGraphUntracked(b *testing.B) {
	r := newAdmitBench(b, map[uint16]ACLAttach{0: aclIn("all"), 1: aclOut("all")}, admitBenchFlows, aWan, 53)
	r.run(b, true)
}
