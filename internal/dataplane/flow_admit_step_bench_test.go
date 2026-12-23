package dataplane

import "testing"

// The step at the exit: for a packet of an admitted conversation, which reads
// its mark, and for one that waits, whose record is looked up.
func BenchmarkFlowPassed(b *testing.B) {
	for _, tc := range []struct {
		name            string
		waits, admitted bool
	}{{"established", false, true}, {"lookup", true, true}, {"first admission", true, false}} {
		b.Run(tc.name, func(b *testing.B) {
			r := newAdmitBench(b, elsewhere(map[uint16]ACLAttach{0: aclIn("open-in")}), admitBenchFlows, aWan, 53)
			r.record(tc.admitted)
			p, ft := r.dp.Pool, r.h.ft
			keys, recs := make([]sessKey, admitBenchFlows), make([]uint32, admitBenchFlows)
			for i, pkt := range r.pkts {
				src, dst, sport, dport := tuple(pkt)
				keys[i] = makeSessKey(protoUDP, src, dst, sport, dport, 0)
				idx, _, sh, _ := ft.lookup(keys[i])
				ft.release(sh)
				recs[i] = idx
			}
			id, _ := p.Alloc()
			other, _ := p.Alloc()
			p.setWaits(other, waitsV4) // some packet of the vector waits
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				n := i % admitBenchFlows
				if !tc.admitted {
					ft.at(recs[n]).state.And(^flowStAdmitted)
				}
				if tc.waits {
					p.setWaits(id, waitsV4)
					p.arriveKey[id] = keys[n]
				}
				if r.dp.flowAsks(id) {
					r.dp.flowPassed(id, r.pkts[n], EthHeaderLen, 0)
				}
			}
			b.StopTimer()
			if ft.at(recs[0]).state.Load()&flowStAdmitted == 0 {
				b.Fatal("not admitted")
			}
		})
	}
}
