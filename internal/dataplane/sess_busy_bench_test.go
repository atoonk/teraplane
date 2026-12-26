package dataplane

import "testing"

// The longest search there is: a table full of answered UDP flows that all
// spoke recently. No ordered class has a victim, every shard has such flows,
// and none of them is silent: a search goes round all the shards it may
// (sessDatagramShards) and looks at sessDatagramEach flows of each before
// the new session is refused.

// busyStamp is when the flows of these benchmarks last spoke: after every
// time the benchmark asks with, so none is ever silent for thirty seconds.
const busyStamp = int64(1) << 55

// BenchmarkSessSearchFindsNoSilentFlow: one such search per new session,
// each past the note the one before it left. The cost of a refusal that had
// to look.
func BenchmarkSessSearchFindsNoSilentFlow(b *testing.B) {
	for _, mk := range classBenches() {
		tb := mk()
		b.Run(tb.name, func(b *testing.B) {
			tb.setLimit(classBenchN)
			for k := 0; k < classBenchN; k++ {
				tb.fwd(protoUDP, k, 0, busyStamp)
				tb.rev(protoUDP, k, 0, busyStamp)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if tb.fwd(protoTCP, 1<<30|i, fSYN, 1e9+int64(i)*2*sessRetryNs) {
					b.Fatal("admitted to a table of flows that are all talking")
				}
			}
			b.StopTimer()
			if st := tb.stats(); st.Full < uint64(b.N) || st.Active != classBenchN || st.AnsweredDatagrams != classBenchN {
				b.Fatalf("%+v, want at least %d refusals", st, b.N)
			}
		})
	}
}

// mixedReportBusy fails if anything was admitted or made way, or if a new
// session was not refused, and says how many searches a second the refusals
// cost: the rest went by the note.
func mixedReportBusy(b *testing.B, before, st SessTableStats, res mixedResult, searches uint64) {
	if st.Active != 2*mixedEstablished || st.Created != before.Created || st.Evicted != 0 || st.Expired != before.Expired {
		b.Fatalf("a table of connections and talking flows changed: %+v", st)
	}
	if refused := st.Full - before.Full; refused != res.fresh {
		b.Fatalf("%d new sessions asked for a place and %d were refused", res.fresh, refused)
	}
	b.ReportMetric(float64(searches)/res.elapsed, "searches/s")
}

// The Busy benchmarks: workers forward established connections' packets
// while eight packets of every vector of 32 ask for a new session, in a
// table whose other half is answered UDP flows that are all talking. Every
// new session is refused: by the note, or, once the note is past, by the
// longest search.
//
// Busy runs on the session clock, read once per vector by each worker as
// the nodes read it. All workers then agree on the time, the note holds for
// its ten milliseconds, and a few hundred refusals a second search.
//
// BusyClockSkew gives every worker a clock of its own that counts its
// vectors. The clocks drift apart, the note one worker leaves is already
// past for a faster one, and hundreds of thousands of refusals a second
// search. It is a stress of the search under pressure, not an estimate of
// what a router does: no router has a clock per worker.

// busyClock returns the time a worker's vector is handled at, by the session
// clock, read once per vector.
func busyClock(n int) func(w, v int) int64 {
	at := make([]struct {
		v   int
		now int64
		_   [48]byte
	}, n)
	for w := range at {
		at[w].v = -1
	}
	return func(w, v int) int64 {
		if c := &at[w]; c.v != v {
			c.v, c.now = v, SessionNowNS()
		}
		return at[w].now
	}
}

// busySkew is the clock of the skew benchmarks: the worker's vector count.
func busySkew(n int) func(w, v int) int64 {
	step := mixedSteadyStep(n, 8)
	return func(w, v int) int64 { return capBenchStart + int64(v)*step }
}

func benchMixedDNATBusy(b *testing.B, n int, clock func(w, v int) int64) {
	s := NewLBDNATStore()
	s.SetLimit(2 * mixedEstablished)
	// The flows first: filled at their own late time into a table that
	// holds nothing an earlier time could call expired.
	for i := 0; i < mixedEstablished; i++ {
		k := mixedDNATKey(1<<50|i, false)
		k.proto = protoUDP
		s.forward(k, svcVIP, svcPort, 0, busyStamp)
		s.reverse(k, 0, busyStamp)
	}
	all := mixedDNATFill(s, mixedEstablished, 0, nil, 0)
	stores, keys := make([]*LBDNATStore, n), make([][]natSessKey, n)
	for w := range stores {
		stores[w], keys[w] = s, all
	}
	before, scans := s.Stats(), s.cap.scans
	res := benchMixed(b, mixedRun{workers: n, mix: mix8of32,
		packet:   mixedDNATPacket(stores, keys, nil, clock),
		admitted: func() uint64 { return s.Stats().Created }})
	mixedReportBusy(b, before, s.Stats(), res, s.cap.scans-scans)
}

func BenchmarkMixedDNATBusy4WorkersNew8of32(b *testing.B) { benchMixedDNATBusy(b, 4, busyClock(4)) }
func BenchmarkMixedDNATBusy8WorkersNew8of32(b *testing.B) { benchMixedDNATBusy(b, 8, busyClock(8)) }
func BenchmarkMixedDNATBusyClockSkew4WorkersNew8of32(b *testing.B) {
	benchMixedDNATBusy(b, 4, busySkew(4))
}
func BenchmarkMixedDNATBusyClockSkew8WorkersNew8of32(b *testing.B) {
	benchMixedDNATBusy(b, 8, busySkew(8))
}

func benchMixedPolBusy(b *testing.B, n int, clock func(w, v int) int64) {
	ct := NewPolConntrack(1<<60, 1<<60)
	ct.SetLimit(2 * mixedEstablished)
	for i := 0; i < mixedEstablished; i++ {
		k := mixedPolKey(1<<50|i, false)
		ct.Open(protoUDP, k.srcA, k.dstA, k.srcP, k.dstP, 0, 1, busyStamp, 64, 0)
		ct.seen(natSessKey{proto: protoUDP, srcA: k.dstA, dstA: k.srcA, srcP: k.dstP, dstP: k.srcP}, busyStamp, 64, 0)
	}
	all := mixedPolFill(ct, mixedEstablished, 0, nil, 0)
	tables, keys := make([]*PolConntrack, n), make([][]natSessKey, n)
	for w := range tables {
		tables[w], keys[w] = ct, all
	}
	before, scans := ct.Stats(), ct.cap.scans
	res := benchMixed(b, mixedRun{workers: n, mix: mix8of32,
		packet:   mixedPolPacket(tables, keys, nil, clock),
		admitted: func() uint64 { return ct.Stats().Created }})
	mixedReportBusy(b, before, ct.Stats(), res, ct.cap.scans-scans)
}

func BenchmarkMixedPolBusy4WorkersNew8of32(b *testing.B) { benchMixedPolBusy(b, 4, busyClock(4)) }
func BenchmarkMixedPolBusy8WorkersNew8of32(b *testing.B) { benchMixedPolBusy(b, 8, busyClock(8)) }
func BenchmarkMixedPolBusyClockSkew4WorkersNew8of32(b *testing.B) {
	benchMixedPolBusy(b, 4, busySkew(4))
}
func BenchmarkMixedPolBusyClockSkew8WorkersNew8of32(b *testing.B) {
	benchMixedPolBusy(b, 8, busySkew(8))
}
