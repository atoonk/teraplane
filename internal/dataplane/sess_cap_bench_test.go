package dataplane

// Benchmarks of a session table at its limit (sess_cap.go): the first answer
// to a session, which moves it between the lists; a new session that takes
// the oldest unanswered one's place; a new session that is refused; and
// several workers creating sessions in a full table at once.

import (
	"sync/atomic"
	"testing"
)

const capBenchLimit = 1 << 16

// capBenchStep is how far the clock moves per creation in the benchmarks
// that evict. The table holds capBenchLimit sessions, so a session is
// capBenchLimit creations old when its turn comes: 1.3 s, past the minimum
// age and far inside every idle limit. What is removed is removed by
// pressure and not by expiry, and the benchmarks check that.
const capBenchStep = int64(20e3)

// capBenchStart is the clock of the first creation: the sessions the table
// was filled with at time 0 are old enough from the start.
const capBenchStart = int64(2e9)

// reportRemovals says how the sessions that made way went, per operation,
// and fails when eviction is not what the benchmark measured.
func reportRemovals(b *testing.B, st SessTableStats, ops int) {
	b.ReportMetric(float64(st.Evicted)/float64(ops), "evicted/op")
	b.ReportMetric(float64(st.Expired)/float64(ops), "expired/op")
	b.ReportMetric(float64(st.Full)/float64(ops), "refused/op")
	if st.Active != capBenchLimit || st.Evicted+st.Expired+st.Full != uint64(ops) {
		b.Fatalf("stats after %d creations: %+v", ops, st)
	}
	if st.Evicted < uint64(ops)*95/100 {
		b.Fatalf("%d of %d creations evicted: the benchmark is not measuring eviction (%+v)", st.Evicted, ops, st)
	}
}

// polCapBenchTable is a full table of unanswered sessions that never expire,
// created at time 0, and the tuples of new sessions for it.
func polCapBenchTable(b *testing.B, answered bool) *PolConntrack {
	ct := NewPolConntrack(1<<60, 1<<60)
	ct.SetLimit(capBenchLimit)
	for i := 0; i < capBenchLimit; i++ {
		r := benchMix(uint64(i))
		if benchPolOpen(ct, uint32(r), uint16(r>>32), 0) != PolOpenCreated {
			b.Fatal("the table did not fill")
		}
		if answered {
			ct.Seen(natSessKey{proto: protoTCP, srcA: svcBackend, dstA: uint32(r), srcP: svcTarget, dstP: uint16(r >> 32)}, 0, 64, tcpFlagSYN|tcpFlagACK)
		}
	}
	return ct
}

// BenchmarkPolConntrackFirstAnswer: the first packet back on a session, which
// marks it answered and moves it to the protected list. Compare with
// BenchmarkPolConntrackEstablished, a packet of a session that has one.
func BenchmarkPolConntrackFirstAnswer(b *testing.B) {
	keys := make([]natSessKey, capBenchLimit)
	for i := range keys {
		r := benchMix(uint64(i))
		keys[i] = natSessKey{proto: protoTCP, srcA: svcBackend, dstA: uint32(r), srcP: svcTarget, dstP: uint16(r >> 32)}
	}
	var ct *PolConntrack
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		j := i % capBenchLimit
		if j == 0 {
			b.StopTimer()
			ct = polCapBenchTable(b, false)
			b.StartTimer()
		}
		if !ct.Seen(keys[j], 1, 64, tcpFlagSYN|tcpFlagACK) {
			b.Fatal("miss")
		}
	}
	b.StopTimer()
	if st := ct.Stats(); st.Unanswered != capBenchLimit-((b.N-1)%capBenchLimit+1) {
		b.Fatalf("stats after the replies: %+v", st)
	}
}

// BenchmarkPolConntrackEvict: a new session in a full table of unanswered
// ones. Every creation removes the oldest.
func BenchmarkPolConntrackEvict(b *testing.B) {
	ct := polCapBenchTable(b, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := benchMix(uint64(capBenchLimit + i))
		benchPolOpen(ct, uint32(r), uint16(r>>32), capBenchStart+int64(i)*capBenchStep)
	}
	b.StopTimer()
	reportRemovals(b, ct.Stats(), b.N)
}

// BenchmarkPolConntrackRefuse: a new session in a full table of answered
// ones. Nothing makes way, and the refusal allocates nothing.
func BenchmarkPolConntrackRefuse(b *testing.B) {
	ct := polCapBenchTable(b, true)
	now := int64(3600e9)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := benchMix(uint64(capBenchLimit + i))
		if benchPolOpen(ct, uint32(r), uint16(r>>32), now) != PolOpenFull {
			b.Fatal("admitted")
		}
	}
	b.StopTimer()
	if st := ct.Stats(); st.Full != uint64(b.N) || st.Active != capBenchLimit {
		b.Fatalf("stats after %d refusals: %+v", b.N, st)
	}
}

// benchPolChurn: n workers create sessions in a full table at once; every
// creation evicts. Compare the time per operation with
// BenchmarkPolConntrackEvict, one worker doing the same.
func benchPolChurn(b *testing.B, n int) {
	ct := polCapBenchTable(b, false)
	var clock atomic.Int64
	clock.Store(capBenchStart)
	benchWorkers(b, n, func(w, ops int) {
		for i := 0; i < ops; i++ {
			r := benchMix(uint64(w+1)<<40 | uint64(i))
			benchPolOpen(ct, uint32(r), uint16(r>>32), clock.Add(capBenchStep))
		}
	})
	reportRemovals(b, ct.Stats(), b.N/n*n)
}

func BenchmarkPolConntrackChurn4Workers(b *testing.B) { benchPolChurn(b, 4) }
func BenchmarkPolConntrackChurn8Workers(b *testing.B) { benchPolChurn(b, 8) }

// dnatCapBenchStore is a full DNAT store of sessions created at time 0, and
// their keys.
func dnatCapBenchStore(b *testing.B, answered bool) (*LBDNATStore, []natSessKey) {
	s := NewLBDNATStore()
	s.SetLimit(capBenchLimit)
	keys := make([]natSessKey, capBenchLimit)
	for i := range keys {
		keys[i] = dnatBenchKey(i)
		if s.forward(keys[i], svcVIP, svcPort, tcpFlagSYN, 0) != lbDNATOK {
			b.Fatal("the store did not fill")
		}
		if answered {
			s.reverse(keys[i], tcpFlagSYN|tcpFlagACK, 0)
		}
	}
	return s, keys
}

// BenchmarkLBDNATFirstAnswer: the backend's first packet of a session, which
// marks it answered and moves it to the protected list. Compare with
// BenchmarkLBDNATReverseHit, a backend packet of a session that has one.
func BenchmarkLBDNATFirstAnswer(b *testing.B) {
	var s *LBDNATStore
	var keys []natSessKey
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		j := i % capBenchLimit
		if j == 0 {
			b.StopTimer()
			s, keys = dnatCapBenchStore(b, false)
			b.StartTimer()
		}
		if _, _, ok := s.reverse(keys[j], tcpFlagSYN|tcpFlagACK, 1); !ok {
			b.Fatal("miss")
		}
	}
	b.StopTimer()
	if st := s.Stats(); st.Unanswered != capBenchLimit-((b.N-1)%capBenchLimit+1) {
		b.Fatalf("stats after the replies: %+v", st)
	}
}

// BenchmarkLBDNATEvict: a new session in a full store of unanswered ones.
// Every creation removes the oldest.
func BenchmarkLBDNATEvict(b *testing.B) {
	s, _ := dnatCapBenchStore(b, false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s.forward(dnatBenchKey(capBenchLimit+i), svcVIP, svcPort, tcpFlagSYN, capBenchStart+int64(i)*capBenchStep)
	}
	b.StopTimer()
	reportRemovals(b, s.Stats(), b.N)
}

// BenchmarkLBDNATRefuse: a new session in a full store of answered ones.
// Nothing makes way, and the refusal allocates nothing.
func BenchmarkLBDNATRefuse(b *testing.B) {
	s, _ := dnatCapBenchStore(b, true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if s.forward(dnatBenchKey(capBenchLimit+i), svcVIP, svcPort, tcpFlagSYN, 1) != lbDNATFull {
			b.Fatal("admitted")
		}
	}
	b.StopTimer()
	if st := s.Stats(); st.Full != uint64(b.N) || st.Active != capBenchLimit {
		b.Fatalf("stats after %d refusals: %+v", b.N, st)
	}
}

// benchDNATChurn: n workers create sessions in a full store at once; every
// creation removes one. Compare with BenchmarkLBDNATEvict.
func benchDNATChurn(b *testing.B, n int) {
	s, _ := dnatCapBenchStore(b, false)
	var clock atomic.Int64
	clock.Store(capBenchStart)
	benchWorkers(b, n, func(w, ops int) {
		for i := 0; i < ops; i++ {
			s.forward(dnatBenchKey((w+1)<<40|i), svcVIP, svcPort, tcpFlagSYN, clock.Add(capBenchStep))
		}
	})
	reportRemovals(b, s.Stats(), b.N/n*n)
}

func BenchmarkLBDNATChurn4Workers(b *testing.B) { benchDNATChurn(b, 4) }
func BenchmarkLBDNATChurn8Workers(b *testing.B) { benchDNATChurn(b, 8) }

// The mixed vectors of session_bench_test.go against a table at its limit.
//
// Full: the table holds established sessions only, and every new session is
// refused. What the established packets of the vector pay for the refusals
// beside them is the number that matters; the run fails unless every packet
// that asked for a session was refused and no session was lost.
//
// Steady: the table holds the established sessions and as many unanswered
// ones, and stays exactly that full: every new session takes the place of
// the oldest unanswered one. The maps do not grow, unlike in the runs with
// room, where a second of new sessions is millions of map entries. The clock
// of each worker moves with its vectors, fast enough that a session is past
// the minimum age when its turn comes.

func mixedCheckFull(b *testing.B, st SessTableStats, res mixedResult) {
	if st.Active != mixedEstablished || st.Evicted != 0 || st.Expired != 0 || st.Created != mixedEstablished {
		b.Fatalf("the full table changed: %+v", st)
	}
	if st.Full != res.fresh {
		b.Fatalf("%d packets asked for a session, %d were refused", res.fresh, st.Full)
	}
}

func benchMixedDNATFull(b *testing.B, n int, mix mixedMix, quiet bool) {
	s := NewLBDNATStore()
	s.SetLimit(mixedEstablished)
	now := SessionNowNS()
	all := mixedDNATFill(s, mixedEstablished, 0, nil, now)
	stores, keys := make([]*LBDNATStore, n), make([][]natSessKey, n)
	for w := range stores {
		stores[w], keys[w] = s, all
	}
	res := benchMixed(b, mixedRun{workers: n, mix: mix, quiet: quiet,
		packet:   mixedDNATPacket(stores, keys, nil, func(w, v int) int64 { return now }),
		admitted: func() uint64 { return s.Stats().Created }})
	mixedCheckFull(b, s.Stats(), res)
}

func BenchmarkMixedDNATFull8WorkersNew5pct(b *testing.B) { benchMixedDNATFull(b, 8, mix5pct, false) }
func BenchmarkMixedDNATFull8WorkersNew16of32(b *testing.B) {
	benchMixedDNATFull(b, 8, mix16of32, false)
}
func BenchmarkMixedDNATFull8WorkersQuiet(b *testing.B) { benchMixedDNATFull(b, 8, mix16of32, true) }

func benchMixedPolFull(b *testing.B, n int, mix mixedMix, quiet bool) {
	ct := NewPolConntrack(0, 0)
	ct.SetLimit(mixedEstablished)
	now := int64(1e9)
	all := mixedPolFill(ct, mixedEstablished, 0, nil, now)
	tables, keys := make([]*PolConntrack, n), make([][]natSessKey, n)
	for w := range tables {
		tables[w], keys[w] = ct, all
	}
	res := benchMixed(b, mixedRun{workers: n, mix: mix, quiet: quiet,
		packet:   mixedPolPacket(tables, keys, nil, func(w, v int) int64 { return now }),
		admitted: func() uint64 { return ct.Stats().Created }})
	mixedCheckFull(b, ct.Stats(), res)
}

func BenchmarkMixedPolFull8WorkersNew5pct(b *testing.B)   { benchMixedPolFull(b, 8, mix5pct, false) }
func BenchmarkMixedPolFull8WorkersNew16of32(b *testing.B) { benchMixedPolFull(b, 8, mix16of32, false) }
func BenchmarkMixedPolFull8WorkersQuiet(b *testing.B)     { benchMixedPolFull(b, 8, mix16of32, true) }

// mixedSteadyStep is how far a worker's clock moves per vector in a steady
// run: the pool of unanswered sessions lasts two seconds of it at the rate
// all workers together open sessions, so a session is about two seconds old
// when it makes way.
func mixedSteadyStep(n int, perVector float64) int64 {
	return int64(2 * float64(sessGrace[sessListUnanswered]) * float64(n) * perVector / mixedEstablished)
}

// mixedReportSteady says how the new sessions of a steady run fared, per
// second, and fails if the table did not stay full.
func mixedReportSteady(b *testing.B, before, st SessTableStats, res mixedResult) {
	if st.Active != 2*mixedEstablished {
		b.Fatalf("the table did not stay full: %+v", st)
	}
	asked := float64(res.fresh)
	b.ReportMetric(float64(st.Evicted-before.Evicted)/asked, "evicted/new")
	b.ReportMetric(float64(st.Expired-before.Expired)/asked, "expired/new")
	b.ReportMetric(float64(st.Full-before.Full)/asked, "refused/new")
}

func benchMixedDNATSteady(b *testing.B, n int, mix mixedMix, perVector float64) {
	s := NewLBDNATStore()
	s.SetLimit(2 * mixedEstablished)
	all := mixedDNATFill(s, mixedEstablished, 0, nil, 0)
	for i := 0; i < mixedEstablished; i++ {
		s.forward(mixedDNATKey(1<<50|i, false), svcVIP, svcPort, tcpFlagSYN, 0)
	}
	stores, keys := make([]*LBDNATStore, n), make([][]natSessKey, n)
	for w := range stores {
		stores[w], keys[w] = s, all
	}
	step := mixedSteadyStep(n, perVector)
	before := s.Stats()
	res := benchMixed(b, mixedRun{workers: n, mix: mix,
		packet:   mixedDNATPacket(stores, keys, nil, func(w, v int) int64 { return capBenchStart + int64(v)*step }),
		admitted: func() uint64 { return s.Stats().Created }})
	mixedReportSteady(b, before, s.Stats(), res)
}

func BenchmarkMixedDNATSteady8WorkersNew5pct(b *testing.B) { benchMixedDNATSteady(b, 8, mix5pct, 1.6) }
func BenchmarkMixedDNATSteady8WorkersNew16of32(b *testing.B) {
	benchMixedDNATSteady(b, 8, mix16of32, 16)
}

func benchMixedPolSteady(b *testing.B, n int, mix mixedMix, perVector float64) {
	ct := NewPolConntrack(1<<60, 1<<60)
	ct.SetLimit(2 * mixedEstablished)
	all := mixedPolFill(ct, mixedEstablished, 0, nil, 0)
	for i := 0; i < mixedEstablished; i++ {
		k := mixedPolKey(1<<50|i, false)
		benchPolOpen(ct, k.srcA, k.srcP, 0)
	}
	tables, keys := make([]*PolConntrack, n), make([][]natSessKey, n)
	for w := range tables {
		tables[w], keys[w] = ct, all
	}
	step := mixedSteadyStep(n, perVector)
	before := ct.Stats()
	res := benchMixed(b, mixedRun{workers: n, mix: mix,
		packet:   mixedPolPacket(tables, keys, nil, func(w, v int) int64 { return capBenchStart + int64(v)*step }),
		admitted: func() uint64 { return ct.Stats().Created }})
	mixedReportSteady(b, before, ct.Stats(), res)
}

func BenchmarkMixedPolSteady8WorkersNew5pct(b *testing.B)   { benchMixedPolSteady(b, 8, mix5pct, 1.6) }
func BenchmarkMixedPolSteady8WorkersNew16of32(b *testing.B) { benchMixedPolSteady(b, 8, mix16of32, 16) }

// BenchmarkSessionTableStats: what `show session-tables` and a metrics scrape
// read from each table, with a million sessions in it. It adds up counters
// per shard and walks no session, so the number does not depend on the
// million.
func BenchmarkSessionTableStats(b *testing.B) {
	s := benchDNATStore()
	mixedDNATFill(s, 1<<20, 0, nil, 1)
	ct := benchPolTable()
	mixedPolFill(ct, 1<<20, 0, nil, 1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if a, p := s.Stats(), ct.Stats(); a.Active != 1<<20 || p.Active != 1<<20 {
			b.Fatalf("stats: %+v %+v", a, p)
		}
	}
}
