package dataplane

import (
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- vectors of established and new sessions on several workers ---------------
//
// A worker handles packets a vector at a time, and a worker is one OS thread:
// while it waits for a lock, the packets of established connections in the
// same vector wait with it. These benchmarks give each of several locked
// threads vectors of 32 packets against one shared table that holds 65,536
// established sessions. Some packets open a new session; the rest belong to
// established ones, in both directions.
//
// All workers run for the same interval, b.N milliseconds, started once
// every thread is locked and ready: run them with -benchtime=1000x for one
// second. They report
//
//	Mpps            packets of all workers over the common interval
//	w-min-Mpps      the slowest worker's packets over the same interval
//	p99-ns/vec      99th and 99.9th percentile of the time one vector takes
//	ksess/s         sessions admitted per second, thousands
//	quiet-Mpps      with a quiet worker: worker 0 gets established packets
//	quiet-p99       only, and its rate and percentile are given apart: what a
//	                worker with no new sessions pays for its neighbours'
//
// How the new sessions are mixed in:
//
//	New1pct, New5pct            every 100th or 20th packet
//	New1pctBurst, New5pctBurst  the same share, as whole vectors: 1 or 5
//	                            vectors of every 100 are all new sessions
//	New2of32, New16of32         the first 2 or 16 packets of every vector
//	                            (6.25% and 50%)

const (
	mixedVector      = 32
	mixedEstablished = 1 << 16
)

// A mix says whether packet p of a worker's vector v opens a new session.
type mixedMix func(v, p int) bool

func mixNone(v, p int) bool      { return false }
func mix1pct(v, p int) bool      { return (v*mixedVector+p)%100 == 0 }
func mix5pct(v, p int) bool      { return (v*mixedVector+p)%20 == 0 }
func mix1pctBurst(v, p int) bool { return v%100 == 0 }
func mix5pctBurst(v, p int) bool { return v%100 < 5 }
func mix2of32(v, p int) bool     { return p < 2 }
func mix16of32(v, p int) bool    { return p < 16 }

// mixedTimes counts the times a worker's vectors took, every one of a run
// however long it is: by size, in 32 steps per doubling, so that a quantile
// read from it is within three percent of the time it stands for. A list of
// the times themselves would have to stop somewhere, and a run that is long
// enough to see what happens every few seconds would be past its end before
// the first of those.
type mixedTimes struct {
	n [64 + 58*32]uint32
}

func mixedBin(ns int64) int {
	if ns < 0 {
		return 0
	}
	if ns < 64 {
		return int(ns)
	}
	m := bits.Len64(uint64(ns)) - 1 // 6 or more
	return 64 + (m-6)*32 + int(uint64(ns)>>(m-5)&31)
}

// mixedBinTime is the middle of a bin, in nanoseconds.
func mixedBinTime(bin int) float64 {
	if bin < 64 {
		return float64(bin)
	}
	m, sub := (bin-64)/32+6, (bin-64)%32
	lo := float64(uint64(1)<<m) + float64(sub)*float64(uint64(1)<<(m-5))
	return lo + float64(uint64(1)<<(m-5))/2
}

func (t *mixedTimes) add(ns int64) { t.n[mixedBin(ns)]++ }

// mixedQuantile is the time below which the share q of all the workers'
// vectors stayed.
func mixedQuantile(ws []mixedTimes, q float64) float64 {
	var total uint64
	for w := range ws {
		for _, c := range ws[w].n {
			total += uint64(c)
		}
	}
	want, seen := uint64(float64(total-1)*q), uint64(0)
	for bin := range ws[0].n {
		for w := range ws {
			seen += uint64(ws[w].n[bin])
		}
		if seen > want {
			return mixedBinTime(bin)
		}
	}
	return 0
}

// mixedRun describes one benchmark run.
type mixedRun struct {
	workers int
	mix     mixedMix
	quiet   bool // worker 0 gets no new sessions
	// packet handles packet p of worker w's vector v; fresh says it opens a
	// new session.
	packet func(w, v, p int, fresh bool)
	// admitted returns how many sessions the tables have admitted so far.
	admitted func() uint64
}

// mixedResult is what a run measured, for a benchmark that checks more.
type mixedResult struct {
	fresh   uint64  // packets that asked for a new session
	vectors []int   // per worker
	elapsed float64 // seconds the workers ran
}

func benchMixed(b *testing.B, r mixedRun) mixedResult {
	n := r.workers
	lat := make([]mixedTimes, n)
	vectors := make([]int, n)
	fresh := make([]uint64, n)
	var stop atomic.Bool
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for w := 0; w < n; w++ {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			mix := r.mix
			if r.quiet && w == 0 {
				mix = mixNone
			}
			ready.Done()
			<-start
			prev := time.Now()
			v, asked := 0, uint64(0)
			for ; !stop.Load(); v++ {
				for p := 0; p < mixedVector; p++ {
					f := mix(v, p)
					if f {
						asked++
					}
					r.packet(w, v, p, f)
				}
				t := time.Now()
				lat[w].add(int64(t.Sub(prev)))
				prev = t
			}
			vectors[w], fresh[w] = v, asked
		}()
	}
	ready.Wait()
	before := r.admitted()
	b.ResetTimer()
	t0 := time.Now()
	close(start)
	time.Sleep(time.Duration(b.N) * time.Millisecond)
	stop.Store(true)
	elapsed := time.Since(t0).Seconds()
	done.Wait()
	b.StopTimer()
	after := r.admitted()

	pct := func(ws []mixedTimes, q float64) float64 { return mixedQuantile(ws, q) }
	mpps := func(v int) float64 { return float64(v*mixedVector) / elapsed / 1e6 }
	total, slowest := 0, vectors[0]
	res := mixedResult{vectors: vectors, elapsed: elapsed}
	for w, v := range vectors {
		total += v
		if v < slowest {
			slowest = v
		}
		res.fresh += fresh[w]
	}
	b.ReportMetric(mpps(total), "Mpps")
	b.ReportMetric(mpps(slowest), "w-min-Mpps")
	b.ReportMetric(pct(lat, 0.99), "p99-ns/vec")
	b.ReportMetric(pct(lat, 0.999), "p99.9-ns/vec")
	b.ReportMetric(pct(lat, 0.9999), "p99.99-ns/vec")
	b.ReportMetric(pct(lat, 1), "max-ns/vec")
	b.ReportMetric(float64(after-before)/elapsed/1e3, "ksess/s")
	if r.quiet {
		b.ReportMetric(mpps(vectors[0]), "quiet-Mpps")
		b.ReportMetric(pct(lat[:1], 0.99), "quiet-p99-ns/vec")
	}
	return res
}

// mixedShardSplit is how many shards a quiet worker has to itself in the
// disjoint-shards runs.
const mixedShardSplit = 32

// --- DNAT ---

// mixedDNATKey is the i-th key of a mixed run. The keys of established
// sessions and of new ones differ in the low bit of the client port, so that
// among tens of millions of new sessions none is an established one by
// chance: a run against a full table counts on every new session being new.
func mixedDNATKey(i int, fresh bool) natSessKey {
	k := dnatBenchKey(i)
	k.dstP &^= 1
	if fresh {
		k.dstP |= 1
	}
	return k
}

// mixedDNATFill makes n established sessions in s whose shard satisfies ok,
// and returns their keys.
func mixedDNATFill(s *LBDNATStore, n int, seed int, ok func(shard int) bool, now int64) []natSessKey {
	keys := make([]natSessKey, 0, n)
	for i := seed; len(keys) < n; i++ {
		k := mixedDNATKey(i, false)
		if ok != nil && !ok(benchDNATShard(s, k)) {
			continue
		}
		s.forward(k, svcVIP, svcPort, tcpFlagSYN, now)
		s.reverse(k, tcpFlagSYN|tcpFlagACK, now)
		s.forward(k, svcVIP, svcPort, tcpFlagACK, now)
		keys = append(keys, k)
	}
	return keys
}

// mixedDNATPacket handles one packet: an established session's, forward or
// reverse, from the worker's key set, or a new session's first.
func mixedDNATPacket(stores []*LBDNATStore, keys [][]natSessKey, freshOK func(w, shard int) bool, now func(w, v int) int64) func(w, v, p int, fresh bool) {
	next := make([]struct {
		n int
		_ [56]byte
	}, len(stores))
	return func(w, v, p int, fresh bool) {
		s := stores[w]
		if fresh {
			for {
				next[w].n++
				k := mixedDNATKey((w+1)<<40|next[w].n, true)
				if freshOK == nil || freshOK(w, benchDNATShard(s, k)) {
					s.forward(k, svcVIP, svcPort, tcpFlagSYN, now(w, v))
					return
				}
			}
		}
		ks := keys[w]
		k := ks[(w*7919+v*mixedVector+p)%len(ks)]
		if p&1 == 0 {
			s.forward(k, svcVIP, svcPort, tcpFlagACK, now(w, v))
		} else {
			s.reverse(k, tcpFlagACK, now(w, v))
		}
	}
}

// How the workers of a run share stores and shards.
const (
	mixedShared   = iota // one store, every worker anywhere in it
	mixedDisjoint        // one store; worker 0 alone in the first mixedShardSplit shards
	mixedSeparate        // worker 0 has a store of its own
)

func benchMixedDNAT(b *testing.B, n int, mix mixedMix, quiet bool, layout int) {
	now := SessionNowNS()
	clock := func(w, v int) int64 { return now }
	shared := benchDNATStore()
	stores := make([]*LBDNATStore, n)
	keys := make([][]natSessKey, n)
	var freshOK func(w, shard int) bool
	switch layout {
	case mixedShared:
		all := mixedDNATFill(shared, mixedEstablished, 0, nil, now)
		for w := range stores {
			stores[w], keys[w] = shared, all
		}
	case mixedDisjoint:
		mine := mixedDNATFill(shared, mixedEstablished/n, 0, func(sh int) bool { return sh < mixedShardSplit }, now)
		rest := mixedDNATFill(shared, mixedEstablished-len(mine), 1<<30, func(sh int) bool { return sh >= mixedShardSplit }, now)
		for w := range stores {
			stores[w], keys[w] = shared, rest
		}
		keys[0] = mine
		freshOK = func(w, sh int) bool { return sh >= mixedShardSplit }
	case mixedSeparate:
		own := benchDNATStore()
		mine := mixedDNATFill(own, mixedEstablished/n, 0, nil, now)
		rest := mixedDNATFill(shared, mixedEstablished-len(mine), 1<<30, nil, now)
		for w := range stores {
			stores[w], keys[w] = shared, rest
		}
		stores[0], keys[0] = own, mine
	}
	benchMixed(b, mixedRun{workers: n, mix: mix, quiet: quiet,
		packet:   mixedDNATPacket(stores, keys, freshOK, clock),
		admitted: func() uint64 { return benchDNATCreated(shared) }})
}

func BenchmarkMixedDNAT8WorkersEst(b *testing.B) { benchMixedDNAT(b, 8, mixNone, false, mixedShared) }
func BenchmarkMixedDNAT8WorkersNew1pct(b *testing.B) {
	benchMixedDNAT(b, 8, mix1pct, false, mixedShared)
}
func BenchmarkMixedDNAT8WorkersNew1pctBurst(b *testing.B) {
	benchMixedDNAT(b, 8, mix1pctBurst, false, mixedShared)
}
func BenchmarkMixedDNAT8WorkersNew5pct(b *testing.B) {
	benchMixedDNAT(b, 8, mix5pct, false, mixedShared)
}
func BenchmarkMixedDNAT8WorkersNew5pctBurst(b *testing.B) {
	benchMixedDNAT(b, 8, mix5pctBurst, false, mixedShared)
}
func BenchmarkMixedDNAT8WorkersNew2of32(b *testing.B) {
	benchMixedDNAT(b, 8, mix2of32, false, mixedShared)
}
func BenchmarkMixedDNAT8WorkersNew16of32(b *testing.B) {
	benchMixedDNAT(b, 8, mix16of32, false, mixedShared)
}
func BenchmarkMixedDNAT4WorkersEst(b *testing.B) { benchMixedDNAT(b, 4, mixNone, false, mixedShared) }
func BenchmarkMixedDNAT4WorkersNew5pct(b *testing.B) {
	benchMixedDNAT(b, 4, mix5pct, false, mixedShared)
}
func BenchmarkMixedDNAT4WorkersNew16of32(b *testing.B) {
	benchMixedDNAT(b, 4, mix16of32, false, mixedShared)
}

// A quiet worker beside seven that open 16 sessions per vector: in one
// store, in one store with shards of its own, and with a store of its own.
// The last two take away, in turn, the shard locks and everything else the
// worker shares with its neighbours' table.
func BenchmarkMixedDNAT8WorkersQuiet(b *testing.B) {
	benchMixedDNAT(b, 8, mix16of32, true, mixedShared)
}
func BenchmarkMixedDNAT8WorkersQuietDisjoint(b *testing.B) {
	benchMixedDNAT(b, 8, mix16of32, true, mixedDisjoint)
}
func BenchmarkMixedDNAT8WorkersQuietSeparate(b *testing.B) {
	benchMixedDNAT(b, 8, mix16of32, true, mixedSeparate)
}

// --- policy ---

// mixedPolKey is the forward key of the i-th client's session. As in
// mixedDNATKey, the low bit of the client port keeps new sessions apart from
// established ones.
func mixedPolKey(i int, fresh bool) natSessKey {
	r := benchMix(uint64(i))
	k := natSessKey{proto: protoTCP, srcA: uint32(r), dstA: svcBackend, srcP: uint16(r>>32) &^ 1, dstP: svcTarget}
	if fresh {
		k.srcP |= 1
	}
	return k
}

func mixedPolMirror(k natSessKey) natSessKey {
	return natSessKey{proto: k.proto, srcA: k.dstA, dstA: k.srcA, srcP: k.dstP, dstP: k.srcP, scope: k.scope}
}

// mixedPolShardsOK reports whether both shards a session's keys are in
// satisfy ok.
func mixedPolShardsOK(ct *PolConntrack, k natSessKey, ok func(shard int) bool) bool {
	a, b := benchPolShards(ct, k)
	return ok(a) && ok(b)
}

func mixedPolFill(ct *PolConntrack, n int, seed int, ok func(shard int) bool, now int64) []natSessKey {
	keys := make([]natSessKey, 0, n)
	for i := seed; len(keys) < n; i++ {
		k := mixedPolKey(i, false)
		if ok != nil && !mixedPolShardsOK(ct, k, ok) {
			continue
		}
		benchPolOpen(ct, k.srcA, k.srcP, now)
		ct.Seen(mixedPolMirror(k), now, 64, tcpFlagSYN|tcpFlagACK)
		ct.Seen(k, now, 64, tcpFlagACK)
		keys = append(keys, k)
	}
	return keys
}

// mixedPolPacket handles one packet as the policy node does: the lookup, and
// for a new connection the creation that follows its miss.
func mixedPolPacket(tables []*PolConntrack, keys [][]natSessKey, freshOK func(shard int) bool, now func(w, v int) int64) func(w, v, p int, fresh bool) {
	next := make([]struct {
		n int
		_ [56]byte
	}, len(tables))
	return func(w, v, p int, fresh bool) {
		ct := tables[w]
		if fresh {
			for {
				next[w].n++
				k := mixedPolKey((w+1)<<40|next[w].n, true)
				if freshOK == nil || mixedPolShardsOK(ct, k, freshOK) {
					if !ct.Seen(k, now(w, v), 64, tcpFlagSYN) {
						benchPolOpen(ct, k.srcA, k.srcP, now(w, v))
					}
					return
				}
			}
		}
		ks := keys[w]
		k := ks[(w*7919+v*mixedVector+p)%len(ks)]
		if p&1 == 1 {
			k = mixedPolMirror(k)
		}
		ct.Seen(k, now(w, v), 64, tcpFlagACK)
	}
}

func benchMixedPol(b *testing.B, n int, mix mixedMix, quiet bool, layout int) {
	now := int64(1e9)
	clock := func(w, v int) int64 { return now }
	shared := benchPolTable()
	tables := make([]*PolConntrack, n)
	keys := make([][]natSessKey, n)
	var freshOK func(shard int) bool
	switch layout {
	case mixedShared:
		all := mixedPolFill(shared, mixedEstablished, 0, nil, now)
		for w := range tables {
			tables[w], keys[w] = shared, all
		}
	case mixedDisjoint:
		mine := mixedPolFill(shared, mixedEstablished/n, 0, func(sh int) bool { return sh < mixedShardSplit }, now)
		freshOK = func(sh int) bool { return sh >= mixedShardSplit }
		rest := mixedPolFill(shared, mixedEstablished-len(mine), 1<<30, freshOK, now)
		for w := range tables {
			tables[w], keys[w] = shared, rest
		}
		keys[0] = mine
	case mixedSeparate:
		own := benchPolTable()
		mine := mixedPolFill(own, mixedEstablished/n, 0, nil, now)
		rest := mixedPolFill(shared, mixedEstablished-len(mine), 1<<30, nil, now)
		for w := range tables {
			tables[w], keys[w] = shared, rest
		}
		tables[0], keys[0] = own, mine
	}
	benchMixed(b, mixedRun{workers: n, mix: mix, quiet: quiet,
		packet:   mixedPolPacket(tables, keys, freshOK, clock),
		admitted: func() uint64 { return benchPolCreated(shared) }})
}

func BenchmarkMixedPol8WorkersEst(b *testing.B)     { benchMixedPol(b, 8, mixNone, false, mixedShared) }
func BenchmarkMixedPol8WorkersNew1pct(b *testing.B) { benchMixedPol(b, 8, mix1pct, false, mixedShared) }
func BenchmarkMixedPol8WorkersNew1pctBurst(b *testing.B) {
	benchMixedPol(b, 8, mix1pctBurst, false, mixedShared)
}
func BenchmarkMixedPol8WorkersNew5pct(b *testing.B) { benchMixedPol(b, 8, mix5pct, false, mixedShared) }
func BenchmarkMixedPol8WorkersNew5pctBurst(b *testing.B) {
	benchMixedPol(b, 8, mix5pctBurst, false, mixedShared)
}
func BenchmarkMixedPol8WorkersNew2of32(b *testing.B) {
	benchMixedPol(b, 8, mix2of32, false, mixedShared)
}
func BenchmarkMixedPol8WorkersNew16of32(b *testing.B) {
	benchMixedPol(b, 8, mix16of32, false, mixedShared)
}
func BenchmarkMixedPol4WorkersEst(b *testing.B)     { benchMixedPol(b, 4, mixNone, false, mixedShared) }
func BenchmarkMixedPol4WorkersNew5pct(b *testing.B) { benchMixedPol(b, 4, mix5pct, false, mixedShared) }
func BenchmarkMixedPol4WorkersNew16of32(b *testing.B) {
	benchMixedPol(b, 4, mix16of32, false, mixedShared)
}

func BenchmarkMixedPol8WorkersQuiet(b *testing.B) { benchMixedPol(b, 8, mix16of32, true, mixedShared) }
func BenchmarkMixedPol8WorkersQuietDisjoint(b *testing.B) {
	benchMixedPol(b, 8, mix16of32, true, mixedDisjoint)
}
func BenchmarkMixedPol8WorkersQuietSeparate(b *testing.B) {
	benchMixedPol(b, 8, mix16of32, true, mixedSeparate)
}

// What differs between the trees these benchmarks are run on.

// benchDNATShard is the shard a DNAT key is in.
func benchDNATShard(s *LBDNATStore, k natSessKey) int { return s.shardOf(k) }

// benchPolShards are the shards a policy session's two keys are in.
func benchPolShards(ct *PolConntrack, k natSessKey) (int, int) {
	return ct.shardOf(k), ct.shardOf(mixedPolMirror(k))
}

// benchDNATCreated and benchPolCreated are how many sessions a table has
// admitted.
func benchDNATCreated(s *LBDNATStore) uint64  { return s.Stats().Created }
func benchPolCreated(ct *PolConntrack) uint64 { return ct.Stats().Created }

// --- more shares of new sessions ---------------------------------------------

func mix4of32(v, p int) bool { return p < 4 }
func mix8of32(v, p int) bool { return p < 8 }

func BenchmarkMixedDNAT8WorkersNew4of32(b *testing.B) {
	benchMixedDNAT(b, 8, mix4of32, false, mixedShared)
}
func BenchmarkMixedDNAT8WorkersNew8of32(b *testing.B) {
	benchMixedDNAT(b, 8, mix8of32, false, mixedShared)
}
func BenchmarkMixedPol8WorkersNew4of32(b *testing.B) {
	benchMixedPol(b, 8, mix4of32, false, mixedShared)
}
func BenchmarkMixedPol8WorkersNew8of32(b *testing.B) {
	benchMixedPol(b, 8, mix8of32, false, mixedShared)
}
