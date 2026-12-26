package dataplane

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// --- forwarding while a large table is being expired ---------------------------
//
// A table of a million established sessions, eight workers sending packets of
// them, and expiry running as it does in a router: the vectors' rate, the
// percentiles of the time a vector takes up to the 99.99th and the longest
// vector show what expiry does to forwarding, and expiry-ms/s is the time
// expiry itself took per second.

const expiryBenchSessions = 1 << 20

// expiryBench runs established-only vectors against tables of
// expiryBenchSessions sessions while expiry runs. inline is called once per
// vector by each worker, tick every 100 ms by a goroutine of its own; each
// returns the time it spent on expiry. The packets and the ticks read one
// clock, the session clock: nothing in the table is ever past its idle
// limit, and held says so at the end. A tick that asked with another clock
// would find every session expired and time a table being emptied.
func expiryBench(b *testing.B, packet func(w, v, p int, now int64), inline func(now int64) time.Duration, tick func(now int64) time.Duration, held func() int) {
	const workers = 8
	var spent atomic.Int64
	nows := make([]struct {
		t int64
		_ [56]byte
	}, workers)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				spent.Add(int64(tick(SessionNowNS())))
			}
		}
	}()
	start := time.Now()
	benchMixed(b, mixedRun{workers: workers, mix: mixNone,
		packet: func(w, v, p int, fresh bool) {
			if p == 0 {
				nows[w].t = SessionNowNS()
				if d := inline(nows[w].t); d != 0 {
					spent.Add(int64(d))
				}
			}
			packet(w, v, p, nows[w].t)
		},
		admitted: func() uint64 { return 0 }})
	elapsed := time.Since(start).Seconds()
	close(stop)
	wg.Wait()
	b.ReportMetric(float64(spent.Load())/1e6/elapsed, "expiry-ms/s")
	if n := held(); n != expiryBenchSessions {
		b.Fatalf("the table holds %d sessions after the run, want the %d it started with: expiry removed live sessions", n, expiryBenchSessions)
	}
}

func BenchmarkMixedDNAT8WorkersEst1MExpiry(b *testing.B) {
	s := benchDNATStore()
	keys := mixedDNATFill(s, expiryBenchSessions, 0, nil, SessionNowNS())
	expiryBench(b, func(w, v, p int, now int64) {
		k := keys[(w*7919+v*mixedVector+p)%len(keys)]
		if p&1 == 0 {
			s.forward(k, svcVIP, svcPort, tcpFlagACK, now)
		} else {
			s.reverse(k, tcpFlagACK, now)
		}
	}, func(now int64) time.Duration { return benchDNATExpiryInline(s, now) },
		func(now int64) time.Duration { return benchDNATExpiryTick(s, now) }, s.Active)
}

func BenchmarkMixedPol8WorkersEst1MExpiry(b *testing.B) {
	ct := benchPolTable()
	keys := mixedPolFill(ct, expiryBenchSessions, 0, nil, SessionNowNS())
	expiryBench(b, func(w, v, p int, now int64) {
		k := keys[(w*7919+v*mixedVector+p)%len(keys)]
		if p&1 == 1 {
			k = mixedPolMirror(k)
		}
		ct.Seen(k, now, 64, tcpFlagACK)
	}, func(now int64) time.Duration { return benchPolExpiryInline(ct, now) },
		func(now int64) time.Duration { return benchPolExpiryTick(ct, now) }, ct.Active)
}

// --- what expiry costs with nobody forwarding ---------------------------------
//
// One second's worth of expiry on an otherwise idle table of n established
// sessions, none of which has expired: the steady cost of looking.

func benchExpirySecond(b *testing.B, second func(n int) (run func(now int64), held func() int)) {
	for _, n := range []int{0, 1, 10, 100, 1000, 100_000, 1 << 20} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			run, held := second(n)
			// The time stays within a second of when the sessions were
			// made: however many iterations, none of them expires.
			now := SessionNowNS()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				run(now + int64(i%1_000_000_000))
			}
			b.StopTimer()
			if got := held(); got != n {
				b.Fatalf("the table holds %d sessions after the run, want %d", got, n)
			}
		})
	}
}

func BenchmarkLBDNATExpirySecond(b *testing.B) {
	benchExpirySecond(b, func(n int) (func(int64), func() int) {
		s := benchDNATStore()
		mixedDNATFill(s, n, 0, nil, SessionNowNS())
		return func(now int64) { benchDNATExpirySecond(s, now) }, s.Active
	})
}

func BenchmarkPolConntrackExpirySecond(b *testing.B) {
	benchExpirySecond(b, func(n int) (func(int64), func() int) {
		ct := benchPolTable()
		mixedPolFill(ct, n, 0, nil, SessionNowNS())
		return func(now int64) { benchPolExpirySecond(ct, now) }, ct.Active
	})
}

// BenchmarkExpiryTickSparse: one tick of the expiry timer on a table of a few
// sessions, where the cost is the round of the shards and not the sessions.
func BenchmarkExpiryTickSparse(b *testing.B) {
	for _, n := range []int{0, 1, 2, 10, 100, 1000, 4096} {
		b.Run(fmt.Sprintf("lb-dnat/%d", n), func(b *testing.B) {
			s := benchDNATStore()
			mixedDNATFill(s, n, 0, nil, 1)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchDNATExpiryTick(s, 2)
			}
		})
		b.Run(fmt.Sprintf("endpoint-policy/%d", n), func(b *testing.B) {
			ct := benchPolTable()
			mixedPolFill(ct, n, 0, nil, 1)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchPolExpiryTick(ct, 2)
			}
		})
	}
}

// The expiry of this tree, as the runner drives it: every 100 ms a hundredth
// of the table, at least 4096 sessions, at most 131072 and never more than
// it holds, with 20 ms for the table (runner/sessions.go). Nothing runs in
// the packet path. Counting the table's sessions is part of a tick, and of
// what is timed.

// benchExpiryBudget is what the runner gives a table per tick
// (runner.sessExpireBudget).
const benchExpiryBudget = 20 * time.Millisecond

func benchExpiryTick(count func() int, expire func(now int64, records int, deadline time.Time) (int, int), now int64) time.Duration {
	start := time.Now()
	active := count()
	share := active/100 + 1
	if share < 4096 {
		share = 4096
	}
	if share > 1<<17 {
		share = 1 << 17
	}
	if share > active {
		share = active
	}
	if share > 0 {
		expire(now, share, start.Add(benchExpiryBudget))
	}
	return time.Since(start)
}

func benchDNATExpiryInline(s *LBDNATStore, now int64) time.Duration { return 0 }
func benchDNATExpiryTick(s *LBDNATStore, now int64) time.Duration {
	return benchExpiryTick(s.Active, s.Expire, now)
}
func benchDNATExpirySecond(s *LBDNATStore, now int64) {
	for i := 0; i < 10; i++ {
		benchExpiryTick(s.Active, s.Expire, now)
	}
}
func benchPolExpiryInline(ct *PolConntrack, now int64) time.Duration { return 0 }
func benchPolExpiryTick(ct *PolConntrack, now int64) time.Duration {
	return benchExpiryTick(ct.Active, ct.Expire, now)
}
func benchPolExpirySecond(ct *PolConntrack, now int64) {
	for i := 0; i < 10; i++ {
		benchExpiryTick(ct.Active, ct.Expire, now)
	}
}
