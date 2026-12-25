package dataplane

// Long-lived answered datagram flows that keep talking (QUIC connections,
// tunnels, calls) beside short ones (a query and its answer), in a table at
// its limit. A list of answered datagram flows is in the order the flows
// were last put at its tail, and a flow that talks is put there again every
// sessDatagramRefreshNs: the flows that stopped talking are at the front,
// where a search starts, however many talkers were answered before them.

import (
	"fmt"
	"os"
	"testing"
)

// talkerRun is one simulated run: talkers, each with a packet each way every
// period seconds, spread over the period or all in the same millisecond;
// udp new one-packet-each-way flows and tcp short connections a second; and
// the expiry timer every 100 ms with the runner's share of the table.
type talkerRun struct {
	limit, talkers, period int
	together               bool
	udp, tcp, seconds      int
	// burst: from second burstAt, for burstSecs seconds, the UDP rate is
	// burstRate.
	burstAt, burstSecs, burstRate int
}

// talkerResult is what the run met.
type talkerResult struct {
	offered, refused       int // new UDP flows
	tcpOffered, tcpRefused int
	lost                   int // talker packets that found no session
	// again is how many sessions were made beyond one per talker and one per
	// new flow or connection admitted: a talker's packet that found its
	// session gone asks for one like any packet, and may get it, so a talker
	// that made way and came back shows here and not in lost.
	again     int
	perSecond []int // new UDP flows and TCP connections refused, by second
	over      bool  // the table held more than its limit at the end of some second
	st        SessTableStats
}

// talkerExpireShare is the runner's: a hundredth of the table per tick,
// within its bounds (runner.sessExpireShare).
func talkerExpireShare(active int) int {
	return min(max(active/100+1, 4096), 131072, active)
}

func runTalkers(tb *batchTable, r talkerRun) (res talkerResult) {
	const short, conn = 1 << 24, 1 << 28
	now := int64(5e9)
	for i := 0; i < r.talkers; i++ {
		if !tb.pkt(protoUDP, i, false, 0, now) || !tb.pkt(protoUDP, i, true, 0, now) {
			res.lost++
		}
	}
	id, next := 0, 0
	for s := 0; s < r.seconds; s++ {
		udp := r.udp
		if r.burstSecs > 0 && s >= r.burstAt && s < r.burstAt+r.burstSecs {
			udp = r.burstRate
		}
		refused := 0
		for tick := 0; tick < 1000; tick++ {
			n := 0
			switch {
			case r.talkers == 0:
			case r.together:
				if tick == 0 && s%r.period == 0 {
					n = r.talkers
				}
			default:
				n = r.talkers / (r.period * 1000)
				if tick == 0 {
					n += r.talkers % (r.period * 1000)
				}
			}
			for ; n > 0; n-- {
				if !tb.pkt(protoUDP, next, false, 0, now) || !tb.pkt(protoUDP, next, true, 0, now) {
					res.lost++
				}
				if next++; next == r.talkers {
					next = 0
				}
			}
			for c := tick * udp / 1000; c < (tick+1)*udp/1000; c++ {
				id++
				res.offered++
				if !tb.pkt(protoUDP, short+id, false, 0, now) {
					refused++
					res.refused++
					continue
				}
				tb.pkt(protoUDP, short+id, true, 0, now)
			}
			for c := tick * r.tcp / 1000; c < (tick+1)*r.tcp/1000; c++ {
				id++
				res.tcpOffered++
				if !tb.pkt(protoTCP, conn+id, false, fSYN, now) {
					refused++
					res.tcpRefused++
					continue
				}
				tb.pkt(protoTCP, conn+id, true, fSYNACK, now)
				tb.pkt(protoTCP, conn+id, false, fACK, now)
				tb.pkt(protoTCP, conn+id, false, fFIN, now)
				tb.pkt(protoTCP, conn+id, true, fFIN, now)
			}
			now += 1e6
			if tick%100 == 99 {
				tb.expireOnce(now, talkerExpireShare(tb.active()))
			}
		}
		res.perSecond = append(res.perSecond, refused)
		if tb.active() > r.limit {
			res.over = true
		}
	}
	res.st = tb.stats()
	res.again = int(res.st.Created) - (r.talkers + res.offered - res.refused + res.tcpOffered - res.tcpRefused)
	return res
}

// TestRuleTalkersDoNotHideTheSilent: talkers answered before everything else
// in the table, then 20,000 short UDP flows and 1,000 short TCP connections
// a second for 200 s at the default limit. No new session is refused, no
// talker loses its session, the table never holds more than its limit and
// its counters add up. Without the move to the tail the talkers stay at the
// front of every shard's list, each search passes a few of them and gives
// up, and with 100,000 talkers everything new is refused for half a minute.
//
// One case runs by default; TERAPLANE_SCALE=1 runs 10,000, 100,000 and
// 300,000 talkers at periods of 1, 5, 10 and 29 s, spread and together.
func TestRuleTalkersDoNotHideTheSilent(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("millions of sessions per run")
	}
	type shape struct {
		talkers, period int
		together        bool
	}
	// By default: talkers spread over ten seconds, and fewer of them that
	// all talk in the same millisecond every 29 s, a second short of the
	// thirty after which a silent flow may make way.
	shapes := []shape{{100_000, 10, false}, {20_000, 29, true}}
	if os.Getenv("TERAPLANE_SCALE") != "" {
		shapes = nil
		for _, n := range []int{10_000, 100_000, 300_000} {
			for _, p := range []int{1, 5, 10, 29} {
				shapes = append(shapes, shape{n, p, false}, shape{n, p, true})
			}
		}
	}
	for n, sh := range shapes {
		// A fixed seed: the same run every time. And the last of the default
		// cases once more with seeds of its own.
		tables := batchTables(sessDefaultLimit, turnoverSeed)
		if n == len(shapes)-1 && os.Getenv("TERAPLANE_SCALE") == "" {
			tables = append(tables, batchTables(sessDefaultLimit)...)
		}
		for _, tb := range tables {
			name := fmt.Sprintf("%s (seed %#x), %d talkers every %d s (together %v)", tb.name, tb.seed, sh.talkers, sh.period, sh.together)
			res := runTalkers(tb, talkerRun{limit: sessDefaultLimit, talkers: sh.talkers, period: sh.period, together: sh.together,
				udp: 20_000, tcp: 1_000, seconds: 200})
			st := res.st
			t.Logf("%s: refused %d of %d UDP and %d of %d TCP, talker packets without a session %d, evicted %d datagram flows",
				name, res.refused, res.offered, res.tcpRefused, res.tcpOffered, res.lost, st.EvictedDatagrams)
			if res.refused != 0 || res.tcpRefused != 0 || st.Full != 0 {
				t.Errorf("%s: %d new UDP flows and %d TCP connections refused (%+v)", name, res.refused, res.tcpRefused, st)
			}
			if res.lost != 0 || res.again != 0 {
				t.Errorf("%s: %d packets of talkers found no session, and %d talkers were given a new one", name, res.lost, res.again)
			}
			if res.over || st.Active > sessDefaultLimit {
				t.Errorf("%s: the table held more than its limit (%+v)", name, st)
			}
			if st.Created != uint64(st.Active)+st.Expired+st.Evicted+st.Replaced || st.EvictedDatagrams == 0 {
				t.Errorf("%s: %+v: created != active + expired + evicted + replaced, or the table never filled", name, st)
			}
			tb.check(t)
		}
	}
}

// TestRuleOverloadWithTalkersRecoversLikeWithout: 20,000 new answered UDP
// flows a second, then 60,000 a second for twenty seconds, three times what
// a table of this size turns over, then 20,000 again. Once with 100,000
// talkers in the table, once without them in a table smaller by as many
// places: the same room for everything else. Overload refuses in both; the
// talkers' place on the lists must not make it refuse for longer, or more.
func TestRuleOverloadWithTalkersRecoversLikeWithout(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("millions of sessions per run")
	}
	const talkers, burstAt, burstSecs, seconds = 100_000, 60, 20, 130
	type outcome struct {
		res         talkerResult
		secs, last  int // seconds with refusals, and the last of them
		worstSecond int
	}
	run := func(tb *batchTable, limit, n int) (o outcome) {
		tb.setLimit(limit)
		o.res = runTalkers(tb, talkerRun{limit: limit, talkers: n, period: 10, udp: 20_000, tcp: 1_000, seconds: seconds,
			burstAt: burstAt, burstSecs: burstSecs, burstRate: 60_000})
		o.last = -1
		for s, r := range o.res.perSecond {
			// A second of the outage: one new session in a hundred refused,
			// or more. (In the seconds after it a search still fails now and
			// then, with or without talkers: a handful of sessions.)
			if r >= 210 {
				o.secs, o.last = o.secs+1, s
			}
			o.worstSecond = max(o.worstSecond, r)
		}
		return o
	}
	// Fixed seeds: where a flow is decides which second a search fails in.
	with, without := batchTables(sessDefaultLimit, turnoverSeed), batchTables(sessDefaultLimit, turnoverSeed)
	for k := range with {
		a := run(with[k], sessDefaultLimit, talkers)
		b := run(without[k], sessDefaultLimit-talkers, 0)
		t.Logf("%s, with talkers: refused %d of %d UDP and %d TCP, %d seconds of outage, the last second %d, at most %d in a second",
			with[k].name, a.res.refused, a.res.offered, a.res.tcpRefused, a.secs, a.last, a.worstSecond)
		t.Logf("%s, without:      refused %d of %d UDP and %d TCP, %d seconds of outage, the last second %d, at most %d in a second",
			with[k].name, b.res.refused, b.res.offered, b.res.tcpRefused, b.secs, b.last, b.worstSecond)
		t.Logf("%s, refused per second from the burst on, with / without: %v / %v",
			with[k].name, a.res.perSecond[burstAt:burstAt+burstSecs+35], b.res.perSecond[burstAt:burstAt+burstSecs+35])
		if a.res.lost != 0 || a.res.again != 0 {
			t.Errorf("%s: %d packets of talkers found no session, and %d talkers were given a new one", with[k].name, a.res.lost, a.res.again)
		}
		if b.res.refused == 0 {
			t.Fatalf("%s: three times the turnover refused nothing: the run is no overload", with[k].name)
		}
		if a.secs > b.secs+2 || a.last > b.last+2 {
			t.Errorf("%s: with talkers %d seconds of outage, the last second %d; without, %d and %d", with[k].name, a.secs, a.last, b.secs, b.last)
		}
		if total, base := a.res.refused+a.res.tcpRefused, b.res.refused+b.res.tcpRefused; total > base+base/20 {
			t.Errorf("%s: with talkers %d refused, without %d", with[k].name, total, base)
		}
		with[k].check(t)
	}
}

// TestRuleSilentFlowsInOneShard: a full table in which every flow that can
// make way is in one shard, or in two; everything else talks. New sessions
// arrive at 200 a second for twenty seconds, fewer in all than the silent
// flows there are. A search that has just taken a silent flow from a shard
// whose next flow is silent too starts there again, so the sessions are
// admitted one for one and the search does not go round the other 255
// shards between two of them; when a shard's silent flows are used up it
// goes on to the next that has some. Finding such a shard in the first place
// still takes the searches it takes: sixteen shards a search, a search
// every ten milliseconds, so up to a sixth of a second in which the sessions
// that arrive are refused, once per shard. Without the fresh start at the same
// shard three sessions a second are admitted, of 200.
func TestRuleSilentFlowsInOneShard(t *testing.T) {
	const limit, rate, seconds = 1 << 16, 200, 20
	for _, split := range []bool{false, true} {
		for _, tb := range batchTables(limit) {
			const t0 = int64(100e9)
			// The shards of the silent flows: one with all 4,096 of them, or
			// two with 1,000 and 3,096.
			first := tb.shardOfP(protoUDP, 0)
			second := first
			want := map[int]int{first: 4096}
			if split {
				for i := 1; second == first; i++ {
					second = tb.shardOfP(protoUDP, i)
				}
				want = map[int]int{first: 1000, second: 3096}
			}
			// The silent flows first, then talkers in the other shards
			// until the table is full.
			var talkers []int
			silent, answer := 0, func(i int) {
				if !tb.pkt(protoUDP, i, false, 0, t0) || !tb.pkt(protoUDP, i, true, 0, t0) {
					t.Fatalf("%s: flow %d not answered", tb.name, i)
				}
			}
			for i := 0; silent < 4096; i++ {
				if sh := tb.shardOfP(protoUDP, i); want[sh] > 0 {
					want[sh]--
					silent++
					answer(i)
				}
			}
			for i := 0; len(talkers)+silent < limit; i++ {
				if sh := tb.shardOfP(protoUDP, i); sh != first && sh != second {
					talkers = append(talkers, i)
					answer(i)
				}
			}
			admitted, refused := 0, 0
			for ms := 0; ms < seconds*1000; ms++ {
				now := t0 + sessDatagramIdleNs + 1e9 + int64(ms)*1e6
				if ms%10000 == 0 {
					for _, i := range talkers {
						tb.pkt(protoUDP, i, false, 0, now-5e9)
					}
				}
				if ms%(1000/rate) == 0 {
					if tb.pkt(protoTCP, 1<<24+ms, false, fSYN, now) {
						tb.pkt(protoTCP, 1<<24+ms, true, fSYNACK, now)
						tb.pkt(protoTCP, 1<<24+ms, false, fACK, now)
						admitted++
					} else {
						refused++
					}
				}
			}
			t.Logf("%s (two shards %v): %d of %d new sessions admitted, %.1f a second", tb.name, split, admitted, admitted+refused, float64(admitted)/seconds)
			// Round the shards once at sixteen a search and a hundred searches
			// a second, at 200 new sessions a second: 32, and a few.
			allowed := 40 * len(want)
			if st := tb.stats(); refused > allowed || st.EvictedDatagrams != uint64(admitted) || st.Active != limit {
				t.Errorf("%s (two shards %v): %d new sessions refused, want at most %d, with %d silent flows to take (%+v)",
					tb.name, split, refused, allowed, silent-admitted, st)
			}
			tb.check(t)
		}
	}
}

// TestRuleNoStepBetweenLimits: what a table refuses does not change between
// a limit of 4,095 and one of 4,096. 2,000 talkers with 60 new answered
// flows a second for 180 s, and no talkers with a thirty-second of the
// limit in new flows a second: nothing is refused at either limit.
func TestRuleNoStepBetweenLimits(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("six minutes of simulated time per table, on one goroutine")
	}
	for _, limit := range []int{4095, 4096} {
		for _, r := range []talkerRun{
			{limit: limit, talkers: 2000, period: 10, udp: 60, tcp: 10, seconds: 180},
			{limit: limit, udp: limit / 32, seconds: 180},
		} {
			for _, tb := range batchTables(limit, turnoverSeed) {
				res := runTalkers(tb, r)
				if res.refused != 0 || res.tcpRefused != 0 || res.lost != 0 || res.again != 0 || res.over {
					t.Errorf("%s, limit %d, %d talkers, %d new flows/s: %d UDP and %d TCP refused, %d talker packets without a session (%+v)",
						tb.name, limit, r.talkers, r.udp, res.refused, res.tcpRefused, res.lost, res.st)
				}
				tb.check(t)
			}
		}
	}
}
