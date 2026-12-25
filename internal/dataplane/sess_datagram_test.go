package dataplane

// Answered flows without a connection to follow (sess_cap.go, Pressure): how
// a full table turns them over.

import (
	"fmt"
	"testing"
)

// turnoverSeed is the seed of the tables in the turnover runs that must come
// out the same every time.
const turnoverSeed = 0x5eed0f7ab1e5

// TestRuleShortFlowsTurnOver: DNS-like traffic, one packet each way per flow
// and then silence, at a rate whose thirty seconds of flows fit in the table,
// with short TCP connections beside it. Simulated time, no expiry walk: every
// place has to come from a session that makes way. A search stops at the
// first flow it finds silent for thirty seconds, so it removes one flow for
// each one it needs and does not run past the silent ones.
//
// With thirty seconds of flows in two thirds of the table, or in more than
// four fifths of it, nothing is refused, of either kind: 300 runs of each
// at a limit of 65,536. A search is bounded, not exhaustive, so that is what
// was measured and not a guarantee: it goes round sixteen shards that have
// such flows, and when it went round four, three
// runs in 300 at four fifths refused the sessions of ten milliseconds. The run at the default limit is
// long and has not been repeated as often; it allows one new session in ten
// thousand. Without the stop at the first silent flow more than one in ten
// is refused.
//
// Where a flow is depends on the tables' seeds, so the runs that must refuse
// nothing have a fixed one.
func TestRuleShortFlowsTurnOver(t *testing.T) {
	cases := []struct {
		limit, flows, tcp, seconds int
		seed                       uint64  // of the tables' hashes; 0 draws one
		allowed                    float64 // refused, as a share of what was offered
		heavy                      bool
	}{
		// With a seed the run is the same every time, and refuses nothing.
		// The first is small, and the one that runs under the race
		// detector: thirty seconds of flows in three quarters of a table of
		// 4,096, for two minutes.
		{4096, 100, 10, 120, turnoverSeed, 0, false},
		{65536, 1400, 100, 900, turnoverSeed, 0, false},
		{65536, 1800, 100, 900, turnoverSeed, 0, false},
		{sessDefaultLimit, 30000, 500, 180, turnoverSeed, 0, true},
		// And one with seeds of its own each run.
		{65536, 1400, 100, 900, 0, 1e-4, false},
	}
	for _, c := range cases {
		if c.heavy && (testing.Short() || raceEnabled) {
			continue
		}
		if c.limit > 4096 && raceEnabled {
			// One goroutine and millions of sessions: minutes under the race
			// detector, and nothing it could race with.
			continue
		}
		tables := batchTables(c.limit)
		if c.seed != 0 {
			tables = batchTables(c.limit, c.seed)
		}
		for _, tb := range tables {
			name := fmt.Sprintf("%s (seed %#x), limit %d, %d flows/s and %d TCP connections/s for %d s", tb.name, tb.seed, c.limit, c.flows, c.tcp, c.seconds)
			id := 0
			refusedUDP, refusedTCP := 0, 0
			for sec := 0; sec < c.seconds; sec++ {
				base := int64(1000+sec) * ruleSec
				every := c.flows / c.tcp
				for i := 0; i < c.flows; i++ {
					now := base + int64(i)*ruleSec/int64(c.flows)
					if tb.pkt(protoUDP, id, false, 0, now) {
						tb.pkt(protoUDP, id, true, 0, now+1000)
					} else {
						refusedUDP++
					}
					id++
					if i%every == 0 {
						if tb.pkt(protoTCP, id, false, fSYN, now) {
							tb.pkt(protoTCP, id, true, fSYNACK, now+1000)
							tb.pkt(protoTCP, id, false, fACK, now+2000)
							tb.pkt(protoTCP, id, false, fFIN, now+3000)
							tb.pkt(protoTCP, id, true, fFIN, now+4000)
						} else {
							refusedTCP++
						}
						id++
					}
				}
			}
			st := tb.stats()
			if refused := refusedUDP + refusedTCP; float64(refused) > c.allowed*float64(id) {
				t.Fatalf("%s: %d UDP flows and %d TCP connections refused of %d (%+v)", name, refusedUDP, refusedTCP, id, st)
			}
			if st.Active > c.limit || st.Full != uint64(refusedUDP+refusedTCP) {
				t.Fatalf("%s: %+v", name, st)
			}
			if c.flows*c.seconds > 2*c.limit && st.EvictedDatagrams == 0 {
				t.Fatalf("%s: no datagram flow made way: the test did not fill the table (%+v)", name, st)
			}
			t.Logf("%s: evicted %d datagram flows and %d finished connections, refused %d of %d", name, st.EvictedDatagrams, st.EvictedFinished, refusedUDP+refusedTCP, id)
		}
	}
}

// TestRuleSilentFlowsAreFoundAfterTheMarksPassedThem: a full table of UDP
// flows that all keep talking, and new sessions that are refused for a while:
// every failed search moves the marks past flows that were active then. Then
// part of the flows fall silent. The searches that follow find one within a
// number of looks that the share of silent flows sets, not the size of the
// table: a look takes in four flows of each shard it visits.
func TestRuleSilentFlowsAreFoundAfterTheMarksPassedThem(t *testing.T) {
	if raceEnabled {
		t.Skip("one goroutine: nothing for the race detector")
	}
	const limit = 65536
	for _, c := range []struct {
		name   string
		silent func(i int) bool // flow i falls silent
		most   int              // searches until the first one makes way, at most
	}{
		{"the oldest tenth", func(i int) bool { return i < limit/10 }, 40},
		{"a tenth, spread", func(i int) bool { return i%10 == 0 }, 40},
		{"the oldest hundredth", func(i int) bool { return i < limit/100 }, 400},
		{"one in a hundred, spread", func(i int) bool { return i%100 == 0 }, 400},
	} {
		for _, tb := range batchTables(limit) {
			now := int64(1000 * ruleSec)
			for i := 0; i < limit; i++ {
				tb.pkt(protoUDP, i, false, 0, now+int64(i))
				tb.pkt(protoUDP, i, true, 0, now+int64(i))
			}
			// Forty seconds in which everybody keeps talking and every new
			// session is refused: 400 failed searches.
			id := limit
			for step := 0; step < 400; step++ {
				now += 100_000_000
				if step%100 == 0 {
					for i := 0; i < limit; i++ {
						tb.pkt(protoUDP, i, false, 0, now)
					}
				}
				if tb.pkt(protoTCP, id, false, fSYN, now) {
					t.Fatalf("%s, %s: a session was admitted while every flow was talking", tb.name, c.name)
				}
				id++
			}
			// The chosen ones fall silent; the rest go on.
			quiet := now
			for i := 0; i < limit; i++ {
				tb.pkt(protoUDP, i, false, 0, quiet)
			}
			searches := 0
			for {
				now += 2 * sessRetryNs
				if now-quiet < 50*ruleSec && (now-quiet)%(10*ruleSec) < 2*sessRetryNs {
					for i := 0; i < limit; i++ {
						if !c.silent(i) {
							tb.pkt(protoUDP, i, false, 0, now)
						}
					}
				}
				if now-quiet < sessDatagramIdleNs {
					continue
				}
				searches++
				if tb.pkt(protoTCP, id, false, fSYN, now) {
					break
				}
				id++
				if searches > 20000 {
					t.Fatalf("%s, %s: no silent flow found in %d searches", tb.name, c.name, searches)
				}
			}
			t.Logf("%-8s %-26s first silent flow found by search %d", tb.name, c.name, searches)
			if searches > c.most {
				t.Errorf("%s, %s: %d searches to find a silent flow, want at most %d", tb.name, c.name, searches, c.most)
			}
			if st := tb.stats(); st.EvictedDatagrams != 1 {
				t.Fatalf("%s, %s: %+v", tb.name, c.name, st)
			}
		}
	}
}

// TestRuleAnsweredICMPMakesWayLikeUDP: an answered ICMP exchange is a
// datagram flow like an answered UDP one. Silent for thirty seconds it makes
// way for a new session in a full table, to the nanosecond; a later ping
// keeps it; one that speaks after the search chose it and before the search
// has its lock stays. An answered session of another protocol (SCTP here)
// under the same pressure is not touched.
func TestRuleAnsweredICMPMakesWayLikeUDP(t *testing.T) {
	ping := func(r *ruleRig, i int, reply bool) {
		t.Helper()
		if !r.send(protoICMP, i, false, 0) || (reply && !r.send(protoICMP, i, true, 0)) {
			t.Fatalf("%s: ping %d had no session", r.tb.name, i)
		}
	}
	has := func(r *ruleRig, proto uint8, i int) bool { _, _, _, _, ok := r.tb.look(proto, i); return ok }
	// The boundary.
	for _, r := range ruleRigs(t, 2) {
		r.established(0)
		ping(r, 0, true)
		if list, _, _, _, _ := r.tb.look(protoICMP, 0); list != sessListDatagram {
			t.Fatalf("%s: an answered ping is on list %d, want the datagram list", r.tb.name, list)
		}
		start := r.now
		r.now = start + sessDatagramIdleNs - 1
		r.must(0, pktDATA)
		r.refused(10)
		if !has(r, protoICMP, 0) {
			t.Fatalf("%s: the ping made way a nanosecond early", r.tb.name)
		}
	}
	for _, r := range ruleRigs(t, 2) {
		r.established(0)
		ping(r, 0, true)
		r.now += sessDatagramIdleNs
		r.must(0, pktDATA)
		if !r.open(11) || has(r, protoICMP, 0) || !r.hasTCP(0) {
			t.Fatalf("%s: thirty seconds after its last packet the ping did not make way (%+v)", r.tb.name, r.tb.stats())
		}
		if st := r.tb.stats(); st.EvictedDatagrams != 1 || st.Evicted != 1 {
			t.Fatalf("%s: %+v", r.tb.name, st)
		}
		r.tb.check(t)
	}
	// A later ping refreshes it.
	for _, r := range ruleRigs(t, 2) {
		r.established(0)
		ping(r, 0, true)
		r.now += 29 * ruleSec
		ping(r, 0, false)
		r.now += 11 * ruleSec // forty seconds after the first, eleven after the last
		r.must(0, pktDATA)
		r.refused(10)
		if !has(r, protoICMP, 0) {
			t.Fatalf("%s: a ping that was repeated eleven seconds ago made way", r.tb.name)
		}
	}
	// It speaks between the search's choice and the search's lock.
	for _, r := range ruleRigs(t, 2) {
		r.established(0)
		ping(r, 0, true)
		r.now += 31 * ruleSec
		r.must(0, pktDATA)
		hooked := false
		r.tb.onScan(func() {
			if !hooked {
				hooked = true
				ping(r, 0, false)
			}
		})
		r.refused(10)
		if !hooked || !has(r, protoICMP, 0) {
			t.Fatalf("%s: hook ran %v, ping there %v: a ping that spoke before it was locked made way", r.tb.name, hooked, has(r, protoICMP, 0))
		}
		r.tb.onScan(nil)
		r.tb.check(t)
	}
	// SCTP, answered and silent just as long, stays, however often it is asked.
	for _, r := range ruleRigs(t, 2) {
		r.established(0)
		if !r.send(protoSCTP, 0, false, 0) || !r.send(protoSCTP, 0, true, 0) {
			t.Fatalf("%s: the SCTP association had no session", r.tb.name)
		}
		for i := 0; i < 100; i++ {
			r.now += 2 * ruleSec
			r.must(0, pktDATA)
			r.send(protoSCTP, 0, false, 0)
			r.refused(10 + i)
		}
		if st := r.tb.stats(); st.Evicted != 0 || st.AnsweredDatagrams != 0 || !has(r, protoSCTP, 0) {
			t.Fatalf("%s: %+v: an answered SCTP association is not kept like an established connection", r.tb.name, st)
		}
	}
	// UDP and ICMP together: one class, one counter, and the books balance.
	for _, r := range ruleRigs(t, 400) {
		for i := 0; i < 200; i++ {
			r.udp(i, true)
			ping(r, i, true)
		}
		if st := r.tb.stats(); st.AnsweredDatagrams != 400 || st.Active != 400 {
			t.Fatalf("%s: %+v, want 400 answered datagram sessions", r.tb.name, st)
		}
		r.now += 31 * ruleSec
		gone := 0
		for i := 0; i < 300; i++ {
			if r.open(1000 + i) {
				gone++
			}
			r.now += 1_000_000
		}
		st := r.tb.stats()
		lostUDP, lostICMP := 0, 0
		for i := 0; i < 200; i++ {
			if !r.hasUDP(i) {
				lostUDP++
			}
			if !has(r, protoICMP, i) {
				lostICMP++
			}
		}
		if gone != 300 || st.EvictedDatagrams != 300 || lostUDP+lostICMP != 300 || lostUDP == 0 || lostICMP == 0 ||
			st.Created != uint64(st.Active)+st.Expired+st.Evicted+st.Replaced {
			t.Fatalf("%s: %d admitted, %d UDP and %d ICMP flows gone, %+v", r.tb.name, gone, lostUDP, lostICMP, st)
		}
		r.tb.check(t)
	}
}

// TestRulePingsTurnOver: 4,000 new answered pings a second at the default
// limit, for as long as it takes to fill the table one and a half times:
// none is refused. Before answered ICMP made way they stayed until they
// expired, and a table full of them refused for minutes at a time.
func TestRulePingsTurnOver(t *testing.T) {
	if testing.Short() || raceEnabled {
		t.Skip("a million and a half sessions per table")
	}
	const rate, seconds = 4000, 400
	for _, tb := range batchTables(sessDefaultLimit) {
		id := 0
		for sec := 0; sec < seconds; sec++ {
			base := int64(1000+sec) * ruleSec
			for i := 0; i < rate; i++ {
				now := base + int64(i)*ruleSec/rate
				if !tb.pkt(protoICMP, id, false, 0, now) {
					t.Fatalf("%s: a ping was refused in second %d (%+v)", tb.name, sec, tb.stats())
				}
				tb.pkt(protoICMP, id, true, 0, now+1000)
				id++
			}
		}
		// (A ping that made way after its idle limit is counted as expired.)
		if st := tb.stats(); st.Full != 0 || st.EvictedDatagrams+st.Expired == 0 {
			t.Fatalf("%s: %+v, want pings to have made way and none refused", tb.name, st)
		}
	}
}

// TestRuleSmallTablesTurnOver: a small table has a handful of flows per
// shard, or none, so a search has to go round more shards to find a silent
// one. One-packet-each-way UDP conversations at a rate whose thirty seconds
// are two thirds of the table (limit/45 a second), for 450 s, with the
// expiry timer ticking beside them. A search goes round up to
// sessDatagramShards shards that have such flows before it gives up; with
// four, a table of 64 refused one conversation in thirty. With sixteen
// nothing was refused in 300 runs, at any size. The search is still bounded,
// so a run with seeds of its own is allowed one conversation; the run with
// the fixed seed none.
func TestRuleSmallTablesTurnOver(t *testing.T) {
	limits := []int{64, 256, 1024, 4096}
	if raceEnabled {
		limits = limits[:2] // one goroutine: the small ones are enough under the race detector
	}
	for _, limit := range limits {
		// With a fixed seed nothing is refused, every run; with seeds of
		// its own a run is allowed one conversation.
		for _, tb := range append(batchTables(limit, turnoverSeed), batchTables(limit)...) {
			allowed := 0
			if tb.seed != turnoverSeed {
				allowed = 1
			}
			refused := 0
			var tick int64
			for i := 0; i < limit*10; i++ {
				now := int64(1e9) + int64(i)*45e9/int64(limit)
				for ; tick <= now; tick += 1e8 {
					tb.expireOnce(tick, limit)
				}
				if !tb.pkt(protoUDP, i, false, 0, now) {
					refused++
					continue
				}
				if !tb.pkt(protoUDP, i, true, 0, now) {
					t.Fatalf("%s, limit %d: the reply of conversation %d found no session", tb.name, limit, i)
				}
			}
			if refused > 0 {
				t.Logf("%s (seed %#x), limit %d: %d of %d conversations refused", tb.name, tb.seed, limit, refused, limit*10)
			}
			if st := tb.stats(); refused > allowed || st.Full != uint64(refused) || st.EvictedDatagrams == 0 {
				t.Errorf("%s (seed %#x), limit %d: %d of %d conversations refused (%+v)", tb.name, tb.seed, limit, refused, limit*10, st)
			}
		}
	}
}

// TestRuleDatagramLookDoesNotCountTheHeadTwice: every shard a search can
// visit has four answered flows. The first three were put on the list a
// second before the fourth and talked for nearly five seconds more, so they
// are in front of it and not silent for thirty seconds when it is. A visit
// looks at four flows: the head and the three after it, not the head twice,
// so the first search finds the silent flow, in the first shard it visits.
// The same with the search's mark not set, and with it resting on the head.
func TestRuleDatagramLookDoesNotCountTheHeadTwice(t *testing.T) {
	const placed, later = int64(1e9), int64(2e9)
	for _, markOnHead := range []bool{false, true} {
		for _, tb := range batchTables(4 * sessDatagramShards) {
			var n [sessDatagramShards]int
			var silent, heads []int
			for i, total := 0, 0; total < 4*sessDatagramShards; i++ {
				s := tb.shardOfP(protoUDP, i)
				if s >= sessDatagramShards || n[s] >= 4 {
					continue
				}
				if n[s] == 0 {
					heads = append(heads, i)
				}
				n[s]++
				total++
				if n[s] <= 3 {
					tb.pkt(protoUDP, i, false, 0, placed)
					tb.pkt(protoUDP, i, true, 0, placed)
					continue
				}
				silent = append(silent, i)
			}
			for _, i := range silent {
				tb.pkt(protoUDP, i, false, 0, later)
				tb.pkt(protoUDP, i, true, 0, later)
			}
			// The talkers' last packets: inside five seconds of their place
			// on the list, so they keep it.
			for i := 0; i < len(n)*1000; i++ {
				if list, _, stamp, _, ok := tb.look(protoUDP, i); ok && list == sessListDatagram && stamp == placed {
					tb.pkt(protoUDP, i, false, 0, placed+sessDatagramRefreshNs-1)
				}
			}
			if st := tb.stats(); st.AnsweredDatagrams != 4*sessDatagramShards {
				t.Fatalf("%s: %+v, want every place taken by an answered flow", tb.name, st)
			}
			for _, i := range silent {
				if order, _ := tb.dgrams(tb.shardOfP(protoUDP, i)); len(order) != 4 {
					t.Fatalf("%s: a shard has %d flows, want 4", tb.name, len(order))
				} else if _, _, _, ident, _ := tb.look(protoUDP, i); order[3] != ident {
					t.Fatalf("%s: the silent flow is not the fourth of its shard", tb.name)
				}
			}
			if markOnHead {
				for _, i := range heads {
					tb.markAt(protoUDP, i)
				}
			}
			tb.core.dgramRot = 0 // the search starts at the first of them
			if !tb.open(99999, later+sessDatagramIdleNs) {
				t.Fatalf("%s (mark on the head %v): the first search found no silent flow: %+v", tb.name, markOnHead, tb.stats())
			}
			gone := 0
			for _, i := range silent {
				if _, _, _, _, ok := tb.look(protoUDP, i); !ok {
					gone++
				}
			}
			if st := tb.stats(); gone != 1 || st.EvictedDatagrams != 1 || st.Full != 0 {
				t.Fatalf("%s: %d silent flows gone, %+v: want one of them to have made way", tb.name, gone, st)
			}
			tb.check(t)
		}
	}
}

// TestDatagramSearchBoundIsTheSameAtEveryLimit: a look for a silent
// datagram flow goes round sixteen shards that have such flows, in a table
// with a small limit and in one with a large limit. Each of the first
// sixteen shards has one flow that is talking, the seventeenth has one that
// is silent, and the look starts at the first: it does not come to the
// silent flow, and the next look, which starts where this one stopped,
// does. The table has the limit under test while it is looked at.
func TestDatagramSearchBoundIsTheSameAtEveryLimit(t *testing.T) {
	if sessDatagramShards != 16 || sessDatagramEach != 4 {
		t.Fatalf("a search looks at %d flows in each of %d shards, want 4 in each of 16", sessDatagramEach, sessDatagramShards)
	}
	for _, limit := range []int{64, 4095, 4096, 65536, 1 << 20} {
		for _, tb := range batchTables(limit) {
			const t0 = int64(100e9)
			var have [sessDatagramShards + 1]bool
			for i, n := 0, 0; n < len(have); i++ {
				if s := tb.shardOfP(protoUDP, i); s < len(have) && !have[s] {
					have[s] = true
					n++
					tb.pkt(protoUDP, i, false, 0, t0)
					tb.pkt(protoUDP, i, true, 0, t0)
					if s < sessDatagramShards {
						tb.pkt(protoUDP, i, false, 0, t0+sessDatagramRefreshNs-1) // talking
					}
				}
			}
			if _, got := tb.core.occupancy(); got != limit {
				t.Fatalf("%s: the table's limit is %d, the test's is %d", tb.name, got, limit)
			}
			tb.core.dgramRot = 0
			now := t0 + sessDatagramIdleNs
			if tb.sample(now) {
				t.Fatalf("%s, limit %d: a look of %d shards came to the silent flow in the next one", tb.name, limit, sessDatagramShards)
			}
			// It visited sixteen shards and no fewer: the next look starts
			// at the seventeenth.
			if tb.core.dgramRot != sessDatagramShards {
				t.Fatalf("%s, limit %d: after one look the next starts at shard %d, want %d", tb.name, limit, tb.core.dgramRot, sessDatagramShards)
			}
			if !tb.sample(now) {
				t.Fatalf("%s, limit %d: the next look did not find the silent flow: it went round fewer than %d shards", tb.name, limit, sessDatagramShards)
			}
			tb.check(t)
		}
	}
}
