package dataplane

// Reserving in batches (sess_cap.go): what a shard's credit may and may not
// do to the table's limit, to its refusals and to its statistics. Each test
// runs against both tables.

import (
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	batchPolDst = 0x0a630001 // the server every policy session of these tests goes to
	// batchLong is longer than any session of either table stays without a
	// packet.
	batchLong = int64(1_000_000 * dnatCapSec)
)

// batchFragment is a protocol number for these tests' tables: the later
// fragments of a TCP connection, which the policy table keeps a record of
// (polSession.laterFragment). The DNAT store has no such records.
const batchFragment = 255

// batchTable is a table for these tests: sessions are opened by number, and
// the test can say which shard a number's session is in.
type batchTable struct {
	name   string
	core   *sessCore
	dnat   *LBDNATStore                // the store itself, in the DNAT table\'s entry
	open   func(i int, now int64) bool // a new TCP session, by its SYN: true if admitted
	answer func(i int, now int64)      // the rest of its handshake: SYN-ACK and ACK
	// pkt sends one packet of connection i of a protocol, from the side
	// that opens it or (rev) from the other, and reports whether it had or
	// was given a session. A forward packet without a session asks for one,
	// as the nodes do.
	pkt func(proto uint8, i int, rev bool, flags uint8, now int64) bool
	// look returns where connection i's session is: its list, its facts,
	// its stamp, and something that is equal only for one and the same
	// session.
	look func(proto uint8, i int) (list, facts uint8, stamp int64, ident any, ok bool)
	// onScan sets the hook a search calls between choosing its victim and
	// taking the shard locks.
	onScan     func(func())
	shardOf    func(i int) int
	shardOfP   func(proto uint8, i int) int // the shard of connection i of a protocol
	setLimit   func(n int)
	stats      func() SessTableStats
	active     func() int
	expire     func(now int64)                                 // the expiry walk, until it has been everywhere
	expireOnce func(now int64, records int)                    // one call of the expiry walk
	expireLate func(now int64, deadline time.Time)             // one call of the expiry walk with a deadline
	visit      func(idx int, now int64) (visited, removed int) // one visit of the expiry walk to one shard, with the lists\' own quotas
	check      func(t *testing.T)
	credit     func() (total int, shards int) // unspent credit, and the shards holding some
	has        func(i int) bool               // session i is in the table
	// dgrams returns a shard's list of answered datagram flows, head first,
	// as look's idents, and the ident the search's mark rests on (nil: not
	// set). markAt rests the mark of connection i's shard on its session.
	dgrams func(idx int) (order []any, mark any)
	markAt func(proto uint8, i int)
	seed   uint64 // of the table's hash
	// sample is one look for a silent datagram flow, as a search does it,
	// under the pressure mutex: it reports whether it found one, and
	// removes nothing.
	sample func(now int64) bool
}

// batchTables returns the policy table and the DNAT store with a limit. A
// seed, when given, is the seed of both hashes: a test whose outcome depends
// on which shard a session is in then has the same outcome every run.
func batchTables(limit int, seed ...uint64) []*batchTable {
	ct := NewPolConntrack(0, 0)
	ct.SetLimit(limit)
	s := NewLBDNATStore()
	s.SetLimit(limit)
	if len(seed) > 0 {
		ct.seed, s.seed = seed[0], seed[0]
	}
	polKey := func(i int) (src uint32, sport uint16) { return 0x0a000000 + uint32(i), uint16(1024 + i%50000) }
	polKeys := func(proto uint8, i int) (fk, rk natSessKey) {
		src, sport := polKey(i)
		if proto == batchFragment {
			// The record of a TCP connection's later fragments: the two
			// addresses, no ports.
			return natSessKey{proto: protoTCP, srcA: src, dstA: batchPolDst},
				natSessKey{proto: protoTCP, srcA: batchPolDst, dstA: src}
		}
		return natSessKey{proto: proto, srcA: src, dstA: batchPolDst, srcP: sport, dstP: 80},
			natSessKey{proto: proto, srcA: batchPolDst, dstA: src, srcP: 80, dstP: sport}
	}
	polPkt := func(proto uint8, i int, rev bool, flags uint8, now int64) bool {
		fk, rk := polKeys(proto, i)
		if rev {
			return ct.Seen(rk, now, 60, flags)
		}
		// What the policy node does with a packet its policy permits.
		if ct.Seen(fk, now, 60, flags) {
			return true
		}
		if proto == batchFragment {
			return ct.OpenFragment(fk.srcA, fk.dstA, 0, 1, now, 60) != PolOpenFull
		}
		return ct.Open(proto, fk.srcA, fk.dstA, fk.srcP, fk.dstP, 0, 1, now, 60, flags) != PolOpenFull
	}
	dnatKey := func(proto uint8, i int) natSessKey {
		k := dnatCapKey(i)
		k.proto = proto
		return k
	}
	dnatPkt := func(proto uint8, i int, rev bool, flags uint8, now int64) bool {
		if rev {
			_, _, ok := s.reverse(dnatKey(proto, i), flags, now)
			return ok
		}
		return s.forward(dnatKey(proto, i), dnatCapVIP, 80, flags, now) == lbDNATOK
	}
	return []*batchTable{
		{
			name: "policy", core: &ct.cap.sessCore, seed: ct.seed,
			sample: func(now int64) bool {
				ct.cap.pressure.Lock()
				defer ct.cap.pressure.Unlock()
				return ct.sampleDatagram(now).tag != sessListNone
			},
			open: func(i int, now int64) bool {
				src, sport := polKey(i)
				return ct.Open(protoTCP, src, batchPolDst, sport, 80, 0, 1, now, 60, tcpFlagSYN) == PolOpenCreated
			},
			answer: func(i int, now int64) {
				polPkt(protoTCP, i, true, tcpFlagSYN|tcpFlagACK, now)
				polPkt(protoTCP, i, false, tcpFlagACK, now)
			},
			pkt: polPkt,
			shardOfP: func(proto uint8, i int) int {
				fk, _ := polKeys(proto, i)
				return ct.shardOf(fk)
			},
			look: func(proto uint8, i int) (uint8, uint8, int64, any, bool) {
				fk, _ := polKeys(proto, i)
				se := ct.session(fk)
				if se == nil {
					return 0, 0, 0, nil, false
				}
				sh := ct.shard(fk)
				sh.mu.RLock()
				defer sh.mu.RUnlock()
				return se.list, se.facts, se.links.stamp, se, true
			},
			onScan: func(f func()) { ct.afterScan = f },
			shardOf: func(i int) int {
				src, sport := polKey(i)
				return ct.shardOf(natSessKey{proto: protoTCP, srcA: src, dstA: batchPolDst, srcP: sport, dstP: 80})
			},
			setLimit: ct.SetLimit, stats: ct.Stats, active: ct.Active,
			expire: func(now int64) {
				for pass := 0; pass < 40; pass++ {
					ct.Expire(now, 1<<30, time.Time{})
				}
			},
			expireOnce: func(now int64, records int) { ct.Expire(now, records, time.Time{}) },
			expireLate: func(now int64, deadline time.Time) { ct.Expire(now, 1<<20, deadline) },
			visit: func(idx int, now int64) (int, int) {
				v, r, _ := ct.expireLists(idx, now, 0, 0, time.Time{})
				return v, r
			},
			check: func(t *testing.T) { polCheckTable(t, ct, true) },
			dgrams: func(idx int) (order []any, mark any) {
				sh := &ct.shards[idx]
				sh.mu.RLock()
				defer sh.mu.RUnlock()
				for se := sh.own.lists[sessListDatagram].head; se != nil; se = se.links.next {
					order = append(order, se)
				}
				if sh.own.dgram != nil {
					mark = sh.own.dgram
				}
				return order, mark
			},
			markAt: func(proto uint8, i int) {
				fk, _ := polKeys(proto, i)
				sh := ct.shard(fk)
				sh.mu.Lock()
				defer sh.mu.Unlock()
				sh.own.dgram = sh.m[fk].s
			},
			has: func(i int) bool {
				src, sport := polKey(i)
				k := natSessKey{proto: protoTCP, srcA: src, dstA: batchPolDst, srcP: sport, dstP: 80}
				sh := &ct.shards[ct.shardOf(k)]
				sh.mu.RLock()
				defer sh.mu.RUnlock()
				_, ok := sh.m[k]
				return ok
			},
			credit: func() (total, shards int) {
				for i := range ct.shards {
					ct.shards[i].mu.RLock()
					if n := int(ct.shards[i].own.credit.n); n > 0 {
						total, shards = total+n, shards+1
					}
					ct.shards[i].mu.RUnlock()
				}
				return
			},
		},
		{
			name: "DNAT", core: &s.cap, dnat: s, seed: s.seed,
			sample: func(now int64) bool {
				s.cap.pressure.Lock()
				defer s.cap.pressure.Unlock()
				return s.sampleDatagram(now).tag != sessListNone
			},
			open: func(i int, now int64) bool {
				return s.forward(dnatCapKey(i), dnatCapVIP, 80, tcpFlagSYN, now) == lbDNATOK
			},
			answer: func(i int, now int64) {
				dnatPkt(protoTCP, i, true, tcpFlagSYN|tcpFlagACK, now)
				dnatPkt(protoTCP, i, false, tcpFlagACK, now)
			},
			pkt:      dnatPkt,
			shardOfP: func(proto uint8, i int) int { return s.shardOf(dnatKey(proto, i)) },
			look: func(proto uint8, i int) (uint8, uint8, int64, any, bool) {
				e, ok := s.lookup(dnatKey(proto, i))
				return e.list, e.facts, e.stamp, e.inc, ok
			},
			onScan:   func(f func()) { s.afterScan = f },
			shardOf:  func(i int) int { return s.shardOf(dnatCapKey(i)) },
			setLimit: s.SetLimit, stats: s.Stats, active: s.Active,
			expire: func(now int64) {
				for pass := 0; pass < 40; pass++ {
					s.Expire(now, 1<<30, time.Time{})
				}
			},
			expireOnce: func(now int64, records int) { s.Expire(now, records, time.Time{}) },
			expireLate: func(now int64, deadline time.Time) { s.Expire(now, 1<<20, deadline) },
			visit: func(idx int, now int64) (int, int) {
				v, r, _ := s.expireLists(idx, now, 0, 0, time.Time{})
				return v, r
			},
			check: func(t *testing.T) { dnatCheckStore(t, s, true) },
			dgrams: func(idx int) (order []any, mark any) {
				sh := &s.shards[idx]
				sh.mu.RLock()
				defer sh.mu.RUnlock()
				for i := sh.head[sessListDatagram]; i != 0; i = sh.t.rec(i).next {
					order = append(order, sh.t.rec(i).inc)
				}
				if sh.dgram != 0 {
					mark = sh.t.rec(sh.dgram).inc
				}
				return order, mark
			},
			markAt: func(proto uint8, i int) {
				e, _ := s.lookup(dnatKey(proto, i))
				sh := &s.shards[s.shardOf(dnatKey(proto, i))]
				sh.mu.Lock()
				defer sh.mu.Unlock()
				sh.dgram = e.rec
			},
			has: func(i int) bool {
				_, ok := s.lookup(dnatCapKey(i))
				return ok
			},
			credit: func() (total, shards int) {
				for i := range s.shards {
					s.shards[i].mu.RLock()
					if n := int(s.shards[i].credit.n); n > 0 {
						total, shards = total+n, shards+1
					}
					s.shards[i].mu.RUnlock()
				}
				return
			},
		},
	}
}

// in returns the first n session numbers from start on whose sessions are in
// a shard for which ok says yes.
func (tb *batchTable) in(start, n int, ok func(shard int) bool) []int {
	var out []int
	for i := start; len(out) < n; i++ {
		if ok(tb.shardOf(i)) {
			out = append(out, i)
		}
	}
	return out
}

// TestBatchSizes: how many places a shard reserves at once, and when a table
// reserves in batches at all.
func TestBatchSizes(t *testing.T) {
	for _, c := range []struct {
		limit, batch uint64
	}{{1, 1}, {4095, 1}, {8191, 1}, {8192, 2}, {65536, 16}, {131072, 32}, {sessDefaultLimit, 32}, {sessMaxLimit, 32}} {
		if got := sessBatch(c.limit); got != c.batch {
			t.Errorf("limit %d: batches of %d, want %d", c.limit, got, c.batch)
		}
	}
	// Room for four batches for every shard, and batches of at least two.
	for _, c := range []struct {
		occupied, limit uint64
		roomy           bool
	}{
		{0, 4096, false}, {0, 8191, false}, {0, 8192, true},
		{8192 - 2048, 8192, true}, {8192 - 2047, 8192, false},
		{0, sessDefaultLimit, true},
		{sessDefaultLimit - 32768, sessDefaultLimit, true}, {sessDefaultLimit - 32767, sessDefaultLimit, false},
		{sessDefaultLimit + 5, sessDefaultLimit, false},
	} {
		if got := sessRoomy(c.occupied, c.limit); got != c.roomy {
			t.Errorf("%d of %d: room for batches = %v, want %v", c.occupied, c.limit, got, c.roomy)
		}
	}
	for _, tb := range batchTables(sessDefaultLimit) {
		if tb.core.exact() {
			t.Errorf("%s: an empty table at the default limit reserves singly", tb.name)
		}
		tb.setLimit(1000)
		if !tb.core.exact() {
			t.Errorf("%s: a table of a thousand reserves in batches", tb.name)
		}
		tb.setLimit(sessDefaultLimit)
		if tb.core.exact() {
			t.Errorf("%s: a table raised back to the default limit still reserves singly", tb.name)
		}
	}
}

// TestBatchCreditIsNotAFullTable: every shard holds credit, and together the
// credit is all the room the table has left. One shard then fills the table.
// Every one of its sessions is admitted, down to the last place: none is
// refused and none makes another make way, though the word says "no room"
// long before. Only the session after the last place meets a full table.
func TestBatchCreditIsNotAFullTable(t *testing.T) {
	const limit = 16384 // batches of four
	for _, tb := range batchTables(limit) {
		now := int64(1000 * dnatCapSec)
		recalls := tb.core.recalls
		// One session in every shard: each reserves four places and uses one.
		seen := map[int]bool{}
		next := 0
		for len(seen) < sessShards {
			if sh := tb.shardOf(next); !seen[sh] {
				seen[sh] = true
				if !tb.open(next, now) {
					t.Fatalf("%s: refused in an empty table", tb.name)
				}
			}
			next++
		}
		if total, shards := tb.credit(); total != 3*sessShards || shards != sessShards {
			t.Fatalf("%s: %d places of credit in %d shards, want 3 in each of %d", tb.name, total, shards, sessShards)
		}
		// The other shards take the rest of the table as sessions and credit.
		one := tb.shardOf(next)
		others := tb.in(next, limit, func(sh int) bool { return sh != one })
		opened := sessShards
		for _, i := range others {
			if occupied, _ := tb.core.occupancy(); occupied >= limit {
				break
			}
			if !tb.open(i, now) {
				t.Fatalf("%s: refused with room in the word", tb.name)
			}
			opened++
		}
		stranded, _ := tb.credit()
		if occupied, _ := tb.core.occupancy(); occupied != limit || stranded < 100 || tb.core.exact() {
			t.Fatalf("%s: occupancy %d of %d with %d places of credit, exact %v: the test needs a word that is full of credit",
				tb.name, occupied, limit, stranded, tb.core.exact())
		}
		// Now the one shard fills the table. Everything is a second old: an
		// eviction would be allowed, and must not happen.
		now += 2 * dnatCapSec
		mine := tb.in(others[len(others)-1]+1, limit-opened+1, func(sh int) bool { return sh == one })
		for n, i := range mine[:len(mine)-1] {
			if !tb.open(i, now) {
				t.Fatalf("%s: session %d of the last %d refused, with %d sessions in a table of %d", tb.name, n, len(mine)-1, tb.active(), limit)
			}
		}
		st := tb.stats()
		if st.Active != limit || st.Evicted != 0 || st.Full != 0 || st.Created != uint64(limit) || st.HighWater != limit {
			t.Fatalf("%s: after the table was filled through one shard: %+v, want %d sessions, none evicted, none refused", tb.name, st, limit)
		}
		if total, _ := tb.credit(); total != 0 || !tb.core.exact() || tb.core.recalls != recalls+1 {
			t.Fatalf("%s: %d places of credit, exact %v, %d recalls, want the credit called back once", tb.name, total, tb.core.exact(), tb.core.recalls)
		}
		tb.check(t)
		// The table is full now, and the next session makes the oldest make way.
		if !tb.open(mine[len(mine)-1], now) {
			t.Fatalf("%s: the session after the last place was refused with old unanswered sessions to make way", tb.name)
		}
		if st := tb.stats(); st.Active != limit || st.Evicted != 1 {
			t.Fatalf("%s: after one more: %+v, want one eviction", tb.name, st)
		}
		tb.check(t)
	}
}

// TestBatchFillsExactlyUnderWorkers: eight workers pour more sessions into a
// table than it holds, all by one clock, so that nobody is old enough to
// make way. However the credit was spread when the room ran out, the table
// ends with exactly its limit: every place was given to a session before any
// was refused, none was given twice, and what was refused is the rest.
func TestBatchFillsExactlyUnderWorkers(t *testing.T) {
	const (
		limit   = 20000 // batches of four
		workers = 8
		perW    = 3000
	)
	for round := 0; round < 5; round++ {
		for _, tb := range batchTables(limit) {
			now := int64(1000 * dnatCapSec)
			var wg sync.WaitGroup
			var admitted atomic.Int64
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < perW; i++ {
						if tb.open(w*perW+i, now) {
							admitted.Add(1)
						}
						if occupied, _ := tb.core.occupancy(); occupied > limit {
							t.Errorf("%s: %d places taken in a table of %d", tb.name, occupied, limit)
							return
						}
					}
				}()
			}
			wg.Wait()
			st := tb.stats()
			if admitted.Load() != limit || st.Active != limit || st.Created != limit || st.Evicted != 0 || st.Full != workers*perW-limit {
				t.Fatalf("%s: %d admitted, %+v: want exactly %d sessions and %d refusals", tb.name, admitted.Load(), st, limit, workers*perW-limit)
			}
			if total, _ := tb.credit(); total != 0 {
				t.Fatalf("%s: %d places of credit in a full table", tb.name, total)
			}
			tb.check(t)
		}
	}
}

// TestBatchNoMemoOfAFullTableFromCredit: the same word full of credit, with
// every session answered or too young to make way. A new session that finds
// no room must not leave the note that makes the next ones refuse without
// looking: the credit comes back and they are admitted. The note is written
// only when the table really is full, and refusals start only then.
func TestBatchNoMemoOfAFullTableFromCredit(t *testing.T) {
	const limit = 16384
	for _, tb := range batchTables(limit) {
		now := int64(1000 * dnatCapSec)
		one := tb.shardOf(0)
		others := tb.in(0, limit, func(sh int) bool { return sh != one })
		opened := 0
		for _, i := range others {
			if occupied, _ := tb.core.occupancy(); occupied >= limit {
				break
			}
			if !tb.open(i, now) {
				t.Fatalf("%s: refused with room in the word", tb.name)
			}
			opened++
		}
		stranded, _ := tb.credit()
		if stranded < 100 {
			t.Fatalf("%s: %d places of credit, the test needs some", tb.name, stranded)
		}
		// Same clock: nobody is old enough to make way.
		mine := tb.in(others[len(others)-1]+1, limit-opened+3, func(sh int) bool { return sh == one })
		for n, i := range mine[:limit-opened] {
			if !tb.open(i, now) {
				t.Fatalf("%s: session %d refused with %d sessions in a table of %d (%d refusals counted)", tb.name, n, tb.active(), limit, tb.stats().Full)
			}
			if n == 0 && tb.core.retryAt.Load() != 0 {
				t.Fatalf("%s: a note of a full table was left while credit was coming back", tb.name)
			}
		}
		if st := tb.stats(); st.Active != limit || st.Full != 0 || st.Evicted != 0 {
			t.Fatalf("%s: %+v, want a full table and no refusal yet", tb.name, st)
		}
		for _, i := range mine[limit-opened:] {
			if tb.open(i, now) {
				t.Fatalf("%s: a session admitted to a full table of sessions too young to make way", tb.name)
			}
		}
		if st := tb.stats(); st.Active != limit || st.Full != 3 || st.Evicted != 0 || tb.core.retryAt.Load() == 0 {
			t.Fatalf("%s: %+v, note %d, want three refusals and the note", tb.name, st, tb.core.retryAt.Load())
		}
		tb.check(t)
	}
}

// TestBatchResumesWithRoom: a table that has called its credit back reserves
// singly until expiry has made room for four batches for every shard, and
// then in batches again, with nothing left of what it knew when full.
func TestBatchResumesWithRoom(t *testing.T) {
	const limit = 16384 // batches of 4: resumes with 4096 places free
	for _, tb := range batchTables(limit) {
		now := int64(1000 * dnatCapSec)
		for i := 0; i < limit+1; i++ {
			tb.open(i, now)
			if i < limit-5000 {
				tb.answer(i, now)
			}
		}
		if st := tb.stats(); !tb.core.exact() || st.Active != limit || st.Full != 1 || tb.core.retryAt.Load() == 0 {
			t.Fatalf("%s: %+v, exact %v, want a full table that refused once", tb.name, st, tb.core.exact())
		}
		// The 5000 unanswered sessions expire; the answered ones are kept
		// alive.
		later := now + batchLong
		for i := 0; i < limit-5000; i++ {
			tb.answer(i, later-dnatCapSec)
		}
		tb.expire(later)
		if st := tb.stats(); st.Active != limit-5000 || tb.core.exact() || tb.core.retryAt.Load() != 0 {
			t.Fatalf("%s: after expiry: %+v, exact %v, note %d, want %d sessions and batches again", tb.name, st, tb.core.exact(), tb.core.retryAt.Load(), limit-5000)
		}
		if !tb.open(limit+10, later) {
			t.Fatalf("%s: refused after expiry made room", tb.name)
		}
		if total, _ := tb.credit(); total != 3 {
			t.Fatalf("%s: %d places of credit after the first session in batches, want 3", tb.name, total)
		}
		tb.check(t)
		// With less room than that it stays as it is.
		for i := limit + 11; tb.active() < limit-4000; i++ {
			tb.open(i, later)
		}
		tb.setLimit(limit) // a change of the limit calls the credit back
		if total, _ := tb.credit(); total != 0 || !tb.core.exact() {
			t.Fatalf("%s: %d places of credit, exact %v after a limit change with 4000 places free", tb.name, total, tb.core.exact())
		}
		tb.expire(later)
		if !tb.core.exact() {
			t.Fatalf("%s: batches again with only %d places free", tb.name, limit-tb.active())
		}
		tb.check(t)
	}
}

// TestBatchLimitChangesUnderCreation: workers create sessions in batches
// while the limit moves between two values the table has not reached, and is
// then lowered into the population and raised again. No session is refused
// while there is room under both limits, the table never holds more than the
// highest limit in force, and when everything stops the books balance:
// created - expired - evicted is what is there, occupancy is sessions plus
// the credit that is left, and a lowered limit has left no credit at all.
func TestBatchLimitChangesUnderCreation(t *testing.T) {
	const (
		low, high = 40000, 60000
		workers   = 6
		perW      = 5000
	)
	for _, tb := range batchTables(high) {
		now := int64(1000 * dnatCapSec)
		var wg, lw sync.WaitGroup
		var stop atomic.Bool
		var refused atomic.Int64
		lw.Add(1)
		go func() {
			defer lw.Done()
			for n := 0; !stop.Load(); n++ {
				tb.setLimit(low + (high-low)*(n&1))
				if _, limit := tb.core.occupancy(); limit != low+(high-low)*(n&1) {
					t.Errorf("%s: limit %d after it was set", tb.name, limit)
				}
				// Places taken are sessions, creations on their way, and
				// the credit shards have taken since the limit was set:
				// at most a batch less one in every shard.
				if occupied, _ := tb.core.occupancy(); occupied > workers*perW+workers+sessShards*int(sessBatch(high)-1) {
					t.Errorf("%s: %d places taken for %d sessions", tb.name, occupied, workers*perW)
				}
			}
		}()
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < perW; i++ {
					if !tb.open(w*perW+i, now) {
						refused.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		stop.Store(true)
		lw.Wait()
		// 30000 sessions, under both limits the whole time.
		if st := tb.stats(); refused.Load() != 0 || st.Full != 0 || st.Evicted != 0 || st.Active != workers*perW {
			t.Fatalf("%s: %d refused, %+v: want %d sessions and no refusal under limits of %d and %d", tb.name, refused.Load(), st, workers*perW, low, high)
		}
		tb.check(t)

		// Lowered into the population, with creators running: nothing is
		// admitted from credit granted under the old limit.
		tb.setLimit(high)
		for i := workers * perW; i < workers*perW+2000; i++ {
			tb.open(i, now) // spread some credit
		}
		if total, _ := tb.credit(); total == 0 {
			t.Fatalf("%s: no credit before the limit is lowered: the test needs some", tb.name)
		}
		before := tb.active()
		var admitted atomic.Int64
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 3000; i++ {
					if tb.open(1_000_000+w*3000+i, now) {
						admitted.Add(1)
					}
				}
			}()
		}
		sessLower(tb.core, 20000)
		at := tb.active() // sessions when the lower limit was in force
		wg.Wait()
		st := tb.stats()
		if total, _ := tb.credit(); total != 0 || !tb.core.exact() {
			t.Fatalf("%s: %d places of credit, exact %v under a lowered limit", tb.name, total, tb.core.exact())
		}
		if occupied, _ := tb.core.occupancy(); occupied != st.Active {
			t.Fatalf("%s: occupancy %d, sessions %d under a lowered limit", tb.name, occupied, st.Active)
		}
		// Nothing was admitted after the limit was lowered: what is there is
		// what was there at a moment after it.
		if st.Active > at || st.Active < before || st.Evicted != 0 {
			t.Fatalf("%s: %d sessions; %d before the limit was lowered, %d just after: %+v", tb.name, st.Active, before, at, st)
		}
		if st.Created-st.Expired-st.Evicted != uint64(st.Active) {
			t.Fatalf("%s: created %d - expired %d - evicted %d != active %d", tb.name, st.Created, st.Expired, st.Evicted, st.Active)
		}
		tb.check(t)

		// Raised again, to a limit with room for batches over what the
		// table holds: admitted at once, in batches. How much it holds
		// depends on how far the creators got before the limit came down,
		// so the limit is worked out from it.
		raised := high
		for !sessRoomy(uint64(st.Active), uint64(raised)) {
			raised *= 2
		}
		tb.setLimit(raised)
		if tb.core.exact() || !tb.open(5_000_000, now) {
			t.Fatalf("%s: exact %v, or a session refused, after the limit was raised to %d over %d sessions", tb.name, tb.core.exact(), raised, st.Active)
		}
		tb.check(t)
	}
}

// TestBatchStatistics: Active is sessions, not places taken; the high water
// mark is the most sessions a look at the table has found, and the limit
// once the table has been found full.
func TestBatchStatistics(t *testing.T) {
	const limit = 16384
	for _, tb := range batchTables(limit) {
		now := int64(1000 * dnatCapSec)
		for i := 0; i < 10; i++ {
			tb.open(i, now)
		}
		occupied, _ := tb.core.occupancy()
		if st := tb.stats(); st.Active != 10 || st.HighWater != 10 || tb.active() != 10 || occupied <= 10 {
			t.Fatalf("%s: %+v with %d places taken, want 10 sessions, high water 10, and credit beyond", tb.name, st, occupied)
		}
		// A peak nobody looked at is not in the mark.
		for i := 10; i < 500; i++ {
			tb.open(i, now)
		}
		tb.expire(now + batchLong)
		if st := tb.stats(); st.Active != 0 || st.HighWater != 10 || st.Expired != 500 {
			t.Fatalf("%s: %+v, want an empty table whose mark is still 10", tb.name, st)
		}
		// Active, which the expiry timer reads every tick, looks.
		now += 2 * batchLong
		for i := 1000; i < 1300; i++ {
			tb.open(i, now)
		}
		if tb.active() != 300 {
			t.Fatalf("%s: active %d, want 300", tb.name, tb.active())
		}
		tb.expire(now + batchLong)
		if st := tb.stats(); st.HighWater != 300 {
			t.Fatalf("%s: high water %d after Active saw 300 sessions", tb.name, st.HighWater)
		}
		// A table found full marks its limit, with nobody reading anything.
		now += 2 * batchLong
		for i := 2000; i < 2000+limit+1; i++ {
			tb.open(i, now)
		}
		tb.expire(now + batchLong)
		if st := tb.stats(); st.Active != 0 || st.HighWater != limit {
			t.Fatalf("%s: %+v, want an empty table whose mark is the limit it reached", tb.name, st)
		}
		tb.check(t)
	}
}

// The reference model of the rule (sess_cap.go, The rule), written from its
// text and not from the code: what each session is, by a state of its own
// and transitions written out here, and who makes way.
const (
	mUnanswered = iota // nothing has come back, any protocol
	mHalfOpen          // TCP: answered, not completed
	mOpen              // TCP: established; fins counts the FINs seen
	mFinished          // TCP: a RST, or a FIN from each side
	mUDP               // UDP with a packet in return, or a TCP fragment record seen one way
)

type modelSession struct {
	proto    uint8
	shard    int
	state    int
	finF     bool  // a FIN from the opener
	finR     bool  // a FIN from the other side
	entered  int64 // when it entered its state, as the table stamps it
	lastSeen int64
}

// modelOrdered is the states whose sessions make way by age, in the rule's
// order, and how long a session has been in each before it does.
var modelOrdered = []struct {
	state int
	grace int64
}{{mFinished, 1e9}, {mUnanswered, 1e9}, {mHalfOpen, 5e9}}

// TestCapVictimAgainstAModel: one worker drives connections through a table
// by a clock that crawls, runs and jumps: it opens them, answers them,
// completes them, closes them from either side, resets them, starts them
// over, lets them go silent. A model says of every new connection that
// finds the table full what must happen: it takes the place of the oldest
// finished connection that ended a second ago, else of the oldest unanswered
// session a second old, else of the oldest answered handshake five seconds
// after its answer (the oldest in the table, or the oldest in the new
// connection's own shard); if none, it may take the place of an answered UDP
// flow silent for thirty seconds; otherwise it is refused, and refused
// without a look until the note the last look left runs out. An established
// or half-closed connection never goes. After every new connection the
// table's answer is the model's and the session that made way is one the
// model named; and the sessions by class, the removals and the refusals add
// up to the model's. (A session that had also expired when it made way or
// was replaced is counted as expired by the table: the three counters are
// compared as one sum.)
//
// The packets do not carry one clock. Each is stamped by a worker that read
// the clock up to two milliseconds ago, so stamps arrive out of order, and
// the model stamps as the rule says a table must: a session enters a class
// behind the last one of its shard that did, never with an earlier time.
//
// Five mixes of traffic, in a table that reserves singly from the start and
// in one that starts in batches and has to call its credit back.
func TestCapVictimAgainstAModel(t *testing.T) {
	type mix struct {
		name                         string
		open, udp                    int  // of 100 steps, how many open a new connection; of 100 opens, how many are UDP
		answer, complete, close, rst int  // of 100 packets on an existing connection of the class that can take one
		jumps                        int  // of 1000 steps in a table of 700, how many move the clock by 0.3 s
		eager                        bool // every new connection is answered and completed at once
	}
	mixes := []mix{
		{"openers nobody answers", 90, 5, 5, 50, 20, 5, 10, false},
		{"openers that are answered and abandoned", 60, 0, 90, 4, 20, 2, 10, false},
		{"short connections", 45, 5, 90, 95, 80, 10, 10, false},
		{"long connections and UDP, answered at once", 50, 50, 80, 90, 3, 1, 80, true},
		{"a bit of everything", 55, 20, 50, 50, 30, 10, 40, false},
	}
	for _, limit := range []int{700, 9000} {
		for mi, mx := range mixes {
			for _, tb := range batchTables(limit) {
				name := fmt.Sprintf("%s, limit %d, %s", tb.name, limit, mx.name)
				rng := rand.New(rand.NewSource(int64(limit)*31 + int64(mi)))
				model := map[int]*modelSession{}
				var ids []int // the model's sessions, for picking one
				// lists[state][shard] is the sessions of an ordered state in
				// a shard, in the order they entered it.
				lists := map[int]map[int][]int{mFinished: {}, mUnanswered: {}, mHalfOpen: {}}
				var note int64
				start := int64(1000 * dnatCapSec)
				clock := start
				removed, refused, replaced := 0, 0, 0
				leave := func(id int, m *modelSession) {
					if l, ok := lists[m.state]; ok {
						q := l[m.shard]
						for k, v := range q {
							if v == id {
								l[m.shard] = append(q[:k:k], q[k+1:]...)
								break
							}
						}
					}
				}
				// enter puts a session in a state at the time its packet
				// carries: behind the last of its shard, and not before it.
				enter := func(id int, m *modelSession, state int, at int64) {
					leave(id, m)
					m.state, m.entered = state, at
					if l, ok := lists[state]; ok {
						if q := l[m.shard]; len(q) > 0 && model[q[len(q)-1]].entered > at {
							m.entered = model[q[len(q)-1]].entered
						}
						l[m.shard] = append(l[m.shard], id)
					}
				}
				drop := func(id int) {
					leave(id, model[id])
					delete(model, id)
					for k, v := range ids {
						if v == id {
							ids[k] = ids[len(ids)-1]
							ids = ids[:len(ids)-1]
							break
						}
					}
				}
				steps := 4 * limit
				if limit > 1000 {
					steps = 3 * limit / 2
				}
				for n := 0; n < steps; n++ {
					// The clock: half the time a crawl, mostly a step of half
					// a millisecond, now and then a jump; a larger table gets
					// fewer jumps, so that every run covers the same time.
					switch r := rng.Intn(1000 * steps / 2800); {
					case r < mx.jumps:
						clock += 300_000_000
					case r%2 == 0:
						clock += 1000
					default:
						clock += 500_000
					}
					// The packet's worker read the clock a while ago.
					now := clock - int64(rng.Intn(2_000_000))
					if len(ids) == 0 || rng.Intn(100) < mx.open {
						// A new connection.
						id, proto, flags := n, uint8(protoTCP), uint8(fSYN)
						if rng.Intn(100) < mx.udp {
							proto, flags = protoUDP, 0
							if tb.dnat == nil && rng.Intn(3) == 0 {
								// A later fragment of a TCP connection: the
								// policy table's fragment record.
								proto = batchFragment
							}
						}
						own := tb.shardOfP(proto, id)
						want, victim, local := true, -1, -1
						maybeUDP := false
						leaves := int64(-1) // the note a search that finds nobody leaves
						if len(model) >= limit {
							want = false
							if !(now < note && note-now <= sessRetryNs) {
								wake := int64(1) << 62
								for _, c := range modelOrdered {
									// The oldest of the state: the head of a
									// shard's list with the smallest stamp,
									// the lower shard first among equals.
									oldest, at := -1, -1
									for sh, q := range lists[c.state] {
										if len(q) == 0 {
											continue
										}
										if e := model[q[0]].entered; oldest < 0 || e < model[oldest].entered || (e == model[oldest].entered && sh < at) {
											oldest, at = q[0], sh
										}
									}
									if oldest < 0 {
										continue
									}
									if now-model[oldest].entered >= c.grace {
										want, victim = true, oldest
										// Or the oldest of the new session's
										// own shard, if it is old enough.
										if q := lists[c.state][own]; len(q) > 0 && now-model[q[0]].entered >= c.grace {
											local = q[0]
										}
										break
									}
									if due := model[oldest].entered + c.grace; due < wake {
										wake = due
									}
								}
								if !want {
									// A sample may find a silent UDP flow.
									for _, m := range model {
										if m.state == mUDP && now-m.lastSeen >= sessDatagramIdleNs {
											maybeUDP = true
										}
									}
									leaves = min(now+sessRetryNs, wake)
								}
							}
						}
						got := tb.pkt(proto, id, false, flags, now)
						if got && !want && maybeUDP {
							// Which one went: exactly one, UDP, silent long enough.
							for k, m := range model {
								if _, _, _, _, ok := tb.look(m.proto, k); !ok {
									if victim >= 0 || m.state != mUDP || now-m.lastSeen < sessDatagramIdleNs {
										t.Fatalf("%s: step %d: session %d (state %d, silent %d ms) made way, or more than one did", name, n, k, m.state, (now-m.lastSeen)/1e6)
									}
									victim = k
								}
							}
							if victim < 0 {
								t.Fatalf("%s: step %d: admitted to a full table and nobody made way", name, n)
							}
							want = true
						}
						if got != want {
							t.Fatalf("%s: step %d at +%d ms: admitted %v, the model says %v (%d sessions, note in %d ms)", name, n, (now-start)/1e6, got, want, len(model), (note-now)/1e6)
						}
						if !got {
							if leaves >= 0 {
								note = leaves
							}
							refused++
							continue
						}
						if victim >= 0 {
							if _, _, _, _, ok := tb.look(model[victim].proto, victim); ok {
								if local < 0 {
									t.Fatalf("%s: step %d: session %d (state %d) is still there: another made way", name, n, victim, model[victim].state)
								}
								if _, _, _, _, ok := tb.look(model[local].proto, local); ok {
									t.Fatalf("%s: step %d: neither session %d, the oldest of its class, nor session %d, the oldest of it in the new session's shard, made way", name, n, victim, local)
								}
								victim = local
							}
							drop(victim)
							removed++
						}
						m := &modelSession{proto: proto, shard: own, lastSeen: now}
						model[id] = m
						ids = append(ids, id)
						enter(id, m, mUnanswered, now)
						if mx.eager && proto == batchFragment {
							// (A fragment record is unanswered when it is
							// made, like any session.)
						} else if mx.eager {
							if proto == protoUDP {
								tb.pkt(proto, id, true, 0, now)
								enter(id, m, mUDP, now)
							} else {
								tb.pkt(proto, id, true, fSYNACK, now)
								tb.pkt(proto, id, false, fACK, now)
								enter(id, m, mOpen, now)
							}
						}
					} else {
						// A packet of an existing connection.
						id := ids[rng.Intn(len(ids))]
						m := model[id]
						rev, flags := false, uint8(0)
						pick := func(pct int) bool { return rng.Intn(100) < pct }
						switch {
						case m.proto == batchFragment:
							// Fragments back make it an established
							// connection's record; after that, either way.
							// A fragment from the same side a quarter of a
							// second after the record was made, by the stamp
							// it has on the unanswered list, puts it with
							// the datagram flows.
							switch {
							case m.state == mOpen:
								rev = pick(50)
							case pick(mx.answer / 4):
								rev = true
								enter(id, m, mOpen, now)
							case m.state == mUnanswered && now-m.entered >= sessFragmentStreamNs:
								enter(id, m, mUDP, now)
							}
						case m.proto == protoUDP:
							if pick(mx.answer) {
								rev = true
								if m.state == mUnanswered {
									enter(id, m, mUDP, now)
								}
							}
						case m.state == mUnanswered:
							switch {
							case pick(mx.answer):
								rev, flags = true, fSYNACK
								enter(id, m, mHalfOpen, now)
							case pick(mx.rst):
								flags = fRST
								enter(id, m, mFinished, now)
							default:
								flags = fSYN // again
							}
						case m.state == mHalfOpen:
							switch {
							case pick(mx.complete):
								flags = fACK
								if pick(15) {
									// The ACK and the opener's FIN in one
									// segment: established and half-closed.
									flags, m.finF = fFIN, true
								}
								enter(id, m, mOpen, now)
							case pick(mx.rst):
								rev, flags = true, fRSTACK
								enter(id, m, mFinished, now)
							default:
								rev, flags = true, fSYNACK // again
							}
						case m.state == mOpen:
							switch {
							case pick(mx.close):
								rev, flags = pick(50), fFIN
								if rev {
									m.finR = true
								} else {
									m.finF = true
								}
								if m.finF && m.finR {
									enter(id, m, mFinished, now)
								}
							case pick(mx.rst):
								rev, flags = pick(50), fRSTACK
								enter(id, m, mFinished, now)
							default:
								rev, flags = pick(50), fDATA
							}
						default: // finished
							switch {
							case pick(20):
								// The tuple is used again: a new session in
								// the old one's place.
								flags = fSYN
								m.finF, m.finR, m.lastSeen = false, false, now
								enter(id, m, mUnanswered, now)
								replaced++
							case pick(50):
								rev, flags = pick(50), fACK
							default:
								rev, flags = pick(50), fFIN // again
							}
						}
						if now > m.lastSeen {
							m.lastSeen = now
						}
						if !tb.pkt(m.proto, id, rev, flags, now) {
							t.Fatalf("%s: step %d: a packet (flags %#x, rev %v) of session %d, state %d, had no session", name, n, flags, rev, id, m.state)
						}
					}
					if n%211 == 0 || n == steps-1 {
						var by [5]int
						for _, m := range model {
							by[m.state]++
						}
						st := tb.stats()
						if st.Active != len(model) || st.Unanswered != by[mUnanswered] || st.HalfOpen != by[mHalfOpen] || st.Finished != by[mFinished] || st.AnsweredDatagrams != by[mUDP] ||
							st.Evicted+st.Expired+st.Replaced != uint64(removed+replaced) || st.Full != uint64(refused) {
							t.Fatalf("%s: step %d: %+v; the model has %d sessions (%d unanswered, %d half-open, %d open, %d finished, %d UDP), %d removed, %d refused, %d replaced",
								name, n, st, len(model), by[mUnanswered], by[mHalfOpen], by[mOpen], by[mFinished], by[mUDP], removed, refused, replaced)
						}
					}
				}
				for id, m := range model {
					list, _, stamp, _, ok := tb.look(m.proto, id)
					if !ok {
						t.Fatalf("%s: session %d is in the model and not in the table", name, id)
					}
					if _, ordered := lists[m.state]; ordered && stamp != m.entered {
						t.Fatalf("%s: session %d (state %d, list %d) carries stamp %d, the model's is %d", name, id, m.state, list, stamp, m.entered)
					}
				}
				tb.check(t)
				st := tb.stats()
				t.Logf("%-70s +%3d s: %5d evicted (finished %d, unanswered %d, half-open %d, UDP %d), %d expired, %d refused, %d replaced",
					name, (clock-start)/1e9, st.Evicted, st.EvictedFinished, st.EvictedUnanswered, st.EvictedHalfOpen, st.EvictedDatagrams, st.Expired, st.Full, st.Replaced)
				if clock-start > 100*dnatCapSec {
					t.Fatalf("%s: the run took %d s of the clock: established sessions may have expired", name, (clock-start)/dnatCapSec)
				}
			}
		}
	}
}

// TestBatchIsCutToTheRoomLeft: a table of 9001 reserves in batches of two.
// With one place left, a shard that asks is given one, not two: the table
// never has more places taken than its limit, and the store holds exactly
// its limit when one shard has filled it.
func TestBatchIsCutToTheRoomLeft(t *testing.T) {
	const limit = 9001
	var c sessCore
	c.init()
	c.setLimit(limit)
	if c.exact() || sessBatch(limit) != 2 {
		t.Fatalf("exact %v, batches of %d: the test needs batches of two", c.exact(), sessBatch(limit))
	}
	var a, b sessCredit
	for i := 0; i < limit-1; i++ {
		if !c.take(&a) {
			t.Fatalf("place %d refused", i)
		}
	}
	if occupied, _ := c.occupancy(); occupied != limit-1 || a.n != 0 {
		t.Fatalf("%d places taken, %d of credit, want %d and none", occupied, a.n, limit-1)
	}
	if !c.take(&b) {
		t.Fatal("the last place was refused")
	}
	if occupied, _ := c.occupancy(); occupied != limit || b.n != 0 {
		t.Fatalf("after the last place: %d taken of %d, %d of credit: a batch went past the limit", occupied, limit, b.n)
	}
	if c.take(&a) || c.take(&b) {
		t.Fatal("a place given in a full table")
	}
	for _, tb := range batchTables(limit) {
		one := tb.shardOf(0)
		ids := tb.in(0, limit+1, func(sh int) bool { return sh == one })
		for n, i := range ids[:limit] {
			if !tb.open(i, 1000*dnatCapSec) {
				t.Fatalf("%s: session %d refused", tb.name, n)
			}
			if occupied, _ := tb.core.occupancy(); occupied > limit {
				t.Fatalf("%s: %d places taken in a table of %d", tb.name, occupied, limit)
			}
		}
		if tb.open(ids[limit], 1000*dnatCapSec) || tb.active() != limit {
			t.Fatalf("%s: %d sessions in a table of %d", tb.name, tb.active(), limit)
		}
		tb.check(t)
	}
}

// TestCapNoteDoesNotOutliveAClockThatWentBack: a full table of sessions too
// young to make way has just refused and left its note. Then the clock the
// packets carry steps back an hour. The note says "not before a time that is
// now an hour away"; it is not believed. The next new session makes the
// table look again, and a session that is old enough by then is found.
func TestCapNoteDoesNotOutliveAClockThatWentBack(t *testing.T) {
	const hour = 3600 * dnatCapSec
	for _, tb := range batchTables(4) {
		now := int64(10 * hour)
		for i := 0; i < 4; i++ {
			tb.open(i, now)
		}
		if tb.open(4, now) || tb.core.retryAt.Load() <= now {
			t.Fatalf("%s: a fifth session admitted, or no note left (%d)", tb.name, tb.core.retryAt.Load())
		}
		scans := tb.core.scans
		if tb.open(5, now+1) || tb.core.scans != scans {
			t.Fatalf("%s: inside the note's time the table looked again", tb.name)
		}
		// The clock steps back an hour. The sessions' stamps are in its
		// future: nobody is old enough, but the table must look to know.
		back := now - hour
		if tb.open(6, back) || tb.core.scans == scans {
			t.Fatalf("%s: after the clock stepped back the table refused without looking (searches %d, before %d)", tb.name, tb.core.scans, scans)
		}
		// And it goes on working by the new clock: its own note, then a
		// look when that has run out.
		scans = tb.core.scans
		if tb.open(7, back+sessRetryNs/2) || tb.core.scans != scans {
			t.Fatalf("%s: inside the new note's time the table looked again", tb.name)
		}
		if tb.open(8, back+2*sessRetryNs) || tb.core.scans == scans {
			t.Fatalf("%s: after the new note ran out the table did not look", tb.name)
		}
		tb.check(t)
	}
}

// TestBatchResumesOnTheCallThatEmptiesTheTable: a table that filled, and so
// reserves singly, loses all its sessions to expiry, driven the way the
// runner's timer drives it: the count of sessions, then one call for a
// hundredth of them (at least 4096), again and again, and no call after the
// one that removes the last session. When that call returns, the table
// reserves in batches again, knows nothing of having been full, and (the
// DNAT store) has let go of its records but for the spare chunk per shard.
func TestBatchResumesOnTheCallThatEmptiesTheTable(t *testing.T) {
	const limit = 20000
	for _, tb := range batchTables(limit) {
		now := int64(1000 * dnatCapSec)
		for i := 0; i <= limit; i++ {
			tb.open(i, now)
		}
		if !tb.core.exact() || tb.active() != limit || tb.core.retryAt.Load() == 0 {
			t.Fatalf("%s: exact %v, %d sessions, note %d: the test needs a table that filled and refused", tb.name, tb.core.exact(), tb.active(), tb.core.retryAt.Load())
		}
		later := now + batchLong
		calls := 0
		for {
			active := tb.active()
			if active == 0 {
				break
			}
			share := max(active/100+1, 4096)
			tb.expireOnce(later, min(share, active))
			if calls++; calls > 1000 {
				t.Fatalf("%s: %d sessions left after %d calls", tb.name, tb.active(), calls)
			}
		}
		if tb.core.exact() || tb.core.retryAt.Load() != 0 {
			t.Fatalf("%s: after the call that emptied the table: exact %v, note %d; want batches again", tb.name, tb.core.exact(), tb.core.retryAt.Load())
		}
		if s := tb.dnat; s != nil {
			chunks := 0
			for i := range s.shards {
				chunks += len(s.shards[i].t.chunks) - s.shards[i].t.nilled
			}
			if chunks > lbDNATShards*dnatSpareChunks {
				t.Fatalf("DNAT: %d chunks of records kept by an empty store, want at most %d", chunks, lbDNATShards*dnatSpareChunks)
			}
		}
		if !tb.open(limit+10, later) {
			t.Fatalf("%s: refused in an empty table", tb.name)
		}
		if total, _ := tb.credit(); total == 0 {
			t.Fatalf("%s: the first session in the emptied table left no credit: it was reserved singly", tb.name)
		}
		tb.check(t)
	}
}

// TestTableEmptiedOutsideTheTimerAdmitsAgain: a full table loses its sessions
// without the expiry walk: its limit is lowered far below what it holds, its
// connections were ended by a RST more than their ten seconds ago, and each
// client that starts its connection over finds the expired session, which is
// removed, and is refused: the one way a session leaves and gives its place
// back outside the timer. With the limit back up the table admits at once,
// and its books balance.
func TestTableEmptiedOutsideTheTimerAdmitsAgain(t *testing.T) {
	const limit = 9000
	for _, tb := range batchTables(limit) {
		now := int64(1000 * dnatCapSec)
		for i := 0; i < limit; i++ {
			tb.open(i, now)
			tb.answer(i, now)
			tb.pkt(protoTCP, i, false, fRST, now)
		}
		tb.open(limit, now+1) // the table is full: its credit comes back
		if !tb.core.exact() {
			t.Fatalf("%s: a full table still reserves in batches", tb.name)
		}
		sessLower(tb.core, 1)
		for i := 0; i < limit; i++ {
			if tb.pkt(protoTCP, i, false, fSYN, now+11*dnatCapSec) {
				if tb.active() > 1 {
					t.Fatalf("%s: a new connection was admitted to a table of %d with a limit of 1", tb.name, tb.active())
				}
			}
		}
		if got := tb.active(); got != 1 {
			t.Fatalf("%s: %d sessions left, want 1", tb.name, got)
		}
		if occupied, _ := tb.core.occupancy(); occupied != 1 {
			t.Fatalf("%s: %d places taken by one session", tb.name, occupied)
		}
		tb.setLimit(limit)
		for i := 0; i < 100; i++ {
			if !tb.open(100000+i, now+11*dnatCapSec+1) {
				t.Fatalf("%s: connection %d refused in a table of %d with a limit of %d", tb.name, i, tb.active(), limit)
			}
		}
		st := tb.stats()
		if st.Active != 101 || st.Created-st.Expired-st.Evicted-st.Replaced != 101 {
			t.Fatalf("%s: %+v, want 101 sessions and books that balance", tb.name, st)
		}
		tb.check(t)
	}
}
