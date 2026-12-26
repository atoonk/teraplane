package dataplane

// The expiry walk (sess_cap.go, Expiry): it removes what is silent and
// nothing else, it does a bounded amount per call and carries on where it
// stopped, and its place in a list survives whatever happens to the session
// it rests on.

import (
	"runtime"
	"testing"
	"time"
)

// sweep is a whole pass of the expiry walk at once, for tests that want
// every expired session gone now: each shard visited to the end of its
// lists, twice, so that a walk that started in the middle of a list also
// covers its beginning. It returns how many sessions were removed.
func (s *LBDNATStore) sweep(now int64) int {
	n := 0
	for i := range s.shards {
		for pass := 0; pass < 2; pass++ {
			_, r := s.expireShard(i, now, 1<<30)
			n += r
		}
	}
	return n
}

func (s *PolConntrack) sweep(now int64) int {
	n := 0
	for i := range s.shards {
		for pass := 0; pass < 2; pass++ {
			_, r := s.expireShard(i, now, 1<<30)
			n += r
		}
	}
	return n
}

// expTable is what these tests need of a store, on top of capTable.
type expTable struct {
	capTable
	expire func(now int64, records int) (visited, removed int)
	answer func(i int, now int64) bool
	shard  func(i int) int
	// idle is the store's idle limit for the sessions open makes.
	idle int64
}

func expTables(limit int) []expTable {
	const idle = 100 * int64(1e9)
	ct := NewPolConntrack(idle, idle)
	ct.SetLimit(limit)
	s := NewLBDNATStore()
	s.SetLimit(limit)
	return []expTable{
		{
			capTable: capTable{
				name: "policy",
				open: func(i int, now int64) bool {
					p := polCapTuple(i)
					return ct.Open(protoUDP, p.src, p.dst, p.sport, p.dport, 0, 0, now, 64, 0) != PolOpenFull
				},
				stats: ct.Stats,
				check: func(t *testing.T) { t.Helper(); polCheckTable(t, ct, true) },
			},
			expire: func(now int64, n int) (int, int) { return ct.Expire(now, n, time.Time{}) },
			answer: func(i int, now int64) bool { return ct.Established(polCapTuple(i).rev(), now, 64) },
			shard:  func(i int) int { return ct.shardOf(polCapTuple(i).fwd()) },
			idle:   idle,
		},
		{
			capTable: capTable{
				name: "DNAT",
				open: func(i int, now int64) bool {
					return s.forward(dnatCapKey(i), dnatCapVIP, 80, tcpFlagSYN, now) == lbDNATOK
				},
				stats: s.Stats,
				check: func(t *testing.T) { t.Helper(); dnatCheckStore(t, s, true) },
			},
			expire: func(now int64, n int) (int, int) { return s.Expire(now, n, time.Time{}) },
			answer: func(i int, now int64) bool {
				_, _, ok := s.reverse(dnatCapKey(i), tcpFlagSYN|tcpFlagACK, now)
				return ok
			},
			shard: func(i int) int { return s.shardOf(dnatCapKey(i)) },
			idle:  lbDNATIdleNs,
		},
	}
}

// TestExpireDoesABoundedAmountPerCall: with thousands of sessions past their
// limit, one call looks at about as many as it was allowed, never a whole
// table, and the next call goes on from there: after enough calls every
// session is gone, each removed once, and a call on the empty table looks at
// nothing.
func TestExpireDoesABoundedAmountPerCall(t *testing.T) {
	const (
		sessions = 6000
		budget   = 500
	)
	for _, tb := range expTables(1 << 20) {
		for i := 0; i < sessions; i++ {
			if !tb.open(i, capBase) {
				t.Fatalf("%s: session %d refused", tb.name, i)
			}
			if i%3 == 0 {
				tb.answer(i, capBase)
			}
		}
		late := capBase + tb.idle + 1
		calls, total := 0, 0
		for tb.stats().Active > 0 {
			visited, removed := tb.expire(late, budget)
			// A call finishes the visit it is in: up to one visit's worth of
			// each list over its budget.
			if visited > budget+2*sessExpireVisit || removed != visited {
				t.Fatalf("%s: call %d looked at %d sessions and removed %d, with a budget of %d", tb.name, calls, visited, removed, budget)
			}
			total += removed
			if calls++; calls > 10*sessions/budget {
				t.Fatalf("%s: %d sessions left after %d calls", tb.name, tb.stats().Active, calls)
			}
			tb.check(t)
		}
		if calls < sessions/(budget+2*sessExpireVisit) {
			t.Fatalf("%s: the table was emptied in %d calls of %d", tb.name, calls, budget)
		}
		if st := tb.stats(); total != sessions || st.Expired != sessions || st.Evicted != 0 {
			t.Fatalf("%s: removed %d, stats %+v, want %d expired", tb.name, total, st, sessions)
		}
		if visited, removed := tb.expire(late, budget); visited != 0 || removed != 0 {
			t.Fatalf("%s: a call on an empty table looked at %d sessions", tb.name, visited)
		}
	}
}

// TestExpireRemovesOnlyWhatIsSilent: of the sessions in a table, those that
// had a packet inside their idle limit stay through any number of passes;
// the others go in the first.
func TestExpireRemovesOnlyWhatIsSilent(t *testing.T) {
	const sessions = 3000
	for _, tb := range expTables(1 << 20) {
		for i := 0; i < sessions; i++ {
			tb.open(i, capBase)
		}
		now := capBase + tb.idle - 5
		for i := 0; i < sessions; i += 2 {
			if !tb.open(i, now) { // a packet of every second session
				t.Fatalf("%s: session %d was not found", tb.name, i)
			}
		}
		now += 10 // the others are past their limit; these are not
		// Three times the table's size is at least two whole passes, wherever
		// the walk started.
		removed := 0
		for looked := 0; looked < 3*sessions; {
			v, r := tb.expire(now, 1000)
			looked, removed = looked+v, removed+r
		}
		if st := tb.stats(); removed != sessions/2 || st.Active != sessions/2 || st.Expired != sessions/2 {
			t.Fatalf("%s: removed %d, stats %+v, want half of %d", tb.name, removed, st, sessions)
		}
		for i := 0; i < sessions; i += 2 {
			if !tb.open(i, now) {
				t.Fatalf("%s: session %d, which had a packet inside its limit, is gone", tb.name, i)
			}
		}
		if st := tb.stats(); st.Created != sessions {
			t.Fatalf("%s: a live session was removed and made again: %+v", tb.name, st)
		}
		tb.check(t)
	}
}

// TestExpireKeepsItsPlaceWhenSessionsLeave: the walk stops in the middle of
// a shard's list. Before it comes back, the session it rests on is answered
// and moves to the other list, its neighbours are evicted, and new sessions
// join. The walk goes on with what the list holds now: its mark never rests
// on a session of another list or of none, and every session that is silent
// past its limit is removed within the next pass.
func TestExpireKeepsItsPlaceWhenSessionsLeave(t *testing.T) {
	const inShard = 3 * sessExpireVisit
	for _, tb := range expTables(inShard) {
		// Fill one shard, and the table with it.
		var ids []int
		shard := tb.shard(0)
		for i := 0; len(ids) < inShard; i++ {
			if tb.shard(i) == shard {
				ids = append(ids, i)
				if !tb.open(i, capBase+int64(len(ids))) {
					t.Fatalf("%s: session %d refused", tb.name, i)
				}
			}
		}
		// One visit: nothing is expired yet, and the walk's mark rests on the
		// session after the ones a first visit looks at, sessExpireBase.
		now := capBase + 2*sessGrace[sessListUnanswered]
		for {
			if v, _ := tb.expire(now, 1); v > 0 {
				break
			}
		}
		tb.check(t)
		// The session under the mark is answered (it changes lists), and
		// eight new sessions evict the eight oldest: all behind the mark.
		rests := ids[sessExpireBase]
		if !tb.answer(rests, now) {
			t.Fatalf("%s: the session the walk rests on was not found", tb.name)
		}
		tb.check(t)
		fresh := 0
		for i := ids[len(ids)-1] + 1; fresh < 8; i++ {
			if tb.shard(i) == shard {
				if !tb.open(i, now) {
					t.Fatalf("%s: a new session was refused though old unanswered ones are there", tb.name)
				}
				ids = append(ids, i)
				fresh++
			}
		}
		tb.check(t)
		late := now + tb.idle + 1
		removed := 0
		for pass := 0; pass < 2*inShard; pass++ {
			_, r := tb.expire(late, sessExpireVisit)
			removed += r
			tb.check(t)
			if tb.stats().Active == 0 {
				break
			}
		}
		if st := tb.stats(); st.Active != 0 || st.Expired != uint64(removed) || removed != inShard {
			t.Fatalf("%s: %d sessions left, %d removed by expiry, stats %+v, want all %d gone", tb.name, st.Active, removed, st, inShard)
		}
	}
}

// TestExpireOnASparseTable: a call for more sessions than the table holds
// looks at each session once and stops: it goes round the shards once, not
// round and round until the number it was given is reached. With one session
// in the table that is one look, not thousands.
func TestExpireOnASparseTable(t *testing.T) {
	for _, n := range []int{0, 1, 2, 10, 100, 1000, 4096} {
		for _, tb := range expTables(1 << 20) {
			for i := 0; i < n; i++ {
				if !tb.open(i, capBase) {
					t.Fatalf("%s: session %d refused", tb.name, i)
				}
			}
			// One round takes up to sessExpireVisit sessions of a list from
			// each shard: every session, unless a shard holds more than that.
			whole := true
			for i := 0; i < n; i++ {
				perShard := 0
				for j := 0; j < n; j++ {
					if tb.shard(j) == tb.shard(i) {
						perShard++
					}
				}
				if perShard > sessExpireVisit {
					whole = false
					break
				}
				if n > 200 {
					break // counting once is enough to know the fullest shards are small or not
				}
			}
			for call := 0; call < 3; call++ {
				visited, removed := tb.expire(capBase+1, 4096)
				if visited > n || removed != 0 || (whole && n <= 200 && visited != n) {
					t.Fatalf("%s, %d sessions, call %d: looked at %d and removed %d, want each session at most once and none removed",
						tb.name, n, call, visited, removed)
				}
			}
			late, gone := capBase+tb.idle+1, 0
			for call := 0; call < 200 && gone < n; call++ {
				visited, removed := tb.expire(late, 4096)
				if visited != removed || visited > n-gone {
					t.Fatalf("%s, %d sessions past their limit: a call looked at %d and removed %d with %d left", tb.name, n, visited, removed, n-gone)
				}
				gone += removed
			}
			if gone != n {
				t.Fatalf("%s: %d of %d expired sessions removed", tb.name, gone, n)
			}
			tb.check(t)
		}
	}
}

// TestExpireStopsAtItsDeadline: a call whose deadline has passed gives up
// after one list of one shard instead of finishing its round.
func TestExpireStopsAtItsDeadline(t *testing.T) {
	s := NewLBDNATStore()
	ct := NewPolConntrack(0, 0)
	for i := 0; i < 20000; i++ {
		s.forward(dnatCapKey(i), dnatCapVIP, 80, tcpFlagSYN, capBase)
		p := polCapTuple(i)
		ct.Open(protoUDP, p.src, p.dst, p.sport, p.dport, 0, 0, capBase, 64, 0)
	}
	past := time.Now().Add(-time.Second)
	dv, _ := s.Expire(capBase, 20000, past)
	pv, _ := ct.Expire(capBase, 20000, past)
	dAll, _ := s.Expire(capBase, 20000, time.Time{})
	pAll, _ := ct.Expire(capBase, 20000, time.Time{})
	if dv == 0 || pv == 0 || dv > sessExpireVisit || pv > sessExpireVisit || dAll != 20000-dv || pAll != 20000-pv {
		t.Fatalf("past the deadline the calls looked at %d and %d sessions; with no deadline at %d and %d", dv, pv, dAll, pAll)
	}
}

// TestExpireUsesItsBudgetOnALargeTable: on the real stores, a call with a
// budget larger than one round of the shards can use goes round again until
// the budget is spent: 131072 sessions looked at in one call of a table of a
// million (and of four million, for the DNAT store, without the race
// detector), all of them expired and
// removed, none looked at twice. Successive calls empty the table in the
// number of calls the budget gives, not in the number one round per call
// would.
func TestExpireUsesItsBudgetOnALargeTable(t *testing.T) {
	const budget = 1 << 17
	type table struct {
		name   string
		n      int
		fill   func(n int)
		expire func(now int64, records int) (int, int)
		active func() int
		check  func()
	}
	var tables []table
	add := func(n int) {
		s := NewLBDNATStore()
		s.SetLimit(n)
		tables = append(tables, table{"DNAT", n,
			func(n int) {
				for i := 0; i < n; i++ {
					k := natSessKey{proto: protoTCP, srcA: 0x0a2a0105, dstA: uint32(i), srcP: 8080, dstP: 40000}
					if s.forward(k, 0x0a630001, 80, tcpFlagSYN, 1) != lbDNATOK {
						t.Fatalf("DNAT session %d refused", i)
					}
					if i%2 == 0 {
						s.reverse(k, tcpFlagSYN|tcpFlagACK, 1)
					}
				}
			},
			func(now int64, records int) (int, int) { return s.Expire(now, records, time.Time{}) },
			s.Active, func() { dnatCheckStore(t, s, true) }})
	}
	add(1 << 20)
	if !testing.Short() && !raceEnabled {
		add(4 << 20)
	}
	ct := NewPolConntrack(0, 0)
	ct.SetLimit(1 << 20)
	tables = append(tables, table{"policy", 1 << 20,
		func(n int) {
			for i := 0; i < n; i++ {
				if ct.Open(protoUDP, uint32(i), 0x0a630001, 5000, 53, 0, 1, 1, 60, 0) != PolOpenCreated {
					t.Fatalf("policy session %d refused", i)
				}
			}
		},
		func(now int64, records int) (int, int) { return ct.Expire(now, records, time.Time{}) },
		ct.Active, func() { polCheckTable(t, ct, true) }})
	for _, tb := range tables {
		tb.fill(tb.n)
		later := int64(1) + 100000*dnatCapSec // past every idle limit
		calls := 0
		for left := tb.n; left > 0; calls++ {
			want := budget
			if left < want {
				want = left
			}
			visited, removed := tb.expire(later, budget)
			// A call stops on the visit that reaches the budget: at most
			// one visit's worth over.
			if visited < want || visited > want+2*sessExpireVisit || removed != visited {
				t.Fatalf("%s, %d sessions, call %d with %d left: looked at %d, removed %d, want %d of both", tb.name, tb.n, calls, left, visited, removed, want)
			}
			left -= removed
		}
		if got := tb.active(); got != 0 {
			t.Fatalf("%s: %d sessions left", tb.name, got)
		}
		if most := tb.n/budget + 1; calls > most {
			t.Fatalf("%s: %d sessions took %d calls of %d, want at most %d", tb.name, tb.n, calls, budget, most)
		}
		tb.check()
	}
}

// TestExpireGoesWhereTheExpiredSessionsAre: a shard holds a thousand
// connections that will not expire for hours and three hundred that a RST
// ended eleven seconds ago. The walk does not look at as many of both on
// every visit: the list it finds expired sessions in gets twice as many
// looks each time, up to 128, and the other stays at 16. When the expired
// ones are gone that list's share goes down again. The live list is looked
// at on every visit.
func TestExpireGoesWhereTheExpiredSessionsAre(t *testing.T) {
	const live, dead = 1000, 300
	for _, tb := range batchTables(1 << 20) {
		now := int64(1000 * dnatCapSec)
		one := tb.shardOf(0)
		ids := tb.in(0, live+dead, func(sh int) bool { return sh == one })
		for n, i := range ids {
			tb.open(i, now)
			tb.answer(i, now)
			if n >= live {
				tb.pkt(protoTCP, i, false, fRST, now)
			}
		}
		later := now + 11*dnatCapSec
		var got [][2]int
		for tb.stats().Finished > 0 && len(got) < 20 {
			v, r := tb.visit(one, later)
			got = append(got, [2]int{v - r, r}) // live sessions looked at, expired ones removed
		}
		want := [][2]int{{16, 16}, {16, 32}, {16, 64}, {16, 128}, {16, 60}}
		if len(got) != len(want) {
			t.Fatalf("%s: the visits looked at and removed %v, want %v", tb.name, got, want)
		}
		for k := range want {
			if got[k] != want[k] {
				t.Fatalf("%s: the visits looked at and removed %v, want %v", tb.name, got, want)
			}
		}
		// Nothing left to remove: the finished list is empty, and the live
		// one keeps its sixteen a visit.
		for k := 0; k < 3; k++ {
			if v, r := tb.visit(one, later); v != 16 || r != 0 {
				t.Fatalf("%s: a visit after the expired sessions were gone looked at %d and removed %d, want 16 and 0", tb.name, v, r)
			}
		}
		if st := tb.stats(); st.Active != live || st.Expired != dead {
			t.Fatalf("%s: %+v, want the %d live sessions left and %d expired", tb.name, st, live, dead)
		}
		tb.check(t)
	}
	// The share of a list: doubled after a visit that removed something,
	// halved after one that did not, between the base and the most.
	var q sessQuota
	for _, c := range []struct{ removed, want int }{{0, 16}, {5, 32}, {1, 64}, {9, 128}, {9, 128}, {0, 64}, {0, 32}, {0, 16}, {0, 16}} {
		q.after(sessListFinished, c.removed)
		if got := q.of(sessListFinished, 0); got != c.want {
			t.Fatalf("after a visit that removed %d: a share of %d, want %d", c.removed, got, c.want)
		}
	}
	if q.of(sessListDatagram, 0) != sessExpireBase || q.of(sessListDatagram, 77) != 77 {
		t.Fatal("a list never visited does not have the base share, or a named number is not taken")
	}
}

// TestPolTableGivesMemoryBackWhenItEmpties: the policy table's shards keep
// their sessions in Go maps, which never shrink. A table that held 400,000
// sessions and has lost them to expiry is rebuilt by the walk, shard by
// shard: afterwards it holds a small fraction of the memory it held full,
// its sessions are all found, and it fills again.
func TestPolTableGivesMemoryBackWhenItEmpties(t *testing.T) {
	const n, keep = 400000, 2000
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	base := heap()
	ct := NewPolConntrack(0, 0)
	now := int64(1000 * dnatCapSec)
	open := func(i int, at int64) {
		if ct.Open(protoUDP, uint32(i), 0x0a630001, 5000, 53, 0, 1, at, 60, 0) != PolOpenCreated {
			t.Fatalf("session %d refused", i)
		}
	}
	for i := 0; i < n; i++ {
		open(i, now)
	}
	full := heap() - base
	later := now + 400*dnatCapSec
	for i := 0; i < keep; i++ {
		ct.Seen(natSessKey{proto: protoUDP, srcA: uint32(i), dstA: 0x0a630001, srcP: 5000, dstP: 53}, later, 60, 0) // these stay
	}
	for pass := 0; pass < 40; pass++ {
		ct.Expire(later, 1<<30, time.Time{})
	}
	if got := ct.Active(); got != keep {
		t.Fatalf("%d sessions left, want %d", got, keep)
	}
	left := heap() - base
	if left*8 > full {
		t.Fatalf("the table holds %d KiB with %d sessions; with %d it held %d KiB: the maps kept their size", left>>10, keep, n, full>>10)
	}
	for i := 0; i < keep; i++ {
		if !ct.Seen(natSessKey{proto: protoUDP, srcA: 0x0a630001, dstA: uint32(i), srcP: 53, dstP: 5000}, later, 60, 0) {
			t.Fatalf("session %d is lost", i)
		}
	}
	polCheckTable(t, ct, true)
	for i := n; i < 2*n; i++ {
		open(i, later)
	}
	if got := ct.Active(); got != n+keep {
		t.Fatalf("%d sessions after filling again, want %d", got, n+keep)
	}
	polCheckTable(t, ct, true)
	runtime.KeepAlive(ct)
	t.Logf("full %d MiB, after expiry %d KiB", full>>20, left>>10)
}

// TestExpireLateVisitsGetRoundEveryList: every call of the walk arrives with
// its deadline already passed, so each visit to a shard looks at one list
// and stops. The next visit carries on with the list after it, not with the
// first again: an expired connection on the protected list, beside a
// connection that ended a moment ago and is always there to be looked at
// first, is still removed after a few calls.
func TestExpireLateVisitsGetRoundEveryList(t *testing.T) {
	past := time.Unix(1, 0)
	for _, tb := range batchTables(1 << 12) {
		one := tb.shardOf(0)
		ids := tb.in(0, 4, func(sh int) bool { return sh == one })
		now := int64(1000 * dnatCapSec)
		tb.open(ids[0], now)
		tb.answer(ids[0], now) // established, and silent from here on
		later := now + 8000*dnatCapSec
		tb.open(ids[1], later)
		tb.pkt(protoTCP, ids[1], false, fRST, later) // ended just now
		tb.open(ids[2], later)                       // nobody answered, just now
		tb.pkt(protoUDP, ids[3], false, 0, later)
		tb.pkt(protoUDP, ids[3], true, 0, later) // an answered UDP flow
		calls := 0
		for tb.stats().Expired == 0 {
			tb.expireLate(later+1, past)
			if calls++; calls > 4*sessShards {
				t.Fatalf("%s: the expired connection is still there after %d late calls: %+v", tb.name, calls, tb.stats())
			}
		}
		if st := tb.stats(); st.Active != 3 || st.Finished != 1 || st.Unanswered != 1 || st.AnsweredDatagrams != 1 {
			t.Fatalf("%s: %+v, want the three sessions that have not expired left", tb.name, st)
		}
		if _, _, _, _, ok := tb.look(protoTCP, ids[0]); ok {
			t.Fatalf("%s: the expired connection is still in the table", tb.name)
		}
		tb.check(t)
	}
}
