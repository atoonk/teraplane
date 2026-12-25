package dataplane

// The rules of sess_cap.go that only show when several workers reach a full
// table together, held against both stores: a place is given back exactly
// once, a victim's place passes to the session that evicted it, one tuple
// gets one session however many workers ask, and a full table with nobody to
// evict refuses without making its workers queue.

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// capTable is what these tests need of a store. Sessions are named by a
// number; open reports whether the session is in the table afterwards.
type capTable struct {
	name     string
	open     func(i int, now int64) bool
	setLimit func(n int)
	stats    func() SessTableStats
	scans    func() uint64
	occupied func() (occupied, limit int)
	check    func(t *testing.T)
}

// capTables builds one table of each store, with idle limits far beyond any
// clock these tests reach: nothing expires in them.
func capTables(limit int) []capTable {
	ct := NewPolConntrack(1<<60, 1<<60)
	ct.idleTCPEst = 1 << 60
	ct.SetLimit(limit)
	s := NewLBDNATStore()
	s.SetLimit(limit)
	return []capTable{
		{
			name: "policy",
			open: func(i int, now int64) bool {
				p := polCapTuple(i)
				return ct.Open(protoUDP, p.src, p.dst, p.sport, p.dport, 0, 0, now, 64, 0) != PolOpenFull
			},
			setLimit: func(n int) { sessLower(&ct.cap.sessCore, n) }, stats: ct.Stats,
			scans: func() uint64 {
				ct.cap.pressure.Lock()
				defer ct.cap.pressure.Unlock()
				return ct.cap.scans
			},
			occupied: ct.cap.occupancy,
			check:    func(t *testing.T) { t.Helper(); polCheckTable(t, ct, true) },
		},
		{
			name: "DNAT",
			// UDP sessions live two idle minutes whatever happens, so the
			// DNAT clock stays inside that: see capStep.
			open: func(i int, now int64) bool {
				return s.forward(dnatCapKey(i), dnatCapVIP, 80, tcpFlagSYN, now) == lbDNATOK
			},
			setLimit: func(n int) { sessLower(&s.cap, n) }, stats: s.Stats,
			scans: func() uint64 {
				s.cap.pressure.Lock()
				defer s.cap.pressure.Unlock()
				return s.cap.scans
			},
			occupied: s.cap.occupancy,
			check:    func(t *testing.T) { t.Helper(); dnatCheckStore(t, s, true) },
		},
	}
}

const capBase = 1000 * int64(1e9)

// TestSessCapReservation: the count and the limit in their one word. A
// place is reserved only below the limit, given back once per release, and
// neither number disturbs the other, also when the limit changes under
// workers that reserve and release.
func TestSessCapReservation(t *testing.T) {
	var c sessCore
	c.init()
	var cr sessCredit // stays empty: a table this small reserves singly
	c.setLimit(3)
	for i := 0; i < 3; i++ {
		if !c.take(&cr) {
			t.Fatalf("reservation %d refused below the limit", i)
		}
	}
	if c.take(&cr) {
		t.Fatal("a fourth place reserved with a limit of three")
	}
	c.release()
	if !c.take(&cr) {
		t.Fatal("the released place was not reservable")
	}
	c.setLimit(1)
	if occupied, limit := c.occupancy(); occupied != 3 || limit != 1 || !c.overLimit() {
		t.Fatalf("after lowering the limit: %d of %d, over %v, want 3 of 1, over", occupied, limit, c.overLimit())
	}
	c.release()
	c.release()
	if c.take(&cr) || c.overLimit() {
		t.Fatal("a place reserved at the lowered limit")
	}
	c.release()
	if occupied, _ := c.occupancy(); occupied != 0 || !c.take(&cr) {
		t.Fatalf("occupancy %d after every release, or the free place was refused", occupied)
	}
	c.release()
	c.setLimit(sessMaxLimit + 5)
	if _, limit := c.occupancy(); limit != sessMaxLimit {
		t.Fatalf("limit %d, want it held to %d", limit, sessMaxLimit)
	}

	// Workers reserve and release while the limit moves between 2 and 5.
	c.setLimit(5)
	var wg sync.WaitGroup
	var stop atomic.Bool
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var cr sessCredit
			for i := 0; i < 50000; i++ {
				if c.take(&cr) {
					if occupied, _ := c.occupancy(); occupied > 5 {
						t.Errorf("occupancy %d with a limit never above 5", occupied)
					}
					c.release()
				}
			}
		}()
	}
	go func() {
		for n := 0; !stop.Load(); n++ {
			c.setLimit(2 + 3*(n&1))
			runtime.Gosched()
		}
	}()
	wg.Wait()
	stop.Store(true)
	if occupied, _ := c.occupancy(); occupied != 0 {
		t.Fatalf("occupancy %d after every reservation was released once", occupied)
	}
}

// TestCapRefusalWithoutSearching: a full table whose unanswered sessions are
// all too young looks for a victim once and then refuses new sessions
// without looking: not again inside sessRetryNs, and never more than once
// per sessRetryNs. At the nanosecond the oldest session reaches the minimum
// age it makes way.
func TestCapRefusalWithoutSearching(t *testing.T) {
	for _, tb := range capTables(2) {
		now := capBase
		if !tb.open(0, now) || !tb.open(1, now+5) {
			t.Fatalf("%s: the table did not fill", tb.name)
		}
		eligible := now + sessGrace[sessListUnanswered]
		now += 1000
		if tb.open(2, now) {
			t.Fatalf("%s: admitted in place of a young session", tb.name)
		}
		looked := tb.scans()
		if looked == 0 {
			t.Fatalf("%s: the first refusal did not look for a victim", tb.name)
		}
		// A burst inside the retry interval: no search at all.
		for i := 0; i < 1000; i++ {
			if tb.open(2+i, now+int64(i)*(sessRetryNs/2000)) {
				t.Fatalf("%s: admitted in place of a young session", tb.name)
			}
		}
		if got := tb.scans(); got != looked {
			t.Fatalf("%s: %d searches for a victim inside the retry interval, want none", tb.name, got-looked)
		}
		// A second of refusals, a hundred to the retry interval: at most
		// one search per interval.
		refusals := 1001
		for at := now + sessRetryNs; at < eligible; at += sessRetryNs / 100 {
			if tb.open(2, at) {
				t.Fatalf("%s: admitted %d ns before the oldest session is old enough", tb.name, eligible-at)
			}
			refusals++
		}
		if got, most := tb.scans()-looked, uint64(sessGrace[sessListUnanswered]/sessRetryNs); got > most {
			t.Fatalf("%s: %d searches for a victim in one second, want at most one per retry interval, %d", tb.name, got, most)
		}
		if tb.open(2, eligible-1) {
			t.Fatalf("%s: admitted one nanosecond early", tb.name)
		}
		refusals++
		if !tb.open(0, eligible-1) || !tb.open(1, eligible-1) {
			t.Fatalf("%s: a packet of an existing session was refused by the full table", tb.name)
		}
		if !tb.open(2, eligible) {
			t.Fatalf("%s: refused at the nanosecond the oldest session became old enough", tb.name)
		}
		if st := tb.stats(); st.Evicted != 1 || st.Active != 2 || st.Full != uint64(refusals) {
			t.Fatalf("%s: stats %+v, want 1 evicted, 2 active, %d refused", tb.name, st, refusals)
		}
		tb.check(t)
	}
}

// TestCapHandOver: workers create sessions in a full table of old unanswered
// ones, all at once. Each creation removes one session and takes its place:
// every creation succeeds, there are exactly as many evictions as creations,
// and the table is never seen with a free place in between, which another
// creator could have taken.
func TestCapHandOver(t *testing.T) {
	const (
		workers = 8
		each    = 500
		// One old session for every creation, and some to spare: the victim
		// is always one of those, old enough by any worker's clock.
		limit = workers*each + 96
	)
	for _, tb := range capTables(limit) {
		for i := 0; i < limit; i++ {
			if !tb.open(i, capBase) {
				t.Fatalf("%s: the table did not fill", tb.name)
			}
		}
		now := capBase + 2*sessGrace[sessListUnanswered]
		var refused, dips atomic.Int64
		var stop atomic.Bool
		var watch sync.WaitGroup
		watch.Add(1)
		go func() {
			defer watch.Done()
			for !stop.Load() {
				if occupied, _ := tb.occupied(); occupied != limit {
					dips.Add(1)
				}
			}
		}()
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < each; i++ {
					if !tb.open(limit+w*each+i, now) {
						refused.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		stop.Store(true)
		watch.Wait()
		st := tb.stats()
		if refused.Load() != 0 || st.Evicted != workers*each || st.Expired != 0 || st.Active != limit {
			t.Fatalf("%s: %d refused, stats %+v, want none refused and %d evictions", tb.name, refused.Load(), st, workers*each)
		}
		if n := dips.Load(); n != 0 {
			t.Fatalf("%s: the table was seen %d times with other than %d sessions while every creation was an eviction", tb.name, n, limit)
		}
		tb.check(t)
	}
}

// TestCapOneSessionPerTupleUnderPressure: several workers ask for the same
// new session in a full table, at the same moment. One session is made, one
// old session makes way for it, and the others are told it exists.
func TestCapOneSessionPerTupleUnderPressure(t *testing.T) {
	const (
		limit   = 8
		workers = 6
		rounds  = 600
		// A victim is limit rounds old, 1.2 s, and the run stays inside the
		// DNAT store's idle limit.
		step = int64(150e6)
	)
	for _, tb := range capTables(limit) {
		for i := 0; i < limit; i++ {
			if !tb.open(i, capBase) {
				t.Fatalf("%s: the table did not fill", tb.name)
			}
		}
		now := capBase + 2*sessGrace[sessListUnanswered]
		for r := 0; r < rounds; r++ {
			now += step
			var wg sync.WaitGroup
			start := make(chan struct{})
			var refused atomic.Int64
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if !tb.open(limit+r, now) {
						refused.Add(1)
					}
				}()
			}
			close(start)
			wg.Wait()
			st := tb.stats()
			if refused.Load() != 0 || st.Created != uint64(limit+r+1) || st.Evicted != uint64(r+1) || st.Active != limit {
				t.Fatalf("%s round %d: %d refused, stats %+v, want one session created and one evicted per round", tb.name, r, refused.Load(), st)
			}
		}
		tb.check(t)
	}
}

// TestPolCapOneSessionFromBothEndsUnderPressure: the same, with half the
// workers opening the connection from its other end. A packet from the other
// end answers the session, so each new session is protected from then on:
// the table starts with one old unanswered session per round to make way.
func TestPolCapOneSessionFromBothEndsUnderPressure(t *testing.T) {
	const (
		limit  = 1000
		rounds = limit
	)
	r := newPolCapRig(t, limit)
	r.ct.idleUDP = 1 << 60
	for i := 0; i < limit; i++ {
		r.mustOpen(i)
	}
	r.now += 2 * polCapSec
	for round := 0; round < rounds; round++ {
		r.now += polCapSec
		p := polCapTuple(limit + round)
		var res [4]PolOpenResult
		var wg sync.WaitGroup
		start := make(chan struct{})
		for w := range res {
			wg.Add(1)
			go func() {
				defer wg.Done()
				end := p
				if w&1 == 1 {
					end = p.mirror()
				}
				<-start
				res[w] = end.open(r.ct, r.now)
			}()
		}
		close(start)
		wg.Wait()
		created := 0
		for _, got := range res {
			switch got {
			case PolOpenCreated:
				created++
			case PolOpenFull:
				t.Fatalf("round %d: refused: %v", round, res)
			}
		}
		st := r.ct.Stats()
		f, rv := polPair(r.ct, p)
		if created != 1 || f == nil || f != rv || st.Active != limit || st.Evicted+st.Expired != uint64(round+1) {
			t.Fatalf("round %d: results %v, keys %p %p, stats %+v", round, res, f, rv, st)
		}
	}
	polCheckTable(t, r.ct, true)
}

// TestCapLimitLoweredUnderCreation: the limit moves down and up while
// workers create sessions. The table never holds more than the highest
// limit, lowering it ends nothing by itself, and when everything stops the
// count, the lists and the maps agree.
func TestCapLimitLoweredUnderCreation(t *testing.T) {
	const (
		high    = 64
		low     = 16
		workers = 6
		each    = 4000
		step    = int64(5e6)
	)
	for _, tb := range capTables(high) {
		var clock atomic.Int64
		clock.Store(capBase)
		var stop atomic.Bool
		var over atomic.Int64
		var side sync.WaitGroup
		side.Add(2)
		go func() {
			defer side.Done()
			for n := 0; !stop.Load(); n++ {
				if n&1 == 0 {
					tb.setLimit(low)
				} else {
					tb.setLimit(high)
				}
				time.Sleep(50 * time.Microsecond)
			}
		}()
		go func() {
			defer side.Done()
			for !stop.Load() {
				if occupied, _ := tb.occupied(); occupied > high {
					over.Add(1)
				}
			}
		}()
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < each; i++ {
					tb.open(w*each+i, clock.Add(step))
				}
			}()
		}
		wg.Wait()
		stop.Store(true)
		side.Wait()
		if n := over.Load(); n != 0 {
			t.Fatalf("%s: the table was seen %d times above its highest limit", tb.name, n)
		}
		tb.check(t)

		// Held at the low limit with more than that inside, the table gives
		// nothing up and takes nothing in.
		tb.setLimit(high)
		now := clock.Add(10 * sessGrace[sessListUnanswered])
		for i := 0; i < high; i++ {
			tb.open(1_000_000+i, now+int64(i))
		}
		tb.setLimit(low)
		before := tb.stats()
		if before.Active != high {
			t.Fatalf("%s: %d sessions before lowering the limit, want %d", tb.name, before.Active, high)
		}
		now += 10 * sessGrace[sessListUnanswered]
		for i := 0; i < 100; i++ {
			if tb.open(2_000_000+i, now) {
				t.Fatalf("%s: admitted over the lowered limit", tb.name)
			}
		}
		after := tb.stats()
		if after.Active != high || after.Evicted != before.Evicted || after.Expired != before.Expired || after.Full != before.Full+100 {
			t.Fatalf("%s: over the lowered limit: before %+v, after %+v", tb.name, before, after)
		}
		tb.check(t)
	}
}

// TestPolCapKnownRefusalTakesNoWriteLock: once a full table has found
// nobody to evict, a new session is refused the way a lookup misses: under
// read locks. It gets through while readers hold its shard, as the
// packets of established sessions there do all the time; a write lock would
// wait for them, and they for it.
func TestPolCapKnownRefusalTakesNoWriteLock(t *testing.T) {
	r := newPolCapRig(t, 1)
	r.mustOpen(0)
	r.reply(0)
	if r.open(1) != PolOpenFull { // the search that finds nobody
		t.Fatal("admitted to a full table of answered sessions")
	}
	p := polTestTuple(false)
	sh := r.ct.shard(p.fwd())
	sh.mu.RLock()
	done := make(chan PolOpenResult, 1)
	go func() { done <- p.open(r.ct, r.now) }()
	select {
	case got := <-done:
		sh.mu.RUnlock()
		if got != PolOpenFull {
			t.Fatalf("Open = %d, want full", got)
		}
	case <-time.After(2 * time.Second):
		sh.mu.RUnlock()
		t.Fatal("the refusal waited for the readers of its shard: it took a write lock")
	}
	// The session that exists is still found, and recorded on, in that state.
	if r.open(0) != PolOpenExists || polCapTuple(0).mirror().open(r.ct, r.now) != PolOpenExists {
		t.Fatal("an existing session was refused by the full table")
	}
	if st := r.ct.Stats(); st.Full != 2 || st.Active != 1 {
		t.Fatalf("stats %+v, want 2 refused, 1 active", st)
	}
	polCheckTable(t, r.ct, true)
}

// TestPolCapVictimsAgeIsAskedUnderItsLocks: a shard owns two unanswered
// sessions, one 2 s old and one 100 ms old. A new session finds the table
// full; its search reads the shard's published head, the old session, and
// finds it old enough. Before the search reaches the shard, the old session
// gets its first answer and leaves the list: the shard's head is now the
// young one. That one is not old enough, whatever the scan saw: it stays,
// and the new session is refused.
func TestPolCapVictimsAgeIsAskedUnderItsLocks(t *testing.T) {
	r := newPolCapRig(t, 2)
	// Two sessions with one owner.
	old, young := 0, -1
	for i := 1; i < 100000 && young < 0; i++ {
		if r.ct.shardOf(polCapTuple(i).fwd()) == r.ct.shardOf(polCapTuple(old).fwd()) {
			young = i
		}
	}
	if young < 0 {
		t.Fatal("no second tuple in the first one's shard")
	}
	// The new session is in another shard: with a victim in its own it
	// would not search.
	fresh := young + 1
	for r.ct.shardOf(polCapTuple(fresh).fwd()) == r.ct.shardOf(polCapTuple(old).fwd()) {
		fresh++
	}
	r.mustOpen(old)
	r.now += 1900 * polCapSec / 1000
	r.mustOpen(young)
	r.now += 100 * polCapSec / 1000
	hooked := false
	r.ct.afterScan = func() {
		if !hooked {
			hooked = true
			if !r.reply(old) {
				t.Error("the old session was not there for its reply")
			}
		}
	}
	if got := r.open(fresh); got != PolOpenFull {
		t.Fatalf("Open = %d, want full: the only unanswered session is 100 ms old", got)
	}
	if !hooked {
		t.Fatal("the search did not run")
	}
	if r.session(young) == nil {
		t.Fatal("a session 100 ms old was evicted")
	}
	if se := r.session(old); se == nil || se.list != sessListDatagram {
		t.Fatal("the answered session is not on the list of answered UDP flows")
	}
	if st := r.ct.Stats(); st.Evicted != 0 || st.Full != 1 || st.Active != 2 {
		t.Fatalf("stats %+v, want nothing evicted, one refused, two active", st)
	}
	polCheckTable(t, r.ct, true)

	// 900 ms later the young one is old enough, and makes way.
	r.now += 900 * polCapSec / 1000
	r.mustOpen(fresh)
	if r.session(young) != nil || r.session(old) == nil {
		t.Fatal("the unanswered session did not make way once it was a second old")
	}
}
