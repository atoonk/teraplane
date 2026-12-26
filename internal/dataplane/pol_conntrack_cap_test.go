package dataplane

// The policy conntrack at its limit (sess_cap.go): which session makes way
// for a new one, which never does, and that the count and the two lists
// agree with the maps whatever order things happen in.

import (
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

const polCapSec = int64(1e9)

// polCapRig is a table with a clock of the test's own. Sessions are named by
// a small number.
type polCapRig struct {
	t   *testing.T
	ct  *PolConntrack
	now int64
}

func newPolCapRig(t *testing.T, limit int) *polCapRig {
	t.Helper()
	ct := NewPolConntrack(300*polCapSec, 600*polCapSec)
	ct.SetLimit(limit)
	return &polCapRig{t: t, ct: ct, now: 1000 * polCapSec}
}

func polCapTuple(i int) polTuple {
	return polTuple{src: 0x0a010000 + uint32(i), dst: 0x0a020000 + uint32(i)*7, sport: uint16(1000 + i), dport: 53}
}

func (r *polCapRig) open(i int) PolOpenResult { return polCapTuple(i).open(r.ct, r.now) }

// mustOpen opens session i and requires that it was created.
func (r *polCapRig) mustOpen(i int) {
	r.t.Helper()
	if got := r.open(i); got != PolOpenCreated {
		r.t.Fatalf("session %d: Open = %d, want created (stats %+v)", i, got, r.ct.Stats())
	}
}

// reply sends a packet of session i from the far end; forward, one more from
// the near end. Both report whether the session was there for it.
func (r *polCapRig) reply(i int) bool   { return r.ct.Established(polCapTuple(i).rev(), r.now, 64) }
func (r *polCapRig) forward(i int) bool { return r.ct.Established(polCapTuple(i).fwd(), r.now, 64) }

func (r *polCapRig) session(i int) *polSession {
	f, _ := polPair(r.ct, polCapTuple(i))
	return f
}

// wantAlive requires exactly these sessions, of those the test opened, to be
// in the table.
func (r *polCapRig) wantAlive(opened int, alive ...int) {
	r.t.Helper()
	want := map[int]bool{}
	for _, i := range alive {
		want[i] = true
	}
	for i := 0; i < opened; i++ {
		if got := r.session(i) != nil; got != want[i] {
			r.t.Fatalf("session %d in the table = %v, want %v (stats %+v)", i, got, want[i], r.ct.Stats())
		}
	}
	if n := r.ct.Active(); n != len(alive) {
		r.t.Fatalf("Active = %d, want %d", n, len(alive))
	}
	polCheckTable(r.t, r.ct, true)
}

func (r *polCapRig) wantStats(want SessTableStats) {
	r.t.Helper()
	if got := sessStatsLike(r.ct.Stats(), want); got != want {
		r.t.Fatalf("stats:\n got %+v\nwant %+v", got, want)
	}
}

// polCheckTable holds the whole table still and compares the maps with the
// capacity side: both keys of every session name it, and sessCheckOwners'
// list. quiet says no packet is between marking a first answer and moving
// its session to the protected list.
func polCheckTable(t *testing.T, ct *PolConntrack, quiet bool) {
	t.Helper()
	for i := range ct.shards {
		ct.shards[i].mu.RLock()
		defer ct.shards[i].mu.RUnlock()
	}
	filed := map[*polSession]int{}
	owners := make([]*sessOwner[polSession], len(ct.shards))
	for i := range ct.shards {
		sh := &ct.shards[i]
		owners[i] = &sh.own
		for k, fl := range sh.m {
			se := fl.s
			fk, rk := se.fwdKey(), se.revKey()
			if (fl.rev && k != rk) || (!fl.rev && k != fk) {
				t.Fatalf("key %+v holds session %+v in the wrong direction", k, se)
			}
			if f := ct.shard(fk).m[fk]; f.s != se || f.rev {
				t.Fatalf("session %p: its forward key names %p", se, f.s)
			}
			if rv := ct.shard(rk).m[rk]; rv.s != se || rv.rev != (fk != rk) {
				t.Fatalf("session %p: its reverse key names %p", se, rv.s)
			}
			filed[se] = ct.shardOf(fk)
		}
	}
	sessCheckOwners(t, &ct.cap, owners, filed,
		func(se *polSession) uint8 { return sessClassOf(se.proto, se.facts) })
}

// TestPolSessionLayout: the forward counters are in the session's first
// cache line and the reverse counters in its second, and a session is the
// 128 bytes that make that true of every session in a row of them.
func TestPolSessionLayout(t *testing.T) {
	var se polSession
	fwdEnd := unsafe.Offsetof(se.fwd) + unsafe.Sizeof(se.fwd)
	if rev := unsafe.Offsetof(se.rev); fwdEnd > 64 || rev < 64 {
		t.Fatalf("forward counters end at byte %d, reverse counters start at %d, want a cache line boundary between", fwdEnd, rev)
	}
	if n := unsafe.Sizeof(se); n != 128 {
		t.Fatalf("a session is %d bytes, want 128", n)
	}
}

// TestPolCapLimitIsForTheWholeTable: the table holds exactly its limit, for
// limits that are no power of two as well, wherever the sessions hash to. A
// table of sessions too young to make way refuses the next one, counts the
// refusal, and files nothing for it.
func TestPolCapLimitIsForTheWholeTable(t *testing.T) {
	for _, limit := range []int{1, 2, 3, 5, 257, 1000} {
		r := newPolCapRig(t, limit)
		shards := map[*polShard]bool{}
		for i := 0; i < limit; i++ {
			r.mustOpen(i)
			shards[r.ct.shard(polCapTuple(i).fwd())] = true
		}
		if limit >= 257 && len(shards) < 2 {
			t.Fatalf("limit %d: all sessions in one shard, the test proves nothing about shards", limit)
		}
		for i := limit; i < limit+3; i++ {
			if got := r.open(i); got != PolOpenFull {
				t.Fatalf("limit %d: session %d: Open = %d, want full", limit, i, got)
			}
			if r.session(i) != nil {
				t.Fatalf("limit %d: the refused session %d is in the table", limit, i)
			}
		}
		r.wantStats(SessTableStats{Active: limit, Unanswered: limit, Limit: limit, HighWater: limit,
			Created: uint64(limit), Full: 3})
		polCheckTable(t, r.ct, true)
	}
}

// TestPolCapEvictsTheOldestUnanswered: in a full table of unanswered
// sessions the one admitted first makes way, then the next, in the order
// they came.
func TestPolCapEvictsTheOldestUnanswered(t *testing.T) {
	r := newPolCapRig(t, 3)
	for i := 0; i < 3; i++ {
		r.mustOpen(i)
		r.now += polCapSec / 10
	}
	r.now += polCapSec
	r.mustOpen(3)
	r.mustOpen(4)
	// Two of the three old sessions made way: the oldest two, unless a new
	// session shared its shard with a younger one that was also old enough.
	left := 0
	for i := 0; i < 3; i++ {
		if r.session(i) != nil {
			left++
		}
	}
	if left != 1 || !(r.session(3) != nil) || !(r.session(4) != nil) {
		t.Fatalf("%d of the three old sessions are left, want one, and both new ones", left)
	}
	r.wantStats(SessTableStats{Active: 3, Unanswered: 3, Limit: 3, HighWater: 3, Created: 5, Evicted: 2})
}

// TestPolCapYoungSessionsAreLeftAlone: an unanswered session is not evicted
// before it is sessGrace[sessListUnanswered] old, and is from then on.
func TestPolCapYoungSessionsAreLeftAlone(t *testing.T) {
	r := newPolCapRig(t, 1)
	r.mustOpen(0)
	r.now += sessGrace[sessListUnanswered] - 1
	if got := r.open(1); got != PolOpenFull {
		t.Fatalf("Open one nanosecond early = %d, want full", got)
	}
	r.wantAlive(2, 0)
	r.now++
	r.mustOpen(1)
	r.wantAlive(2, 1)

	// A clock reading from before the session was admitted, as another
	// worker's can be, does not make the session old.
	r.now -= 5 * polCapSec
	if got := r.open(2); got != PolOpenFull {
		t.Fatalf("Open with an earlier clock = %d, want full", got)
	}
	r.wantAlive(3, 1)
	r.wantStats(SessTableStats{Active: 1, Unanswered: 1, Limit: 1, HighWater: 1, Created: 2, Evicted: 1, Full: 2})
}

// TestPolCapAnsweredUDPStaysWhileItTalks: a table full of answered UDP flows
// that spoke within the last thirty seconds refuses a new session, and keeps
// them all. (What a full table does with every kind of session is in
// sess_rule_test.go.)
func TestPolCapAnsweredUDPStaysWhileItTalks(t *testing.T) {
	r := newPolCapRig(t, 3)
	for i := 0; i < 3; i++ {
		r.mustOpen(i)
		if !r.reply(i) {
			t.Fatalf("session %d was not there for its reply", i)
		}
	}
	r.now += 20 * polCapSec
	if got := r.open(3); got != PolOpenFull {
		t.Fatalf("Open = %d, want full", got)
	}
	r.wantAlive(4, 0, 1, 2)
	r.wantStats(SessTableStats{Active: 3, Limit: 3, HighWater: 3, Created: 3, Full: 1})
}

// TestPolCapMixedTable: with answered and unanswered sessions the oldest
// unanswered one makes way, though an answered one is older.
func TestPolCapMixedTable(t *testing.T) {
	r := newPolCapRig(t, 4)
	for i := 0; i < 4; i++ {
		r.mustOpen(i)
		r.now += polCapSec / 10
	}
	r.reply(0)
	r.reply(2)
	r.now += polCapSec
	// The two unanswered sessions make way, in the order of their age or,
	// when the new session shares a shard with the younger one, in the other.
	r.mustOpen(4)
	r.mustOpen(5)
	r.wantAlive(6, 0, 2, 4, 5)
	r.wantStats(SessTableStats{Active: 4, Unanswered: 2, Limit: 4, HighWater: 4, Created: 6, Evicted: 2})
}

// TestPolCapRetransmissionDoesNotProtect: more packets from the side that
// opened a session, a retransmitted SYN among them, leave it where it is in
// the queue: it is still the first to make way.
func TestPolCapRetransmissionDoesNotProtect(t *testing.T) {
	r := newPolCapRig(t, 2)
	syn := func(i int) PolOpenResult {
		p := polCapTuple(i)
		return r.ct.Open(protoTCP, p.src, p.dst, p.sport, p.dport, 0, 0, r.now, 60, tcpFlagSYN)
	}
	if syn(0) != PolOpenCreated {
		t.Fatal("session 0 was not created")
	}
	r.now += polCapSec / 2
	r.mustOpen(1)
	r.now += polCapSec / 2
	// Session 0's client retransmits, by the lookup and by Open.
	k := polCapTuple(0).fwd()
	k.proto = protoTCP
	if !r.ct.Seen(k, r.now, 60, tcpFlagSYN) || syn(0) != PolOpenExists {
		t.Fatal("the retransmitted SYN did not find its session")
	}
	r.mustOpen(2)
	if got, _ := polPairKey(r.ct, k); got != nil {
		t.Fatal("the session whose SYN was retransmitted was not the one evicted")
	}
	if r.session(1) == nil || r.session(2) == nil {
		t.Fatal("a younger session was evicted")
	}
	polCheckTable(t, r.ct, true)
}

// polPairKey is polPair for a key of any protocol.
func polPairKey(ct *PolConntrack, fk natSessKey) (f, r *polSession) {
	rk := natSessKey{proto: fk.proto, srcA: fk.dstA, dstA: fk.srcA, srcP: fk.dstP, dstP: fk.srcP, scope: fk.scope}
	a, b := ct.shard(fk), ct.shard(rk)
	a.mu.RLock()
	f = a.m[fk].s
	a.mu.RUnlock()
	b.mu.RLock()
	r = b.m[rk].s
	b.mu.RUnlock()
	return f, r
}

// TestPolCapEveryKindOfSessionIsEvictedWhole: an ordinary session, one with
// one address at both ends, and one with a single key each leave no key
// behind when they make way.
func TestPolCapEveryKindOfSessionIsEvictedWhole(t *testing.T) {
	tuples := []polTuple{
		polTestTuple(false),
		polTestTuple(true),
		{src: 0x0a000001, dst: 0x0a000001, sport: 500, dport: 500},
	}
	for i, p := range tuples {
		r := newPolCapRig(t, 1)
		if !p.create(r.ct, r.now) {
			t.Fatalf("kind %d: not created", i)
		}
		r.now += polCapSec
		r.mustOpen(0)
		if f, rv := polPair(r.ct, p); f != nil || rv != nil {
			t.Fatalf("kind %d: keys left behind after eviction: %p %p", i, f, rv)
		}
		keys := 0
		for s := range r.ct.shards {
			keys += len(r.ct.shards[s].m)
		}
		if keys != 2 {
			t.Fatalf("kind %d: %d keys in the table, want the new session's two", i, keys)
		}
		r.wantAlive(1, 0)
	}
}

// TestPolReplyToAReplacedSessionIsAMiss: a reply finds its session under the
// read lock, unanswered, and lets the lock go to take the write lock. In
// between the session is evicted and its tuple gets a new session. The reply
// was the old session's: it finds none, and the new session is neither
// answered nor refreshed by it.
func TestPolReplyToAReplacedSessionIsAMiss(t *testing.T) {
	r := newPolCapRig(t, 1)
	r.mustOpen(0)
	old := r.session(0)
	r.now += 2 * polCapSec
	replaced := r.now
	r.ct.betweenLocks = func() {
		r.ct.betweenLocks = nil
		r.mustOpen(1) // takes the old session's place
		r.now += 2 * polCapSec
		r.mustOpen(0) // and the tuple is opened again
		replaced = r.now
		r.now += polCapSec
	}
	if r.reply(0) {
		t.Fatal("the old session's reply found a session")
	}
	fresh := r.session(0)
	if fresh == nil || fresh == old {
		t.Fatalf("the tuple holds %p, want a new session (old %p)", fresh, old)
	}
	if fresh.facts&sessReply != 0 || fresh.list != sessListUnanswered {
		t.Fatalf("the new session: facts %#x, list %d, want unanswered", fresh.facts, fresh.list)
	}
	if got := fresh.lastSeen(); got != replaced {
		t.Fatalf("the new session was last seen at %d, want its own packet's %d", got, replaced)
	}
	polCheckTable(t, r.ct, true)
}

// TestPolCapReplacementAcrossTwoShards: the new session and the session
// that makes way for it are in different shards. The one leaves its shard's
// map and list, the other enters its own, and the published heads of both
// shards follow.
func TestPolCapReplacementAcrossTwoShards(t *testing.T) {
	r := newPolCapRig(t, 1)
	r.mustOpen(0)
	other := 1
	for r.ct.shardOf(polCapTuple(other).fwd()) == r.ct.shardOf(polCapTuple(0).fwd()) {
		other++
	}
	a, b := r.ct.shardOf(polCapTuple(0).fwd()), r.ct.shardOf(polCapTuple(other).fwd())
	r.now += polCapSec
	r.mustOpen(other)
	r.wantAlive(other+1, other)
	if n := len(r.ct.shards[a].m); n != 0 {
		t.Fatalf("the evicted session's shard still holds %d keys", n)
	}
	if got := r.ct.cap.heads[sessListUnanswered-1][a].Load(); got != sessNoHead {
		t.Fatalf("the evicted session's shard publishes head stamp %d, want none", got)
	}
	if got := r.ct.cap.heads[sessListUnanswered-1][b].Load(); got != r.now {
		t.Fatalf("the new session's shard publishes head stamp %d, want %d", got, r.now)
	}
	if o := &r.ct.shards[a].own; o.evicted[sessListUnanswered] != 1 || r.ct.shards[b].own.created != 1 {
		t.Fatalf("the eviction and the admission were not counted where they happened")
	}
}

// TestPolCapOldestIsFoundBehindAnAnsweredCrowd: one unanswered session,
// then thousands that were answered at once. The unanswered one is still
// the head of its list, so making room is one step and not a walk.
func TestPolCapOldestIsFoundBehindAnAnsweredCrowd(t *testing.T) {
	const crowd = 5000
	r := newPolCapRig(t, crowd+1)
	r.mustOpen(0)
	lone := r.session(0)
	for i := 1; i <= crowd; i++ {
		r.mustOpen(i)
		r.reply(i)
	}
	if l := &r.ct.shard(polCapTuple(0).fwd()).own.lists[sessListUnanswered]; l.head != lone || l.n != 1 || r.ct.Stats().Unanswered != 1 {
		t.Fatalf("its owner's evictable list: head %p, %d sessions, %d unanswered in the table, want the one unanswered session alone",
			l.head, l.n, r.ct.Stats().Unanswered)
	}
	if tag, idx, _ := r.ct.cap.victim(lone.links.stamp + polCapSec); tag != sessListUnanswered || idx != r.ct.shardOf(polCapTuple(0).fwd()) {
		t.Fatalf("the search names list %d of owner %d, want the unanswered session's", tag, idx)
	}
	r.now += polCapSec
	r.mustOpen(crowd + 1)
	if r.session(0) != nil {
		t.Fatal("the unanswered session is still in the table")
	}
	r.wantStats(SessTableStats{Active: crowd + 1, Unanswered: 1, Limit: crowd + 1, HighWater: crowd + 1,
		Created: crowd + 2, Evicted: 1})
	polCheckTable(t, r.ct, true)
}

// TestPolCapReclaimsAnExpiredSessionAtHand: in a table full of answered UDP
// flows, one that has been silent past its limit, and that no sweep has come
// for yet, gives its place to a new session. A full table looks for such a
// flow at most every sessRetryNs, in a few shards at a time, and carries on
// from there the next time: the silent one is reached without any admission
// walking the table, and nobody else makes way for it.
func TestPolCapReclaimsAnExpiredSessionAtHand(t *testing.T) {
	const n = 6
	r := newPolCapRig(t, n)
	for i := 0; i < n; i++ {
		r.mustOpen(i)
		r.reply(i)
	}
	r.now += 299 * polCapSec
	for i := 0; i < n; i++ {
		if i != 4 {
			r.reply(i) // session 4 goes silent
		}
	}
	r.now += 2 * polCapSec
	refused := 0
	for r.open(n) != PolOpenCreated {
		if refused++; refused > natStoreShards {
			t.Fatal("the expired session was never reclaimed")
		}
		if got := r.open(n); got != PolOpenFull {
			t.Fatalf("a second attempt inside the retry interval = %d, want full", got)
		}
		r.now += sessRetryNs
	}
	// These are UDP flows: the silent one is found by the sample, which
	// looks at up to sessDatagramShards shards that have such flows per
	// search. Six flows are in at most six shards.
	if refused > 1 {
		t.Fatalf("the silent flow was found after %d refused searches, want at most one", refused)
	}
	r.wantAlive(n+1, 0, 1, 2, 3, 5, n)
	r.wantStats(SessTableStats{Active: n, Unanswered: 1, Limit: n, HighWater: n,
		Created: n + 1, Expired: 1, Full: 2 * uint64(refused)})
}

// TestPolCapLimitChanges: raising the limit admits at once. Lowering it
// below what the table holds ends no session and evicts nobody: the table
// admits no new session until expiry has brought it back to the limit, and
// from there on a new session again takes the oldest unanswered one's place.
func TestPolCapLimitChanges(t *testing.T) {
	r := newPolCapRig(t, 2)
	r.mustOpen(0)
	r.mustOpen(1)
	if r.open(2) != PolOpenFull {
		t.Fatal("admitted over the limit")
	}
	r.ct.SetLimit(4)
	r.mustOpen(2)
	r.mustOpen(3)
	r.reply(3)

	sessLower(&r.ct.cap.sessCore, 2)
	r.now += 5 * polCapSec
	if got := r.open(4); got != PolOpenFull {
		t.Fatalf("Open in a table over its lowered limit = %d, want full", got)
	}
	r.wantAlive(5, 0, 1, 2, 3)

	// Sessions 0 and 1 go silent and expire; 2 and 3 stay.
	r.now += 290 * polCapSec
	r.forward(2)
	r.reply(3)
	r.now += 20 * polCapSec
	if n := r.ct.sweep(r.now); n != 2 {
		t.Fatalf("sweep removed %d sessions, want 2", n)
	}
	r.wantAlive(5, 2, 3)
	r.mustOpen(4) // at the limit again: session 2, unanswered, makes way
	r.wantAlive(5, 3, 4)
	r.wantStats(SessTableStats{Active: 2, Unanswered: 1, Limit: 2, HighWater: 4,
		Created: 5, Expired: 2, Evicted: 1, Full: 2})
}

// TestPolCapRefusalAllocatesNothing: a new session the table refuses costs
// no allocation, whether the table is full of answered sessions, of sessions
// too young to make way, or has no unanswered session at all; neither does a
// packet of an existing session.
func TestPolCapRefusalAllocatesNothing(t *testing.T) {
	for _, answered := range []bool{true, false} {
		r := newPolCapRig(t, 8)
		for i := 0; i < 8; i++ {
			r.mustOpen(i)
			if answered {
				r.reply(i)
			}
		}
		if n := testing.AllocsPerRun(200, func() {
			if r.open(100) != PolOpenFull {
				t.Fatal("admitted")
			}
		}); n != 0 {
			t.Fatalf("answered=%v: a refusal allocates %v times", answered, n)
		}
		if n := testing.AllocsPerRun(200, func() {
			if !r.forward(3) || !r.reply(3) || r.open(3) != PolOpenExists {
				t.Fatal("an existing session was not found in a full table")
			}
		}); n != 0 {
			t.Fatalf("answered=%v: a packet of an existing session allocates %v times", answered, n)
		}
	}
}

// TestPolCapFirstReplyRacesEviction: the reply to the oldest unanswered
// session and a new session that needs its place arrive together. Either the
// reply finds the session, which is then protected and stays, and the new
// session is refused; or the session is gone, the reply misses, and the new
// session is in.
func TestPolCapFirstReplyRacesEviction(t *testing.T) {
	for round := 0; round < 5000; round++ {
		r := newPolCapRig(t, 1)
		r.mustOpen(0)
		r.now += 2 * polCapSec
		var found bool
		var res PolOpenResult
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; found = r.reply(0) }()
		go func() { defer wg.Done(); <-start; res = r.open(1) }()
		close(start)
		wg.Wait()
		old, new := r.session(0) != nil, r.session(1) != nil
		switch {
		case found && old && !new && res == PolOpenFull:
		case !found && !old && new && res == PolOpenCreated:
		default:
			t.Fatalf("round %d: reply found %v, old session there %v, new session there %v, Open = %d",
				round, found, old, new, res)
		}
		polCheckTable(t, r.ct, true)
	}
}

// TestPolCapEvictionRacesAnOpenFromTheOtherEnd: the far end's packet of the
// oldest unanswered session reaches Open (its lookup ran early) while a new
// session needs that session's place. The table never holds more than its
// limit, and the two workers' answers agree with what is in it.
func TestPolCapEvictionRacesAnOpenFromTheOtherEnd(t *testing.T) {
	for round := 0; round < 5000; round++ {
		r := newPolCapRig(t, 1)
		r.mustOpen(0)
		r.now += 2 * polCapSec
		var far, fresh PolOpenResult
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; far = polCapTuple(0).mirror().open(r.ct, r.now) }()
		go func() { defer wg.Done(); <-start; fresh = r.open(1) }()
		close(start)
		wg.Wait()
		old, new := r.session(0), r.session(1)
		switch {
		// The far end was first: the session is answered and stays.
		case far == PolOpenExists && fresh == PolOpenFull && old != nil && new == nil &&
			old.list == sessListDatagram:
		// The new session was first and took the place; the far end's
		// packet then finds no session and no room for one.
		case far == PolOpenFull && fresh == PolOpenCreated && old == nil && new != nil:
		default:
			t.Fatalf("round %d: Open from the far end = %d, new Open = %d, old there %v, new there %v",
				round, far, fresh, old != nil, new != nil)
		}
		if n := r.ct.Active(); n != 1 {
			t.Fatalf("round %d: %d sessions, limit 1", round, n)
		}
		polCheckTable(t, r.ct, true)
	}
}

// TestPolCapChurn: workers open sessions, answer them, send more packets,
// sweep and read the statistics, all at once, in a table far smaller than
// the traffic. Whenever they are all held still the count equals the
// sessions in the maps and never exceeds the limit, both keys of a session
// name it, every session is on exactly one list, and no answered session is
// on the evictable one.
func TestPolCapChurn(t *testing.T) {
	const (
		limit   = 64
		tuples  = 5000
		workers = 8
		rounds  = 20
		perStop = 3000
	)
	ct := NewPolConntrack(40*polCapSec, 40*polCapSec)
	ct.SetLimit(limit)
	var clock atomic.Int64
	clock.Store(1000 * polCapSec)
	for round := 0; round < rounds; round++ {
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(seed int64) {
				defer wg.Done()
				rng := rand.New(rand.NewSource(seed))
				for i := 0; i < perStop; i++ {
					p := polCapTuple(rng.Intn(tuples))
					now := clock.Add(polCapSec / 200)
					switch op := rng.Intn(100); {
					case op < 45:
						if !ct.Established(p.fwd(), now, 64) {
							p.open(ct, now)
						}
					case op < 75:
						ct.Established(p.rev(), now, 64)
					case op < 85:
						p.mirror().open(ct, now)
					case op < 95:
						ct.Expire(now, 256, time.Time{})
					case op < 98:
						ct.sweep(now)
					default:
						if st := ct.Stats(); st.Active > st.Limit || st.Unanswered > st.Active {
							t.Errorf("stats %+v", st)
						}
					}
				}
			}(int64(round*workers + w))
		}
		wg.Wait()
		polCheckTable(t, ct, true)
		if n := ct.Active(); n > limit {
			t.Fatalf("round %d: %d sessions, limit %d", round, n, limit)
		}
	}
	st := ct.Stats()
	if st.EvictedUnanswered == 0 || st.EvictedDatagrams == 0 || st.Full == 0 || st.HighWater != limit {
		t.Fatalf("the churn did not reach every path: %+v", st)
	}
}
