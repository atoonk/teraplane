package dataplane

// The DNAT reverse-session store at its limit (sess_cap.go): which session
// makes way for a new one, which never does, what a backend's first packet
// changes, and what happens when two mappings want one reverse key.

import (
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

const (
	dnatCapSec  = int64(1e9)
	dnatCapVIP  = 0xc6336402
	dnatCapVIP2 = 0xc6336403
)

// dnatCapRig is a store with a clock of the test's own. Sessions are named
// by a small number: the client.
type dnatCapRig struct {
	t   *testing.T
	s   *LBDNATStore
	now int64
}

func newDNATCapRig(t *testing.T, limit int) *dnatCapRig {
	t.Helper()
	s := NewLBDNATStore()
	s.SetLimit(limit)
	return &dnatCapRig{t: t, s: s, now: 1000 * dnatCapSec}
}

// dnatCapKey is the reverse key of client i's connection: the backend's
// address and port, then the client's.
func dnatCapKey(i int) natSessKey {
	return natSessKey{proto: protoTCP, srcA: 0x0a00000b, dstA: 0x0a010000 + uint32(i)*3, srcP: 8080, dstP: uint16(2000 + i)}
}

// client sends a packet of connection i towards the backend; open is its SYN.
func (r *dnatCapRig) client(i int, flags uint8) lbDNATResult {
	return r.s.forward(dnatCapKey(i), dnatCapVIP, 80, flags, r.now)
}
func (r *dnatCapRig) open(i int) lbDNATResult { return r.client(i, tcpFlagSYN) }

func (r *dnatCapRig) mustOpen(i int) {
	r.t.Helper()
	if got := r.open(i); got != lbDNATOK {
		r.t.Fatalf("session %d: forward = %d, want ok (stats %+v)", i, got, r.s.Stats())
	}
}

// backend sends a packet of connection i back and reports whether its
// session was there to translate it.
func (r *dnatCapRig) backend(i int, flags uint8) bool {
	vip, port, ok := r.s.reverse(dnatCapKey(i), flags, r.now)
	if ok && (vip != dnatCapVIP || port != 80) {
		r.t.Fatalf("session %d restores %08x:%d, want the VIP and port 80", i, vip, port)
	}
	return ok
}
func (r *dnatCapRig) synack(i int) bool { return r.backend(i, tcpFlagSYN|tcpFlagACK) }

// reply completes connection i's handshake: the backend's SYN-ACK and the
// client's ACK, after which the connection is established. It reports
// whether the session was there for both.
func (r *dnatCapRig) reply(i int) bool {
	return r.synack(i) && r.client(i, tcpFlagACK) == lbDNATOK
}

func (r *dnatCapRig) entry(i int) *lbDNATEntry {
	e, ok := r.s.lookup(dnatCapKey(i))
	if !ok {
		return nil
	}
	return &e
}

// wantAlive requires exactly these sessions, of those the test opened, to be
// in the store.
func (r *dnatCapRig) wantAlive(opened int, alive ...int) {
	r.t.Helper()
	want := map[int]bool{}
	for _, i := range alive {
		want[i] = true
	}
	for i := 0; i < opened; i++ {
		if got := r.entry(i) != nil; got != want[i] {
			r.t.Fatalf("session %d in the store = %v, want %v (stats %+v)", i, got, want[i], r.s.Stats())
		}
	}
	if n := r.s.Active(); n != len(alive) {
		r.t.Fatalf("Active = %d, want %d", n, len(alive))
	}
	dnatCheckStore(r.t, r.s, true)
}

func (r *dnatCapRig) wantStats(want SessTableStats) {
	r.t.Helper()
	if got := sessStatsLike(r.s.Stats(), want); got != want {
		r.t.Fatalf("stats:\n got %+v\nwant %+v", got, want)
	}
}

// dnatCheckStore holds the whole store still and compares everything a shard
// keeps about its sessions with everything else it keeps about them:
//
//   - the index: every entry names a live record of this shard under the hash
//     of the record's key, a lookup of that key finds it, no segment is over
//     70% full, and the directory entries of a segment are exactly those of
//     its prefix;
//   - the records: the live ones are exactly those the index names, every
//     chunk's count is right, its free records are not live, and the bitmap
//     of chunks with room, the empty chunks and the vacant places are as
//     counted;
//   - the lists: every live record is on exactly one, well linked, the
//     evictable one in stamp order, answered sessions on the protected one
//     and no others, and the walks' marks rest on sessions of their lists;
//   - the capacity side: each shard's published head stamp is its evictable
//     head's, occupancy is the number of sessions and not above a limit that
//     was never lower, and created = sessions + expired + evicted.
//
// quiet is for symmetry with the policy table's check: here a first answer
// and the move to the protected list are one step under the shard lock.
func dnatCheckStore(t *testing.T, s *LBDNATStore, quiet bool) {
	t.Helper()
	for i := range s.shards {
		s.shards[i].mu.RLock()
		defer s.shards[i].mu.RUnlock()
	}
	total := 0
	var created, gone uint64
	for si := range s.shards {
		sh := &s.shards[si]
		tb := &sh.t
		// The index.
		indexed := map[uint32]bool{}
		seen := map[*dnatSeg]int{}
		for di, sg := range tb.dir {
			seen[sg]++
			if seen[sg] > 1 {
				continue
			}
			if sg.depth > tb.gdepth {
				t.Fatalf("shard %d: a segment of depth %d in a directory of depth %d", si, sg.depth, tb.gdepth)
			}
			if di&(1<<(tb.gdepth-sg.depth)-1) != 0 {
				t.Fatalf("shard %d: segment first met at directory entry %d, which is not the start of a depth-%d prefix", si, di, sg.depth)
			}
			n := 0
			for _, sl := range sg.slots {
				if sl.rec == 0 {
					continue
				}
				n++
				r := tb.recIf(sl.rec)
				if r == nil || r.flags&dnatLive == 0 {
					t.Fatalf("shard %d: the index names record %d, which is not a session", si, sl.rec)
				}
				h := dnatHash(s.seed, r.ka, r.kb)
				if uint32(h) != sl.hash || dnatShardOf(h) != si {
					t.Fatalf("shard %d: record %d is filed under hash %08x, its key hashes to %016x", si, sl.rec, sl.hash, h)
				}
				if int(uint64(sl.hash)>>(32-tb.gdepth))>>(tb.gdepth-sg.depth) != di>>(tb.gdepth-sg.depth) {
					t.Fatalf("shard %d: record %d is in a segment its hash does not select", si, sl.rec)
				}
				if got := tb.find(sl.hash, r.ka, r.kb); got != sl.rec {
					t.Fatalf("shard %d: a lookup of record %d's key finds %d", si, sl.rec, got)
				}
				if indexed[sl.rec] {
					t.Fatalf("shard %d: record %d is in the index twice", si, sl.rec)
				}
				indexed[sl.rec] = true
			}
			if n != sg.n || n*10 > len(sg.slots)*7 || len(sg.slots)&(len(sg.slots)-1) != 0 {
				t.Fatalf("shard %d: a segment of %d slots counts %d entries and holds %d", si, len(sg.slots), sg.n, n)
			}
		}
		for sg, n := range seen {
			if n != 1<<(tb.gdepth-sg.depth) {
				t.Fatalf("shard %d: a segment of depth %d has %d directory entries", si, sg.depth, n)
			}
		}
		if len(tb.dir) != 1<<tb.gdepth || len(indexed) != int(tb.n) {
			t.Fatalf("shard %d: directory of %d for depth %d; %d records indexed, counted %d", si, len(tb.dir), tb.gdepth, len(indexed), tb.n)
		}
		// The records.
		live, empties, nilled, freed := 0, 0, 0, 0
		for c, ch := range tb.chunks {
			m := tb.meta[c]
			room := tb.room[c/64]>>(c%64)&1 == 1
			if ch == nil {
				nilled++
				if m != (dnatChunkMeta{}) || room || int32(c) == tb.cur {
					t.Fatalf("shard %d: a place with no chunk has meta %+v, room %v", si, m, room)
				}
				continue
			}
			fresh := 0
			if int32(c) == tb.cur {
				if fresh = int(tb.fresh); fresh == 0 {
					t.Fatalf("shard %d: chunk %d is being given out and has nothing left to give", si, c)
				}
			}
			n := 0
			for o := range ch {
				i := dnatNum(c, o)
				if ch[o].flags&dnatLive != 0 {
					n++
					if !indexed[i] {
						t.Fatalf("shard %d: record %d is a session the index does not name", si, i)
					}
					if o >= dnatChunkRecs-fresh {
						t.Fatalf("shard %d: record %d is a session and was never given out", si, i)
					}
				}
			}
			free := 0
			for i := m.free; i != 0; i = tb.rec(i).next {
				if dnatChunkOf(i) != c || tb.rec(i).flags&dnatLive != 0 {
					t.Fatalf("shard %d: chunk %d's free list holds record %d", si, c, i)
				}
				if free++; free > dnatChunkRecs {
					t.Fatalf("shard %d: chunk %d's free list does not end", si, c)
				}
			}
			if free != int(m.nfree) || n+free+fresh != dnatChunkRecs || n != tb.live(c) || room != (free > 0) {
				t.Fatalf("shard %d chunk %d: %d sessions, %d free (counted %d), %d fresh, room %v", si, c, n, free, m.nfree, fresh, room)
			}
			if n == 0 {
				empties++
			}
			live += n
			freed += free
		}
		if live != int(tb.n) || freed != int(tb.nfree) || empties != tb.empties || nilled != tb.nilled || empties > dnatSpareChunks {
			t.Fatalf("shard %d: %d sessions in the chunks, %d counted; %d free records, %d counted; %d empty chunks (counted %d, at most %d kept); %d vacant places (counted %d)",
				si, live, tb.n, freed, tb.nfree, empties, tb.empties, dnatSpareChunks, nilled, tb.nilled)
		}
		// The lists.
		listed := 0
		for tag := sessListFinished; tag < sessLists; tag++ {
			n := 0
			var prev uint32
			for i := sh.head[tag]; i != 0; prev, i = i, tb.rec(i).next {
				r := tb.rec(i)
				if r.flags&dnatLive == 0 || r.prev != prev || r.list() != tag {
					t.Fatalf("shard %d list %d: record %d: flags %#x, prev %d want %d", si, tag, i, r.flags, r.prev, prev)
				}
				if want := sessClassOf(r.proto(), r.facts); want != tag {
					t.Fatalf("shard %d: a session of class %d (facts %#x) is on list %d", si, want, r.facts, tag)
				}
				if prev != 0 && tb.rec(prev).stamp > r.stamp {
					t.Fatalf("shard %d: list %d out of stamp order", si, tag)
				}
				if n++; n > live {
					t.Fatalf("shard %d list %d does not end", si, tag)
				}
			}
			if sh.tail[tag] != prev || n != int(sh.count[tag]) {
				t.Fatalf("shard %d list %d: tail %d want %d, walked %d, counted %d", si, tag, sh.tail[tag], prev, n, sh.count[tag])
			}
			listed += n
			if cur := sh.cursor[tag]; cur != 0 && (tb.recIf(cur) == nil || tb.rec(cur).flags&dnatLive == 0 || tb.rec(cur).list() != tag) {
				t.Fatalf("shard %d: the expiry walk's mark for list %d rests on record %d, which is not on it", si, tag, cur)
			}
			if tag <= sessOrdered {
				want := sessNoHead
				if h := sh.head[tag]; h != 0 {
					want = tb.rec(h).stamp
				}
				if got := s.cap.heads[tag-1][si].Load(); got != want {
					t.Fatalf("shard %d publishes head stamp %d for list %d, its head has %d", si, got, tag, want)
				}
			}
		}
		if listed != live || sh.head[sessListNone] != 0 || sh.count[sessListNone] != 0 {
			t.Fatalf("shard %d: %d sessions on the lists, %d in the chunks", si, listed, live)
		}
		for _, m := range []struct {
			name string
			at   uint32
			tag  uint8
		}{{"reclaim", sh.probe, sessListProtected}, {"UDP sample", sh.dgram, sessListDatagram}} {
			if m.at != 0 && (tb.recIf(m.at) == nil || tb.rec(m.at).flags&dnatLive == 0 || tb.rec(m.at).list() != m.tag) {
				t.Fatalf("shard %d: the %s mark rests on record %d, which is not on list %d", si, m.name, m.at, m.tag)
			}
		}
		total += live
		created += sh.n.created
		gone += sh.n.expired + sh.n.replaced
		for _, n := range sh.n.evicted {
			gone += n
		}
	}
	// Every place taken is a session's or a shard's credit, and there is
	// credit only while places are reserved in batches.
	credit := 0
	for si := range s.shards {
		credit += int(s.shards[si].credit.n)
	}
	occupied, limit := s.cap.occupancy()
	if occupied != total+credit {
		t.Fatalf("occupancy %d, sessions in the shards %d and credit %d", occupied, total, credit)
	}
	if credit != 0 && s.cap.exact() {
		t.Fatalf("%d places of credit in a table that reserves singly", credit)
	}
	if max := (lbDNATShards) * (sessBatchMax - 1); credit > max {
		t.Fatalf("%d places of credit, more than %d", credit, max)
	}
	if hw := int(s.cap.highWater.Load()); hw > total && hw > limit && !sessWasLowered(&s.cap) {
		t.Fatalf("high water %d with %d sessions and a limit of %d never lowered", hw, total, limit)
	}
	if occupied > limit && !sessWasLowered(&s.cap) {
		t.Fatalf("occupancy %d above the limit %d, which was never lower", occupied, limit)
	}
	if created != uint64(total)+gone {
		t.Fatalf("created %d != sessions %d + expired, evicted and replaced %d", created, total, gone)
	}
}

// TestDNATRecordSize: a session's record is 56 bytes, and a chunk of them
// holds no Go pointer.
func TestDNATRecordSize(t *testing.T) {
	if n := unsafe.Sizeof(dnatRec{}); n != 56 {
		t.Fatalf("a session record is %d bytes, want 56", n)
	}
}

// TestDNATCapLimitIsForTheWholeStore: the store holds exactly its limit, for
// limits that are no power of two as well, wherever the sessions hash to. A
// store of sessions too young to make way refuses the next one, counts the
// refusal, and files nothing for it.
func TestDNATCapLimitIsForTheWholeStore(t *testing.T) {
	for _, limit := range []int{1, 2, 3, 5, 257, 1000} {
		r := newDNATCapRig(t, limit)
		shards := map[*lbDNATShard]bool{}
		for i := 0; i < limit; i++ {
			r.mustOpen(i)
			shards[r.s.shard(dnatCapKey(i))] = true
		}
		if limit >= 257 && len(shards) < 2 {
			t.Fatalf("limit %d: all sessions in one shard, the test proves nothing about shards", limit)
		}
		for i := limit; i < limit+3; i++ {
			if got := r.open(i); got != lbDNATFull {
				t.Fatalf("limit %d: session %d: forward = %d, want full", limit, i, got)
			}
			if r.entry(i) != nil {
				t.Fatalf("limit %d: the refused session %d is in the store", limit, i)
			}
		}
		r.wantStats(SessTableStats{Active: limit, Unanswered: limit, Limit: limit, HighWater: limit,
			Created: uint64(limit), Full: 3})
		dnatCheckStore(t, r.s, true)
	}
}

// TestDNATCapEvictsTheOldestUnanswered: in a full store of sessions no
// backend has answered, the one admitted first makes way, then the next.
func TestDNATCapEvictsTheOldestUnanswered(t *testing.T) {
	r := newDNATCapRig(t, 3)
	for i := 0; i < 3; i++ {
		r.mustOpen(i)
		r.now += dnatCapSec / 10
	}
	r.now += dnatCapSec
	r.mustOpen(3)
	r.mustOpen(4)
	// Two of the three old sessions made way: the oldest two, unless a new
	// session shared its shard with a younger one that was also old enough.
	left := 0
	for i := 0; i < 3; i++ {
		if r.entry(i) != nil {
			left++
		}
	}
	if left != 1 || !(r.entry(3) != nil) || !(r.entry(4) != nil) {
		t.Fatalf("%d of the three old sessions are left, want one, and both new ones", left)
	}
	r.wantStats(SessTableStats{Active: 3, Unanswered: 3, Limit: 3, HighWater: 3, Created: 5, Evicted: 2})
}

// TestDNATCapYoungSessionsAreLeftAlone: an unanswered session is not evicted
// before it is sessGrace[sessListUnanswered] old, and is from then on; a clock reading
// from before it was admitted does not make it old.
func TestDNATCapYoungSessionsAreLeftAlone(t *testing.T) {
	r := newDNATCapRig(t, 1)
	r.mustOpen(0)
	r.now += sessGrace[sessListUnanswered] - 1
	if got := r.open(1); got != lbDNATFull {
		t.Fatalf("forward one nanosecond early = %d, want full", got)
	}
	r.wantAlive(2, 0)
	r.now++
	r.mustOpen(1)
	r.wantAlive(2, 1)
	r.now -= 5 * dnatCapSec
	if got := r.open(2); got != lbDNATFull {
		t.Fatalf("forward with an earlier clock = %d, want full", got)
	}
	r.wantAlive(3, 1)
	r.wantStats(SessTableStats{Active: 1, Unanswered: 1, Limit: 1, HighWater: 1, Created: 2, Evicted: 1, Full: 2})
}

// TestDNATCapAnsweredSessionsNeverMakeWay: a store full of answered sessions
// refuses a new one however old they are, keeps them all, and still serves
// their packets in both directions.
func TestDNATCapAnsweredSessionsNeverMakeWay(t *testing.T) {
	r := newDNATCapRig(t, 3)
	for i := 0; i < 3; i++ {
		r.mustOpen(i)
		if !r.reply(i) {
			t.Fatalf("session %d was not there for its reply", i)
		}
	}
	r.now += 60 * dnatCapSec
	if got := r.open(3); got != lbDNATFull {
		t.Fatalf("forward = %d, want full", got)
	}
	for i := 0; i < 3; i++ {
		if r.client(i, tcpFlagACK) != lbDNATOK || !r.backend(i, tcpFlagACK) {
			t.Fatalf("session %d does not work in the full store", i)
		}
	}
	r.wantAlive(4, 0, 1, 2)
	r.wantStats(SessTableStats{Active: 3, Limit: 3, HighWater: 3, Created: 3, Full: 1})
}

// TestDNATCapMixedStore: with answered and unanswered sessions the oldest
// unanswered one makes way, though an answered one is older.
func TestDNATCapMixedStore(t *testing.T) {
	r := newDNATCapRig(t, 4)
	for i := 0; i < 4; i++ {
		r.mustOpen(i)
		r.now += dnatCapSec / 10
	}
	r.reply(0)
	r.reply(2)
	r.now += dnatCapSec
	// The two unanswered sessions make way, in the order of their age or,
	// when the new session shares a shard with the younger one, in the other.
	r.mustOpen(4)
	r.mustOpen(5)
	r.wantAlive(6, 0, 2, 4, 5)
	r.wantStats(SessTableStats{Active: 4, Unanswered: 2, Limit: 4, HighWater: 4, Created: 6, Evicted: 2})
}

// TestDNATCapRetransmissionDoesNotProtect: a client that repeats its SYN
// keeps its session's place in the queue, not the session: it is still the
// first to make way.
func TestDNATCapRetransmissionDoesNotProtect(t *testing.T) {
	r := newDNATCapRig(t, 2)
	r.mustOpen(0)
	first := r.entry(0)
	r.now += dnatCapSec / 2
	r.mustOpen(1)
	r.now += dnatCapSec / 2
	r.mustOpen(0) // the SYN again
	if e := r.entry(0); e.inc != first.inc || e.rec != first.rec || e.stamp != first.stamp || e.list != sessListUnanswered || e.lastSeen != r.now {
		t.Fatalf("after the repeated SYN the key holds %+v, want the same session, refreshed", e)
	}
	r.mustOpen(2)
	r.wantAlive(3, 1, 2)
}

// TestDNATCapOldestIsFoundBehindAnAnsweredCrowd: one unanswered session,
// then thousands that were answered at once. The unanswered one is still the
// head of its list, so making room is one step and not a walk.
func TestDNATCapOldestIsFoundBehindAnAnsweredCrowd(t *testing.T) {
	const crowd = 5000
	r := newDNATCapRig(t, crowd+1)
	r.mustOpen(0)
	lone := r.entry(0)
	for i := 1; i <= crowd; i++ {
		r.mustOpen(i)
		r.reply(i)
	}
	if sh := r.s.shard(lone.key); sh.head[sessListUnanswered] != lone.rec || sh.count[sessListUnanswered] != 1 || r.s.Stats().Unanswered != 1 {
		t.Fatalf("its shard's evictable list: head %d, %d sessions, %d unanswered in the store, want the one unanswered session alone",
			sh.head[sessListUnanswered], sh.count[sessListUnanswered], r.s.Stats().Unanswered)
	}
	if tag, idx, _ := r.s.cap.victim(lone.stamp + dnatCapSec); tag != sessListUnanswered || idx != r.s.shardOf(lone.key) {
		t.Fatalf("the search names list %d of shard %d, want the unanswered session's", tag, idx)
	}
	r.now += dnatCapSec
	r.mustOpen(crowd + 1)
	if r.entry(0) != nil {
		t.Fatal("the unanswered session is still in the store")
	}
	r.wantStats(SessTableStats{Active: crowd + 1, Unanswered: 1, Limit: crowd + 1, HighWater: crowd + 1,
		Created: crowd + 2, Evicted: 1})
	dnatCheckStore(t, r.s, true)
}

// TestDNATCapReclaimsAnExpiredSessionAtHand: in a store full of answered
// sessions, one that has been silent past its limit, and that no sweep has
// come for yet, gives its place to a new session. A full store looks for
// such a session at most every sessRetryNs, in sessReclaimProbe shards at a
// time, and carries on from there the next time; nothing is evicted for it.
func TestDNATCapReclaimsAnExpiredSessionAtHand(t *testing.T) {
	const n = 6
	r := newDNATCapRig(t, n)
	for i := 0; i < n; i++ {
		r.mustOpen(i)
		r.reply(i)
	}
	r.now += lbDNATTCPIdleNs - dnatCapSec
	for i := 0; i < n; i++ {
		if i != 4 {
			r.reply(i) // session 4 goes silent
		}
	}
	r.now += 2 * dnatCapSec
	refused := 0
	for r.open(n) != lbDNATOK {
		if refused++; refused > lbDNATShards {
			t.Fatal("the expired session was never reclaimed")
		}
		if got := r.open(n); got != lbDNATFull {
			t.Fatalf("a second attempt inside the retry interval = %d, want full", got)
		}
		r.now += sessRetryNs
	}
	// It is found at the first attempt when it is in one of the shards the
	// search asks first, or in the new session's own.
	if refused == 0 && r.s.shardOf(dnatCapKey(4)) >= sessReclaimProbe && r.s.shardOf(dnatCapKey(4)) != r.s.shardOf(dnatCapKey(n)) {
		t.Fatal("the expired session was reclaimed without being looked for")
	}
	r.wantAlive(n+1, 0, 1, 2, 3, 5, n)
	r.wantStats(SessTableStats{Active: n, Unanswered: 1, Limit: n, HighWater: n,
		Created: n + 1, Expired: 1, Full: 2 * uint64(refused)})
}

// TestDNATCapLimitChanges: raising the limit admits at once. Lowering it
// below what the store holds ends no session and evicts nobody: the store
// admits no new session until expiry has brought it back to the limit.
func TestDNATCapLimitChanges(t *testing.T) {
	r := newDNATCapRig(t, 2)
	r.mustOpen(0)
	r.mustOpen(1)
	if r.open(2) != lbDNATFull {
		t.Fatal("admitted over the limit")
	}
	r.s.SetLimit(4)
	r.mustOpen(2)
	r.mustOpen(3)
	r.reply(3)

	sessLower(&r.s.cap, 2)
	r.now += 5 * dnatCapSec
	if got := r.open(4); got != lbDNATFull {
		t.Fatalf("forward in a store over its lowered limit = %d, want full", got)
	}
	r.wantAlive(5, 0, 1, 2, 3)

	r.now += lbDNATIdleNs - 10*dnatCapSec
	r.client(2, tcpFlagSYN)
	r.reply(3)
	r.now += 20 * dnatCapSec
	if n := r.s.sweep(r.now); n != 2 {
		t.Fatalf("sweep removed %d sessions, want 2", n)
	}
	r.wantAlive(5, 2, 3)
	r.mustOpen(4) // at the limit again: session 2, unanswered, makes way
	r.wantAlive(5, 3, 4)
	r.wantStats(SessTableStats{Active: 2, Unanswered: 1, Limit: 2, HighWater: 4,
		Created: 5, Expired: 2, Evicted: 1, Full: 2})
}

// TestDNATCapRefusalAllocatesNothing: a new session the store refuses costs
// no allocation, whether the store is full of answered sessions or of
// sessions too young to make way; neither does a packet of an existing
// session, in either direction.
func TestDNATCapRefusalAllocatesNothing(t *testing.T) {
	for _, answered := range []bool{true, false} {
		r := newDNATCapRig(t, 8)
		for i := 0; i < 8; i++ {
			r.mustOpen(i)
			if answered {
				r.reply(i)
			}
		}
		if n := testing.AllocsPerRun(200, func() {
			if r.open(100) != lbDNATFull {
				t.Fatal("admitted")
			}
		}); n != 0 {
			t.Fatalf("answered=%v: a refusal allocates %v times", answered, n)
		}
		if n := testing.AllocsPerRun(200, func() {
			if r.client(3, tcpFlagACK) != lbDNATOK || !r.backend(3, tcpFlagACK) {
				t.Fatal("an existing session was not found in a full store")
			}
		}); n != 0 {
			t.Fatalf("answered=%v: a packet of an existing session allocates %v times", answered, n)
		}
	}
}

// TestDNATCapMappingConflict: a new session whose reverse key is held by a
// live session of another VIP, or of another port on the VIP, is refused and
// counted as a conflict, not as a full store; the session that is there
// keeps restoring what it restored. Naming the backend's own port and
// leaving the port alone are one mapping. Once the other session has
// expired, swept or not, the key is free.
func TestDNATCapMappingConflict(t *testing.T) {
	r := newDNATCapRig(t, 4)
	k := dnatCapKey(0) // backend port 8080
	fwd := func(vip uint32, port uint16) lbDNATResult { return r.s.forward(k, vip, port, tcpFlagSYN, r.now) }
	if fwd(dnatCapVIP, 80) != lbDNATOK {
		t.Fatal("the first mapping was refused")
	}
	if got := fwd(dnatCapVIP2, 80); got != lbDNATConflict {
		t.Fatalf("another VIP on the same reverse key: forward = %d, want conflict", got)
	}
	if got := fwd(dnatCapVIP, 81); got != lbDNATConflict {
		t.Fatalf("another VIP port on the same reverse key: forward = %d, want conflict", got)
	}
	if got := fwd(dnatCapVIP, 0); got != lbDNATConflict {
		t.Fatalf("no port restore against a session that restores port 80: forward = %d, want conflict", got)
	}
	if vip, port, ok := r.s.reverse(k, tcpFlagSYN|tcpFlagACK, r.now); !ok || vip != dnatCapVIP || port != 80 {
		t.Fatalf("the first mapping restores %08x:%d (found %v), want the first VIP and port 80", vip, port, ok)
	}
	if n := r.s.Conflicts(); n != 3 {
		t.Fatalf("conflicts = %d, want 3", n)
	}
	r.wantStats(SessTableStats{Active: 1, Limit: 4, HighWater: 1, Created: 1})

	// The same mapping written two ways.
	k2 := dnatCapKey(1)
	if r.s.forward(k2, dnatCapVIP, 0, tcpFlagSYN, r.now) != lbDNATOK || r.s.forward(k2, dnatCapVIP, 8080, tcpFlagACK, r.now) != lbDNATOK {
		t.Fatal("port 0 and the backend's own port were taken for two mappings")
	}

	// The first session expires; before any sweep the other VIP takes the key.
	r.now += lbDNATIdleNs + dnatCapSec
	if got := fwd(dnatCapVIP2, 80); got != lbDNATOK {
		t.Fatalf("another VIP after the first session expired: forward = %d, want ok", got)
	}
	if vip, _, ok := r.s.reverse(k, tcpFlagSYN|tcpFlagACK, r.now); !ok || vip != dnatCapVIP2 {
		t.Fatalf("the key restores %08x (found %v), want the second VIP", vip, ok)
	}
	if n := r.s.Conflicts(); n != 3 {
		t.Fatalf("conflicts = %d, want 3", n)
	}
	r.wantStats(SessTableStats{Active: 2, Unanswered: 1, Limit: 4, HighWater: 2, Created: 3, Expired: 1})
	dnatCheckStore(t, r.s, true)
}

// TestDNATCapFirstReplyRacesEviction: the backend's first packet of the
// oldest unanswered session and a new session that needs its place arrive
// together. Either the backend's packet finds the session, which is then
// protected and stays, and the new session is refused; or the session is
// gone, the backend's packet finds none, and the new session is in.
func TestDNATCapFirstReplyRacesEviction(t *testing.T) {
	for round := 0; round < 5000; round++ {
		r := newDNATCapRig(t, 1)
		r.mustOpen(0)
		r.now += 2 * dnatCapSec
		var found bool
		var res lbDNATResult
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; found = r.reply(0) }()
		go func() { defer wg.Done(); <-start; res = r.open(1) }()
		close(start)
		wg.Wait()
		old, new := r.entry(0) != nil, r.entry(1) != nil
		switch {
		case found && old && !new && res == lbDNATFull:
		case !found && !old && new && res == lbDNATOK:
		default:
			t.Fatalf("round %d: backend packet found %v, old session there %v, new session there %v, forward = %d",
				round, found, old, new, res)
		}
		dnatCheckStore(t, r.s, true)
	}
}

// TestDNATCapChurn: workers open sessions, answer them, send more packets,
// sweep and read the statistics, all at once, in a store far smaller than
// the traffic. Whenever they are all held still the count equals the
// sessions in the maps and never exceeds the limit, every session is on
// exactly one list, and no answered session is on the evictable one.
func TestDNATCapChurn(t *testing.T) {
	const (
		limit   = 64
		clients = 5000
		workers = 8
		rounds  = 20
		perStop = 3000
	)
	s := NewLBDNATStore()
	s.SetLimit(limit)
	var clock atomic.Int64
	clock.Store(1000 * dnatCapSec)
	for round := 0; round < rounds; round++ {
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(seed int64) {
				defer wg.Done()
				rng := rand.New(rand.NewSource(seed))
				for i := 0; i < perStop; i++ {
					k := dnatCapKey(rng.Intn(clients))
					now := clock.Add(dnatCapSec / 50)
					switch op := rng.Intn(100); {
					case op < 40:
						s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now)
					case op < 50:
						s.forward(k, dnatCapVIP, 80, tcpFlagACK, now)
					case op < 53:
						s.forward(k, dnatCapVIP2, 80, tcpFlagSYN, now)
					case op < 85:
						s.reverse(k, tcpFlagSYN|tcpFlagACK, now)
					case op < 95:
						s.Expire(now, 256, time.Time{})
					case op < 98:
						s.sweep(now)
					default:
						if st := s.Stats(); st.Active > st.Limit || st.Unanswered > st.Active {
							t.Errorf("stats %+v", st)
						}
					}
				}
			}(int64(round*workers + w))
		}
		wg.Wait()
		dnatCheckStore(t, s, true)
		if n := s.Active(); n > limit {
			t.Fatalf("round %d: %d sessions, limit %d", round, n, limit)
		}
	}
	// Whether a session expired during the churn depends on which worker
	// ran when: one that was held up asks with an old time, and then the
	// search takes the sessions that would have expired. What is left of
	// them expires here, long after everything: the counter is exercised
	// and the store is checked once more with nothing in it.
	left := s.Active()
	s.sweep(clock.Load() + 1_000_000*dnatCapSec)
	dnatCheckStore(t, s, true)
	st := s.Stats()
	if left == 0 || st.Active != 0 || st.Expired < uint64(left) || st.Created != st.Expired+st.Evicted+st.Replaced {
		t.Fatalf("%d sessions before the last sweep: %+v", left, st)
	}
	if st.Evicted == 0 || st.Full == 0 || st.HighWater != limit || s.Conflicts() == 0 {
		t.Fatalf("the churn did not reach every path: %+v, conflicts %d", st, s.Conflicts())
	}
}

// TestDNATReplyToAReplacedSessionIsAMiss: a backend's packet finds its
// session under the read lock. Before it takes the write lock the session is
// evicted and a new connection, through another VIP and port, takes the same
// reverse key. The packet is the old connection's: it is not translated, and
// it neither answers nor refreshes the new connection's session.
func TestDNATReplyToAReplacedSessionIsAMiss(t *testing.T) {
	r := newDNATCapRig(t, 2)
	k := dnatCapKey(0)
	r.mustOpen(0) // backend K to the first VIP, port 80, unanswered
	r.now++
	r.mustOpen(1)
	r.now += 2 * dnatCapSec
	replaced := r.now
	r.s.betweenLocks = func() {
		r.s.betweenLocks = nil
		// A new connection takes the oldest session's place, which frees K.
		// (It is not in session 1's shard, where it would take that one.)
		fresh := 2
		for r.s.shardOf(dnatCapKey(fresh)) == r.s.shardOf(dnatCapKey(1)) {
			fresh++
		}
		if got := r.open(fresh); got != lbDNATOK || r.entry(0) != nil {
			t.Fatalf("the creation in between: forward = %d, old session still there %v", got, r.entry(0) != nil)
		}
		// ...and another through the second VIP, port 81, reserves K.
		if got := r.s.forward(k, dnatCapVIP2, 81, tcpFlagSYN, replaced); got != lbDNATOK {
			t.Fatalf("the new mapping on the freed key: forward = %d", got)
		}
	}
	vip, port, ok := r.s.reverse(k, tcpFlagSYN|tcpFlagACK, replaced+3*dnatCapSec)
	if ok {
		t.Fatalf("the old connection's reply was translated to %08x:%d", vip, port)
	}
	e := r.entry(0)
	if e == nil || e.vip != dnatCapVIP2 || e.vipPort != 81 {
		t.Fatalf("the key holds %+v, want the new mapping", e)
	}
	if e.facts != sessSyn || e.list != sessListUnanswered {
		t.Fatalf("the new session: facts %#x, list %d, want a SYN nobody answered", e.facts, e.list)
	}
	if e.lastSeen != replaced {
		t.Fatalf("the new session was last seen at %d, want its own packet's %d", e.lastSeen, replaced)
	}
	dnatCheckStore(t, r.s, true)
}

// TestDNATLastSeenNeverGoesBack: a packet stamped earlier than one already
// recorded, from a worker that read the clock before, does not move the
// session's idle clock back, in either direction.
func TestDNATLastSeenNeverGoesBack(t *testing.T) {
	r := newDNATCapRig(t, 2)
	r.mustOpen(0)
	r.now += 10 * dnatCapSec
	r.reply(0)
	latest := r.now
	r.now -= 4 * dnatCapSec
	if r.client(0, tcpFlagACK) != lbDNATOK || !r.backend(0, tcpFlagACK) {
		t.Fatal("the session was not found")
	}
	if got := r.entry(0).lastSeen; got != latest {
		t.Fatalf("last seen = %d after earlier-stamped packets, want %d", got, latest)
	}
}

// TestDNATCapExpiredConflictOverALoweredLimit: three sessions, then the
// limit is lowered to one, and the sessions expire before any sweep. Another
// VIP's connection wants the key of one of them. The expired session goes,
// but its place does not pass on: the store is over its limit and admits
// nothing, so the new mapping is refused and occupancy comes down by one.
func TestDNATCapExpiredConflictOverALoweredLimit(t *testing.T) {
	r := newDNATCapRig(t, 3)
	for i := 0; i < 3; i++ {
		r.mustOpen(i)
	}
	sessLower(&r.s.cap, 1)
	r.now += lbDNATIdleNs + dnatCapSec
	k := dnatCapKey(0)
	if got := r.s.forward(k, dnatCapVIP2, 80, tcpFlagSYN, r.now); got != lbDNATFull {
		t.Fatalf("a new mapping in a store over its limit: forward = %d, want full", got)
	}
	if r.entry(0) != nil {
		t.Fatal("the expired session is still filed")
	}
	r.wantStats(SessTableStats{Active: 2, Unanswered: 2, Limit: 1, HighWater: 2, Created: 3, Expired: 1, Full: 1})
	if n := r.s.Conflicts(); n != 0 {
		t.Fatalf("conflicts = %d, want 0: the other session had expired", n)
	}
	dnatCheckStore(t, r.s, true)

	// At the limit the place does pass on.
	if got := r.s.forward(dnatCapKey(1), dnatCapVIP2, 80, tcpFlagSYN, r.now); got != lbDNATFull {
		t.Fatalf("second key, still over the limit: forward = %d, want full", got)
	}
	if got := r.s.forward(dnatCapKey(2), dnatCapVIP2, 80, tcpFlagSYN, r.now); got != lbDNATOK {
		t.Fatalf("third key, at the limit: forward = %d, want ok", got)
	}
	if e := r.entry(2); e == nil || e.vip != dnatCapVIP2 {
		t.Fatalf("the third key holds %+v, want the new mapping", e)
	}
	r.wantStats(SessTableStats{Active: 1, Unanswered: 1, Limit: 1, HighWater: 2, Created: 4, Expired: 3, Full: 2})
	dnatCheckStore(t, r.s, true)
}

// TestDNATConflictingMappingIsReplaced: a client's source port is used again,
// through another VIP that has the same backend, so the new connection's
// reverse key is the old one's. Two live mappings on one key cannot both be
// restored. What the new connection's bare SYN may take the key from is a
// mapping that is not a live connection: one that has ended (at once), one
// nobody answered (after a second), a handshake that was answered and not
// completed (after five). An established or half-closed connection keeps
// its key, and so does anything against a packet that is not a bare SYN.
// A mapping that has expired gives way to any packet.
func TestDNATConflictingMappingIsReplaced(t *testing.T) {
	type old struct {
		name string
		pkts []classPkt
	}
	unanswered := old{"nobody answered", []classPkt{pktSYN}}
	halfOpen := old{"answered, not completed", []classPkt{pktSYN, pktSYNACK}}
	established := old{"established", []classPkt{pktSYN, pktSYNACK, pktACK}}
	halfClosed := old{"half-closed", []classPkt{pktSYN, pktSYNACK, pktACK, pktFIN}}
	closed := old{"closed by both", []classPkt{pktSYN, pktSYNACK, pktACK, pktFIN, pktFINr, pktACK}}
	reset := old{"reset", []classPkt{pktSYN, pktSYNACK, pktACK, pktRST}}
	refusedByBackend := old{"refused by the backend", []classPkt{pktSYN, {true, fRSTACK}}}
	const sec = dnatCapSec
	for _, c := range []struct {
		old     old
		after   int64 // since the old session's last packet
		flags   uint8 // of the packet through the other VIP
		replace bool
		expired bool // the replacement is of an expired session
	}{
		{closed, 0, fSYN, true, false},
		{closed, sec, fSYN, true, false},
		{closed, 30 * sec, fSYN | fECE | fCWR, true, false},
		{closed, 119 * sec, fSYN, true, false},
		{closed, 121 * sec, fSYN, true, true},
		{closed, sec, fACK, false, false},
		{closed, sec, fSYNACK, false, false},
		{reset, 0, fSYN, true, false},
		{reset, 5 * sec, fDATA, false, false},
		{reset, 11 * sec, fDATA, true, true},
		{refusedByBackend, 0, fSYN, true, false},
		{unanswered, sec - 1, fSYN, false, false},
		{unanswered, sec, fSYN, true, false},
		{unanswered, 5 * sec, fSYN, true, false},
		{unanswered, 5 * sec, fACK, false, false},
		{unanswered, 121 * sec, fACK, true, true},
		{halfOpen, sec, fSYN, false, false},
		{halfOpen, 5*sec - 1, fSYN, false, false},
		{halfOpen, 5 * sec, fSYN, true, false},
		{halfOpen, 5 * sec, fRST, false, false},
		{halfOpen, 61 * sec, fSYN, true, true},
		{established, 0, fSYN, false, false},
		{established, 100 * sec, fSYN, false, false},
		{established, 7000 * sec, fSYN, false, false},
		{established, 7441 * sec, fSYN, true, true},
		{halfClosed, sec, fSYN, false, false},
		{halfClosed, 100 * sec, fSYN, false, false},
		{halfClosed, 121 * sec, fSYN, true, true},
	} {
		r := newDNATCapRig(t, 8)
		r.mustOpen(1) // a bystander
		k := dnatCapKey(0)
		for _, p := range c.old.pkts {
			if p.rev {
				r.backend(0, p.flags)
			} else {
				r.client(0, p.flags)
			}
		}
		before, _ := r.s.lookup(k)
		st0, conflicts0 := r.s.Stats(), r.s.Conflicts()
		occupied0, _ := r.s.cap.occupancy()
		r.now += c.after
		got := r.s.forward(k, dnatCapVIP2, 80, c.flags, r.now)
		after, there := r.s.lookup(k)
		st, name := r.s.Stats(), fmt.Sprintf("%s, %d ms later, flags %#x", c.old.name, c.after/1e6, c.flags)
		if !c.replace {
			if got != lbDNATConflict || !there || after != before || r.s.Conflicts() != conflicts0+1 || st != st0 {
				t.Fatalf("%s: forward = %d, session %+v (was %+v), conflicts %d (was %d): want a conflict and the session as it was",
					name, got, after, before, r.s.Conflicts(), conflicts0)
			}
			if vip, _, ok := r.s.reverse(k, fACK, r.now); !ok || vip != dnatCapVIP {
				t.Fatalf("%s: the key restores %08x (found %v), want the first VIP still", name, vip, ok)
			}
			continue
		}
		want := st0
		want.Created++
		if c.expired {
			want.Expired++
		} else {
			want.Replaced++
		}
		want.Unanswered, want.HalfOpen, want.Finished = st.Unanswered, st.HalfOpen, st.Finished
		if got != lbDNATOK || !there || after.vip != dnatCapVIP2 || after.inc == before.inc || after.stamp != r.now || r.s.Conflicts() != conflicts0 || st != want {
			t.Fatalf("%s: forward = %d, session %+v (was %+v), conflicts %d (was %d), stats %+v, want %+v: want the key taken by a new session",
				name, got, after, before, r.s.Conflicts(), conflicts0, st, want)
		}
		if after.facts != sessStep(protoTCP, 0, false, c.flags) || after.list != sessClassOf(protoTCP, after.facts) {
			t.Fatalf("%s: the new session has facts %#x on list %d: something of the old one is left", name, after.facts, after.list)
		}
		if occupied, _ := r.s.cap.occupancy(); occupied != occupied0 {
			t.Fatalf("%s: %d places taken, %d before: the replacement gave its place back or took another", name, occupied, occupied0)
		}
		if vip, _, ok := r.s.reverse(k, fSYNACK, r.now); !ok || vip != dnatCapVIP2 {
			t.Fatalf("%s: the key restores %08x (found %v), want the second VIP", name, vip, ok)
		}
		dnatCheckStore(t, r.s, true)
	}
}

// TestDNATConflictUDPWaitsForExpiry: UDP has no packet that says "a new
// conversation": a mapping on a key keeps it against another VIP until it
// has expired.
func TestDNATConflictUDPWaitsForExpiry(t *testing.T) {
	for _, answered := range []bool{false, true} {
		r := newDNATCapRig(t, 8)
		k := dnatCapKey(0)
		k.proto = protoUDP
		r.s.forward(k, dnatCapVIP, 80, 0, r.now)
		if answered {
			r.s.reverse(k, 0, r.now)
		}
		for _, after := range []int64{dnatCapSec, 30 * dnatCapSec, 119 * dnatCapSec} {
			if got := r.s.forward(k, dnatCapVIP2, 80, 0, r.now+after); got != lbDNATConflict {
				t.Fatalf("answered %v: another VIP %d s later: forward = %d, want conflict", answered, after/dnatCapSec, got)
			}
		}
		if got := r.s.forward(k, dnatCapVIP2, 80, 0, r.now+121*dnatCapSec); got != lbDNATOK {
			t.Fatalf("answered %v: another VIP after the mapping expired: forward = %d, want ok", answered, got)
		}
		if st := r.s.Stats(); st.Expired != 1 || st.Replaced != 0 || st.Active != 1 || r.s.Conflicts() != 3 {
			t.Fatalf("answered %v: %+v, conflicts %d", answered, st, r.s.Conflicts())
		}
		dnatCheckStore(t, r.s, true)
	}
}

// TestRefusedTakeoverLeavesTheSessionAlone: the table holds more than its
// limit since the limit was lowered, and admits nothing. A bare SYN that
// would take the place of a session that has not expired (a connection that
// has ended, started over by its client; in the DNAT store also a mapping
// nobody answered or one that has ended, asked for through another VIP) is
// refused, and the session it would have replaced is as it was: there, on
// its list, with its idle time running, restoring what it restored. Nothing
// is counted as replaced. A session that has expired is removed, as the
// expiry walk would have removed it, and the SYN is refused all the same.
func TestRefusedTakeoverLeavesTheSessionAlone(t *testing.T) {
	for _, c := range []struct {
		name    string
		old     []classPkt
		vip     uint32 // the VIP the new SYN comes through (DNAT)
		after   int64
		expired bool
	}{
		{"ended, started over", []classPkt{pktSYN, pktSYNACK, pktACK, pktRST}, dnatCapVIP, dnatCapSec, false},
		{"ended, started over after it expired", []classPkt{pktSYN, pktSYNACK, pktACK, pktRST}, dnatCapVIP, 11 * dnatCapSec, true},
		{"ended, through another VIP", []classPkt{pktSYN, pktSYNACK, pktACK, pktRST}, dnatCapVIP2, dnatCapSec, false},
		{"unanswered, through another VIP", []classPkt{pktSYN}, dnatCapVIP2, 2 * dnatCapSec, false},
		{"unanswered and expired, through another VIP", []classPkt{pktSYN}, dnatCapVIP2, 121 * dnatCapSec, true},
		{"half-open, through another VIP", []classPkt{pktSYN, pktSYNACK}, dnatCapVIP2, 6 * dnatCapSec, false},
	} {
		// The DNAT store.
		r := newDNATCapRig(t, 8)
		for i := 1; i < 4; i++ {
			r.mustOpen(i)
			r.reply(i)
		}
		for _, p := range c.old {
			if p.rev {
				r.backend(0, p.flags)
			} else {
				r.client(0, p.flags)
			}
		}
		sessLower(&r.s.cap, 2)
		before, st0 := r.entry(0), r.s.Stats()
		r.now += c.after
		for i := 1; i < 4; i++ {
			r.client(i, fDATA) // the others stay alive
		}
		if got := r.s.forward(dnatCapKey(0), c.vip, 80, fSYN, r.now); got != lbDNATFull {
			t.Fatalf("DNAT, %s: forward = %d, want full", c.name, got)
		}
		st, after := r.s.Stats(), r.entry(0)
		want := st0
		want.Full++
		if c.expired {
			want.Active--
			want.Expired++
			want.Unanswered, want.HalfOpen, want.Finished = st.Unanswered, st.HalfOpen, st.Finished
			if after != nil || st != want {
				t.Fatalf("DNAT, %s: session there %v, stats %+v, want it removed as expired: %+v", c.name, after != nil, st, want)
			}
		} else {
			if after == nil || *after != *before || st != want {
				t.Fatalf("DNAT, %s: the session is %+v (was %+v), stats %+v, want it untouched and %+v", c.name, after, before, st, want)
			}
			if vip, _, ok := r.s.reverse(dnatCapKey(0), fACK, r.now); !ok || vip != dnatCapVIP {
				t.Fatalf("DNAT, %s: the key restores %08x (found %v), want the first VIP still", c.name, vip, ok)
			}
		}
		if occupied, _ := r.s.cap.occupancy(); occupied != st.Active {
			t.Fatalf("DNAT, %s: %d places taken by %d sessions", c.name, occupied, st.Active)
		}
		dnatCheckStore(t, r.s, true)
		if c.vip != dnatCapVIP {
			continue // the policy table has one mapping per tuple
		}
		// The policy table.
		ct := NewPolConntrack(0, 0)
		ct.SetLimit(8)
		open := func(i int, flags uint8, now int64) PolOpenResult {
			return ct.Open(protoTCP, uint32(i), 0x0a630001, 5000, 80, 0, 1, now, 60, flags)
		}
		fk := func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: uint32(i), dstA: 0x0a630001, srcP: 5000, dstP: 80}
		}
		rk := func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a630001, dstA: uint32(i), srcP: 80, dstP: 5000}
		}
		now := int64(1000 * dnatCapSec)
		for i := 0; i < 4; i++ {
			open(i, fSYN, now)
			ct.Seen(rk(i), now, 60, fSYNACK)
			ct.Seen(fk(i), now, 60, fACK)
		}
		ct.Seen(fk(0), now, 60, fRST)
		sessLower(&ct.cap.sessCore, 2)
		old, pst0 := ct.session(fk(0)), ct.Stats()
		lastSeen := old.lastSeen()
		now += c.after
		for i := 1; i < 4; i++ {
			ct.Seen(fk(i), now, 60, fDATA)
		}
		if ct.Seen(fk(0), now, 60, fSYN) {
			t.Fatalf("policy, %s: the SYN was permitted by the ended connection's session", c.name)
		}
		if got := open(0, fSYN, now); got != PolOpenFull {
			t.Fatalf("policy, %s: Open = %d, want full", c.name, got)
		}
		pst, pwant := ct.Stats(), pst0
		pwant.Full++
		if c.expired {
			pwant.Active--
			pwant.Finished--
			pwant.Expired++
			if ct.session(fk(0)) != nil || pst != pwant {
				t.Fatalf("policy, %s: session there %v, stats %+v, want it removed as expired: %+v", c.name, ct.session(fk(0)) != nil, pst, pwant)
			}
		} else if se := ct.session(fk(0)); se != old || se.list != sessListFinished || se.lastSeen() != lastSeen || pst != pwant {
			t.Fatalf("policy, %s: the tuple holds %p (was %p), stats %+v, want the old session untouched and %+v", c.name, se, old, pst, pwant)
		}
		polCheckTable(t, ct, true)
	}
}
