package dataplane

// The capacity side of a shared session table: how many sessions it may
// hold, how many it holds, and which one makes way when it is full. There are
// two such tables: the DNAT reverse-session store (lb_dnat.go) and the
// endpoint policy conntrack (pol_conntrack.go). The policy table, whose
// sessions are separate objects, uses sessCap; the DNAT store, whose sessions
// are numbered records, uses the part that knows no record, sessCore, and
// keeps its lists itself. Their maps, shards and per-packet paths are their
// own.
//
// What each store has of its own, in parallel, so that a change to one is
// most likely a change to the other: packet (a packet on a session: facts,
// class, the datagram refresh), push and unlink with the marks they repair
// (sessCap's here are the policy table's; the DNAT store has its own),
// makeWay (the owner's own shard), pressed and pressedLocked (the search
// and its recheck), reclaim, sampleDatagram, replace (DNAT) and existing
// (policy) for a tuple taken over, expireLists, drain and Stats.
//
// # The rule
//
// Each table has one configured limit shared by all workers. Existing
// connections continue to work while the table is full. A new connection
// uses a free place if available. Otherwise the router reclaims expired
// sessions it finds during a bounded search, then makes room from the oldest
// finished TCP connection closed for at least one second, the oldest
// unanswered session at least one second old, or the oldest incomplete TCP
// handshake whose first answer was at least five seconds ago, in that order.
// If none qualifies, it may reclaim an answered UDP or ICMP flow found idle
// for at least thirty seconds during a bounded search. An established or
// half-closed TCP connection is never removed to make room, and neither is
// an answered session of any other protocol (SCTP, for one): those leave
// only when they expire. Retransmissions do not renew the opening or closing
// grace period. If no eligible session is found, the new connection is
// refused and counted. Lowering a limit below occupancy preserves existing
// sessions and prevents new admissions until occupancy permits them again.
//
// "Existing connections continue to work" is true of the sessions that never
// make way and of those that are not yet due to: established and half-closed
// TCP connections, answered sessions of protocols other than TCP, UDP and
// ICMP, and answered UDP and ICMP flows that are not idle. A session nothing
// has answered is not such a connection, whatever it sends: a UDP flow that
// gets no reply stays unanswered however many packets it carries, makes way
// after a second like any unanswered session, and its next packet then needs
// a session again and can be refused under pressure.
//
// What a session is known to be, and how it gets from one class to the next,
// is in sess_class.go. A reply shows an endpoint that responds, not a
// connection that completed: a handshake that was answered and not finished
// makes way after five seconds, and only the client's acknowledgement makes
// the session one that stays. A connection that has ended does not compete
// with live ones: it makes way first.
//
// Two more things remove a session for a new one, outside this order. A new
// connection on the tuple of a connection that has ended takes its place
// (both stores), and in the DNAT store a client's SYN through another VIP
// takes the place of a mapping that is expired, ended, or still opening and
// old enough (lb_dnat.go, known). Both are counted as replacements, not as
// evictions. And a table that holds more than a lowered limit admits
// nothing, by any of these ways, until expiry has brought it back to the
// limit.
//
// # Memory
//
// A policy session is one allocation, made when it is admitted and left to
// the collector when it is removed; with its two map entries it costs about
// 320 bytes, 320 MB at the default limit of 1,048,576. A DNAT session is a
// 56-byte record in a chunk of plain memory and an eight-byte slot of a hash
// index that is between 35% and 70% full (lb_dnat_index.go): 70 to 80 bytes
// in a large table, 75 MB at the default limit, up to 100 bytes in a table
// of a few hundred sessions per shard, where the last chunk of each shard is
// mostly unused.
//
// # Room
//
// Occupancy and limit share one atomic word. A place in the table is
// reserved by a compare-and-swap that succeeds only while occupancy is below
// the limit; the reservation is the admission, and it is given back exactly
// once, when the session is removed. While the table has room to spare a
// shard reserves several places at once and admits its next sessions from
// those, under its own lock (Reserving in batches, below): a creation takes
// its own shard's lock and, most of the time, nothing shared.
//
// # Lists
//
// Every session has an owner shard: the shard of its key in the DNAT store,
// of its tuple in the policy conntrack. The owner holds one list per class
// (sess_class.go), guarded by the owner's lock like its map, and a session
// is on exactly one of them while it is in the table. A session moves to
// another list when a packet changes its class, under the owner's write
// lock, in the same step that records the change: no session is ever in one
// class by its facts and on another class's list.
//
// A session carries the time it was put at the tail of its list, its stamp.
// For the three ordered classes that is the time it entered its class: its
// creation for an unanswered one, the first packet back for an incomplete
// handshake, the RST or the second FIN for a finished connection. For an
// answered datagram flow it is the first packet back and then, while the
// flow talks, the packet that last moved it to the tail again (refresh,
// every sessDatagramRefreshNs). A protected session's is its handshake's
// end and is not used. A list is appended to, with the stamp moved up to
// the tail's if another worker's clock was ahead, so each list is in stamp
// order and its head is its oldest.
//
// The links are in the session record. A policy record is never reused for
// another session: a pointer to one names that session for good, and its
// list tag says whether it is still in the table. A DNAT record is reused,
// and is named by its number and an incarnation (lb_dnat_index.go).
//
// # Pressure
//
// When no place can be reserved, and none is held back as some shard's
// credit, the table is full, and somebody has to make way. Finding who is
// serialised by one mutex, pressure, taken before any shard lock and only by
// a creation that found the table full. With it held:
//
// First a few shards are asked, one session each, for a session of the
// protected list that has expired and that the expiry walk has not reached
// yet (reclaim). One found is removed like any expired session.
//
// Then the three ordered classes, in order. Each owner publishes the stamp
// of the head of each of the three lists; the oldest of a class is the
// smallest of 256 atomic reads. The first class whose oldest has been in it
// for its grace period (sessGrace) gives the victim. Stamps never decrease
// within an owner. Across owners they are the clock readings of different
// workers, so the order is exact when nothing is moving and approximate
// otherwise; the grace period is exact always, and so is the rule that an
// established connection stays.
//
// The creation then locks its own shard together with the victim's, in
// ascending order, and under those locks looks at everything again: its own
// key (another worker may have filed it), the room (some may have appeared),
// the victim (the head of that list may be another session by now, or the
// list empty: a handshake can complete in between). The victim's removal and
// the new session's insertion happen under the same locks, and the victim's
// place passes to the new session without going back into the count: no
// third creation can take it in between, and occupancy does not dip.
//
// If no class has a victim, answered datagram flows (UDP, ICMP, and in the
// policy table records of TCP fragments seen one way that keep coming) are
// looked at: four in
// each of the next shards that have any, up to sixteen shards and so
// sixty-four flows, at any limit: the head of the shard's list and the three
// after where the last look at that shard stopped. The first one found silent
// for thirty seconds makes way, and the look ends there: where silent flows
// are common, in the first shard or two. This bounds what a search costs and
// what it may remove (a flow silent for thirty seconds).
//
// A shard's list of these flows is in the order of the flows' last packets
// to within five seconds, not exactly: a list move per packet would be a
// write under the shard's lock per packet. A flow that talks is moved to
// the tail by the first packet that finds it placed sessDatagramRefreshNs
// ago or longer (refresh), so the flows that stopped talking are at the
// front, however many long-lived flows were answered before them, and the
// head is silent longest to within those five seconds. The flow that makes
// way is the first silent one the look comes to, which need not be the one
// silent longest in the table. A search that took a flow from a shard whose
// next head is silent too starts at that shard again (dgramAgain).
//
// Sixteen shards, because a small table has a few flows per shard or none,
// and a few shards of it are a handful of flows; and flows of one packet
// each way are never moved on their lists, so in a table of any size the
// silent ones can be few and far between. Sixteen makes it likely that a
// search finds one, not certain: a look that finds none ends in a refusal,
// though a silent flow may exist in a shard it did not come to, and the
// next one carries on from there. A table that must
// not refuse is sized with room for that: at least one and a half times the
// answered flows it expects in thirty seconds, besides the rest.
//
// A search that finds nobody leaves a note of when to look again (retryAt):
// when the oldest of an ordered class reaches its grace period, or after
// sessRetryNs, whichever is first. Until then a new session is refused
// without the pressure mutex, on its own shard's lock alone: a flood against
// a full table costs each packet one shard lock, as a packet of an
// established session does.
//
// The note is a bound on how often a full table searches, not a promise
// that nobody is eligible before it. Both times are readings of the session
// clock (sess_clock.go) carried by packets, and a worker that was held up
// files its session with the older reading of its frame: such a session,
// admitted to a shard that was empty when the scan passed, can reach its
// grace period inside the interval. It then waits for the next search, at
// most sessRetryNs of that clock later.
//
// # Locks, in order
//
// A store's expiry mutex (expMu), then pressure, then shard locks in
// ascending index. A packet of an existing session takes its shard lock
// only. So does a creation while there is room, a removal by the expiry
// walk, and a move between lists. Nothing takes pressure while it holds a
// shard lock, and nothing takes expMu while it holds either.
//
// # Expiry
//
// Sessions that have been silent past their idle limit are removed by a walk
// the runner drives on a timer (Expire on each store), not by the packet path:
// a table ages whether or not its node sees packets. The walk goes round the
// shards; at each it looks at some sessions of each list (between
// sessExpireBase and sessExpireVisit: more of a list that had expired sessions
// the last time, sessQuota) from where it stopped there last time, under the
// shard's lock, and removes those that are silent at the time it is given. How
// many sessions it looks at per call is the caller's budget, and a call goes
// round the shards, and round again while the budget lasts, but once it has
// come to the end of a list it leaves that list alone for the rest of the
// call: no session is looked at twice in a call (but for a datagram flow that
// a packet moved to the tail meanwhile, which the same pass can come to
// again), a call on a table of few sessions takes each shard's lock once, and
// a whole pass over a large table is spread over many calls. The datagram
// list, whose talking flows move to the tail ahead of the walk, ends for the
// walk when it has looked at as many flows as the list held when it started
// there (dgramPass): it then begins at the head again and comes to a flow that
// fell silent behind it.

import (
	"math"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

// sessShards is the number of shards, and so of list owners, in a table. The
// capacity side's arrays are of this size; each store has its own name for
// its shard count, and the two lines below do not compile unless that is
// the same number.
const sessShards = 256

const (
	_ = uint(natStoreShards - sessShards)
	_ = uint(sessShards - natStoreShards)
	_ = uint(lbDNATShards - sessShards)
	_ = uint(sessShards - lbDNATShards)
)

const (
	// sessDefaultLimit is how many sessions a table holds unless told
	// otherwise.
	sessDefaultLimit = flowDefaultMax

	// sessMaxLimit is the largest limit the shared word can hold. The
	// configuration stops far below it (config.SessionLimitMax, 67,108,864:
	// a bound on memory, not on this word); the runner's tests hold the two
	// and the two defaults together.
	sessMaxLimit = math.MaxInt32

	// sessRetryNs is the longest a full table goes without looking for a
	// victim again while new sessions keep arriving. When the oldest of an
	// ordered class comes of age is known to the nanosecond and needs no
	// such bound; this is for what the scan cannot see coming: a session
	// that expires, or a datagram flow that falls silent long enough.
	sessRetryNs = int64(10e6)

	// sessReclaimProbe is how many owners a search for a victim first asks
	// for an expired session of their protected list, one session each. The
	// search moves on through the owners from one attempt to the next.
	sessReclaimProbe = 2

	// sessDatagramShards and sessDatagramEach are the sample of answered
	// datagram flows a search looks at when no ordered class has a victim:
	// at most so many successive owners that have such flows, so many flows
	// of each. It stops at the first flow it can take. The same sixteen at
	// every limit: a bound that changed with the limit would be a step in
	// what a table refuses between one limit and the next.
	sessDatagramShards = 16
	sessDatagramEach   = 4

	// sessExpireBase and sessExpireVisit are the fewest and the most
	// sessions of one list the expiry walk looks at per visit to a shard,
	// under one hold of the shard's lock (sessQuota).
	sessExpireBase  = 16
	sessExpireVisit = 128

	// sessNoHead is the stamp an owner publishes for a list that is empty.
	sessNoHead = int64(math.MaxInt64)
)

// sessLinks is the part of a record the lists need.
type sessLinks[R any] struct {
	prev, next *R
	// stamp is when the session was last put at the tail of its list: the
	// time it entered its class, or for a datagram flow that talks, its last
	// refresh. It decides age under pressure for the three ordered classes
	// only; a datagram flow's eligibility is its lastSeen.
	stamp int64
}

type sessList[R any] struct {
	head, tail *R
	n          int
}

// sessCounts is the counters of one shard that both stores keep the same
// way. Guarded by the shard's lock.
type sessCounts struct {
	created, expired uint64
	// evicted[tag] counts the sessions of that list removed to admit
	// another.
	evicted [sessLists]uint64
	// replaced counts the sessions removed because a new connection took
	// their tuple.
	replaced uint64
}

// sessOwner is one shard's share of the capacity side: its lists and its
// counters. Everything in it is guarded by the shard's lock, except full.
type sessOwner[R any] struct {
	lists [sessLists]sessList[R] // by tag; sessListNone is unused
	// probe is the protected session a search for a victim checks for
	// expiry next; nil starts at the head.
	probe *R
	// dgram is the datagram flow a search's look at this owner goes on
	// from, after the head, which it always looks at first: nil, or the head
	// itself, goes on from the flow after the head.
	dgram *R
	// cursor[tag] is the session of that list the expiry walk looks at
	// next; nil starts at the head. quota is how many of each it looks at.
	cursor [sessLists]*R
	quota  sessQuota
	// dgramPass is how many flows of the datagram list the expiry walk
	// still looks at before it starts over at the head: the length of the
	// list when the pass began, less what it has looked at. Flows that talk
	// move to the tail, ahead of the walk, and a walk that only stopped at
	// the end of the list would follow them and not come back to a flow
	// that fell silent behind it.
	dgramPass int
	// from is the list, counted from the first, that the next visit of the
	// expiry walk starts at: where a deadline cut the last one.
	from uint8

	sessCounts
	// credit is places reserved ahead for this owner's next sessions.
	credit sessCredit
	// full counts the packets of new sessions refused here. A refusal that
	// went through the pressure path holds no shard lock when it is counted.
	full atomic.Uint64
}

// sessOps is how the capacity side reaches into a record.
type sessOps[R any] interface {
	links(*R) *sessLinks[R]
	listTag(*R) *uint8
}

// SessTableStats describes one session table: what it holds now and what it
// has done since it was made. Sessions, not keys.
type SessTableStats struct {
	Active int // sessions in the table
	// Of those, by class (sess_class.go). The rest are established TCP
	// connections and answered sessions of other protocols.
	Unanswered int // nothing has come back
	HalfOpen   int // TCP, answered, handshake not complete
	Finished   int // TCP, ended by a RST or a FIN from each side
	// AnsweredDatagrams is the UDP flows and ICMP exchanges with a packet
	// in return (the datagram class, sess_class.go) and, in the policy
	// table, TCP fragment records seen one way whose fragments keep coming.
	AnsweredDatagrams int
	Limit             int // sessions the table may hold
	// HighWater is the most sessions a look at the table has found: every
	// reading of these statistics and of Active (the expiry timer reads that
	// ten times a second), and the limit once the table has been found
	// full. A peak between two looks is not in it.
	HighWater int
	Created   uint64 // sessions admitted
	Expired   uint64 // removed after their idle limit
	Evicted   uint64 // removed to admit another: the sum of the four below
	// Evictions by the class the session was in.
	EvictedFinished, EvictedUnanswered, EvictedHalfOpen, EvictedDatagrams uint64
	// Replaced counts sessions removed because a new connection took their
	// tuple: a SYN on a connection that had ended, or, in the DNAT store,
	// through another VIP.
	Replaced uint64
	// Full counts the packets of new sessions refused for want of room. A
	// client that retransmits its SYN into a full table is counted for
	// each one.
	Full uint64
}

// add adds one shard's counters and list lengths to st.
func (st *SessTableStats) add(c *sessCounts, n *[sessLists]int, full uint64) {
	for tag := sessListFinished; tag < sessLists; tag++ {
		st.Active += n[tag]
	}
	st.Unanswered += n[sessListUnanswered]
	st.HalfOpen += n[sessListHalfOpen]
	st.Finished += n[sessListFinished]
	st.AnsweredDatagrams += n[sessListDatagram]
	st.Created += c.created
	st.Expired += c.expired
	st.EvictedFinished += c.evicted[sessListFinished]
	st.EvictedUnanswered += c.evicted[sessListUnanswered]
	st.EvictedHalfOpen += c.evicted[sessListHalfOpen]
	st.EvictedDatagrams += c.evicted[sessListDatagram]
	st.Replaced += c.replaced
	st.Full += full
}

// count records how one session left a shard: how is sessExpired,
// sessEvicted or sessReplaced, tag the list it was on.
func (c *sessCounts) count(how, tag uint8) {
	switch how {
	case sessEvicted:
		c.evicted[tag]++
	case sessReplaced:
		c.replaced++
	default:
		c.expired++
	}
}

// sessCap is the capacity side of a table whose records are of type R and
// carry the list links themselves (the policy conntrack). What does not
// depend on the record is in sessCore, which the DNAT store, whose records
// are numbered and not pointed to, uses on its own.
type sessCap[R any] struct {
	sessCore
	ops sessOps[R]
}

// sessCore is the part of the capacity side that knows no record: the count
// and the limit, the published head stamps and the search over them, and the
// note a failed search leaves.
type sessCore struct {
	// word is, from the top: occupancy in 32 bits, the exact bit, and the
	// limit in 31. One word, so that a reservation, a change of the limit
	// and the switch between the two ways of reserving cannot pass each
	// other: each is a compare-and-swap on all of it.
	//
	// Occupancy counts places that are taken: by a session, or by a shard
	// that holds them ready (sessCredit). It is never above the limit unless
	// the limit was lowered under it.
	word atomic.Uint64
	_    [56]byte

	highWater atomic.Int64
	// retryAt is when a full table next looks for a victim: before that, by
	// the clock of the packet that asks, it refuses without looking. Zero
	// whenever places are reserved in batches.
	retryAt atomic.Int64
	_       [48]byte

	// pressure serialises the search for a victim, the recall of credits and
	// a change of the limit. Under it:
	pressure sync.Mutex
	scans    uint64 // searches made; read by tests only
	recalls  uint64 // times credit was called back; read by tests only
	rot      int    // the owner the next search probes for an expired session
	dgramRot int    // the owner the next sample of datagram flows starts at
	// drain gives back every shard's unspent credit, a shard lock at a time.
	// Set once by the store.
	drain func()

	// heads[tag-1][i] is the stamp of the head of owner i's list tag, for
	// the three ordered lists, or sessNoHead. Written under owner i's lock,
	// read by the search.
	heads [sessOrdered][sessShards]atomic.Int64

	// dgramShards has a bit for every owner whose list of answered datagram
	// flows is not empty, set and cleared under the owner's lock when the list
	// gets its first flow and loses its last. The sample reads it, so that it
	// looks at shards that have a flow to look at.
	dgramShards [sessShards / 64]atomic.Uint64

	// settled says that places are reserved singly and every shard's credit
	// has come back: a failed reservation then means the table holds its
	// limit in sessions (In the owner's own shard, below).
	settled atomic.Bool
	// floor[tag-1] is a stamp no head of list tag is below, in any owner;
	// sessNoHead when the class was empty at the last search. filled counts
	// the times an owner's empty list of the class got a head.
	floor  [sessOrdered]atomic.Int64
	filled [sessOrdered]atomic.Uint64
}

// # In the owner's own shard
//
// Under sustained pressure every new session needs a victim, and a search
// that takes the pressure mutex and reads 256 stamps per class for each of
// them makes every worker wait for every other. Most of the time the search
// is not needed: the new session's own shard holds a session that may make
// way, and the shard's lock is already held.
//
// So a creation that finds the table full first looks in its own shard
// (sessLocal says when it may): at one session of its protected list, for
// expiry, and then at the heads of its three ordered lists, in the rule's
// order. A head that has been in its class for its grace period makes way,
// and the new session takes its place under the one lock, with no place
// given back in between.
//
// What this gives up is the order across shards within a class: the victim
// is the oldest of its class in this shard, and another shard may hold an
// older one. Both have been in the class longer than its grace period. The
// order was never exact under concurrency (Pressure, above).
//
// What it does not give up is the order of the classes. A head of a later
// class is taken only when no session of an earlier class can be eligible
// in any shard, which is known without a search from floor: the search
// records, per class, the oldest stamp it found, and a head that appears in
// an empty list lowers it. A stamp at or above floor that is younger than
// the grace period says nobody of that class is old enough anywhere. When
// floor cannot say so, the creation goes to the search, which also renews
// floor. (floor is what a search saw before it removed anybody, so the
// creation after a search that removed a class's oldest searches once more.)
//
// floor is raised only by a search that no list of the class got a first
// head during (filled), and is put back if one did just after: a head the
// search did not see is never above floor for longer than that instant, and
// such a head is new to its class, a grace period away from mattering.
//
// The grace periods are as strict here as in the search, an established or
// half-closed connection is on none of the three lists, and the limit is
// exact: the victim's place is the new session's.

// sessLocal reports whether a creation whose reservation has just failed may
// look for its victim in its own shard: the table is full of sessions, not
// of credit, and not over a lowered limit.
func (c *sessCore) sessLocal() bool {
	return c.settled.Load() && !c.overLimit()
}

// nobodyBefore reports whether no session of the classes that make way
// before tag can be eligible at now, in any shard.
func (c *sessCore) nobodyBefore(tag uint8, now int64) bool {
	for t := sessListFinished; t < tag; t++ {
		if f := c.floor[t-1].Load(); f != sessNoHead && now-f >= sessGrace[t] {
			return false
		}
	}
	return true
}

// # Reserving in batches
//
// One word that every new session of every worker has to change is a cache
// line that every worker has to own in turn. So while the table has room to
// spare, a shard does not reserve one place: it reserves sessBatch places at
// once, keeps what it does not need as credit, under its own lock, and
// spends that on its next sessions without touching the word.
//
// Credit is reserved capacity: it is counted in occupancy, so the table as a
// whole never admits more than the limit. What it costs is that the last
// places can be credit lying in shards that do not need it, at most 31 per
// shard. That must never be taken for a full table. A shard with no credit
// that finds nothing left to reserve has found possible pressure, not
// pressure. It goes to the pressure path, which first recalls: under the
// pressure mutex the exact bit is set in the word, so that from that instant
// every reservation is for one place and leaves no credit, and then every
// shard's credit is given back, a shard lock at a time. Only then is the
// creation tried again, and only if there is still no room is the table full
// and a victim looked for.
//
// So, with pressure held and the exact bit set, no shard holds credit, and
// occupancy is the number of sessions (and of creations that have their
// place and are about to file). The note a failed search leaves (retryAt)
// is written and believed in that state only, and so is the refusal of a
// table over a lowered limit: while credit is still coming back, a creation
// that finds no room waits for the pressure mutex and is not refused.
//
// Exact reserving ends when the table has room for four batches for every
// shard again (the expiry walk looks, sessCore.resume). A table too small
// for batches of two never leaves it.
//
// A change of the limit recalls first, under the old limit, and then sets
// the new one: at that compare-and-swap, which is the instant the limit
// changes, there is no credit, so none granted under the old limit is ever
// spent under the new one.

const (
	sessExactBit  = uint64(1) << 31
	sessLimitMask = sessExactBit - 1

	// sessBatchMax is the most places a shard reserves at once.
	sessBatchMax = 32
	// sessBatchRounds is how many batches per shard must be free for a table
	// to reserve in batches (again).
	sessBatchRounds = 4
)

// sessCredit is the places a shard holds ready, guarded by the shard's lock.
type sessCredit struct{ n int32 }

func (c *sessCap[R]) init(ops sessOps[R]) {
	c.ops = ops
	c.sessCore.init()
}

func (c *sessCore) init() {
	c.word.Store(sessWord(0, sessDefaultLimit, !sessRoomy(0, sessDefaultLimit)))
	for t := range c.heads {
		for i := range c.heads[t] {
			c.heads[t][i].Store(sessNoHead)
		}
		c.floor[t].Store(sessNoHead)
	}
	// A table too small for batches never has credit.
	c.settled.Store(c.exact())
}

// sessPlaces is n places as they count in the word: occupancy is its top 32
// bits.
func sessPlaces(n uint64) uint64 { return n << 32 }

func sessWord(occupied, limit uint64, exact bool) uint64 {
	w := sessPlaces(occupied) | limit
	if exact {
		w |= sessExactBit
	}
	return w
}

// sessBatch is how many places a shard reserves at once in a table of this
// limit: about a 4096th of it, so that all the credit there can be is a
// small part of the table.
func sessBatch(limit uint64) uint64 {
	b := limit / 4096
	if b < 1 {
		b = 1
	}
	if b > sessBatchMax {
		b = sessBatchMax
	}
	return b
}

// sessRoomy reports whether a table has room enough to reserve in batches.
func sessRoomy(occupied, limit uint64) bool {
	b := sessBatch(limit)
	return b > 1 && occupied < limit && limit-occupied >= sessBatchRounds*sessShards*b
}

// occupancy returns how many places are taken, and the limit.
func (c *sessCore) occupancy() (occupied, limit int) {
	w := c.word.Load()
	return int(w >> 32), int(w & sessLimitMask)
}

// exact reports whether places are being reserved one at a time.
func (c *sessCore) exact() bool { return c.word.Load()&sessExactBit != 0 }

// setLimit changes how many sessions the table may hold. Lowering it below
// what the table holds removes nothing: the table admits nothing, and evicts
// nothing, until expiry has brought it back to the limit.
func (c *sessCore) setLimit(n int) {
	if n < 1 {
		n = 1
	}
	if n > sessMaxLimit {
		n = sessMaxLimit
	}
	c.pressure.Lock()
	defer c.pressure.Unlock()
	c.recall()
	// What was known about the table being full was known of the old limit.
	// Nobody writes it meanwhile: that takes pressure.
	c.retryAt.Store(0)
	for {
		w := c.word.Load()
		if c.word.CompareAndSwap(w, sessWord(w>>32, uint64(n), true)) {
			break
		}
	}
	c.resumeLocked()
}

// recall ends reserving in batches, if it is going on, and brings every
// shard's credit back: see above. Caller holds pressure and no shard lock.
func (c *sessCore) recall() {
	for {
		w := c.word.Load()
		if w&sessExactBit != 0 {
			return
		}
		if c.word.CompareAndSwap(w, w|sessExactBit) {
			break
		}
	}
	c.recalls++
	if c.drain != nil {
		c.drain()
	}
	c.settled.Store(true)
}

// resume lets shards reserve in batches again when the table has the room.
// The expiry walk calls it.
func (c *sessCore) resume() {
	w := c.word.Load()
	if w&sessExactBit == 0 || !sessRoomy(w>>32, w&sessLimitMask) {
		return
	}
	c.pressure.Lock()
	c.resumeLocked()
	c.pressure.Unlock()
}

func (c *sessCore) resumeLocked() {
	for {
		w := c.word.Load()
		if w&sessExactBit == 0 || !sessRoomy(w>>32, w&sessLimitMask) {
			return
		}
		c.retryAt.Store(0)
		c.settled.Store(false)
		if c.word.CompareAndSwap(w, w&^sessExactBit) {
			return
		}
		c.settled.Store(true)
	}
}

// take gives a shard a place for a new session, from its credit or from the
// table, and reports whether there was one. Caller holds the shard's lock,
// which guards cr. A true answer is the admission: the caller files the
// session, and release gives the place back when the session is removed.
func (c *sessCore) take(cr *sessCredit) bool {
	if cr.n > 0 {
		cr.n--
		return true
	}
	for {
		w := c.word.Load()
		occupied, limit := w>>32, w&sessLimitMask
		if occupied >= limit {
			return false
		}
		n := uint64(1)
		if w&sessExactBit == 0 {
			if n = sessBatch(limit); n > limit-occupied {
				n = limit - occupied
			}
		}
		if c.word.CompareAndSwap(w, w+sessPlaces(n)) {
			cr.n = int32(n - 1)
			return true
		}
	}
}

// giveBack returns a shard's unspent credit to the table. Caller holds the
// shard's lock.
func (c *sessCore) giveBack(cr *sessCredit) {
	if cr.n > 0 {
		c.word.Add(-sessPlaces(uint64(cr.n))) // minus, in arithmetic that wraps: occupancy goes down by cr.n
		cr.n = 0
	}
}

// sawActive records how many sessions the table was seen to hold. The high
// water mark is the most ever seen so: by a reading of the statistics, by
// the expiry walk, and whenever the table is found full. It is a sample, not
// a counter: a peak between two looks is not in it, and places held as
// credit never are.
func (c *sessCore) sawActive(n int) {
	for {
		hw := c.highWater.Load()
		if int64(n) <= hw || c.highWater.CompareAndSwap(hw, int64(n)) {
			return
		}
	}
}

// sessQuota is how many sessions of one list of one shard the expiry walk
// looks at per visit, kept per list (zero is sessExpireBase).
//
// A visit does not look at as many sessions of every list. A list in which
// the last visit found sessions to remove is given twice as many the next
// time, up to sessExpireVisit; one in which it found none, half, down to
// sessExpireBase. So what a call may look at goes where the expired sessions
// are: a list of connections that have ended is walked eight times as fast
// as a list of a flood's sessions beside it, which leave by making way and
// not by expiring. No list gets nothing: each is looked at on every visit.
type sessQuota [sessLists]uint8

// of returns how many sessions of list tag this visit looks at: max if the
// caller names a number, the list's own quota otherwise.
func (q *sessQuota) of(tag uint8, max int) int {
	if max != 0 {
		return max
	}
	return q.own(tag)
}

// own is the list's quota, with zero read as the base.
func (q *sessQuota) own(tag uint8) int {
	if q[tag] == 0 {
		return sessExpireBase
	}
	return int(q[tag])
}

// after takes what a visit to list tag found: removed sessions or none.
func (q *sessQuota) after(tag uint8, removed int) {
	n := q.own(tag)
	if removed > 0 {
		n = min(2*n, sessExpireVisit)
	} else {
		n = max(n/2, sessExpireBase)
	}
	q[tag] = uint8(n)
}

// sessLate reports whether a deadline is given and has passed.
func sessLate(deadline time.Time) bool {
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

// sessExpireWalk is one call of a store's expiry walk (Expiry, above). visit
// is one visit to shard idx: some sessions of each list whose bit (1<<tag)
// is not set in skip (sessQuota), from where the walk stopped there; it
// returns how many it looked at, how many it removed, and the bits of the
// lists whose end it reached. A visit stops between two lists when the
// deadline has passed, and so does the walk between two visits. next is the
// shard the walk visits next, kept between calls.
func sessExpireWalk(next *int, records int, deadline time.Time, visit func(idx int, skip uint8) (visited, removed int, ended uint8)) (visited, removed int) {
	const all = 1<<sessLists - 2 // a bit for every list: none has no bit
	var done [sessShards]uint8
	left := sessShards // shards with a list not yet walked to its end
	for left > 0 && visited < records {
		idx := *next
		*next = (idx + 1) % sessShards
		if done[idx] == all {
			continue
		}
		v, r, ended := visit(idx, done[idx])
		visited, removed = visited+v, removed+r
		if done[idx] |= ended; done[idx] == all {
			left--
		}
		if sessLate(deadline) {
			break
		}
	}
	return visited, removed
}

// counted makes a count of sessions that was added up shard by shard fit to
// report, and notes it for the high water mark. The shards were not held
// together: a session that made way in one already counted for a session in
// one not yet counted is in the sum twice. No session is without a place,
// so the sum is cut to the places taken.
func (c *sessCore) counted(n int) int {
	if occupied, _ := c.occupancy(); n > occupied {
		n = occupied
	}
	c.sawActive(n)
	return n
}

// release gives one place back.
func (c *sessCore) release() { c.word.Add(-sessPlaces(1)) }

// overLimit reports whether the table holds more than its limit, which it
// can only after the limit was lowered.
func (c *sessCore) overLimit() bool {
	occupied, limit := c.occupancy()
	return occupied > limit
}

// refuses reports whether a new session that found no room is refused
// without a search for a victim: places are reserved singly, so that no
// room means no room, and the table is over a lowered limit, or the last
// search found nobody and it is not yet time to look again.
func (c *sessCore) refuses(now int64) bool {
	w := c.word.Load()
	return w&sessExactBit != 0 && (c.noted(now) || w>>32 > w&sessLimitMask)
}

// noted reports whether the note of the last failed search still says "do
// not look" at now. The note is a time at most sessRetryNs after the search
// that left it, so it is believed only for the sessRetryNs before it. The
// session clock does not go back, but a now can be far earlier than the
// note: a worker's whose vector was held up while another left the note,
// or a clock a test moves. Such a now does not make a full table refuse
// without looking for as long as the difference.
func (c *sessCore) noted(now int64) bool {
	at := c.retryAt.Load()
	return now < at && at-now <= sessRetryNs
}

// shut reports whether the table is full and its last search found nobody who
// can make way at now: what refuses says, for a caller that has not tried to
// reserve. It reads two words and takes no lock. The answer can be a moment
// old: a place that has just come free is found by the next packet.
func (c *sessCore) shut(now int64) bool {
	w := c.word.Load()
	occupied, limit := w>>32, w&sessLimitMask
	return w&sessExactBit != 0 && (occupied > limit || (occupied == limit && c.noted(now)))
}

// publish makes the stamp of the head of owner idx's list tag known to the
// search, for the ordered lists. first says the list was empty until now.
// Caller holds the owner's lock.
func (c *sessCore) publish(idx int, tag uint8, stamp int64, first bool) {
	if tag > sessOrdered {
		return
	}
	c.heads[tag-1][idx].Store(stamp)
	if first {
		// The only head that can be below floor is one in a list that had
		// none: a list's next head is never older than the one before it.
		c.filled[tag-1].Add(1)
		c.lower(tag, stamp)
	}
}

// dgramList notes that owner idx's list of answered datagram flows has become
// non-empty (has) or empty. Caller holds the owner's lock.
func (c *sessCore) dgramList(idx int, has bool) {
	w, bit := &c.dgramShards[idx/64], uint64(1)<<(idx%64)
	if has {
		w.Or(bit)
	} else {
		w.And(^bit)
	}
}

// dgramNextShard returns the next owner the sample of datagram flows looks
// at: the first from c.dgramRot on, round the table once, that has such a
// flow, and moves c.dgramRot past it; -1 when no owner has one. Caller holds
// pressure.
func (c *sessCore) dgramNextShard() int {
	for n := 0; n <= len(c.dgramShards); n++ {
		w := (c.dgramRot / 64) % len(c.dgramShards)
		have := c.dgramShards[w].Load() &^ (uint64(1)<<(c.dgramRot%64) - 1)
		if have != 0 {
			idx := w*64 + bits.TrailingZeros64(have)
			c.dgramRot = (idx + 1) % sessShards
			return idx
		}
		c.dgramRot = (w + 1) * 64 % sessShards
	}
	return -1
}

// dgramAgain makes the next search for a silent datagram flow start at owner
// idx again: the search that took a flow from it found the next flow at its
// head silent too. Silent flows are at the front of a list, so a shard that
// has many gives them up one after the other, and the searches between do
// not go round the shards that have none. When the head is not silent the
// search moves on as it always does. Caller holds pressure.
func (c *sessCore) dgramAgain(idx int) { c.dgramRot = idx }

// lower brings floor down to stamp if it is above it.
func (c *sessCore) lower(tag uint8, stamp int64) {
	f := &c.floor[tag-1]
	for {
		cur := f.Load()
		if stamp >= cur || f.CompareAndSwap(cur, stamp) {
			return
		}
	}
}

// push appends r to one of an owner's lists, with now as its stamp: moved up
// to the stamp of the session before it if another worker's clock was ahead,
// so that the list stays in stamp order and its head is its oldest. Caller
// holds the owner's lock.
func (c *sessCap[R]) push(o *sessOwner[R], idx int, r *R, tag uint8, now int64) {
	l, ln := &o.lists[tag], c.ops.links(r)
	ln.prev, ln.next = l.tail, nil
	if l.tail != nil {
		if t := c.ops.links(l.tail); t.stamp > now {
			now = t.stamp
		}
		ln.stamp = now
		c.ops.links(l.tail).next = r
	} else {
		ln.stamp = now
		l.head = r
		c.publish(idx, tag, now, true)
		if tag == sessListDatagram {
			c.dgramList(idx, true)
		}
	}
	l.tail = r
	l.n++
	*c.ops.listTag(r) = tag
}

// unlink takes r off the list it is on, and moves a walk's mark that rests
// on it to its successor. Caller holds the owner's lock.
func (c *sessCap[R]) unlink(o *sessOwner[R], idx int, r *R) {
	tag := c.ops.listTag(r)
	l, ln := &o.lists[*tag], c.ops.links(r)
	if o.probe == r {
		o.probe = ln.next
	}
	if o.dgram == r {
		o.dgram = ln.next
	}
	if o.cursor[*tag] == r {
		o.cursor[*tag] = ln.next
	}
	if ln.prev != nil {
		c.ops.links(ln.prev).next = ln.next
	} else {
		l.head = ln.next
		stamp := sessNoHead
		if ln.next != nil {
			stamp = c.ops.links(ln.next).stamp
		}
		c.publish(idx, *tag, stamp, false)
		if ln.next == nil && *tag == sessListDatagram {
			c.dgramList(idx, false)
		}
	}
	if ln.next != nil {
		c.ops.links(ln.next).prev = ln.prev
	} else {
		l.tail = ln.prev
	}
	ln.prev, ln.next = nil, nil
	l.n--
	*tag = sessListNone
}

// admit puts a session the store has just filed in its map on the list of
// its class. Caller holds the owner's lock and a place for the session: one
// it reserved, or one it took over from a session it removed.
func (c *sessCap[R]) admit(o *sessOwner[R], idx int, r *R, tag uint8, now int64) {
	c.push(o, idx, r, tag, now)
	o.created++
}

// move puts a session whose class has changed on the list of its new class,
// entered at now. Caller holds the owner's lock.
func (c *sessCap[R]) move(o *sessOwner[R], idx int, r *R, tag uint8, now int64) {
	c.unlink(o, idx, r)
	c.push(o, idx, r, tag, now)
}

// refresh puts an answered datagram flow that a packet found talking at the
// tail of its list again, if it was placed sessDatagramRefreshNs ago or
// more, and reports whether it did. The flow at the tail is stamped where
// it is. An earlier now than the stamp, a slower worker's, moves nothing.
// Only the list changes: the flow's idle clock is its packets', and what a
// search may take is decided by that alone. Caller holds the owner's lock.
func (c *sessCap[R]) refresh(o *sessOwner[R], idx int, r *R, now int64) bool {
	ln := c.ops.links(r)
	if *c.ops.listTag(r) != sessListDatagram || now-ln.stamp < sessDatagramRefreshNs {
		return false
	}
	if ln.next == nil {
		ln.stamp = now
	} else {
		c.move(o, idx, r, sessListDatagram, now)
	}
	return true
}

// How a session left the table.
const (
	sessExpired  uint8 = iota // silent past its idle limit
	sessEvicted               // to admit another
	sessReplaced              // a new connection took its tuple
)

// gone takes a session the store has removed from its map off its list and
// counts it. Caller holds the owner's lock. keep says the caller takes the
// session's place over for a session it is about to file; otherwise the
// place goes back.
func (c *sessCap[R]) gone(o *sessOwner[R], idx int, r *R, how uint8, keep bool) {
	o.count(how, *c.ops.listTag(r))
	c.unlink(o, idx, r)
	if !keep {
		c.release()
	}
}

// victim looks for the session that makes way at now among the three ordered
// classes: the first class, in order, whose oldest session has been in it
// for its grace period. It returns that list and the owner whose head it is;
// tag is sessListNone when no class has one. Equal stamps go to the lower
// owner. wake is when the first of the three oldest comes of age,
// sessNoHead if all three lists are empty everywhere. Caller holds pressure.
func (c *sessCore) victim(now int64) (tag uint8, idx int, wake int64) {
	wake = sessNoHead
	for tag = sessListFinished; tag <= sessOrdered; tag++ {
		was, filled := c.floor[tag-1].Load(), c.filled[tag-1].Load()
		at, oldest := -1, sessNoHead
		for i := range c.heads[tag-1] {
			if s := c.heads[tag-1][i].Load(); s < oldest {
				at, oldest = i, s
			}
		}
		// The oldest stamp there is becomes the class's floor, unless a
		// list got its first head meanwhile, which this look may have
		// missed (In the owner's own shard, above).
		if c.filled[tag-1].Load() == filled && c.floor[tag-1].CompareAndSwap(was, oldest) && c.filled[tag-1].Load() != filled {
			c.lower(tag, was)
		}
		if at < 0 {
			continue
		}
		if sessEligible(tag, oldest, now) {
			return tag, at, wake
		}
		if due := oldest + sessGrace[tag]; due < wake {
			wake = due
		}
	}
	return sessListNone, -1, wake
}

// sessEligible reports whether a session of list tag that entered its class
// at stamp is old enough at now to make way. A now behind the stamp, from a
// worker that read the clock earlier, is not.
func sessEligible(tag uint8, stamp, now int64) bool {
	return stamp != sessNoHead && now-stamp >= sessGrace[tag]
}

// nobody notes that a search at now found no session to remove; wake is
// what victim said. Caller holds pressure.
func (c *sessCore) nobody(wake, now int64) {
	at := now + sessRetryNs
	if wake < at {
		at = wake
	}
	c.retryAt.Store(at)
}

// probeNext returns the session owner o should check for expiry next, and
// moves the owner's mark past it; nil when the owner's protected list is
// empty. Caller holds the owner's lock.
func (c *sessCap[R]) probeNext(o *sessOwner[R]) *R {
	r := o.probe
	if r == nil {
		if r = o.lists[sessListProtected].head; r == nil {
			return nil
		}
	}
	o.probe = c.ops.links(r).next
	return r
}

// expireNext returns the session of one of an owner's lists that the expiry
// walk looks at next, and moves the walk's mark past it. nil means the list
// is empty. When the mark is nil after the call, the session returned was the
// last of the list, or of a pass of the datagram list (dgramPass), and the
// walk starts over at the head. A session that is removed or moved while the
// mark rests on it takes the mark to its successor (unlink). Caller holds
// the owner's lock.
func (c *sessCap[R]) expireNext(o *sessOwner[R], tag uint8) *R {
	r := o.cursor[tag]
	if r == nil {
		if r = o.lists[tag].head; r == nil {
			return nil
		}
		if tag == sessListDatagram {
			o.dgramPass = o.lists[tag].n // a pass begins
		}
	}
	o.cursor[tag] = c.ops.links(r).next
	if tag == sessListDatagram {
		if o.dgramPass--; o.dgramPass <= 0 {
			o.cursor[tag] = nil // the pass has looked at as many as the list held
		}
	}
	return r
}

// addTo adds one owner's numbers to st. Caller holds the owner's lock.
func (o *sessOwner[R]) addTo(st *SessTableStats) {
	var n [sessLists]int
	for tag := range n {
		n[tag] = o.lists[tag].n
	}
	st.add(&o.sessCounts, &n, o.full.Load())
}

// tableStats fills in what the capacity side knows without any owner. Call
// it after the owners have been added up, with Active the sum of their
// sessions.
//
// The numbers are read one owner at a time while the table works, so they
// are not one instant's: a session that made way in an owner already added
// up, for a session in one not yet added up, is in the sum twice (counted).
// The class counts are each held to the active one, which none can truly
// exceed.
func (c *sessCore) tableStats(st *SessTableStats) {
	_, st.Limit = c.occupancy()
	st.Active = c.counted(st.Active)
	st.HighWater = int(c.highWater.Load())
	for _, n := range []*int{&st.Unanswered, &st.HalfOpen, &st.Finished, &st.AnsweredDatagrams} {
		if *n > st.Active {
			*n = st.Active
		}
	}
	st.Evicted = st.EvictedFinished + st.EvictedUnanswered + st.EvictedHalfOpen + st.EvictedDatagrams
}
