package dataplane

// DNAT mode for the L4 load balancer (docs/DESIGN-LB.md, P5). Unlike DSR, a DNAT
// VIP rewrites the packet's DESTINATION to the chosen backend and lets the FIB
// route it there, so the backend needs no VIP-on-loopback and no decap — it is an
// unmodified server behind the balancer. The cost is state: the backend replies
// with its own address as the source, but the client expects the VIP, so the
// balancer must be on the return path and rewrite the source back. This
// reverse-session store maps a return packet's 5-tuple to the VIP that should
// reappear as its source.
//
// The store is SHARED across workers (like the NAT-4 session table): a flow's
// forward packets and its return packets can be steered to different queues by
// RSS, and whichever worker sees a packet must find the session.
//
// A session is aged by what it is (dnatRec.idleNs). A connection the client
// has completed is kept through 2 h 4 min of silence, because the backend
// may be the next to speak (a watch event, a pushed message, a pooled
// database connection) and a backend's packet can only be translated while
// the session exists: with the session gone it reaches the client from the
// backend's own address, the client has no connection to that address, and
// the connection hangs. The rest does not sit in the table that long: a UDP
// flow, a SYN nobody answered and a connection one side or both have closed
// go after two idle minutes, a handshake that was answered and not completed
// after one, and a connection a RST ended after ten seconds.

import (
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

const (
	lbDNATShards = 256
	lbDNATIdleNs = 120 * 1_000_000_000 // reap a session idle for 120s
	// lbDNATTCPIdleNs is the idle limit of an established TCP connection: the
	// 2 h 4 min RFC 5382 (REQ-5) sets as the floor for a translator, chosen
	// there to outlast the 2 h default TCP keepalive interval.
	lbDNATTCPIdleNs = 7440 * 1_000_000_000
)

// LBDNATStore is the shared reverse-session table for DNAT VIPs. The runner
// keeps one for as long as any VIP translates, and every worker's lb program
// points to it.
//
// The table has one limit, in sessions, for all workers, shards and VIPs
// (SetLimit). What happens at the limit is in sess_cap.go: a new session
// takes the place of an expired one, of a connection that has ended, of a
// session no backend has answered, of a handshake that was not completed, or
// of an answered UDP flow that has been silent for thirty seconds, and is
// refused when the search finds none of these. A session's lists are those of
// the shard its key is in, under that shard's lock.
//
// A shard keeps its sessions in chunks of plain records found through a hash
// index (lb_dnat_index.go): no Go pointer per session, and no allocation for
// most new sessions.
type LBDNATStore struct {
	shards    [lbDNATShards]lbDNATShard
	cap       sessCore      // the limit, the count and the search for a victim
	seed      uint64        // of the key hash: this store's own (dnatHash)
	expMu     sync.Mutex    // one expiry walk at a time
	expShard  int           // the shard the walk visits next; under expMu
	conflicts atomic.Uint64 // new sessions refused because their reverse key belongs to another mapping
	// Test hooks, nil outside tests. reverse calls betweenLocks after its
	// read-locked probe and before it takes the write lock. pressed calls
	// afterScan when it has chosen a victim and before it takes any shard
	// lock.
	betweenLocks func()
	afterScan    func()
}

type lbDNATShard struct {
	mu sync.RWMutex
	// The lists of this shard's sessions (sess_cap.go, Lists), as record
	// numbers; index by sessList*.
	head, tail [sessLists]uint32
	count      [sessLists]int32
	credit     sessCredit // places reserved ahead for this shard's next sessions
	n          sessCounts
	t          dnatTable
	// probe is the protected session a search for a victim checks for expiry
	// next and cursor[tag] the session of that list the expiry walk looks at
	// next: 0 starts at the head. dgram is the datagram flow a search's look
	// at this shard goes on from, after the head, which it always looks at
	// first: 0, or the head itself, goes on from the flow after the head.
	probe, dgram uint32
	cursor       [sessLists]uint32
	dgramPass    int32     // sessOwner.dgramPass: what is left of the expiry walk's pass of the datagram list
	quota        sessQuota // how many sessions of each list a visit of the expiry walk looks at
	from         uint8     // the list, counted from the first, that the next visit of the walk starts at

	// full counts the packets of new sessions refused here. A refusal that
	// went through the pressure path holds no shard lock when it is counted.
	full atomic.Uint64
}

// idleNs is how long this session may stay silent before it expires.
func (r *dnatRec) idleNs() int64 {
	if r.proto() != protoTCP {
		return lbDNATIdleNs
	}
	switch {
	case r.facts&sessRst != 0:
		return sessIdleRstNs
	case r.facts&(sessFinFwd|sessFinRev) != 0:
		// Closed by both sides (sessIdleClosedNs is this limit), or by one:
		// the other may still be sending, and its packets keep the session
		// alive.
		return lbDNATIdleNs
	case r.facts&sessEst != 0:
		return lbDNATTCPIdleNs
	case r.facts&sessReply != 0:
		return sessIdleHalfOpenNs
	}
	return lbDNATIdleNs
}

// idle reports whether the session has been silent at now for longer than
// it may be. A now behind the session's last packet is not idle.
func (r *dnatRec) idle(now int64) bool { return now-r.lastSeen > r.idleNs() }

// restores reports whether the session restores this VIP address and port.
// A vipPort of 0 leaves the backend's port in place, which is the same
// mapping as naming that port.
func (r *dnatRec) restores(vip uint32, vipPort uint16) bool {
	if r.vip != vip {
		return false
	}
	a, b, own := r.vipPort, vipPort, uint16(r.kb>>48)
	if a == 0 {
		a = own
	}
	if b == 0 {
		b = own
	}
	return a == b
}

// seen restarts the session's idle clock. Workers stamp a whole frame with
// one reading of the clock and reach the store in any order, so a packet can
// carry an earlier time than one already recorded: the clock never goes back.
func (r *dnatRec) seen(now int64) {
	if now > r.lastSeen {
		r.lastSeen = now
	}
}

// NewLBDNATStore builds an empty shared store. It holds sessDefaultLimit
// sessions until SetLimit says otherwise.
func NewLBDNATStore() *LBDNATStore {
	s := &LBDNATStore{seed: rand.Uint64()}
	for i := range s.shards {
		s.shards[i].t.init()
	}
	s.cap.drain = s.drain
	s.cap.init()
	return s
}

// drain gives every shard's unspent credit back to the table (sess_cap.go,
// Reserving in batches). The caller holds the pressure mutex and no shard.
func (s *LBDNATStore) drain() {
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		s.cap.giveBack(&sh.credit)
		sh.mu.Unlock()
	}
}

// SetLimit sets how many sessions the store may hold, for all workers,
// shards and VIPs together. It takes effect at once. A limit below what the
// store holds ends no session: the store admits no new one until expiry has
// brought it back to the limit.
func (s *LBDNATStore) SetLimit(n int) { s.cap.setLimit(n) }

// Stats reports the store's occupancy by class and what it has admitted,
// expired, evicted, replaced and refused for want of room. It reads a few
// counters per shard and does not walk the sessions.
func (s *LBDNATStore) Stats() SessTableStats {
	var st SessTableStats
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		var n [sessLists]int
		for tag := range n {
			n[tag] = int(sh.count[tag])
		}
		st.add(&sh.n, &n, sh.full.Load())
		sh.mu.RUnlock()
	}
	s.cap.tableStats(&st)
	return st
}

// Conflicts is how many packets of new sessions were refused because their
// reverse key was held by a mapping through another VIP or VIP port that the
// store still holds.
func (s *LBDNATStore) Conflicts() uint64 { return s.conflicts.Load() }

// dnatShardOf is the shard a key's hash chooses: its top eight bits.
func dnatShardOf(h uint64) int { return int(h >> (64 - 8)) }

var _ [lbDNATShards - 256]struct{} // the top eight bits of the hash choose among lbDNATShards
var _ [256 - lbDNATShards]struct{}

// --- the lists of a shard, as record numbers --------------------------------
// The same lists as sessCap keeps for the policy conntrack, with numbers for
// pointers. Callers hold the shard's lock.

// push appends record i to one of the shard's lists, with now as its stamp:
// moved up to the stamp of the session before it if another worker's clock
// was ahead, so that the list stays in stamp order.
func (s *LBDNATStore) push(sh *lbDNATShard, idx int, i uint32, tag uint8, now int64) {
	r := sh.t.rec(i)
	r.prev, r.next = sh.tail[tag], 0
	if t := sh.tail[tag]; t != 0 {
		tr := sh.t.rec(t)
		if tr.stamp > now {
			now = tr.stamp
		}
		r.stamp = now
		tr.next = i
	} else {
		r.stamp = now
		sh.head[tag] = i
		s.cap.publish(idx, tag, now, true)
		if tag == sessListDatagram {
			s.cap.dgramList(idx, true)
		}
	}
	sh.tail[tag] = i
	sh.count[tag]++
	r.setList(tag)
}

// unlink takes record i off the list it is on, and moves a walk's mark that
// rests on it to its successor.
func (s *LBDNATStore) unlink(sh *lbDNATShard, idx int, i uint32) {
	r := sh.t.rec(i)
	tag := r.list()
	if sh.probe == i {
		sh.probe = r.next
	}
	if sh.dgram == i {
		sh.dgram = r.next
	}
	if sh.cursor[tag] == i {
		sh.cursor[tag] = r.next
	}
	if r.prev != 0 {
		sh.t.rec(r.prev).next = r.next
	} else {
		sh.head[tag] = r.next
		stamp := sessNoHead
		if r.next != 0 {
			stamp = sh.t.rec(r.next).stamp
		}
		s.cap.publish(idx, tag, stamp, false)
		if r.next == 0 && tag == sessListDatagram {
			s.cap.dgramList(idx, false)
		}
	}
	if r.next != 0 {
		sh.t.rec(r.next).prev = r.prev
	} else {
		sh.tail[tag] = r.prev
	}
	r.prev, r.next = 0, 0
	sh.count[tag]--
	r.setList(sessListNone)
}

// remove takes session i out of the shard: out of the index, off its list,
// and its record back to its chunk, in that order, so that the record is
// given out again only when nothing names it. how is why (sessExpired,
// sessEvicted, sessReplaced). keep says the caller takes the session's place
// over for one it is about to file; otherwise the place goes back.
func (s *LBDNATStore) remove(sh *lbDNATShard, idx int, i uint32, how uint8, keep bool) {
	r := sh.t.rec(i)
	sh.n.count(how, r.list())
	sh.t.del(uint32(dnatHash(s.seed, r.ka, r.kb)), i)
	s.unlink(sh, idx, i)
	sh.t.release(i)
	if !keep {
		s.cap.release()
	}
}

// packet records one packet on session i, r: what it shows of the connection
// (sess_class.go), a move to the list of its new class if that changed, and
// the idle clock. rev says the packet is the backend's. The caller holds the
// shard's write lock and has dealt with a packet that starts the tuple over.
//
// The move is in the same step as the change of facts, and both only when a
// packet changes the class: the packets of an established connection write
// the idle clock and nothing else.
func (s *LBDNATStore) packet(sh *lbDNATShard, idx int, i uint32, r *dnatRec, rev bool, tcpFlags uint8, now int64) {
	if facts := sessStep(r.proto(), r.facts, rev, tcpFlags); facts != r.facts {
		r.facts = facts
		if tag := sessClassOf(r.proto(), facts); tag != r.list() {
			s.unlink(sh, idx, i)
			s.push(sh, idx, i, tag, now)
			r.seen(now)
			return
		}
	}
	r.seen(now)
	// An answered UDP flow that keeps talking goes back to the tail of its
	// list every sessDatagramRefreshNs (sessCap.refresh): the flow at the
	// tail is stamped where it is. An earlier now than the stamp, a slower
	// worker's, moves nothing.
	if r.list() == sessListDatagram && now-r.stamp >= sessDatagramRefreshNs {
		if r.next == 0 {
			r.stamp = now
		} else {
			s.unlink(sh, idx, i)
			s.push(sh, idx, i, sessListDatagram, now)
		}
	}
}

// lbDNATResult is what forward did with a client's packet.
type lbDNATResult uint8

const (
	// lbDNATOK: the packet has a session, its own or a new one, and may be
	// translated.
	lbDNATOK lbDNATResult = iota
	// lbDNATFull: a new session, and the store has no room for it.
	lbDNATFull
	// lbDNATConflict: a new session whose reverse key is held by a mapping
	// through another VIP or VIP port that the store still holds, answered
	// or not. Two clients' views of one backend conversation cannot both be
	// restored, and the one that is there stays.
	lbDNATConflict
)

// dnatNew is a session forward has been asked for: its packed key, the hash
// of it, and the packet that asks.
type dnatNew struct {
	ka, kb   uint64
	h        uint32 // the low half of the hash: the index's
	vip      uint32
	vipPort  uint16
	tcpFlags uint8
	now      int64
	// at is where the key's entry goes in the index, when the lookup that
	// missed it is the last thing that happened to the shard (findAt).
	at  *dnatSeg
	pos uint32
}

// forward reserves the reverse mapping of a client packet that is about to be
// translated to a backend: it refreshes the packet's session and follows the
// connection's state, or creates the session. The packet may be translated
// only when this returns lbDNATOK. tcpFlags is the packet's TCP flags byte,
// 0 for UDP.
//
// It takes the key's shard lock and, while the store has room, nothing else:
// a new session reserves its place and is filed under that one lock. A full
// store that has just looked for a session to remove and found none refuses
// here as well. Only a new session in a full store that may have a victim
// goes further (pressed).
//
// Unlike the policy table's Open, this does not first ask under a read lock
// whether the store is known to be full: a client packet of an existing
// session writes the session's idle clock, so it takes the write lock
// whatever the answer, and the refusal costs no lock more.
func (s *LBDNATStore) forward(k natSessKey, vip uint32, vipPort uint16, tcpFlags uint8, now int64) lbDNATResult {
	n := dnatNew{vip: vip, vipPort: vipPort, tcpFlags: tcpFlags, now: now}
	n.ka, n.kb = dnatPack(k)
	h := dnatHash(s.seed, n.ka, n.kb)
	n.h = uint32(h)
	idx := dnatShardOf(h)
	sh := &s.shards[idx]
	sh.mu.Lock()
	i, sg, pos := sh.t.findAt(n.h, n.ka, n.kb)
	if i != 0 {
		res := s.known(sh, idx, i, &n)
		sh.mu.Unlock()
		return res
	}
	if s.cap.take(&sh.credit) {
		n.at, n.pos = sg, pos
		s.file(sh, idx, &n)
		sh.mu.Unlock()
		return lbDNATOK
	}
	if s.cap.refuses(now) {
		sh.full.Add(1)
		sh.mu.Unlock()
		return lbDNATFull
	}
	if s.cap.sessLocal() && s.makeWay(sh, idx, &n) {
		sh.mu.Unlock()
		return lbDNATOK
	}
	sh.mu.Unlock()
	return s.pressed(idx, &n)
}

// makeWay admits the session of packet n to a full store in the place of a
// session of its own shard that makes way, if the shard has one that the
// rule allows without a look at the others (sess_cap.go, In the owner's own
// shard). Caller holds the shard lock, and the store holds its limit in
// sessions.
func (s *LBDNATStore) makeWay(sh *lbDNATShard, idx int, n *dnatNew) bool {
	victim, how := uint32(0), sessEvicted
	// One session of the protected list, for expiry, as the search asks of
	// a few shards.
	if i := sh.probe; i != 0 || sh.head[sessListProtected] != 0 {
		if i == 0 {
			i = sh.head[sessListProtected]
		}
		r := sh.t.rec(i)
		sh.probe = r.next
		if r.idle(n.now) {
			victim, how = i, sessExpired
		}
	}
	for tag := sessListFinished; victim == 0 && tag <= sessOrdered; tag++ {
		if !s.cap.nobodyBefore(tag, n.now) {
			return false
		}
		if h := sh.head[tag]; h != 0 && sessEligible(tag, sh.t.rec(h).stamp, n.now) {
			victim = h
			if sh.t.rec(h).idle(n.now) {
				how = sessExpired
			}
		}
	}
	if victim == 0 {
		return false
	}
	s.remove(sh, idx, victim, how, true)
	n.at = nil // the index has changed since the lookup
	s.file(sh, idx, n)
	return true
}

// known handles a client packet whose key holds session i. Caller holds the
// shard lock.
func (s *LBDNATStore) known(sh *lbDNATShard, idx int, i uint32, n *dnatNew) lbDNATResult {
	r := sh.t.rec(i)
	if r.restores(n.vip, n.vipPort) {
		if sessRestart(r.proto(), r.facts, n.tcpFlags) {
			// A new connection on the tuple of one that has ended: a new
			// session in its place, with nothing of the old one.
			return s.replace(sh, idx, i, n)
		}
		s.packet(sh, idx, i, r, false, n.tcpFlags, n.now)
		return lbDNATOK
	}
	if !s.yields(r, n) {
		s.conflicts.Add(1)
		return lbDNATConflict
	}
	return s.replace(sh, idx, i, n)
}

// yields reports whether session r, which restores another VIP or VIP port,
// gives up its key to the client packet n.
//
// Two live mappings on one backend-side tuple cannot both be restored. A
// mapping whose session has expired goes whatever the packet is. Otherwise
// only a client's bare SYN takes a key, and only from a session that is not
// a live connection: one that has ended, one nobody answered that is a
// second old, or a handshake that was answered five seconds ago and not
// completed (the ages a session of those classes makes way at in a full
// table). An established or half-closed connection keeps its key, and so
// does a UDP mapping, until it expires.
func (s *LBDNATStore) yields(r *dnatRec, n *dnatNew) bool {
	if r.idle(n.now) {
		return true
	}
	if r.proto() != protoTCP || !sessBareSYN(n.tcpFlags) {
		return false
	}
	switch tag := r.list(); tag {
	case sessListFinished:
		return true
	case sessListUnanswered, sessListHalfOpen:
		return sessEligible(tag, r.stamp, n.now)
	}
	return false
}

// replace removes session i for the session of packet n, which takes its
// key and its place: under the one shard lock, with no place given back in
// between. It is counted as a replacement, or as an expiry when the session
// had expired and no expiry walk had come for it yet.
//
// Not in a store that holds more than its limit, which admits nothing until
// expiry has brought it back down: there the new session is refused, and the
// session that is there stays as it is, untouched, for as long as it has
// left. Only one that has expired is removed, as the expiry walk would have,
// and its place given back.
func (s *LBDNATStore) replace(sh *lbDNATShard, idx int, i uint32, n *dnatNew) lbDNATResult {
	expired := sh.t.rec(i).idle(n.now)
	if s.cap.overLimit() {
		if expired {
			s.remove(sh, idx, i, sessExpired, false)
		}
		sh.full.Add(1)
		return lbDNATFull
	}
	how := sessReplaced
	if expired {
		how = sessExpired
	}
	s.remove(sh, idx, i, how, true)
	n.at = nil // the index has changed since the lookup
	s.file(sh, idx, n)
	return lbDNATOK
}

// file creates the session in the shard: a record, the index entry, and the
// tail of the list of its class. Caller holds the shard lock and a place for
// the session.
func (s *LBDNATStore) file(sh *lbDNATShard, idx int, n *dnatNew) {
	i, r := sh.t.alloc()
	r.ka, r.kb, r.vip, r.vipPort = n.ka, n.kb, n.vip, n.vipPort
	r.flags = dnatLive
	r.facts = sessStep(r.proto(), 0, false, n.tcpFlags)
	r.lastSeen = n.now
	if n.at != nil {
		sh.t.putAt(n.at, n.pos, n.h, i)
	} else {
		sh.t.put(n.h, i)
	}
	s.push(sh, idx, i, sessClassOf(r.proto(), r.facts), n.now)
	sh.n.created++
}

// dnatVictim is the session a search has chosen to make way: the head of
// list tag in shard idx, or, for the datagram list, the sampled flow rec of
// incarnation inc. (A datagram flow is always UDP here: lb.go admits only
// TCP and UDP to the store.)
type dnatVictim struct {
	tag uint8
	idx int
	rec uint32
	inc uint64
}

// pressed admits a new session to a full store, in the place of a session
// that makes way, or refuses it (sess_cap.go, The rule and Pressure). ai is
// the shard of the new session's key.
func (s *LBDNATStore) pressed(ai int, n *dnatNew) lbDNATResult {
	c := &s.cap
	a := &s.shards[ai]
	c.pressure.Lock()
	defer c.pressure.Unlock()
	// No room may only mean that the last places are other shards' credit.
	// That comes back first; from here on occupancy is sessions.
	c.recall()
	// The loop ends. Every further round follows something that changed
	// between this search's look and its locks: a place this search itself
	// reclaimed and another creation took, or a victim that an answer, a
	// close or the expiry walk took off its list. pressure keeps every other
	// search out, so those are finite, and a round in which nothing changed
	// admits or refuses.
	for {
		c.scans++
		reclaimed := s.reclaim(n.now)
		var v dnatVictim
		wake := sessNoHead
		if !reclaimed {
			if v.tag, v.idx, wake = c.victim(n.now); v.tag == sessListNone {
				v = s.sampleDatagram(n.now)
			}
		}
		if s.afterScan != nil {
			s.afterScan()
		}
		// The new session's shard and the victim's, lower index first.
		var vs *lbDNATShard
		if v.tag != sessListNone {
			vs = &s.shards[v.idx]
		}
		switch {
		case vs == nil || vs == a:
			a.mu.Lock()
		case v.idx < ai:
			vs.mu.Lock()
			a.mu.Lock()
		default:
			a.mu.Lock()
			vs.mu.Lock()
		}
		res, done := s.pressedLocked(a, ai, vs, v, n)
		if vs != nil && vs != a {
			vs.mu.Unlock()
		}
		a.mu.Unlock()
		if done {
			return res
		}
		if vs != nil || reclaimed {
			continue
		}
		c.nobody(wake, n.now)
		a.full.Add(1)
		return lbDNATFull
	}
}

// pressedLocked is the part of pressed that runs under the shard locks: the
// new session's shard a and, when the search chose a victim, its shard vs.
// done is false when nothing was decided: the victim was not there to take,
// or there was none to try.
func (s *LBDNATStore) pressedLocked(a *lbDNATShard, ai int, vs *lbDNATShard, v dnatVictim, n *dnatNew) (res lbDNATResult, done bool) {
	c := &s.cap
	// Everything forward saw may have changed since it let go of the shard
	// lock: the key may be filed, and room may have appeared.
	if i := a.t.find(n.h, n.ka, n.kb); i != 0 {
		return s.known(a, ai, i, n), true
	}
	if c.take(&a.credit) {
		s.file(a, ai, n)
		return lbDNATOK, true
	}
	if occupied, limit := c.occupancy(); occupied >= limit {
		c.sawActive(limit) // the table is seen full
	}
	if c.overLimit() {
		a.full.Add(1)
		return lbDNATFull, true
	}
	if vs == nil {
		return lbDNATFull, false
	}
	// The search judged what it saw without this lock. Here is what the
	// shard holds now: the head of the list may be another session, or a
	// younger one, if the one the search saw was answered, completed its
	// handshake or was removed in between; the sampled datagram flow may
	// have sent a packet, or its record may be another session's.
	var h uint32
	if v.tag == sessListDatagram {
		r := vs.t.recIf(v.rec)
		if r == nil || r.flags&dnatLive == 0 || r.inc != v.inc || r.list() != sessListDatagram || n.now-r.lastSeen < sessDatagramIdleNs {
			return lbDNATFull, false
		}
		h = v.rec
	} else {
		if h = vs.head[v.tag]; h == 0 || !sessEligible(v.tag, vs.t.rec(h).stamp, n.now) {
			return lbDNATFull, false
		}
	}
	how := sessEvicted
	if vs.t.rec(h).idle(n.now) {
		how = sessExpired
	}
	// The victim's place passes to the new session under the locks that
	// removed it: nobody else can take it, and occupancy does not change.
	s.remove(vs, v.idx, h, how, true)
	if v.tag == sessListDatagram {
		if next := vs.head[sessListDatagram]; next != 0 && n.now-vs.t.rec(next).lastSeen >= sessDatagramIdleNs {
			c.dgramAgain(v.idx)
		}
	}
	s.file(a, ai, n)
	return lbDNATOK, true
}

// reclaim asks the next few shards for a session of the protected list that
// has expired, and removes the first it finds. Caller holds pressure.
func (s *LBDNATStore) reclaim(now int64) bool {
	c := &s.cap
	for n := 0; n < sessReclaimProbe; n++ {
		idx := c.rot
		c.rot = (c.rot + 1) % lbDNATShards
		sh := &s.shards[idx]
		sh.mu.Lock()
		i := sh.probe
		if i == 0 {
			i = sh.head[sessListProtected]
		}
		if i != 0 {
			r := sh.t.rec(i)
			sh.probe = r.next
			if r.idle(now) {
				s.remove(sh, idx, i, sessExpired, false)
				sh.mu.Unlock()
				return true
			}
		}
		sh.mu.Unlock()
	}
	return false
}

// sampleDatagram looks for an answered datagram flow (always UDP in this
// store) that has been silent for sessDatagramIdleNs: in the next few shards
// that have such flows, the head of each shard's list and a few flows from
// where the last look at that shard stopped. It passes flows that spoke more
// recently, and stops at the first that did not: that one is the victim, and
// the shard's mark rests on the flow after the last one it looked at. A victim
// of list none means the look, sessDatagramShards shards and sessDatagramEach
// flows of each at most, found none. Caller holds pressure and no shard lock;
// the choice is looked at again under the victim's lock.
//
// It is the first silent flow in the order the marks go round, not the one
// silent longest: stopping there is what keeps a search from passing silent
// flows it does not remove.
func (s *LBDNATStore) sampleDatagram(now int64) (v dnatVictim) {
	c := &s.cap
	// When fewer shards than that have such flows the look comes to a shard
	// again, and goes on there from its mark: in a small table that is how
	// it gets past the first four flows of a shard.
	for k := 0; k < sessDatagramShards; k++ {
		idx := c.dgramNextShard()
		if idx < 0 {
			break
		}
		sh := &s.shards[idx]
		sh.mu.Lock()
		// The head first: the flow put at the tail longest ago, so the one
		// silent longest to within sessDatagramRefreshNs.
		h := sh.head[sessListDatagram]
		if h != 0 && now-sh.t.rec(h).lastSeen >= sessDatagramIdleNs {
			v = dnatVictim{tag: sessListDatagram, idx: idx, rec: h, inc: sh.t.rec(h).inc}
			sh.mu.Unlock()
			return v
		}
		for j := 1; h != 0 && j < sessDatagramEach; j++ {
			// From the mark; the head has been looked at, so a mark that is
			// not set, or rests on the head, starts at the flow after it.
			i := sh.dgram
			if i == 0 || i == h {
				if i = sh.t.rec(h).next; i == 0 {
					sh.dgram = 0
					break
				}
			}
			r := sh.t.rec(i)
			sh.dgram = r.next
			if now-r.lastSeen >= sessDatagramIdleNs {
				v = dnatVictim{tag: sessListDatagram, idx: idx, rec: i, inc: r.inc}
				sh.mu.Unlock()
				return v
			}
			if sh.dgram == 0 {
				break // the end of the list: the next look starts at its head
			}
		}
		sh.mu.Unlock()
	}
	return v
}

// reverse finds the session of a backend's packet, refreshes it and follows
// the connection's state. A packet that belongs to no session (a backend's own
// outgoing traffic) costs a shard read-lock and nothing more.
//
// The backend's first packet shows that the backend responds, not that the
// connection is made: the session moves from the unanswered list to the list
// of incomplete handshakes (a UDP flow: to the list of answered datagrams),
// under the write lock this packet takes anyway. It is the client's
// acknowledgement, in forward, that makes it a connection that never makes
// way.
//
// The packet belongs to the session the read-locked probe found, and to no
// other. A record is reused for later sessions, so what the probe keeps
// across the two locks is the record's number and its incarnation, which no
// other session of the shard ever has. Under the write lock three things are
// asked of the record: that it is a session at all (it may be free, or its
// chunk gone), that it is of that incarnation (it may have been given to
// another session, even one of the same key), and that it has that key (an
// incarnation is unique in its shard for good, so this last one cannot fail
// alone; it is the check that does not depend on that). If the record is
// not that session any more, the packet has no session, whatever the key
// holds by then: a new connection that took the key since may restore
// another VIP, and must be neither answered nor refreshed by this packet.
func (s *LBDNATStore) reverse(k natSessKey, tcpFlags uint8, now int64) (vip uint32, vipPort uint16, ok bool) {
	ka, kb := dnatPack(k)
	h := dnatHash(s.seed, ka, kb)
	idx := dnatShardOf(h)
	sh := &s.shards[idx]
	sh.mu.RLock()
	var i uint32
	var inc uint64
	// A shard with no session is not probed: a backend's own traffic
	// through a store that holds little or nothing stops here.
	if sh.t.n != 0 {
		if i = sh.t.find(uint32(h), ka, kb); i != 0 {
			inc = sh.t.rec(i).inc
		}
	}
	sh.mu.RUnlock()
	if i == 0 {
		return 0, 0, false
	}
	if s.betweenLocks != nil {
		s.betweenLocks()
	}
	sh.mu.Lock()
	r := sh.t.recIf(i)
	if r == nil || r.flags&dnatLive == 0 || r.inc != inc || r.ka != ka || r.kb != kb {
		sh.mu.Unlock()
		return 0, 0, false
	}
	if sessRestart(r.proto(), r.facts, tcpFlags) {
		// A SYN from the backend's side on a connection that has ended is
		// the backend opening a connection of its own: not this session's.
		sh.mu.Unlock()
		return 0, 0, false
	}
	s.packet(sh, idx, i, r, true, tcpFlags, now)
	vip, vipPort = r.vip, r.vipPort
	sh.mu.Unlock()
	return vip, vipPort, true
}

// Expire looks at up to records sessions and removes those that have been
// silent past their idle limit at now. It returns how many it looked at and
// how many it removed. The runner calls it on a timer; successive calls go on
// round the shards from where the last one stopped (sess_cap.go, Expiry).
//
// A call goes round the shards, and round again while its budget lasts, but
// leaves a list alone once it has come to that list's end (for the datagram
// list, the end of its pass): no session is looked at twice in a call, except
// a datagram flow that a packet moved to the tail meanwhile, which the same
// pass can come to again. So it costs one lock per shard when there are few
// sessions, however large the budget: a table with one session is a few
// microseconds, not a walk repeated until the budget is spent. It also stops
// at deadline, when one is given.
func (s *LBDNATStore) Expire(now int64, records int, deadline time.Time) (visited, removed int) {
	s.expMu.Lock()
	defer s.expMu.Unlock()
	visited, removed = sessExpireWalk(&s.expShard, records, deadline, func(idx int, skip uint8) (int, int, uint8) {
		return s.expireLists(idx, now, 0, skip, deadline)
	})
	s.cap.resume()
	return visited, removed
}

// expireLists is one visit of the expiry walk to one shard: of each list
// whose bit (1<<tag) is not set in skip, max sessions, or with max 0 as many
// as the list's quota says (sessQuota), from where the walk stopped there,
// under the shard's write lock. It stops between two lists when the deadline
// has passed. It also returns the bits of the lists it walked to their end.
// max, when not zero, is the most it looks at of one list: the timer passes
// zero and the list's quota decides; tests stop a visit at a known session.
func (s *LBDNATStore) expireLists(idx int, now int64, max int, skip uint8, deadline time.Time) (visited, removed int, ended uint8) {
	sh := &s.shards[idx]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	// The lists in turn, from the one a deadline cut the last visit at, so
	// that visits that are always late still get round all of them.
	first := sh.from
	sh.from = 0
	for k := uint8(0); k < sessLists-1; k++ {
		tag := sessListFinished + (first+k)%(sessLists-1)
		if skip&(1<<tag) != 0 {
			continue
		}
		if sh.head[tag] == 0 {
			ended |= 1 << tag // nothing of this class in the shard
			continue
		}
		if visited > 0 && sessLate(deadline) {
			// A visit always looks at something: a call that is late still
			// moves on, and the next visit starts here.
			sh.from = (first + k) % (sessLists - 1)
			break
		}
		gone := 0
		for n, most := 0, sh.quota.of(tag, max); n < most; n++ {
			i := sh.cursor[tag]
			if i == 0 {
				if i = sh.head[tag]; i == 0 {
					ended |= 1 << tag
					break
				}
				if tag == sessListDatagram {
					sh.dgramPass = sh.count[tag] // a pass begins
				}
			}
			r := sh.t.rec(i)
			sh.cursor[tag] = r.next
			if tag == sessListDatagram {
				if sh.dgramPass--; sh.dgramPass <= 0 {
					sh.cursor[tag] = 0 // the pass has looked at as many as the list held
				}
			}
			visited++
			if r.idle(now) {
				s.remove(sh, idx, i, sessExpired, false)
				gone++
			}
			if sh.cursor[tag] == 0 {
				ended |= 1 << tag // the end of the list: the next call starts at its head
				break
			}
		}
		sh.quota.after(tag, gone)
		removed += gone
	}
	sh.t.maintain()
	return visited, removed, ended
}

// Active returns the number of live sessions.
func (s *LBDNATStore) Active() int {
	// Occupancy counts the places shards hold ready as well, so it is not
	// the answer; but a table with nothing reserved holds nothing.
	if n, _ := s.cap.occupancy(); n == 0 {
		return 0
	}
	n := 0
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		n += int(sh.t.n)
		sh.mu.RUnlock()
	}
	return s.cap.counted(n)
}
