package dataplane

// M3 NetworkPolicy policy conntrack (docs/DESIGN-K8S-NETPOL.md section 4.1):
// the session table behind the "established" verdict. NetworkPolicy is
// connection-oriented — allowing a connection allows its reply traffic — and
// plain pod-to-pod traffic is not NAT'd, so no existing table sees it. This
// table records flows the endpoint-policy node permits, and the node consults it
// FIRST on every packet: a hit is an immediate permit (the steady-state cost
// of policy is this one shard read-lock lookup). Not every permitted packet
// has a session: an ICMP error the policy permits is forwarded without one
// (pol_node.go, polICMPError), since nothing comes back on it and it must
// not depend on the table having room.
//
// The concurrency model is copied from the NAT-4 PAT store (nat_store.go)
// minus the port allocator: RSS may steer a flow's forward and return packets
// to different workers, so the table is shared and sharded, and creation
// inserts BOTH the forward and the reversed key — whichever worker receives
// the reply finds the session. Per-direction counters are split (dirCount)
// so the two writers don't false-share.
//
// Both keys of a session are in ONE shard: the shard is chosen by a hash
// that gives a tuple and its mirror the same value (polShardOf). So one lock
// covers everything about a session: its two map entries arrive and leave
// together under it, a packet in either direction finds it under it, and its
// place on the shard's capacity lists changes under it.
//
// Differences from the NAT store, deliberate:
//   - no rewrite state and no port allocator: the value is a direction tag
//     plus the shared session, nothing else;
//   - scope (the ingress VRF) is kept SYMMETRIC on both keys — there is no
//     globally-unique external tuple here, both directions live in the same
//     VRF as the pods;
//   - map values are small structs, not pointers, so a session costs one
//     allocation (the polSession), not three.
//
// Tuple convention is the caller's job (the P1 node): TCP/UDP use real ports;
// ICMP echo uses the query identifier in both port fields so request and
// reply build mirrored keys; other protocols use zero ports.
//
// How long a session is kept follows the connection (idleNs). A TCP
// connection that has been answered and acknowledged is kept for
// polDefIdleTCPEstNs: a quiet connection (a database pool, a watch, an SSH
// session) must not lose its reply path, because the side that speaks next
// may be the one policy denies as a new connection. Everything else keeps
// shorter limits: a connection that was never answered, a handshake that
// was not completed, a connection that has ended, UDP, ICMP. The record of
// a TCP connection's later fragments (pol_node.go) has the ordinary TCP
// limit while fragments go one way, and the established one once they have
// gone both ways.
//
// What a session is known to be (sess_class.go) changes only under its
// shard's write lock, together with its place on the shard's lists. The
// packets of an established connection change nothing of it and stay under
// the read lock, and so do the packets of an answered datagram flow, except
// one every five seconds that puts the flow at the tail of its list again
// (the write lock, once per flow per sessDatagramRefreshNs); a packet that
// does change it (the first one back, the
// acknowledgement that completes the handshake, a FIN, a RST) lets go of
// the read lock, takes the write lock, looks again, and does both there.

import (
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// polSession is one permitted flow. Identity fields are written at creation
// and only read afterwards. The two directions' counters are the per-packet
// writes. facts and list change under the shard's write lock only, and are
// read under either lock.
//
// The layout puts what the two directions write on different cache lines:
// the forward worker's counters in the session's first 64 bytes, the reverse
// worker's in its second, with the list links in between. No packet of an
// established connection touches the links; a packet of an answered datagram
// flow reads their stamp, to see whether the flow is due for the tail, and
// one in five seconds writes them. A session is exactly 128
// bytes, which is an allocation class of its own and so starts on a cache
// line: neighbours do not share one either.
type polSession struct {
	proto uint8
	list  uint8  // sessList*: which of its shard's lists the session is on
	ep    uint16 // the ifID of the endpoint whose policy admitted it
	srcP  uint16
	dstP  uint16
	srcA  uint32
	dstA  uint32
	scope uint32
	facts uint8 // sess* facts: what the connection's packets have shown (sess_class.go)
	// laterFragment: the session is the record of the later fragments of
	// TCP segments between its two addresses (OpenFragment). Set when it is
	// made and never changed.
	laterFragment bool
	_             [2]byte
	fwd           dirCount
	links         sessLinks[polSession]
	_             [24]byte
	rev           dirCount
	_             [8]byte
}

func (s *polSession) fwdKey() natSessKey {
	return natSessKey{proto: s.proto, srcA: s.srcA, dstA: s.dstA, srcP: s.srcP, dstP: s.dstP, scope: s.scope}
}

// revKey mirrors the tuple; scope stays (symmetric, unlike NAT).
func (s *polSession) revKey() natSessKey {
	return natSessKey{proto: s.proto, srcA: s.dstA, dstA: s.srcA, srcP: s.dstP, dstP: s.srcP, scope: s.scope}
}

func (s *polSession) lastSeen() int64 {
	f := atomic.LoadInt64(&s.fwd.lastSeen)
	r := atomic.LoadInt64(&s.rev.lastSeen)
	if r > f {
		return r
	}
	return f
}

// polDefIdleTCPEstNs is how long an established TCP connection may stay
// silent: 2 h 4 min, the floor RFC 5382 REQ-5 sets for a device that keeps
// TCP state in the path.
const polDefIdleTCPEstNs = int64(7440e9)

// idleNs is how long the session may stay silent before it expires. The
// limits of an ended connection and of an incomplete handshake are never
// longer than the table's own TCP limit.
func (s *PolConntrack) idleNs(se *polSession) int64 {
	if se.proto != protoTCP {
		return s.idleUDP
	}
	switch f := se.facts; {
	case f&sessRst != 0:
		return min(sessIdleRstNs, s.idleTCP)
	case f&(sessFinFwd|sessFinRev) == sessFinFwd|sessFinRev:
		return min(sessIdleClosedNs, s.idleTCP)
	case f&(sessFinFwd|sessFinRev) != 0:
		// Closed by one side: the other may still be sending, and its
		// packets keep the session alive.
		return s.idleTCP
	case f&sessEst != 0:
		return s.idleTCPEst
	case f&sessReply != 0:
		return min(sessIdleHalfOpenNs, s.idleTCP)
	}
	return s.idleTCP
}

// idle reports whether the session has been silent at now for longer than
// its kind of session may be. A now that is behind the session's last
// packet, taken by a slower worker, is not idle.
func (s *PolConntrack) idle(se *polSession, now int64) bool {
	return now-se.lastSeen() > s.idleNs(se)
}

// polFlow is a directional map record: which side of the session this key is.
type polFlow struct {
	rev bool
	s   *polSession
}

type polShard struct {
	mu sync.RWMutex
	m  map[natSessKey]polFlow
	// peak is the most keys the map has held since it was made or last
	// rebuilt (trim).
	peak int
	// own holds the capacity lists and counters of this shard's sessions
	// (sess_cap.go).
	own sessOwner[polSession]
}

// PolConntrack is the shared policy session table. The runner keeps one, and
// every worker's policy program points to it.
type PolConntrack struct {
	shards     [natStoreShards]polShard
	cap        sessCap[polSession] // the limit, the count and the search for a victim (sess_cap.go)
	idleUDP    int64
	idleTCP    int64      // TCP that is not (or no longer) an established connection
	idleTCPEst int64      // established TCP
	seed       uint64     // of the shard hash: this table's own (polShardOf)
	expMu      sync.Mutex // one expiry walk at a time
	expShard   int        // the shard the walk visits next; under expMu
	// Test hooks, nil outside tests. pressed calls afterScan when it has
	// chosen a victim and before it takes any shard lock. changed calls
	// betweenLocks after seen has let go of the read lock and before it
	// takes the write lock, for a packet that changes a session's class or
	// moves an answered datagram flow to the tail of its list.
	afterScan    func()
	betweenLocks func()
}

// NewPolConntrack builds the table. Idle timeouts of 0 fall back to the NAT
// defaults (UDP 5 min, TCP 10 min). idleTCP covers TCP that is not an
// established connection; an established one is kept polDefIdleTCPEstNs.
// The table holds sessDefaultLimit sessions until SetLimit says otherwise.
func NewPolConntrack(idleUDP, idleTCP int64) *PolConntrack {
	s := &PolConntrack{idleUDP: idleUDP, idleTCP: idleTCP, idleTCPEst: polDefIdleTCPEstNs, seed: rand.Uint64()}
	if s.idleUDP == 0 {
		s.idleUDP = natDefIdleUDPNs
	}
	if s.idleTCP == 0 {
		s.idleTCP = natDefIdleTCPNs
	}
	for i := range s.shards {
		s.shards[i].m = map[natSessKey]polFlow{}
	}
	s.cap.drain = s.drain
	s.cap.init(s)
	return s
}

// drain gives every shard's unspent credit back to the table (sess_cap.go,
// Reserving in batches). The caller holds the pressure mutex and no shard.
func (s *PolConntrack) drain() {
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		s.cap.giveBack(&sh.own.credit)
		sh.mu.Unlock()
	}
}

// SetLimit sets how many sessions the table may hold, for all workers and
// shards together. It takes effect at once. A limit below what the table
// holds ends no session: the table admits no new one until expiry has
// brought it back to the limit.
func (s *PolConntrack) SetLimit(n int) { s.cap.setLimit(n) }

// Stats reports the table's occupancy by class and what it has admitted,
// expired, evicted, replaced and refused for want of room. It reads a few
// counters per shard and does not walk the sessions.
func (s *PolConntrack) Stats() SessTableStats {
	var st SessTableStats
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		sh.own.addTo(&st)
		sh.mu.RUnlock()
	}
	s.cap.tableStats(&st)
	return st
}

func (s *PolConntrack) links(se *polSession) *sessLinks[polSession] { return &se.links }
func (s *PolConntrack) listTag(se *polSession) *uint8               { return &se.list }

// shardOf is the shard of a key in this table.
func (s *PolConntrack) shardOf(k natSessKey) int { return polShardOf(s.seed, k) }

// polShardOf is the shard of a key, and of its mirror: both directions of a
// session get the same answer.
//
// Each end of the tuple, address and port together, is mixed on its own, and
// the two are added: addition does not care which end is the source. The
// protocol and the scope are folded in, then the seed, and the sum is mixed
// again, so that the top bits, which choose the shard, depend on every bit
// of the input. Addresses that count up, ports that count up, and many
// clients to one server port all spread evenly (TestPolShardDistribution).
//
// seed is the table's own, drawn when it is made. The tuples are chosen by
// whoever sends the packets: with a hash anyone can compute, a flood could
// be aimed at one shard, and the established sessions of that shard would
// wait behind it for the shard's lock.
func polShardOf(seed uint64, k natSessKey) int {
	h := polShardEnd(k.srcA, k.srcP) + polShardEnd(k.dstA, k.dstP)
	h ^= uint64(k.proto)<<32 | uint64(k.scope)
	h += seed
	h ^= h >> 32
	h *= 0xbf58476d1ce4e5b9
	return int(h >> (64 - polShardBits))
}

// polShardBits is log2 of the number of shards.
const polShardBits = 8

var _ [natStoreShards - 1<<polShardBits]struct{} // natStoreShards is 1<<polShardBits
var _ [1<<polShardBits - natStoreShards]struct{}

func polShardEnd(addr uint32, port uint16) uint64 {
	x := (uint64(addr)<<16 | uint64(port)) * 0x9e3779b97f4a7c15
	return x ^ x>>29
}

// What seen found.
const (
	polSeenNo    = iota // the key has no session
	polSeenYes          // the packet belongs to the key's session and is recorded on it
	polSeenEnded        // the key holds a connection that has ended, and the packet starts a new one
)

// seen is every packet's first question, asked by the policy node: does the
// packet belong to a session the policy permitted? tcpFlags is 0 for any
// protocol but TCP. A hit records the packet on the session, in the
// direction it travels, and the session's state follows the connection,
// which decides how long it is kept and whether it makes way in a full
// table. A bare SYN on the tuple of a connection that has ended is not a
// hit: it opens a new connection, and whether that one is permitted is for
// the policy to say again, not for the session of the one before it.
//
// The lookup and what the packet does to the session are one step under the
// shard's read lock. A removal holds the write lock, so it either sees
// everything a packet that found the session did to it, or the packet does
// not find the session.
func (s *PolConntrack) seen(k natSessKey, now int64, length uint64, tcpFlags uint8) int {
	idx := s.shardOf(k)
	sh := &s.shards[idx]
	sh.mu.RLock()
	fl, ok := sh.m[k]
	if !ok {
		sh.mu.RUnlock()
		return polSeenNo
	}
	se := fl.s
	// Most packets change nothing about their session, and it shows without
	// asking sessStep: a packet of an established connection with no SYN,
	// FIN or RST; a packet of the opener, with no FIN or RST, on a session
	// nothing has come back on (its SYN again, or whatever a connection
	// picked up in mid-stream sends); of another protocol, one in the
	// opening direction, or any once a packet has come back. This is every
	// such packet's path, and it stops here.
	var quiet bool
	if se.proto == protoTCP {
		switch f := se.facts; {
		case tcpFlags&(tcpFlagFIN|tcpFlagRST) != 0, f&(sessRst|sessFinFwd|sessFinRev) != 0:
			// A close, or a connection that is closing or has ended: asked.
		case f&(sessEst|sessReply) == sessEst|sessReply:
			quiet = tcpFlags&tcpFlagSYN == 0
		case !fl.rev && f&sessReply == 0:
			quiet = tcpFlags&tcpFlagSYN == 0 || f&sessSyn != 0
			if se.laterFragment {
				// A record of fragments seen one way: when it was made a
				// while ago and is still unanswered, this fragment shows
				// that they keep coming; when that is known, it is on the
				// datagram list and goes back to its tail like a flow that
				// talks. Either is a change of place, under the write lock.
				due := sessFragmentStreamNs
				if f&sessFragmentStream != 0 {
					due = sessDatagramRefreshNs
				}
				if now-se.links.stamp >= due {
					sh.mu.RUnlock()
					return s.changed(sh, idx, k, se, now, length, tcpFlags)
				}
			}
		}
	} else {
		quiet = !fl.rev || se.facts&sessAnswered != 0
		if se.list == sessListDatagram && now-se.links.stamp >= sessDatagramRefreshNs {
			// An answered flow that is talking and has not been put at the
			// tail of its list for a while: a list move, under the write
			// lock. Once per flow per sessDatagramRefreshNs.
			sh.mu.RUnlock()
			return s.changed(sh, idx, k, se, now, length, tcpFlags)
		}
	}
	if !quiet {
		if sessRestart(se.proto, se.facts, tcpFlags) {
			sh.mu.RUnlock()
			return polSeenEnded
		}
		if sessStep(se.proto, se.facts, fl.rev, tcpFlags) != se.facts {
			// The packet changes what the session is, and so the list it is
			// on: both happen under the write lock, in one step.
			sh.mu.RUnlock()
			return s.changed(sh, idx, k, se, now, length, tcpFlags)
		}
	}
	if fl.rev {
		se.rev.touch(now, length)
	} else {
		se.fwd.touch(now, length)
	}
	sh.mu.RUnlock()
	return polSeenYes
}

// changed records a packet that changes its session's class: under the
// shard's write lock the facts and the list change together, so that a
// search for a victim finds the session in its old class on the old list or
// in the new one on the new list, never between. It is also the path of the
// packet that moves a talking datagram flow, or a record of fragments going
// one way, to the tail of its list: once per flow per sessDatagramRefreshNs.
//
// The read lock was let go to take this one. The packet belongs to the
// session the lookup found and to no other: if that session is gone by now,
// whatever the key holds, the packet has no session, and the node treats it
// as it treats any packet that has none. What the packet changes is asked
// again here, of the session as it is now.
func (s *PolConntrack) changed(sh *polShard, idx int, k natSessKey, se *polSession, now int64, length uint64, tcpFlags uint8) int {
	if s.betweenLocks != nil {
		s.betweenLocks()
	}
	sh.mu.Lock()
	defer sh.mu.Unlock()
	fl, ok := sh.m[k]
	if !ok || fl.s != se {
		return polSeenNo
	}
	if sessRestart(se.proto, se.facts, tcpFlags) {
		return polSeenEnded
	}
	s.packet(sh, idx, fl, now, length, tcpFlags)
	return polSeenYes
}

// packet records one packet of the session in this record's direction: the
// counters, what the packet shows of the connection, and a move to the list
// of its new class if that changed. The caller holds the shard's write lock
// and has dealt with a packet that starts the tuple over.
func (s *PolConntrack) packet(sh *polShard, idx int, fl polFlow, now int64, length uint64, tcpFlags uint8) {
	se := fl.s
	if fl.rev {
		se.rev.touch(now, length)
	} else {
		se.fwd.touch(now, length)
	}
	facts := sessStep(se.proto, se.facts, fl.rev, tcpFlags)
	if se.laterFragment && !fl.rev && se.list == sessListUnanswered && now-se.links.stamp >= sessFragmentStreamNs {
		// A fragment from the same side, a while after the record was made
		// (its stamp on the unanswered list, which earlier fragments do not
		// touch): the fragments keep coming. Asked under this lock, like
		// everything here: of two workers that saw it due, one does it.
		facts |= sessFragmentStream
	}
	if facts != se.facts {
		se.facts = facts
		if tag := sessClassOf(se.proto, facts); tag != se.list {
			s.cap.move(&sh.own, idx, se, tag, now)
			return
		}
	}
	// Asked again under this lock: of two workers that saw the flow due, the
	// first moves it and the second finds it placed just now.
	s.cap.refresh(&sh.own, idx, se, now)
}

// PolOpenResult is what Open did with a newly permitted flow. The three
// outcomes mean different things to the packet that asked: a session of its
// own, a session it shares, or no session at all.
type PolOpenResult uint8

const (
	// PolOpenCreated: a new session, filed under both its keys.
	PolOpenCreated PolOpenResult = iota
	// PolOpenExists: the tuple already has a session, opened by a packet in
	// this direction or in the other. Nothing was inserted, and the packet
	// belongs to that session.
	PolOpenExists
	// PolOpenFull: the table has no room for the session. Nothing was
	// inserted. This is a statement about the table, not about the flow: the
	// policy permits it.
	PolOpenFull
)

// Open files a newly permitted flow under both its keys, given the packet's
// length and TCP flags (0 for any other protocol).
//
// It runs under the session's shard lock, which covers both keys: a session
// is inserted under both or not at all, so a refused one leaves no one-sided
// entry, and two workers that open the same connection from its two ends
// make one session; the second is told it exists, and its packet is recorded
// on that session here, in the direction it travels.
//
// While the table has room that is all: the session reserves its place and
// is filed, and no lock is shared with a worker in another shard. A full
// table that has just looked for a session to remove and found none refuses
// here as well, and when that is known beforehand, under a read lock only.
// Only a new session in a full table that may have a victim goes further
// (pressed). Whether a session is admitted is settled before anything is
// allocated: a refusal costs no memory.
func (s *PolConntrack) Open(proto uint8, src, dst uint32, sport, dport uint16, scope uint32, ep uint16, now int64, length uint64, tcpFlags uint8) PolOpenResult {
	return s.open(proto, src, dst, sport, dport, scope, ep, now, length, tcpFlags, false)
}

// OpenFragment is Open for a later fragment of a TCP connection, which the
// policy has permitted: the session is the record of the fragments between
// the two addresses (no ports, no flags), and is marked as one
// (laterFragment). The node says that the packet is such a fragment; it is
// not concluded from a packet that has no flags. The record starts as a
// session nobody answered. A fragment from the same side
// sessFragmentStreamNs or more after it was made puts it with the datagram
// flows, where it is kept while it talks; a fragment back makes it an
// established connection's record.
func (s *PolConntrack) OpenFragment(src, dst uint32, scope uint32, ep uint16, now int64, length uint64) PolOpenResult {
	return s.open(protoTCP, src, dst, 0, 0, scope, ep, now, length, 0, true)
}

func (s *PolConntrack) open(proto uint8, src, dst uint32, sport, dport uint16, scope uint32, ep uint16, now int64, length uint64, tcpFlags uint8, frag bool) PolOpenResult {
	n := polNew{
		fk:  natSessKey{proto: proto, srcA: src, dstA: dst, srcP: sport, dstP: dport, scope: scope},
		rk:  natSessKey{proto: proto, srcA: dst, dstA: src, srcP: dport, dstP: sport, scope: scope},
		ep:  ep,
		now: now, length: length, tcpFlags: tcpFlags, frag: frag,
	}
	n.idx = s.shardOf(n.fk)
	sh := &s.shards[n.idx]
	if s.cap.shut(now) {
		// Nothing will be filed, so a packet that has no session needs no
		// write lock (one that turns out to have a session by now may take it
		// in seen, to change the session's class or place): under a flood
		// against a full table every one of these packets would take one, and
		// the packets of established sessions in that shard, which take only
		// the read lock, would wait for each. (The DNAT store has no such
		// step: there every client packet takes the write lock anyway.) The
		// packet is answered the way a lookup is: if another worker has filed
		// its session since the node looked, it is recorded on it. Otherwise,
		// unless its tuple holds a connection that has ended, whose place it
		// may take, it is refused.
		switch s.seen(n.fk, now, length, tcpFlags) {
		case polSeenYes:
			return PolOpenExists
		case polSeenNo:
			sh.own.full.Add(1)
			return PolOpenFull
		}
	}
	sh.mu.Lock()
	if res, ok := s.existing(sh, &n); ok {
		sh.mu.Unlock()
		return res
	}
	if s.cap.take(&sh.own.credit) {
		s.file(sh, &n)
		sh.mu.Unlock()
		return PolOpenCreated
	}
	if s.cap.refuses(now) {
		sh.own.full.Add(1)
		sh.mu.Unlock()
		return PolOpenFull
	}
	if s.cap.sessLocal() && s.makeWay(sh, &n) {
		sh.mu.Unlock()
		return PolOpenCreated
	}
	sh.mu.Unlock()
	return s.pressed(&n)
}

// makeWay admits the session of n to a full table in the place of a session
// of its own shard that makes way, if the shard has one that the rule allows
// without a look at the others (sess_cap.go, In the owner's own shard).
// Caller holds the shard's write lock, and the table holds its limit in
// sessions.
func (s *PolConntrack) makeWay(sh *polShard, n *polNew) bool {
	c := &s.cap
	var victim *polSession
	how := sessEvicted
	// One session of the protected list, for expiry, as the search asks of
	// a few shards.
	if se := c.probeNext(&sh.own); se != nil && s.idle(se, n.now) {
		victim, how = se, sessExpired
	}
	for tag := sessListFinished; victim == nil && tag <= sessOrdered; tag++ {
		if !c.nobodyBefore(tag, n.now) {
			return false
		}
		if h := sh.own.lists[tag].head; h != nil && sessEligible(tag, h.links.stamp, n.now) {
			victim = h
			if s.idle(h, n.now) {
				how = sessExpired
			}
		}
	}
	if victim == nil {
		return false
	}
	s.unfile(sh, victim)
	c.gone(&sh.own, n.idx, victim, how, true)
	s.file(sh, n)
	return true
}

// polNew is a session Open has been asked for: its two keys, their shard,
// and the packet that asks.
type polNew struct {
	fk, rk   natSessKey
	idx      int
	ep       uint16
	now      int64
	length   uint64
	tcpFlags uint8
	frag     bool // the record of a TCP connection's later fragments (polSession.laterFragment)
}

// existing deals with a tuple that already has a session, and reports
// whether it had one. Caller holds the shard's write lock.
//
// Ordinarily the packet is recorded on that session, in the direction it
// travels, and the answer is PolOpenExists. One probe answers for both
// keys: they are inserted and removed together, and a session opened from
// the other end has this packet's forward key as its reverse key.
//
// A bare SYN on a connection that has ended is a new connection, which the
// policy has just permitted on its own account: the old session is removed
// and a new one filed in its place, opened in this packet's direction, with
// nothing of the old one. It is counted as a replacement. Not in a table
// that holds more than a lowered limit, which admits nothing: there the new
// connection is refused and the old session stays as it is; only one that
// has expired is removed, and its place given back.
func (s *PolConntrack) existing(sh *polShard, n *polNew) (PolOpenResult, bool) {
	fl, ok := sh.m[n.fk]
	if !ok {
		return 0, false
	}
	if !sessRestart(fl.s.proto, fl.s.facts, n.tcpFlags) {
		s.packet(sh, n.idx, fl, n.now, n.length, n.tcpFlags)
		return PolOpenExists, true
	}
	expired := s.idle(fl.s, n.now)
	if s.cap.overLimit() {
		if expired {
			s.unfile(sh, fl.s)
			s.cap.gone(&sh.own, n.idx, fl.s, sessExpired, false)
		}
		sh.own.full.Add(1)
		return PolOpenFull, true
	}
	how := sessReplaced
	if expired {
		how = sessExpired
	}
	s.unfile(sh, fl.s)
	s.cap.gone(&sh.own, n.idx, fl.s, how, true)
	s.file(sh, n)
	return PolOpenCreated, true
}

// file creates the session, puts it in the map under both keys and on the
// list of its class. Caller holds the shard's write lock and a place for the
// session.
func (s *PolConntrack) file(sh *polShard, n *polNew) {
	se := &polSession{proto: n.fk.proto, srcA: n.fk.srcA, dstA: n.fk.dstA, srcP: n.fk.srcP, dstP: n.fk.dstP, scope: n.fk.scope, ep: n.ep}
	se.fwd.lastSeen = n.now
	se.facts = sessStep(se.proto, 0, false, n.tcpFlags)
	se.laterFragment = n.frag
	sh.m[n.fk] = polFlow{s: se}
	if n.fk != n.rk {
		sh.m[n.rk] = polFlow{rev: true, s: se}
	}
	if len(sh.m) > sh.peak {
		sh.peak = len(sh.m)
	}
	s.cap.admit(&sh.own, n.idx, se, sessClassOf(se.proto, se.facts), n.now)
}

// polTrimMin is the smallest peak a shard's map is rebuilt from.
const polTrimMin = 1024

// trim gives a shard's map back most of its memory when the shard holds far
// fewer sessions than it has held: a Go map keeps the buckets of its largest
// size for good, so a table that held a million sessions once would keep
// most of that memory empty. When the map is down to an eighth of its peak
// it is copied into a new one of its present size, at most an eighth of the
// peak (125 entries per thousand), under the shard's write lock the expiry
// walk holds. It is not rebuilt again until it has grown and shrunk by the
// same factor once more.
func (s *PolConntrack) trim(sh *polShard) {
	if sh.peak < polTrimMin || len(sh.m)*8 > sh.peak {
		return
	}
	m := make(map[natSessKey]polFlow, len(sh.m))
	for k, fl := range sh.m {
		m[k] = fl
	}
	sh.m, sh.peak = m, len(m)
}

// unfile takes a session out of the map, both keys. Caller holds the shard's
// write lock, and tells the capacity side (gone).
func (s *PolConntrack) unfile(sh *polShard, se *polSession) {
	fk, rk := se.fwdKey(), se.revKey()
	delete(sh.m, fk)
	if rk != fk {
		delete(sh.m, rk)
	}
}

// polVictim is the session a search has chosen to make way: the head of list
// tag in shard idx, or, for the datagram list, the sampled flow se.
type polVictim struct {
	tag uint8
	idx int
	se  *polSession
}

// pressed admits a new session to a full table, in the place of a session
// that makes way, or refuses it (sess_cap.go, The rule and Pressure).
func (s *PolConntrack) pressed(n *polNew) PolOpenResult {
	c := &s.cap
	a := &s.shards[n.idx]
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
		var v polVictim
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
		var vs *polShard
		if v.tag != sessListNone {
			vs = &s.shards[v.idx]
		}
		switch {
		case vs == nil || vs == a:
			a.mu.Lock()
		case v.idx < n.idx:
			vs.mu.Lock()
			a.mu.Lock()
		default:
			a.mu.Lock()
			vs.mu.Lock()
		}
		res, done := s.pressedLocked(a, vs, v, n)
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
		a.own.full.Add(1)
		return PolOpenFull
	}
}

// pressedLocked is the part of pressed that runs under the shard locks: the
// new session's shard a and, when the search chose a victim, its shard vs.
// done is false when nothing was decided: the victim was not there to take,
// or there was none to try.
func (s *PolConntrack) pressedLocked(a, vs *polShard, v polVictim, n *polNew) (res PolOpenResult, done bool) {
	c := &s.cap
	// Everything Open saw may have changed since it let go of the shard
	// lock: the tuple may be filed, and room may have appeared.
	if res, ok := s.existing(a, n); ok {
		return res, true
	}
	if c.take(&a.own.credit) {
		s.file(a, n)
		return PolOpenCreated, true
	}
	if occupied, limit := c.occupancy(); occupied >= limit {
		c.sawActive(limit) // the table is seen full
	}
	if c.overLimit() {
		a.own.full.Add(1)
		return PolOpenFull, true
	}
	if vs == nil {
		return PolOpenFull, false
	}
	// The search judged what it saw without this lock. Here is what the shard
	// holds now: the head of the list may be another session, or a younger
	// one, if the one the search saw was answered, completed its handshake or
	// was removed in between; the sampled datagram flow may have sent a
	// packet, or be gone. A session's class changes under this lock, so what
	// is on a list here is of that list's class.
	var victim *polSession
	if v.tag == sessListDatagram {
		if v.se.list != sessListDatagram || n.now-v.se.lastSeen() < sessDatagramIdleNs {
			return PolOpenFull, false
		}
		victim = v.se
	} else {
		victim = vs.own.lists[v.tag].head
		if victim == nil || !sessEligible(v.tag, victim.links.stamp, n.now) {
			return PolOpenFull, false
		}
	}
	how := sessEvicted
	if s.idle(victim, n.now) {
		how = sessExpired
	}
	// The victim's place passes to the new session under the locks that
	// removed it: nobody else can take it, and occupancy does not change.
	s.unfile(vs, victim)
	c.gone(&vs.own, v.idx, victim, how, true)
	if v.tag == sessListDatagram {
		if next := vs.own.lists[sessListDatagram].head; next != nil && n.now-next.lastSeen() >= sessDatagramIdleNs {
			c.dgramAgain(v.idx)
		}
	}
	s.file(a, n)
	return PolOpenCreated, true
}

// reclaim asks the next few shards for a session of the protected list that
// has expired, and removes the first it finds. Caller holds pressure.
func (s *PolConntrack) reclaim(now int64) bool {
	c := &s.cap
	for i := 0; i < sessReclaimProbe; i++ {
		idx := c.rot
		c.rot = (c.rot + 1) % natStoreShards
		sh := &s.shards[idx]
		sh.mu.Lock()
		if se := c.probeNext(&sh.own); se != nil && s.idle(se, now) {
			s.unfile(sh, se)
			c.gone(&sh.own, idx, se, sessExpired, false)
			sh.mu.Unlock()
			return true
		}
		sh.mu.Unlock()
	}
	return false
}

// sampleDatagram looks for an answered datagram flow (UDP, ICMP, or a record
// of TCP fragments seen one way that keep coming) that has been silent for
// sessDatagramIdleNs:
// in the next few shards that have such flows, the head of each shard's list
// and a few flows from where the last look at that shard stopped. It passes
// flows that spoke more recently, and stops at the first that did not: that
// one is the victim, and the shard's mark rests on the flow after the last one
// it looked at. A victim of list none means the look, sessDatagramShards
// shards and sessDatagramEach flows of each at most, found none. Caller holds
// pressure and no shard lock; the choice is looked at again under the victim's
// lock. A session that was removed meanwhile is off every list, which that
// look sees: a policy session's memory is never another session's.
//
// It is the first silent flow in the order the marks go round, not the one
// silent longest: stopping there is what keeps a search from passing silent
// flows it does not remove.
func (s *PolConntrack) sampleDatagram(now int64) (v polVictim) {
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
		h := sh.own.lists[sessListDatagram].head
		if h != nil && now-h.lastSeen() >= sessDatagramIdleNs {
			sh.mu.Unlock()
			return polVictim{tag: sessListDatagram, idx: idx, se: h}
		}
		for j := 1; h != nil && j < sessDatagramEach; j++ {
			// From the mark; the head has been looked at, so a mark that is
			// not set, or rests on the head, starts at the flow after it.
			se := sh.own.dgram
			if se == nil || se == h {
				if se = h.links.next; se == nil {
					sh.own.dgram = nil
					break
				}
			}
			sh.own.dgram = se.links.next
			if now-se.lastSeen() >= sessDatagramIdleNs {
				sh.mu.Unlock()
				return polVictim{tag: sessListDatagram, idx: idx, se: se}
			}
			if sh.own.dgram == nil {
				break // the end of the list: the next look starts at its head
			}
		}
		sh.mu.Unlock()
	}
	return v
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
func (s *PolConntrack) Expire(now int64, records int, deadline time.Time) (visited, removed int) {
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
// under the shard's write lock. max, when not zero, is the most it looks at
// of one list: the timer passes zero and the list's quota decides; tests
// stop a visit at a known session. It stops between two lists when the
// deadline has passed. It also returns the bits of the lists it walked to
// their end.
//
// Both keys of a removed session leave under the lock, as they arrived, so
// no packet finds a session by one key that it would miss by the other.
// Packets record themselves on a session under the shard's read lock (seen):
// what is read here includes every packet that found the session, and a
// packet that arrives later does not find it.
func (s *PolConntrack) expireLists(idx int, now int64, max int, skip uint8, deadline time.Time) (visited, removed int, ended uint8) {
	c := &s.cap
	sh := &s.shards[idx]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	// The lists in turn, from the one a deadline cut the last visit at, so
	// that visits that are always late still get round all of them.
	first := sh.own.from
	sh.own.from = 0
	for k := uint8(0); k < sessLists-1; k++ {
		tag := sessListFinished + (first+k)%(sessLists-1)
		if skip&(1<<tag) != 0 {
			continue
		}
		if sh.own.lists[tag].head == nil {
			ended |= 1 << tag // nothing of this class in the shard
			continue
		}
		if visited > 0 && sessLate(deadline) {
			// A visit always looks at something: a call that is late still
			// moves on, and the next visit starts here.
			sh.own.from = (first + k) % (sessLists - 1)
			break
		}
		gone := 0
		for n, most := 0, sh.own.quota.of(tag, max); n < most; n++ {
			se := c.expireNext(&sh.own, tag)
			if se == nil {
				ended |= 1 << tag
				break
			}
			visited++
			if s.idle(se, now) {
				s.unfile(sh, se)
				c.gone(&sh.own, idx, se, sessExpired, false)
				gone++
			}
			if sh.own.cursor[tag] == nil {
				ended |= 1 << tag // the end of the list: the next call starts at its head
				break
			}
		}
		sh.own.quota.after(tag, gone)
		removed += gone
	}
	s.trim(sh)
	return visited, removed, ended
}

// Active returns the number of live sessions.
func (s *PolConntrack) Active() int {
	// Occupancy counts the places shards hold ready as well, so it is not
	// the answer; but a table with nothing reserved holds nothing.
	if n, _ := s.cap.occupancy(); n == 0 {
		return 0
	}
	n := 0
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		for tag := sessListFinished; tag < sessLists; tag++ {
			n += sh.own.lists[tag].n
		}
		sh.mu.RUnlock()
	}
	return s.cap.counted(n)
}

// PolSessionInfo is one live session, for observability.
type PolSessionInfo struct {
	Proto       uint8
	SrcA, DstA  uint32
	SrcP, DstP  uint16
	Scope       uint32
	Endpoint    uint16
	Pkts, Bytes uint64
	AgeNs       int64
}

// Snapshot lists live sessions (forward records only). now is a reading of
// the session clock (SessionNowNS): AgeNs is how long ago, by that clock,
// the session's last packet was, in either direction. It is the session's
// idle time, not the time since it was made.
func (s *PolConntrack) Snapshot(now int64) []PolSessionInfo {
	var out []PolSessionInfo
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		for _, fl := range sh.m {
			if fl.rev {
				continue
			}
			se := fl.s
			age := now - se.lastSeen()
			if age < 0 {
				age = 0 // a packet came after the caller read now
			}
			out = append(out, PolSessionInfo{
				Proto: se.proto, SrcA: se.srcA, DstA: se.dstA,
				SrcP: se.srcP, DstP: se.dstP, Scope: se.scope, Endpoint: se.ep,
				Pkts:  atomic.LoadUint64(&se.fwd.pkts) + atomic.LoadUint64(&se.rev.pkts),
				Bytes: atomic.LoadUint64(&se.fwd.bytes) + atomic.LoadUint64(&se.rev.bytes),
				AgeNs: age,
			})
		}
		sh.mu.RUnlock()
	}
	return out
}
