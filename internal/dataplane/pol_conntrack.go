package dataplane

// M3 NetworkPolicy policy conntrack (docs/DESIGN-K8S-NETPOL.md section 4.1):
// the session table behind the "established" verdict. NetworkPolicy is
// connection-oriented — allowing a connection allows its reply traffic — and
// plain pod-to-pod traffic is not NAT'd, so no existing table sees it. This
// table records flows the endpoint-policy node permits, and the node consults it
// FIRST on every packet: a hit is an immediate permit (the steady-state cost
// of policy is this one shard read-lock lookup).
//
// The concurrency model is copied from the NAT-4 PAT store (nat_store.go)
// minus the port allocator: RSS may steer a flow's forward and return packets
// to different workers, so the table is shared and sharded, and creation
// inserts BOTH the forward and the reversed key — whichever worker receives
// the reply finds the session. Per-direction counters are split (dirCounter)
// so the two writers don't false-share.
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
// How long a session is kept follows the connection. A TCP connection that
// has been answered and acknowledged is kept for polDefIdleTCPEstNs: a quiet
// connection (a database pool, a watch, an SSH session) must not lose its
// reply path, because the side that speaks next may be the one policy denies
// as a new connection. Everything else keeps the short limits: a connection
// that was never answered, one that has seen a FIN or a RST, UDP, ICMP.

import (
	"sync"
	"sync/atomic"
)

// polSession is one permitted flow. Identity fields are written at creation
// and only read afterwards; the dirCounters are the only hot-path writes.
type polSession struct {
	proto uint8
	srcA  uint32
	dstA  uint32
	srcP  uint16
	dstP  uint16
	scope uint32
	ep    uint16        // creator endpoint ifID (a per-endpoint session cap accounts on it)
	state atomic.Uint32 // polSt* bits; TCP only
	fwd   dirCounter
	rev   dirCounter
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

// TCP connection state, as far as the timeout needs it. Bits are only ever
// added (Or), except that a bare SYN from the creating side starts the
// connection over: the same 5-tuple is being used again.
const (
	polStReplied     uint32 = 1 << iota // the other side has sent something
	polStEstablished                    // and the creating side acknowledged it
	polStClosing                        // a FIN or a RST went by, in either direction
)

// polDefIdleTCPEstNs is how long an established TCP connection may stay
// silent: 2 h 4 min, the floor RFC 5382 REQ-5 sets for a device that keeps
// TCP state in the path.
const polDefIdleTCPEstNs = int64(7440e9)

// observe folds one TCP packet of the session into its state. rev says the
// packet travels against the direction the session was created in. The
// steady state of an open connection costs one atomic load.
func (s *polSession) observe(rev bool, tcpFlags uint8) {
	if s.proto != protoTCP || tcpFlags == 0 {
		return
	}
	st := s.state.Load()
	if !rev && tcpFlags&(tcpFlagSYN|tcpFlagACK) == tcpFlagSYN && st != 0 {
		s.state.Store(0) // the 5-tuple starts a new connection
		st = 0
	}
	var want uint32
	switch {
	case tcpFlags&(tcpFlagFIN|tcpFlagRST) != 0:
		want = polStClosing
	case rev:
		want = polStReplied
	case st&polStReplied != 0 && tcpFlags&tcpFlagACK != 0:
		want = polStEstablished
	}
	if want&^st != 0 {
		s.state.Or(want)
	}
}

// idleNs is how long the session may stay silent before the sweep takes it.
func (s *PolConntrack) idleNs(se *polSession) int64 {
	if se.proto != protoTCP {
		return s.idleUDP
	}
	if st := se.state.Load(); st&polStEstablished != 0 && st&polStClosing == 0 {
		return s.idleTCPEst
	}
	return s.idleTCP
}

// polFlow is a directional map record: which side of the session this key is.
type polFlow struct {
	rev bool
	s   *polSession
}

type polShard struct {
	mu sync.RWMutex
	m  map[natSessKey]polFlow
}

// PolConntrack is the shared policy session table. One instance per policy
// program generation, pointed to by every worker.
type PolConntrack struct {
	shards          [natStoreShards]polShard
	maxKeysPerShard int // two keys per session, either can land in any shard
	idleUDP         int64
	idleTCP         int64  // TCP that is not (or no longer) an established connection
	idleTCPEst      int64  // established TCP
	lastSwp         int64  // atomic; single-sweeper coordination
	expired         uint64 // atomic; total sessions reaped (observability)
}

// NewPolConntrack builds the table. Idle timeouts of 0 fall back to the NAT
// defaults (UDP 5 min, TCP 10 min). idleTCP covers TCP that is not an
// established connection; an established one is kept polDefIdleTCPEstNs.
func NewPolConntrack(idleUDP, idleTCP int64) *PolConntrack {
	s := &PolConntrack{maxKeysPerShard: 2 * flowDefaultMax / natStoreShards, idleUDP: idleUDP, idleTCP: idleTCP, idleTCPEst: polDefIdleTCPEstNs}
	if s.idleUDP == 0 {
		s.idleUDP = natDefIdleUDPNs
	}
	if s.idleTCP == 0 {
		s.idleTCP = natDefIdleTCPNs
	}
	for i := range s.shards {
		s.shards[i].m = map[natSessKey]polFlow{}
	}
	return s
}

func (s *PolConntrack) shard(k natSessKey) *polShard {
	return &s.shards[k.hash()&(natStoreShards-1)]
}

// Established is the per-packet hot path: one shard read-lock and a map read.
// A hit refreshes the matching direction's counters and means "permit".
func (s *PolConntrack) Established(k natSessKey, now int64, length uint64) bool {
	return s.Seen(k, now, length, 0)
}

// Seen is Established for a packet whose TCP flags are known (0 for any other
// protocol): the session's state follows the connection, which decides how
// long it is kept.
func (s *PolConntrack) Seen(k natSessKey, now int64, length uint64, tcpFlags uint8) bool {
	sh := s.shard(k)
	sh.mu.RLock()
	fl, ok := sh.m[k]
	sh.mu.RUnlock()
	if !ok {
		return false
	}
	if fl.rev {
		fl.s.rev.touch(now, length)
	} else {
		fl.s.fwd.touch(now, length)
	}
	fl.s.observe(fl.rev, tcpFlags)
	return true
}

// Create inserts a newly permitted flow under both its keys. Idempotent: if
// the forward key already exists (defensive; a flow's forward packets land on
// one worker) nothing is inserted. Returns whether a session was created.
//
// Capacity is checked under both locks so a refused session never leaves
// a one-sided entry. Concurrent opens in opposite directions share a pair.
func (s *PolConntrack) Create(proto uint8, src, dst uint32, sport, dport uint16, scope uint32, ep uint16, now int64) bool {
	return s.Open(proto, src, dst, sport, dport, scope, ep, now, 0)
}

// Open is Create for a packet whose TCP flags are known (0 for any other
// protocol).
func (s *PolConntrack) Open(proto uint8, src, dst uint32, sport, dport uint16, scope uint32, ep uint16, now int64, tcpFlags uint8) bool {
	se := &polSession{proto: proto, srcA: src, dstA: dst, srcP: sport, dstP: dport, scope: scope, ep: ep}
	se.fwd.lastSeen = now
	se.observe(false, tcpFlags)
	fk := se.fwdKey()
	rk := se.revKey()
	fi, ri := fk.hash()&(natStoreShards-1), rk.hash()&(natStoreShards-1)
	// Acquire in index order, including for simultaneous opposite opens.
	first, last := &s.shards[fi], &s.shards[ri]
	if fi > ri {
		first, last = last, first
	}
	first.mu.Lock()
	defer first.mu.Unlock()
	if first != last {
		last.mu.Lock()
		defer last.mu.Unlock()
	}
	sh, rsh := &s.shards[fi], &s.shards[ri]
	if _, ok := sh.m[fk]; ok {
		return false
	}
	if _, ok := rsh.m[rk]; ok {
		return false
	}
	need := 1
	if sh == rsh && fk != rk {
		need++
	}
	if len(sh.m)+need > s.maxKeysPerShard || len(rsh.m) >= s.maxKeysPerShard {
		return false
	}
	sh.m[fk] = polFlow{s: se}
	if fk != rk {
		rsh.m[rk] = polFlow{rev: true, s: se}
	}
	return true
}

func (s *PolConntrack) del(k natSessKey) {
	sh := s.shard(k)
	sh.mu.Lock()
	delete(sh.m, k)
	sh.mu.Unlock()
}

// MaybeSweep reaps idle sessions. Called by every worker each batch; at most
// one sweep per natSweepNs — the first worker to cross the interval wins the
// CAS. Returns the number of sessions expired.
func (s *PolConntrack) MaybeSweep(now int64) int {
	last := atomic.LoadInt64(&s.lastSwp)
	if now-last < natSweepNs || !atomic.CompareAndSwapInt64(&s.lastSwp, last, now) {
		return 0
	}
	return s.sweep(now)
}

// sweep removes every idle session (both keys). Collect under read-locks,
// then delete under per-key write-locks — no nested locks.
func (s *PolConntrack) sweep(now int64) int {
	var dead []*polSession
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		for _, fl := range sh.m {
			if fl.rev {
				continue // one visit per session, via its forward record
			}
			if now-fl.s.lastSeen() > s.idleNs(fl.s) {
				dead = append(dead, fl.s)
			}
		}
		sh.mu.RUnlock()
	}
	for _, se := range dead {
		s.del(se.fwdKey())
		if se.fwdKey() != se.revKey() {
			s.del(se.revKey())
		}
	}
	atomic.AddUint64(&s.expired, uint64(len(dead)))
	return len(dead)
}

// Active returns the number of live sessions (two keys per session).
func (s *PolConntrack) Active() int {
	n := 0
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		n += len(sh.m)
		sh.mu.RUnlock()
	}
	return n / 2
}

// Expired returns the total sessions reaped since creation.
func (s *PolConntrack) Expired() uint64 { return atomic.LoadUint64(&s.expired) }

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

// Snapshot lists live sessions (forward records only). now is the caller's
// clock so tests stay deterministic.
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
			out = append(out, PolSessionInfo{
				Proto: se.proto, SrcA: se.srcA, DstA: se.dstA,
				SrcP: se.srcP, DstP: se.dstP, Scope: se.scope, Endpoint: se.ep,
				Pkts:  atomic.LoadUint64(&se.fwd.pkts) + atomic.LoadUint64(&se.rev.pkts),
				Bytes: atomic.LoadUint64(&se.fwd.bytes) + atomic.LoadUint64(&se.rev.bytes),
				AgeNs: now - se.lastSeen(),
			})
		}
		sh.mu.RUnlock()
	}
	return out
}
