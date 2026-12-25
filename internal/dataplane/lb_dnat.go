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
// A session is aged by what it is. A connection the client has completed is
// kept through hours of silence, because the backend may be the next to speak
// (a watch event, a pushed message, a pooled database connection) and a
// backend's packet can only be translated while the session exists: with the
// session gone it reaches the client from the backend's own address, the client
// has no connection to that address, and the connection hangs. Everything else
// (UDP, a handshake nobody completed, a connection either side has closed or
// reset) is gone after two idle minutes, so a scan or a burst of short
// connections does not sit in the table.

import (
	"sync"
	"sync/atomic"
)

const (
	lbDNATShards = 256
	lbDNATIdleNs = 120 * 1_000_000_000 // reap a session idle for 120s
	// lbDNATTCPIdleNs is the idle limit of an established TCP connection: the
	// 2 h 4 min RFC 5382 (REQ-5) sets as the floor for a translator, chosen
	// there to outlast the 2 h default TCP keepalive interval.
	lbDNATTCPIdleNs = 7440 * 1_000_000_000
	lbDNATSweepNs   = 1_000_000_000 // sweep at most once a second
)

// Where a session is in its life. Only lbSessEstablished earns the long idle
// limit, and it takes both ends to get there: the backend must have answered
// and the client must have acknowledged the answer, so neither a SYN flood
// nor a backend answering one can park entries for hours.
const (
	lbSessNew         uint8 = iota // the client has spoken
	lbSessReplied                  // the backend has answered
	lbSessEstablished              // TCP: the client acknowledged the answer
	lbSessClosing                  // TCP: a FIN or RST went by, in either direction
)

// LBDNATStore is the shared reverse-session table for DNAT VIPs. One is created
// per LB generation and pointed to by every worker's lb program.
type LBDNATStore struct {
	shards      [lbDNATShards]lbDNATShard
	maxPerShard int   // bound new keys without a global counter on the packet path
	lastSwp     int64 // atomic; single-sweeper coordination
}

type lbDNATShard struct {
	mu sync.RWMutex
	m  map[natSessKey]lbDNATEntry
}

type lbDNATEntry struct {
	vip      uint32 // the source address to restore on the return path (the VIP)
	vipPort  uint16 // the source port to restore (0 = no port remap; leave the port unchanged)
	state    uint8  // lbSess*
	lastSeen int64
}

// idleNs is how long this session may stay silent before the sweep takes it.
func (e lbDNATEntry) idleNs(proto uint8) int64 {
	if proto == protoTCP && e.state == lbSessEstablished {
		return lbDNATTCPIdleNs
	}
	return lbDNATIdleNs
}

// NewLBDNATStore builds an empty shared store.
func NewLBDNATStore() *LBDNATStore {
	s := &LBDNATStore{maxPerShard: flowDefaultMax / lbDNATShards}
	for i := range s.shards {
		s.shards[i].m = map[natSessKey]lbDNATEntry{}
	}
	return s
}

func (s *LBDNATStore) shard(k natSessKey) *lbDNATShard { return &s.shards[k.hash()&(lbDNATShards-1)] }

// forward records a client packet that was just translated to a backend:
// it creates the session or refreshes it, and follows the connection's state.
// tcpFlags is the packet's TCP flags byte, 0 for UDP.
func (s *LBDNATStore) forward(k natSessKey, vip uint32, vipPort uint16, tcpFlags uint8, now int64) bool {
	sh := s.shard(k)
	sh.mu.Lock()
	e, ok := sh.m[k]
	if !ok && len(sh.m) >= s.maxPerShard {
		sh.mu.Unlock()
		return false
	}
	if !ok || e.vip != vip || e.vipPort != vipPort || tcpFlags&(tcpFlagSYN|tcpFlagACK) == tcpFlagSYN {
		// A new session. A bare SYN is one too, even on a 5-tuple the table
		// already holds: whatever connection used it before is over.
		e = lbDNATEntry{vip: vip, vipPort: vipPort}
	}
	switch {
	case tcpFlags&(tcpFlagFIN|tcpFlagRST) != 0:
		e.state = lbSessClosing
	case e.state == lbSessReplied && tcpFlags&tcpFlagACK != 0:
		e.state = lbSessEstablished
	}
	e.lastSeen = now
	sh.m[k] = e
	sh.mu.Unlock()
	return true
}

// reverse finds the session of a backend's packet, refreshes it and follows
// the connection's state. A packet that belongs to no session (a backend's own
// outgoing traffic) costs a shard read-lock and nothing more.
func (s *LBDNATStore) reverse(k natSessKey, tcpFlags uint8, now int64) (vip uint32, vipPort uint16, ok bool) {
	sh := s.shard(k)
	sh.mu.RLock()
	_, ok = sh.m[k]
	sh.mu.RUnlock()
	if !ok {
		return 0, 0, false
	}
	sh.mu.Lock()
	e, ok := sh.m[k]
	if ok { // not reaped between the two locks
		switch {
		case tcpFlags&(tcpFlagFIN|tcpFlagRST) != 0:
			e.state = lbSessClosing
		case e.state == lbSessNew:
			e.state = lbSessReplied
		}
		e.lastSeen = now
		sh.m[k] = e
	}
	sh.mu.Unlock()
	return e.vip, e.vipPort, ok
}

// maybeSweep reaps idle sessions at most once per second; the first worker to
// cross the interval wins the CAS and sweeps, the rest return immediately.
func (s *LBDNATStore) maybeSweep(now int64) {
	last := atomic.LoadInt64(&s.lastSwp)
	if now-last < lbDNATSweepNs || !atomic.CompareAndSwapInt64(&s.lastSwp, last, now) {
		return
	}
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		for k, e := range sh.m {
			if now-e.lastSeen > e.idleNs(k.proto) {
				delete(sh.m, k)
			}
		}
		sh.mu.Unlock()
	}
}

// Active returns the number of live reverse sessions (observability).
func (s *LBDNATStore) Active() int {
	n := 0
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.RLock()
		n += len(sh.m)
		sh.mu.RUnlock()
	}
	return n
}
