package dataplane

import "time"

// What only tests ask of the two session tables: a look at one session, the
// shard of a key, one visit of the expiry walk to one shard, and the policy
// table's questions in the short forms the tests use.

// Established is seen for a packet without TCP flags.
func (s *PolConntrack) Established(k natSessKey, now int64, length uint64) bool {
	return s.seen(k, now, length, 0) == polSeenYes
}

// Seen reports whether the packet belongs to a permitted session.
func (s *PolConntrack) Seen(k natSessKey, now int64, length uint64, tcpFlags uint8) bool {
	return s.seen(k, now, length, tcpFlags) == polSeenYes
}

// Create is Open for a packet without TCP flags, and reports whether it
// created a session.
func (s *PolConntrack) Create(proto uint8, src, dst uint32, sport, dport uint16, scope uint32, ep uint16, now int64) bool {
	return s.Open(proto, src, dst, sport, dport, scope, ep, now, 0, 0) == PolOpenCreated
}

// Expired returns how many sessions have expired since the table was made.
func (s *PolConntrack) Expired() uint64 { return s.Stats().Expired }

// lbDNATEntry is a copy of one DNAT session.
type lbDNATEntry struct {
	key      natSessKey
	vip      uint32
	vipPort  uint16
	facts    uint8 // sess* facts
	list     uint8 // sessList*
	lastSeen int64
	stamp    int64  // when it entered its class
	rec      uint32 // the record's number in its shard
	inc      uint64 // and which session of that record this is
}

// lookup returns a copy of the session a reverse key holds.
func (s *LBDNATStore) lookup(k natSessKey) (lbDNATEntry, bool) {
	ka, kb := dnatPack(k)
	h := dnatHash(s.seed, ka, kb)
	sh := &s.shards[dnatShardOf(h)]
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	i := sh.t.find(uint32(h), ka, kb)
	if i == 0 {
		return lbDNATEntry{}, false
	}
	r := sh.t.rec(i)
	return lbDNATEntry{key: dnatUnpack(r.ka, r.kb), vip: r.vip, vipPort: r.vipPort, facts: r.facts,
		list: r.list(), lastSeen: r.lastSeen, stamp: r.stamp, rec: i, inc: r.inc}, true
}

func dnatUnpack(ka, kb uint64) natSessKey {
	return natSessKey{proto: uint8(kb), srcA: uint32(ka >> 32), dstA: uint32(ka),
		srcP: uint16(kb >> 48), dstP: uint16(kb >> 32)}
}

// shardOf is the shard of a DNAT reverse key.
func (s *LBDNATStore) shardOf(k natSessKey) int {
	ka, kb := dnatPack(k)
	return dnatShardOf(dnatHash(s.seed, ka, kb))
}

func (s *LBDNATStore) shard(k natSessKey) *lbDNATShard { return &s.shards[s.shardOf(k)] }

// expireShard is one visit of the expiry walk to one shard, every list.
func (s *LBDNATStore) expireShard(idx int, now int64, max int) (visited, removed int) {
	visited, removed, _ = s.expireLists(idx, now, max, 0, time.Time{})
	return visited, removed
}

func (s *PolConntrack) shard(k natSessKey) *polShard { return &s.shards[s.shardOf(k)] }

func (s *PolConntrack) expireShard(idx int, now int64, max int) (visited, removed int) {
	visited, removed, _ = s.expireLists(idx, now, max, 0, time.Time{})
	return visited, removed
}

// session returns the policy session a key holds, or nil.
func (s *PolConntrack) session(k natSessKey) *polSession {
	sh := s.shard(k)
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	return sh.m[k].s
}

// sessStatsLike prepares statistics for a comparison with want by a test
// that states the totals and not the breakdown: the counts by class that
// want leaves at zero are left out of got as well. A test that states one
// of them has it compared.
func sessStatsLike(got, want SessTableStats) SessTableStats {
	if want.HalfOpen == 0 && want.Finished == 0 && want.AnsweredDatagrams == 0 {
		got.HalfOpen, got.Finished, got.AnsweredDatagrams = 0, 0, 0
	}
	if want.EvictedFinished == 0 && want.EvictedUnanswered == 0 && want.EvictedHalfOpen == 0 && want.EvictedDatagrams == 0 {
		got.EvictedFinished, got.EvictedUnanswered, got.EvictedHalfOpen, got.EvictedDatagrams = 0, 0, 0, 0
	}
	return got
}
