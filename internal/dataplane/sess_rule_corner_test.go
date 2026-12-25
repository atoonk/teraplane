package dataplane

// Corners of the rule (sess_cap.go, Pressure) and of what the tables count.

import (
	"testing"
)

// TestRuleDatagramVictimGoneBeforeTheLock: the search chose a silent UDP
// flow; before it has the flow's lock the expiry removes the flow and
// another connection takes the place that came free. The search finds its
// choice gone and removes nothing: the new session is refused, the flow is
// counted as expired once, and the books balance.
func TestRuleDatagramVictimGoneBeforeTheLock(t *testing.T) {
	for _, r := range ruleRigs(t, 2) {
		r.established(0)
		r.udp(0, true)
		r.now += 31 * ruleSec
		r.must(0, pktDATA)
		hooked := false
		r.tb.onScan(func() {
			if !hooked {
				hooked = true
				r.tb.expire(r.now + 400*ruleSec)
				r.established(20)
			}
		})
		ok := r.open(10)
		st := r.tb.stats()
		occupied, _ := r.tb.core.occupancy()
		if ok || !hooked || st.Active != 2 || occupied != 2 || st.Evicted != 0 || st.Expired != 1 || !r.hasTCP(20) || !r.hasTCP(0) {
			t.Fatalf("%s: admitted %v, hook ran %v, occupancy %d, %+v: want the new session refused and one flow expired",
				r.tb.name, ok, hooked, occupied, st)
		}
		r.tb.onScan(nil)
		r.tb.check(t)
	}
}

// TestRuleExpiredVictimIsCountedAsExpired: a session that makes way after
// its idle limit, which the expiry had not come to yet, is counted as
// expired and not as evicted or replaced: in the new session's own shard,
// in another shard, and when a new connection takes over its tuple.
func TestRuleExpiredVictimIsCountedAsExpired(t *testing.T) {
	for _, same := range []bool{true, false} {
		for _, tb := range batchTables(2) {
			now := int64(1000 * ruleSec)
			tb.pkt(protoTCP, 0, false, fSYN, now)
			tb.pkt(protoTCP, 0, true, fSYNACK, now)
			tb.pkt(protoTCP, 0, false, fACK, now)
			tb.pkt(protoTCP, 1, false, fSYN, now) // nothing comes back, ever
			now += 700 * ruleSec                  // past an unanswered session's idle limit in both tables
			tb.pkt(protoTCP, 0, false, fDATA, now)
			next := 2
			for (tb.shardOf(next) == tb.shardOf(1)) != same {
				next++
			}
			if !tb.pkt(protoTCP, next, false, fSYN, now) {
				t.Fatalf("%s: the new session was refused with an expired session in the table", tb.name)
			}
			if st := tb.stats(); st.Expired != 1 || st.Evicted != 0 || st.EvictedUnanswered != 0 || st.Replaced != 0 {
				t.Fatalf("%s, victim in the new session's shard %v: %+v, want it counted as expired", tb.name, same, st)
			}
			tb.check(t)
		}
	}
	// Its tuple taken over: a connection reset eleven seconds ago, past the
	// ten a reset one is kept, and a SYN on the same tuple.
	for _, tb := range batchTables(8) {
		now := int64(1000 * ruleSec)
		tb.pkt(protoTCP, 0, false, fSYN, now)
		tb.pkt(protoTCP, 0, true, fSYNACK, now)
		tb.pkt(protoTCP, 0, false, fACK, now)
		tb.pkt(protoTCP, 0, false, fRST, now)
		now += 11 * ruleSec
		if !tb.pkt(protoTCP, 0, false, fSYN, now) {
			t.Fatalf("%s: a SYN on the tuple of a connection that ended was refused", tb.name)
		}
		if st := tb.stats(); st.Expired != 1 || st.Replaced != 0 || st.Evicted != 0 || st.Active != 1 {
			t.Fatalf("%s: %+v, want the old session counted as expired", tb.name, st)
		}
		tb.check(t)
	}
}

// TestPolCapSearchReclaimsAnExpiredConnectionElsewhere: a full table of
// established connections, one of them past its idle limit, in a shard the
// new session is not in. The new session's own shard has nothing for it, and
// the search finds the expired one among the next shards it asks.
func TestPolCapSearchReclaimsAnExpiredConnectionElsewhere(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	ct.SetLimit(2)
	key := func(i int) natSessKey {
		return natSessKey{proto: protoTCP, srcA: uint32(i), dstA: 9, srcP: 1000, dstP: 80}
	}
	open := func(i int, now int64) PolOpenResult {
		return ct.Open(protoTCP, uint32(i), 9, 1000, 80, 0, 1, now, 60, tcpFlagSYN)
	}
	establish := func(i int, now int64) {
		k := key(i)
		rk := natSessKey{proto: protoTCP, srcA: k.dstA, dstA: k.srcA, srcP: k.dstP, dstP: k.srcP}
		if open(i, now) != PolOpenCreated || ct.seen(rk, now, 60, fSYNACK) != polSeenYes || ct.seen(k, now, 60, fACK) != polSeenYes {
			t.Fatalf("connection %d not established", i)
		}
	}
	now := int64(1000 * ruleSec)
	establish(0, now)
	other := 1
	for ct.shardOf(key(other)) == ct.shardOf(key(0)) {
		other++
	}
	establish(other, now)
	now += ct.idleTCPEst + 1
	ct.seen(key(other), now, 60, fACK) // this one is still in use
	next := other + 1
	for sh := ct.shardOf(key(next)); sh == ct.shardOf(key(0)) || sh == ct.shardOf(key(other)); sh = ct.shardOf(key(next)) {
		next++
	}
	ct.cap.rot = ct.shardOf(key(0)) // the search's next shard
	if got := open(next, now); got != PolOpenCreated {
		t.Fatalf("Open = %d with an expired connection in the table: %+v", got, ct.Stats())
	}
	if st := ct.Stats(); st.Expired != 1 || st.Evicted != 0 || st.Active != 2 || ct.session(key(0)) != nil || ct.session(key(other)) == nil {
		t.Fatalf("%+v: want the expired connection reclaimed and the live one kept", st)
	}
}

// TestPolicyHalfClosedConnectionKeepsTheTCPLimit: a connection one side has
// closed is kept for the ordinary TCP idle limit, not the long one of an
// established connection and not the short one of a closed one.
func TestPolicyHalfClosedConnectionKeepsTheTCPLimit(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	k := natSessKey{proto: protoTCP, srcA: 1, dstA: 2, srcP: 1000, dstP: 80}
	rk := natSessKey{proto: protoTCP, srcA: 2, dstA: 1, srcP: 80, dstP: 1000}
	now := int64(1000 * ruleSec)
	ct.Open(protoTCP, 1, 2, 1000, 80, 0, 1, now, 60, tcpFlagSYN)
	ct.seen(rk, now, 60, fSYNACK)
	ct.seen(k, now, 60, fACK)
	ct.seen(k, now, 60, fFIN)
	se := ct.session(k)
	if got := ct.idleNs(se); got != ct.idleTCP || ct.idleTCP >= ct.idleTCPEst || ct.idleTCP <= sessIdleClosedNs {
		t.Fatalf("idle limit of a half-closed connection %d s, want the TCP limit of %d s", got/1e9, ct.idleTCP/1e9)
	}
	ct.sweep(now + ct.idleTCP)
	if ct.Active() != 1 {
		t.Fatal("a half-closed connection was removed at its limit, not after it")
	}
	ct.sweep(now + ct.idleTCP + 1)
	if ct.Active() != 0 {
		t.Fatal("a half-closed connection is kept past the TCP idle limit")
	}
}

// TestSessionHashesDependOnTheirSeed: where a key goes is the table's own
// secret. With another seed most of a set of keys are in another shard, in
// both tables, so nobody can choose tuples that crowd one shard of a table
// whose seed they do not know.
func TestSessionHashesDependOnTheirSeed(t *testing.T) {
	const keys = 4096
	const seedA, seedB = 0x0123456789abcdef, 0xfedcba9876543210
	movedPol, movedDNAT := 0, 0
	for i := 0; i < keys; i++ {
		k := natSessKey{proto: protoTCP, srcA: 0x0a000000 + uint32(i), dstA: 0x0a640001, srcP: uint16(1024 + i), dstP: 443}
		if polShardOf(seedA, k) != polShardOf(seedB, k) {
			movedPol++
		}
		ka, kb := dnatPack(k)
		if dnatHash(seedA, ka, kb)>>56 != dnatHash(seedB, ka, kb)>>56 {
			movedDNAT++
		}
	}
	// With 256 shards a key stays where it was once in 256.
	if movedPol < keys*9/10 || movedDNAT < keys*9/10 {
		t.Fatalf("of %d keys, %d changed shard in the policy table and %d in the DNAT store with another seed", keys, movedPol, movedDNAT)
	}
	if a, b := NewPolConntrack(0, 0), NewPolConntrack(0, 0); a.seed == b.seed {
		t.Fatal("two policy tables have the same seed")
	}
	if a, b := NewLBDNATStore(), NewLBDNATStore(); a.seed == b.seed {
		t.Fatal("two DNAT stores have the same seed")
	}
}

// TestSessionCountersAddUpInBothTables: created = active + expired + evicted
// + replaced, in both tables, after traffic that does all four: sessions
// that expire on the timer, sessions that make way of every class, and
// tuples taken over.
func TestSessionCountersAddUpInBothTables(t *testing.T) {
	for _, tb := range batchTables(64) {
		now := int64(1000 * ruleSec)
		for i := 0; i < 400; i++ {
			now += 100_000_000
			tb.pkt(protoTCP, i, false, fSYN, now)
			switch i % 5 {
			case 1: // half-open
				tb.pkt(protoTCP, i, true, fSYNACK, now)
			case 2: // closed
				tb.pkt(protoTCP, i, true, fSYNACK, now)
				tb.pkt(protoTCP, i, false, fACK, now)
				tb.pkt(protoTCP, i, false, fFIN, now)
				tb.pkt(protoTCP, i, true, fFIN, now)
			case 3: // reset, and its tuple taken over later
				tb.pkt(protoTCP, i, true, fSYNACK, now)
				tb.pkt(protoTCP, i, false, fRST, now)
				tb.pkt(protoTCP, i, false, fSYN, now+1000)
			case 4: // a UDP flow and a ping, answered
				tb.pkt(protoUDP, i, false, 0, now)
				tb.pkt(protoUDP, i, true, 0, now)
				tb.pkt(protoICMP, i, false, 0, now)
				tb.pkt(protoICMP, i, true, 0, now)
			}
			if i%100 == 99 {
				now += 45 * ruleSec
				tb.expire(now)
			}
		}
		now += 200 * ruleSec
		tb.expire(now)
		st := tb.stats()
		if st.Expired == 0 || st.Replaced == 0 || st.EvictedFinished == 0 || st.EvictedUnanswered == 0 || st.EvictedDatagrams == 0 {
			t.Fatalf("%s: %+v: the traffic did not expire, replace and evict", tb.name, st)
		}
		if st.Created != uint64(st.Active)+st.Expired+st.Evicted+st.Replaced ||
			st.Evicted != st.EvictedFinished+st.EvictedUnanswered+st.EvictedHalfOpen+st.EvictedDatagrams {
			t.Fatalf("%s: %+v: created != active + expired + evicted + replaced", tb.name, st)
		}
		tb.check(t)
	}
}
