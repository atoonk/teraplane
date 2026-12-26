package dataplane

// A policy session is two keys, one per direction, in one shard. These tests
// hold the table to what that requires: a tuple and its mirror always choose
// the same shard, the two keys arrive and leave together, a removal acts on
// the session it was decided for and on nothing that took its place, and a
// session counts once.

import (
	"sync"
	"sync/atomic"
	"testing"
)

// polTuple is one connection's addresses and ports, as Create takes them.
type polTuple struct {
	src, dst     uint32
	sport, dport uint16
}

func (p polTuple) fwd() natSessKey { return polKey(protoUDP, p.src, p.dst, p.sport, p.dport, 0) }
func (p polTuple) rev() natSessKey { return polKey(protoUDP, p.dst, p.src, p.dport, p.sport, 0) }

func (p polTuple) create(ct *PolConntrack, now int64) bool {
	return ct.Create(protoUDP, p.src, p.dst, p.sport, p.dport, 0, 0, now)
}

// polTestTuple returns a tuple for these tests: an ordinary one, or
// (sameAddr) one whose two ends are one address on two ports, the nearest a
// session with two keys comes to a tuple that mirrors onto itself.
func polTestTuple(sameAddr bool) polTuple {
	if sameAddr {
		return polTuple{src: 0x0a000001, dst: 0x0a000001, sport: 1000, dport: 53}
	}
	return polTuple{src: 0x0a000001, dst: 0x0a000002, sport: 1000, dport: 53}
}

// polPair reads both keys of a tuple under their shard's read lock, the way
// a removal or an insert sees them, and returns the session under each.
func polPair(ct *PolConntrack, p polTuple) (f, r *polSession) {
	fk, rk := p.fwd(), p.rev()
	sh := ct.shard(fk)
	if ct.shard(rk) != sh {
		panic("a tuple and its mirror are in different shards")
	}
	sh.mu.RLock()
	f, r = sh.m[fk].s, sh.m[rk].s
	sh.mu.RUnlock()
	return f, r
}

// TestPolConntrackExpiryLeavesARefreshedSession: a session has been silent
// past its limit and a packet of it arrives before the expiry walk reaches
// it. The session stays, and is not counted as expired. Silent again, it is
// removed, once, and counted once.
func TestPolConntrackExpiryLeavesARefreshedSession(t *testing.T) {
	for _, sameAddr := range []bool{true, false} {
		ct := NewPolConntrack(int64(60e9), 0)
		p := polTestTuple(sameAddr)
		t0 := int64(1e9)
		late := t0 + int64(61e9)
		p.create(ct, t0)
		if !ct.Established(p.rev(), late, 64) { // the reply arrives
			t.Fatalf("sameAddr=%v: the session is not there for its reply", sameAddr)
		}
		if n := ct.sweep(late); n != 0 || ct.Expired() != 0 {
			t.Fatalf("sameAddr=%v: expiry removed %d sessions a packet had just refreshed, counter %d", sameAddr, n, ct.Expired())
		}
		if !ct.Established(p.fwd(), late, 64) || !ct.Established(p.rev(), late, 64) {
			t.Fatalf("sameAddr=%v: the refreshed session is gone", sameAddr)
		}
		later := late + int64(61e9)
		if n := ct.sweep(later); n != 1 || ct.Expired() != 1 {
			t.Fatalf("sameAddr=%v: expiry removed %d, counter %d, want 1 and 1", sameAddr, n, ct.Expired())
		}
		if n := ct.sweep(later); n != 0 || ct.Expired() != 1 {
			t.Fatalf("sameAddr=%v: a session was removed twice", sameAddr)
		}
		if f, r := polPair(ct, p); f != nil || r != nil {
			t.Fatalf("sameAddr=%v: keys left behind: %p %p", sameAddr, f, r)
		}
		polCheckTable(t, ct, true)
	}
}

// TestPolConntrackKeysArriveAndLeaveTogether: while one worker opens a
// session and the sweep removes it, over and over, a reader that looks at
// both keys never finds one without the other.
func TestPolConntrackKeysArriveAndLeaveTogether(t *testing.T) {
	ct := NewPolConntrack(1, 1)
	p := polTestTuple(false)
	var stop atomic.Bool
	var halves, looks atomic.Uint64
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				f, r := polPair(ct, p)
				looks.Add(1)
				if f != r {
					halves.Add(1)
				}
			}
		}()
	}
	const rounds = 20000
	for i := 0; i < rounds; i++ {
		if !p.create(ct, 1) {
			t.Fatalf("round %d: the session was not created in an empty table", i)
		}
		if n := ct.sweep(1e9); n != 1 {
			t.Fatalf("round %d: sweep removed %d sessions, want 1", i, n)
		}
	}
	stop.Store(true)
	wg.Wait()
	if n := halves.Load(); n != 0 {
		t.Fatalf("%d of %d looks found one key of the session without the other", n, looks.Load())
	}
}

// TestPolConntrackActiveCountsSessions: a session counts once however many
// keys it has. A tuple that mirrors onto itself (both addresses the same,
// both ports the same) has one key where every other session has two.
func TestPolConntrackActiveCountsSessions(t *testing.T) {
	ct := NewPolConntrack(int64(60e9), 0)
	t0 := int64(1e9)
	mirrored := polTuple{src: 0x0a000001, dst: 0x0a000001, sport: 500, dport: 500}
	if mirrored.fwd() != mirrored.rev() {
		t.Fatal("the tuple does not mirror onto itself")
	}
	if !mirrored.create(ct, t0) {
		t.Fatal("the mirrored session was not created")
	}
	if n := ct.Active(); n != 1 {
		t.Fatalf("one session with one key: Active = %d, want 1", n)
	}
	others := []polTuple{polTestTuple(false), polTestTuple(true), {src: 1, dst: 2, sport: 3, dport: 4}}
	for i, p := range others {
		if !p.create(ct, t0) {
			t.Fatalf("session %d was not created", i)
		}
	}
	if n, listed := ct.Active(), len(ct.Snapshot(t0)); n != 4 || listed != 4 {
		t.Fatalf("four sessions, seven keys: Active = %d, %d listed, want 4 and 4", n, listed)
	}
	if mirrored.create(ct, t0) {
		t.Fatal("the mirrored session was created twice")
	}
	if n := ct.sweep(t0 + int64(61e9)); n != 4 {
		t.Fatalf("sweep removed %d sessions, want 4", n)
	}
	if n := ct.Active(); n != 0 {
		t.Fatalf("empty table: Active = %d, want 0", n)
	}
}

// open is create with the result Open gives.
func (p polTuple) open(ct *PolConntrack, now int64) PolOpenResult {
	return ct.Open(protoUDP, p.src, p.dst, p.sport, p.dport, 0, 0, now, 64, 0)
}

// mirror is the same connection seen from its other end.
func (p polTuple) mirror() polTuple {
	return polTuple{src: p.dst, dst: p.src, sport: p.dport, dport: p.sport}
}

// TestPolConntrackOpenResult: Open says which of three things happened. A
// session that is already there, opened from either end, is not a refusal;
// a refusal for want of room inserts nothing and ends when there is room.
func TestPolConntrackOpenResult(t *testing.T) {
	for _, sameAddr := range []bool{true, false} {
		ct := NewPolConntrack(int64(60e9), 0)
		p := polTestTuple(sameAddr)
		t0 := int64(1e9)

		// One place, held by a session too young to make way.
		ct.SetLimit(1)
		holder := polTuple{src: 0x0a000009, dst: 0x0a00000a, sport: 9, dport: 10}
		if !holder.create(ct, t0) {
			t.Fatalf("sameAddr=%v: the first session was not created", sameAddr)
		}
		if got := p.open(ct, t0); got != PolOpenFull {
			t.Fatalf("sameAddr=%v: Open with no room = %d, want full", sameAddr, got)
		}
		if f, r := polPair(ct, p); f != nil || r != nil || ct.Active() != 1 {
			t.Fatalf("sameAddr=%v: a refused session left keys %p %p, %d sessions", sameAddr, f, r, ct.Active())
		}

		ct.SetLimit(2)
		if got := p.open(ct, t0); got != PolOpenCreated {
			t.Fatalf("sameAddr=%v: Open with room = %d, want created", sameAddr, got)
		}
		if got := p.open(ct, t0); got != PolOpenExists {
			t.Fatalf("sameAddr=%v: Open of an open session = %d, want exists", sameAddr, got)
		}
		if got := p.mirror().open(ct, t0); got != PolOpenExists {
			t.Fatalf("sameAddr=%v: Open from the other end = %d, want exists", sameAddr, got)
		}
		// The table is at its bound now, and the session it holds is still
		// reported as existing, not as refused.
		if got := p.open(ct, t0); got != PolOpenExists {
			t.Fatalf("sameAddr=%v: Open of an open session in a full table = %d, want exists", sameAddr, got)
		}
		if f, r := polPair(ct, p); f == nil || f != r || ct.Active() != 2 {
			t.Fatalf("sameAddr=%v: keys %p %p, %d sessions, want the session under both keys, two in all", sameAddr, f, r, ct.Active())
		}
	}
}

// TestPolConntrackOppositeOpensMakeOneSession: two workers open the same
// connection at the same time, one from each end. Exactly one creates the
// session, the other is told it exists, and both keys name that one session.
func TestPolConntrackOppositeOpensMakeOneSession(t *testing.T) {
	ct := NewPolConntrack(int64(60e9), 0)
	const rounds = 5000
	for i := 0; i < rounds; i++ {
		p := polTuple{src: 0x0a000001, dst: 0x0a000002, sport: uint16(i), dport: uint16(i>>4) + 7}
		var res [2]PolOpenResult
		var wg sync.WaitGroup
		start := make(chan struct{})
		for w, end := range []polTuple{p, p.mirror()} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res[w] = end.open(ct, 1)
			}()
		}
		close(start)
		wg.Wait()
		created := 0
		for _, r := range res {
			switch r {
			case PolOpenCreated:
				created++
			case PolOpenFull:
				t.Fatalf("round %d: refused in a table with room", i)
			}
		}
		f, r := polPair(ct, p)
		if created != 1 || f == nil || f != r {
			t.Fatalf("round %d: %d sessions created (results %v), keys %p %p", i, created, res, f, r)
		}
	}
	if n := ct.Active(); n != rounds {
		t.Fatalf("Active = %d, want %d", n, rounds)
	}
}

// TestPolConntrackOpenRecordsThePacketOnAnExistingSession: a packet that
// asks to open a session the other end has already opened is a packet of
// that session. It is counted in its direction and moves the connection's
// state, as if the lookup had found the session.
func TestPolConntrackOpenRecordsThePacketOnAnExistingSession(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	t0 := int64(1e9)
	if got := ct.Open(protoTCP, 1, 2, 1000, 80, 0, 0, t0, 60, tcpFlagSYN); got != PolOpenCreated {
		t.Fatalf("Open = %d, want created", got)
	}
	// The server's SYN-ACK, on a worker whose lookup ran before the session
	// was filed.
	if got := ct.Open(protoTCP, 2, 1, 80, 1000, 0, 0, t0+5, 44, tcpFlagSYN|tcpFlagACK); got != PolOpenExists {
		t.Fatalf("Open from the other end = %d, want exists", got)
	}
	snap := ct.Snapshot(t0 + 5)
	if len(snap) != 1 || snap[0].Pkts != 1 || snap[0].Bytes != 44 || snap[0].AgeNs != 0 {
		t.Fatalf("session = %+v, want the SYN-ACK counted: 1 packet, 44 bytes, seen now", snap)
	}
	k := polKey(protoTCP, 1, 2, 1000, 80, 0)
	sh := ct.shard(k)
	sh.mu.RLock()
	se := sh.m[k].s
	sh.mu.RUnlock()
	if st := se.facts; st != sessSyn|sessReply {
		t.Fatalf("facts = %#x, want the SYN and a reply", st)
	}
	if n := atomic.LoadUint64(&se.rev.pkts); n != 1 {
		t.Fatalf("reverse packets = %d, want 1", n)
	}
}

// TestPolConntrackFoundSessionIsNotSweptUnderThePacket: a packet finds a
// session that has been silent for longer than its limit, at the moment the
// sweep comes for it. Whichever is first, the packet's answer and the table
// agree: a packet that was told the session is there has refreshed it, and
// the session is still there afterwards.
func TestPolConntrackFoundSessionIsNotSweptUnderThePacket(t *testing.T) {
	ct := NewPolConntrack(int64(60e9), 0)
	p := polTestTuple(false)
	t0 := int64(1e9)
	late := t0 + int64(61e9)
	for i := 0; i < 20000; i++ {
		if !p.create(ct, t0) {
			t.Fatalf("round %d: the session was not created", i)
		}
		var wg sync.WaitGroup
		start := make(chan struct{})
		var found bool
		wg.Add(2)
		go func() { defer wg.Done(); <-start; found = ct.Established(p.rev(), late, 64) }()
		go func() { defer wg.Done(); <-start; ct.sweep(late) }()
		close(start)
		wg.Wait()
		f, r := polPair(ct, p)
		if found && (f == nil || f != r) {
			t.Fatalf("round %d: the packet found the session and the sweep removed it anyway", i)
		}
		if !found && f != nil {
			t.Fatalf("round %d: the packet missed a session that is still there", i)
		}
		ct.sweep(late + int64(61e9)) // empty the table for the next round
	}
}

// TestPolShardIsTheSameForBothDirections: a tuple and its mirror choose one
// shard, whatever the tuple; different sessions spread over the shards; and
// a tuple that mirrors onto itself is one map entry.
func TestPolShardIsTheSameForBothDirections(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	used := map[int]bool{}
	for i := 0; i < 20000; i++ {
		r := benchMix(uint64(i))
		k := natSessKey{proto: uint8(r >> 56), srcA: uint32(r), dstA: uint32(r >> 20), srcP: uint16(r >> 8), dstP: uint16(r >> 40), scope: uint32(i % 3)}
		m := natSessKey{proto: k.proto, srcA: k.dstA, dstA: k.srcA, srcP: k.dstP, dstP: k.srcP, scope: k.scope}
		if ct.shardOf(k) != ct.shardOf(m) {
			t.Fatalf("key %+v is in shard %d, its mirror in shard %d", k, ct.shardOf(k), ct.shardOf(m))
		}
		used[ct.shardOf(k)] = true
	}
	if len(used) != natStoreShards {
		t.Fatalf("20,000 tuples used %d of %d shards", len(used), natStoreShards)
	}
	// The protocol and the scope choose the shard too.
	k := natSessKey{proto: protoTCP, srcA: 1, dstA: 2, srcP: 3, dstP: 4}
	other := map[int]bool{ct.shardOf(k): true}
	for i := 1; i < 64; i++ {
		kk := k
		kk.scope = uint32(i)
		other[ct.shardOf(kk)] = true
		kk = k
		kk.proto = uint8(i)
		other[ct.shardOf(kk)] = true
	}
	if len(other) < 64 {
		t.Fatalf("one tuple under 63 scopes and 63 protocols used %d shards", len(other))
	}

	// Sessions of both orientations of both kinds of tuple: one shard holds
	// both keys, and both name the session.
	for _, p := range []polTuple{polTestTuple(false), polTestTuple(false).mirror(), polTestTuple(true)} {
		if !p.create(ct, 1) && p != polTestTuple(false).mirror() {
			t.Fatalf("tuple %+v: not created", p)
		}
		if f, r := polPair(ct, p); f == nil || f != r {
			t.Fatalf("tuple %+v: keys name %p and %p", p, f, r)
		}
	}
	mirrored := polTuple{src: 0x0a000001, dst: 0x0a000001, sport: 500, dport: 500}
	sh := ct.shard(mirrored.fwd())
	before := len(sh.m)
	if !mirrored.create(ct, 1) || len(sh.m) != before+1 {
		t.Fatalf("a tuple that mirrors onto itself added %d map entries, want 1", len(sh.m)-before)
	}
	polCheckTable(t, ct, true)
}

// TestPolShardDistribution: the shard hash spreads the traffic a policy
// table really sees. For each layout the fullest shard holds at most 1.75
// times the mean: what 256 fair bins give for these sizes is 1.2 to 1.5.
// The hash the map keys use, taken for the shard, puts some of these
// layouts in 38 shards, or in one.
func TestPolShardDistribution(t *testing.T) {
	const server = 0x0a2a0105
	layouts := []struct {
		name string
		n    int
		key  func(i int) natSessKey
	}{
		{"clients counting up, fixed ports", 65536, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a000000 + uint32(i), dstA: server, srcP: 40000, dstP: 8080}
		}},
		{"clients and ports counting up", 60000, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a000000 + uint32(i), dstA: server, srcP: uint16(1024 + i), dstP: 443}
		}},
		{"one client, ports counting up", 28000, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a000007, dstA: server, srcP: uint16(32768 + i), dstP: 443}
		}},
		{"clients 256 apart", 65536, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a000001 + uint32(i)<<8, dstA: server, srcP: 40000, dstP: 80}
		}},
		{"one address at both ends", 60000, func(i int) natSessKey {
			return natSessKey{proto: protoUDP, srcA: server, dstA: server, srcP: uint16(1 + i), dstP: 53}
		}},
		{"one tuple in many scopes", 65536, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 1, dstA: 2, srcP: 3, dstP: 4, scope: uint32(i)}
		}},
		{"250 pods, 262 connections each, to one pod's port", 65500, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a2a0000 + uint32(i%250), dstA: server, srcP: uint16(32768 + i/250), dstP: 8080}
		}},
		{"250 pods to 250 pods, fixed ports", 62500, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a2a0000 + uint32(i%250), dstA: 0x0a2a0100 + uint32(i/250), srcP: 40000, dstP: 8080}
		}},
		{"ICMP echo, identifiers counting up", 65536, func(i int) natSessKey {
			return natSessKey{proto: protoICMP, srcA: 0x0a000007, dstA: server, srcP: uint16(i), dstP: uint16(i)}
		}},
		{"clients counting up, ports in steps of 7", 60000, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a000000 + uint32(i), dstA: server, srcP: uint16(1024 + 7*i), dstP: 80}
		}},
	}
	// Fixed seeds: the test says the same thing every time it runs.
	for li, l := range layouts {
		seed := []uint64{0, 1, 137, 0x9e3779b97f4a7c15}[li%4]
		var count [natStoreShards]int
		for i := 0; i < l.n; i++ {
			count[polShardOf(seed, l.key(i))]++
		}
		worst, used := 0, 0
		for _, n := range count {
			if n > worst {
				worst = n
			}
			if n > 0 {
				used++
			}
		}
		ratio := float64(worst) / (float64(l.n) / natStoreShards)
		t.Logf("%-50s fullest shard %.2f x mean, %d shards used", l.name, ratio, used)
		if ratio > 1.75 || used != natStoreShards {
			t.Errorf("%s: fullest shard %.2f x mean, %d of %d shards used", l.name, ratio, used, natStoreShards)
		}
	}
}
