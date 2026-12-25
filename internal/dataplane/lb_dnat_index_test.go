package dataplane

// The DNAT store's records and index (lb_dnat_index.go): what a record's
// number does and does not identify, the index against a plain map under
// collisions, growth and shrinking, and what is kept when sessions leave.

import (
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// dnatKeysInShards returns n distinct keys that store s files in shards for
// which ok says yes.
func dnatKeysInShards(s *LBDNATStore, n int, ok func(shard int) bool) []natSessKey {
	keys := make([]natSessKey, 0, n)
	for i := 0; len(keys) < n; i++ {
		k := natSessKey{proto: protoTCP, srcA: 0x0a00000b, dstA: 0x0a400000 + uint32(i), srcP: 8080, dstP: uint16(1024 + i%60000)}
		if ok(s.shardOf(k)) {
			keys = append(keys, k)
		}
	}
	return keys
}

// TestDNATReplyToTheSameRecordReusedIsAMiss: a backend's packet finds its
// session and lets go of the read lock. Before it has the write lock the
// session expires, and a new connection through another VIP takes the same
// key and is given the very record the old session had. Number and key are
// the same; only the incarnation tells them apart. The packet is the old
// connection's: it is not translated, and the new session is not answered.
func TestDNATReplyToTheSameRecordReusedIsAMiss(t *testing.T) {
	r := newDNATCapRig(t, 4)
	k := dnatCapKey(0)
	r.mustOpen(0)
	old := r.entry(0)
	reused := r.now
	r.s.betweenLocks = func() {
		r.s.betweenLocks = nil
		r.now += lbDNATIdleNs + dnatCapSec
		if n := r.s.sweep(r.now); n != 1 {
			t.Fatalf("expiry removed %d sessions, want the one", n)
		}
		if got := r.s.forward(k, dnatCapVIP2, 81, tcpFlagSYN, r.now); got != lbDNATOK {
			t.Fatalf("the new mapping on the freed key: forward = %d", got)
		}
		reused = r.now
	}
	if vip, port, ok := r.s.reverse(k, tcpFlagSYN|tcpFlagACK, r.now+lbDNATIdleNs+5*dnatCapSec); ok {
		t.Fatalf("the old connection's reply was translated to %08x:%d", vip, port)
	}
	e := r.entry(0)
	if e == nil || e.rec != old.rec || e.inc == old.inc {
		t.Fatalf("the key holds %+v; the old session was %+v: want the same record under a new incarnation", e, old)
	}
	if e.vip != dnatCapVIP2 || e.vipPort != 81 || e.facts != sessSyn || e.list != sessListUnanswered || e.lastSeen != reused {
		t.Fatalf("the new session was touched by the old reply: %+v", e)
	}
	dnatCheckStore(t, r.s, true)
}

// TestDNATReplyToARecordReusedForAnotherKeyIsAMiss: the same, with the
// record given to a connection of another client. The old reply finds its
// key gone and must not touch whoever has the record now.
func TestDNATReplyToARecordReusedForAnotherKeyIsAMiss(t *testing.T) {
	s := NewLBDNATStore()
	keys := dnatKeysInShards(s, 2, func(sh int) bool { return sh == 7 })
	now := int64(1000 * dnatCapSec)
	if s.forward(keys[0], dnatCapVIP, 80, tcpFlagSYN, now) != lbDNATOK {
		t.Fatal("the first session was refused")
	}
	old, _ := s.lookup(keys[0])
	later := now + lbDNATIdleNs + dnatCapSec
	s.betweenLocks = func() {
		s.betweenLocks = nil
		if n := s.sweep(later); n != 1 {
			t.Fatalf("expiry removed %d sessions, want the one", n)
		}
		if s.forward(keys[1], dnatCapVIP, 80, tcpFlagSYN, later) != lbDNATOK {
			t.Fatal("the other client's session was refused")
		}
	}
	if _, _, ok := s.reverse(keys[0], tcpFlagSYN|tcpFlagACK, later+dnatCapSec); ok {
		t.Fatal("the reply of a session that is gone was translated")
	}
	other, ok := s.lookup(keys[1])
	if !ok || other.rec != old.rec {
		t.Fatalf("the other client's session is in record %d, the old one was in %d: the test needs them to share it", other.rec, old.rec)
	}
	if other.facts != sessSyn || other.lastSeen != later || other.list != sessListUnanswered {
		t.Fatalf("the other client's session was touched by the old reply: %+v", other)
	}
	dnatCheckStore(t, s, true)
}

// TestDNATIndexAgainstAMap: a shard's index and records do what a map does,
// under the hashes that are hardest on it: a handful of values, so that many
// keys share one hash exactly and every run of entries is long, among them
// the last slots of a segment, so that runs wrap round its end. After every
// insertion and removal every key is looked up.
func TestDNATIndexAgainstAMap(t *testing.T) {
	hashes := []uint32{0, 1, 15, 14, 0xffffffff, 0xfffffff0, 0x8000000f, 0x7ffffff0, 31, 2047, 2046}
	rng := rand.New(rand.NewSource(1))
	var tb dnatTable
	tb.init()
	type entry struct {
		h   uint32
		rec uint32
	}
	model := map[[2]uint64]entry{}
	var keys [][2]uint64
	check := func(step int) {
		t.Helper()
		if int(tb.n) != len(model) {
			t.Fatalf("step %d: the index counts %d, the map holds %d", step, tb.n, len(model))
		}
		for k, e := range model {
			if got := tb.find(e.h, k[0], k[1]); got != e.rec {
				t.Fatalf("step %d: key %x under hash %08x: found record %d, want %d", step, k, e.h, got, e.rec)
			}
		}
		// A key that is not there, under each of the crowded hashes.
		for _, h := range hashes {
			if got := tb.find(h, ^uint64(0), uint64(step)); got != 0 {
				t.Fatalf("step %d: a key that was never filed was found in record %d", step, got)
			}
		}
	}
	for step := 0; step < 6000; step++ {
		if len(keys) == 0 || rng.Intn(100) < 55 {
			k := [2]uint64{rng.Uint64(), uint64(step)}
			h := hashes[rng.Intn(len(hashes))]
			i, r := tb.alloc()
			r.ka, r.kb, r.flags = k[0], k[1], dnatLive
			tb.put(h, i)
			model[k] = entry{h, i}
			keys = append(keys, k)
		} else {
			j := rng.Intn(len(keys))
			k := keys[j]
			keys[j] = keys[len(keys)-1]
			keys = keys[:len(keys)-1]
			e := model[k]
			tb.del(e.h, e.rec)
			tb.release(e.rec)
			delete(model, k)
		}
		if step%7 == 0 {
			tb.maintain()
		}
		if step%50 == 0 || step > 5900 {
			check(step)
		}
	}
	check(6000)
	for len(keys) > 0 { // and empty it, through every shrink
		k := keys[len(keys)-1]
		keys = keys[:len(keys)-1]
		e := model[k]
		tb.del(e.h, e.rec)
		tb.release(e.rec)
		delete(model, k)
		tb.maintain()
	}
	check(-1)
}

// TestDNATIndexSplitAgainstAMap: the same against hashes that differ in
// their top bits, so that segments split, and that crowd the last slots of a
// segment, so that the runs a split takes apart and puts back in place wrap
// round its end. Thousands of entries go in, with removals between, and all
// of them are looked up after every few hundred steps and at the end.
func TestDNATIndexSplitAgainstAMap(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	var tb dnatTable
	tb.init()
	type entry struct {
		h   uint32
		rec uint32
	}
	model := map[[2]uint64]entry{}
	var keys [][2]uint64
	check := func(step int) {
		t.Helper()
		if int(tb.n) != len(model) {
			t.Fatalf("step %d: the index counts %d, the map holds %d", step, tb.n, len(model))
		}
		for k, e := range model {
			if got := tb.find(e.h, k[0], k[1]); got != e.rec {
				t.Fatalf("step %d: key %x under hash %08x: found record %d, want %d", step, k, e.h, got, e.rec)
			}
		}
		seen := map[*dnatSeg]bool{}
		for _, sg := range tb.dir {
			if seen[sg] {
				continue
			}
			seen[sg] = true
			n := 0
			for _, sl := range sg.slots {
				if sl.rec != 0 {
					n++
				}
			}
			if n != sg.n {
				t.Fatalf("step %d: a segment counts %d entries and holds %d", step, sg.n, n)
			}
		}
	}
	for step := 0; step < 30000; step++ {
		if len(keys) == 0 || rng.Intn(100) < 70 {
			k := [2]uint64{rng.Uint64(), uint64(step)}
			h := rng.Uint32()
			if rng.Intn(4) == 0 {
				h |= dnatSegMaxSlots - 8 // one of the last eight slots of a full-size segment
			}
			i, r := tb.alloc()
			r.ka, r.kb, r.flags = k[0], k[1], dnatLive
			tb.put(h, i)
			model[k] = entry{h, i}
			keys = append(keys, k)
		} else {
			j := rng.Intn(len(keys))
			k := keys[j]
			keys[j] = keys[len(keys)-1]
			keys = keys[:len(keys)-1]
			e := model[k]
			tb.del(e.h, e.rec)
			tb.release(e.rec)
			delete(model, k)
		}
		if step%300 == 0 {
			check(step)
		}
	}
	check(30000)
	if tb.gdepth < 2 {
		t.Fatalf("%d entries and a directory of depth %d: the test needs splits", tb.n, tb.gdepth)
	}
}

// TestDNATIndexSplitsFarAboveTheDirectory: a shard fills, and then the half
// of its sessions whose hash starts with a zero bit expires, while the other
// half stays. The emptied half is joined into one segment that sits several
// levels above a directory the other half keeps deep, and many directory
// entries name it. Then that half fills again: the shallow segment splits,
// and its halves split, each time over a span of several entries. Every
// session is found throughout and the directory stays consistent.
func TestDNATIndexSplitsFarAboveTheDirectory(t *testing.T) {
	const shard = 7
	s := NewLBDNATStore()
	s.seed = 0x5eed // the keys below are chosen by their hash
	s.SetLimit(1 << 22)
	sh := &s.shards[shard]
	next := uint32(0)
	// key returns the next key of the shard, and whether its hash starts
	// with a one; with low set, only keys whose hash starts with a zero.
	key := func(low bool) (natSessKey, bool) {
		for {
			next++
			k := natSessKey{proto: protoTCP, srcA: 0x0a000001, dstA: next, srcP: 8080, dstP: 4000}
			ka, kb := dnatPack(k)
			h := dnatHash(s.seed, ka, kb)
			if dnatShardOf(h) != shard {
				continue
			}
			if top := uint32(h)>>31 == 1; !low || !top {
				return k, top
			}
		}
	}
	now := int64(1000 * dnatCapSec)
	live := map[natSessKey]bool{}
	var upper []natSessKey
	for i := 0; i < 40000; i++ {
		k, top := key(false)
		if s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now) != lbDNATOK {
			t.Fatal("refused")
		}
		if top {
			upper = append(upper, k)
			live[k] = true
		}
	}
	now += 100 * dnatCapSec
	for _, k := range upper {
		s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now) // the upper half stays
	}
	now += 30 * dnatCapSec
	for i := 0; i < 4000; i++ {
		s.expireShard(shard, now, 1<<30)
	}
	dnatCheckStore(t, s, true)
	shallow := uint8(255)
	for _, sg := range sh.t.dir {
		if sg.depth < shallow {
			shallow = sg.depth
		}
	}
	if sh.t.gdepth < shallow+2 {
		t.Fatalf("directory depth %d, shallowest segment %d: the test needs a segment two levels above the directory", sh.t.gdepth, shallow)
	}
	for i := 0; i < 30000; i++ {
		k, _ := key(true)
		if s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now) != lbDNATOK {
			t.Fatal("refused")
		}
		live[k] = true
		if i%500 == 0 {
			dnatCheckStore(t, s, true)
		}
	}
	dnatCheckStore(t, s, true)
	for k := range live {
		if _, ok := s.lookup(k); !ok {
			t.Fatalf("session %+v is lost", k)
		}
	}
	if int(sh.t.n) != len(live) {
		t.Fatalf("%d sessions in the shard, want %d", sh.t.n, len(live))
	}
}

// TestDNATIndexSplitsAndJoins: one shard takes thousands of sessions. Its
// index goes from one small segment to a directory of several, no insertion
// moving more than one segment; when the sessions have expired the expiry
// walk brings it back to one small segment and all but the spare chunk are
// gone.
func TestDNATIndexSplitsAndJoins(t *testing.T) {
	const n = 9000
	s := NewLBDNATStore()
	keys := dnatKeysInShards(s, n, func(sh int) bool { return sh == 3 })
	now := int64(1000 * dnatCapSec)
	tb := &s.shards[3].t
	for i, k := range keys {
		if s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now) != lbDNATOK {
			t.Fatalf("session %d refused", i)
		}
		if i%2 == 0 {
			s.reverse(k, tcpFlagSYN|tcpFlagACK, now)
		}
	}
	dnatCheckStore(t, s, true)
	if tb.gdepth < 2 || len(tb.chunks) < n/dnatChunkRecs {
		t.Fatalf("after %d sessions the shard's directory has depth %d and %d chunks", n, tb.gdepth, len(tb.chunks))
	}
	for _, sg := range tb.dir {
		if len(sg.slots) > dnatSegMaxSlots {
			t.Fatalf("a segment of %d slots, larger than a split leaves", len(sg.slots))
		}
	}
	for i, k := range keys {
		if _, _, ok := s.reverse(k, tcpFlagACK, now); !ok {
			t.Fatalf("session %d is not found after the index grew", i)
		}
	}
	// Everything expires; the walk removes the sessions and tidies as it goes.
	later := now + lbDNATTCPIdleNs + dnatCapSec
	for pass := 0; s.Active() > 0 && pass < 10*n; pass++ {
		s.Expire(later, 1<<20, time.Time{})
	}
	for pass := 0; pass < 4096; pass++ {
		s.Expire(later, 1, time.Time{}) // nothing left: each call still tidies the shards it visits
	}
	dnatCheckStore(t, s, true)
	if s.Active() != 0 || tb.gdepth != 0 || len(tb.dir[0].slots) != dnatSegMinSlots {
		t.Fatalf("after expiry: %d sessions, directory depth %d, first segment %d slots, want an empty index of one small segment",
			s.Active(), tb.gdepth, len(tb.dir[0].slots))
	}
	if got := len(tb.chunks) - tb.nilled; got > dnatSpareChunks {
		t.Fatalf("after expiry the shard still holds %d chunks, want at most the %d spare", got, dnatSpareChunks)
	}
}

// TestDNATChunksGoAndComeUnderTheWalks: the expiry walk and the reclaim
// probe have stopped in the middle of a shard's lists. Sessions around them
// expire and are evicted until whole chunks are let go of, and new sessions
// fill chunks again, several times over. The marks always rest on sessions
// of their lists, and in the end every session is found by the walk.
func TestDNATChunksGoAndComeUnderTheWalks(t *testing.T) {
	const per = 3 * dnatChunkRecs
	s := NewLBDNATStore()
	s.SetLimit(per)
	keys := dnatKeysInShards(s, 8*per, func(sh int) bool { return sh == 5 })
	now := int64(1000 * dnatCapSec)
	next := 0
	fill := func(answer bool) {
		t.Helper()
		for s.Active() < per {
			k := keys[next%len(keys)]
			next++
			if s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now) != lbDNATOK {
				t.Fatalf("a session was refused with room in the store")
			}
			if answer && next%3 != 0 {
				s.reverse(k, tcpFlagSYN|tcpFlagACK, now)
			}
		}
	}
	for round := 0; round < 6; round++ {
		fill(true)
		dnatCheckStore(t, s, true)
		// The walk stops inside both lists; the reclaim probe inside the
		// protected one.
		s.expireShard(5, now, 40)
		s.cap.pressure.Lock()
		s.cap.rot = 5
		s.reclaim(now)
		s.cap.pressure.Unlock()
		dnatCheckStore(t, s, true)
		// Unanswered sessions make way for new ones (pressure), from under
		// the walk's mark.
		now += 2 * dnatCapSec
		for i := 0; i < 60; i++ {
			k := keys[next%len(keys)]
			next++
			if s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now) != lbDNATOK {
				t.Fatalf("round %d: no unanswered session made way", round)
			}
		}
		dnatCheckStore(t, s, true)
		// Then everything but the newest goes silent and expires, a visit at
		// a time: chunks empty and are let go of while the marks move.
		now += lbDNATIdleNs + dnatCapSec
		for i := 0; i < 20; i++ {
			s.forward(keys[(next-1-i)%len(keys)], dnatCapVIP, 80, tcpFlagACK, now) // keep twenty alive
		}
		for s.Active() > 20 {
			if v, _ := s.expireShard(5, now, 16); v == 0 {
				t.Fatalf("round %d: the walk found nothing with %d sessions left", round, s.Active())
			}
			dnatCheckStore(t, s, true)
		}
		tb := &s.shards[5].t
		if got := len(tb.chunks) - tb.nilled; got > 20/1+dnatSpareChunks+1 {
			t.Fatalf("round %d: 20 sessions left in %d chunks", round, got)
		}
		now += dnatCapSec
	}
}

// TestDNATStoreGrowsAndShrinksUnderLoad: creators, backends, lookups and the
// expiry walk all run while the population of a few shards climbs into the
// thousands and falls to nothing, again and again, so that segments double,
// split, halve and join and chunks come and go under them. Whenever they are
// held still the whole store is consistent, and no packet of a session that
// was never removed is ever refused.
func TestDNATStoreGrowsAndShrinksUnderLoad(t *testing.T) {
	const (
		workers = 6
		perW    = 2500
		rounds  = 6
	)
	s := NewLBDNATStore()
	keys := dnatKeysInShards(s, workers*perW, func(sh int) bool { return sh < 4 })
	var clock atomic.Int64
	clock.Store(1000 * dnatCapSec)
	for round := 0; round < rounds; round++ {
		var wg sync.WaitGroup
		var stop atomic.Bool
		wg.Add(1)
		go func() { // the expiry walk, with nothing to remove while the creators run
			defer wg.Done()
			for !stop.Load() {
				s.Expire(clock.Load(), 512, time.Time{})
			}
		}()
		var cw sync.WaitGroup
		for w := 0; w < workers; w++ {
			cw.Add(1)
			go func() {
				defer cw.Done()
				mine := keys[w*perW : (w+1)*perW]
				for i, k := range mine {
					now := clock.Load()
					if s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now) != lbDNATOK {
						t.Errorf("round %d: a new session was refused", round)
						return
					}
					if i%2 == 0 {
						if _, _, ok := s.reverse(k, tcpFlagSYN|tcpFlagACK, now); !ok {
							t.Errorf("round %d: a session was not there for its reply", round)
							return
						}
					}
					if j := i / 2; j < i {
						if s.forward(mine[j], dnatCapVIP, 80, tcpFlagACK, now) != lbDNATOK {
							t.Errorf("round %d: a packet of an existing session was refused", round)
							return
						}
					}
				}
			}()
		}
		cw.Wait()
		stop.Store(true)
		wg.Wait()
		if t.Failed() {
			return
		}
		dnatCheckStore(t, s, true)
		if got := s.Active(); got != workers*perW {
			t.Fatalf("round %d: %d sessions, want %d", round, got, workers*perW)
		}
		if tb := &s.shards[0].t; tb.gdepth == 0 {
			t.Fatalf("round %d: %d sessions in a shard and its index never split", round, tb.n)
		}
		// Everything expires while the backends keep asking.
		later := clock.Add(lbDNATTCPIdleNs + dnatCapSec)
		stop.Store(false)
		for w := 0; w < 2; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; !stop.Load(); i++ {
					s.reverse(keys[(i*7+w)%len(keys)], tcpFlagACK, later-lbDNATTCPIdleNs-2*dnatCapSec) // an old stamp: it refreshes nothing
				}
			}()
		}
		for s.Active() > 0 {
			s.Expire(later, 4096, time.Time{})
		}
		for i := 0; i < 2000; i++ {
			s.Expire(later, 1, time.Time{})
		}
		stop.Store(true)
		wg.Wait()
		dnatCheckStore(t, s, true)
		if tb := &s.shards[0].t; tb.gdepth != 0 {
			t.Fatalf("round %d: the emptied shard's directory still has depth %d", round, tb.gdepth)
		}
		clock.Add(dnatCapSec)
	}
}

// TestDNATMemoryFollowsThePopulation: a population of sessions lives in one
// set of shards, expires, and its successor lives in another set, round
// after round. What the store keeps when a round has expired and the walk
// has been by is a spare chunk and a small segment per shard, not the peak
// of every shard it ever used; while a round lives, what it keeps is that
// round's.
func TestDNATMemoryFollowsThePopulation(t *testing.T) {
	const pop = 24000
	s := NewLBDNATStore()
	now := int64(1000 * dnatCapSec)
	kept := func() (chunks, slots int) {
		for i := range s.shards {
			sh := &s.shards[i]
			sh.mu.RLock()
			chunks += len(sh.t.chunks) - sh.t.nilled
			seen := map[*dnatSeg]bool{}
			for _, sg := range sh.t.dir {
				if !seen[sg] {
					seen[sg] = true
					slots += len(sg.slots)
				}
			}
			sh.mu.RUnlock()
		}
		return chunks, slots
	}
	for round := 0; round < 8; round++ {
		lo := (round * 37) % 240
		keys := dnatKeysInShards(s, pop, func(sh int) bool { return sh >= lo && sh < lo+16 })
		for _, k := range keys {
			if s.forward(k, dnatCapVIP, 80, tcpFlagSYN, now) != lbDNATOK {
				t.Fatalf("round %d: refused", round)
			}
		}
		chunks, slots := kept()
		// The round's records, a spare chunk per shard, and the chunk each
		// of the sixteen busy shards is filling; index slots at 35 to 70%.
		if maxChunks := pop/dnatChunkRecs + lbDNATShards*dnatSpareChunks + 16 + 1; chunks > maxChunks {
			t.Fatalf("round %d: %d chunks for %d sessions, want at most %d", round, chunks, pop, maxChunks)
		}
		if maxSlots := pop*10/3 + lbDNATShards*dnatSegMinSlots; slots > maxSlots {
			t.Fatalf("round %d: %d index slots for %d sessions, want at most %d", round, slots, pop, maxSlots)
		}
		now += lbDNATIdleNs + dnatCapSec
		for s.Active() > 0 {
			s.Expire(now, 1<<20, time.Time{})
		}
		for i := 0; i < 40*lbDNATShards; i++ {
			s.Expire(now, 1, time.Time{})
		}
		chunks, slots = kept()
		if chunks > lbDNATShards*dnatSpareChunks || slots > lbDNATShards*dnatSegMinSlots {
			t.Fatalf("round %d, all expired: the store keeps %d chunks and %d index slots, want at most %d and %d",
				round, chunks, slots, lbDNATShards*dnatSpareChunks, lbDNATShards*dnatSegMinSlots)
		}
		dnatCheckStore(t, s, true)
	}
}

// TestDNATShardDistribution: the hash that chooses a DNAT session's shard
// spreads what a load balancer sees: one backend, clients and their ports in
// every regular pattern. For each layout, under each of four seeds, the
// fullest shard holds at most 1.5 times the mean and every value of the low
// bits is taken.
func TestDNATShardDistribution(t *testing.T) {
	const backend = 0x0a2a0105
	layouts := []struct {
		name string
		n    int
		key  func(i int) natSessKey // the reverse key: the backend first, then the client
	}{
		{"clients counting up, fixed ports", 65536, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: backend, dstA: 0x0a000000 + uint32(i), srcP: 8080, dstP: 40000}
		}},
		{"clients and ports counting up", 60000, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: backend, dstA: 0x0a000000 + uint32(i), srcP: 443, dstP: uint16(1024 + i)}
		}},
		{"one client, ports counting up", 28000, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: backend, dstA: 0x0a000007, srcP: 443, dstP: uint16(32768 + i)}
		}},
		{"clients 256 apart", 65536, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: backend, dstA: 0x0a000001 + uint32(i)<<8, srcP: 80, dstP: 40000}
		}},
		{"one address at both ends", 60000, func(i int) natSessKey {
			return natSessKey{proto: protoUDP, srcA: backend, dstA: backend, srcP: 53, dstP: uint16(1 + i)}
		}},
		{"250 backends, 262 clients each, one port", 65500, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a2a0100 + uint32(i%250), dstA: 0x0a000007, srcP: 8080, dstP: uint16(32768 + i/250)}
		}},
		{"250 clients to 250 backends, fixed ports", 62500, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: 0x0a2a0100 + uint32(i/250), dstA: 0x0a2a0000 + uint32(i%250), srcP: 8080, dstP: 40000}
		}},
		{"clients counting up, ports in steps of 7", 60000, func(i int) natSessKey {
			return natSessKey{proto: protoTCP, srcA: backend, dstA: 0x0a000000 + uint32(i), srcP: 80, dstP: uint16(1024 + 7*i)}
		}},
		{"TCP and UDP of the same clients", 60000, func(i int) natSessKey {
			return natSessKey{proto: uint8(6 + 11*(i&1)), srcA: backend, dstA: 0x0a000000 + uint32(i/2), srcP: 53, dstP: 40000}
		}},
	}
	// Fixed seeds: the test says the same thing every time it runs. Every
	// layout has at least 28000 keys, so a fair hash puts the fullest of
	// 256 shards at 1.2 to 1.35 times the mean, and 1.5 is more than five
	// standard deviations out.
	seeds := []uint64{0, 1, 137, 0x9e3779b97f4a7c15}
	for _, l := range layouts {
		for _, seed := range seeds {
			var count [lbDNATShards]int
			var low [2048]bool
			for i := 0; i < l.n; i++ {
				ka, kb := dnatPack(l.key(i))
				h := dnatHash(seed, ka, kb)
				count[dnatShardOf(h)]++
				low[uint32(h)&2047] = true
			}
			worst, used, lows := 0, 0, 0
			for _, n := range count {
				if n > worst {
					worst = n
				}
				if n > 0 {
					used++
				}
			}
			for _, b := range low {
				if b {
					lows++
				}
			}
			ratio := float64(worst) / (float64(l.n) / lbDNATShards)
			if ratio > 1.5 || used != lbDNATShards {
				t.Errorf("%s, seed %#x: fullest shard %.2f x mean, %d of %d shards used", l.name, seed, ratio, used, lbDNATShards)
			}
			// The low bits, which place a session inside a segment, are
			// spread as well.
			if lows != 2048 {
				t.Errorf("%s, seed %#x: the low 11 bits of the hash take %d of 2048 values", l.name, seed, lows)
			}
		}
	}
}
