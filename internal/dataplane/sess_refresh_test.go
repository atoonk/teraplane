package dataplane

// The order of a shard's list of answered datagram flows: a flow that talks
// goes back to the tail every sessDatagramRefreshNs (sessCap.refresh), and
// the expiry walk goes over the list in passes of the list's length.

import (
	"sync"
	"testing"
)

// refreshFlows returns n connection numbers of a protocol, from start on,
// whose sessions are all in one shard, and that shard.
func refreshFlows(tb *batchTable, proto uint8, n, start int) (ids []int, idx int) {
	idx = tb.shardOfP(proto, start)
	for i := start; len(ids) < n; i++ {
		if tb.shardOfP(proto, i) == idx {
			ids = append(ids, i)
		}
	}
	return ids, idx
}

// refreshOthers puts n TCP connections that nobody answers in shard idx,
// beside the flows under test, and returns their numbers: another list of
// the shard for the expiry walk to go over.
func refreshOthers(tb *batchTable, idx, n int, now int64) (ids []int) {
	for i := 1 << 22; len(ids) < n; i++ {
		if tb.shardOfP(protoTCP, i) == idx {
			ids = append(ids, i)
			tb.pkt(protoTCP, i, false, fSYN, now)
		}
	}
	return ids
}

// refreshOrder requires a shard's datagram list to be these connections,
// head first.
func refreshOrder(t *testing.T, tb *batchTable, proto uint8, idx int, what string, want ...int) {
	t.Helper()
	got, _ := tb.dgrams(idx)
	ok := len(got) == len(want)
	for k := 0; ok && k < len(want); k++ {
		_, _, _, ident, _ := tb.look(proto, want[k])
		ok = got[k] == ident
	}
	if !ok {
		t.Fatalf("%s, %s: the shard's list of %d flows is not in the order %v", tb.name, what, len(got), want)
	}
}

func refreshStamp(tb *batchTable, proto uint8, i int) int64 {
	_, _, stamp, _, _ := tb.look(proto, i)
	return stamp
}

// TestDatagramRefreshAtFiveSeconds: an answered flow stays where it is on
// its list while its packets come within five seconds of when it was put
// there, and goes to the tail on the first packet at five seconds or later,
// from either side. The flow at the tail, and a flow alone in its shard,
// are stamped where they are. A packet that carries an earlier time moves
// nothing and stamps nothing.
func TestDatagramRefreshAtFiveSeconds(t *testing.T) {
	if sessDatagramRefreshNs != 5e9 {
		t.Fatalf("a talking flow goes back to the tail after %d ns, want five seconds", sessDatagramRefreshNs)
	}
	for _, proto := range []uint8{protoUDP, protoICMP} {
		// Tables of their own for each protocol: the shards under test hold
		// the flows of this run and no others.
		for _, tb := range batchTables(1 << 16) {
			if proto == protoICMP && tb.dnat != nil {
				continue // the load balancer has no ICMP sessions
			}
			ids, idx := refreshFlows(tb, proto, 3, 0)
			a, b, c := ids[0], ids[1], ids[2]
			const t0 = int64(100e9)
			for _, i := range ids {
				if !tb.pkt(proto, i, false, 0, t0) || !tb.pkt(proto, i, true, 0, t0) {
					t.Fatalf("%s: flow %d not answered", tb.name, i)
				}
			}
			refreshOrder(t, tb, proto, idx, "answered in turn", a, b, c)

			tb.pkt(proto, a, false, 0, t0+sessDatagramRefreshNs-1)
			refreshOrder(t, tb, proto, idx, "a packet a nanosecond before five seconds", a, b, c)
			if got := refreshStamp(tb, proto, a); got != t0 {
				t.Fatalf("%s: a packet inside five seconds stamped the flow %d, was %d", tb.name, got, t0)
			}
			tb.pkt(proto, a, false, 0, t0+sessDatagramRefreshNs)
			refreshOrder(t, tb, proto, idx, "a packet at five seconds", b, c, a)
			if got := refreshStamp(tb, proto, a); got != t0+sessDatagramRefreshNs {
				t.Fatalf("%s: the moved flow is stamped %d, want the packet's time", tb.name, got)
			}
			tb.pkt(proto, b, true, 0, t0+sessDatagramRefreshNs+1)
			refreshOrder(t, tb, proto, idx, "a packet back just after five seconds", c, a, b)

			// The tail: stamped, not moved.
			tb.pkt(proto, b, false, 0, t0+2*sessDatagramRefreshNs+1)
			refreshOrder(t, tb, proto, idx, "a packet for the flow at the tail", c, a, b)
			if got := refreshStamp(tb, proto, b); got != t0+2*sessDatagramRefreshNs+1 {
				t.Fatalf("%s: the flow at the tail is stamped %d, want the packet's time", tb.name, got)
			}
			// An earlier time than the flow's stamp, from a slower worker.
			before := refreshStamp(tb, proto, a)
			tb.pkt(proto, a, true, 0, t0)
			tb.pkt(proto, a, false, 0, before+sessDatagramRefreshNs-1)
			refreshOrder(t, tb, proto, idx, "packets with an earlier time, and inside five seconds", c, a, b)
			if got := refreshStamp(tb, proto, a); got != before {
				t.Fatalf("%s: a packet with an earlier time stamped the flow %d, was %d", tb.name, got, before)
			}

			// Alone in its shard.
			one := ids[2] + 1
			for tb.shardOfP(proto, one) == idx {
				one++
			}
			oneIdx := tb.shardOfP(proto, one)
			tb.pkt(proto, one, false, 0, t0)
			tb.pkt(proto, one, true, 0, t0)
			tb.pkt(proto, one, true, 0, t0+sessDatagramRefreshNs)
			refreshOrder(t, tb, proto, oneIdx, "a flow alone in its shard", one)
			if got := refreshStamp(tb, proto, one); got != t0+sessDatagramRefreshNs {
				t.Fatalf("%s: the only flow of a shard is stamped %d, want the packet's time", tb.name, got)
			}
			tb.check(t)
			if st := tb.stats(); st.Created != uint64(st.Active) || st.Evicted+st.Expired+st.Replaced != 0 {
				t.Fatalf("%s: a move to the tail changed the counters: %+v", tb.name, st)
			}
		}
	}
}

// TestPolicyRefreshByTwoWorkersIsOneMove: two packets of one flow, on two
// workers, both find the flow due for the tail. The one that gets the write
// lock first moves it; the other finds it placed just now and moves
// nothing. Each packet is counted once.
func TestPolicyRefreshByTwoWorkersIsOneMove(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	const t0 = int64(100e9)
	keys := func(i uint32) (natSessKey, natSessKey) {
		return natSessKey{proto: protoUDP, srcA: i, dstA: 9, srcP: 1000, dstP: 53},
			natSessKey{proto: protoUDP, srcA: 9, dstA: i, srcP: 53, dstP: 1000}
	}
	fk, rk := keys(1)
	other := uint32(2)
	for o, _ := keys(other); ct.shardOf(o) != ct.shardOf(fk); o, _ = keys(other) {
		other++
	}
	ofk, ork := keys(other)
	for _, k := range [][2]natSessKey{{fk, rk}, {ofk, ork}} {
		ct.Open(protoUDP, k[0].srcA, 9, 1000, 53, 0, 1, t0, 60, 0)
		ct.seen(k[1], t0, 60, 0)
	}
	se := ct.session(fk)
	counted := se.fwd.pkts + se.rev.pkts
	first, second := t0+sessDatagramRefreshNs, t0+sessDatagramRefreshNs+7
	inside := false
	ct.betweenLocks = func() {
		if !inside {
			inside = true
			// The other worker's packet, while this one waits for the lock.
			if ct.seen(rk, first, 60, 0) != polSeenYes {
				t.Error("the other worker's packet found no session")
			}
		}
	}
	if ct.seen(fk, second, 60, 0) != polSeenYes || !inside {
		t.Fatalf("the packet found no session, or never waited for the write lock (%v)", inside)
	}
	ct.betweenLocks = nil
	sh := ct.shard(fk)
	if se.links.stamp != first || sh.own.lists[sessListDatagram].tail != se {
		t.Fatalf("the flow is stamped %d, want the first mover's %d, and at the tail", se.links.stamp, first)
	}
	if got := se.fwd.pkts + se.rev.pkts - counted; got != 2 {
		t.Fatalf("the two packets were counted as %d", got)
	}
	polCheckTable(t, ct, true)
}

// TestDatagramMarksFollowAMove: the search's mark rests on a flow that a
// packet moves to the tail, and later on one that expires: each time the
// mark goes to the flow that came after it.
func TestDatagramMarksFollowAMove(t *testing.T) {
	for _, tb := range batchTables(1 << 16) {
		ids, idx := refreshFlows(tb, protoUDP, 3, 0)
		a, b, c := ids[0], ids[1], ids[2]
		const t0 = int64(100e9)
		for _, i := range ids {
			tb.pkt(protoUDP, i, false, 0, t0)
			tb.pkt(protoUDP, i, true, 0, t0)
		}
		ident := func(i int) any { _, _, _, id, _ := tb.look(protoUDP, i); return id }
		tb.markAt(protoUDP, a)
		tb.pkt(protoUDP, a, false, 0, t0+sessDatagramRefreshNs)
		refreshOrder(t, tb, protoUDP, idx, "the marked flow moved", b, c, a)
		if _, mark := tb.dgrams(idx); mark != ident(b) {
			t.Fatalf("%s: the mark did not go to the flow after the one that moved", tb.name)
		}
		// c expires; the other two talked a moment before.
		late := t0 + int64(10000e9)
		tb.markAt(protoUDP, c)
		tb.pkt(protoUDP, a, false, 0, late)
		tb.pkt(protoUDP, b, false, 0, late)
		tb.expire(late)
		refreshOrder(t, tb, protoUDP, idx, "the marked flow expired", a, b)
		if _, mark := tb.dgrams(idx); mark != ident(a) {
			t.Fatalf("%s: the mark did not go to the flow after the one that expired", tb.name)
		}
		tb.check(t)
	}
}

// TestExpiryComesBackToAFlowBehindIt: a shard's list of 300 answered flows,
// and forty connections nobody answers on another of its lists. The last of
// the flows falls silent; the others go on talking and move to the tail,
// ahead of the walk, faster than the walk looks at them. The walk still
// comes back: a pass is as many flows as the list held when it began, and
// then it starts at the head again, so the silent flow is gone within a
// pass of its idle limit, and nothing else is. The same in a
// table over a lowered limit, and after the list was emptied and filled
// again.
func TestExpiryComesBackToAFlowBehindIt(t *testing.T) {
	const flows = 300
	for _, lowered := range []bool{false, true} {
		for _, tb := range batchTables(1 << 16) {
			idle := int64(lbDNATIdleNs)
			if tb.dnat == nil {
				idle = natDefIdleUDPNs
			}
			ids, idx := refreshFlows(tb, protoUDP, flows, 0)
			now := int64(100e9)
			for round := 0; round < 2; round++ {
				for _, i := range ids {
					if !tb.pkt(protoUDP, i, false, 0, now) || !tb.pkt(protoUDP, i, true, 0, now) {
						t.Fatalf("%s: flow %d not answered", tb.name, i)
					}
				}
				others := refreshOthers(tb, idx, 40, now)
				if lowered {
					tb.setLimit(flows / 2)
				}
				silent := ids[flows-1]
				if v, _ := tb.visit(idx, now); v < sessExpireBase {
					t.Fatalf("%s: a visit to a list of %d flows looked at %d", tb.name, flows, v)
				}
				quiet := now
				gone, looked := int64(-1), 0
				for sec := int64(1); sec <= (idle+60e9)/1e9; sec++ {
					now = quiet + sec*1e9
					for _, i := range ids {
						if i != silent {
							tb.pkt(protoUDP, i, sec%2 == 0, 0, now)
						}
					}
					for _, i := range others {
						tb.pkt(protoTCP, i, false, fSYN, now) // the SYN again
					}
					v, _ := tb.visit(idx, now)
					looked += v
					if _, _, _, _, ok := tb.look(protoUDP, silent); !ok {
						gone = now - quiet
						break
					}
				}
				// A visit looks at sixteen flows, fewer only where a pass ends.
				if looked < int(gone/1e9)*sessExpireBase*3/4 {
					t.Fatalf("%s: %d visits looked at %d flows of a list of %d", tb.name, gone/1e9, looked, flows)
				}
				// A pass is 300 flows at sixteen a visit: nineteen visits.
				if gone < 0 || gone <= idle || gone > idle+25e9 {
					t.Fatalf("%s (lowered limit %v, round %d): the silent flow went after %d s, want within 25 s of its idle limit of %d s",
						tb.name, lowered, round, gone/1e9, idle/1e9)
				}
				if st := tb.stats(); st.Active != flows-1+len(others) || st.Unanswered != len(others) {
					t.Fatalf("%s: %+v, want only the silent flow gone", tb.name, st)
				}
				tb.setLimit(1 << 16)
				tb.check(t)
				// Empty the list, and fill it again for the second round.
				now += int64(100000e9)
				tb.expire(now)
				if tb.active() != 0 {
					t.Fatalf("%s: %d sessions left after everything expired", tb.name, tb.active())
				}
			}
		}
	}
}

// TestRefreshUnderEverythingElse: packets of the same answered flows from
// several workers at once, so that moves to the tail meet each other, the
// expiry walk, new sessions that make flows give way in a full table, and
// connections that end and are opened again on the same tuple. The clock is
// the test's: it moves a second a round, and in every round each goroutine
// does its fixed share at that time, all at once. For 150 rounds new
// sessions press on the table; for 350 more only the talkers and the expiry
// walk go on, past every idle limit. So the run has, whatever the machine
// does with the goroutines, flows that moved, silent flows that made way,
// tuples that were taken over and sessions that expired, and it is required
// to. For the race detector; at rest the lists, the marks, the bitmap and
// the counters are whole.
func TestRefreshUnderEverythingElse(t *testing.T) {
	const flows, limit, workers = 1024, 1536, 4
	const rounds, pressed = 500, 150
	for _, tb := range batchTables(limit) {
		const t0 = int64(100e9)
		for i := 0; i < flows; i++ {
			tb.pkt(protoUDP, i, false, 0, t0)
			tb.pkt(protoUDP, i, true, 0, t0)
		}
		var after SessTableStats // when the pressure ends
		for r := 1; r <= rounds; r++ {
			now := t0 + int64(r)*1e9
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() { // the talkers: a quarter of the talking half each, and 32 flows all of them
					defer wg.Done()
					for i := 0; i < flows/2; i++ {
						if i < 32 || i%workers == w {
							tb.pkt(protoUDP, i, (r+i)%2 == 0, 0, now)
						}
					}
				}()
			}
			wg.Add(1)
			go func() { defer wg.Done(); tb.expireOnce(now, 512) }() // the expiry walk
			if r <= pressed {
				wg.Add(2)
				go func() { // new answered flows into a table that fills: the silent half gives way
					defer wg.Done()
					for n := 0; n < 8; n++ {
						if id := 1<<20 + r*8 + n; tb.pkt(protoUDP, id, false, 0, now) {
							tb.pkt(protoUDP, id, true, 0, now)
						}
					}
				}()
				go func() { // connections that end and start over on their tuple
					defer wg.Done()
					for n := 0; n < 4; n++ {
						if i := 1<<24 + n; tb.pkt(protoTCP, i, false, fSYN, now) {
							tb.pkt(protoTCP, i, true, fSYNACK, now)
							tb.pkt(protoTCP, i, false, fACK, now)
							tb.pkt(protoTCP, i, false, fRST, now)
						}
					}
				}()
			}
			wg.Wait()
			if r == pressed {
				after = tb.stats()
			}
		}
		st := tb.stats()
		if st.Created != uint64(st.Active)+st.Expired+st.Evicted+st.Replaced || st.Active > limit {
			t.Fatalf("%s: %+v: created != active + expired + evicted + replaced, or over the limit", tb.name, st)
		}
		moved := 0
		for i := 0; i < flows/2; i++ {
			if list, _, stamp, _, ok := tb.look(protoUDP, i); ok && list == sessListDatagram && stamp > t0+int64(rounds-10)*1e9 {
				moved++
			}
		}
		if moved != flows/2 || after.EvictedDatagrams == 0 || after.Replaced == 0 || st.Expired == after.Expired || st.Active != flows/2 {
			t.Fatalf("%s: %d of %d talking flows at the tail in the last ten seconds; when the pressure ended %+v, at the end %+v: want every talker moved, silent flows that made way, tuples taken over, and everything silent expired",
				tb.name, moved, flows/2, after, st)
		}
		tb.check(t)
	}
}

// TestPolicyActivityTimeNeverGoesBack: a table of one, holding an answered
// flow. Worker A's packet at 6.000 s finds the flow due for the tail and
// lets go of the read lock; worker B's packet of the same direction, at
// 6.001 s, moves the flow; A takes the write lock, finds the flow placed and
// moves nothing. A's earlier time must not become the flow's last packet:
// thirty seconds after 6.000 s the flow has been silent for 29.999 s and a
// new connection does not take its place; a millisecond later it does. And
// its idle limit counts from 6.001 s. For a UDP flow and for the record of
// TCP fragments going one way.
func TestPolicyActivityTimeNeverGoesBack(t *testing.T) {
	const sec, ms = int64(1e9), int64(1e6)
	for _, frag := range []bool{false, true} {
		for _, expire := range []bool{false, true} {
			ct := NewPolConntrack(0, 0)
			ct.SetLimit(1)
			fk := natSessKey{proto: protoUDP, srcA: 1, dstA: 9, srcP: 1000, dstP: 53}
			if frag {
				fk = natSessKey{proto: protoTCP, srcA: 1, dstA: 9}
				// A record whose fragments keep coming: one at 0, one a
				// second later.
				if ct.OpenFragment(1, 9, 0, 1, 0, 60) != PolOpenCreated || ct.seen(fk, sec, 60, 0) != polSeenYes {
					t.Fatal("no fragment record")
				}
			} else {
				ct.Open(protoUDP, 1, 9, 1000, 53, 0, 1, 0, 60, 0)
				ct.seen(natSessKey{proto: protoUDP, srcA: 9, dstA: 1, srcP: 53, dstP: 1000}, 0, 60, 0)
			}
			se := ct.session(fk)
			if se == nil || se.list != sessListDatagram {
				t.Fatalf("fragment %v: %+v, want a session on the datagram list", frag, se)
			}
			inside := false
			ct.betweenLocks = func() {
				if !inside {
					inside = true
					ct.seen(fk, 6*sec+ms, 60, 0) // worker B
				}
			}
			if ct.seen(fk, 6*sec, 60, 0) != polSeenYes || !inside { // worker A
				t.Fatalf("fragment %v: worker A's packet found no session, or took no second lock (%v)", frag, inside)
			}
			ct.betweenLocks = nil
			if got := se.lastSeen(); got != 6*sec+ms {
				t.Fatalf("fragment %v: the session was last seen at %d ms, want worker B's 6001", frag, got/ms)
			}
			if expire {
				idle := ct.idleNs(se)
				ct.sweep(6*sec + ms + idle)
				if ct.Active() != 1 {
					t.Fatalf("fragment %v: the session expired at its idle limit counted from the earlier packet", frag)
				}
				ct.sweep(6*sec + ms + idle + 1)
				if ct.Active() != 0 {
					t.Fatalf("fragment %v: the session is still there past its idle limit", frag)
				}
				continue
			}
			open := func(i uint32, now int64) PolOpenResult {
				return ct.Open(protoTCP, i, 9, 2000, 80, 0, 1, now, 60, tcpFlagSYN)
			}
			if got := open(2, 36*sec); got != PolOpenFull || ct.session(fk) != se {
				t.Fatalf("fragment %v: a flow silent for 29.999 s made way (Open = %d)", frag, got)
			}
			if got := open(3, 36*sec+ms+sessRetryNs); got != PolOpenCreated || ct.session(fk) != nil {
				t.Fatalf("fragment %v: a flow silent for more than thirty seconds did not make way (Open = %d)", frag, got)
			}
			polCheckTable(t, ct, true)
		}
	}
}

// TestDatagramTailIsStampedWhereItIs: the flow at the tail of its list is
// stamped in place when it falls due, not taken off the list and put on
// again: a search's mark that rests on it stays on it.
func TestDatagramTailIsStampedWhereItIs(t *testing.T) {
	for _, tb := range batchTables(1 << 16) {
		ids, idx := refreshFlows(tb, protoUDP, 3, 0)
		const t0 = int64(100e9)
		for _, i := range ids {
			tb.pkt(protoUDP, i, false, 0, t0)
			tb.pkt(protoUDP, i, true, 0, t0)
		}
		tail := ids[2]
		_, _, _, ident, _ := tb.look(protoUDP, tail)
		tb.markAt(protoUDP, tail)
		tb.pkt(protoUDP, tail, false, 0, t0+sessDatagramRefreshNs)
		refreshOrder(t, tb, protoUDP, idx, "the tail fell due", ids[0], ids[1], tail)
		if _, mark := tb.dgrams(idx); mark != ident || refreshStamp(tb, protoUDP, tail) != t0+sessDatagramRefreshNs {
			t.Fatalf("%s: the mark left the flow at the tail when it was stamped, or it was not stamped", tb.name)
		}
		tb.check(t)
	}
}

// TestSearchGoesBackOnlyToAShardWhoseNextFlowIsSilent: after a search has
// taken a silent flow from a shard, the next search starts at that shard
// again when the flow now at its head has been silent for thirty seconds
// too, at that shard and no other; when the head has been silent for a
// nanosecond less, or is talking, the next search starts at the shard after.
func TestSearchGoesBackOnlyToAShardWhoseNextFlowIsSilent(t *testing.T) {
	const t0 = int64(100e9)
	for _, c := range []struct {
		name  string
		quiet int64 // how long the second flow has been silent when the first makes way
		again bool
	}{
		{"silent for thirty seconds too", sessDatagramIdleNs, true},
		{"silent a nanosecond less", sessDatagramIdleNs - 1, false},
		{"silent for fifteen seconds", 15e9, false},
		{"talking", 1e9, false},
	} {
		for _, tb := range batchTables(3) {
			// Three flows in one shard, well away from shard 0. The first has
			// been silent longest; the second for c.quiet; the third talks.
			start := 0
			for tb.shardOfP(protoUDP, start) < 100 {
				start++
			}
			ids, idx := refreshFlows(tb, protoUDP, 3, start)
			now := t0 + 100e9
			for k, at := range []int64{now - 90e9, now - c.quiet, now - 1e9} {
				tb.pkt(protoUDP, ids[k], false, 0, at)
				tb.pkt(protoUDP, ids[k], true, 0, at)
			}
			refreshOrder(t, tb, protoUDP, idx, "three flows", ids[0], ids[1], ids[2])
			tb.core.dgramRot = idx
			if !tb.open(1<<20, now) {
				t.Fatalf("%s, %s: the first flow did not make way: %+v", tb.name, c.name, tb.stats())
			}
			if _, _, _, _, ok := tb.look(protoUDP, ids[0]); ok {
				t.Fatalf("%s, %s: another flow than the one silent longest made way", tb.name, c.name)
			}
			want := (idx + 1) % sessShards
			if c.again {
				want = idx
			}
			if got := tb.core.dgramRot; got != want {
				t.Fatalf("%s, the next flow %s: the next search starts at shard %d, want %d (the flow was in %d)", tb.name, c.name, got, want, idx)
			}
			tb.check(t)
		}
	}
}

// TestExpiryPassIsTheWholeList: a list of 200 flows of which only the last
// has passed its idle limit, and none moves, with forty connections nobody
// answers on another list of the shard. A pass of the expiry walk is as long
// as the datagram list, whatever the walk looks at of the other list
// between: the last flow is gone when the walk has looked at 200 flows, and
// not left for a pass that started over half way.
func TestExpiryPassIsTheWholeList(t *testing.T) {
	const flows = 200
	for _, tb := range batchTables(1 << 16) {
		idle := int64(lbDNATIdleNs)
		if tb.dnat == nil {
			idle = natDefIdleUDPNs
		}
		ids, idx := refreshFlows(tb, protoUDP, flows, 0)
		const t0 = int64(100e9)
		for _, i := range ids {
			tb.pkt(protoUDP, i, false, 0, t0)
			tb.pkt(protoUDP, i, true, 0, t0)
		}
		last := ids[flows-1]
		for _, i := range ids[:flows-1] {
			tb.pkt(protoUDP, i, false, 0, t0+sessDatagramRefreshNs-1) // a later packet, and no move
		}
		refreshOrder(t, tb, protoUDP, idx, "nobody moved", ids...)
		now := t0 + idle + 1
		others := refreshOthers(tb, idx, 40, now)
		// Sixteen flows a visit: thirteen visits are a pass of 200.
		for visit := 0; visit < (flows+sessExpireBase-1)/sessExpireBase; visit++ {
			if v, _ := tb.visit(idx, now); v == 0 {
				t.Fatalf("%s: a visit looked at nothing", tb.name)
			}
		}
		if _, _, _, _, ok := tb.look(protoUDP, last); ok || tb.active() != flows-1+len(others) {
			t.Fatalf("%s: after a pass the last of %d flows is still there (%d sessions)", tb.name, flows, tb.active())
		}
		tb.check(t)
	}
}
