package dataplane

// The rule of a full table (sess_cap.go, The rule), against both tables:
// which session makes way for a new one, in which order, after how long,
// and which never does.

import (
	"testing"
)

const ruleSec = int64(1e9)

// ruleRig is one table and a clock.
type ruleRig struct {
	t   *testing.T
	tb  *batchTable
	now int64
}

func ruleRigs(t *testing.T, limit int) []*ruleRig {
	var rs []*ruleRig
	for _, tb := range batchTables(limit) {
		rs = append(rs, &ruleRig{t: t, tb: tb, now: 1000 * ruleSec})
	}
	return rs
}

func (r *ruleRig) send(proto uint8, i int, rev bool, flags uint8) bool {
	return r.tb.pkt(proto, i, rev, flags, r.now)
}

// must sends packets of TCP connection i that have to find or get a session.
func (r *ruleRig) must(i int, pkts ...classPkt) {
	r.t.Helper()
	for k, p := range pkts {
		if !r.send(protoTCP, i, p.rev, p.flags) {
			r.t.Fatalf("%s: connection %d: packet %d (flags %#x) had no session (%+v)", r.tb.name, i, k, p.flags, r.tb.stats())
		}
	}
}

var (
	pktSYN    = classPkt{false, fSYN}
	pktSYNACK = classPkt{true, fSYNACK}
	pktACK    = classPkt{false, fACK}
	pktFIN    = classPkt{false, fFIN}
	pktFINr   = classPkt{true, fFIN}
	pktRST    = classPkt{false, fRST}
	pktDATA   = classPkt{false, fDATA}
	pktDATAr  = classPkt{true, fDATA}
)

func (r *ruleRig) unanswered(i int)  { r.t.Helper(); r.must(i, pktSYN) }
func (r *ruleRig) halfOpen(i int)    { r.t.Helper(); r.must(i, pktSYN, pktSYNACK) }
func (r *ruleRig) established(i int) { r.t.Helper(); r.must(i, pktSYN, pktSYNACK, pktACK) }
func (r *ruleRig) halfClosed(i int)  { r.t.Helper(); r.must(i, pktSYN, pktSYNACK, pktACK, pktFIN) }
func (r *ruleRig) closed(i int)      { r.t.Helper(); r.must(i, pktSYN, pktSYNACK, pktACK, pktFIN, pktFINr) }
func (r *ruleRig) reset(i int)       { r.t.Helper(); r.must(i, pktSYN, pktSYNACK, pktACK, pktRST) }

// udp opens UDP flow i; answered says a packet comes back.
func (r *ruleRig) udp(i int, answered bool) {
	r.t.Helper()
	if !r.send(protoUDP, i, false, 0) || (answered && !r.send(protoUDP, i, true, 0)) {
		r.t.Fatalf("%s: UDP flow %d had no session", r.tb.name, i)
	}
}

func (r *ruleRig) hasTCP(i int) bool { _, _, _, _, ok := r.tb.look(protoTCP, i); return ok }
func (r *ruleRig) hasUDP(i int) bool { _, _, _, _, ok := r.tb.look(protoUDP, i); return ok }

// open tries a new TCP connection and reports whether it was admitted.
func (r *ruleRig) open(i int) bool { return r.tb.open(i, r.now) }

// admitted requires new connection i to be admitted in the place of exactly
// the TCP connection gone (or, with gone < 0, of nobody: there was room).
func (r *ruleRig) admitted(i int, gone int, all ...int) {
	r.t.Helper()
	if !r.open(i) {
		r.t.Fatalf("%s: connection %d was refused (%+v)", r.tb.name, i, r.tb.stats())
	}
	for _, o := range all {
		if r.hasTCP(o) != (o != gone) {
			r.t.Fatalf("%s: connection %d was admitted and %d is there = %v; want %d to have made way", r.tb.name, i, o, r.hasTCP(o), gone)
		}
	}
}

func (r *ruleRig) refused(i int) {
	r.t.Helper()
	if r.open(i) {
		r.t.Fatalf("%s: connection %d was admitted to a table with nobody to make way (%+v)", r.tb.name, i, r.tb.stats())
	}
}

// TestRuleOrderOfClasses: a full table holds one session of every kind, all
// of them long enough in their class to make way. New connections take their
// places in the rule's order: the finished connection, the session nobody
// answered, the handshake that was not completed, and then the answered UDP
// flow that has been silent for thirty seconds. The established connection,
// the half-closed one and the answered SCTP association stay, and when nothing
// else is left the new connection is refused.
func TestRuleOrderOfClasses(t *testing.T) {
	const (
		est, halfClosed, finished, unans, halfOpen = 0, 1, 2, 3, 4
		udpFlow, other                             = 0, 0
	)
	for _, r := range ruleRigs(t, 7) {
		// In an order that is not the rule's.
		r.halfOpen(halfOpen)
		r.now++
		r.udp(udpFlow, true)
		r.now++
		r.unanswered(unans)
		r.now++
		r.established(est)
		r.now++
		r.closed(finished)
		r.now++
		r.halfClosed(halfClosed)
		if !r.send(protoSCTP, other, false, 0) || !r.send(protoSCTP, other, true, 0) {
			t.Fatalf("%s: the SCTP association had no session", r.tb.name)
		}
		if st := r.tb.stats(); st.Active != 7 || st.Unanswered != 1 || st.HalfOpen != 1 || st.Finished != 1 || st.AnsweredDatagrams != 1 {
			t.Fatalf("%s: %+v, want seven sessions, one each unanswered, half-open, finished and UDP", r.tb.name, st)
		}
		old := []int{est, halfClosed, finished, unans, halfOpen}
		r.now += 31 * ruleSec
		r.must(halfClosed, pktDATAr) // the open half still carries data
		r.admitted(10, finished, old...)
		r.admitted(11, unans, old[:2]...)
		if r.hasTCP(unans) || !r.hasTCP(halfOpen) || !r.hasTCP(10) {
			t.Fatalf("%s: the second new connection did not take the unanswered session's place", r.tb.name)
		}
		r.admitted(12, halfOpen, est, halfClosed, halfOpen)
		if !r.hasUDP(udpFlow) || !r.hasTCP(10) || !r.hasTCP(11) {
			t.Fatalf("%s: the third new connection took the place of something other than the incomplete handshake", r.tb.name)
		}
		// Now only the UDP flow is left to give, and it is found by a
		// sample that goes round the shards that have such flows.
		tries := 0
		for !r.open(13) {
			if tries++; tries > sessShards {
				t.Fatalf("%s: the silent UDP flow never made way (%+v)", r.tb.name, r.tb.stats())
			}
			r.now += sessRetryNs
		}
		if r.hasUDP(udpFlow) || !r.hasTCP(est) || !r.hasTCP(halfClosed) || !r.hasTCP(10) || !r.hasTCP(11) || !r.hasTCP(12) {
			t.Fatalf("%s: the fourth new connection did not take the UDP flow's place", r.tb.name)
		}
		st := r.tb.stats()
		if st.EvictedFinished != 1 || st.EvictedUnanswered != 1 || st.EvictedHalfOpen != 1 || st.EvictedDatagrams != 1 || st.Evicted != 4 || st.Expired != 0 || st.Replaced != 0 {
			t.Fatalf("%s: %+v, want one eviction from each class", r.tb.name, st)
		}
		// What is left: an established connection, a half-closed one, the
		// SCTP association, and four new connections younger than a second.
		for i := 0; i < 3; i++ {
			r.refused(20 + i)
			r.now += sessRetryNs
		}
		// The new ones, unanswered, make way for each other for as long as
		// anybody asks; the three that stay, stay.
		for i := 0; i < 40; i++ {
			r.now += 2 * ruleSec
			r.must(est, pktDATA)
			r.must(halfClosed, pktDATAr)
			r.send(protoSCTP, other, false, 0)
			if !r.open(30 + i) {
				t.Fatalf("%s: round %d: refused with unanswered sessions two seconds old in the table", r.tb.name, i)
			}
		}
		if !r.hasTCP(est) || !r.hasTCP(halfClosed) {
			t.Fatalf("%s: an established or half-closed connection made way", r.tb.name)
		}
		if _, _, _, _, ok := r.tb.look(protoSCTP, other); !ok {
			t.Fatalf("%s: the answered SCTP association made way", r.tb.name)
		}
		r.tb.check(t)
	}
}

// TestRuleGracePeriods: each ordered class to the nanosecond. A finished
// connection makes way a second after it ended and not before; a session
// nobody answered a second after it was made; a handshake that was answered
// five seconds after the first answer. Before that the next class is asked,
// and when no class has anybody, the new connection is refused.
func TestRuleGracePeriods(t *testing.T) {
	cases := []struct {
		name  string
		make  func(r *ruleRig, i int)
		again classPkt // a packet of its own that changes nothing
		grace int64
	}{
		{"finished by a FIN from each side", (*ruleRig).closed, pktFINr, ruleSec},
		{"finished by a RST", (*ruleRig).reset, pktRST, ruleSec},
		{"unanswered", (*ruleRig).unanswered, pktSYN, ruleSec},
		{"answered, handshake not complete", (*ruleRig).halfOpen, pktSYNACK, 5 * ruleSec},
	}
	for _, c := range cases {
		for _, r := range ruleRigs(t, 2) {
			r.established(0)
			c.make(r, 1)
			entered := r.now
			r.now = entered + c.grace - 1
			r.refused(2)
			if !r.hasTCP(1) {
				t.Fatalf("%s, %s: made way a nanosecond early", r.tb.name, c.name)
			}
			// Its own packets do not make it young again.
			r.must(1, c.again)
			r.now = entered + c.grace
			r.admitted(3, 1, 0, 1)
			r.tb.check(t)
		}
	}
	// With a younger session of an earlier class in the table, the later
	// class gives the victim.
	for _, r := range ruleRigs(t, 3) {
		r.halfOpen(0) // answered at t
		t0 := r.now
		r.now = t0 + 42*ruleSec/10
		r.unanswered(1) // made at t+4.2
		r.now = t0 + 45*ruleSec/10
		r.closed(2) // ended at t+4.5
		r.now = t0 + 475*ruleSec/100
		r.refused(10) // t+4.75: nobody
		r.now = t0 + 5*ruleSec
		r.admitted(11, 0, 0, 1, 2) // t+5: the handshake, five seconds after its answer
		r.now = t0 + 55*ruleSec/10
		r.admitted(12, 2, 1, 2, 11) // t+5.5: the finished one, before the unanswered one made earlier
		r.admitted(13, 1, 1, 11, 12)
		r.tb.check(t)
	}
}

// TestRuleRetransmissionsDoNotRenew: a client that keeps sending its SYN, a
// server that keeps sending its SYN-ACK, and two ends that keep sending
// their FINs and RSTs do not keep their sessions' places. Each makes way at
// the time its class says, counted from the first.
func TestRuleRetransmissionsDoNotRenew(t *testing.T) {
	for _, r := range ruleRigs(t, 4) {
		r.established(0)
		r.unanswered(1)
		r.halfOpen(2)
		r.closed(3)
		start := r.now
		for r.now < start+ruleSec-ruleSec/10 {
			r.now += ruleSec / 10
			r.must(1, pktSYN)
			r.must(2, pktSYN, pktSYNACK)
			r.must(3, pktFIN, pktFINr, classPkt{true, fRSTACK})
		}
		r.refused(10)
		r.now = start + ruleSec
		r.admitted(11, 3, 0, 1, 2, 3)
		r.now++
		r.admitted(12, 1, 0, 1, 2)
		r.refused(13)
		r.now += sessRetryNs
		for r.now < start+5*ruleSec-ruleSec/10 {
			r.now += ruleSec / 10
			r.must(2, pktSYNACK)
		}
		r.now = start + 5*ruleSec + 1
		// Connections 11 and 12, unanswered and four seconds old by now, go
		// first, one for each of the next two; then the handshake.
		if !r.open(14) || !r.open(15) || r.hasTCP(11) || r.hasTCP(12) || !r.hasTCP(2) || !r.hasTCP(0) {
			t.Fatalf("%s: after two more: connections 11, 12, 2 and 0 there = %v, %v, %v, %v; want the two unanswered ones gone", r.tb.name, r.hasTCP(11), r.hasTCP(12), r.hasTCP(2), r.hasTCP(0))
		}
		r.admitted(16, 2, 0, 2)
		r.tb.check(t)
	}
}

// TestRuleEstablishedNeverMakesWay: a table full of live connections,
// established and half-closed, all of them carrying data, refuses every new
// connection for as long as it is asked, and none of them is disturbed.
func TestRuleEstablishedNeverMakesWay(t *testing.T) {
	const n = 64
	for _, r := range ruleRigs(t, n) {
		for i := 0; i < n; i++ {
			if i%4 == 0 {
				r.halfClosed(i)
			} else {
				r.established(i)
			}
		}
		for round := 0; round < 200; round++ {
			r.now += ruleSec
			for i := 0; i < n; i++ {
				r.must(i, pktDATAr)
			}
			r.refused(1000 + round)
		}
		st := r.tb.stats()
		if st.Active != n || st.Evicted != 0 || st.Expired != 0 || st.Full != 200 {
			t.Fatalf("%s: %+v, want %d live connections, 200 refusals and nothing removed", r.tb.name, st, n)
		}
		r.tb.check(t)
	}
}

// TestRuleUDPSample: when nothing of the ordered classes can make way, an
// answered UDP flow that has been silent for thirty seconds does; one that
// spoke more recently does not, however many times the table is asked. The
// flow that goes is the first silent one in the order the looks go round:
// the head of a shard's list before the flows after the shard's mark.
func TestRuleUDPSample(t *testing.T) {
	const n = 300
	for _, r := range ruleRigs(t, n) {
		for i := 0; i < n; i++ {
			r.udp(i, true)
		}
		// Everybody spoke within the last thirty seconds: nobody goes.
		r.now += 20 * ruleSec
		for i := 0; i < 2*sessShards; i++ {
			r.refused(1000 + i)
			r.now += sessRetryNs
		}
		if st := r.tb.stats(); st.Active != n || st.Evicted != 0 || st.AnsweredDatagrams != n {
			t.Fatalf("%s: %+v, want all %d flows kept", r.tb.name, st, n)
		}
		// Flow 7 keeps talking; the others fall silent.
		r.now += 10 * ruleSec
		gone := 0
		for round := 0; round < 4*sessShards && gone < 20; round++ {
			r.now += sessRetryNs
			r.udp(7, true)
			if r.open(2000 + round) {
				gone++
			}
		}
		st := r.tb.stats()
		if gone != 20 || st.EvictedDatagrams != 20 || st.Evicted != 20 || !r.hasUDP(7) {
			t.Fatalf("%s: %d admitted, %+v, flow 7 there %v: want twenty silent flows to have made way", r.tb.name, gone, st, r.hasUDP(7))
		}
		r.tb.check(t)
	}
	// One shard, sixteen flows in it, each silent a second longer than the
	// next: the look takes the head of the shard's list, the first of them.
	for _, r := range ruleRigs(t, 17) {
		one := ruleShardOfUDP(r, 0)
		var flows []int
		for i := 0; len(flows) < 16; i++ {
			if ruleShardOfUDP(r, i) == one {
				flows = append(flows, i)
			}
		}
		// Each is silent one second longer than the next.
		for _, i := range flows {
			r.udp(i, true)
			r.now += ruleSec
		}
		r.established(5000)
		r.now += 30 * ruleSec
		// flows[0] has been silent longest. The sample starts at the head
		// of the shard's list, where the first four flows are.
		tries := 0
		for !r.open(6000) {
			if tries++; tries > sessShards {
				t.Fatalf("%s: no UDP flow made way", r.tb.name)
			}
			r.now += sessRetryNs
		}
		if r.hasUDP(flows[0]) {
			t.Fatalf("%s: the look passed the head of the shard's list", r.tb.name)
		}
		for _, i := range flows[1:] {
			if !r.hasUDP(i) {
				t.Fatalf("%s: flow %d made way, not the head of the shard's list", r.tb.name, i)
			}
		}
		r.tb.check(t)
	}
}

// ruleShardOfUDP is the shard UDP flow i's session is in.
func ruleShardOfUDP(r *ruleRig, i int) int {
	if r.tb.name == "DNAT" {
		k := dnatCapKey(i)
		k.proto = protoUDP
		return r.tb.dnat.shardOf(k)
	}
	return r.tb.shardOfP(protoUDP, i)
}

// TestRuleVictimIsLookedAtAgainUnderItsLock: the search has chosen its
// victim from the published stamps and has not locked its shard yet. In
// that moment the victim stops being one: the client completes the handshake
// the search was about to remove, or the session nobody had answered is
// answered. Under the lock the search finds it is no longer there to take,
// and looks again: the next session of the class goes, or nobody.
func TestRuleVictimIsLookedAtAgainUnderItsLock(t *testing.T) {
	cases := []struct {
		name   string
		make   func(r *ruleRig, i int)
		rescue classPkt
		wait   int64
	}{
		{"a handshake completes", (*ruleRig).halfOpen, pktACK, 5 * ruleSec},
		{"an unanswered session is answered", (*ruleRig).unanswered, pktSYNACK, ruleSec},
	}
	for _, c := range cases {
		// With a second session of the class: that one goes.
		for _, r := range ruleRigs(t, 2) {
			c.make(r, 0)
			r.now++
			c.make(r, 1)
			r.now += c.wait
			hooked := 0
			r.tb.onScan(func() {
				if hooked++; hooked == 1 {
					r.must(0, c.rescue)
				}
			})
			// The new connection is in a shard of its own: with a session
			// to take in its own shard it would not search at all.
			fresh := r.tb.in(10, 1, func(sh int) bool { return sh != r.tb.shardOf(0) && sh != r.tb.shardOf(1) })[0]
			r.admitted(fresh, 1, 0, 1)
			if hooked < 1 {
				t.Fatalf("%s, %s: the search never ran", r.tb.name, c.name)
			}
			r.tb.onScan(nil)
			r.tb.check(t)
		}
		// With a session of the class in the same shard that is too young:
		// it is the head of the list now, and its age is asked, not the
		// age of the head the search saw. Nobody goes.
		for _, r := range ruleRigs(t, 2) {
			one := r.tb.shardOf(0)
			ids := r.tb.in(0, 2, func(sh int) bool { return sh == one })
			old, young := ids[0], ids[1]
			c.make(r, old)
			r.now += c.wait
			c.make(r, young)
			hooked := false
			r.tb.onScan(func() {
				if !hooked {
					hooked = true
					r.must(old, c.rescue)
				}
			})
			r.refused(r.tb.in(100000, 1, func(sh int) bool { return sh != one })[0])
			if !hooked || !r.hasTCP(old) || !r.hasTCP(young) {
				t.Fatalf("%s, %s: hook ran %v, sessions there %v and %v", r.tb.name, c.name, hooked, r.hasTCP(old), r.hasTCP(young))
			}
			if st := r.tb.stats(); st.Evicted != 0 || st.Full != 1 {
				t.Fatalf("%s, %s: %+v, want nothing evicted and one refusal", r.tb.name, c.name, st)
			}
			r.tb.onScan(nil)
			r.tb.check(t)
		}
	}
}

// TestRuleUDPVictimIsLookedAtAgainUnderItsLock: the sample has chosen a UDP
// flow that had been silent for thirty seconds, and before the search has
// the flow's lock, the flow sends a packet. It is not silent any more, and
// it stays.
func TestRuleUDPVictimIsLookedAtAgainUnderItsLock(t *testing.T) {
	for _, r := range ruleRigs(t, 2) {
		// A flow in one of the shards the first sample looks at.
		flow := 0
		for ruleShardOfUDP(r, flow) >= sessDatagramShards {
			flow++
		}
		r.established(0)
		r.udp(flow, true)
		r.now += 31 * ruleSec
		r.must(0, pktDATA)
		hooked := false
		r.tb.onScan(func() {
			if !hooked {
				hooked = true
				r.udp(flow, true)
			}
		})
		r.refused(10)
		if !hooked || !r.hasUDP(flow) {
			t.Fatalf("%s: hook ran %v, the flow is there %v: a flow that spoke before it was locked made way", r.tb.name, hooked, r.hasUDP(flow))
		}
		// Left alone, the same flow does make way.
		r.tb.onScan(nil)
		r.now += 31 * ruleSec
		r.must(0, pktDATA)
		tries := 0
		for !r.open(11) {
			if tries++; tries > sessShards {
				t.Fatalf("%s: the silent flow never made way", r.tb.name)
			}
			r.now += sessRetryNs
		}
		if r.hasUDP(flow) {
			t.Fatalf("%s: something other than the silent flow made way", r.tb.name)
		}
		r.tb.check(t)
	}
}

// TestRuleStampOrderOnAppend: a worker whose clock reading is older than the
// stamp of the last session on a list appends its session behind that one
// with that one's stamp, not ahead of it in age: within a shard a list is
// in stamp order, so the published head is the oldest, and the late worker's
// session does not make way before its turn.
func TestRuleStampOrderOnAppend(t *testing.T) {
	for _, tb := range batchTables(1 << 12) {
		one := tb.shardOf(0)
		ids := tb.in(0, 3, func(sh int) bool { return sh == one })
		now := int64(1000 * ruleSec)
		tb.open(ids[0], now)
		tb.open(ids[1], now+5*ruleSec) // a worker ahead
		tb.open(ids[2], now+ruleSec)   // a worker behind it
		_, _, s0, _, _ := tb.look(protoTCP, ids[0])
		_, _, s1, _, _ := tb.look(protoTCP, ids[1])
		_, _, s2, _, _ := tb.look(protoTCP, ids[2])
		if s0 != now || s1 != now+5*ruleSec || s2 != s1 {
			t.Fatalf("%s: stamps %d, %d, %d; want the third held up to the second's", tb.name, s0-now, s1-now, s2-now)
		}
		// The same on a move to another list.
		tb.pkt(protoTCP, ids[1], true, fSYNACK, now+9*ruleSec)
		tb.pkt(protoTCP, ids[0], true, fSYNACK, now+7*ruleSec)
		_, _, h1, _, _ := tb.look(protoTCP, ids[1])
		_, _, h0, _, _ := tb.look(protoTCP, ids[0])
		if h1 != now+9*ruleSec || h0 != h1 {
			t.Fatalf("%s: half-open stamps %d and %d, want the later arrival held up to the earlier one's", tb.name, h1-now, h0-now)
		}
		tb.check(t)
	}
}

// TestRulePickupAfterARestart: the daemon restarted under open connections,
// and the table, of one session, is empty. The first of them to send a
// packet gets the place, without a SYN. When the other side's packet comes,
// traffic has been seen both ways and the connection is established: it is
// not displaced by the next old connection that sends a packet, a second or
// an hour later. Before that packet came it was only a session nobody had
// answered, and after a second it would have made way.
func TestRulePickupAfterARestart(t *testing.T) {
	for _, r := range ruleRigs(t, 1) {
		r.must(0, pktDATA)
		if list, _, _, _, _ := r.tb.look(protoTCP, 0); list != sessListUnanswered {
			t.Fatalf("%s: a connection picked up by one packet is on list %d, want unanswered", r.tb.name, list)
		}
		r.must(0, pktDATAr)
		if list, _, _, _, _ := r.tb.look(protoTCP, 0); list != sessListProtected {
			t.Fatalf("%s: with traffic both ways the connection is on list %d, want protected", r.tb.name, list)
		}
		for _, after := range []int64{ruleSec, 60 * ruleSec, 3600 * ruleSec} {
			r.now += after
			r.must(0, pktDATA, pktDATAr)
			if r.send(protoTCP, 1, false, fDATA) || r.hasTCP(1) || !r.hasTCP(0) {
				t.Fatalf("%s: another old connection's packet displaced the recovered one", r.tb.name)
			}
		}
		r.tb.check(t)
	}
	for _, r := range ruleRigs(t, 1) {
		r.must(0, pktDATA)
		r.now += ruleSec
		r.must(1, pktDATA)
		if r.hasTCP(0) || !r.hasTCP(1) {
			t.Fatalf("%s: a one-way pickup a second old did not make way for another", r.tb.name)
		}
	}
}

// TestRuleRefusedCountsPackets: the refused counter counts packets of new
// connections that found no room: a client that sends its SYN three times
// into a full table is counted three times.
func TestRuleRefusedCountsPackets(t *testing.T) {
	for _, r := range ruleRigs(t, 1) {
		r.established(0)
		for i := 0; i < 3; i++ {
			r.refused(1)
			r.now += ruleSec
			r.must(0, pktDATA)
		}
		if st := r.tb.stats(); st.Full != 3 {
			t.Fatalf("%s: refused %d, want 3 for three SYNs of one connection", r.tb.name, st.Full)
		}
	}
}

// TestRuleOwnShardFirst: a new connection that finds the table full takes
// its victim from its own shard, under the lock it holds, when the rule lets
// it: without the search that reads every shard's stamps. It does not when a
// class that goes first may have somebody in another shard: then the search
// runs, and the session of the earlier class goes, wherever it is.
func TestRuleOwnShardFirst(t *testing.T) {
	for _, r := range ruleRigs(t, 4) {
		tb := r.tb
		here := tb.shardOf(0)
		// Connections 0, 1 and the new ones in one shard; two more elsewhere.
		mine := tb.in(0, 6, func(sh int) bool { return sh == here })
		other := tb.in(0, 2, func(sh int) bool { return sh != here })
		r.established(other[0])
		r.unanswered(mine[0])
		r.now++
		r.unanswered(mine[1])
		r.now++
		r.closed(other[1])
		r.now += 2 * ruleSec
		// The shard's own unanswered session is old enough, but a finished
		// connection in another shard goes first.
		scans := tb.core.scans
		r.admitted(mine[2], other[1], mine[0], mine[1], other[1])
		if tb.core.scans == scans {
			t.Fatalf("%s: a finished connection in another shard made way without a search", tb.name)
		}
		// Nothing finished is left anywhere. What the last search knows is
		// the finished connection it removed, so one more search runs to
		// learn that; from then on the shard's own unanswered sessions make
		// way, oldest first, with no search.
		r.admitted(mine[3], mine[0], mine[0], mine[1])
		scans = tb.core.scans
		r.admitted(mine[4], mine[1], mine[1])
		if tb.core.scans != scans {
			t.Fatalf("%s: %d searches for a victim that was in the new connection's own shard", tb.name, tb.core.scans-scans)
		}
		// A connection ends in the other shard. From the second it has been
		// ended for, it goes before the shard's own unanswered ones again.
		r.now += 2 * ruleSec
		r.must(other[0], pktRST)
		r.now += ruleSec - 1
		r.admitted(mine[5], mine[2], mine[2], other[0])
		r.now++
		id := tb.in(mine[5]+1, 1, func(sh int) bool { return sh == here })[0]
		r.admitted(id, other[0], mine[3], mine[4], mine[5], other[0])
		st := tb.stats()
		if st.EvictedFinished != 2 || st.EvictedUnanswered != 3 || st.Full != 0 {
			t.Fatalf("%s: %+v, want two finished and three unanswered sessions to have made way", tb.name, st)
		}
		tb.check(t)
	}
}

// TestRuleOwnShardNeedsAFullTable: the shortcut is for a table that holds
// its limit in sessions. While the last places are other shards' credit, a
// shard with none does not make its own sessions make way: the credit comes
// back first.
func TestRuleOwnShardNeedsAFullTable(t *testing.T) {
	const limit = 16384
	for _, tb := range batchTables(limit) {
		now := int64(1000 * dnatCapSec)
		one := tb.shardOf(0)
		others := tb.in(0, limit, func(sh int) bool { return sh != one })
		opened := 0
		for _, i := range others {
			if occupied, _ := tb.core.occupancy(); occupied >= limit {
				break
			}
			tb.open(i, now)
			opened++
		}
		if tb.core.exact() || tb.core.settled.Load() {
			t.Fatalf("%s: exact %v, settled %v with credit in the shards", tb.name, tb.core.exact(), tb.core.settled.Load())
		}
		// The one shard holds old unanswered sessions of its own? It holds
		// none yet. Give it some through credit it gets back, then fill.
		now += 2 * dnatCapSec
		mine := tb.in(others[len(others)-1]+1, limit-opened, func(sh int) bool { return sh == one })
		for n, i := range mine {
			if !tb.open(i, now+int64(n)) {
				t.Fatalf("%s: session %d of the last %d refused", tb.name, n, len(mine))
			}
		}
		if st := tb.stats(); st.Active != limit || st.Evicted != 0 || !tb.core.settled.Load() {
			t.Fatalf("%s: %+v, settled %v: want the table filled to its limit with nothing evicted", tb.name, st, tb.core.settled.Load())
		}
		tb.check(t)
	}
}

// TestRuleFinAckCompletesTheHandshake: a client answers the server's SYN-ACK
// with one segment that is its ACK and its FIN (it had nothing to send, or
// its plain ACK was lost). That connection is established and half-closed,
// and the server goes on sending on it. In a table of one it does not make
// way: not five seconds after the SYN-ACK, when an answered handshake nobody
// completed would, and not later.
func TestRuleFinAckCompletesTheHandshake(t *testing.T) {
	for _, r := range ruleRigs(t, 1) {
		r.must(0, pktSYN)
		r.now += ruleSec
		r.must(0, pktSYNACK)
		r.now += ruleSec
		r.must(0, pktFIN)
		if list, _, _, _, _ := r.tb.look(protoTCP, 0); list != sessListProtected {
			t.Fatalf("%s: after SYN, SYN-ACK and the client's FIN-ACK the session is on list %d, want protected", r.tb.name, list)
		}
		r.now += 4 * ruleSec // six seconds after the SYN-ACK
		r.must(0, pktDATAr)
		r.now++
		r.refused(1)
		for i := 0; i < 20; i++ {
			r.now += 3 * ruleSec
			r.must(0, pktDATAr)
			r.refused(2 + i)
		}
		if st := r.tb.stats(); st.Evicted != 0 || st.Active != 1 || !r.hasTCP(0) {
			t.Fatalf("%s: %+v: the half-closed connection made way", r.tb.name, st)
		}
		// The server's FIN ends it, and then it makes way after a second.
		r.must(0, pktFINr)
		r.now += ruleSec
		r.admitted(100, 0, 0)
		r.tb.check(t)
	}
}

// TestRuleUDPSampleFindsTheOnlyFlow: one answered UDP flow, silent for half
// a minute, in a table of one, whichever shard it is in: the first search
// finds it. The sample goes to shards that have such flows, not through the
// empty ones four at a time.
func TestRuleUDPSampleFindsTheOnlyFlow(t *testing.T) {
	for _, want := range []int{0, 3, 4, 63, 64, 130, 255} {
		for _, r := range ruleRigs(t, 1) {
			flow := 0
			for ruleShardOfUDP(r, flow) != want {
				flow++
			}
			r.udp(flow, true)
			r.now += 31 * ruleSec
			// The search has been elsewhere before.
			r.tb.core.dgramRot = (want + 97) % sessShards
			if !r.open(1_000_000) || r.hasUDP(flow) {
				t.Fatalf("%s: the silent flow in shard %d: new connection admitted %v, flow still there %v; want it found by the first search", r.tb.name, want, r.hasTCP(1_000_000), r.hasUDP(flow))
			}
			if st := r.tb.stats(); st.EvictedDatagrams != 1 || st.Full != 0 {
				t.Fatalf("%s: shard %d: %+v", r.tb.name, want, st)
			}
			r.tb.check(t)
		}
	}
	// The only shard that has a flow is in the word of the bitmap the search
	// starts in, below the bit it starts at: the search goes round the other
	// words and comes back to it.
	for _, c := range []struct{ want, rot int }{{3, 10}, {70, 100}, {200, 255}, {0, 1}, {64, 127}} {
		for _, r := range ruleRigs(t, 1) {
			flow := 0
			for ruleShardOfUDP(r, flow) != c.want {
				flow++
			}
			r.udp(flow, true)
			r.now += 31 * ruleSec
			r.tb.core.dgramRot = c.rot
			if !r.open(1_000_000) || r.hasUDP(flow) {
				t.Fatalf("%s: the silent flow in shard %d, with the search starting at shard %d, was not found by the first search", r.tb.name, c.want, c.rot)
			}
			r.tb.check(t)
		}
	}
	// The bitmap follows the lists: set by the first flow of a shard,
	// cleared when the last one leaves, by expiry or by making way.
	for _, r := range ruleRigs(t, 1<<12) {
		set := func() int {
			n := 0
			for i := range r.tb.core.dgramShards {
				for b := r.tb.core.dgramShards[i].Load(); b != 0; b &= b - 1 {
					n++
				}
			}
			return n
		}
		shards := map[int]bool{}
		for i := 0; i < 300; i++ {
			r.udp(i, i%2 == 0)
			if i%2 == 0 {
				shards[ruleShardOfUDP(r, i)] = true
			}
		}
		if got := set(); got != len(shards) {
			t.Fatalf("%s: %d shards marked as having answered UDP flows, %d have", r.tb.name, got, len(shards))
		}
		r.now += 400 * ruleSec
		r.tb.expire(r.now)
		if got := set(); got != 0 || r.tb.active() != 0 {
			t.Fatalf("%s: after every flow expired: %d shards still marked, %d sessions", r.tb.name, got, r.tb.active())
		}
		r.tb.check(t)
	}
}
