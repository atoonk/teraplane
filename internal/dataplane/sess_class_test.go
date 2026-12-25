package dataplane

// What a session is known to be from the packets that went by
// (sess_class.go), on its own and in the two tables.

import (
	"fmt"
	"testing"
)

const (
	fSYN    = tcpFlagSYN
	fSYNACK = tcpFlagSYN | tcpFlagACK
	fACK    = tcpFlagACK
	fDATA   = tcpFlagACK | tcpFlagPSH
	fFIN    = tcpFlagFIN | tcpFlagACK
	fRST    = tcpFlagRST
	fRSTACK = tcpFlagRST | tcpFlagACK
	fECE    = 0x40
	fCWR    = 0x80
)

type classPkt struct {
	rev   bool
	flags uint8
}

// classCases is the transition table: a connection's packets in order, and
// the class it is in after the last of them.
var classCases = []struct {
	name  string
	proto uint8
	pkts  []classPkt
	list  uint8
}{
	{"SYN", protoTCP, []classPkt{{false, fSYN}}, sessListUnanswered},
	{"SYN again", protoTCP, []classPkt{{false, fSYN}, {false, fSYN}, {false, fSYN}}, sessListUnanswered},
	{"SYN with the ECN bits", protoTCP, []classPkt{{false, fSYN | fECE | fCWR}}, sessListUnanswered},
	{"SYN-ACK", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}}, sessListHalfOpen},
	{"SYN-ACK with ECE", protoTCP, []classPkt{{false, fSYN | fECE | fCWR}, {true, fSYNACK | fECE}}, sessListHalfOpen},
	{"SYN-ACK again", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {true, fSYNACK}}, sessListHalfOpen},
	{"SYN again after the SYN-ACK", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fSYN}}, sessListHalfOpen},
	{"the handshake", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}}, sessListProtected},
	{"the handshake with ECN", protoTCP, []classPkt{{false, fSYN | fECE | fCWR}, {true, fSYNACK | fECE}, {false, fACK}}, sessListProtected},
	{"completed by data", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fDATA}}, sessListProtected},
	{"an ACK with nothing back", protoTCP, []classPkt{{false, fSYN}, {false, fACK}}, sessListUnanswered},
	{"completed and half-closed by one FIN-ACK", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fFIN}}, sessListProtected},
	{"the same, and the other side still sending", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fFIN}, {true, fDATA}, {true, fDATA}, {false, fACK}}, sessListProtected},
	{"the same, then the other FIN", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fFIN}, {true, fDATA}, {true, fFIN}, {false, fACK}}, sessListFinished},
	{"a FIN with nothing back", protoTCP, []classPkt{{false, fSYN}, {false, fFIN}}, sessListUnanswered},
	{"SYN-ACK and a RST-ACK for an answer", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fRSTACK}}, sessListFinished},
	{"established, data both ways", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {false, fDATA}, {true, fDATA}, {true, fACK}}, sessListProtected},
	{"established, a SYN", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {false, fSYN}}, sessListProtected},
	{"FIN from the opener", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {false, fFIN}}, sessListProtected},
	{"FIN from the other side", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {true, fFIN}}, sessListProtected},
	{"half-closed and still sending", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {false, fFIN}, {true, fDATA}, {false, fACK}, {false, fFIN}}, sessListProtected},
	{"FIN from both", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {false, fFIN}, {true, fFIN}}, sessListFinished},
	{"FIN from both, the other first", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {true, fFIN}, {false, fFIN}, {true, fACK}}, sessListFinished},
	{"RST from the opener", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {false, fRST}}, sessListFinished},
	{"RST from the other side", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {true, fRSTACK}}, sessListFinished},
	{"refused: RST for a SYN", protoTCP, []classPkt{{false, fSYN}, {true, fRSTACK}}, sessListFinished},
	{"RST before any answer", protoTCP, []classPkt{{false, fSYN}, {false, fRST}}, sessListFinished},
	{"RST after the SYN-ACK", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fRST}}, sessListFinished},
	{"RST and then more", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {false, fRST}, {true, fACK}, {false, fRST}, {true, fFIN}}, sessListFinished},
	{"picked up by an ACK", protoTCP, []classPkt{{false, fACK}}, sessListUnanswered},
	{"picked up by ACKs one way", protoTCP, []classPkt{{false, fACK}, {false, fDATA}, {false, fACK}}, sessListUnanswered},
	{"picked up, traffic both ways", protoTCP, []classPkt{{false, fDATA}, {true, fACK}}, sessListProtected},
	{"picked up, then closed", protoTCP, []classPkt{{false, fDATA}, {true, fACK}, {true, fFIN}, {false, fFIN}}, sessListFinished},
	{"picked up, then reset", protoTCP, []classPkt{{false, fDATA}, {true, fRST}}, sessListFinished},
	{"a later fragment back", protoTCP, []classPkt{{false, fSYN}, {true, 0}}, sessListHalfOpen},
	{"fragments one way", protoTCP, []classPkt{{false, 0}, {false, 0}}, sessListUnanswered},
	{"fragments both ways", protoTCP, []classPkt{{false, 0}, {true, 0}}, sessListProtected},
	{"fragments both ways for a while", protoTCP, []classPkt{{false, 0}, {true, 0}, {false, 0}, {true, 0}, {true, 0}}, sessListProtected},
	{"picked up, a fragment back", protoTCP, []classPkt{{false, fACK}, {true, 0}}, sessListProtected},
	{"a SYN back is no answer", protoTCP, []classPkt{{false, fSYN}, {true, fSYN}}, sessListUnanswered},
	{"a SYN back, then the handshake", protoTCP, []classPkt{{false, fSYN}, {true, fSYN}, {true, fSYNACK}, {false, fACK}}, sessListProtected},
	{"picked up, a SYN back, then an ACK back", protoTCP, []classPkt{{false, fACK}, {true, fSYN}, {true, fACK}}, sessListProtected},
	{"answered, then a segment without ACK", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, tcpFlagPSH}}, sessListHalfOpen},
	{"answered, then a SYN-ACK from the opener", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fSYNACK}}, sessListHalfOpen},
	{"an ACK back for a SYN alone", protoTCP, []classPkt{{false, fSYN}, {true, fACK}}, sessListHalfOpen},
	{"data back for a SYN alone, twice", protoTCP, []classPkt{{false, fSYN}, {true, fDATA}, {true, fDATA}}, sessListHalfOpen},
	{"picked up, a SYN-ACK back", protoTCP, []classPkt{{false, fACK}, {true, fSYNACK}}, sessListHalfOpen},
	{"a FIN from the other side alone", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {true, fFIN}, {true, fFIN}}, sessListProtected},
	{"a FIN from the opener alone, twice", protoTCP, []classPkt{{false, fSYN}, {true, fSYNACK}, {false, fACK}, {false, fFIN}, {false, fFIN}}, sessListProtected},
	{"UDP", protoUDP, []classPkt{{false, 0}}, sessListUnanswered},
	{"UDP, more of it", protoUDP, []classPkt{{false, 0}, {false, 0}}, sessListUnanswered},
	{"UDP, a packet back", protoUDP, []classPkt{{false, 0}, {true, 0}}, sessListDatagram},
	{"UDP, both ways for a while", protoUDP, []classPkt{{false, 0}, {true, 0}, {false, 0}, {true, 0}}, sessListDatagram},
	{"ICMP echo", protoICMP, []classPkt{{false, 0}}, sessListUnanswered},
	{"ICMP echo and its reply", protoICMP, []classPkt{{false, 0}, {true, 0}}, sessListDatagram},
	{"SCTP", protoSCTP, []classPkt{{false, 0}}, sessListUnanswered},
	{"SCTP, a packet back", protoSCTP, []classPkt{{false, 0}, {true, 0}}, sessListProtected},
}

// TestOrderedClassesHaveAGracePeriod: every class a full table takes its
// oldest session from has a grace period. One of zero would make a session
// of that class make way the moment it entered it.
func TestOrderedClassesHaveAGracePeriod(t *testing.T) {
	for tag := sessListFinished; tag <= sessOrdered; tag++ {
		if sessGrace[tag] <= 0 {
			t.Errorf("class %d has a grace period of %d", tag, sessGrace[tag])
		}
	}
	if sessDatagramIdleNs != 30e9 {
		t.Errorf("an answered datagram flow may make way after %d ns of silence, want thirty seconds", sessDatagramIdleNs)
	}
}

// TestSessStep: the transition table against the function alone, and a few
// things the table cannot say.
func TestSessStep(t *testing.T) {
	for _, c := range classCases {
		var facts uint8
		for _, p := range c.pkts {
			if sessRestart(c.proto, facts, p.flags) {
				t.Fatalf("%s: a packet with flags %#x starts the tuple over on facts %#x", c.name, p.flags, facts)
			}
			facts = sessStep(c.proto, facts, p.rev, p.flags)
		}
		if got := sessClassOf(c.proto, facts); got != c.list {
			t.Errorf("%s: class %d (facts %#x), want %d", c.name, got, facts, c.list)
		}
	}
	// A bare SYN starts the tuple over on a connection that has ended, with
	// or without the ECN bits, and on nothing else.
	// (Every set of the eight facts, the fragment record's among them.)
	for facts := 0; facts < 1<<8; facts++ {
		f := uint8(facts)
		for _, flags := range []uint8{fSYN, fSYN | fECE | fCWR} {
			if got, want := sessRestart(protoTCP, f, flags), sessFinished(f); got != want {
				t.Errorf("a SYN (%#x) on facts %#x: restart %v, want %v", flags, f, got, want)
			}
			if sessRestart(protoUDP, f, flags) {
				t.Errorf("a UDP packet restarts facts %#x", f)
			}
		}
		for _, flags := range []uint8{fSYNACK, fACK, fFIN, fRST, fRSTACK, 0, fSYN | tcpFlagFIN, fSYN | tcpFlagRST} {
			if sessRestart(protoTCP, f, flags) {
				t.Errorf("a packet with flags %#x restarts facts %#x", flags, f)
			}
		}
		// No packet takes a fact away, and no packet changes the facts of a
		// connection that has ended into those of one that has not.
		for _, rev := range []bool{false, true} {
			for flags := 0; flags < 256; flags++ {
				after := sessStep(protoTCP, f, rev, uint8(flags))
				if after&f != f {
					t.Fatalf("facts %#x lose a bit to flags %#x (rev %v): %#x", f, flags, rev, after)
				}
				if sessFinished(f) && !sessFinished(after) {
					t.Fatalf("an ended connection (%#x) is not ended after flags %#x: %#x", f, flags, after)
				}
			}
		}
	}
	// An established connection stays on the protected list through every
	// packet but a RST and the second FIN.
	est := sessSyn | sessReply | sessEst
	for flags := 0; flags < 256; flags++ {
		fl := uint8(flags)
		if fl&(tcpFlagRST|tcpFlagFIN) != 0 {
			continue
		}
		for _, rev := range []bool{false, true} {
			if got := sessClassOf(protoTCP, sessStep(protoTCP, est, rev, fl)); got != sessListProtected {
				t.Fatalf("an established connection is in class %d after flags %#x (rev %v)", got, fl, rev)
			}
		}
	}
}

// TestDNATRecordListBits: a record's flags hold every list there is, beside
// the bit that says the record is a session, and neither disturbs the other.
func TestDNATRecordListBits(t *testing.T) {
	for _, live := range []uint8{0, dnatLive} {
		for tag := sessListNone; tag < sessLists; tag++ {
			r := dnatRec{flags: live}
			for _, before := range []uint8{sessListProtected, sessListNone, sessListDatagram} {
				r.setList(before)
				r.setList(tag)
				if r.list() != tag || r.flags&dnatLive != live {
					t.Fatalf("list %d set over %d with live %d: list() = %d, flags %#x", tag, before, live, r.list(), r.flags)
				}
			}
		}
	}
	if sessLists-1 > dnatListMask {
		t.Fatalf("%d lists do not fit the list bits (mask %#x)", sessLists, dnatListMask)
	}
}

// TestClassTransitionsInTheTables: the same table through both stores. After
// every packet the session is on the list of the class its packets so far
// put it in, its stamp is the time of the packet that last changed its class
// and of no later one, and the store is consistent.
func TestClassTransitionsInTheTables(t *testing.T) {
	for _, tb := range batchTables(1 << 16) {
		for n, c := range classCases {
			now := int64(1000*dnatCapSec) + int64(n)*dnatCapSec
			var facts uint8
			var entered int64
			last := sessListNone
			for k, p := range c.pkts {
				now += 1000
				if !tb.pkt(c.proto, n, p.rev, p.flags, now) {
					t.Fatalf("%s %s: packet %d had no session", tb.name, c.name, k)
				}
				facts = sessStep(c.proto, facts, p.rev, p.flags)
				want := sessClassOf(c.proto, facts)
				if want != last {
					last, entered = want, now
				}
				list, got, stamp, _, ok := tb.look(c.proto, n)
				if !ok || list != want || got != facts {
					t.Fatalf("%s %s: after packet %d: list %d, facts %#x, there %v; want list %d, facts %#x", tb.name, c.name, k, list, got, ok, want, facts)
				}
				if stamp != entered {
					t.Fatalf("%s %s: after packet %d: stamp %d, want %d, the time the session entered class %d", tb.name, c.name, k, stamp, entered, want)
				}
			}
			if last != c.list {
				t.Fatalf("%s: the table's own expectation is class %d, the case says %d", c.name, last, c.list)
			}
		}
		tb.check(t)
		st := tb.stats()
		if st.Active != len(classCases) || st.Replaced != 0 || st.Evicted != 0 {
			t.Fatalf("%s: %+v, want one session per case and nothing removed", tb.name, st)
		}
	}
}

// TestSYNOnAnEndedConnectionIsANewSession: a bare SYN on the tuple of a
// connection that has ended, by a RST or by a FIN from each side, is a new
// connection. Its session has nothing of the old one: no facts, a new
// stamp, a new identity, and it is counted as created, the old one as
// replaced, with the table holding as many as before. A packet of the old
// connection that was already on its way does not reach the new session.
func TestSYNOnAnEndedConnectionIsANewSession(t *testing.T) {
	ends := map[string][]classPkt{
		"a RST":           {{false, fRST}},
		"a FIN from each": {{false, fFIN}, {true, fFIN}, {false, fACK}},
	}
	for _, tb := range batchTables(1 << 16) {
		n := 0
		for name, end := range ends {
			n++
			now := int64(1000 * dnatCapSec)
			tb.open(n, now)
			tb.answer(n, now)
			for _, p := range end {
				tb.pkt(protoTCP, n, p.rev, p.flags, now)
			}
			list, _, _, old, _ := tb.look(protoTCP, n)
			if list != sessListFinished {
				t.Fatalf("%s, %s: list %d before the new SYN, want finished", tb.name, name, list)
			}
			before := tb.stats()
			now += 1000 // far inside the second a finished session waits before it makes way
			if !tb.pkt(protoTCP, n, false, fSYN, now) {
				t.Fatalf("%s, %s: the new SYN was refused", tb.name, name)
			}
			list, facts, stamp, fresh, ok := tb.look(protoTCP, n)
			if !ok || list != sessListUnanswered || facts != sessSyn || stamp != now || fresh == old {
				t.Fatalf("%s, %s: after the new SYN: list %d, facts %#x, stamp %d (now %d), same session %v", tb.name, name, list, facts, stamp, now, fresh == old)
			}
			after := tb.stats()
			if after.Active != before.Active || after.Created != before.Created+1 || after.Replaced != before.Replaced+1 ||
				after.Evicted != before.Evicted || after.Expired != before.Expired {
				t.Fatalf("%s, %s: stats %+v, before %+v: want one more created and one more replaced", tb.name, name, after, before)
			}
			// A SYN again is a retransmission of this one.
			tb.pkt(protoTCP, n, false, fSYN, now+5)
			if _, _, again, same, _ := tb.look(protoTCP, n); again != now || same != fresh {
				t.Fatalf("%s, %s: a retransmitted SYN made the session new again", tb.name, name)
			}
		}
		tb.check(t)
	}
}

// TestSYNFromTheOtherSideOfAnEndedConnection: the SYN that starts the tuple
// over comes from the side that did not open the old connection. In the
// policy table that is a new connection in the other direction, and its
// session is opened that way round. In the DNAT store it is the backend
// opening a connection of its own, which is not a session's packet at all.
func TestSYNFromTheOtherSideOfAnEndedConnection(t *testing.T) {
	now := int64(1000 * dnatCapSec)
	ct := NewPolConntrack(0, 0)
	p := polTuple{src: 0x0a000001, dst: 0x0a000002, sport: 1000, dport: 80}
	fk := polKey(protoTCP, p.src, p.dst, p.sport, p.dport, 0)
	rk := polKey(protoTCP, p.dst, p.src, p.dport, p.sport, 0)
	ct.Open(protoTCP, p.src, p.dst, p.sport, p.dport, 0, 1, now, 60, fSYN)
	ct.Seen(rk, now, 60, fSYNACK)
	ct.Seen(fk, now, 60, fACK)
	ct.Seen(rk, now, 60, fRSTACK)
	old := ct.session(fk)
	if ct.Seen(rk, now, 60, fSYN) {
		t.Fatal("policy: a SYN from the other side of an ended connection was permitted by the old session")
	}
	if got := ct.Open(protoTCP, p.dst, p.src, p.dport, p.sport, 0, 2, now, 60, fSYN); got != PolOpenCreated {
		t.Fatalf("policy: Open for the new connection = %d, want created", got)
	}
	se := ct.session(rk)
	if se == nil || se == old || se.srcA != p.dst || se.ep != 2 || se.facts != sessSyn || ct.session(fk) != se {
		t.Fatalf("policy: the tuple holds %+v, want a new session opened from the other side", se)
	}
	if st := ct.Stats(); st.Active != 1 || st.Replaced != 1 || st.Created != 2 {
		t.Fatalf("policy: %+v", st)
	}
	polCheckTable(t, ct, true)

	s := NewLBDNATStore()
	k := dnatCapKey(0)
	s.forward(k, dnatCapVIP, 80, fSYN, now)
	s.reverse(k, fSYNACK, now)
	s.forward(k, dnatCapVIP, 80, fACK, now)
	s.reverse(k, fRSTACK, now)
	before, _ := s.lookup(k)
	if _, _, ok := s.reverse(k, fSYN, now+1); ok {
		t.Fatal("DNAT: a SYN from the backend on an ended connection was translated")
	}
	if after, _ := s.lookup(k); after != before {
		t.Fatalf("DNAT: the backend's SYN changed the session: %+v, was %+v", after, before)
	}
	dnatCheckStore(t, s, true)
}

// TestPolSeenQuietPathAgreesWithTheStep: the policy conntrack says without
// calling sessStep that most packets change nothing about their session.
// For every set of facts, direction and flags, a packet it lets through
// that way is one sessStep would not change the facts with, and one that
// does not start the tuple over.
//
// And at times when a session was put on its list long ago: the only other
// packets that leave the read lock are those of a session that is due for a
// move of its own, an answered datagram flow five seconds after it was put
// at the tail, or a record of TCP fragments a quarter of a second after it
// was made (five seconds once its fragments have kept coming). A session
// nobody answered, or an established connection, however old, stays under
// the read lock.
func TestPolSeenQuietPathAgreesWithTheStep(t *testing.T) {
	ct := NewPolConntrack(0, 0)
	for _, now := range []int64{1, sessFragmentStreamNs, sessDatagramRefreshNs, 100e9} {
		for _, proto := range []uint8{protoTCP, protoUDP, protoICMP} {
			for _, later := range []bool{false, true} {
				if later && proto != protoTCP {
					continue // only a TCP session is ever a fragment record
				}
				for facts := 0; facts < 1<<8; facts++ {
					if !later && uint8(facts)&sessFragmentStream != 0 {
						continue // only a fragment record's fragments keep coming
					}
					for flags := 0; flags < 256; flags++ {
						for _, rev := range []bool{false, true} {
							f := uint8(facts)
							fk := natSessKey{proto: proto, srcA: 1, dstA: 2, srcP: 3, dstP: 4}
							rk := natSessKey{proto: proto, srcA: 2, dstA: 1, srcP: 4, dstP: 3}
							sh := ct.shard(fk)
							se := &polSession{proto: proto, srcA: 1, dstA: 2, srcP: 3, dstP: 4, facts: f, laterFragment: later}
							se.list = sessClassOf(proto, se.facts)
							sh.m = map[natSessKey]polFlow{fk: {s: se}, rk: {rev: true, s: se}}
							// A hook that says the packet left the quiet path.
							left := false
							ct.betweenLocks = func() { left = true; sh.m = map[natSessKey]polFlow{} }
							key := fk
							if rev {
								key = rk
							}
							got := ct.seen(key, now, 60, uint8(flags))
							restart := sessRestart(proto, f, uint8(flags))
							changes := sessStep(proto, f, rev, uint8(flags)) != f
							// due: the session was put on its list at time 0, and
							// this packet is the one that moves it.
							due := false
							switch {
							case proto != protoTCP:
								due = se.list == sessListDatagram && now >= sessDatagramRefreshNs
							case later && !rev && uint8(flags)&(tcpFlagFIN|tcpFlagRST) == 0 && f&(sessRst|sessFinFwd|sessFinRev|sessReply) == 0:
								// A fragment record nothing came back on, and a
								// packet from the side that made it.
								if f&sessFragmentStream != 0 {
									due = now >= sessDatagramRefreshNs
								} else {
									due = now >= sessFragmentStreamNs
								}
							}
							what := fmt.Sprintf("at %d ns, proto %d, facts %#x (fragment record %v), flags %#x, rev %v", now, proto, facts, later, flags, rev)
							switch {
							case restart && !due:
								if got != polSeenEnded {
									t.Fatalf("%s: seen = %d, want the tuple started over", what, got)
								}
							case changes || due:
								if !left {
									t.Fatalf("%s: a packet that changes the facts, or moves the session (%v), stayed under the read lock", what, due)
								}
							default:
								if left || got != polSeenYes || se.facts != f {
									t.Fatalf("%s: a packet that changes nothing: left the read lock %v, seen = %d", what, left, got)
								}
							}
						}
					}
				}
			}
		}
	}
	ct.betweenLocks = nil
}
