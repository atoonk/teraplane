package dataplane

// Regression (two-node k3s in VMs): a pod under a deny-all-ingress
// NetworkPolicy opened a TCP connection, both sides stayed silent for eleven
// minutes, and then the server's data never arrived. Every TCP session was
// reaped after ten idle minutes whatever it was, so the server's packet was
// judged as a new connection into the pod and denied. Kernel connection
// tracking keeps an established connection for days.
//
// These drive the real node for the packets and step the sweep with a clock
// of their own.

import (
	"encoding/binary"
	"testing"
	"time"
)

const (
	polIdleCliPort = 40000
	polIdleSrvPort = 8080
)

// polIdleRig: pod A is the client and is under deny-all ingress, so anything
// pod B sends reaches it only as the reply of a connection A opened.
type polIdleRig struct {
	t  *testing.T
	dp *Dataplane
	ct *PolConntrack
	// now is the session clock: the node stamps sessions with it and the
	// sweep is asked with it, so an idle period counts from the last packet.
	now int64
}

func newPolIdleRig(t *testing.T) *polIdleRig {
	t.Helper()
	dp := polRig(t)
	dp.SetEndpointPolicy(0, podA, true, nil, false, nil)
	// The rig's time is the session clock: the node stamps with it and the
	// sweeps are asked with it.
	r := &polIdleRig{t: t, dp: dp, ct: dp.pol.ct, now: SessionNowNS()}
	dp.SessionClock = func() int64 { return r.now }
	return r
}

// client sends one TCP packet from pod A to pod B.
func (r *polIdleRig) client(flags uint8) {
	r.t.Helper()
	if out, _ := inject(r.t, r.dp, 0, mkTCPFlags(podA, podB, polIdleCliPort, polIdleSrvPort, flags)); out == nil {
		r.t.Fatalf("client packet (flags %#x) dropped: %v", flags, r.dp.Drops)
	}
}

// server sends one TCP packet from pod B to pod A and reports whether it
// was delivered.
func (r *polIdleRig) server(flags uint8) bool {
	r.t.Helper()
	out, _ := inject(r.t, r.dp, 1, mkTCPFlags(podB, podA, polIdleSrvPort, polIdleCliPort, flags))
	return out != nil
}

// idle lets d pass with no traffic and runs the sweep.
func (r *polIdleRig) idle(d time.Duration) {
	r.now += int64(d)
	r.ct.sweep(r.now)
}

func (r *polIdleRig) handshake() {
	r.t.Helper()
	r.client(tcpFlagSYN)
	if !r.server(tcpFlagSYN | tcpFlagACK) {
		r.t.Fatal("SYN-ACK denied")
	}
	r.client(tcpFlagACK)
}

// TestPolicyEstablishedTCPSurvivesIdle is the failure itself: an established
// connection idle for longer than the short limit, then the server speaks.
func TestPolicyEstablishedTCPSurvivesIdle(t *testing.T) {
	r := newPolIdleRig(t)
	r.handshake()

	r.idle(660 * time.Second)
	if !r.server(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("after 11 idle minutes the server's data was denied: " +
			"the session of an established connection was reaped")
	}
	r.idle(time.Hour)
	if !r.server(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("an established connection was reaped after an idle hour")
	}
	if n := r.ct.Active(); n != 1 {
		t.Fatalf("table holds %d sessions, want 1", n)
	}
	// It is not kept for ever: past its limit, counted from its last packet.
	r.idle(time.Duration(polDefIdleTCPEstNs) + time.Second)
	if n := r.ct.Active(); n != 0 {
		t.Fatalf("table still holds %d sessions past the established limit", n)
	}
	if r.server(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("a server packet passed deny-all ingress with no session behind it")
	}
}

// TestPolicyConnectionPickedUpMidStream: the table starts empty after a
// daemon restart while connections stay open. One that carries on (client
// data, server ACK, client ACK) is an established connection again.
func TestPolicyConnectionPickedUpMidStream(t *testing.T) {
	r := newPolIdleRig(t)
	r.client(tcpFlagPSH | tcpFlagACK)
	if !r.server(tcpFlagACK) {
		t.Fatal("the ACK of a picked-up connection was denied")
	}
	r.client(tcpFlagACK)

	r.idle(660 * time.Second)
	if !r.server(tcpFlagPSH | tcpFlagACK) {
		t.Fatal("a connection picked up mid-stream was reaped at the short limit")
	}
}

// TestPolicyShortLivedTCPSessionsAgeAtTheShortLimit: only an open connection
// earns the long limit. Sessions of connections that never completed, or
// that have ended, must not pile up for two hours each: ten minutes for one
// nobody answered, one for a handshake that was answered and not completed,
// two after a FIN from each side, ten seconds after a RST.
func TestPolicyShortLivedTCPSessionsAgeAtTheShortLimit(t *testing.T) {
	cases := []struct {
		name  string
		limit int // seconds of silence it is kept for
		run   func(r *polIdleRig)
	}{
		{"unanswered SYN", 600, func(r *polIdleRig) { r.client(tcpFlagSYN) }},
		{"data nobody answers", 600, func(r *polIdleRig) {
			r.client(tcpFlagPSH | tcpFlagACK)
			r.client(tcpFlagPSH | tcpFlagACK)
		}},
		{"SYN-ACK never acknowledged", 60, func(r *polIdleRig) {
			r.client(tcpFlagSYN)
			r.server(tcpFlagSYN | tcpFlagACK)
		}},
		{"closed by the client", 120, func(r *polIdleRig) {
			r.handshake()
			r.client(tcpFlagFIN | tcpFlagACK)
			r.server(tcpFlagFIN | tcpFlagACK)
			r.client(tcpFlagACK)
		}},
		{"closed by the server", 120, func(r *polIdleRig) {
			r.handshake()
			r.server(tcpFlagFIN | tcpFlagACK)
			r.client(tcpFlagFIN | tcpFlagACK)
			r.server(tcpFlagACK)
		}},
		{"reset by the client", 10, func(r *polIdleRig) {
			r.handshake()
			r.client(tcpFlagRST)
		}},
		{"reset by the server", 10, func(r *polIdleRig) {
			r.handshake()
			r.server(tcpFlagRST | tcpFlagACK)
		}},
		{"refused", 10, func(r *polIdleRig) {
			r.client(tcpFlagSYN)
			r.server(tcpFlagRST | tcpFlagACK)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newPolIdleRig(t)
			tc.run(r)
			if n := r.ct.Active(); n != 1 {
				t.Fatalf("table holds %d sessions, want 1", n)
			}
			r.idle(time.Duration(tc.limit-2) * time.Second)
			if n := r.ct.Active(); n != 1 {
				t.Fatalf("session gone after %d s, before its limit of %d (%d left)", tc.limit-2, tc.limit, n)
			}
			r.idle(4 * time.Second)
			if n := r.ct.Active(); n != 0 {
				t.Fatalf("session kept past its limit of %d s (%d left)", tc.limit, n)
			}
		})
	}
}

// TestPolicyUDPKeepsItsLimit: nothing about UDP changed.
func TestPolicyUDPKeepsItsLimit(t *testing.T) {
	r := newPolIdleRig(t)
	if out, _ := inject(t, r.dp, 0, mkL4(podA, podB, protoUDP, polIdleCliPort, 53)); out == nil {
		t.Fatalf("UDP request dropped: %v", r.dp.Drops)
	}
	if out, _ := inject(t, r.dp, 1, mkL4(podB, podA, protoUDP, 53, polIdleCliPort)); out == nil {
		t.Fatal("UDP reply denied")
	}
	r.idle(250 * time.Second)
	if n := r.ct.Active(); n != 1 {
		t.Fatalf("UDP session gone after 250 s (%d left)", n)
	}
	r.idle(100 * time.Second)
	if n := r.ct.Active(); n != 0 {
		t.Fatalf("UDP session kept past 5 minutes (%d left)", n)
	}
}

// TestPolicyNewSYNOnAnEndedConnectionIsDecidedAgain: pod A, under deny-all
// ingress, opened a connection to pod B, and the connection has ended. Its
// session is still in the table. A SYN from B on the same ports is not a
// packet of that connection: it is B opening a connection into A, which the
// policy denies, and the session of the connection that ended must not
// permit it. A new SYN from A is A's to send: it is permitted on its own
// account and gets a session of its own, with nothing of the old one.
func TestPolicyNewSYNOnAnEndedConnectionIsDecidedAgain(t *testing.T) {
	for _, end := range []struct {
		name string
		do   func(r *polIdleRig)
	}{
		{"reset by the client", func(r *polIdleRig) { r.client(tcpFlagRST) }},
		{"reset by the server", func(r *polIdleRig) { r.server(tcpFlagRST | tcpFlagACK) }},
		{"closed by both", func(r *polIdleRig) {
			r.client(tcpFlagFIN | tcpFlagACK)
			r.server(tcpFlagFIN | tcpFlagACK)
			r.client(tcpFlagACK)
		}},
	} {
		r := newPolIdleRig(t)
		r.handshake()
		// While the connection is open, a stray SYN from B is a packet of
		// an open connection and changes nothing about it.
		if !r.server(tcpFlagSYN) || !r.server(tcpFlagPSH|tcpFlagACK) {
			t.Fatalf("%s: a packet of the open connection was denied", end.name)
		}
		end.do(r)
		if st := r.ct.Stats(); st.Active != 1 || st.Finished != 1 {
			t.Fatalf("%s: %+v, want the ended connection's session still in the table", end.name, st)
		}
		// The last acknowledgements of the old connection still pass.
		if !r.server(tcpFlagACK) {
			t.Fatalf("%s: an ACK of the ended connection was denied", end.name)
		}
		if r.server(tcpFlagSYN) {
			t.Fatalf("%s: a SYN from the server into a pod under deny-all ingress was permitted by the session of a connection that has ended", end.name)
		}
		if st := r.ct.Stats(); st.Active != 1 || st.Finished != 1 || st.Replaced != 0 {
			t.Fatalf("%s: after the denied SYN: %+v, want the old session untouched", end.name, st)
		}
		r.client(tcpFlagSYN)
		st := r.ct.Stats()
		if st.Active != 1 || st.Unanswered != 1 || st.Finished != 0 || st.Replaced != 1 || st.Created != 2 {
			t.Fatalf("%s: after the client's new SYN: %+v, want a new session in the old one's place", end.name, st)
		}
		if !r.server(tcpFlagSYN | tcpFlagACK) {
			t.Fatalf("%s: the SYN-ACK of the new connection was denied", end.name)
		}
		polCheckTable(t, r.ct, true)
	}
}

// TestPolicyFragmentSessionIsKeptLikeItsConnection: the later fragments of
// a TCP connection have no ports and no flags the node can read, and get a
// session of their own. Once fragments have gone both ways it is kept as an
// established connection is: the far side's next fragment after 61 s of
// silence still has its session (a half-open handshake would be gone after
// 60), and in a table of one a new connection does not take its place while
// the fragments keep going.
func TestPolicyFragmentSessionIsKeptLikeItsConnection(t *testing.T) {
	fwd := natSessKey{proto: protoTCP, srcA: 1, dstA: 2}
	rev := natSessKey{proto: protoTCP, srcA: 2, dstA: 1}
	now := int64(1000e9)
	ct := NewPolConntrack(0, 0)
	if ct.Open(protoTCP, 1, 2, 0, 0, 0, 1, now, 100, 0) != PolOpenCreated {
		t.Fatal("the first fragment made no session")
	}
	for i := 0; i < 5; i++ {
		now += 1e6
		if ct.seen(rev, now, 100, 0) != polSeenYes || ct.seen(fwd, now, 100, 0) != polSeenYes {
			t.Fatal("a fragment of the session was not recognised")
		}
	}
	se := ct.session(fwd)
	if se.list != sessListProtected || ct.idleNs(se) != ct.idleTCPEst {
		t.Fatalf("fragments both ways: list %d, idle limit %d s, want it kept as established", se.list, ct.idleNs(se)/1e9)
	}
	now += 61e9
	ct.sweep(now)
	if ct.seen(rev, now, 100, 0) != polSeenYes {
		t.Fatal("after 61 s of silence the far side's fragment has no session")
	}

	ct = NewPolConntrack(0, 0)
	ct.SetLimit(1)
	ct.Open(protoTCP, 1, 2, 0, 0, 0, 1, now, 100, 0)
	ct.seen(rev, now, 100, 0)
	for i := int64(1); i <= 6; i++ {
		ct.seen(fwd, now+i*1e9, 100, 0)
		ct.seen(rev, now+i*1e9, 100, 0)
	}
	if got := ct.Open(protoTCP, 9, 9, 1, 1, 0, 1, now+6e9, 100, tcpFlagSYN); got != PolOpenFull || ct.session(fwd) == nil {
		t.Fatalf("a new connection in a table of one: Open = %d, fragment session there = %v, want it refused and the session kept",
			got, ct.session(fwd) != nil)
	}
}

// polFragment returns one of the two fragments of a TCP segment of 48 bytes,
// a header and 28 bytes of data: the first 24 bytes at offset 0 with more to
// come, or the other 24 at offset 24, the last. Both are whole eight-byte
// units, they meet with no gap, and they have one IP id.
func polFragment(src, dst uint32, sport, dport uint16, flags uint8, later bool) []byte {
	whole := mkTCPFlags(src, dst, sport, dport, flags)
	seg := append(append([]byte{}, whole[EthHeaderLen+IPv4HeaderLen:]...), make([]byte, 28)...)
	for i := 20; i < len(seg); i++ {
		seg[i] = byte(i)
	}
	part, field := seg[:24], uint16(0x2000) // offset 0, more fragments
	if later {
		part, field = seg[24:], 24/8 // offset 24, the last fragment
	}
	p := append(append([]byte{}, whole[:EthHeaderLen+IPv4HeaderLen]...), part...)
	ip := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	binary.BigEndian.PutUint16(ip[2:4], uint16(IPv4HeaderLen+len(part)))
	binary.BigEndian.PutUint16(ip[4:6], 0x4d2)
	binary.BigEndian.PutUint16(ip[6:8], field)
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
	return p
}

// TestPolicyFragmentedExchangeThroughTheNode: a TCP exchange whose segments
// are fragmented, through the policy node, both ways. The first fragments
// carry the ports and the flags and belong to the connection's session; the
// later ones are filed under the two addresses alone, in a record made as a
// fragment record. With fragments one way it is on the datagram list; when
// later fragments have gone both ways it is on the protected list with the
// idle limit of an established connection, and the server's later fragments
// reach the client, who is under deny-all ingress. A connection picked up
// in mid-stream by an ordinary segment is no fragment record.
func TestPolicyFragmentedExchangeThroughTheNode(t *testing.T) {
	r := newPolIdleRig(t)
	send := func(what string, port uint16, p []byte) {
		t.Helper()
		if out, _ := inject(t, r.dp, port, p); out == nil {
			t.Fatalf("%s dropped: %v", what, r.dp.Drops)
		}
	}
	r.handshake()
	send("the client's first fragment", 0, polFragment(podA, podB, polIdleCliPort, polIdleSrvPort, tcpFlagACK|tcpFlagPSH, false))
	send("the client's later fragment", 0, polFragment(podA, podB, polIdleCliPort, polIdleSrvPort, 0, true))
	scope := uint32(r.dp.v4FibForIf(0).ID)
	rec := r.ct.session(natSessKey{proto: protoTCP, srcA: podA, dstA: podB, scope: scope})
	if rec == nil || !rec.laterFragment || rec.facts != 0 || rec.list != sessListUnanswered || r.ct.idleNs(rec) != r.ct.idleTCP {
		t.Fatalf("after the client's later fragment: record %+v, want a fragment record, unanswered, with the TCP idle limit", rec)
	}
	send("the server's first fragment", 1, polFragment(podB, podA, polIdleSrvPort, polIdleCliPort, tcpFlagACK|tcpFlagPSH, false))
	send("the server's later fragment", 1, polFragment(podB, podA, polIdleSrvPort, polIdleCliPort, 0, true))
	if rec.list != sessListProtected || r.ct.idleNs(rec) != r.ct.idleTCPEst {
		t.Fatalf("after fragments both ways: list %d, idle limit %d s, want the record kept as an established connection",
			rec.list, r.ct.idleNs(rec)/1e9)
	}
	// Past the minute a half-open handshake is kept, the server's later
	// fragment still has its record.
	r.idle(61 * time.Second)
	send("the server's later fragment after 61 s", 1, polFragment(podB, podA, polIdleSrvPort, polIdleCliPort, 0, true))
	if r.ct.Active() != 2 {
		t.Fatalf("%d sessions, want the connection's and the fragments'", r.ct.Active())
	}
	// Another connection, picked up in mid-stream by a whole segment.
	send("a segment of a connection the table does not know", 0, mkTCPFlags(podA, podB, polIdleCliPort+1, polIdleSrvPort, tcpFlagACK))
	if se := r.ct.session(natSessKey{proto: protoTCP, srcA: podA, dstA: podB, srcP: polIdleCliPort + 1, dstP: polIdleSrvPort, scope: scope}); se == nil ||
		se.facts != 0 || se.list != sessListUnanswered {
		t.Fatalf("a connection picked up in mid-stream: %+v, want an unanswered session and no fragment record", se)
	}
}

// TestPolicyOneWayFragmentsKeepTheirRecord: a transfer whose segments are
// fragmented in one direction; the other side's acknowledgements are whole
// segments on the connection's own session, so nothing ever comes back on
// the fragment record. The table is at its limit, kept full by connections
// nobody answers. The fragment record is there throughout, the same one,
// and no fragment is dropped: it is not a session nobody answered, which
// would make way after a second, with every fragment after that asking for
// a place again. It makes way like an answered datagram flow: when it has
// been silent for thirty seconds and nothing else can. Upload (the client's
// segments fragmented) and download (the server's).
func TestPolicyOneWayFragmentsKeepTheirRecord(t *testing.T) {
	for _, upload := range []bool{true, false} {
		dp := polRig(t)
		// The client is under policy: out to anything, and in from the
		// server on any port, which is what a later fragment of the
		// server's needs when the table does not know it yet.
		dp.SetEndpointPolicy(0, podA, true, []PolRuleSpec{{Net: podB, Mask: 0xffffffff, Proto: uint16(protoTCP)}}, false, nil)
		ct := dp.pol.ct
		now := SessionNowNS()
		dp.SessionClock = func() int64 { return now }
		fwd := func(p []byte) bool { out, _ := inject(t, dp, 0, p); return out != nil } // from the client
		rev := func(p []byte) bool { out, _ := inject(t, dp, 1, p); return out != nil } // from the server
		if !fwd(mkTCPFlags(podA, podB, polIdleCliPort, polIdleSrvPort, tcpFlagSYN)) ||
			!rev(mkTCPFlags(podB, podA, polIdleSrvPort, polIdleCliPort, tcpFlagSYN|tcpFlagACK)) ||
			!fwd(mkTCPFlags(podA, podB, polIdleCliPort, polIdleSrvPort, tcpFlagACK)) {
			t.Fatalf("handshake dropped: %v", dp.Drops)
		}
		// data sends one fragmented segment the way of the transfer, and the
		// other side's acknowledgement, a whole segment.
		data := func() bool {
			if upload {
				return fwd(polFragment(podA, podB, polIdleCliPort, polIdleSrvPort, tcpFlagACK, false)) &&
					fwd(polFragment(podA, podB, polIdleCliPort, polIdleSrvPort, 0, true)) &&
					rev(mkTCPFlags(podB, podA, polIdleSrvPort, polIdleCliPort, tcpFlagACK))
			}
			return rev(polFragment(podB, podA, polIdleSrvPort, polIdleCliPort, tcpFlagACK, false)) &&
				rev(polFragment(podB, podA, polIdleSrvPort, polIdleCliPort, 0, true)) &&
				fwd(mkTCPFlags(podA, podB, polIdleCliPort, polIdleSrvPort, tcpFlagACK))
		}
		if !data() {
			t.Fatalf("upload %v: the first segment was dropped: %v", upload, dp.Drops)
		}
		scope := uint32(dp.v4FibForIf(0).ID)
		key := natSessKey{proto: protoTCP, srcA: podA, dstA: podB, scope: scope}
		rec := ct.session(key)
		if rec == nil || !rec.laterFragment || rec.list != sessListUnanswered {
			t.Fatalf("upload %v: the fragment record %+v, want one that is unanswered after its first fragment", upload, rec)
		}
		// The transfer's next segments: the one a quarter of a second after
		// the first shows that the fragments keep coming.
		now += sessFragmentStreamNs - 1
		if !data() || rec.list != sessListUnanswered {
			t.Fatalf("upload %v: a fragment a nanosecond short of a quarter second: list %d, drops %v", upload, rec.list, dp.Drops)
		}
		now++
		if !data() || rec.list != sessListDatagram || rec.facts != sessFragmentStream {
			t.Fatalf("upload %v: a fragment a quarter second after the first: list %d, facts %#x, want the record with the datagram flows", upload, rec.list, rec.facts)
		}
		// A table of eight, and twenty connections a second that nobody
		// answers, for a minute; a segment of the transfer every 100 ms.
		ct.SetLimit(8)
		flood := uint16(20000)
		for ms := 0; ms < 60_000; ms++ {
			now += 1e6
			if ms%50 == 0 {
				flood++
				fwd(mkTCPFlags(podA, podB, flood, polIdleSrvPort, tcpFlagSYN))
			}
			if ms%100 == 0 && !data() {
				t.Fatalf("upload %v: a segment of the transfer was dropped after %d ms under pressure: %v", upload, ms, dp.Drops)
			}
			if ms%1000 == 0 && ct.session(key) != rec {
				t.Fatalf("upload %v: the fragment record was replaced after %d ms", upload, ms)
			}
		}
		st := ct.Stats()
		if st.Full == 0 || st.EvictedUnanswered == 0 || st.Active != 8 || st.AnsweredDatagrams != 1 || rec.list != sessListDatagram {
			t.Fatalf("upload %v: %+v: the table was not under pressure, or the record left its list", upload, st)
		}
		// While it talked it was put at the tail of its list again every five
		// seconds, like a datagram flow that talks.
		if age := now - rec.links.stamp; age < 0 || age >= sessDatagramRefreshNs {
			t.Fatalf("upload %v: the record was last put on its list %d ms ago, want within five seconds", upload, age/1e6)
		}
		// The transfer stops. Six connections are made in the places of the
		// flood's leftovers: the table then holds seven connections and the
		// fragment record, and only the record can make way.
		last := now
		now += 2e9
		for c := uint16(1); c <= 6; c++ {
			if !fwd(mkTCPFlags(podA, podB, 30000+c, polIdleSrvPort, tcpFlagSYN)) ||
				!rev(mkTCPFlags(podB, podA, polIdleSrvPort, 30000+c, tcpFlagSYN|tcpFlagACK)) ||
				!fwd(mkTCPFlags(podA, podB, 30000+c, polIdleSrvPort, tcpFlagACK)) {
				t.Fatalf("upload %v: connection %d not made: %v, %+v", upload, c, dp.Drops, ct.Stats())
			}
		}
		if st := ct.Stats(); st.Active != 8 || st.Unanswered != 0 || st.AnsweredDatagrams != 1 || ct.session(key) != rec {
			t.Fatalf("upload %v: %+v, want seven connections and the fragment record", upload, st)
		}
		now = last + sessDatagramIdleNs - 1e9
		if fwd(mkTCPFlags(podA, podB, 31000, polIdleSrvPort, tcpFlagSYN)) || ct.session(key) != rec {
			t.Fatalf("upload %v: the fragment record made way after 29 s of silence", upload)
		}
		now = last + sessDatagramIdleNs
		if !fwd(mkTCPFlags(podA, podB, 31001, polIdleSrvPort, tcpFlagSYN)) || ct.session(key) != nil {
			t.Fatalf("upload %v: after 30 s of silence the fragment record did not make way for a new connection: %v", upload, dp.Drops)
		}
		if st := ct.Stats(); st.EvictedDatagrams != 1 || st.Created != uint64(st.Active)+st.Expired+st.Evicted+st.Replaced {
			t.Fatalf("upload %v: %+v", upload, st)
		}
		polCheckTable(t, ct, true)
	}
}
