package dataplane

import (
	"encoding/binary"
	"testing"
)

// polErrRig: pod A under an endpoint policy that lets it open anything and
// lets ICMP in from the router C, and nothing else. A has a connection to
// pod B, and C sends A the ICMP errors of the path.
type polErrRig struct {
	t  *testing.T
	dp *Dataplane
	ct *PolConntrack
}

func newPolErrRig(t *testing.T, permitICMP bool) *polErrRig {
	t.Helper()
	dp := polRig(t)
	var in []PolRuleSpec
	if permitICMP {
		in = []PolRuleSpec{{Net: extC, Mask: 0xffffffff, Proto: uint16(protoICMP)}}
	}
	dp.SetEndpointPolicy(0, podA, true, in, false, nil)
	r := &polErrRig{t: t, dp: dp, ct: dp.pol.ct}
	for _, p := range []struct {
		port uint16
		pkt  []byte
	}{
		{0, mkTCPFlags(podA, podB, 40000, 8080, tcpFlagSYN)},
		{1, mkTCPFlags(podB, podA, 8080, 40000, tcpFlagSYN|tcpFlagACK)},
		{0, mkTCPFlags(podA, podB, 40000, 8080, tcpFlagACK)},
	} {
		if out, _ := inject(t, dp, p.port, p.pkt); out == nil {
			t.Fatalf("handshake dropped: %v", dp.Drops)
		}
	}
	return r
}

// polErr is an ICMP error from the router to pod A that quotes a packet of
// proto from qSrc to qDst.
func polErr(typ, code byte, proto uint8, qSrc, qDst uint32) []byte {
	p := mkICMPError(extC, podA, typ, code, qSrc, qDst, 40000, 8080)
	icmp := p[EthHeaderLen+IPv4HeaderLen:]
	q := icmp[8:]
	q[9] = proto
	q[10], q[11] = 0, 0
	binary.BigEndian.PutUint16(q[10:12], ChecksumIPv4(q[:IPv4HeaderLen]))
	setL3Checksum(icmp)
	return p
}

// fromRouter sends a packet in at the router's port and reports whether it
// was forwarded.
func (r *polErrRig) fromRouter(p []byte) bool {
	r.t.Helper()
	out, _ := inject(r.t, r.dp, 2, p)
	return out != nil
}

// TestPolicyForwardsAPermittedICMPErrorWithoutASession: an ICMP error the
// policy permits is forwarded and gets no session. It needs no place in the
// table: the fragmentation-needed of an established connection gets through
// a table that the connection's own session fills, where it would otherwise
// be refused and the connection be left without its path MTU. It takes
// nobody's place either, and it counts as nothing: no session made, none
// evicted, none refused. An error the policy denies is dropped as before.
func TestPolicyForwardsAPermittedICMPErrorWithoutASession(t *testing.T) {
	fragNeeded := func() []byte { return polErr(icmpDestUnreachable, 4, protoTCP, podA, podB) }
	same := func(r *polErrRig, what string, before SessTableStats, sessions uint64) {
		t.Helper()
		if st := r.ct.Stats(); st != before || r.dp.Pol.Sessions != sessions {
			t.Fatalf("%s: the table's numbers changed: %+v, were %+v (sessions made by this worker %d, were %d)", what, st, before, r.dp.Pol.Sessions, sessions)
		}
	}
	// The table's only place is the connection's.
	{
		r := newPolErrRig(t, true)
		r.ct.SetLimit(1)
		before, made := r.ct.Stats(), r.dp.Pol.Sessions
		if !r.fromRouter(fragNeeded()) {
			t.Fatalf("fragmentation-needed for an established connection was dropped in a full table: %v", r.dp.Drops)
		}
		same(r, "a full table", before, made)
		if r.dp.Drops[ErrPolFull] != 0 {
			t.Fatalf("drops: %v", r.dp.Drops)
		}
	}
	// Room to spare: forwarded, and still no session.
	{
		r := newPolErrRig(t, true)
		before, made := r.ct.Stats(), r.dp.Pol.Sessions
		for _, p := range [][]byte{
			fragNeeded(),
			polErr(icmpDestUnreachable, 3, protoUDP, podA, podB), // port unreachable, a UDP quote
			polErr(icmpTimeExceeded, 0, protoTCP, podA, podB),
			polErr(icmpParamProblem, 0, protoUDP, podA, podB),
			// The quote as NAT in front of the policy leaves it: other
			// addresses than the packet's own.
			polErr(icmpDestUnreachable, 4, protoTCP, 0xc0000201, 0xc6336401),
		} {
			if !r.fromRouter(p) {
				t.Fatalf("a permitted ICMP error (type %d) was dropped: %v", p[EthHeaderLen+IPv4HeaderLen], r.dp.Drops)
			}
		}
		same(r, "a table with room", before, made)
	}
	// Full, with a session that could make way: it stays.
	{
		r := newPolErrRig(t, true)
		if out, _ := inject(t, r.dp, 0, mkTCPFlags(podA, podB, 40001, 8080, tcpFlagSYN)); out == nil {
			t.Fatalf("the second connection's SYN was dropped: %v", r.dp.Drops)
		}
		r.ct.SetLimit(2)
		now := SessionNowNS() + 10e9 // the unanswered session is ten seconds old
		r.dp.SessionClock = func() int64 { return now }
		before, made := r.ct.Stats(), r.dp.Pol.Sessions
		if !r.fromRouter(fragNeeded()) {
			t.Fatalf("a permitted ICMP error was dropped: %v", r.dp.Drops)
		}
		same(r, "a full table with an unanswered session", before, made)
	}
	// A whole error in a padded frame is an error all the same.
	{
		r := newPolErrRig(t, true)
		r.ct.SetLimit(1)
		before, made := r.ct.Stats(), r.dp.Pol.Sessions
		if !r.fromRouter(append(fragNeeded(), make([]byte, 20)...)) {
			t.Fatalf("a permitted ICMP error in a padded frame was dropped: %v", r.dp.Drops)
		}
		same(r, "a padded frame", before, made)
	}
	// The policy does not permit ICMP from the router: dropped by policy.
	{
		r := newPolErrRig(t, false)
		before, made := r.ct.Stats(), r.dp.Pol.Sessions
		if r.fromRouter(fragNeeded()) {
			t.Fatal("an ICMP error the policy denies was forwarded")
		}
		same(r, "a denied error", before, made)
		if r.dp.Drops[ErrNetPolDeny] != 1 || r.dp.Drops[ErrPolFull] != 0 {
			t.Fatalf("drops: %v, want one policy deny", r.dp.Drops)
		}
	}
}

// TestPolicyICMPThatIsNoErrorIsAdmittedAsBefore: an echo request needs a
// session, so that its reply is known: in a full table it is refused, and
// with room it gets one. So does an ICMP error cut short of the header it
// quotes, which is not taken for an error.
func TestPolicyICMPThatIsNoErrorIsAdmittedAsBefore(t *testing.T) {
	short := func() []byte {
		p := polErr(icmpDestUnreachable, 4, protoTCP, podA, podB)
		p = p[:EthHeaderLen+IPv4HeaderLen+8+12] // the ICMP header and twelve bytes of the quote
		ip := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
		binary.BigEndian.PutUint16(ip[2:4], uint16(len(p)-EthHeaderLen))
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
		setL3Checksum(p[EthHeaderLen+IPv4HeaderLen:])
		return p
	}
	// The same error with bytes after the end of the packet, as a frame
	// padded to its smallest size has: they are not the rest of the quote.
	padded := func() []byte { return append(short(), make([]byte, 20)...) }
	for name, pkt := range map[string]func() []byte{
		"an error cut short, in a padded frame": padded,
		"an echo request":                       func() []byte { return mkICMP(extC, podA, 8, 7, 1) },
		"an error cut short":                    short,
		"a redirect":                            func() []byte { return polErr(icmpRedirect, 1, protoTCP, podA, podB) },
		"an echo reply nobody asked for":        func() []byte { return mkICMP(extC, podA, 0, 9, 1) },
	} {
		r := newPolErrRig(t, true)
		r.ct.SetLimit(1)
		if r.fromRouter(pkt()) || r.dp.Drops[ErrPolFull] != 1 || r.ct.Stats().Full != 1 {
			t.Fatalf("%s into a full table: drops %v, %+v, want it refused for want of a place", name, r.dp.Drops, r.ct.Stats())
		}
		r = newPolErrRig(t, true)
		if !r.fromRouter(pkt()) || r.ct.Active() != 2 || r.dp.Pol.Sessions != 2 {
			t.Fatalf("%s into a table with room: %d sessions, drops %v, want it forwarded with a session of its own", name, r.ct.Active(), r.dp.Drops)
		}
	}
}
