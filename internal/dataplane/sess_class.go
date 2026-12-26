package dataplane

// What a session of the two shared session tables (sess_cap.go) is known to
// be, and so which of its shard's lists it is on: who makes way for a new
// session in a full table is decided by class, and within a class by age.
//
// The facts are what the packets that went by have shown, by their direction
// and their TCP flags. This is classification by observed flags, not a
// verification of TCP: no sequence number is looked at, so a forged FIN or
// RST with the right addresses and ports closes a session here as it would
// in a stateful filter that does not track windows. What it decides is how
// long a session is kept and whether it may make way; it never decides
// whether a packet of an existing session is forwarded.

// Facts about a session. A bit is only ever added, until the tuple starts a
// new connection, which is a new session (sessRestart).
const (
	sessSyn      uint8 = 1 << iota // TCP: the opening SYN was seen (not set on a session picked up in mid-stream)
	sessReply                      // TCP: a packet came back
	sessEst                        // TCP: the connection is established
	sessFinFwd                     // TCP: a FIN from the side that opened the session
	sessFinRev                     // TCP: a FIN from the other side
	sessRst                        // TCP: a RST, from either side
	sessAnswered                   // any other protocol: a packet came back
	// sessFragmentStream: TCP, the session is the record of a connection's
	// later fragments (polSession.laterFragment; the policy node makes
	// such records, the load balancer has none), and the fragments have
	// kept coming: one arrived sessFragmentStreamNs or more after the
	// record was made. A record of a single fragment, or of one burst,
	// does not have it. This is the eighth bit: the byte is full.
	sessFragmentStream
)

// sessFragmentStreamNs is how long after it was made a record of later TCP
// fragments has to see another fragment from the same side to count as a
// transfer that goes on (sessFragmentStream), and be kept like a datagram
// flow that talks. Until then it is a session nobody answered and makes way
// after a second like any: a fragment from each of many addresses must not
// hold a place for thirty seconds each. A fragmented transfer sends its next
// segment within the quarter second; one that sends less than a fragmented
// segment a second can lose its record in a full table before it does.
const sessFragmentStreamNs = int64(250e6)

// The lists of a shard, and so the classes of session. Each session in a
// table is on exactly one. The order of the first three is the order in
// which they make way.
const (
	sessListNone       uint8 = iota // not in the table: not yet filed, or removed
	sessListFinished                // TCP that a RST or a FIN from each side has ended
	sessListUnanswered              // nothing has come back, any protocol
	sessListHalfOpen                // TCP that was answered and whose handshake is not complete
	sessListDatagram                // UDP and ICMP with a packet in return (the answered datagrams), and TCP fragment records seen one way whose fragments keep coming
	sessListProtected               // established TCP, also with one FIN seen; answered sessions of any protocol but TCP, UDP and ICMP
	sessLists                       // how many there are, with none
)

// sessOrdered is the lists whose sessions make way by age: the oldest of
// each is its head, and each shard publishes the stamps of the three heads.
const sessOrdered = 3

// sessGrace is how long a session has been in its class before it makes way
// for a new one, for the three ordered classes: a second after a connection
// ended, a second after a session nobody answered was made, and five seconds
// after the first answer to a handshake that has not completed since.
var sessGrace = [sessOrdered + 1]int64{
	sessListFinished:   1e9,
	sessListUnanswered: 1e9,
	sessListHalfOpen:   5e9,
}

// The idle limits of the classes that have one of their own. Everything else
// keeps the limit its table gives it (dnatRec.idleNs, PolConntrack.idleNs).
const (
	// sessIdleRstNs: a connection a RST has ended. Nothing more can come on
	// it but stray packets.
	sessIdleRstNs = int64(10e9)
	// sessIdleClosedNs: a connection both sides have closed with a FIN. The
	// last acknowledgements and a retransmitted FIN still belong to it. The
	// policy table uses it; the DNAT store keeps such a connection for its
	// short limit, lbDNATIdleNs, which is the same two minutes (below).
	sessIdleClosedNs = int64(120e9)
	// sessIdleHalfOpenNs: a handshake that was answered and not completed.
	sessIdleHalfOpenNs = int64(60e9)
)

// A closed connection is kept as long in both tables: neither difference
// may be negative.
const (
	_ = uint64(lbDNATIdleNs - sessIdleClosedNs)
	_ = uint64(sessIdleClosedNs - lbDNATIdleNs)
)

// sessDatagramIdleNs is how long an answered datagram flow (UDP, ICMP, or in
// the policy table a record of TCP fragments seen one way that keep coming)
// has been silent
// before it may make way. It is a threshold for making way in a full table,
// not an expiry: a silent flow may make way from thirty seconds on, and
// otherwise stays to its idle limit (120 s in the DNAT store; 300 s for UDP
// and ICMP and 600 s for a one-way fragment record in the policy table, by
// default).
const sessDatagramIdleNs = int64(30e9)

// sessDatagramRefreshNs is how long an answered datagram flow that keeps
// talking stays where it is on its list: a packet that finds the flow
// placed that long ago moves it to the tail. The list is thereby in the
// order of the flows' last packets to within this grain, the flows that
// talk are behind the ones that stopped, and a search that starts at the
// head starts among the silent. Not every packet, because a move is a
// write under the shard's lock: one per flow per five seconds is.
const sessDatagramRefreshNs = int64(5e9)

// sessFinished reports whether the facts are those of a TCP connection that
// has ended: a RST, or a FIN from each side.
func sessFinished(facts uint8) bool {
	return facts&sessRst != 0 || facts&(sessFinFwd|sessFinRev) == sessFinFwd|sessFinRev
}

// sessClassOf is the list a session with these facts belongs on.
func sessClassOf(proto, facts uint8) uint8 {
	if proto != protoTCP {
		switch {
		case facts&sessAnswered == 0:
			return sessListUnanswered
		case proto == protoUDP || proto == protoICMP:
			// Flows with no connection to follow, of the two protocols
			// that are mostly short exchanges: a DNS query, a ping.
			return sessListDatagram
		}
		// Anything else that was answered (SCTP, GRE, ESP) is kept like an
		// established connection and leaves only by expiry.
		return sessListProtected
	}
	switch {
	case sessFinished(facts):
		return sessListFinished
	case facts&sessEst != 0:
		return sessListProtected // also with one FIN seen: half-closed, and still carrying data one way
	case facts&sessFragmentStream != 0:
		// The later fragments of a connection, seen one way, and still
		// coming: a transfer whose segments are fragmented in one
		// direction, with the other side's acknowledgements on the
		// connection's own session. Nothing ever comes back on this record,
		// and it is no session nobody answered: it is kept while it talks
		// and makes way when it has been silent for thirty seconds, like an
		// answered datagram flow. (With fragments back it is established,
		// above; before the fragments have kept coming it is unanswered,
		// below.)
		return sessListDatagram
	case facts&sessReply != 0:
		return sessListHalfOpen
	}
	return sessListUnanswered
}

// sessBareSYN reports whether TCP flags are those of a packet that opens a
// connection: SYN without ACK, FIN or RST. The ECN bits a modern stack sets
// on its SYN (ECE, CWR) are not looked at.
func sessBareSYN(tcpFlags uint8) bool {
	return tcpFlags&(tcpFlagSYN|tcpFlagACK|tcpFlagFIN|tcpFlagRST) == tcpFlagSYN
}

// sessRestart reports whether a packet with these flags starts a new
// connection on a tuple whose session has these facts: a bare SYN on a
// connection that has ended. The stores then replace the session with a new
// one in the place it had. A bare SYN on anything else is a retransmission
// or a stray, and changes nothing: it does not make an opening session young
// again, and it does not demote an established one.
func sessRestart(proto, facts, tcpFlags uint8) bool {
	return proto == protoTCP && sessBareSYN(tcpFlags) && sessFinished(facts)
}

// sessStep returns the facts of a session after one more of its packets. rev
// says the packet travels against the direction the session was opened in;
// tcpFlags is 0 for a packet whose flags are not known (another protocol, a
// later fragment). The caller has dealt with sessRestart.
//
//	first forward SYN                 nothing has come back: unanswered
//	forward SYN again                 no change
//	first packet back (a SYN-ACK)     half-open
//	more of them                      no change
//	forward ACK after that, without   established; data on it counts, and
//	  SYN or RST                      so does a FIN-ACK, which also closes
//	                                  the opener's half
//	FIN                               remembered by direction; with one, the
//	                                  session is still established
//	FIN from the other side too       finished
//	RST, either way, at any time      finished
//
// A session picked up in mid-stream, made by a packet that was not a SYN
// (the daemon restarted under an open connection), has no handshake to
// follow: a packet back that is not a SYN makes it established, since
// traffic has then been seen both ways. One forward ACK alone does not.
//
// A TCP packet whose flags cannot be read (flags 0: a later fragment, which
// the policy node files under a session of its own with no ports, or a
// segment cut short) is never a SYN, so the same holds for it: one back on a
// session that saw no SYN makes it established. A session of fragments is
// then kept like the connection it belongs to, for as long as fragments go
// both ways, and is not a half-open handshake that nobody will complete.
//
// PolConntrack.seen has a hand-written switch that says, without calling
// this, which packets cannot change a session's facts (its quiet path): a
// change here has to be made there, and TestPolSeenQuietPathAgreesWithTheStep
// holds the two together.
func sessStep(proto, facts uint8, rev bool, tcpFlags uint8) uint8 {
	if proto != protoTCP {
		if rev {
			facts |= sessAnswered
		}
		return facts
	}
	if tcpFlags == 0 {
		if rev {
			facts |= sessReply
			if facts&sessSyn == 0 {
				facts |= sessEst // no handshake to follow: both ways seen
			}
		}
		return facts
	}
	if sessBareSYN(tcpFlags) {
		if !rev {
			facts |= sessSyn
		}
		return facts
	}
	if tcpFlags&tcpFlagRST != 0 {
		facts |= sessRst
	}
	if tcpFlags&tcpFlagFIN != 0 {
		if rev {
			facts |= sessFinRev
		} else {
			facts |= sessFinFwd
		}
	}
	if rev {
		if facts&sessSyn == 0 && tcpFlags&tcpFlagSYN == 0 {
			facts |= sessEst // mid-stream: both ways seen
		}
		return facts | sessReply
	}
	// The opener's acknowledgement of the answer completes the handshake,
	// also when it carries a FIN: the ACK and the FIN of a client that had
	// nothing to send can be one segment, or the plain ACK may have been
	// lost. The connection is then established and half-closed at once,
	// and the other side may go on sending.
	if facts&sessReply != 0 && tcpFlags&(tcpFlagSYN|tcpFlagRST) == 0 && tcpFlags&tcpFlagACK != 0 {
		facts |= sessEst
	}
	return facts
}
