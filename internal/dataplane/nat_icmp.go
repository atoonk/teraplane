package dataplane

// ICMP error translation (M4, docs/DESIGN-CGNAT.md §4.4) — RFC 5508.
//
// An ICMP error carries a copy of the packet that caused it. For a NAT that
// means the error has TWO tuples to translate: the outer header, addressed to
// the public mapping, and the quoted inner header, which is the translated
// packet as it left us. Translating only the outer delivers an error that
// describes a connection the inside host does not recognise; translating
// neither, which is what Teraplane did, means the error never reaches the
// inside host at all.
//
// What that costs in practice is every diagnostic that rides ICMP errors:
//
//   - traceroute through the NAT shows nothing past the NAT
//   - path-MTU discovery breaks, because "fragmentation needed" is addressed to
//     the public address and dropped there — the connection then hangs on the
//     first large packet rather than failing cleanly, which is the worst
//     failure mode available
//   - "connection refused" arrives as a timeout instead
//
// The session is found by the tuple INSIDE the quoted packet, reversed: the
// quote is an outbound packet of ours, so its (src,dst) is the session's
// forward direction as the remote saw it, which is the session's reverse key.

import "encoding/binary"

// ICMP types that carry a quoted datagram (RFC 792, RFC 1191).
const (
	icmpDestUnreachable = 3
	icmpSourceQuench    = 4
	icmpRedirect        = 5
	icmpTimeExceeded    = 11
	icmpParamProblem    = 12
)

// icmpCarriesQuote reports whether this ICMP type quotes the packet that
// triggered it.
func icmpCarriesQuote(typ uint8) bool {
	switch typ {
	case icmpDestUnreachable, icmpSourceQuench, icmpRedirect, icmpTimeExceeded, icmpParamProblem:
		return true
	}
	return false
}

// icmpQuote locates the quoted IPv4 header inside an ICMP error and returns
// its offset, its L4 offset, and the tuple it carries. RFC 792 guarantees the
// IP header plus 8 bytes, which is exactly enough for the ports.
func icmpQuote(data []byte, l3, ihl int) (qOff, qL4 int, proto uint8, src, dst uint32, sport, dport uint16, ok bool) {
	icmp := l3 + ihl
	q := icmp + 8 // ICMP header is 8 bytes before the quote
	if len(data) < q+20 {
		return 0, 0, 0, 0, 0, 0, 0, false
	}
	if data[q]>>4 != 4 { // the quote must be IPv4
		return 0, 0, 0, 0, 0, 0, 0, false
	}
	qihl := int(data[q]&0x0f) * 4
	if qihl < 20 || len(data) < q+qihl+8 {
		return 0, 0, 0, 0, 0, 0, 0, false
	}
	proto = data[q+9]
	src = binary.BigEndian.Uint32(data[q+12:])
	dst = binary.BigEndian.Uint32(data[q+16:])
	l4 := q + qihl
	switch proto {
	case protoTCP, protoUDP:
		sport = binary.BigEndian.Uint16(data[l4:])
		dport = binary.BigEndian.Uint16(data[l4+2:])
	case protoICMP:
		// A quoted ICMP query: its Identifier is the demux key, in the same
		// slot the outbound translation rewrote.
		if len(data) >= l4+6 && (data[l4] == 8 || data[l4] == 0) {
			sport = binary.BigEndian.Uint16(data[l4+4:])
		}
	}
	return q, l4, proto, src, dst, sport, dport, true
}

// natICMPErrorIn translates an ICMP error arriving from outside: the outer
// destination and the quoted source are both our public mapping, and both
// become the inside host.
//
// Returns natDone when the error was translated and should be delivered,
// natPass when no session claims it.
func (dp *Dataplane) natICMPErrorIn(data []byte, l3, ihl int, m *PacketBuffer, t *natTable, nowSec uint32) int {
	if t.cg == nil {
		return natPass
	}
	icmp := l3 + ihl
	if len(data) < icmp+8 || !icmpCarriesQuote(data[icmp]) {
		return natPass
	}
	qOff, qL4, qProto, qSrc, qDst, qSport, qDport, ok := icmpQuote(data, l3, ihl)
	if !ok {
		return natPass
	}

	// The quote is a packet WE sent: (qSrc:qSport) is the public mapping and
	// (qDst:qDport) is the remote. The session that owns it is the one whose
	// reverse key is (proto, remote, ext, remotePort, extPort).
	rk := cgMakeKey(qProto, qDst, qSrc, qDport, qSport, 0)
	se, _, rev, sh, found := t.cg.find(rk)
	if !found || !rev {
		release(sh)
		dp.Nat.ICMPErrNoSession++
		return natPass
	}
	defer release(sh)
	// Not to a host no rule covers any more (its range was taken out of a
	// rule): as natReturnCg, the packet is not translated back.
	if t.masqFor(se.inAddr, se.vrf) == nil {
		dp.Nat.StaleReturn++
		return natPass
	}
	dp.natHairpinSess = se.state.Load()&cgStateHairpin != 0

	// Outer destination: the public address -> the inside host.
	outerDst := binary.BigEndian.Uint32(data[l3+16:])
	binary.BigEndian.PutUint32(data[l3+16:], se.inAddr)
	ipc := binary.BigEndian.Uint16(data[l3+10:])
	binary.BigEndian.PutUint16(data[l3+10:], ChecksumUpdate32(ipc, outerDst, se.inAddr))

	// The ICMP checksum covers the quote, so every edit below has to be folded
	// into it as well as into the quoted IP header's own checksum.
	icsum := binary.BigEndian.Uint16(data[icmp+2:])

	// Quoted source: the public address -> the inside host.
	qsum := binary.BigEndian.Uint16(data[qOff+10:])
	binary.BigEndian.PutUint32(data[qOff+12:], se.inAddr)
	binary.BigEndian.PutUint16(data[qOff+10:], ChecksumUpdate32(qsum, qSrc, se.inAddr))
	icsum = ChecksumUpdate32(icsum, qSrc, se.inAddr)
	icsum = ChecksumUpdate16(icsum, qsum, binary.BigEndian.Uint16(data[qOff+10:]))

	// Quoted source port: the mapped port -> the inside port.
	if se.inPort != 0 && qSport != 0 {
		switch qProto {
		case protoTCP, protoUDP:
			binary.BigEndian.PutUint16(data[qL4:], se.inPort)
			icsum = ChecksumUpdate16(icsum, qSport, se.inPort)
		case protoICMP:
			if len(data) >= qL4+6 {
				binary.BigEndian.PutUint16(data[qL4+4:], se.inPort)
				icsum = ChecksumUpdate16(icsum, qSport, se.inPort)
			}
		}
	}
	binary.BigEndian.PutUint16(data[icmp+2:], icsum)

	// Deliver it in the VRF the flow came from, like any other return packet.
	if dp.v4FibIdx(se.retIf) != dp.v4FibIdx(m.InputIf) {
		dp.Pool.steerLookup(m, se.retIf)
	}
	se.touch(nowSec, dp.Pool.LiveLenOf(m))
	dp.Nat.ICMPErrTranslated++
	dp.Nat.DNAT++
	return natDone
}

// natICMPErrorOut translates an ICMP error an inside host sends outward — a
// host answering "port unreachable" to something the NAT let in. The outer
// source and the quoted destination are both the inside host and become its
// public mapping.
func (dp *Dataplane) natICMPErrorOut(data []byte, l3, ihl int, m *PacketBuffer, t *natTable, scope uint32, nowSec uint32) int {
	if t.cg == nil {
		return natPass
	}
	icmp := l3 + ihl
	if len(data) < icmp+8 || !icmpCarriesQuote(data[icmp]) {
		return natPass
	}
	qOff, qL4, qProto, qSrc, qDst, qSport, qDport, ok := icmpQuote(data, l3, ihl)
	if !ok {
		return natPass
	}

	// The quote is a packet sent TO us: qDst is the inside host, so the
	// session is the one whose forward key it matches. A TCP/UDP quote names
	// the host's port as its destination port; a quoted echo carries the
	// Identifier, which icmpQuote hands back in the source slot — the slot the
	// forward key keeps it in as well.
	qInPort, qRemPort := qDport, qSport
	if qProto == protoICMP {
		qInPort, qRemPort = qSport, qDport
	}
	fk := cgMakeKey(qProto, qDst, qSrc, qInPort, qRemPort, scope)
	se, _, rev, sh, found := t.cg.find(fk)
	if !found || rev {
		release(sh)
		dp.Nat.ICMPErrNoSession++
		return natPass
	}
	defer release(sh)

	outerSrc := binary.BigEndian.Uint32(data[l3+12:])
	binary.BigEndian.PutUint32(data[l3+12:], se.extAddr)
	ipc := binary.BigEndian.Uint16(data[l3+10:])
	binary.BigEndian.PutUint16(data[l3+10:], ChecksumUpdate32(ipc, outerSrc, se.extAddr))

	icsum := binary.BigEndian.Uint16(data[icmp+2:])
	qsum := binary.BigEndian.Uint16(data[qOff+10:])
	binary.BigEndian.PutUint32(data[qOff+16:], se.extAddr)
	binary.BigEndian.PutUint16(data[qOff+10:], ChecksumUpdate32(qsum, qDst, se.extAddr))
	icsum = ChecksumUpdate32(icsum, qDst, se.extAddr)
	icsum = ChecksumUpdate16(icsum, qsum, binary.BigEndian.Uint16(data[qOff+10:]))

	if se.extPort != 0 && qInPort != 0 {
		switch qProto {
		case protoTCP, protoUDP:
			binary.BigEndian.PutUint16(data[qL4+2:], se.extPort)
			icsum = ChecksumUpdate16(icsum, qInPort, se.extPort)
		case protoICMP:
			if len(data) >= qL4+6 {
				binary.BigEndian.PutUint16(data[qL4+4:], se.extPort)
				icsum = ChecksumUpdate16(icsum, qInPort, se.extPort)
			}
		}
	}
	binary.BigEndian.PutUint16(data[icmp+2:], icsum)

	se.touch(nowSec, dp.Pool.LiveLenOf(m))
	dp.Nat.ICMPErrTranslated++
	dp.Nat.SNAT++
	return natDone
}

// natICMPErrorStatic translates an ICMP error that belongs to a static-nat or
// port-forward flow. Those rules keep no session, so the rule is found from the
// tuple in the quote, the way the quoted packet itself found it:
//
//   - role natInside: the error is on its way out and quotes a packet that was
//     delivered TO an inside host. The quoted destination is the private
//     address (and port, for a port forward). It and the outer source become
//     the public ones.
//   - role natOutside: the error is on its way in and quotes a packet an inside
//     host SENT, as it left here. The quoted source is the public address (and
//     port) and the error is addressed to it. Both become the private ones.
//
// Before this the 1:1 path rewrote the outer header alone and a port forward
// rewrote nothing, so the receiving stack was handed an error about a
// connection it does not have: "port unreachable" became a timeout, and a
// "fragmentation needed" for a published server never reached it.
//
// fib is the ingress table of an inside-role packet, used to leave an error
// addressed to the router itself alone (as the other inside rules do); nil
// skips that check, for an error the router built itself.
func (dp *Dataplane) natICMPErrorStatic(data []byte, l3, ihl int, m *PacketBuffer, t *natTable, role uint8, fib *V4Fib) int {
	if len(t.inAddr) == 0 && len(t.inPF) == 0 {
		return natPass
	}
	icmp := l3 + ihl
	if len(data) < icmp+8 || !icmpCarriesQuote(data[icmp]) {
		return natPass
	}
	qOff, qL4, qProto, qSrc, qDst, qSport, qDport, ok := icmpQuote(data, l3, ihl)
	if !ok {
		return natPass
	}
	// The eight bytes after the quoted header are ports only for the first
	// fragment of a TCP or UDP datagram.
	qPorts := (qProto == protoTCP || qProto == protoUDP) &&
		binary.BigEndian.Uint16(data[qOff+6:])&0x1fff == 0

	var tg natTarget
	found := false
	if role == natInside {
		if qPorts {
			tg, found = t.inPF[natL4Key{qDst, qDport, qProto}]
		}
		if !found {
			tg, found = t.inAddr[qDst]
		}
		if !found {
			return natPass
		}
		if fib != nil && dp.dstIsLocalV4(fib, binary.BigEndian.Uint32(data[l3+16:])) {
			return natPass
		}
		natICMPErrorRewrite(data, l3, icmp, qOff, qL4, false, tg)
		dp.natCount(t, tg.rule, m, true)
		return natDone
	}
	// An error about a packet of ours is addressed to that packet's source.
	if binary.BigEndian.Uint32(data[l3+16:]) != qSrc {
		return natPass
	}
	if qPorts {
		tg, found = t.outPF[natL4Key{qSrc, qSport, qProto}]
	}
	if !found {
		tg, found = t.outAddr[qSrc]
	}
	if !found {
		return natPass
	}
	natICMPErrorRewrite(data, l3, icmp, qOff, qL4, true, tg)
	dp.natCount(t, tg.rule, m, false)
	return natDone
}

// natICMPErrorRewrite sets one outer address of an ICMP error and the address
// it mirrors in the quote to tg.addr: the outer source and the quoted
// destination, or (dstSide) the outer destination and the quoted source. The
// quoted port on that side becomes tg.port when the rule carries one. The
// outer IP checksum, the quoted IP checksum and the ICMP checksum (which
// covers the quote) are all brought along; the quoted L4 checksum is left as
// it is, as on the session path.
func natICMPErrorRewrite(data []byte, l3, icmp, qOff, qL4 int, dstSide bool, tg natTarget) {
	outerOff, qAddrOff, qPortOff := l3+12, qOff+16, qL4+2
	if dstSide {
		outerOff, qAddrOff, qPortOff = l3+16, qOff+12, qL4
	}
	old := binary.BigEndian.Uint32(data[outerOff:])
	binary.BigEndian.PutUint32(data[outerOff:], tg.addr)
	ipc := binary.BigEndian.Uint16(data[l3+10:])
	binary.BigEndian.PutUint16(data[l3+10:], ChecksumUpdate32(ipc, old, tg.addr))

	icsum := binary.BigEndian.Uint16(data[icmp+2:])
	qOld := binary.BigEndian.Uint32(data[qAddrOff:])
	qsum := binary.BigEndian.Uint16(data[qOff+10:])
	binary.BigEndian.PutUint32(data[qAddrOff:], tg.addr)
	binary.BigEndian.PutUint16(data[qOff+10:], ChecksumUpdate32(qsum, qOld, tg.addr))
	icsum = ChecksumUpdate32(icsum, qOld, tg.addr)
	icsum = ChecksumUpdate16(icsum, qsum, binary.BigEndian.Uint16(data[qOff+10:]))
	if tg.hasPort {
		oldPort := binary.BigEndian.Uint16(data[qPortOff:])
		binary.BigEndian.PutUint16(data[qPortOff:], tg.port)
		icsum = ChecksumUpdate16(icsum, oldPort, tg.port)
	}
	binary.BigEndian.PutUint16(data[icmp+2:], icsum)
}
