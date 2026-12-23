package dataplane

// ICMP echo for troubleshooting, graph-native like ARP/ND:
//
//   - ip4-local / ip6-local answer echo requests addressed to the
//     router's own interface addresses in place (swap addresses, flip the
//     type, fix checksums, transmit back out the ingress interface with
//     its VLAN tag intact) — so hosts can ping their gateway hop.
//   - The same nodes match echo REPLIES against the worker's ping
//     session, which is how router-originated ping (PingSend, driven by
//     the engine over the command mailbox) hears its answers.
//
// A packet addressed to us that some local consumer takes (a claimed UDP port,
// the userspace host stack, a control-plane tap) is counted as local-consumed,
// NOT as a drop: it left the graph because someone wanted it. Only a packet
// addressed to us that nothing claims counts as local-delivery. Keeping those
// apart matters, because a busy claimed port otherwise reads as total loss.

import (
	"encoding/binary"
	"time"
)

const (
	protoICMP      = 1
	icmp4EchoReq   = 8
	icmp4EchoReply = 0
	icmp6EchoReq   = 128
	icmp6EchoReply = 129
)

// echoReplyTTL is the TTL (IPv6: hop limit) an echo reply has on the wire.
const echoReplyTTL = 64

// echoTTL is the TTL to write into the reply to an echo request that arrived
// on inIf. A reply that returns through a GRE tunnel is written one higher:
// the encapsulation decrements the inner TTL of every packet it takes, a
// locally generated one included (the tunnel is a routing hop, midchain.go),
// so the reply is on the wire with echoReplyTTL like any other. Where a
// capture on the tunnel interface sees transmitted packets (a tunnel over an
// IPv4 underlay: midchain.go, gre.go; the IPv6-underlay encapsulation in
// gre6.go captures nothing), it is taken before the decrement and shows 65.
func (dp *Dataplane) echoTTL(inIf uint16) byte {
	if dp.ifs.entries[inIf].greTun != nil {
		return echoReplyTTL + 1
	}
	return echoReplyTTL
}

// echoNext4 is the arc an echo reply leaves ip4-local by, decided by the
// interface its request arrived on (nodes.go has the arcs):
//
//   - a GRE tunnel has no port: the reply takes the tunnel's own midchain
//     adjacency to ip4-rewrite, which encapsulates it and finds the egress;
//   - a BVI has no port either: the reply is bridged into its domain;
//   - anything else has a port, and the reply goes to tx.
//
// A userspace tunnel interface (WireGuard, Tailscale) needs no case: it has a
// port of its own and leaves by tx.
func (dp *Dataplane) echoNext4(m *PacketBuffer) uint8 {
	if tun := dp.ifs.entries[m.InputIf].greTun; tun != nil {
		m.NextHop = tun.adjV4
		return localNextGREReply
	}
	if dp.isBVI(m.InputIf) { // echo reply from a BVI: bridge it back
		m.OutputIf = m.InputIf
		return localNextBvi
	}
	return NextForward
}

// echoNext6 is echoNext4 for ip6-local.
func (dp *Dataplane) echoNext6(m *PacketBuffer) uint8 {
	if tun := dp.ifs.entries[m.InputIf].greTun; tun != nil {
		m.NextHop = tun.adjV6
		return localNext6GREReply
	}
	if dp.isBVI(m.InputIf) { // echo reply from a BVI: bridge it back into the domain
		m.OutputIf = m.InputIf
		return localNext6Bvi
	}
	return NextForward
}

func ip4LocalFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		// The router itself is an exit: no filter is left, and a reply does
		// not always leave through the graph. It counts from here, whether or
		// not a socket then accepts the packet.
		if dp.flowAsks(id) {
			dp.flowPassed(id, p.Bytes(id, m), int(m.L3Off), m.InputIf)
		}
		if dp.isVXLANArrival(m, p.Bytes(id, m)) { // UDP:4789 to us for a known tunnel -> decap
			nexts[i] = localNextVXLAN
			continue
		}
		if dp.isGREArrival(m, p.Bytes(id, m)) { // proto-47 to us for a known tunnel -> decap
			nexts[i] = localNextGRE
			continue
		}
		if dp.hasVRRP { // to a virtual address: a ping at most (vrrp.go)
			if virtual, reply := dp.vrrpDeliver(id, m); virtual {
				if reply {
					nexts[i] = dp.echoNext4(m)
				} else {
					nexts[i] = NextDrop
				}
				continue
			}
		}
		if e := dp.bfdRxIf(m, p.Bytes(id, m), false); e != 0 { // BFD control packet for the daemon (bfd.go)
			m.Error = e
			nexts[i] = NextDrop
			continue
		}
		if dp.ifs.entries[m.InputIf].lcp && dp.puntLocalToTap(id, m) { // Linux Control Plane owns it
			if m.Error == 0 { // else a super-frame that would not split, and why
				m.Error = ErrLocalConsumed
			}
			nexts[i] = NextDrop
			continue
		}
		if dp.udpLocalDeliver(id, m) { // a userspace endpoint claimed this port
			m.Error = ErrLocalConsumed
			nexts[i] = NextDrop
			continue
		}
		if dp.icmpLocal4(id, m) {
			nexts[i] = dp.echoNext4(m)
		} else {
			if m.Error == ErrLocalConsumed { // an echo reply the ping session claimed
			} else if dp.localStack != nil { // punt to the userspace host stack (TCP/UDP to us)
				if dp.puntToHostStack(id, m) {
					m.Error = ErrLocalConsumed // taken by the host stack, not lost
				} // else a super-frame that would not split: m.Error says why
			} else {
				m.Error = ErrLocal // addressed to us, nothing wanted it
			}
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

func ip6LocalFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		if dp.flowAsks(id) { // see ip4LocalFn
			dp.flowPassed(id, p.Bytes(id, m), int(m.L3Off), m.InputIf)
		}
		if dp.isGRE6Arrival(m, p.Bytes(id, m)) { // next-header-47 to us for a known tunnel -> decap
			nexts[i] = localNext6GRE
			continue
		}
		if dp.hasVRRP { // to a virtual address: a ping at most (vrrp.go)
			if virtual, reply := dp.vrrpDeliver(id, m); virtual {
				if reply {
					nexts[i] = dp.echoNext6(m)
				} else {
					nexts[i] = NextDrop
				}
				continue
			}
		}
		if e := dp.bfdRxIf(m, p.Bytes(id, m), true); e != 0 { // BFD control packet for the daemon (bfd.go)
			m.Error = e
			nexts[i] = NextDrop
			continue
		}
		if dp.ifs.entries[m.InputIf].lcp && dp.puntLocalToTap(id, m) { // Linux Control Plane owns it
			if m.Error == 0 { // else a super-frame that would not split, and why
				m.Error = ErrLocalConsumed
			}
			nexts[i] = NextDrop
			continue
		}
		if dp.udp6LocalDeliver(id, m) { // a userspace endpoint claimed this port
			m.Error = ErrLocalConsumed
			nexts[i] = NextDrop
			continue
		}
		if dp.icmpLocal6(id, m) {
			nexts[i] = dp.echoNext6(m)
		} else {
			if m.Error == ErrLocalConsumed { // an echo reply the ping session claimed
			} else if dp.localStack != nil { // punt to the userspace host stack (TCP/UDP to us)
				if dp.puntToHostStack(id, m) {
					m.Error = ErrLocalConsumed // taken by the host stack, not lost
				} // else a super-frame that would not split: m.Error says why
			} else {
				m.Error = ErrLocal // addressed to us, nothing wanted it
			}
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// icmpLocal4 handles a packet addressed to one of our IPv4 addresses.
// Returns true when the buffer now holds an echo reply to transmit.
func (dp *Dataplane) icmpLocal4(id BufferID, m *PacketBuffer) bool {
	buf := dp.Pool.Data(id)
	l3 := int(m.DataOff) + int(m.L3Off)
	ihl := int(buf[l3]&0x0f) * 4
	if buf[l3+9] != protoICMP || int(m.Length) < int(m.L3Off)+ihl+8 {
		return false
	}
	icmp := buf[l3+ihl:]
	switch icmp[0] {
	case icmp4EchoReq:
		// ICMP: request -> reply, checksum adjusted incrementally
		oldW := uint32(binary.BigEndian.Uint16(icmp[0:2]))
		icmp[0] = icmp4EchoReply
		newW := uint32(binary.BigEndian.Uint16(icmp[0:2]))
		csum := binary.BigEndian.Uint16(icmp[2:4])
		binary.BigEndian.PutUint16(icmp[2:4], ChecksumUpdate32(csum, oldW, newW))
		// IP: swap src/dst, fresh TTL, recompute header checksum
		ip := buf[l3 : l3+ihl]
		var tmp [4]byte
		copy(tmp[:], ip[12:16])
		copy(ip[12:16], ip[16:20])
		copy(ip[16:20], tmp[:])
		ip[8] = dp.echoTTL(m.InputIf)
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
		dp.echoL2Return(buf, m)
		return true
	case icmp4EchoReply:
		if dp.pingMatch(icmp) {
			m.Error = ErrLocalConsumed // the ping session took it: not loss
		}
		return false
	}
	return false
}

// icmpLocal6 is the IPv6 twin (ICMPv6 checksums cover a pseudo-header).
func (dp *Dataplane) icmpLocal6(id BufferID, m *PacketBuffer) bool {
	buf := dp.Pool.Data(id)
	l3 := int(m.DataOff) + int(m.L3Off)
	avail := int(m.Length) - int(m.L3Off) - IPv6HeaderLen // ICMPv6 bytes actually present
	if buf[l3+6] != protoICMPv6 || avail < 8 {
		return false
	}
	ip := buf[l3 : l3+IPv6HeaderLen]
	// The IPv6 payload-length field is attacker-controlled. Require it to
	// describe a real ICMPv6 message (>= 8 bytes: type/code/checksum + the echo
	// id/seq we read) that fits the frame — a smaller value would make the icmp
	// slice shorter than the fixed fields below and panic; a larger one runs the
	// checksum off the packet.
	plen := int(binary.BigEndian.Uint16(ip[4:6]))
	if plen < 8 || plen > avail {
		return false
	}
	icmp := buf[l3+IPv6HeaderLen : l3+IPv6HeaderLen+plen]
	switch icmp[0] {
	case icmp6EchoReq:
		var tmp [16]byte
		copy(tmp[:], ip[8:24])
		copy(ip[8:24], ip[24:40])
		copy(ip[24:40], tmp[:])
		ip[7] = dp.echoTTL(m.InputIf)
		icmp[0] = icmp6EchoReply
		putICMP6Checksum(ip, icmp)
		dp.echoL2Return(buf, m)
		return true
	case icmp6EchoReply:
		if dp.pingMatch(icmp) {
			m.Error = ErrLocalConsumed
		}
		return false
	}
	return false
}

// echoL2Return turns the frame around: back out the ingress interface, and,
// when the packet has an Ethernet header, to the sender's MAC from our port
// MAC (tag shape untouched).
//
// OutputIf is the ingress interface's port. For a GRE tunnel that is 0xffff,
// no port at all, and it is not where the reply leaves: echoNext4/6 send it
// to the rewrite node, which sets the real egress after the encapsulation.
//
// L3Off == 0 means there is NO Ethernet header in the buffer: the packet came
// from a userspace tunnel terminator, which hands us bare IP (tunnelrx.go).
// Swapping "MACs" there would overwrite the first 12 bytes of the IP header,
// so the reply left as a corrupted packet that the terminator could not route
// and dropped without a counter. That is why a tailnet peer could never ping
// the router's own tunnel address.
func (dp *Dataplane) echoL2Return(buf []byte, m *PacketBuffer) {
	m.OutputIf = dp.ifs.entries[m.InputIf].port
	if m.L3Off == 0 {
		return // no L2 to turn around (userspace tunnel: bare IP)
	}
	off := int(m.DataOff)
	mac := dp.ifMAC(m.InputIf)
	copy(buf[off:off+6], buf[off+6:off+12]) // dst <- original src
	copy(buf[off+6:off+12], mac[:])
}

// --- ICMP Time Exceeded (routed-traffic TTL/hop-limit expiry) ---------------

// teMinGapNs rate-limits generated Time Exceeded messages to 20 per second per
// worker (one per 50 ms): a routing loop or a low-TTL flood must not turn the
// router into an ICMP-error amplifier. The offending packet is still dropped
// when suppressed — only the notification is throttled.
const teMinGapNs = int64(50_000_000) // 1e9 / 20

// icmpTimeExceeded4 sends an ICMPv4 Time Exceeded (type 11, code 0 — TTL
// exceeded in transit, RFC 792) back toward the sender of an expired IPv4
// packet, rate-limited to 20/s. Called from ip4-rewrite when the TTL reaches 0.
func (dp *Dataplane) icmpTimeExceeded4(id BufferID, m *PacketBuffer) {
	now := dp.now().UnixNano()
	if now-dp.teLastNs < teMinGapNs {
		return
	}
	// Charge the ATTEMPT, not the emission. An interface whose table has no
	// address to source from fails every time, and crediting only successes
	// left the gap check passing on every packet -- so a line-rate sender of
	// expiring packets paid for a full source-selection walk per packet, on
	// the worker's fast path. The counter still counts what was sent.
	dp.teLastNs = now
	if dp.emitICMPError4(id, m, 11, 0, 0) {
		dp.TimeExceeded++
	}
}

// icmpTimeExceeded6 is the IPv6 twin: ICMPv6 Time Exceeded (type 3, code 0 —
// hop limit exceeded in transit, RFC 4443).
func (dp *Dataplane) icmpTimeExceeded6(id BufferID, m *PacketBuffer) {
	now := dp.now().UnixNano()
	if now-dp.teLastNs < teMinGapNs {
		return
	}
	dp.teLastNs = now // the attempt is charged; see the v4 twin
	if dp.emitICMPError6(id, m, 3, 0, 0) {
		dp.TimeExceeded++
	}
}

// icmpErrorSuppressed4 reports whether RFC 1812 §4.3.2.7 forbids generating an
// ICMP error for this offending IPv4 packet: never in reply to another ICMP
// error message, never for a non-first fragment (whose quote would carry no L4
// header), and never toward a source that is not a single unicast host.
func icmpErrorSuppressed4(orig []byte, l3 int) bool {
	if l3+IPv4HeaderLen > len(orig) {
		return true
	}
	if binary.BigEndian.Uint16(orig[l3+6:l3+8])&0x1fff != 0 {
		return true // non-first fragment
	}
	src := binary.BigEndian.Uint32(orig[l3+12 : l3+16])
	if src == 0 || src>>24 == 127 || src >= 0xe0000000 {
		return true // unspecified, loopback, or multicast/reserved/broadcast source
	}
	if orig[l3+9] == protoICMP {
		ihl := int(orig[l3]&0x0f) * 4
		if l3+ihl < len(orig) {
			switch orig[l3+ihl] { // ICMP type of the offending packet
			case 3, 4, 5, 11, 12: // Unreachable, Source Quench, Redirect, Time Exceeded, Param Problem
				return true
			}
		}
	}
	return false
}

// emitICMPError4 builds an ICMPv4 error (icmpType/icmpCode) toward the sender of
// the packet in id: it quotes the offending IP header + 8 bytes (RFC 792),
// sources the message from the ingress interface's address that best reaches the
// sender, and returns it to the previous hop (the frame's L2 source). Returns
// false (nothing emitted) if the offending packet is one RFC 1812 forbids
// replying to, the ingress interface has no usable address, or the pool is
// empty. Rate limiting and counters are the caller's job. Shared by the Time
// Exceeded, Frag Needed, and ACL reject paths.
func (dp *Dataplane) emitICMPError4(id BufferID, m *PacketBuffer, icmpType, icmpCode byte, rest uint32) bool {
	orig := dp.Pool.Bytes(id, m)
	l3 := int(m.L3Off)
	rxIf := dp.Pool.rxIf(id, m) // where the packet arrived, even when NAT steered its lookup elsewhere
	if l3 < EthHeaderLen || len(orig) < l3+IPv4HeaderLen || int(rxIf) >= len(dp.ifs.entries) {
		return false
	}
	if icmpErrorSuppressed4(orig, l3) {
		return false
	}
	e := &dp.ifs.entries[rxIf]
	origSrcIP := binary.BigEndian.Uint32(orig[l3+12 : l3+16])
	ourIP := e.srcAddrFor(origSrcIP)
	if ourIP == 0 {
		return false // no address on this interface to source the error from
	}
	var senderMAC [6]byte
	copy(senderMAC[:], orig[6:12]) // return to the L2 source (previous hop)
	if senderMAC[0]&1 != 0 {
		// A group-bit source MAC is illegal on the wire, and copying it into
		// the error's destination makes the reply multicast -- flooded to every
		// member of a bridge domain, on demand, by whoever sent the frame.
		// Nothing legitimate sources from one.
		return false
	}
	quote := int(orig[l3]&0x0f)*4 + 8 // RFC 792: offending IP header, options included, + 8 bytes
	if quote < IPv4HeaderLen+8 {
		quote = IPv4HeaderLen + 8
	}
	if l3+quote > len(orig) {
		quote = len(orig) - l3
	}
	nid, ok := dp.Pool.Alloc()
	if !ok {
		return false
	}
	buf := dp.Pool.Data(nid)
	off := Headroom
	l2 := NewAdjacency(senderMAC, dp.ifMAC(rxIf), e.vlan, e.port)
	copy(buf[off:], l2.L2[:l2.L2Len])
	ipOff := off + int(l2.L2Len)
	icmpLen := 8 + quote
	total := IPv4HeaderLen + icmpLen
	ip := buf[ipOff : ipOff+IPv4HeaderLen]
	ip[0], ip[1] = 0x45, 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	ip[4], ip[5], ip[6], ip[7] = 0, 0, 0, 0
	ip[8], ip[9] = 64, protoICMP
	binary.BigEndian.PutUint32(ip[12:16], ourIP)
	binary.BigEndian.PutUint32(ip[16:20], origSrcIP)
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
	icmp := buf[ipOff+IPv4HeaderLen : ipOff+total]
	icmp[0], icmp[1] = icmpType, icmpCode
	icmp[2], icmp[3] = 0, 0
	binary.BigEndian.PutUint32(icmp[4:8], rest) // unused, or (Frag Needed / Packet Too Big) next-hop MTU
	copy(icmp[8:], orig[l3:l3+quote])
	binary.BigEndian.PutUint16(icmp[2:4], inetChecksum(icmp))
	nm := dp.Pool.Meta(nid)
	nm.Reset(uint16(off), uint16(int(l2.L2Len)+total), 0)
	nm.L3Off = uint16(l2.L2Len)
	nm.OutputIf = e.port // overridden below for a BVI, whose port field names none
	// A CGNAT flow has been translated by the time an egress error (Frag
	// Needed, Time Exceeded) is raised for it, so the error built above names
	// the translated packet: raised for an inside host's packet it is
	// addressed to the pool address and quotes a source the host never used;
	// raised for a reply from outside it quotes the private address and port,
	// which the remote host cannot match to any flow it has. Either way PMTUD
	// hangs and traceroute shows nothing at this hop. The error therefore gets
	// the translation an ICMP error crossing the NAT in that direction gets
	// (RFC 5508): keyed by the arrival interface's role, and, for a reply,
	// looked up in the table the flow belongs to — the one the lookup was
	// steered into. With no session claiming it, it is left as built. A static
	// 1:1 or port-forward flow has no session: its rule is found from the quote
	// and tried first, as it is on the packet path.
	if t := dp.nat; t != nil && int(rxIf) < len(dp.natRole) {
		frame := buf[off : off+int(l2.L2Len)+total]
		switch dp.natRole[rxIf] {
		case natInside:
			if dp.natICMPErrorStatic(frame, int(l2.L2Len), IPv4HeaderLen, nm, t, natOutside, nil) == natPass && t.cg != nil {
				dp.natICMPErrorIn(frame, int(l2.L2Len), IPv4HeaderLen, nm, t, t.cg.nowSec(dp.now().UnixNano()))
			}
		case natOutside:
			if dp.natICMPErrorStatic(frame, int(l2.L2Len), IPv4HeaderLen, nm, t, natInside, nil) == natPass && t.cg != nil {
				scope := uint32(dp.v4FibForIf(m.InputIf).ID)
				dp.natICMPErrorOut(frame, int(l2.L2Len), IPv4HeaderLen, nm, t, scope, t.cg.nowSec(dp.now().UnixNano()))
			}
		}
	}
	// rxIf, not m.InputIf: NAT steering moves InputIf to the table's interface,
	// and this frame was built from the arrival interface throughout. Getting
	// it wrong goes both ways -- a BVI arrival steered elsewhere leaves on
	// physical port 0 (a BVI's port field names none), and a physical arrival
	// steered to a BVI is bridged into a domain it never came from.
	if dp.isBVI(rxIf) { // a BVI's wire is its bridge domain (as ARP/ND/echo)
		nm.OutputIf = rxIf
		dp.injectTo(dp.bviLocalNode, nid)
		return true
	}
	dp.injectToTx(nid)
	return true
}

// icmpErrorSuppressed6 is the IPv6 twin of icmpErrorSuppressed4: never reply to
// an ICMPv6 error message, never for a non-first fragment, and never toward a
// multicast or unspecified source (RFC 4443 §2.4).
func icmpErrorSuppressed6(orig []byte, l3 int) bool {
	if l3+IPv6HeaderLen > len(orig) {
		return true
	}
	src := orig[l3+8 : l3+24]
	if src[0] == 0xff { // multicast source
		return true
	}
	allZero := true
	for _, b := range src {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return true // unspecified ::
	}
	proto, l4off, firstFrag, ok, fragmented, _ := ipv6L4(orig, l3)
	if fragmented && !firstFrag {
		return true // non-first fragment
	}
	if ok && proto == protoICMPv6 && l4off < len(orig) && orig[l4off] < 128 {
		return true // ICMPv6 error message (types 0-127; 128+ are informational)
	}
	return false
}

// emitICMPError6 is the IPv6 twin: an ICMPv6 error (icmpType/icmpCode) quoting
// the offending packet up to the v6 minimum MTU (1280).
func (dp *Dataplane) emitICMPError6(id BufferID, m *PacketBuffer, icmpType, icmpCode byte, rest uint32) bool {
	orig := dp.Pool.Bytes(id, m)
	l3 := int(m.L3Off)
	if l3 < EthHeaderLen || len(orig) < l3+IPv6HeaderLen || int(m.InputIf) >= len(dp.ifs.entries) {
		return false
	}
	if icmpErrorSuppressed6(orig, l3) {
		return false
	}
	e := &dp.ifs.entries[m.InputIf]
	var origSrc IP6
	copy(origSrc[:], orig[l3+8:l3+24])
	ourIP := e.srcAddr6For(origSrc)
	if ourIP == (IP6{}) {
		return false
	}
	// An ICMPv6 error is routed back to the sender, so it must not leave with
	// a link-local source: the next router down the path discards it, and the
	// sender never learns why its packet died. Every routed interface now has
	// a derived fe80::, so an interface carrying no global address (a v4-only
	// transit port, a link-local-only core link) would otherwise answer an
	// off-link sender from an unroutable source. Borrow a global from another
	// interface in the same table instead, the way a router answers from its
	// loopback -- and only stay silent when the table has none, which is what
	// such an interface did before it had any IPv6 address at all. Losing the
	// error is a PMTUD black hole, so silence is the last resort, not the
	// first.
	if isLinkLocal6(ourIP[:]) && !isLinkLocal6(origSrc[:]) {
		ourIP = dp.borrowGlobal6(m.InputIf)
		if ourIP == (IP6{}) {
			return false
		}
	}
	var senderMAC [6]byte
	copy(senderMAC[:], orig[6:12])
	if senderMAC[0]&1 != 0 {
		return false // a group-bit source MAC would make the error a flood (see the v4 twin)
	}
	quote := len(orig) - l3
	if max := 1280 - IPv6HeaderLen - 8; quote > max {
		quote = max
	}
	nid, ok := dp.Pool.Alloc()
	if !ok {
		return false
	}
	buf := dp.Pool.Data(nid)
	off := Headroom
	l2 := NewAdjacency(senderMAC, dp.ifMAC(m.InputIf), e.vlan, e.port)
	l2.setL2EtherType(EtherTypeIPv6)
	copy(buf[off:], l2.L2[:l2.L2Len])
	ipOff := off + int(l2.L2Len)
	icmpLen := 8 + quote
	total := IPv6HeaderLen + icmpLen
	ip := buf[ipOff : ipOff+IPv6HeaderLen]
	ip[0], ip[1], ip[2], ip[3] = 0x60, 0, 0, 0
	binary.BigEndian.PutUint16(ip[4:6], uint16(icmpLen))
	ip[6] = protoICMPv6
	ip[7] = 64
	copy(ip[8:24], ourIP[:])
	copy(ip[24:40], origSrc[:])
	icmp := buf[ipOff+IPv6HeaderLen : ipOff+total]
	icmp[0], icmp[1] = icmpType, icmpCode
	icmp[2], icmp[3] = 0, 0
	binary.BigEndian.PutUint32(icmp[4:8], rest) // unused, or Packet Too Big MTU
	copy(icmp[8:], orig[l3:l3+quote])
	putICMP6Checksum(ip, icmp)
	nm := dp.Pool.Meta(nid)
	nm.Reset(uint16(off), uint16(int(l2.L2Len)+total), 0)
	nm.L3Off = uint16(l2.L2Len)
	nm.OutputIf = e.port
	if dp.isBVI(m.InputIf) { // a BVI's wire is its bridge domain (as ARP/ND/echo)
		nm.OutputIf = m.InputIf
		dp.injectTo(dp.bviLocalNode, nid)
		return true
	}
	dp.injectToTx(nid)
	return true
}

// borrowGlobal6 returns a global address from some interface sharing inIf's
// IPv6 table, so an interface that has only a link-local can still source an
// ICMPv6 error toward an off-link sender. A LOOPBACK is preferred, which is
// what an operator expects a router to answer from and what keeps the choice
// stable as ports come and go; otherwise the lowest interface index in the
// table. Deterministic either way (every worker walks an identical replica in
// the same order), and only walked on the error path.
func (dp *Dataplane) borrowGlobal6(inIf uint16) IP6 {
	fib := dp.ifV6FibIdx(inIf)
	var fallback IP6
	for i := range dp.ifs.entries {
		e := &dp.ifs.entries[i]
		if uint16(i) == inIf || dp.ifV6FibIdx(uint16(i)) != fib {
			continue
		}
		for _, a := range e.addrs6 {
			if isLinkLocal6(a[:]) || (e.vrrp != nil && e.vrrp.virtual6(a)) {
				continue // a virtual address is not ours to answer from
			}
			if e.loopPeer != 0 {
				return a
			}
			if fallback == (IP6{}) {
				fallback = a
			}
			break
		}
	}
	return fallback
}

// --- router-originated ping (worker-owned session, engine-driven) -----------

// A ping session is armed on EVERY worker, because the reply lands on
// whichever RX queue the NIC's RSS hash picks — on a 4-queue port only one
// reply in four reaches the worker that sent the request. The sender stamps
// sent[seq]; the worker that sees the reply stamps got[seq]; the runner pairs
// the two across workers (RTT is real dataplane latency, not poll latency).
type pingSession struct {
	active bool
	id     uint16
	sent   map[uint16]time.Time // stamped by the sending worker
	got    map[uint16]time.Time // stamped by the worker that matched the reply
}

// PingStart arms the session (one at a time; the engine serializes).
func (dp *Dataplane) PingStart(id uint16) {
	dp.ping = pingSession{active: true, id: id,
		sent: map[uint16]time.Time{}, got: map[uint16]time.Time{}}
}

func (dp *Dataplane) PingStop() { dp.ping = pingSession{} }

// pingMatch stamps the arrival of an echo reply that belongs to the armed
// session; icmp is the ICMP header (id at 4, seq at 6).
func (dp *Dataplane) pingMatch(icmp []byte) bool {
	if !dp.ping.active || binary.BigEndian.Uint16(icmp[4:6]) != dp.ping.id {
		return false
	}
	seq := binary.BigEndian.Uint16(icmp[6:8])
	if _, dup := dp.ping.got[seq]; !dup {
		dp.ping.got[seq] = time.Now()
	}
	return true
}

// PingSentAt returns when this worker sent seq (zero if it did not).
func (dp *Dataplane) PingSentAt(seq uint16) (time.Time, bool) {
	t, ok := dp.ping.sent[seq]
	return t, ok
}

// PingMatchedAt returns when this worker saw seq's reply (zero if it has not).
func (dp *Dataplane) PingMatchedAt(seq uint16) (time.Time, bool) {
	t, ok := dp.ping.got[seq]
	return t, ok
}

// PingReceived is the single-worker view: seq's reply arrived on the worker
// that sent it, and the RTT between the two stamps.
func (dp *Dataplane) PingReceived(seq uint16) (time.Duration, bool) {
	t1, ok := dp.ping.got[seq]
	if !ok {
		return 0, false
	}
	t0, ok := dp.ping.sent[seq]
	if !ok {
		return 0, false
	}
	return t1.Sub(t0), true
}

// PingSend emits one IPv4 echo request toward dst through the given
// table. Returns "" on success or a human reason why it can't be sent
// yet (no route / unresolved next hop — resolution is triggered, retry).
func (dp *Dataplane) PingSend(fibIdx uint16, dst uint32, seq uint16) string {
	if int(fibIdx) >= len(dp.v4Fibs) {
		return "no such table"
	}
	adjIdx := dp.v4Fibs[fibIdx].Lookup(dst)
	if adjIdx == 0 {
		return "no route to destination"
	}
	adjIdx = dp.adjRepresentative(adjIdx) // ECMP: originate from one path
	if adjIdx == 0 {
		return "no route to destination"
	}
	adj := &dp.Adj[adjIdx]
	switch adj.Kind {
	case AdjLocal:
		return "destination is a local address"
	case AdjGlean:
		// on-link destination: resolve the host itself
		if ai := dp.gleanHostRouteIdx(dst, adj.IfID); ai != 0 {
			adj = &dp.Adj[ai]
			if adj.L2Len == 0 {
				dp.arpPendingOne(adj)
				return "resolving (ARP in progress)"
			}
		} else {
			return "host-route table full"
		}
	default:
		if adj.L2Len == 0 {
			dp.arpPendingOne(adj)
			return "resolving (ARP in progress)"
		}
	}
	src := dp.ifs.entries[adj.IfID].srcAddrFor(dst)
	if src == 0 {
		return "egress interface has no IPv4 address"
	}

	id, ok := dp.Pool.Alloc()
	if !ok {
		return "buffer pool exhausted"
	}
	buf := dp.Pool.Data(id)
	off := Headroom
	l2 := int(adj.L2Len)
	copy(buf[off:], adj.L2[:l2])
	ip := buf[off+l2 : off+l2+IPv4HeaderLen]
	const payload = 8 // seq echo payload
	total := IPv4HeaderLen + 8 + payload
	ip[0], ip[1] = 0x45, 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	ip[4], ip[5], ip[6], ip[7] = 0, 0, 0, 0 // id/flags/frag-offset: buffers are recycled
	ip[8], ip[9] = 64, protoICMP
	binary.BigEndian.PutUint32(ip[12:16], src)
	binary.BigEndian.PutUint32(ip[16:20], dst)
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
	icmp := buf[off+l2+IPv4HeaderLen : off+l2+total]
	icmp[0], icmp[1] = icmp4EchoReq, 0
	binary.BigEndian.PutUint16(icmp[4:6], dp.ping.id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], "teraping")
	icmp[2], icmp[3] = 0, 0
	var sum uint32
	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(icmp[2:4], ^uint16(sum))

	m := dp.Pool.Meta(id)
	m.Reset(uint16(off), uint16(l2+total), 0)
	m.L3Off = uint16(l2)
	m.OutputIf = adj.Port
	dp.ping.sent[seq] = time.Now()
	dp.injectToTx(id)
	return ""
}
