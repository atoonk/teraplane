package dataplane

// Egress MTU enforcement (docs/DESIGN-MTU.md). Routers check the OUTGOING
// interface's MTU, so the check lives in ip4/ip6-rewrite (routed traffic, egress
// = the adjacency's interface) and in l2-output (bridged traffic, egress = the
// member port). A packet larger than the egress MTU is dropped:
//
//   - IPv4 with the Don't Fragment bit set -> ICMP Fragmentation Needed
//     (type 3, code 4) carrying the next-hop MTU (RFC 1191, for PMTUD);
//   - IPv4 with DF clear -> dropped and counted, NO ICMP. Correct handling
//     would fragment; v1 does not implement fragmentation (surprisingly
//     involved) — see DESIGN-MTU.md;
//   - IPv6 -> ICMPv6 Packet Too Big (type 2) carrying the MTU (RFC 4443; IPv6
//     routers never fragment);
//   - bridged (L2) traffic -> dropped, no ICMP (a bridge has no L3 context).
//
// The generated ICMP has its own 20/s per-worker rate limiter, independent of
// Time Exceeded, so neither error type can starve the other.

import "encoding/binary"

const (
	mtuIcmpMinGapNs = int64(50_000_000) // 20/s
	ipv4FlagDF      = 0x40              // Don't Fragment bit within the IP flags byte at offset 6
)

// egressMTUConsumed4 applies egressIf's MTU to an IPv4 packet and reports
// whether it TOOK OWNERSHIP of it — true means the caller must route the head to
// drop and touch nothing else. This is deliberately not spelled as a question
// ("...OK"): the function has side effects on every false-ish path. It records a
// drop reason — ErrMTUExceeded with an ICMP Frag Needed when DF is set (PMTUD),
// ErrFragNotImpl silently when DF is clear (correct handling would fragment; v1
// does not) — or, for a super-frame at a chain-incapable egress, software-
// segments the packet and queues the segments.
//
// m must still be in its ingress state (call before rewriteIPv4 mutates it, so
// the ICMP return L2/source are the arrival ones).
//
// TTL precedence (RFC 1812): an expiring packet is the TTL path's business —
// `traceroute --mtu` sends oversize DF probes with increasing TTL and must get
// Time Exceeded from intermediate hops, not Frag Needed — so a TTL<=1 packet
// passes through here untouched for rewriteIPv4 to expire.
func (dp *Dataplane) egressMTUConsumed4(id BufferID, m *PacketBuffer, egressIf uint16, data []byte) bool {
	if m.GSOType != 0 {
		if dp.gsoPassFits(id, m, egressIf) { // capable egress segments to gso_size, and those fit
			return false
		}
		if data[int(m.L3Off)+8] <= 1 { // expiring: defer to the TTL/Time Exceeded path
			return false
		}
		// Chain-incapable egress (a tunnel here: this path is the midchain and
		// scalar check): software-segment, regardless of size — the L4 checksum
		// is still the pseudo-header partial. Segments re-enter ip4-rewrite with
		// NextHop preserved, so each takes the encap (and its inner-TTL
		// decrement, not yet run on this head) individually. The head is
		// consumed: the caller drops it under gso-segmented (non-loss), or under
		// the failure code segmentChain set. No ICMP: PMTUD cannot stop the
		// sender's TSO (see gso.go).
		if dp.gsoSegmentTo(id, m, dp.ifMTU(egressIf), dp.ip4RewriteNode) {
			m.Error = ErrGSOSegmented
		}
		return true
	}
	l3 := int(m.L3Off)
	if data[l3+8] <= 1 { // expiring: defer to the TTL/Time Exceeded path
		return false
	}
	mtu := dp.ifMTU(egressIf)
	if int(binary.BigEndian.Uint16(data[l3+2:l3+4])) <= int(mtu) { // IPv4 total length
		return false
	}
	if data[l3+6]&ipv4FlagDF != 0 { // DF set: tell the sender (PMTUD)
		m.Error = ErrMTUExceeded
		dp.icmpFragNeeded4(id, m, mtu)
	} else if !dp.vxlanTooBig(id, m, mtu) { // DF clear: would need fragmentation — not implemented in v1
		m.Error = ErrFragNotImpl
	}
	return true
}

// egressMTUConsumed6 is the IPv6 twin of egressMTUConsumed4: true means it took
// ownership of the packet. On an oversize packet it records ErrMTUExceeded and
// emits ICMPv6 Packet Too Big. Hop-limit precedence mirrors the v4 rule.
func (dp *Dataplane) egressMTUConsumed6(id BufferID, m *PacketBuffer, egressIf uint16, data []byte) bool {
	if m.GSOType != 0 {
		if dp.gsoPassFits(id, m, egressIf) { // capable egress segments to gso_size, and those fit
			return false
		}
		if data[int(m.L3Off)+7] <= 1 { // expiring: defer to the hop-limit path
			return false
		}
		// Chain-incapable egress: software-segment (see the v4 twin above).
		if dp.gsoSegmentTo(id, m, dp.ifMTU(egressIf), dp.ip6RewriteNode) {
			m.Error = ErrGSOSegmented
		}
		return true
	}
	l3 := int(m.L3Off)
	if data[l3+7] <= 1 { // expiring: defer to the hop-limit/Time Exceeded path
		return false
	}
	mtu := dp.ifMTU(egressIf)
	if IPv6HeaderLen+int(binary.BigEndian.Uint16(data[l3+4:l3+6])) <= int(mtu) { // 40 + payload length
		return false
	}
	m.Error = ErrMTUExceeded
	dp.icmpPacketTooBig6(id, m, mtu)
	return true
}

// ptbAllowed is the 20/s budget every Fragmentation Needed and Packet Too Big
// shares. The attempt is charged whether or not an error is then built (see
// icmpTimeExceeded4).
func (dp *Dataplane) ptbAllowed() bool {
	now := dp.now().UnixNano()
	if now-dp.ptbLastNs < mtuIcmpMinGapNs {
		return false
	}
	dp.ptbLastNs = now
	return true
}

// icmpFragNeeded4 sends ICMPv4 Destination Unreachable / Fragmentation Needed
// (type 3, code 4) with the next-hop MTU in the low 16 bits of the unused word
// (RFC 1191), rate-limited to 20/s.
func (dp *Dataplane) icmpFragNeeded4(id BufferID, m *PacketBuffer, mtu uint16) {
	if !dp.ptbAllowed() {
		return
	}
	if dp.emitICMPError4(id, m, 3, 4, uint32(mtu)) {
		dp.PacketTooBig++
	}
}

// icmpPacketTooBig6 sends ICMPv6 Packet Too Big (type 2, code 0) with the MTU
// (RFC 4443), rate-limited to 20/s.
func (dp *Dataplane) icmpPacketTooBig6(id BufferID, m *PacketBuffer, mtu uint16) {
	if !dp.ptbAllowed() {
		return
	}
	if dp.emitICMPError6(id, m, 2, 0, uint32(mtu)) {
		dp.PacketTooBig++
	}
}
