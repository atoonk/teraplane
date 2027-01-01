package dataplane

import (
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

// Software GSO segmentation. A GSO super-frame (a buffer chain built by a
// passthrough-capable ingress: afpacket VNET_HDR or vhost-user) may only leave
// intact through a chain-capable egress. Everywhere else — GRE/VXLAN tunnels,
// BVIs, loopback pairs, tailscale interfaces, a port without VNET_HDR — the
// egress site calls gsoSegmentTo, which does in software what a TSO NIC does:
// slice the payload into gso_size chunks and emit one real MTU-sized packet per
// chunk, each with its own IP length/id + checksum and, for TCP, sequence/flags
// + checksum. The segments re-enter the graph at the node that split them, so
// they traverse the same egress logic (TTL, encap, ACLs, L2 rewrite) as any
// ordinary packet.
//
// ICMP Frag Needed is deliberately NOT the fallback here: the inner sender's MSS
// already fits the path MTU, so PMTUD cannot stop its NIC/kernel from emitting
// super-frames — without segmentation the flow crawls on single-MSS
// retransmits. Segmentation is the only correct treatment.
//
// SECURITY: gso_type, gso_size, hdr_len and csum_start come from the ingress
// peer (a guest, or the kernel) and are treated as UNTRUSTED here exactly as at
// ingress: PlanGSO validates every offset and bounds the segment count before
// any copy; a malformed or abusive descriptor is dropped (ErrGSOBadFrame),
// never mis-segmented.
//
// PlanGSO and BuildGSOSeg are shared with internal/vhostuser, which segments
// guest super-frames at ingress when passthrough is off: the descriptor rules
// and the per-segment header rewrite are identical, only the source (a buffer
// chain here, a gathered guest frame there) and the segment cap differ.

const (
	// virtio-net gso_type values (virtio spec / linux virtio_net.h). The ECN bit
	// (0x80) is stripped at ingress; these are the base types.
	gsoTypeTCPv4 = 0x1
	gsoTypeTCPv6 = 0x4
	gsoTypeUDPL4 = 0x5 // USO: one independent UDP datagram per segment

	// gsoMaxOutSegs bounds the packets one super-frame may expand into. The
	// largest legal expansion is a 64KB TCP super-frame at the 536-byte minimum
	// MSS ≈ 122 segments; 128 covers that with headroom and fits one Frame.
	// A descriptor that would exceed it (hostile tiny MSS) is dropped whole.
	gsoMaxOutSegs = 128

	gsoTCPFlagFIN = 0x01
	gsoTCPFlagPSH = 0x08
)

// A whole split must fit one Frame, because gsoSegmentTo copies it in one go.
// Compile-time check, so the invariant is enforced rather than described:
// raising gsoMaxOutSegs to MaxFrame or beyond stops the build. (Same form as
// the parked-queue bound in neighbor.go.)
const _ = uint(MaxFrame - gsoMaxOutSegs - 1)

// GSOPlan is the validated segmentation recipe for one super-frame. It is
// exported because internal/vhostuser segments guest super-frames at INGRESS
// with the same primitives (PlanGSO + BuildGSOSeg): one implementation of the
// virtio descriptor rules, one place to fix them.
//
// Only PlanGSO may produce one. Every field except Count is unexported
// precisely so a caller cannot hand BuildGSOSeg a plan that skipped
// validation; Count is exported because callers drive the per-segment loop.
type GSOPlan struct {
	v4         bool
	udp        bool
	l2Len      int    // Ethernet header plus any VLAN tags
	ipHdrLen   int    // IPv4 header length (v4 only)
	l4Off      int    // L4 header offset within the frame (= csum_start)
	hdrLen     int    // replicated header bytes (L2+L3+L4)
	payloadLen int    // total L4 payload bytes to segment
	segPayload int    // payload bytes per segment
	Count      int    // number of segments
	seq        uint32 // TCP sequence of the first byte (TCP only)
	ipID       uint16 // IPv4 identification of the first segment (v4 only)
}

// gsoL2Len returns the length of a frame's L2 header (Ethernet plus up to two
// VLAN tags) and the EtherType that follows it. frame must hold at least 22
// bytes. A third tag is reported as the EtherType, which no caller accepts.
func gsoL2Len(frame []byte) (l2 int, et uint16) {
	l2 = EthHeaderLen
	et = binary.BigEndian.Uint16(frame[12:14])
	for tags := 0; tags < 2 && (et == EtherTypeVlan || et == etherTypeQinQ); tags++ {
		et = binary.BigEndian.Uint16(frame[l2+2 : l2+4])
		l2 += VlanTagLen
	}
	return l2, et
}

// PlanGSO validates a super-frame's GSO descriptor against its (linearized)
// header bytes and returns the segmentation recipe, or ok=false to drop. Only
// TCPv4/TCPv6/UDP with no IPv6 extension headers, behind at most two VLAN
// tags, is supported; anything else is dropped rather than mis-segmented.
// segCap is the largest frame (L2 included) a segment may occupy: the egress
// MTU plus the frame's L2 header, clamped by the caller to what one pool
// buffer holds.
//
// The tags matter because a frame keeps its tag until the egress rewrite: a
// super-frame received on a VLAN subinterface is segmented tagged, and each
// segment carries the same tags on to the node that takes them off.
func PlanGSO(gsoType uint8, mss, hdrLen, csumStart int, eth []byte, ethTotal, segCap int) (GSOPlan, bool) {
	// header must be sane and wholly inside the frame, and small enough that a
	// segment (header + at least some payload) fits segCap.
	if hdrLen < 42 || hdrLen >= segCap || hdrLen > ethTotal || hdrLen > len(eth) {
		return GSOPlan{}, false // 42 = eth(14)+ip4(20)+udp(8), the smallest legal header
	}
	l2, et := gsoL2Len(eth) // reads at most byte 21 of the 42 checked above
	if csumStart < l2+20 || csumStart >= hdrLen {
		return GSOPlan{}, false
	}
	p := GSOPlan{l2Len: l2, l4Off: csumStart, hdrLen: hdrLen}
	switch gsoType {
	case gsoTypeTCPv4, gsoTypeTCPv6:
		if l4HdrLen := hdrLen - csumStart; l4HdrLen < 20 || l4HdrLen > 60 {
			return GSOPlan{}, false
		}
	case gsoTypeUDPL4:
		if hdrLen != csumStart+8 {
			return GSOPlan{}, false // UDP header is exactly 8 bytes
		}
		p.udp = true
	default:
		return GSOPlan{}, false // legacy UFO (IP-fragmenting) or unknown
	}
	// UDP_L4 carries no v4/v6 discriminator in gso_type; the EtherType decides.
	if gsoType == gsoTypeTCPv6 || (p.udp && et == EtherTypeIPv6) {
		if et != EtherTypeIPv6 || csumStart-l2 != IPv6HeaderLen {
			return GSOPlan{}, false // wrong EtherType, a third tag, or IPv6 extension headers
		}
	} else {
		if et != EtherTypeIPv4 {
			return GSOPlan{}, false
		}
		p.v4 = true
		p.ipHdrLen = csumStart - l2
		if p.ipHdrLen < 20 || p.ipHdrLen > 60 || int(eth[l2]&0x0f)*4 != p.ipHdrLen {
			return GSOPlan{}, false // IHL must match where the descriptor put L4
		}
		p.ipID = binary.BigEndian.Uint16(eth[l2+4 : l2+6])
	}
	// The descriptor must agree with the packet: a TCP gso_type over a UDP (or
	// GRE, or anything else) packet would make BuildGSOSeg write TCP fields
	// into bytes that are not a TCP header. Cheap, and it keeps a mislabelled
	// frame from being segmented into garbage. Both protocol fields sit at a
	// fixed offset in the IP header (IPv4 protocol at 9, IPv6 next-header at 6):
	// the IPv4 one never moves, and IPv6 extension headers were rejected above.
	wantProto := byte(protoTCP)
	if p.udp {
		wantProto = protoUDP
	}
	protoOff := l2 + 6 // IPv6 next header
	if p.v4 {
		protoOff = l2 + 9 // IPv4 protocol
	}
	if eth[protoOff] != wantProto {
		return GSOPlan{}, false
	}
	p.payloadLen = ethTotal - hdrLen // >= 0: hdrLen <= ethTotal was checked above
	p.segPayload = mss
	if room := segCap - hdrLen; p.segPayload > room {
		p.segPayload = room // clamp to the egress MTU: correct, just smaller segments
	}
	if p.segPayload <= 0 {
		return GSOPlan{}, false // mss 0, or header fills the whole segment
	}
	p.Count = (p.payloadLen + p.segPayload - 1) / p.segPayload
	if p.Count == 0 {
		p.Count = 1 // header-only frame: one segment with no payload
	}
	if p.Count > gsoMaxOutSegs {
		return GSOPlan{}, false // hostile: tiny MSS against a huge payload
	}
	if !p.udp {
		p.seq = binary.BigEndian.Uint32(eth[csumStart+4 : csumStart+8])
	}
	return p, true
}

// BuildGSOSeg writes segment i of the plan into seg and returns its length. It
// replicates the headers, appends the i-th payload chunk, and rewrites the
// per-segment IP (length/id/checksum) and L4 (TCP sequence/flags/checksum, or
// UDP length/checksum) fields. seg must be at least segCap bytes.
func BuildGSOSeg(eth []byte, p *GSOPlan, i int, seg []byte) int {
	off := i * p.segPayload
	segPay := p.segPayload
	if off+segPay > p.payloadLen {
		segPay = p.payloadLen - off
	}
	last := off+segPay >= p.payloadLen
	segLen := p.hdrLen + segPay
	copy(seg[:p.hdrLen], eth[:p.hdrLen])
	copy(seg[p.hdrLen:segLen], eth[p.hdrLen+off:p.hdrLen+off+segPay])

	l2 := p.l2Len
	if p.v4 {
		ip := seg[l2:]
		binary.BigEndian.PutUint16(ip[2:4], uint16(segLen-l2)) // total length
		binary.BigEndian.PutUint16(ip[4:6], p.ipID+uint16(i))  // identification
		ip[10], ip[11] = 0, 0                                  // zero before summing
		binary.BigEndian.PutUint16(ip[10:12], ChecksumFold(ChecksumSum(ip[:p.ipHdrLen])))
	} else {
		binary.BigEndian.PutUint16(seg[l2+4:l2+6], uint16(segLen-l2-40)) // payload length
	}

	l4Len := segLen - p.l4Off
	if p.udp {
		udp := seg[p.l4Off:segLen]
		binary.BigEndian.PutUint16(udp[4:6], uint16(l4Len)) // UDP length
		udp[6], udp[7] = 0, 0
		binary.BigEndian.PutUint16(udp[6:8], gsoL4Checksum(seg[l2:], p.v4, p.l4Off-l2, l4Len, protoUDP))
	} else {
		tcp := seg[p.l4Off:segLen]
		binary.BigEndian.PutUint32(tcp[4:8], p.seq+uint32(off)) // sequence number
		if !last {
			tcp[13] &^= gsoTCPFlagFIN | gsoTCPFlagPSH // FIN/PSH only on the final segment
		}
		tcp[16], tcp[17] = 0, 0
		binary.BigEndian.PutUint16(tcp[16:18], gsoL4Checksum(seg[l2:], p.v4, p.l4Off-l2, l4Len, protoTCP))
	}
	return segLen
}

// gsoL4Checksum computes the full L4 checksum of a built segment: the
// pseudo-header (from the segment's own IP addresses) plus the L4 header and
// payload, with the one's-complement-zero escape (0 -> 0xffff) that both TCP
// and UDP transmitters use. ip is the segment from its IP header on, and l4Off
// counts from there.
func gsoL4Checksum(ip []byte, v4 bool, l4Off, l4Len int, proto byte) uint16 {
	var pseudo uint32
	if v4 {
		pseudo = ChecksumSum(ip[12:20]) // src(4) + dst(4)
	} else {
		pseudo = ChecksumSum(ip[8:40]) // src(16) + dst(16)
	}
	pseudo += uint32(proto) + uint32(l4Len)
	c := ChecksumFold(pseudo + ChecksumSum(ip[l4Off:l4Off+l4Len]))
	if c == 0 {
		c = 0xffff
	}
	return c
}

// ChecksumSum adds up b as 16-bit big-endian (network-order) words, for
// ChecksumFold. A trailing odd byte is the high byte of a final word, per the
// internet-checksum definition. The result has its carries folded in already: it
// is at most 0xffff, and other such sums can be added to it.
//
// It took most of the time for TCP from a guest, whose large packets are cut up
// on arrival, when it added two bytes at a time. The library adds 64.
//
// Exported because internal/vhostuser finishes guest-offloaded checksums with the
// same arithmetic, and a second copy of it drifts.
func ChecksumSum(b []byte) uint32 { return uint32(checksum.Checksum(b, 0)) }

// ChecksumFold folds the carries of a 32-bit sum into 16 bits and returns the
// one's complement — the value stored in a checksum field.
func ChecksumFold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// shiftGSOForL2 keeps a super-frame's virtio descriptor and chain total in step
// with an L2 header that CHANGED LENGTH during rewrite: routing a tagged
// subinterface out an untagged port shrinks it by the 4 tag bytes, and the
// reverse grows it. hdr_len and csum_start are frame-relative, so both move by
// the same delta.
//
// Leaving them stale is not cosmetic. The segmenting kernel then reads the L4
// header from the wrong offset, so every emitted segment carries a bad
// checksum, the peer drops them, and a bulk transfer collapses into retransmits
// while nothing anywhere counts a drop. The bridged L2 retag path (l2Rewrite)
// has always done this; the routed path never did.
func (dp *Dataplane) shiftGSOForL2(id BufferID, m *PacketBuffer, oldL2Len, newL2Len int) {
	if m.GSOType == 0 || newL2Len == oldL2Len {
		return
	}
	delta := newL2Len - oldL2Len
	p := dp.Pool
	p.adjustChainTotal(id, delta)
	flags, gsoSize, hdrLen, csumStart, csumOff := p.GSO(id)
	p.SetGSO(id, flags, gsoSize, hdrLen+delta, csumStart+delta, csumOff)
}

// GSOStats counts software-segmentation outcomes on one worker.
type GSOStats struct {
	FramesSegmented uint64 // super-frames split for a chain-incapable egress
	SegmentsOut     uint64 // packets those splits produced
	DropNoBuffer    uint64 // super-frames dropped: pool exhausted mid-split
	DropBadFrame    uint64 // super-frames dropped: invalid/hostile descriptor
}

// segmentChain splits super-frame chain id into single-buffer packets of at
// most the egress MTU, writing their ids into out. ALL-OR-NOTHING: on any
// failure it frees the partial output, sets m.Error (ErrGSOBadFrame or
// ErrNoBuffer), counts, and returns 0, false — the head chain itself is left
// for the caller to route to drop. Each segment inherits the head's
// InputIf/NextHop and its L2 header, VLAN tags included, so its L3Off is the
// head's; it has GSOType=0 — it is an ordinary packet that can never re-enter
// segmentation.
func (dp *Dataplane) segmentChain(id BufferID, m *PacketBuffer, mtu uint16, out *[gsoMaxOutSegs]BufferID) (int, bool) {
	p := dp.Pool
	total := p.Total(id)
	if dp.gsoScratch == nil {
		dp.gsoScratch = make([]byte, 65536+256)
	}
	if total > len(dp.gsoScratch) {
		dp.GSO.DropBadFrame++
		m.Error = ErrGSOBadFrame
		return 0, false
	}
	n := p.ChainInto(id, dp.gsoScratch)
	eth := dp.gsoScratch[:n]

	// The MTU bounds a segment at L3, so the frame may be that plus its own L2
	// header: 14 bytes, and 4 more for each tag a subinterface's frame still
	// carries here. PlanGSO refuses a frame too short to have one.
	l2 := EthHeaderLen
	if n >= EthHeaderLen+2*VlanTagLen {
		l2, _ = gsoL2Len(eth)
	}
	segCap := int(mtu) + l2
	if max := p.Capacity() - Headroom; segCap > max {
		segCap = max // a segment must fit one buffer, whatever the egress MTU says
	}
	_, gsoSize, hdrLen, csumStart, _ := p.GSO(id)
	plan, ok := PlanGSO(m.GSOType, gsoSize, hdrLen, csumStart, eth, n, segCap)
	if !ok {
		dp.GSO.DropBadFrame++
		m.Error = ErrGSOBadFrame
		return 0, false
	}
	for i := 0; i < plan.Count; i++ {
		sid, ok := p.Alloc()
		if !ok {
			p.FreeN(out[:i]) // segments are single buffers: the fast free is correct
			dp.GSO.DropNoBuffer++
			m.Error = ErrNoBuffer
			return 0, false
		}
		segLen := BuildGSOSeg(eth, &plan, i, p.Data(sid)[Headroom:])
		sm := &p.meta[sid]
		*sm = PacketBuffer{
			DataOff: Headroom,
			Length:  uint16(segLen),
			InputIf: m.InputIf,
			L3Off:   uint16(l2),
			NextHop: m.NextHop,
		}
		p.inheritSteer(sid, id) // a segment answers where its super-frame arrived
		p.inheritWaits(sid, id) // and admits the conversation it belongs to
		out[i] = sid
	}
	dp.GSO.FramesSegmented++
	dp.GSO.SegmentsOut += uint64(plan.Count)
	return plan.Count, true
}

// gsoSegmentTo segments super-frame id for an egress of the given MTU and
// queues the resulting packets, batched into frames, for dispatch to node
// `to` (normally the very node that found the chain oversize, so segments
// re-traverse its full egress logic). Returns false — with m.Error set — when
// the frame could not be segmented; either way the caller still owns the head
// chain and must route it to drop (ErrGSOSegmented on success).
func (dp *Dataplane) gsoSegmentTo(id BufferID, m *PacketBuffer, mtu uint16, to NodeID) bool {
	var segs [gsoMaxOutSegs]BufferID
	count, ok := dp.segmentChain(id, m, mtu, &segs)
	if !ok {
		return false
	}
	// One frame always holds the whole split (compile-time check above).
	f := dp.GetFrame()
	f.N = copy(f.Buffers[:], segs[:count])
	// A tunnel with sequence numbers has given them to the packets behind this one before the segments get theirs. So
	// these go after them, as the receiver has to see the numbers rise.
	numbered := (to == dp.ip4RewriteNode || to == dp.ip6RewriteNode) && dp.Adj[m.NextHop].seqOff != 0
	if dp.inNode && !numbered {
		dp.splits = append(dp.splits, gsoSplit{head: id, to: to, segs: f}) // EnqueueByNext puts them in its place
		return true
	}
	dp.SendFrame(to, f)
	return true
}

// gsoSplit is a super-frame that a node has segmented, until that node hands its
// frame on. The segments have to go where the super-frame was: behind the
// packets before it, and in front of those after it, which may be of the same
// flow. Sent to a node of their own accord they would come after all of them.
type gsoSplit struct {
	head BufferID
	to   NodeID
	segs *Frame
}

// enqueueSplits is EnqueueByNext for a frame with segmented super-frames, and for
// their segments. These go through the same node at once, and into the same
// frames for the next nodes as the packets around them.
func (dp *Dataplane) enqueueSplits(n *Node, in *Frame, nexts *[MaxFrame]uint8) {
	all, inSegments := dp.splits, dp.inSegments
	splits := all
	dp.splits = nil
	for i, id := range in.Buffers[:in.N] {
		arc := nexts[i]
		f := n.open[arc]
		if f == nil {
			f = dp.GetFrame()
			n.open[arc] = f
			n.usedArcs = append(n.usedArcs, arc)
		} else if f.N == MaxFrame {
			dp.SendFrame(n.next[arc], f)
			f = dp.GetFrame()
			n.open[arc] = f
		}
		f.Buffers[f.N] = id
		f.N++
		if len(splits) == 0 || splits[0].head != id {
			continue
		}
		s := splits[0]
		splits = splits[1:]
		if &dp.Nodes[s.to] == n {
			dp.inSegments = true
			dp.countNode(n, s.segs)
			n.Fn(dp, n, s.segs) // the time is in that of the frame
			dp.inSegments = inSegments
			dp.PutFrame(s.segs)
		} else {
			dp.sendOpen(n)
			dp.SendFrame(s.to, s.segs)
		}
	}
	for _, s := range splits { // not in the frame any more
		dp.SendFrame(s.to, s.segs)
	}
	if !inSegments {
		dp.sendOpen(n)
	}
	if dp.splits == nil {
		dp.splits = all[:0] // for the next batch
	}
}
