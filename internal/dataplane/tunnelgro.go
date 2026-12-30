package dataplane

// Tunnel-ingress TCP aggregation: the router-side equivalent of kernel GRO,
// for decrypted tunnel packets.
//
// A bulk TCP flow arrives from WireGuard as a dense train of MSS-sized inner
// segments, and the graph pays its per-packet costs for every one. Stock
// tailscaled's throughput on the same flow comes almost entirely from the
// kernel coalescing that train back into ~64KB units before doing per-unit
// work (RESULTS round 29). This file is our version of that trick: within one
// tunnel drain batch, contiguous same-flow TCP segments merge into a single
// GSO buffer chain that traverses the graph ONCE, and the existing chain
// machinery already knows the rest — VNET_HDR TSO carries it through a
// chain-capable egress, the round-26 software segmenter slices it for
// everything else, and shiftGSOForL2 keeps the descriptor honest through
// rewrites.
//
// Merge rules mirror kernel tcp_gro_receive: same 4-tuple, tos and TTL;
// contiguous sequence numbers; identical ack, window and option bytes; only
// pure-ACK data segments extend a train, PSH merges and then closes it, and
// any other flag is ineligible. gso_size is the first segment's payload;
// an undersized tail merges and closes. IPv4 IDs are not compared: slices
// are re-numbered from the head's ID at egress, which is what TSO hardware
// does too.
//
// Two deliberate departures from a router's per-packet behavior, both shared
// with every GRO router including stock tailscaled and both bounded to one
// batch:
//   - The inner TCP checksum is not verified before merging (the wire was
//     covered by the tunnel's AEAD; the merged checksum becomes the
//     pseudo-header partial and egress recomputes per slice).
//   - The ingress ACL and TTL decrement run once per train instead of once
//     per segment — same flow, same verdict, same result.
//
// Aggregation never holds packets: there are no timers, and anything left in
// the slot flushes with the batch (the drain is one worker poll, exactly the
// window kernel GRO coalesces within).

import "encoding/binary"

const (
	// tunnelGROMaxSegs bounds a train. 44 MSS-sized inner segments at MTU 1280
	// is ~54KB, inside both the 65535 IP length limit and the segmenter's
	// gsoMaxOutSegs, and past ~40 segments the per-train amortization has
	// nothing left to amortize.
	tunnelGROMaxSegs = 44

	tcpFlagsMask = 0x3f // FIN|SYN|RST|PSH|ACK|URG
	tcpFlagACK   = 0x10
	tcpFlagPSH   = 0x08
	tcpFlagRST   = 0x04
	tcpFlagSYN   = 0x02
	tcpFlagFIN   = 0x01
)

// SetTunnelGRO enables tunnel-ingress TCP aggregation. Programmed at start
// like any other dataplane knob (worker goroutine).
func (dp *Dataplane) SetTunnelGRO(on bool) { dp.tunnelGRO = on }

// TunnelGROStats counts both of the tunnel's aggregations, which sit at
// opposite ends of it: EGRESS merging of decrypted inner TCP (this file) and
// INGRESS splitting of coalesced outer ciphertext (udpsock.go). They are
// reported together because an operator asking "is aggregation working" means
// both, and because their ratios are the diagnostic: segments-per-train near 1
// means traffic that will not merge, and any SplitBadDesc at all is loss.
type TunnelGROStats struct {
	MergedSegs   uint64 // decrypted inner segments that rode a train
	Trains       uint64 // trains built; each is one graph traversal
	SplitDgrams  uint64 // datagrams recovered from coalesced outer ciphertext
	SplitTrains  uint64 // coalesced super-datagrams split
	SplitBadDesc uint64 // super-datagrams dropped: descriptor unusable (LOSS)
}

// tunnelMerge is one in-progress train. One slot per batch: the inbound queue
// preserves wireguard's per-peer write batches whole, so same-flow segments
// arrive in contiguous runs and a single slot captures them.
type tunnelMerge struct {
	active bool
	head   BufferID
	tail   BufferID // buffer currently receiving payload (== head before the first append)
	tailN  int      // bytes used in tail (tail buffers only)

	srcIP, dstIP uint32
	ports        uint32 // sport<<16 | dport
	tosTTL       uint16
	ackSeq       uint32
	window       uint16
	nextSeq      uint32
	l4Len        int // TCP header bytes, options included
	gsoSize      int
	appended     int // payload bytes in tail buffers (beyond the head packet)
	segs         int
}

// groAdd offers one bare inner IPv4 packet to the aggregator. It returns true
// when the packet was consumed (merged into the slot, or started a new one);
// false sends the caller down the ordinary per-packet path. On any resource
// shortfall it finalizes what it has and steps aside — aggregation is an
// optimization, never a reason to drop.
func (b *TunnelRxBatch) groAdd(ip []byte) bool {
	// Eligibility: IPv4, no options, not fragmented, TCP with a sane header,
	// data-bearing, and only ACK (train body) or ACK|PSH (train end) flags.
	if len(ip) < 40 || ip[0] != 0x45 {
		return false
	}
	if ip[6]&0x3f != 0 || ip[7] != 0 { // MF or a fragment offset
		return false
	}
	if ip[9] != protoTCP {
		return false
	}
	totLen := int(binary.BigEndian.Uint16(ip[2:4]))
	if totLen != len(ip) {
		return false
	}
	l4Len := int(ip[32]>>4) * 4
	if l4Len < 20 || 20+l4Len > totLen {
		return false
	}
	flags := ip[33] & tcpFlagsMask
	if flags != tcpFlagACK && flags != tcpFlagACK|tcpFlagPSH {
		return false
	}
	payload := totLen - 20 - l4Len
	if payload == 0 {
		return false // bare ACKs pass through individually
	}

	m := &b.gro
	if m.active && b.groMatches(ip, l4Len, payload) {
		if !b.groAppend(ip[20+l4Len:]) {
			// Pool pressure mid-train: close the train as it stands and let
			// this packet take the ordinary path.
			b.groFinalize()
			return false
		}
		m.nextSeq += uint32(payload)
		m.segs++
		b.n++
		// Close the train when it cannot honestly grow: PSH ends a write, an
		// undersized segment is a tail by definition, and the caps keep the
		// merged packet inside the 65535 IP length with room for one more
		// full segment.
		if flags&tcpFlagPSH != 0 || payload < m.gsoSize ||
			m.segs >= tunnelGROMaxSegs ||
			m.gsoSize+m.appended+m.gsoSize > 65535-20-m.l4Len {
			b.groFinalize()
		}
		return true
	}

	if m.active {
		b.groFinalize()
	}
	if flags&tcpFlagPSH != 0 {
		return false // would flush immediately; the plain path is cheaper
	}
	// Only aggregate when the egress can actually CARRY the chain. One FIB
	// lookup per train (not per packet) buys two things that both matter:
	//
	//   - Performance: merging for an egress that cannot carry a chain means
	//     the software segmenter immediately splits it back, so the train pays
	//     a gather and a rebuild to deliver exactly the packets it started
	//     with. There is nothing to win there.
	//   - Correctness: those slices re-enter the graph as a NEW frame, so they
	//     land AFTER packets that followed the train in this batch. Measured:
	//     a FIN arriving right behind its own data was emitted BEFORE it. TCP
	//     survives reordering, but a router must not invent it, and kernel GRO
	//     (the thing being matched here) preserves order.
	if !b.groEgressCarriesChains(binary.BigEndian.Uint32(ip[16:20])) {
		return false
	}
	return b.groStart(ip, l4Len, payload)
}

// groEgressCarriesChains reports whether traffic to dst leaves through an
// interface that carries GSO chains intact (afpacket VNET_HDR, vhost-user).
func (b *TunnelRxBatch) groEgressCarriesChains(dst uint32) bool {
	dp := b.dp
	fib := dp.ifFib(b.ifID)
	if fib == nil {
		return false
	}
	adjIdx := dp.adjRepresentative(fib.Lookup(dst))
	if adjIdx == 0 {
		return false
	}
	adj := &dp.Adj[adjIdx]
	if adj.Kind != AdjNexthop {
		return false // local, glean, drop: not a plain forwarding egress
	}
	return dp.gsoPassOK(adj.IfID, gsoTypeTCPv4)
}

// groMatches reports whether ip extends the active train.
func (b *TunnelRxBatch) groMatches(ip []byte, l4Len, payload int) bool {
	m := &b.gro
	if binary.BigEndian.Uint32(ip[12:16]) != m.srcIP ||
		binary.BigEndian.Uint32(ip[16:20]) != m.dstIP ||
		binary.BigEndian.Uint32(ip[20:24]) != m.ports {
		return false
	}
	if uint16(ip[1])<<8|uint16(ip[8]) != m.tosTTL {
		return false
	}
	tcp := ip[20:]
	if binary.BigEndian.Uint32(tcp[4:8]) != m.nextSeq {
		return false
	}
	if l4Len != m.l4Len ||
		binary.BigEndian.Uint32(tcp[8:12]) != m.ackSeq ||
		binary.BigEndian.Uint16(tcp[14:16]) != m.window {
		return false
	}
	if payload > m.gsoSize {
		return false // a larger segment cannot slice at the head's gso_size
	}
	if l4Len > 20 {
		// Option bytes must be identical: the head's replicate to every slice,
		// so a differing timestamp would be rewritten onto the peer's segments.
		// The head is L2-relative (groStart), hence the EthHeaderLen offsets.
		hb := b.dp.Pool.Bytes(m.head, b.dp.Pool.Meta(m.head))
		headOpts := hb[EthHeaderLen+20+20 : EthHeaderLen+20+m.l4Len]
		if string(tcp[20:l4Len]) != string(headOpts) {
			return false
		}
	}
	return true
}

// groStart copies ip into a fresh buffer and opens a train on it.
//
// The head carries a placeholder Ethernet header (L3Off = EthHeaderLen), unlike
// the plain path's bare IP. Everything that consumes a chain — PlanGSO, the
// software segmenter, shiftGSOForL2 — is written against L2-relative offsets
// because every other chain source (afpacket VNET_HDR, vhost-user) delivers
// frames with L2 present. A bare-IP chain reaches PlanGSO with an EtherType
// read from the middle of the IP header and is rejected as a bad descriptor,
// which is a silent drop of the whole train. The rewrite node overwrites these
// 14 bytes with the real egress header (and shiftGSOForL2 keeps the descriptor
// in step if that header is a different length), so the placeholder's contents
// never reach a wire; only its LENGTH matters here.
func (b *TunnelRxBatch) groStart(ip []byte, l4Len, payload int) bool {
	dp := b.dp
	id, ok := dp.Pool.Alloc()
	if !ok {
		return false // pool exhausted: the plain path will drop it with its own accounting
	}
	buf := dp.Pool.Data(id)
	off := Headroom - EthHeaderLen // L2 sits in headroom, IP stays at Headroom
	if Headroom+len(ip) > len(buf) {
		dp.Pool.Free(id)
		return false
	}
	e := dp.ifs.entries[b.ifID]
	copy(buf[off:off+6], e.mac[:])
	copy(buf[off+6:off+12], e.mac[:])
	binary.BigEndian.PutUint16(buf[off+12:off+14], EtherTypeIPv4)
	n := copy(buf[Headroom:], ip)
	pm := dp.Pool.Meta(id)
	pm.Reset(uint16(off), uint16(EthHeaderLen+n), b.ifID)
	pm.L3Off = EthHeaderLen
	if dp.capturing {
		dp.captureTunIn(b.ifID, dp.Pool.Bytes(id, pm)[EthHeaderLen:])
	}

	tcp := ip[20:]
	b.gro = tunnelMerge{
		active:  true,
		head:    id,
		tail:    id,
		srcIP:   binary.BigEndian.Uint32(ip[12:16]),
		dstIP:   binary.BigEndian.Uint32(ip[16:20]),
		ports:   binary.BigEndian.Uint32(ip[20:24]),
		tosTTL:  uint16(ip[1])<<8 | uint16(ip[8]),
		ackSeq:  binary.BigEndian.Uint32(tcp[8:12]),
		window:  binary.BigEndian.Uint16(tcp[14:16]),
		nextSeq: binary.BigEndian.Uint32(tcp[4:8]) + uint32(payload),
		l4Len:   l4Len,
		gsoSize: payload,
		segs:    1,
	}
	b.n++
	return true
}

// groAppend copies one segment's payload into the chain's tail buffers,
// packing them full (the same geometry AllocChainFromSegs produces).
func (b *TunnelRxBatch) groAppend(payload []byte) bool {
	dp := b.dp
	m := &b.gro
	for len(payload) > 0 {
		var room int
		var dst []byte
		if m.tail == m.head {
			room = 0 // the head holds exactly the first packet; payload goes to tails
		} else {
			room = dp.Pool.Capacity() - m.tailN
			dst = dp.Pool.Data(m.tail)[m.tailN:]
		}
		if room == 0 {
			t, ok := dp.Pool.Alloc()
			if !ok {
				return false // caller finalizes what is already linked
			}
			dp.Pool.meta[t] = PacketBuffer{} // full reset, as AllocChainFromSegs does
			dp.Pool.chain[t] = chainRec{}
			dp.Pool.chain[m.tail].next = t + 1 // +1-biased link
			m.tail, m.tailN = t, 0
			continue
		}
		n := copy(dst[:min(room, len(payload))], payload)
		m.tailN += n
		dp.Pool.Meta(m.tail).Length = uint16(m.tailN)
		m.appended += n
		payload = payload[n:]
	}
	return true
}

// groFinalize closes the train and hands it to the batch's frame. A train of
// one is exactly the packet the plain path would have produced, so it goes as
// one; a real train becomes a GSO chain: merged IP length and header checksum,
// the TCP checksum converted to the pseudo-header partial (the CHECKSUM_PARTIAL
// contract every chain consumer expects), and the virtio descriptor set.
func (b *TunnelRxBatch) groFinalize() {
	m := &b.gro
	if !m.active {
		return
	}
	dp := b.dp
	head := m.head
	pm := dp.Pool.Meta(head)

	if m.segs > 1 {
		// Offsets are L2-relative: the head carries the placeholder Ethernet
		// header groStart wrote, which is what every chain consumer expects.
		fb := dp.Pool.Bytes(head, pm)
		ipb := fb[EthHeaderLen:]
		ipLen := int(pm.Length) - EthHeaderLen + m.appended
		binary.BigEndian.PutUint16(ipb[2:4], uint16(ipLen))
		ipb[10], ipb[11] = 0, 0
		binary.BigEndian.PutUint16(ipb[10:12], ChecksumFold(ChecksumSum(ipb[:20])))
		// CHECKSUM_PARTIAL: the L4 field holds the pseudo-header sum WITHOUT the
		// TCP length, exactly as an offloading sender leaves it. Egress (TSO, or
		// BuildGSOSeg) completes it per slice with that slice's own length.
		pseudo := ChecksumSum(ipb[12:20]) + uint32(protoTCP)
		binary.BigEndian.PutUint16(ipb[20+16:20+18], ChecksumFold(pseudo))

		pm.GSOType = gsoTypeTCPv4
		dp.Pool.chain[head].total = uint32(int(pm.Length) + m.appended)
		dp.Pool.SetGSO(head, 0, m.gsoSize,
			EthHeaderLen+20+m.l4Len, EthHeaderLen+20, 16)
		dp.TunnelGRO.MergedSegs += uint64(m.segs)
		dp.TunnelGRO.Trains++
	} else {
		// A train of one: make sure no stale chain link rides along.
		dp.Pool.chain[head] = chainRec{}
	}
	m.active = false

	f := &b.f4
	if *f == nil {
		*f = dp.GetFrame()
	}
	fr := *f
	fr.Buffers[fr.N] = head
	fr.N++
	if fr.N == MaxFrame {
		b.dispatch(fr, false)
		*f = nil
	}
}
