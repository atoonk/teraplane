package dataplane

// Userspace UDP endpoints owned by the dataplane: a registered (port) claims
// datagrams addressed to one of the router's own addresses, BEFORE they are
// punted to the host stack.
//
// This is what lets an encrypted-tunnel terminator own its OUTER transport
// (docs/DESIGN-TAILSCALE.md). With the transport on a kernel UDP socket the
// ciphertext crosses the kernel stack in both directions, and on a shared netdev
// the dataplane also sees it as foreign traffic on its tap. Claiming the port
// here means the ciphertext arrives, is decrypted and is forwarded entirely in
// this process: the kernel is not in the datapath at all.
//
// Registration happens through the runner mailbox (worker goroutine), so the
// per-packet lookup below is a plain map read with no synchronisation.

import (
	"encoding/binary"
)

// SetWorkerID records this replica's worker index (worker i drains tunnel shard
// i). Used to keep the inline-decrypt fastpath on-core.
func (dp *Dataplane) SetWorkerID(id int) { dp.workerID = id }

// WorkerID reports this replica's worker index. Sinks shared across workers use
// it to pick per-worker scratch instead of sharing one buffer (tundev.Sink).
func (dp *Dataplane) WorkerID() int { return dp.workerID }

// UDPSink receives datagrams for a claimed port. Deliver must be safe to call
// from a worker goroutine and must not block: it copies what it needs.
type UDPSink interface {
	// worker is the index of the dataplane worker that received the datagram, so
	// a sink that re-injects (the inline-decrypt tunnel) can forward on the same
	// core it decrypted on instead of hashing to another worker's shard.
	Deliver(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int)
}

// UDPSinkIf is a UDPSink that also wants the interface the datagram arrived
// on. A sink whose policy depends on WHERE a packet came from (the PCP server
// answers inside interfaces only, RFC 6887 §8.2) implements this as well; the
// dataplane resolves it once at claim time, so the per-packet cost is one
// nil test. GRO super-datagrams are still split through Deliver.
type UDPSinkIf interface {
	UDPSink
	DeliverIf(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, inIf uint16, worker int)
}

// udpClaim is one claimed IPv4 port. Claims live in a slice scanned linearly:
// see the field comment in graph.go for why that beats a map here.
type udpClaim struct {
	port   uint16
	sink   UDPSink
	sinkIf UDPSinkIf // sink, when it implements UDPSinkIf; nil otherwise
}

// ClaimUDPPort routes datagrams for this port (to any of our addresses) to sink
// instead of the host stack. nil releases the claim.
func (dp *Dataplane) ClaimUDPPort(port uint16, sink UDPSink) {
	for i := range dp.udpClaims {
		if dp.udpClaims[i].port == port {
			if sink == nil {
				dp.udpClaims = append(dp.udpClaims[:i], dp.udpClaims[i+1:]...)
			} else {
				dp.udpClaims[i].sink = sink
				dp.udpClaims[i].sinkIf, _ = sink.(UDPSinkIf)
			}
			dp.hasUDPSinks = len(dp.udpClaims) > 0
			return
		}
	}
	if sink == nil {
		return
	}
	sinkIf, _ := sink.(UDPSinkIf)
	dp.udpClaims = append(dp.udpClaims, udpClaim{port: port, sink: sink, sinkIf: sinkIf})
	dp.hasUDPSinks = true
}

// UDPSink6 receives datagrams for a claimed port that arrived over IPv6.
// Same contract as UDPSink: worker goroutine, never block, copy what you need.
type UDPSink6 interface {
	Deliver6(payload []byte, src IP6, srcPort uint16, dst IP6, worker int)
}

// udp6Claim is one claimed IPv6 port.
type udp6Claim struct {
	port uint16
	sink UDPSink6
}

// ClaimUDPPort6 routes IPv6 datagrams for this port (to any of our addresses)
// to sink instead of the host stack. nil releases the claim. A port may be
// claimed for IPv4 and IPv6 independently.
func (dp *Dataplane) ClaimUDPPort6(port uint16, sink UDPSink6) {
	for i := range dp.udp6Claims {
		if dp.udp6Claims[i].port == port {
			if sink == nil {
				dp.udp6Claims = append(dp.udp6Claims[:i], dp.udp6Claims[i+1:]...)
			} else {
				dp.udp6Claims[i].sink = sink
			}
			dp.hasUDP6Sinks = len(dp.udp6Claims) > 0
			return
		}
	}
	if sink == nil {
		return
	}
	dp.udp6Claims = append(dp.udp6Claims, udp6Claim{port: port, sink: sink})
	dp.hasUDP6Sinks = true
}

// udp6LocalDeliver hands a locally-destined IPv6 UDP datagram to a claimed
// port. Only plain UDP directly after the fixed header is matched: tunnel
// ciphertext from real peers carries no extension headers, and anything with
// an extension chain falls through to the normal local path unharmed.
func (dp *Dataplane) udp6LocalDeliver(id BufferID, m *PacketBuffer) bool {
	if !dp.hasUDP6Sinks {
		return false
	}
	data := dp.Pool.Bytes(id, m)
	l3 := int(m.L3Off)
	if len(data) < l3+40+8 || data[l3+6] != protoUDP {
		return false
	}
	udp := l3 + 40
	dport := binary.BigEndian.Uint16(data[udp+2:])
	var sink UDPSink6
	for i := range dp.udp6Claims {
		if dp.udp6Claims[i].port == dport {
			sink = dp.udp6Claims[i].sink
			break
		}
	}
	if sink == nil {
		return false
	}
	var src, dst IP6
	copy(src[:], data[l3+8:l3+24])
	copy(dst[:], data[l3+24:l3+40])
	sport := binary.BigEndian.Uint16(data[udp:])

	// Coalesced train: hand back the datagrams the peer sent (see splitUDPGRO).
	if m.GSOType == gsoTypeUDPL4 {
		return dp.splitUDPGRO6(id, m, sink, udp, src, sport, dst)
	}

	ulen := int(binary.BigEndian.Uint16(data[udp+4:]))
	if ulen < 8 || udp+ulen > len(data) {
		ulen = len(data) - udp // tolerate a bad length field: use what we have
	}
	sink.Deliver6(data[udp+8:udp+ulen], src, sport, dst, dp.workerID)
	return true
}

// splitUDPGRO6 is the IPv6 twin of splitUDPGRO.
func (dp *Dataplane) splitUDPGRO6(id BufferID, m *PacketBuffer, sink UDPSink6, udpOff int, src IP6, sport uint16, dst IP6) bool {
	frame, gsoSize, ok := dp.udpGROPayload(id, m, udpOff)
	if !ok {
		return true
	}
	for off := 0; off < len(frame); off += gsoSize {
		end := off + gsoSize
		if end > len(frame) {
			end = len(frame)
		}
		sink.Deliver6(frame[off:end], src, sport, dst, dp.workerID)
		dp.TunnelGRO.SplitDgrams++
	}
	dp.TunnelGRO.SplitTrains++
	return true
}

// udpGROPayload gathers a coalesced datagram's payload (following the buffer
// chain) and returns it with the per-datagram size. ok=false means the
// descriptor cannot be trusted: the caller consumes the packet rather than
// delivering something the peer never sent.
func (dp *Dataplane) udpGROPayload(id BufferID, m *PacketBuffer, udpOff int) (payload []byte, gsoSize int, ok bool) {
	_, gsoSize, _, _, _ = dp.Pool.GSO(id)
	if gsoSize <= 0 {
		dp.TunnelGRO.SplitBadDesc++
		return nil, 0, false
	}
	if dp.gsoScratch == nil {
		dp.gsoScratch = make([]byte, 65536+256)
	}
	total := int(m.Length)
	if dp.Pool.hasChain(id) {
		total = dp.Pool.Total(id)
	}
	if total > len(dp.gsoScratch) {
		dp.TunnelGRO.SplitBadDesc++
		return nil, 0, false
	}
	n := dp.Pool.ChainInto(id, dp.gsoScratch)
	frame := dp.gsoScratch[:n]
	if udpOff+8 > len(frame) {
		dp.TunnelGRO.SplitBadDesc++
		return nil, 0, false
	}
	return frame[udpOff+8:], gsoSize, true
}

// udpLocalDeliver hands a locally-destined IPv4 datagram to a claimed port.
// Returns true when the packet was consumed. Gated by hasUDPSinks so a router
// with no claimed port pays one predictable branch.
func (dp *Dataplane) udpLocalDeliver(id BufferID, m *PacketBuffer) bool {
	if !dp.hasUDPSinks {
		return false
	}
	data := dp.Pool.Bytes(id, m)
	l3 := int(m.L3Off)
	if len(data) < l3+20 || data[l3+9] != protoUDP {
		return false
	}
	ihl := int(data[l3]&0x0f) * 4
	if len(data) < l3+ihl+8 {
		return false
	}
	udp := l3 + ihl
	dport := binary.BigEndian.Uint16(data[udp+2:])
	var sink UDPSink
	var sinkIf UDPSinkIf
	for i := range dp.udpClaims {
		if dp.udpClaims[i].port == dport {
			sink, sinkIf = dp.udpClaims[i].sink, dp.udpClaims[i].sinkIf
			break
		}
	}
	if sink == nil {
		return false
	}
	src := binary.BigEndian.Uint32(data[l3+12:])
	dst := binary.BigEndian.Uint32(data[l3+16:])
	sport := binary.BigEndian.Uint16(data[udp:])

	// A UDP GRO super-datagram: the kernel coalesced a whole train of same-flow
	// datagrams into one, and the claimed port wants them back as the datagrams
	// the peer actually sent. See splitUDPGRO for why this matters so much.
	if m.GSOType == gsoTypeUDPL4 {
		return dp.splitUDPGRO(id, m, sink, sinkIf, udp, src, sport, dst)
	}

	ulen := int(binary.BigEndian.Uint16(data[udp+4:]))
	if ulen < 8 || udp+ulen > len(data) {
		ulen = len(data) - udp // tolerate a bad length field: use what we have
	}
	if sinkIf != nil {
		sinkIf.DeliverIf(data[udp+8:udp+ulen], src, sport, dst, m.InputIf, dp.workerID)
		return true
	}
	sink.Deliver(data[udp+8:udp+ulen], src, sport, dst, dp.workerID)
	return true
}

// splitUDPGRO hands a coalesced UDP super-datagram to the sink as the separate
// datagrams the peer sent, one per gso_size.
//
// This is the router-side equivalent of the UDP_GRO socket option a kernel UDP
// socket sets to un-coalesce its own reads, and without it the claimed-port
// path is not merely slower, it is BROKEN: with rx-udp-gro-forwarding enabled
// (the tuning tailscaled itself recommends on startup) the inbound WireGuard
// datagram train arrives as one blob, the tunnel tries to decrypt it as a
// single packet, and every packet of a sustained same-flow stream dies. TCP
// through the tunnel measured 3 Mbit/s against 4.7 Gbit/s with the offload off
// (RESULTS-TAILSCALE-HEAD2HEAD round 29).
//
// Returns true when the packet was consumed: the caller counts it as
// local-consumed either way, because a malformed descriptor here means the
// datagrams cannot be recovered and dropping is the only honest answer.
func (dp *Dataplane) splitUDPGRO(id BufferID, m *PacketBuffer, sink UDPSink, sinkIf UDPSinkIf, udpOff int, src uint32, sport uint16, dst uint32) bool {
	payload, gsoSize, ok := dp.udpGROPayload(id, m, udpOff)
	if !ok {
		return true
	}
	for off := 0; off < len(payload); off += gsoSize {
		end := off + gsoSize
		if end > len(payload) {
			end = len(payload) // the train's last datagram may be short
		}
		if sinkIf != nil {
			sinkIf.DeliverIf(payload[off:end], src, sport, dst, m.InputIf, dp.workerID)
		} else {
			sink.Deliver(payload[off:end], src, sport, dst, dp.workerID)
		}
		dp.TunnelGRO.SplitDgrams++
	}
	dp.TunnelGRO.SplitTrains++
	return true
}
