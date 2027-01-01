package dataplane

// ARP processing as graph nodes (arp-input / ip4-arp — never
// special-cased in an I/O backend):
//
//   - "arp-input" receives EtherType 0x0806 frames from ethernet-input.
//     It learns the sender mapping from every valid ARP on a configured
//     interface (requests, replies, and gratuitous ARP alike), and answers
//     requests that target one of our interface addresses by rewriting the
//     request buffer into a reply in place and sending it to tx — no
//     allocation, no backend involvement.
//   - "ip4-arp" receives packets whose adjacency is incomplete (diverted
//     by ip4-rewrite). Per adjacency it emits at most one ARP request per
//     arpRetryEvery (packets keep arriving -> requests keep retrying), and
//     drops the diverted packets with the arp-pending reason. Requests are
//     built in freshly allocated buffers and sent through the normal tx
//     path, tagged like any other egress frame on the interface.

import (
	"encoding/binary"
	"slices"
	"time"
)

const (
	arpOpRequest = 1
	arpOpReply   = 2
	arpPktLen    = 28 // ethernet/IPv4 ARP body
)

var broadcastMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// arpInputFn: learn from every valid ARP; reply to requests for our
// addresses (in place); everything else is consumed silently.
func arpInputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	pool := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &pool.meta[id]
		// The lcp branch gleans and hands the frame to Linux. When there is
		// no sink attached the frame is NOT punted, and the dataplane owns it
		// after all -- so fall through to the full path, which learns and may
		// reply. The glean is skipped in that case rather than run twice:
		// arpLearn is idempotent, but double-counting requests-learned and
		// re-fanning the same neighbor to every peer under punt-queue pressure
		// is exactly when those counters are being read.
		// (A request for an address of a VRRP virtual router this router is
		// Active for is the exception: the dataplane answers it, vrrp.go.)
		if dp.ifs.entries[m.InputIf].lcp && dp.puntSink != nil && !(dp.hasVRRP && dp.vrrpArpOurs(id, m)) {
			// Linux owns ARP on this interface -- but the dataplane GLEANS
			// from the frame before punting it. Without the glean, the
			// dataplane's own adjacencies could never resolve here: its
			// self-originated requests (VXLAN outer next hops, dp ping) drew
			// replies that were punted to a kernel that never asked, and the
			// kernel drops unsolicited replies -- so the adjacency stayed
			// incomplete forever while the answer passed through our hands
			// once a second. The kernel still gets every frame; the glean
			// installs a dynamic entry that config statics remain immune to.
			dp.arpGlean(id, m)
			if dp.puntToTap(m.InputIf, pool.Bytes(id, m)) {
				m.Error = ErrArpConsumed
				nexts[i] = NextDrop
				continue
			}
		}
		if dp.processArp(id, m) {
			if dp.isBVI(m.InputIf) { // reply from a BVI: bridge into its domain
				m.OutputIf = m.InputIf
				nexts[i] = localNextBvi
			} else {
				nexts[i] = NextForward // reply generated in place -> tx
			}
		} else {
			m.Error = ErrArpConsumed // learned/ignored; drop node frees
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// arpParse validates one ARP packet and returns its fields. ok is false for a
// frame that is not a well-formed Ethernet/IPv4 ARP.
func (dp *Dataplane) arpParse(id BufferID, m *PacketBuffer) (a []byte, op uint16, senderMAC [6]byte, senderIP, targetIP uint32, ok bool) {
	buf := dp.Pool.Data(id)
	l3 := int(m.DataOff) + int(m.L3Off)
	if int(m.Length) < int(m.L3Off)+arpPktLen {
		dp.Arp.Malformed++
		return nil, 0, senderMAC, 0, 0, false
	}
	a = buf[l3 : l3+arpPktLen]
	// hardware type 1 (ethernet), proto 0x0800, sizes 6/4
	if binary.BigEndian.Uint16(a[0:2]) != 1 ||
		binary.BigEndian.Uint16(a[2:4]) != EtherTypeIPv4 ||
		a[4] != 6 || a[5] != 4 {
		dp.Arp.Malformed++
		return nil, 0, senderMAC, 0, 0, false
	}
	op = binary.BigEndian.Uint16(a[6:8])
	copy(senderMAC[:], a[8:14])
	senderIP = binary.BigEndian.Uint32(a[14:18])
	targetIP = binary.BigEndian.Uint32(a[24:28])
	return a, op, senderMAC, senderIP, targetIP, true
}

// arpLearn applies what one ARP frame may teach the neighbor table about its
// sender. Not every frame may create an entry:
//
//   - a request for one of OUR addresses on this interface creates one: the
//     sender is talking to the router, and the reply is about to go to it;
//   - a reply creates one. With a table per worker, the answer to a request
//     another worker sent is indistinguishable from an unsolicited reply, and
//     refusing it would leave that worker waiting for ever;
//   - everything else -- a gratuitous ARP in either form, a request for a
//     third party -- may only UPDATE an entry that is already there. That
//     keeps a failover announcement working (the neighbor is known, its MAC
//     moves) without letting a station that was never addressed, and never
//     addressed us, add rows by announcing addresses. Linux draws the same
//     line (arp_accept off);
//   - our own address is never learned, whatever the frame.
func (dp *Dataplane) arpLearn(ifID uint16, op uint16, senderMAC [6]byte, senderIP, targetIP uint32) {
	if senderIP == 0 || senderMAC == broadcastMAC {
		return
	}
	e := &dp.ifs.entries[ifID]
	if e.hasAddr(senderIP) {
		// Somebody else claims the router's address. Caching it would put our
		// own address in our table at a foreign MAC; count it instead, unless
		// the MAC is ours too (our announcement reflected back, or an anycast
		// gateway twin), which is nobody's conflict.
		if senderMAC != dp.ifMAC(ifID) {
			dp.Arp.AddrConflict++
		}
		return
	}
	gratuitous := senderIP == targetIP
	mayCreate := (op == arpOpReply && !gratuitous) || (op == arpOpRequest && e.hasAddr(targetIP))
	known := dp.neighbors[neighborKey{ifID, senderIP}] != nil
	if !mayCreate && !known {
		return
	}
	exp := dp.now().Add(neighborTTL)
	// Count the learn, and fan it to the peer workers, only if the table
	// actually took it. A refusal (cap) or an override (static pin, kernel
	// import) is not a learn: counting it made requests-learned climb while
	// nothing was being learned, which is precisely the moment an operator
	// needs the counter to be honest. The fan-out is skipped for the same
	// reason -- every peer would re-derive the same refusal.
	if !dp.neighborUpdate(ifID, senderIP, senderMAC, NeighborReachable, exp) {
		if !known && op == arpOpReply {
			// The one refusal that is not the end of the matter. This replica
			// holds no entry and the learn cap would not let it make one --
			// but a reply answers a request, and the worker that sent it is
			// holding an incomplete entry, which the cap does not apply to.
			// Staying silent left that worker waiting: with the interface at
			// its cap, a connected host could only be resolved if its reply
			// happened to arrive on the worker that had asked, and ARP is not
			// spread by RSS. Hand it on as refresh-only, which creates
			// nothing anywhere, under the same per-second ceiling as the ND
			// hand-off (ndRefreshDue: one budget for both families).
			if dp.ndRefreshDue() {
				dp.Arp.RepliesHandedOn++
				dp.emitNeighbor4Refresh(ifID, senderIP, senderMAC, exp)
			}
		}
		return
	}
	if gratuitous {
		dp.Arp.Gratuitous++
	} else if op == arpOpReply {
		dp.Arp.RepliesLearned++
	} else {
		dp.Arp.RequestsLearned++
	}
	dp.emitNeighbor4(ifID, senderIP, senderMAC, NeighborReachable, exp) // fan to peers
}

// arpGlean learns from an ARP frame that is about to be punted to the Linux
// Control Plane, without generating a reply (the kernel owns that half).
func (dp *Dataplane) arpGlean(id BufferID, m *PacketBuffer) {
	if _, op, senderMAC, senderIP, targetIP, ok := dp.arpParse(id, m); ok {
		dp.arpLearn(m.InputIf, op, senderMAC, senderIP, targetIP)
	}
}

// processArp handles one ARP packet (already interface-classified by
// ethernet-input: m.InputIf is the logical interface, m.L3Off points past
// the L2 header). Returns true if the buffer now holds a reply to send.
func (dp *Dataplane) processArp(id BufferID, m *PacketBuffer) bool {
	a, op, senderMAC, senderIP, targetIP, ok := dp.arpParse(id, m)
	if !ok {
		return false
	}
	buf := dp.Pool.Data(id)
	l3 := int(m.DataOff) + int(m.L3Off)
	dp.arpLearn(m.InputIf, op, senderMAC, senderIP, targetIP)

	// Answer requests for any of our addresses on this interface.
	e0 := &dp.ifs.entries[m.InputIf]
	if op != arpOpRequest || !e0.hasAddr(targetIP) {
		if op == arpOpRequest {
			dp.Arp.NotForUs++
		}
		return false
	}
	ourIP := targetIP
	ourMAC := dp.ifMAC(m.InputIf)
	if dp.hasVRRP {
		// A gratuitous request for a virtual router's address is another
		// router of that virtual router saying it has taken over, and it is
		// not answered. The reply would leave from the virtual MAC, and the
		// switch would move that MAC back to this router's port just as this
		// router is about to stand down: the hosts' traffic then goes to a
		// Backup until the new Active Router's next advertisement.
		if senderIP == targetIP && e0.vrrp != nil && e0.vrrp.group4(targetIP) != nil {
			return false
		}
		// a virtual router's address answers with its virtual MAC
		ourMAC = dp.vrrpMAC4(m.InputIf, ourIP, ourMAC)
	}

	// Rewrite the request into a reply in place: swap the ARP sender/target,
	// then rebuild the L2 header via the interface's adjacency format so VLAN
	// tagging is handled uniformly.
	binary.BigEndian.PutUint16(a[6:8], arpOpReply)
	copy(a[18:24], senderMAC[:]) // target hw = requester
	binary.BigEndian.PutUint32(a[24:28], senderIP)
	copy(a[8:14], ourMAC[:]) // sender hw = us
	binary.BigEndian.PutUint32(a[14:18], ourIP)

	e := dp.ifs.entries[m.InputIf]
	l2 := NewAdjacency(senderMAC, ourMAC, e.vlan, e.port)
	setEtherType(&l2, etherTypeARP)
	newOff := l3 - int(l2.L2Len)
	copy(buf[newOff:l3], l2.L2[:l2.L2Len])
	m.Length = m.Length - m.L3Off + uint16(l2.L2Len)
	m.DataOff = uint16(newOff)
	m.L3Off = uint16(l2.L2Len)
	m.OutputIf = e.port
	dp.Arp.RepliesSent++
	return true
}

const etherTypeARP = 0x0806

// zeroSlice clears b (target-hardware field of outgoing requests).
func zeroSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// setEtherType patches a pre-formed L2 header's EtherType (NewAdjacency
// builds IPv4 headers; ARP frames reuse the same VLAN-aware layout).
func setEtherType(a *Adjacency, et uint16) {
	n := int(a.L2Len) - 2
	a.L2[n] = byte(et >> 8)
	a.L2[n+1] = byte(et & 0xff)
}

// ip4ArpFn: the unresolved-adjacency node. Depending on the adjacency
// kind it triggers next-hop resolution (static via), destination
// resolution with /32 host-route installation (glean/connected), or
// counts local delivery; the diverted packets are dropped either way.
func ip4ArpFn(dp *Dataplane, n *Node, in *Frame) {
	pool := dp.Pool
	var out *Frame
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &pool.meta[id]
		buf := pool.Data(id)
		l3 := int(m.DataOff) + int(m.L3Off)
		dst := binary.BigEndian.Uint32(buf[l3+16 : l3+20])
		ai, ec := dp.resolvePending(&dp.Adj[m.NextHop], m.NextHop, dst, pool.rxIf(id, m))
		if ai != 0 && ec == ErrNone {
			// the glean adjacency was born complete (neighbor already learned,
			// or an earlier packet in this very frame resolved it): forward the
			// packet through ip4-rewrite instead of dropping it. The complete
			// adjacency (L2Len != 0) cannot divert back here — no loop.
			m.NextHop = ai
			if out == nil {
				out = dp.GetFrame()
			}
			out.Buffers[out.N] = id
			out.N++
			if out.N == MaxFrame {
				dp.SendFrame(dp.ip4RewriteNode, out)
				out = nil
			}
			continue
		}
		if ai != 0 {
			// still resolving: PARK the packet on the adjacency (kernel
			// neighbour-queue behavior) — released by resolveAdjacency, or
			// freed by the NeighborTick sweep if resolution never comes.
			m.NextHop = ai
			if dp.parkPending(ai, id) {
				continue
			}
		}
		dp.Drops[ec]++
		pool.FreeChain(id) // chain-safe: a GSO chain can be pending too
	}
	if out != nil && out.N > 0 {
		dp.SendFrame(dp.ip4RewriteNode, out)
	}
}

// resolvePending handles one packet whose adjacency is incomplete. It returns
// the destination's host adjacency index and a code: (ai, ErrNone) when that
// adjacency is COMPLETE (the neighbor was already learned — e.g. gleaned from
// its own earlier ARP traffic — or an earlier packet in the same frame
// resolved it), so the caller forwards through it; (ai, ErrArpPending) when it
// is still resolving, so the caller PARKS the packet on it (parkPending); and
// (0, reason) when there is nothing to wait on, so the caller drops. Shared by
// the vector node and the scalar path. adjIdx is the packet's current
// adjacency index (m.NextHop), parked on directly for a static next hop. rxIf
// is the interface the packet arrived on.
func (dp *Dataplane) resolvePending(adj *Adjacency, adjIdx uint32, dst uint32, rxIf uint16) (ai uint32, ec ErrorCode) {
	switch adj.Kind {
	case AdjLocal:
		return 0, ErrLocal
	case AdjGlean:
		if dp.subnetBroadcast(dst, adj.IfID) {
			// Not a host: nothing to ask for and no route to make. From the
			// subnet itself it is a broadcast the router heard, like
			// 255.255.255.255; from anywhere else it is a directed broadcast,
			// which is not forwarded (RFC 2644).
			if rxIf == adj.IfID {
				return 0, ErrLocal
			}
			return 0, ErrDirectedBroadcast
		}
		// connected subnet: the destination itself is the next hop; give
		// it a /32 host route + incomplete adjacency and ARP for it
		if ai := dp.gleanHostRouteIdx(dst, adj.IfID); ai != 0 {
			if dp.Adj[ai].L2Len != 0 {
				return ai, ErrNone
			}
			dp.arpPendingOne(&dp.Adj[ai])
			return ai, ErrArpPending
		}
		return 0, ErrArpPending
	default: // AdjNexthop
		if adj.L2Len != 0 {
			return adjIdx, ErrNone // it has answered in this vector: later packets do not wait
		}
		dp.arpPendingOne(adj)
		return adjIdx, ErrArpPending
	}
}

// subnetBroadcast reports whether dst is the broadcast address of the
// connected subnet on ifID that covers it, or that subnet's network address
// (the all-zeros broadcast of old hosts, which Linux still answers to). The
// prefix length comes from the connected route: an interface entry keeps its
// addresses without one. A /31 has no broadcast address (RFC 3021).
func (dp *Dataplane) subnetBroadcast(dst uint32, ifID uint16) bool {
	ai, plen := dp.ifFib(ifID).LookupPlen(dst)
	if ai == 0 || fwdIsObj(ai) || plen == 0 || plen > 30 {
		return false
	}
	if a := &dp.Adj[ai]; a.Kind != AdjGlean || a.IfID != ifID {
		return false
	}
	host := uint32(1)<<(32-plen) - 1
	return dst&host == host || dst&host == 0
}

// arpPendingOne triggers resolution for one incomplete adjacency, at most
// once per arpRetryEvery (retries continue as long as packets keep
// arriving; no packets means nothing to resolve for).
func (dp *Dataplane) arpPendingOne(adj *Adjacency) {
	if adj.NextHopIP == 0 {
		return // statically built adjacency with no next-hop IP: nothing to ask
	}
	nowN := dp.now().UnixNano()
	if nowN-adj.lastArpReq < int64(arpRetryEvery) {
		return
	}
	adj.lastArpReq = nowN
	dp.sendArpRequest(adj.IfID, adj.NextHopIP)
}

// sendArpRequest builds a broadcast ARP request for (ifID, targetIP) in a
// fresh buffer and dispatches it to tx like any other egress frame.
func (dp *Dataplane) sendArpRequest(ifID uint16, targetIP uint32) {
	id, ok := dp.Pool.Alloc()
	if !ok {
		return // pool pressure: retry on a later packet
	}
	e := dp.ifs.entries[ifID]
	ourMAC := dp.ifMAC(ifID)
	ourIP := e.srcAddrFor(targetIP)
	if dp.hasVRRP {
		// The owner of a virtual address asks from it with the virtual MAC:
		// with its physical one, every host that hears the request would
		// learn that for the address (RFC 9568 8.1.2).
		ourMAC = dp.vrrpMAC4(ifID, ourIP, ourMAC)
	}

	l2 := NewAdjacency(broadcastMAC, ourMAC, e.vlan, e.port)
	setEtherType(&l2, etherTypeARP)
	buf := dp.Pool.Data(id)
	off := Headroom
	copy(buf[off:], l2.L2[:l2.L2Len])
	a := buf[off+int(l2.L2Len):]
	binary.BigEndian.PutUint16(a[0:2], 1) // ethernet
	binary.BigEndian.PutUint16(a[2:4], EtherTypeIPv4)
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:8], arpOpRequest)
	copy(a[8:14], ourMAC[:])
	binary.BigEndian.PutUint32(a[14:18], ourIP)
	zeroSlice(a[18:24]) // target hw unknown
	binary.BigEndian.PutUint32(a[24:28], targetIP)

	m := dp.Pool.Meta(id)
	m.Reset(uint16(off), uint16(int(l2.L2Len)+arpPktLen), 0)
	m.L3Off = uint16(l2.L2Len)
	dp.Arp.RequestsSent++
	if dp.isBVI(ifID) { // BVI request: flood into the domain (broadcast dst)
		m.OutputIf = ifID
		dp.injectTo(dp.bviLocalNode, id)
		return
	}
	m.OutputIf = e.port
	dp.injectToTx(id)
}

// SendGratuitousArp announces each of the interface's addresses to the
// broadcast domain, so peers learn us without waiting for traffic.
func (dp *Dataplane) SendGratuitousArp(ifID uint16) {
	for _, ip := range dp.ifs.entries[ifID].addrs {
		dp.AnnounceAddr4(ifID, ip)
	}
}

// AnnounceAddr4 sends one gratuitous ARP for an address of the interface's
// own: a host that had the address at another MAC (a virtual router's, or
// another router's) learns the new one now and not when its entry expires.
// An address a virtual router holds is not announced here: VRRP does, from
// the virtual MAC.
func (dp *Dataplane) AnnounceAddr4(ifID uint16, ip uint32) {
	e := dp.ifs.entries[ifID]
	if e.vrrp.group4(ip) != nil || !slices.Contains(e.addrs, ip) || !dp.hasLink(ifID) {
		return
	}
	port, ok := dp.announcePort(ifID)
	if !ok {
		return
	}
	ourMAC := dp.ifMAC(ifID)
	id, ok := dp.Pool.Alloc()
	if !ok {
		return
	}
	l2 := NewAdjacency(broadcastMAC, ourMAC, e.vlan, e.port)
	setEtherType(&l2, etherTypeARP)
	buf := dp.Pool.Data(id)
	off := Headroom
	copy(buf[off:], l2.L2[:l2.L2Len])
	a := buf[off+int(l2.L2Len):]
	binary.BigEndian.PutUint16(a[0:2], 1)
	binary.BigEndian.PutUint16(a[2:4], EtherTypeIPv4)
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:8], arpOpRequest) // GARP-as-request form
	copy(a[8:14], ourMAC[:])
	binary.BigEndian.PutUint32(a[14:18], ip)
	zeroSlice(a[18:24])
	binary.BigEndian.PutUint32(a[24:28], ip) // target == sender: gratuitous
	m := dp.Pool.Meta(id)
	m.Reset(uint16(off), uint16(int(l2.L2Len)+arpPktLen), 0)
	m.L3Off = uint16(l2.L2Len)
	if dp.isBVI(ifID) { // from a BVI: flood into its bridge domain
		m.OutputIf = ifID
		dp.injectTo(dp.bviLocalNode, id)
		return
	}
	m.OutputIf = port
	dp.injectToTx(id)
}

// announcePort is the port an announcement of the interface leaves on, and
// whether there is one. For a bond, or a VLAN on one, that is a member that
// sends now. A bond with no such member (every link down, below min-links,
// LACP not yet agreed) announces nothing: the frame would leave on a port
// that is not in the bundle, and the runner announces every address of a bond
// when it comes up.
func (dp *Dataplane) announcePort(ifID uint16) (uint16, bool) {
	e := &dp.ifs.entries[ifID]
	if e.bond != nil {
		if len(e.bond.buckets) == 0 {
			return 0, false
		}
		return e.bond.buckets[0], true
	}
	return e.port, true
}

// injectToTx dispatches one locally generated packet to the tx node. Safe
// to call from inside a node (the pending queue is drained FIFO).
func (dp *Dataplane) injectToTx(id BufferID) { dp.injectTo(dp.txNode, id) }

// now returns the dataplane clock (overridable in tests).
func (dp *Dataplane) now() time.Time {
	if dp.Clock != nil {
		return dp.Clock()
	}
	return time.Now()
}

// hasLink reports whether a logical interface has a link layer to announce
// an address on: a port of its own, or a bridge domain (a BVI). A GRE or
// VXLAN interface has neither.
func (dp *Dataplane) hasLink(ifID uint16) bool {
	return dp.isBVI(ifID) || int(dp.ifs.entries[ifID].port) < len(dp.ifs.portMACs)
}
