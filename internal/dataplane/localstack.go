package dataplane

// Host stack seam: the dataplane hands packets addressed to the router's own
// addresses to a userspace TCP/IP stack (package hoststack, gVisor netstack)
// instead of dropping them, and transmits packets that stack originates. The
// dataplane depends only on the tiny LocalStack interface, so the netstack and
// its large dependency tree stay out of this hot-path package.
//
//	wire -> ip4-local/ip6-local -> LocalStack.InjectInbound(ip)   (RX, any worker)
//	LocalStack -> InjectLocal(ip) -> ip4-lookup/ip6-lookup -> tx  (TX, worker 0)

import "encoding/binary"

// LocalStack terminates traffic for the router's own addresses in userspace.
type LocalStack interface {
	// InjectInbound consumes a bare IP packet (from L3) addressed to the router.
	// Must be safe to call from any worker goroutine (netstack's channel endpoint
	// is); it copies the bytes.
	InjectInbound(ip []byte)
}

// SetLocalStack attaches (nil detaches) the host stack. Called on the worker
// goroutine via the runner mailbox, so it races nothing on the hot path.
func (dp *Dataplane) SetLocalStack(s LocalStack) { dp.localStack = s }

// puntToHostStack hands a packet addressed to the router to the host stack and
// reports whether it did. The stack takes one contiguous IP packet with a
// valid checksum, and a GSO super-frame is neither: it is a buffer chain, and
// when the kernel built it by GRO its TCP checksum covers no real segment. An
// afpacket port on a NIC with GRO on (the default) delivers exactly that for
// any bulk TCP transfer to the router, a BGP full table for one. Handing over
// the chain's first buffer gave the stack a truncated packet it dropped, and
// the peer crawled through retransmission backoff. So a super-frame is split
// back into its segments, each with its own checksums, the way an egress
// without offload does it.
func (dp *Dataplane) puntToHostStack(id BufferID, m *PacketBuffer) bool {
	p := dp.Pool
	if m.GSOType == 0 {
		dp.localStack.InjectInbound(p.Bytes(id, m)[m.L3Off:])
		return true
	}
	mtu := p.segmentMTU()
	var segs [gsoMaxOutSegs]BufferID
	n, ok := dp.segmentChain(id, m, mtu, &segs)
	if !ok {
		return false // m.Error says why; the caller drops the chain
	}
	l3 := int(m.L3Off) // every segment repeats the head's L2 header, VLAN tag included
	for _, s := range segs[:n] {
		dp.localStack.InjectInbound(p.Bytes(s, p.Meta(s))[l3:])
	}
	p.FreeN(segs[:n]) // segments are single buffers; the stack copied them
	return true
}

// segmentMTU is the MTU for splitting a super-frame that goes to the router itself. It
// only bounds a segment by what a buffer holds; gso_size sets the split.
func (p *BufferPool) segmentMTU() uint16 { return uint16(p.Capacity() - Headroom - EthHeaderLen) }

// puntLocalToTap is puntToTap for a packet addressed to the router on a
// Linux-Control-Plane interface, with the same super-frame treatment as
// puntToHostStack: the kernel behind the TAP drops a truncated frame just as
// the userspace stack does, so a routing daemon peering through linux-cp on a
// GRO NIC would crawl the same way. It reports whether the frame was taken; a
// super-frame that will not split is reported taken too (m.Error set), so the
// caller drops it rather than handing the chain to a stack that cannot use it.
func (dp *Dataplane) puntLocalToTap(id BufferID, m *PacketBuffer) bool {
	p := dp.Pool
	if m.GSOType == 0 || dp.puntSink == nil {
		return dp.puntToTap(m.InputIf, p.Bytes(id, m))
	}
	mtu := p.segmentMTU()
	var segs [gsoMaxOutSegs]BufferID
	n, ok := dp.segmentChain(id, m, mtu, &segs)
	if !ok {
		return true
	}
	for _, s := range segs[:n] {
		dp.puntToTap(m.InputIf, p.Bytes(s, p.Meta(s)))
	}
	p.FreeN(segs[:n])
	return true
}

// InjectLocal transmits a bare IP packet the host stack originated. It is
// recirculated into ip4-lookup / ip6-lookup so the graph does the FIB lookup,
// neighbor resolution, L2 rewrite, and transmit — reusing the whole forwarding
// path. The lookup table is chosen by the interface that owns the packet's source
// address (so a reply routes in the same VRF it was received on);
// InjectLocalInTable is for a sender that knows another. Runs on the
// worker-0 goroutine, funneled from the stack's egress goroutine by the runner.
// The packet is marked local: the rewrite does not decrement its TTL / hop
// limit (a TTL of 1 or 0 is still refused), so it leaves as the originator set it.
//
// It reports whether the packet entered the graph, as InjectLocalFrom does.
func (dp *Dataplane) InjectLocal(ip []byte) bool {
	return dp.injectLocal(ip, localBySource, 0, 0)
}

// InjectLocalFrom is InjectLocal with the input interface chosen by the
// caller instead of by the packet's source address. A reply to a request that
// arrived on inputIf must route in THAT interface's table: when two VRFs
// carry the same gateway address (the ordinary multi-tenant CGNAT shape), the
// address alone names the first owner, and the reply would leave in the wrong
// tenant's FIB.
//
// It reports whether the packet entered the graph. False is a drop before
// lookup (no buffer, oversize, not IP), counted under Drops; a caller that
// counts what it sent must not count those.
func (dp *Dataplane) InjectLocalFrom(ip []byte, inputIf uint16) bool {
	return dp.injectLocal(ip, localFromIf, inputIf, 0)
}

// localEntry is how an injected packet's input interface and routing table
// are chosen.
type localEntry uint8

const (
	localBySource localEntry = iota // both from the interface that owns the source address
	localFromIf                     // the caller names the input interface; the table is that interface's
	localInTable                    // the caller names the table; the input interface is the source address's owner
)

// injectLocal copies ip into a buffer and sends it to its family's lookup
// node: the ordinary one, or for localInTable the local-table one, which
// looks the packet up in table (InjectLocalInTable, localtable.go). inputIf
// is read for localFromIf only, table for localInTable only.
func (dp *Dataplane) injectLocal(ip []byte, how localEntry, inputIf uint16, table FibID) bool {
	if len(ip) < 20 {
		dp.Drops[ErrBadVersion]++
		return false
	}
	if ip[0]>>4 == 6 && len(ip) < 40 {
		// Shorter than the IPv6 header: the source address below and the
		// destination the lookup node reads would lie past its end.
		dp.Drops[ErrBadLength]++
		return false
	}
	id, ok := dp.Pool.Alloc()
	if !ok {
		dp.Drops[ErrNoBuffer]++ // pool exhausted; visible, not silent
		return false
	}
	buf := dp.Pool.Data(id)
	off := Headroom
	if off+len(ip) > len(buf) {
		dp.Pool.Free(id) // oversize (jumbo/GSO from the stack): drop, no chaining yet
		dp.Drops[ErrBadLength]++
		return false
	}
	n := copy(buf[off:], ip)

	var to NodeID
	switch ip[0] >> 4 {
	case 4:
		if how != localFromIf {
			inputIf = dp.ifForAddr4(binary.BigEndian.Uint32(ip[12:16]))
		}
		to = dp.ip4LookupNode
		if how == localInTable {
			to = dp.ip4LocalLookupNode
		}
	case 6:
		if how != localFromIf {
			var src IP6
			copy(src[:], ip[8:24])
			inputIf = dp.ifForAddr6(src)
		}
		to = dp.ip6LookupNode
		if how == localInTable {
			to = dp.ip6LocalLookupNode
		}
	default:
		dp.Pool.Free(id)
		dp.Drops[ErrBadVersion]++
		return false
	}
	m := dp.Pool.Meta(id)
	m.Reset(uint16(off), uint16(n), inputIf)
	m.L3Off = 0 // bare IP sits at DataOff
	if how == localInTable {
		m.NextHop = uint32(table) // read, and cleared, by the local lookup node
	}
	dp.Pool.MarkLocal(id)
	dp.injectTo(to, id)
	return true
}

// InjectLocalBurst injects locally-originated IP packets (IPv4 or IPv6) as
// FULL frames, so the graph runs its normal wide vector instead of one frame
// per packet. Same entry and semantics as InjectLocal (ip4-lookup/ip6-lookup,
// the packet is marked local, so the rewrite keeps its TTL / hop limit as
// given); the bytes are copied, so the caller may reuse them.
//
// This is the TX twin of TunnelRxBatch, and exists for the same reason: a
// userspace tunnel's OUTER transport emits a datagram per encrypted packet, and
// paying a frame (or worse, a mailbox hop) per datagram is what capped that
// path at a few thousand packets per second.
func (dp *Dataplane) InjectLocalBurst(pkts [][]byte) {
	var f4, f6 *Frame
	for _, ip := range pkts {
		var v6 bool
		switch {
		case len(ip) >= 20 && ip[0]>>4 == 4:
			v6 = false
		case len(ip) >= 40 && ip[0]>>4 == 6:
			v6 = true
		default:
			// Not parseable as either family (bad version nibble, or too
			// short for its claimed family): counted under bad-version, the
			// family-neutral bucket. ErrNotIPv4 would misdirect a v6 debug.
			dp.Drops[ErrBadVersion]++
			continue
		}
		id, ok := dp.Pool.Alloc()
		if !ok {
			dp.Drops[ErrNoBuffer]++ // pool exhausted; visible, not silent
			continue
		}
		buf := dp.Pool.Data(id)
		off := Headroom
		if off+len(ip) > len(buf) {
			dp.Pool.Free(id)
			dp.Drops[ErrBadLength]++
			continue
		}
		n := copy(buf[off:], ip)
		m := dp.Pool.Meta(id)
		if v6 {
			var src IP6
			copy(src[:], ip[8:24])
			m.Reset(uint16(off), uint16(n), dp.ifForAddr6(src))
		} else {
			m.Reset(uint16(off), uint16(n), dp.ifForAddr4(binary.BigEndian.Uint32(ip[12:16])))
		}
		m.L3Off = 0
		dp.Pool.MarkLocal(id)
		f := &f4
		to := dp.ip4LookupNode
		if v6 {
			f = &f6
			to = dp.ip6LookupNode
		}
		if *f == nil {
			*f = dp.GetFrame()
		}
		fr := *f
		fr.Buffers[fr.N] = id
		fr.N++
		if fr.N == MaxFrame {
			dp.SendFrame(to, fr)
			*f = nil
		}
	}
	if f4 != nil {
		dp.SendFrame(dp.ip4LookupNode, f4)
	}
	if f6 != nil {
		dp.SendFrame(dp.ip6LookupNode, f6)
	}
}

// EgressStatus reports whether an egress resolution produced a wire header and,
// if it did not, why. The reason travels with the result instead of collapsing
// into one false because the difference decides what an operator does next:
// EgressPending clears itself when ARP answers, while EgressNoNetdev never
// will. A host-stack session stuck with no explanation is exactly how the
// AF_XDP egress bug stayed hidden.
//
// EgressNoRoute/EgressPending/EgressLocal are decided here, in the FIB.
// EgressNoTable and EgressNoNetdev are decided by the runner, which owns the
// VRF name table and the port -> kernel ifindex map; they share this type so
// callers have one vocabulary for "why can I not send this". EgressNotReady
// and EgressStopped are the runner's too: the first is a FIB nobody has
// programmed yet, and an answer taken from it would be a confident "no
// route"; the second is a dataplane whose workers have exited, which can
// neither resolve nor transmit.
type EgressStatus uint8

const (
	EgressOK       EgressStatus = iota // resolved: L2 header and port are valid
	EgressNoRoute                      // no route to the destination
	EgressPending                      // adjacency incomplete; ARP/ND just went out, retry
	EgressLocal                        // the destination is one of our own addresses
	EgressNoTable                      // no such routing table (VRF)
	EgressNoNetdev                     // the egress port has no kernel netdev to send on
	EgressNotReady                     // the FIB has not been programmed yet (startup)
	EgressStopped                      // the workers are gone (shutdown): nothing can be sent
)

// String names the status for counters, logs and tests.
func (s EgressStatus) String() string {
	switch s {
	case EgressOK:
		return "ok"
	case EgressNoRoute:
		return "no-route"
	case EgressPending:
		return "pending"
	case EgressLocal:
		return "local"
	case EgressNoTable:
		return "no-table"
	case EgressNoNetdev:
		return "no-netdev"
	case EgressNotReady:
		return "not-ready"
	case EgressStopped:
		return "stopped"
	}
	return "unknown"
}

// ResolveEgressL2 returns the Ethernet header (dst MAC | src MAC | ethertype) and
// egress port to reach dst in the given FIB, resolving ARP if needed. A status
// other than EgressOK says why no header could be built. Mirrors PingSend's
// resolution; runs on the worker goroutine. Used by the host stack's GSO egress,
// which sends super-frames straight to the wire and so must build the L2 header
// itself (bypassing the forwarding graph).
//
// graph reports a destination that header and port do not describe: one the
// forwarding graph alone can reach (adjViaGraph). The caller injects the bare
// packet instead; l2 is nil and port is 0.
func (dp *Dataplane) ResolveEgressL2(fibIdx uint16, dst uint32) (l2 []byte, port uint16, graph bool, st EgressStatus) {
	adj, _, st := dp.egressAdj4(fibIdx, dst)
	if st != EgressOK {
		return nil, 0, false, st
	}
	if adjViaGraph(adj) {
		return nil, 0, true, EgressOK
	}
	return append([]byte(nil), adj.L2[:adj.L2Len]...), adj.Port, false, EgressOK
}

// adjViaGraph reports an adjacency whose rewrite is not a frame for its Port:
// the egress is a BVI (the frame is bridged into the domain, where the MAC
// table picks the member and the member adds its VLAN tag), a loopback pair,
// or a tunnel (the rewrite is an encapsulation header and the outer packet is
// looked up again). Port is not the way out of any of these: a BVI has no
// port and reads 0, so a sender that wrote the rewrite to that port's netdev
// put the gateway's frames, untagged, on whichever port came first.
func adjViaGraph(adj *Adjacency) bool {
	return adj.Midchain || adj.rwArc != RewriteNextTx
}

// egressAdj4 is the resolution behind ResolveEgressL2 and
// ResolveLocalEgress4: the resolved adjacency for dst in the given FIB, the
// length of the route that matched, and why there is none. On EgressPending
// the adjacency is the unresolved one (its port and interface are known,
// its L2 is not); on every other failure it is nil. Runs on the worker
// goroutine; the adjacency pointer is valid until the next mailbox
// operation.
func (dp *Dataplane) egressAdj4(fibIdx uint16, dst uint32) (adj *Adjacency, plen uint8, st EgressStatus) {
	if int(fibIdx) >= len(dp.v4Fibs) {
		return nil, 0, EgressNoTable
	}
	adjIdx, plen := dp.v4Fibs[fibIdx].LookupPlen(dst)
	// A next-table leak is followed as the lookup nodes follow it. It used
	// to read as no route: a neighbor whose table reaches it through a leak
	// could not be resolved at all.
	for d := 0; fwdKind(adjIdx) == fwdNextTable && d < nextTableMaxDepth; d++ {
		adjIdx, plen = dp.v4Fibs[fwdNextTableTarget(adjIdx)].LookupPlen(dst)
	}
	if adjIdx == 0 {
		return nil, 0, EgressNoRoute
	}
	adjIdx = dp.adjRepresentative(adjIdx)
	if adjIdx == 0 {
		return nil, 0, EgressNoRoute
	}
	return dp.egressOfAdj4(adjIdx, dst, plen)
}

// egressOfAdj4 is egressAdj4 once the route's adjacency is chosen.
func (dp *Dataplane) egressOfAdj4(adjIdx, dst uint32, plen uint8) (adj *Adjacency, _ uint8, st EgressStatus) {
	adj = &dp.Adj[adjIdx]
	switch adj.Kind {
	case AdjLocal:
		return nil, plen, EgressLocal
	case AdjGlean:
		ai := dp.gleanHostRouteIdx(dst, adj.IfID)
		if ai == 0 {
			return nil, plen, EgressNoRoute
		}
		adj = &dp.Adj[ai]
		if adj.L2Len == 0 {
			dp.arpPendingOne(adj)
			return adj, plen, EgressPending
		}
	default:
		if adj.L2Len == 0 {
			dp.arpPendingOne(adj)
			return adj, plen, EgressPending
		}
	}
	return adj, plen, EgressOK
}

// LocalEgress describes how a router-originated packet would leave: the
// port and logical interface it goes out of, the source address that
// interface would stamp on it, and how specific the route was. Plen is 0
// when only the default route covers the destination, which is what a
// control-plane sender with a kernel path of its own needs to know: a
// default route claims every address, including ones the kernel reaches
// better.
type LocalEgress struct {
	Port uint16
	IfID uint16
	Plen uint8
	Src4 uint32
	Src6 IP6
}

// ResolveLocalEgress4 resolves the egress of a router-originated IPv4 packet
// to dst through fibIdx, resolving ARP if needed. Runs on the worker
// goroutine. Same resolution as ResolveEgressL2; this one reports the
// interface and its source address instead of the wire header, for a
// caller that will inject the packet rather than write it to a socket.
func (dp *Dataplane) ResolveLocalEgress4(fibIdx uint16, dst uint32) (LocalEgress, EgressStatus) {
	adj, plen, st := dp.egressAdj4(fibIdx, dst)
	if st != EgressOK && st != EgressPending {
		return LocalEgress{Plen: plen}, st
	}
	// Pending still names the port and interface: a sender deciding between
	// this path and a kernel socket needs them before ARP/ND has answered.
	e := LocalEgress{Port: adj.Port, IfID: adj.IfID, Plen: plen}
	if int(adj.IfID) < len(dp.ifs.entries) {
		e.Src4 = dp.ifs.entries[adj.IfID].srcAddrFor(dst)
	}
	return e, st
}

// ResolveLocalEgress6 is the IPv6 twin of ResolveLocalEgress4.
func (dp *Dataplane) ResolveLocalEgress6(fibIdx uint16, dst *IP6) (LocalEgress, EgressStatus) {
	adj, plen, st := dp.egressAdj6(fibIdx, dst)
	if st != EgressOK && st != EgressPending {
		return LocalEgress{Plen: plen}, st
	}
	// Pending still names the port and interface: a sender deciding between
	// this path and a kernel socket needs them before ARP/ND has answered.
	e := LocalEgress{Port: adj.Port, IfID: adj.IfID, Plen: plen}
	if int(adj.IfID) < len(dp.ifs.entries) {
		e.Src6 = dp.ifs.entries[adj.IfID].srcAddr6For(*dst)
	}
	return e, st
}

// OwnerOfAddr4 reports the logical interface configured with ip, if any.
func (dp *Dataplane) OwnerOfAddr4(ip uint32) (uint16, bool) {
	for i := range dp.ifs.entries {
		if dp.ifs.entries[i].hasAddr(ip) {
			return uint16(i), true
		}
	}
	return 0, false
}

// OwnerOfAddr6 is the IPv6 twin of OwnerOfAddr4.
func (dp *Dataplane) OwnerOfAddr6(ip IP6) (uint16, bool) {
	for i := range dp.ifs.entries {
		if dp.ifs.entries[i].hasAddr6(ip) {
			return uint16(i), true
		}
	}
	return 0, false
}

// V4FibOfIf and V6FibOfIf are the tables a logical interface routes in.
func (dp *Dataplane) V4FibOfIf(ifID uint16) uint16 {
	if int(ifID) < len(dp.ifV4Fib) {
		return dp.ifV4Fib[ifID]
	}
	return 0
}

func (dp *Dataplane) V6FibOfIf(ifID uint16) uint16 {
	return dp.ifV6FibIdx(ifID)
}

// ResolveEgressL2v6 is the IPv6 counterpart of ResolveEgressL2: it resolves the
// Ethernet header + egress port to reach an IPv6 dst in the given v6 FIB,
// triggering ND if unresolved. Used by the host stack's egress for IPv6 BGP
// sessions. graph is as for ResolveEgressL2.
func (dp *Dataplane) ResolveEgressL2v6(fibIdx uint16, dst *IP6) (l2 []byte, port uint16, graph bool, st EgressStatus) {
	adj, _, st := dp.egressAdj6(fibIdx, dst)
	if st != EgressOK {
		return nil, 0, false, st
	}
	if adjViaGraph(adj) {
		return nil, 0, true, EgressOK
	}
	return append([]byte(nil), adj.L2[:adj.L2Len]...), adj.Port, false, EgressOK
}

// egressAdj6 is the IPv6 twin of egressAdj4.
func (dp *Dataplane) egressAdj6(fibIdx uint16, dst *IP6) (adj *Adjacency, plen uint8, st EgressStatus) {
	if int(fibIdx) >= len(dp.v6Fibs) {
		return nil, 0, EgressNoTable
	}
	// The host stack knows no interface, only a table, and this resolver
	// bypasses ip6-lookup: a link-local or multicast destination would be
	// carried away by whatever route covers it (a SYN from a spoofed fe80::
	// source had its SYN-ACK emitted on the default route's port). The
	// native stack does not peer over link-local, so there is nothing to
	// resolve.
	if dst[0] == 0xff || isLinkLocal6(dst[:2]) {
		return nil, 0, EgressNoRoute
	}
	adjIdx, plen := dp.v6Fibs[fibIdx].LookupPlen(dst)
	if adjIdx == 0 {
		return nil, 0, EgressNoRoute
	}
	adjIdx = dp.adjRepresentative(adjIdx)
	if adjIdx == 0 {
		return nil, 0, EgressNoRoute
	}
	adj = &dp.Adj[adjIdx]
	switch adj.Kind {
	case AdjLocal:
		return nil, plen, EgressLocal
	case AdjGlean:
		ai := dp.glean6HostRouteIdx(*dst, adj.IfID)
		if ai == 0 {
			return nil, plen, EgressNoRoute
		}
		adj = &dp.Adj[ai]
		if adj.L2Len == 0 {
			dp.ndPendingOne(adj)
			return adj, plen, EgressPending
		}
	default:
		if adj.L2Len == 0 {
			dp.ndPendingOne(adj)
			return adj, plen, EgressPending
		}
	}
	return adj, plen, EgressOK
}

// ifForAddr4/ifForAddr6 return the ifID that owns an address (for VRF selection
// of a locally originated packet), or 0 (main) if none matches.
func (dp *Dataplane) ifForAddr4(ip uint32) uint16 {
	id, _ := dp.OwnerOfAddr4(ip)
	return id
}

func (dp *Dataplane) ifForAddr6(ip IP6) uint16 {
	id, _ := dp.OwnerOfAddr6(ip)
	return id
}
