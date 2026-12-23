package dataplane

import "encoding/binary"

// When is a connection established?
//
// A connection is established after a packet in either direction has passed
// the forwarding filters. Until then each packet must qualify as a new
// connection, or as invalid TCP when appropriate, even if the router has
// already observed the conversation. A refused packet does not revoke an
// earlier admission.
//
// A TCP connection recovered from mid-stream may continue in both directions; an
// opening SYN must still qualify as new unless an opening SYN has already passed
// the forwarding filters for that conversation. A filter that permits invalid
// packets, to let connections go on after the table was lost, would otherwise be
// opened by one bare ACK for the SYN that follows it.
//
// The flow record and the admission are two things. The record appears when
// the interface a packet arrives on tracks it (`system flows`, a forwarding
// policy, a stateful input filter), before anything on the way out has looked
// at the packet, and it stays when the output refuses the packet: the
// accounting, the application and the forwarding decision live in it. The
// admission is flowStAdmitted on that record, one bit for both directions, and
// flowStSynAdmitted if the packet was an opening SYN (flowAdmission). It is
// set where the last filter that can refuse the packet has let it through:
//
//   - The output has a stateful filter: at that filter's permit (flowCommitG).
//   - No interface of the router has an output filter: at the input's permit,
//     after the forwarding policy had its say (flowCommitG, aclEval), or, if
//     the input had to foresee what nat44 would make of the packet, once nat44
//     has made that of it (natCheckArrival). A packet dropped later, for want
//     of a route for example, has admitted its conversation all the same.
//   - Output filters exist, but the interface this packet leaves by has none,
//     or a stateless one: where the packet leaves (flowPassed, this file).
//
// An output filter's permit admits the conversation also while the application is
// still being identified and the permit is provisional.
//
// These are the places where a packet leaves:
//
//	an interface, IPv4 and IPv6     AclOutputFn, AclOutput6Fn (acl.go)
//	a bridge domain's gateway       aclEgressAllow, for bvi-output (acl.go)
//	a GRE or IP-in-IP tunnel        the midchain arcs of ip4-rewrite and
//	                                ip6-rewrite (nodes.go, packet6.go)
//	a loopback pair                 loopback-output (loopback.go)
//	an MPLS label stack             mpls-imposition (mpls.go)
//	the router itself               ip4-local, ip6-local (icmp.go)
//
// When you add an output, ask flowAsks there and call flowPassed after the last
// filter that can refuse the packet, with the header offset and input interface
// it had before anything rewrote or encapsulated it. An output that does not is
// not an error anybody sees: what it sends is delivered, and the answer is
// refused as a new connection by the first filter that asks. One that hands the
// packet to a node of this list needs nothing. One that puts a header of its own
// before the packet and has the result looked up again calls unsteerOuter as
// well: the outer packet did not arrive where the inner one did. Test it with
// IPv6 inside too: with IPv4 the outer packet can carry the key to acl-output and
// hide a missing call. A segment cut from a super-frame takes the mark along
// (inheritWaits); a flooded copy or an ICMP error must not.
//
// A packet that is admitted where it leaves, because the interface it leaves by
// has no stateful output filter and another interface has an output filter,
// takes the flow key it arrived under along to the exit, by value and beside the
// buffer (BufferPool.arriveKey), and the record is looked up again there under
// the lock of the index. The key and not a reference to the record: that could
// be reclaimed on the way, and its slot given to another conversation. And the
// key it arrived under, not one worked out from the packet that leaves: behind
// address translation different conversations can leave as the same packet (one
// client that dials a server both by its published and by its own address, from
// one port), and only the one that passed is to be admitted. A record that was
// deleted and created again for the same tuple in between is admitted, and
// rightly: a packet of that tuple did pass the filters. One that is deleted and
// not there at the exit cannot be: that packet has passed and leaves no
// admission behind, and the next packet has to qualify as a new connection (see
// also createInit).
//
// A stateful output filter evaluates what it sees, which behind translation can
// be another record than the input's. Both are admitted: the packet has passed
// as the one and as the other.
//
// A record belongs to a routing table, and so does its admission: to the table
// of the interface the packet arrived on. A next-table route that leads a packet
// into another table does not take the conversation there. The answer arrives in
// that other table and is new to it, and a filter has to permit it as new. The
// alternative, to admit it in every table it passes, would admit a stranger: two
// tables can use the same addresses, and nothing in an answer says which of the
// two it is for. (Address translation does say, and there the conversation is
// found in its own table: natInsideViewFor.)

// flowOpens reports whether a packet is one that opens a TCP connection: a SYN
// without an ACK.
func flowOpens(pf *pktFields) bool {
	return pf.hasTCP && pf.tcpFlags&(tcpFlagSYN|tcpFlagACK) == tcpFlagSYN
}

// flowAdmission is what a packet that has passed admits its conversation as.
func flowAdmission(pf *pktFields) uint32 {
	if flowOpens(pf) {
		return flowStAdmitted | flowStSynAdmitted
	}
	return flowStAdmitted
}

// admit marks the record of k, if there is one, with bits, what flowAdmission
// said of the packet. It creates nothing and refreshes nothing. A miss is asked
// again from the other end: a record another worker is just making is in the
// index under one of its two keys before the other. A record that is being torn
// down counts as a miss: its successor can be there under the other key.
func (ft *flowTableG[A]) admit(k sessKeyG[A], bits uint32) {
	if !ft.admitOne(k, bits) {
		ft.admitOne(k.reversed(), bits)
	}
}

func (ft *flowTableG[A]) admitOne(k sessKeyG[A], bits uint32) bool {
	idx, _, sh, ok := ft.lookup(k)
	if !ok {
		return false
	}
	f := ft.at(idx)
	st := f.state.Load()
	if ok = st&flowStDying == 0; ok && st&bits != bits {
		f.state.Or(bits)
	}
	ft.release(sh)
	return ok
}

// flowUnadmitted is the state of a packet whose conversation is not
// established, whether the table has a record of it or not.
func flowUnadmitted(pf *pktFields) uint8 {
	if pf.hasTCP && pf.tcpFlags&tcpFlagSYN == 0 {
		// TCP that is not a SYN and belongs to no connection: the only
		// meaningful definition of invalid this table can offer.
		return flowMatchInvalid
	}
	return flowMatchNew
}

// flowOutFilter records whether any interface has an output filter. When the
// last one goes, the input's permit is the last word again. That holds for the
// packets that got theirs before and are still here, waiting for a neighbor, as
// well: their conversations are admitted now, with the change, and not when the
// neighbor answers.
func (dp *Dataplane) flowOutFilter(out bool) {
	p := dp.Pool
	if out {
		p.keepArrivals()
	} else if p.waitsLive != 0 {
		for i := range p.waits {
			if id := BufferID(i); p.waits[id] != waitsNone {
				m := p.Meta(id)
				dp.flowPassed(id, p.Bytes(id, m), int(m.L3Off), m.InputIf)
			}
		}
	}
	dp.hasOutFilter = out
}

// flowArrived notes, for a packet the input has permitted, whether its
// conversation waits for an admission, and which one it is. For a packet that
// does not wait it only sees to it that nothing older is left in its place.
func (dp *Dataplane) flowArrived(m *PacketBuffer, waits bool, k sessKey, pf *pktFields) {
	p := dp.Pool
	if waits {
		id := p.idOf(m)
		p.setWaits(id, waitsV4|waitsOpens(pf))
		p.arriveKey[id] = k
	} else if p.waitsLive != 0 {
		p.unwait(p.idOf(m))
	}
}

// waitsOpens is the part of a waiting packet's mark that says it opens a TCP
// connection, so that the exit need not look for the flags again.
func waitsOpens(pf *pktFields) uint8 {
	if flowOpens(pf) {
		return waitsOpening
	}
	return waitsNone
}

// flowArrived6 is the IPv6 twin. Nothing translates IPv6, so the packet itself
// still carries its key at the exit and only the mark is kept.
func (dp *Dataplane) flowArrived6(m *PacketBuffer, waits bool, pf *pktFields) {
	p := dp.Pool
	if waits {
		p.setWaits(p.idOf(m), waitsV6|waitsOpens(pf))
	} else if p.waitsLive != 0 {
		p.unwait(p.idOf(m))
	}
}

// flowEvaluated says that a stateful output filter has permitted the packet and
// admitted the record of k. If that is the conversation it arrived under there
// is nothing left to do at the exit.
func (dp *Dataplane) flowEvaluated(m *PacketBuffer, k sessKey) {
	p := dp.Pool
	if id := p.idOf(m); p.waits[id]&^waitsOpening == waitsV4 && p.arriveKey[id] == k {
		p.unwait(id)
	}
}

// flowAsks reports whether the packet in id, which has passed every filter on
// its way, has a conversation left to admit: flowPassed is to be called for it.
// It costs a compare while no packet waits, and the load of a byte otherwise.
func (dp *Dataplane) flowAsks(id BufferID) bool { return dp.Pool.waiting(id) }

// flowPassed admits the conversation the packet in id arrived under, now that
// it has passed every filter on its way. It does so once: whatever becomes of
// the buffer next, the outer packet of a tunnel or a fresh arrival behind a
// loopback pair, starts without a mark. l3 is the offset of the IP header in
// data and inIf the interface in whose table the packet is looked up, before an
// encapsulation changed it; only IPv6 reads them.
func (dp *Dataplane) flowPassed(id BufferID, data []byte, l3 int, inIf uint16) {
	p := dp.Pool
	kind := p.waits[id]
	p.unwait(id)
	bits := flowStAdmitted
	if kind&waitsOpening != 0 {
		bits |= flowStSynAdmitted
	}
	switch kind &^= waitsOpening; {
	case kind == waitsV4 && dp.flows != nil:
		dp.flows.admit(p.arriveKey[id], bits)
	case kind == waitsV6 && dp.flows6 != nil:
		dp.flowPassed6(data, l3, inIf, bits)
	}
}

// flowPassed6 reads the key of a leaving IPv6 packet, the one it came with.
func (dp *Dataplane) flowPassed6(data []byte, l3 int, inIf uint16, bits uint32) {
	if len(data) < l3+IPv6HeaderLen {
		return
	}
	proto, l4off, firstFrag, l4ok, fragmented, malformed := ipv6L4(data, l3)
	if malformed || !l4ok || !firstFrag {
		return
	}
	pf := pktFields{isFrag: fragmented}
	switch {
	case (proto == protoTCP || proto == protoUDP) && l4off+4 <= len(data):
		pf.hasL4 = true
		pf.sport, pf.dport = binary.BigEndian.Uint16(data[l4off:]), binary.BigEndian.Uint16(data[l4off+2:])
	case proto == protoICMPv6 && l4off+2 <= len(data):
		pf.hasICMP, pf.icmpType = true, data[l4off]
	}
	if k, ok := flowKeyFor6(data, l3, l4off, proto, uint32(dp.ifFib6(inIf).ID), &pf); ok {
		dp.flows6.admit(k, bits)
	}
}
