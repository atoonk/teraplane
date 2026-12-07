package dataplane

// A NAT'd conversation has two tuples: the INSIDE one, which the subscriber
// uses, and the OUTSIDE one, which the internet sees. The flow table keys a
// conversation by its inside tuple, because that is the view the inside
// interface has when the flow is created — `state new` on the subscriber
// interface runs before nat44 and stores what the subscriber sent.
//
// A packet arriving on a `nat outside` interface carries the outside tuple, so
// looking it up as it stands finds nothing: the return half of every NAT'd
// conversation reads as `new`, and an ordinary two-sided stateful policy
// (`state new` outbound, `state established` inbound) black-holes every
// subscriber. This file resolves such a packet to the tuple it will have once
// nat44 has reverse-translated it, for the flow KEY only.
//
// The same question comes up once more on the way out. An egress filter on the
// `nat outside` interface runs AFTER nat44, so the outbound half of the
// conversation reaches it carrying the outside tuple as well, this time in its
// source. natSourceViewFor resolves that one back to what the subscriber sent.
// Without it the egress filter created a second flow record for every
// conversation, keyed on the pool address, and read each outbound packet of a
// live conversation as `new`.
//
// What is deliberately NOT translated is the packet or the match fields: the
// ACL still runs before nat44 and still matches `source`/`destination` against
// what is on the wire, so a term naming a public address on the public
// interface keeps meaning exactly that. Only the answer to "which conversation
// is this?" changes, and only where NAT made the question ambiguous.

// natInsideView is the inside address and port that stand behind the outside
// ones a packet carries: the destination it will have after reverse
// translation (a packet arriving on the outside interface), or, with onSrc, the
// source it had before translation (a packet leaving by it). The zero value
// means "no translation applies": the caller keys the flow on the wire tuple,
// which is the right answer for traffic that belongs to no NAT session (an
// unsolicited inbound packet has no conversation to join, and policy should
// see it as new).
type natInsideView struct {
	addr    uint32
	port    uint16
	hasPort bool
	valid   bool
	onSrc   bool // addr/port replace the packet's source, not its destination
	// scope is the inside interface's FIB, set only when the session was
	// created in a different table from the one this packet arrived in. NAT
	// already steers the return that way (natReturnCg's se.retIf, the
	// overlapping-VPC case); the flow key has to follow, or the conversation is
	// keyed in one table and looked up in another and the lookup misses exactly
	// as it did before this file existed.
	scope    uint32
	hasScope bool
}

// natOutsideIngress reports whether packets arriving on ifID are subject to
// reverse translation, i.e. whether their wire tuple is the outside view of a
// conversation the flow table knows by its inside tuple.
func (dp *Dataplane) natOutsideIngress(ifID uint16) bool {
	return dp.nat != nil && int(ifID) < len(dp.natRole) && dp.natRole[ifID] == natOutside
}

// natInsideViewFor answers what dst/dport nat44 will restore on this packet.
//
// Cost: on a `nat outside` interface with a flow-needing ACL chain, every
// packet pays up to two map probes and, for PAT, one CGNAT shard lookup BEFORE
// the flow lookup takes its own shard lock. Return traffic therefore does the
// session lookup twice, once here and once in nat44 a node later. That is the
// price of the ACL running before NAT, and it buys a state answer that is right
// rather than one that is cheap.
//
// It deliberately does NOT mirror two things natReturnCg does, and both are
// product behaviour rather than detail:
//
//   - Endpoint-independent filtering. natReturnCg may ADMIT a new remote to a
//     live mapping (RFC 4787 REQ-8, the STUN premise); this only ever finds
//     sessions that already exist. So an EIF-admitted packet reads as `new`,
//     and an established-only filter on the public interface denies traffic NAT
//     would have delivered. The firewall being stricter than the NAT is the
//     safe direction, but it does mean peer-to-peer through such a filter needs
//     a term of its own.
//   - ICMP errors. natICMPErrorIn resolves an error from the packet quoted
//     inside it (RFC 5508); the flow layer does not track non-echo ICMP at all,
//     so an error reads as `new` here. See the ICMP note in the ACL docs.
//
// Read-only: it asks the same tables natTranslate would, in the same order,
// deriving the tuple the same way, and touches neither the packet nor any
// session state.
//
// It takes the packet rather than a pre-parsed tuple so that the parsing
// conventions live in ONE place with the translation path. The ICMP one is
// the trap: a query Identifier rides the source slot outbound and the
// DESTINATION slot on the return, so a caller that helpfully passed
// "sport, dport" from the L4 header would look up every ping under (0, 0) and
// find nothing — which is exactly how the first cut of this fix left ICMP
// broken while TCP worked.
func (dp *Dataplane) natInsideViewFor(data []byte, l3, ihl int, proto uint8) natInsideView {
	t := dp.nat
	if t == nil {
		return natInsideView{}
	}
	tup, ok := natParseTuple(data, l3, ihl, proto, natOutside)
	if !ok {
		return natInsideView{}
	}
	src, dst, sport, dport, hasL4 := tup.src, tup.dst, tup.sport, tup.dport, tup.hasL4

	// Static port forward, then 1:1 — the stateless maps, exactly as
	// natTranslate tries them.
	if hasL4 {
		if tg, ok := t.outPF[natL4Key{dst, dport, proto}]; ok {
			return natInsideView{addr: tg.addr, port: tg.port, hasPort: tg.hasPort, valid: true}
		}
	}
	if tg, ok := t.outAddr[dst]; ok {
		// A 1:1 rule rewrites the address and leaves the port alone.
		return natInsideView{addr: tg.addr, port: dport, hasPort: hasL4, valid: true}
	}
	if t.cg == nil {
		return natInsideView{}
	}
	// PAT/CGNAT: the session store holds the mapping under the same reverse key
	// the return path uses.
	se, _, rev, sh, ok := t.cg.find(cgMakeKey(proto, src, dst, sport, dport, 0))
	if !ok || !rev {
		release(sh)
		return natInsideView{}
	}
	v := natInsideView{addr: se.inAddr, port: se.inPort,
		hasPort: se.state.Load()&cgStateHasPort != 0, valid: true}
	retIf := se.retIf
	release(sh)
	// Read the FIB outside the shard lock: it is worker-local state, and the
	// ifID is all that had to come from the session.
	if fib := dp.v4FibForIf(retIf); fib != nil {
		v.scope, v.hasScope = uint32(fib.ID), true
	}
	return v
}

// natEgressDir is the direction an egress filter on outIf evaluates a packet
// in. A packet that came in on a `nat inside` interface and leaves by a `nat
// outside` one has been through nat44's source translation, and its flow key
// has to be resolved back (natSourceViewFor). Everything else is plain egress,
// including a packet that reaches the outside interface from anywhere but an
// inside one: it was not translated, whatever its source address says.
func (dp *Dataplane) natEgressDir(outIf, inIf uint16) aclDirection {
	if dp.nat != nil && int(outIf) < len(dp.natRole) && int(inIf) < len(dp.natRole) &&
		dp.natRole[outIf] == natOutside && dp.natRole[inIf] == natInside {
		return aclEgressTranslated
	}
	return aclEgress
}

// natSourceViewFor answers what source address and port this packet had before
// nat44 translated it, for a packet about to leave by a `nat outside`
// interface. It is natInsideViewFor seen from the other end: the same tables,
// asked with the packet's SOURCE where the return path asks with its
// destination, and the session found under the same reverse key the return
// packet will use.
//
// Like its twin it only ever finds what exists. A packet nat44 passed
// untranslated (no rule matched, or a port forward's server talking to someone
// who did not come in through the forward) hits none of the three and keeps its
// wire tuple.
//
// What it cannot tell apart: an inside host that sends a packet already
// carrying a pool address and a live external port as its source. nat44 has no
// rule for that source and forwards it as it is, and on the wire it is the
// translated packet of the subscriber who holds the mapping, so it resolves to
// that subscriber's conversation. Nothing here admits it (the inside ingress
// filter and the route did), and the answer to it is source validation on the
// inside interface, not this lookup.
//
// The scope is not touched. An outbound packet is still attributed to the
// interface it arrived on, which is the inside one and the table the flow was
// created in, also when its route crosses into another table on the way out.
func (dp *Dataplane) natSourceViewFor(data []byte, l3, ihl int, proto uint8) natInsideView {
	t := dp.nat
	if t == nil {
		return natInsideView{}
	}
	// The inside role: an echo's Identifier is read into the source slot, where
	// PAT put the external one.
	tup, ok := natParseTuple(data, l3, ihl, proto, natInside)
	if !ok {
		return natInsideView{}
	}
	src, dst, sport, dport, hasL4 := tup.src, tup.dst, tup.sport, tup.dport, tup.hasL4

	if hasL4 {
		if tg, ok := t.outPF[natL4Key{src, sport, proto}]; ok {
			return natInsideView{addr: tg.addr, port: tg.port, hasPort: tg.hasPort, valid: true, onSrc: true}
		}
	}
	if tg, ok := t.outAddr[src]; ok {
		return natInsideView{addr: tg.addr, port: sport, hasPort: hasL4, valid: true, onSrc: true}
	}
	if t.cg == nil {
		return natInsideView{}
	}
	se, _, rev, sh, ok := t.cg.find(cgMakeKey(proto, dst, src, dport, sport, 0))
	if !ok || !rev {
		release(sh)
		return natInsideView{}
	}
	v := natInsideView{addr: se.inAddr, port: se.inPort,
		hasPort: se.state.Load()&cgStateHasPort != 0, valid: true, onSrc: true}
	release(sh)
	return v
}
