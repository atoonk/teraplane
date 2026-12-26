package dataplane

// The `endpoint-policy` feature node (docs/DESIGN-K8S-NETPOL.md sections
// 3-4): stateful per-endpoint allow-list policy — a GENERIC dataplane
// feature. An "endpoint" is any workload wired onto a dataplane port with an
// address (the Kubernetes controller's pods today; any other orchestrator's
// workloads tomorrow — nothing in this node knows which). It runs LAST in
// the pre-lookup chain (acl-input -> nat44 -> lb4 -> endpoint-policy), so
// every packet it sees carries real post-DNAT addresses — policy is defined
// on endpoint IPs, never on service VIPs.
//
// One node evaluates both directions by endpoint identity, which distributes
// enforcement across nodes (the source node enforces egress, the destination
// node ingress):
//   - egress:  the packet arrived on a local endpoint's port (InputIf) ->
//     apply that endpoint's egress program against the (post-DNAT) dst;
//   - ingress: the packet is addressed to a local endpoint (byAddr) -> apply
//     that endpoint's ingress program against the source.
//
// Order per packet: established consult first (a hit is an immediate permit —
// the policy model is connection-oriented, and this is what lets reply
// traffic pass with no rule matching it), then the programs. A permit
// creates a session under both keys, so the reply — possibly on another
// worker — hits established. Infrastructure allowances (a node's health
// probes, for instance) are NOT special-cased here: the control plane
// compiles them as ordinary leading allow rules.
//
// An endpoint with NO policy for a direction has a nil program =
// default-allow, and costs one slice index + (when anything is policied) one
// map probe. A dataplane with no policy at all short-circuits on
// dp.pol == nil. Unpolicied traffic never creates sessions.
//
// IPv4 today; programs reference shared prefix sets (prefix_set.go) or
// inline prefixes. Non-first fragments carry no L4 header, so they match
// only any-port rules (fail-closed for port-scoped rules, consistent with
// the ACL's RFC 1858 posture) and build zero-port conntrack keys.

import (
	"encoding/binary"
)

// PolRuleSpec is one allow rule as the runner pushes it (the compiler's
// output, P3). Proto 0 = any protocol; PortLo=PortHi=0 = any port. Ports are
// the packet's DESTINATION port (NetworkPolicy port semantics: the pod's own
// port for ingress, the peer's port for egress).
//
// The peer is EITHER a shared prefix set (SetID != 0; prefix_set.go — the
// churn-friendly form, membership updates never touch the program) OR an
// inline prefix (SetID == 0; singleton peers, the dev seam). Set IDs are
// allocated by the control plane; 0 is reserved for "inline".
type PolRuleSpec struct {
	SetID     uint32 // shared prefix set reference; 0 = use the inline prefix
	Net, Mask uint32 // inline peer prefix (host byte order, like aclRule)
	Proto     uint16 // protocol number; polAnyProto = any
	PortLo    uint16
	PortHi    uint16 // 0,0 = any port
}

// polAnyProto matches any protocol (same sentinel idea as aclAnyProto).
const polAnyProto uint16 = 0x100

// polRule is a compiled allow entry. Peer match is the set pointer when
// non-nil (resolved once at compile; membership changes flow through the
// shared object), else the inline prefix.
type polRule struct {
	set       *prefixSet
	net, mask uint32
	proto     uint16
	pLo, pHi  uint16
	anyPort   bool
}

// polProgram is one direction's allow-list for one pod: ANY matching rule
// permits (NetworkPolicy rules are additive), no match denies. A non-nil
// program with zero rules is "selected but nothing allowed" = deny all.
type polProgram struct {
	rules []polRule
	hits  []uint64 // per-rule, per-worker (single writer)
}

// match reports whether the program permits a packet to/from peer addr with
// the given proto and destination port. hasL4=false (non-first fragment, or
// a protocol without ports) matches only any-port rules.
func (pg *polProgram) match(peer uint32, proto uint8, dport uint16, hasL4 bool) bool {
	for i := range pg.rules {
		r := &pg.rules[i]
		if r.set != nil {
			if !r.set.contains(peer) {
				continue
			}
		} else if peer&r.mask != r.net {
			continue
		}
		if r.proto != polAnyProto && r.proto != uint16(proto) {
			continue
		}
		if !r.anyPort && !(hasL4 && dport >= r.pLo && dport <= r.pHi) {
			continue
		}
		pg.hits[i]++
		return true
	}
	return false
}

// endpointPrograms is one local endpoint's compiled policy state.
type endpointPrograms struct {
	ingress *polProgram // nil = no ingress policy = allow
	egress  *polProgram // nil = no egress policy = allow
	addr    uint32
	ifID    uint16
}

// polState is a worker's policy view: programs indexed both ways, plus the
// SHARED conntrack (one instance across all workers, like the NAT store).
type polState struct {
	byIfID []*endpointPrograms          // egress side: the endpoint behind InputIf
	byAddr map[uint32]*endpointPrograms // ingress side: local endpoint addresses
	ct     *PolConntrack
}

// PolStats are per-worker policy counters (single writer, read by state
// endpoints like NatStats).
type PolStats struct {
	Denies   uint64 // packets dropped netpol-deny
	Sessions uint64 // conntrack sessions created
	Full     uint64 // permitted packets dropped endpoint-policy-full: no room for their session
}

// InitPolicy installs the shared conntrack on this worker (idempotent;
// called through the mailbox before the first program push).
func (dp *Dataplane) InitPolicy(ct *PolConntrack) {
	if dp.pol == nil {
		dp.pol = &polState{byAddr: map[uint32]*endpointPrograms{}, ct: ct}
	}
}

// SetEndpointPolicy compiles and installs one endpoint's programs (mailbox
// context). hasIn/hasEg distinguish "no policy" (nil program, allow) from
// "selected with zero rules" (deny all). InitPolicy must have run.
func (dp *Dataplane) SetEndpointPolicy(ifID uint16, addr uint32, hasIn bool, in []PolRuleSpec, hasEg bool, eg []PolRuleSpec) {
	st := dp.pol
	if st == nil {
		return
	}
	pp := &endpointPrograms{addr: addr, ifID: ifID}
	if hasIn {
		pp.ingress = dp.compilePolProgram(in)
	}
	if hasEg {
		pp.egress = dp.compilePolProgram(eg)
	}
	for int(ifID) >= len(st.byIfID) {
		st.byIfID = append(st.byIfID, nil)
	}
	st.byIfID[ifID] = pp
	st.byAddr[addr] = pp
}

// ClearEndpointPolicy removes an endpoint's programs (workload deleted /
// port detached). Safe on an ifID that was never policied — DetachPort calls
// it unconditionally so a recycled ifID can never inherit stale policy.
func (dp *Dataplane) ClearEndpointPolicy(ifID uint16, addr uint32) {
	st := dp.pol
	if st == nil {
		return
	}
	if int(ifID) < len(st.byIfID) {
		st.byIfID[ifID] = nil
	}
	delete(st.byAddr, addr)
}

// compilePolProgram builds one direction's program, resolving set references
// to pointers (auto-creating empty sets, so install order doesn't matter).
func (dp *Dataplane) compilePolProgram(specs []PolRuleSpec) *polProgram {
	pg := &polProgram{rules: make([]polRule, len(specs)), hits: make([]uint64, len(specs))}
	for i, s := range specs {
		proto := s.Proto
		if proto == 0 {
			proto = polAnyProto
		}
		r := polRule{net: s.Net & s.Mask, mask: s.Mask, proto: proto, pLo: s.PortLo, pHi: s.PortHi}
		if s.SetID != 0 {
			r.set = dp.getOrCreatePrefixSet(s.SetID)
		}
		if s.PortLo == 0 && s.PortHi == 0 {
			r.anyPort = true
		}
		pg.rules[i] = r
	}
	return pg
}

// polICMPError reports whether an ICMPv4 packet is an error the policy node
// forwards without a session once the policy permits it: destination
// unreachable (which fragmentation-needed is), time exceeded or parameter
// problem, with a quoted IPv4 header that can be read. Anything else, an
// echo or an error cut short of its quote among them, is admitted like any
// packet.
//
// The quote is read within the packet's own length, the total length of its
// IPv4 header, and not within the frame: what a frame carries after the
// packet (padding to the smallest Ethernet frame, for one) is no part of
// the error and must not complete a quote that was cut short.
func polICMPError(data []byte, l3, ihl int) bool {
	if len(data) < l3+ihl+8 {
		return false
	}
	end := l3 + int(binary.BigEndian.Uint16(data[l3+2:l3+4]))
	if end > len(data) || end < l3+ihl+8 {
		return false // the header says more than the frame holds, or less than an ICMP header
	}
	switch data[l3+ihl] {
	case icmpDestUnreachable, icmpTimeExceeded, icmpParamProblem:
		_, _, _, _, _, _, _, ok := icmpQuote(data[:end], l3, ihl)
		return ok
	}
	return false
}

// PolicyFeature returns the endpoint-policy pre-lookup feature node.
func PolicyFeature() Feature {
	return Feature{Name: "endpoint-policy", Fn: PolicyFn}
}

// PolicyFn is the per-frame node: see the file comment for the evaluation
// order. dp.pol == nil (no pod policied anywhere) is the global short-circuit.
func PolicyFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	st := dp.pol
	p := dp.Pool
	var now int64
	if st != nil {
		now = dp.sessionNow()
	}
	for i := 0; i < in.N; i++ {
		nexts[i] = NextForward
		if st == nil {
			continue
		}
		id := in.Buffers[i]
		m := &p.meta[id]
		if code := dp.polCheck(st, m, p.Bytes(id, m), now); code != ErrNone {
			m.Error = code
			nexts[i] = NextDrop
			if code == ErrPolFull {
				dp.Pol.Full++
			} else {
				dp.Pol.Denies++
			}
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// polCheck evaluates one packet and returns ErrNone to forward it, or the
// reason to drop it: ErrNetPolDeny when a policy refuses it, ErrPolFull when
// the policy permits it and the session table cannot take its connection.
// Kept separate from the node loop so unit tests drive it directly (the
// aclEval pattern).
func (dp *Dataplane) polCheck(st *polState, m *PacketBuffer, data []byte, now int64) ErrorCode {
	l3 := int(m.L3Off)
	if len(data) < l3+20 {
		return ErrNone // ip4-input already validated; nothing sane to match
	}
	// Which programs are in play? eg/ing are the FORWARD-direction programs
	// evaluated below; `policied` tracks whether EITHER endpoint has any
	// policy at all (in any direction), which decides whether a session is
	// needed. Both matter: a connection whose forward direction is
	// default-allowed (eg==ing==nil) STILL needs a session when the receiving
	// endpoint has an EGRESS policy — otherwise that endpoint's reply, which
	// a stateful firewall must permit as established, gets dropped by its own
	// egress deny. (NetworkPolicy conformance case "deny-all-egress on a dest
	// that receives an allowed inbound connection".)
	var eg, ing *polProgram
	var sessEP uint16
	var policied bool
	if int(m.InputIf) < len(st.byIfID) {
		if pp := st.byIfID[m.InputIf]; pp != nil {
			eg = pp.egress
			sessEP = pp.ifID
			policied = true
		}
	}
	dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
	if len(st.byAddr) > 0 {
		if pp := st.byAddr[dst]; pp != nil {
			ing = pp.ingress
			sessEP = pp.ifID
			policied = true
		}
	}
	if !policied {
		return ErrNone // neither endpoint policied in ANY direction: default-allow, no session
	}
	src := binary.BigEndian.Uint32(data[l3+12 : l3+16])
	proto := data[l3+9]
	ihl := int(data[l3]&0x0f) * 4
	firstFrag := ipv4FirstFragment(data, l3)
	// A later fragment of a TCP segment: no ports and no flags to read. Its
	// session is the record of the fragments between the two addresses,
	// and is made as one (OpenFragment).
	tcpFragment := proto == protoTCP && !firstFrag
	var sport, dport uint16
	var tcpFlags uint8 // the session's lifetime follows the connection (pol_conntrack.go)
	hasL4 := false
	// TCP, UDP, and SCTP all carry source/dest ports in the first 4 bytes of
	// their L4 header (SCTP's common header, RFC 4960), so port-scoped policy
	// rules work identically for all three. (SCTP *service* DNAT is a separate,
	// deferred kube-proxy-parity feature; this is only policy port matching.)
	if (proto == protoTCP || proto == protoUDP || proto == protoSCTP) && firstFrag && len(data) >= l3+ihl+4 {
		sport = binary.BigEndian.Uint16(data[l3+ihl:])
		dport = binary.BigEndian.Uint16(data[l3+ihl+2:])
		hasL4 = true
		tcpFlags = tcpFlagsAt(data, l3+ihl, proto)
	} else if proto == protoICMP && firstFrag {
		// ICMP echo: the query id in BOTH port slots, so request and reply
		// build mirrored keys and the reply hits established.
		if qid, ok := icmpQueryID(data, l3, ihl); ok {
			sport, dport = qid, qid
		}
	}
	scope := uint32(dp.v4FibForIf(m.InputIf).ID)
	key := natSessKey{proto: proto, srcA: src, dstA: dst, srcP: sport, dstP: dport, scope: scope}
	if st.ct.seen(key, now, dp.Pool.LiveLenOf(m), tcpFlags) == polSeenYes {
		return ErrNone // reply / later packet of an allowed connection
	}
	if eg != nil && !eg.match(dst, proto, dport, hasL4) {
		return ErrNetPolDeny
	}
	if ing != nil && !ing.match(src, proto, dport, hasL4) {
		return ErrNetPolDeny
	}
	if proto == protoICMP && firstFrag && polICMPError(data, l3, ihl) {
		// An ICMP error that the policy permits is forwarded without a
		// session. Nothing comes back on an error, so a session would only
		// stand for the packet itself; and it must not need a place: the
		// error may be the fragmentation-needed of a connection whose
		// session is why the table is full, and refusing it there would
		// leave that connection without its path MTU. The policy has had
		// its say above: an error it denies is denied. The connection the
		// error quotes is neither looked up nor refreshed.
		return ErrNone
	}
	var opened PolOpenResult
	if tcpFragment {
		opened = st.ct.OpenFragment(src, dst, scope, sessEP, now, dp.Pool.LiveLenOf(m))
	} else {
		opened = st.ct.Open(proto, src, dst, sport, dport, scope, sessEP, now, dp.Pool.LiveLenOf(m), tcpFlags)
	}
	switch opened {
	case PolOpenCreated:
		dp.Pol.Sessions++
	case PolOpenExists:
		// Another worker opened the connection between the lookup above and
		// here, from this end or the other. The policy has permitted this
		// packet either way, and Open has recorded it on that session.
	case PolOpenFull:
		// Forwarded without a session, the connection's reply would meet the
		// policy as a new connection from the other end.
		return ErrPolFull
	}
	return ErrNone
}
