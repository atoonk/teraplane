package dataplane

// Tests for the endpoint-policy feature node (pol_node.go): full-graph
// injection through the real node (the inject() harness), covering direction
// semantics, the established verdict, the infra-allowance-as-leading-rule
// pattern, nil-program short-circuits, clearing, and fragment posture.

import (
	"encoding/binary"
	"testing"
)

const (
	podA   = 0x0a2a000a // 10.42.0.10 on port 0
	podB   = 0x0a2a000b // 10.42.0.11 on port 1
	extC   = 0xcb007109 // 203.0.113.9 on port 2 (an unpolicied peer)
	nodeGW = 0x0aff0001 // 10.255.0.1 (host-gateway kernel side)
	gwNet  = 0x0aff0000 // 10.255.0.0/30
	gwMask = 0xfffffffc
)

// polRig: port0 = pod A, port1 = pod B, port2 = external peer C; policy node
// spliced pre-lookup; conntrack installed.
func polRig(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{PolicyFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetPortMAC(2, [6]byte{0x02, 0, 0, 0, 0, 3})
	dp.AddNeighborStatic(0, podA, [6]byte{2, 2, 2, 2, 2, 0xa})
	dp.AddNeighborStatic(1, podB, [6]byte{2, 2, 2, 2, 2, 0xb})
	dp.AddNeighborStatic(2, extC, [6]byte{2, 2, 2, 2, 2, 0xc})
	dp.AddRouteV4(podA, 32, podA, 0)
	dp.AddRouteV4(podB, 32, podB, 1)
	dp.AddRouteV4(0xcb007100, 24, extC, 2)
	dp.AddNeighborStatic(2, nodeGW, [6]byte{2, 2, 2, 2, 2, 0xd})
	dp.AddRouteV4(gwNet, 30, nodeGW, 2) // replies to the node route somewhere
	dp.InitPolicy(NewPolConntrack(0, 0))
	return dp
}

func mkUDPPol(src, dst uint32, sport, dport uint16) []byte {
	return mkL4(src, dst, protoUDP, sport, dport)
}

// TestPolicyIngressAllowDeny: pod B's ingress program allows only podA ->
// tcp/8080. The allowed tuple forwards; wrong port and wrong source drop with
// the netpol-deny reason; pod A (unpolicied) egress is untouched.
func TestPolicyIngressAllowDeny(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}, false, nil)

	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 40000, 8080)); out == nil {
		t.Fatalf("allowed tuple dropped: %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 40000, 9090)); out != nil {
		t.Fatal("wrong port forwarded")
	}
	if out, _ := inject(t, dp, 2, mkTCP(extC, podB, 40000, 8080)); out != nil {
		t.Fatal("wrong source forwarded")
	}
	if got := dp.Drops[ErrNetPolDeny]; got != 2 {
		t.Fatalf("netpol-deny drops = %d, want 2", got)
	}
	if dp.Pol.Denies != 2 {
		t.Fatalf("Pol.Denies = %d, want 2", dp.Pol.Denies)
	}
	// pod A -> C: A is unpolicied, traffic flows and creates NO session
	before := dp.Pol.Sessions
	if out, _ := inject(t, dp, 0, mkTCP(podA, extC, 1, 2)); out == nil {
		t.Fatal("unpolicied egress dropped")
	}
	if dp.Pol.Sessions != before {
		t.Fatal("unpolicied traffic created a session")
	}
}

// TestPolicyEstablishedReturn is THE NetworkPolicy semantic: pod A denies all
// ingress, pod B allows A->tcp/8080. A's request creates a session; B's REPLY
// passes A's deny-all via established; a fresh connection from B to A drops.
func TestPolicyEstablishedReturn(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(0, podA, true, nil, false, nil) // A: ingress deny-all (selected, zero rules)
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}, false, nil)

	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 40000, 8080)); out == nil {
		t.Fatalf("forward dropped: %v", dp.Drops)
	}
	if dp.Pol.Sessions != 1 {
		t.Fatalf("sessions = %d, want 1", dp.Pol.Sessions)
	}
	// the reply (mirrored tuple) passes A's deny-all ONLY via established
	if out, _ := inject(t, dp, 1, mkTCP(podB, podA, 8080, 40000)); out == nil {
		t.Fatalf("established reply dropped: %v", dp.Drops)
	}
	// a NEW connection B->A (different tuple) hits A's deny-all
	if out, _ := inject(t, dp, 1, mkTCP(podB, podA, 999, 40000)); out != nil {
		t.Fatal("fresh B->A connection forwarded through deny-all")
	}
	if dp.Drops[ErrNetPolDeny] != 1 {
		t.Fatalf("netpol-deny drops = %d, want 1", dp.Drops[ErrNetPolDeny])
	}
}

// TestPolicyUDPBothWays: the same established semantic for UDP (the case a
// stateless approximation cannot pass).
func TestPolicyUDPBothWays(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(0, podA, true, nil, false, nil) // A ingress deny-all
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoUDP), PortLo: 53, PortHi: 53},
	}, false, nil)

	if out, _ := inject(t, dp, 0, mkUDPPol(podA, podB, 5353, 53)); out == nil {
		t.Fatalf("UDP query dropped: %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 1, mkUDPPol(podB, podA, 53, 5353)); out == nil {
		t.Fatalf("UDP reply dropped (established broken): %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 1, mkUDPPol(podB, podA, 53, 5399)); out != nil {
		t.Fatal("unrelated UDP to A forwarded through deny-all")
	}
}

// TestPolicyEgress: pod A's egress program allows only B:udp/53; other
// destinations drop at A's own port.
func TestPolicyEgress(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(0, podA, false, nil, true, []PolRuleSpec{
		{Net: podB, Mask: 0xffffffff, Proto: uint16(protoUDP), PortLo: 53, PortHi: 53},
	})
	if out, _ := inject(t, dp, 0, mkUDPPol(podA, podB, 1000, 53)); out == nil {
		t.Fatalf("allowed egress dropped: %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 0, mkTCP(podA, extC, 1000, 80)); out != nil {
		t.Fatal("disallowed egress destination forwarded")
	}
	if out, _ := inject(t, dp, 0, mkUDPPol(podA, podB, 1000, 54)); out != nil {
		t.Fatal("disallowed egress port forwarded")
	}
}

// TestPolicyHostGateway: the infra allowance is an ORDINARY leading allow
// rule the control plane prepends (no dataplane special case): node-sourced
// probes pass an otherwise deny-all ingress, and the resulting session lets
// the pod's reply pass its own egress deny-all.
func TestPolicyHostGateway(t *testing.T) {
	dp := polRig(t)
	// B: deny-all both directions EXCEPT the compiled infra allowance rule
	// (any proto, any port, from the host-gateway subnet) — exactly what the
	// runner emits for EndpointPolicySpec.HostGW.
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: gwNet, Mask: gwMask, Proto: 0},
	}, true, nil)

	if out, _ := inject(t, dp, 2, mkTCP(nodeGW, podB, 33000, 8080)); out == nil {
		t.Fatalf("host-gateway probe dropped: %v", dp.Drops)
	}
	if dp.Pol.Sessions != 1 {
		t.Fatalf("sessions = %d, want 1 (probe must create one)", dp.Pol.Sessions)
	}
	// B's SYN-ACK to the node: egress deny-all, passes only via established
	if out, _ := inject(t, dp, 1, mkTCP(podB, nodeGW, 8080, 33000)); out == nil {
		t.Fatalf("probe reply dropped by pod egress: %v", dp.Drops)
	}
	// but B initiating to a non-node peer still drops (egress deny-all holds)
	if out, _ := inject(t, dp, 1, mkTCP(podB, extC, 1, 2)); out != nil {
		t.Fatal("deny-all egress forwarded a fresh connection")
	}
}

// TestPolicyNilVsEmptyProgram: HasIngress=false leaves the direction
// default-allow (nil program); HasIngress=true with zero rules is deny-all.
func TestPolicyNilVsEmptyProgram(t *testing.T) {
	dp := polRig(t)
	// B: egress-only policy; ingress stays nil = allowed
	dp.SetEndpointPolicy(1, podB, false, nil, true, []PolRuleSpec{
		{Net: 0, Mask: 0, Proto: 0}, // egress: allow anything (any-net any-proto)
	})
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 1, 2)); out == nil {
		t.Fatalf("nil ingress program denied: %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 1, mkTCP(podB, extC, 3, 4)); out == nil {
		t.Fatalf("any-rule egress denied: %v", dp.Drops)
	}
}

// TestPolicyClear: programs drop; after ClearEndpointPolicy the same tuple flows
// (the DetachPort path — a recycled ifID must never inherit policy).
func TestPolicyClear(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(1, podB, true, nil, false, nil)
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 5, 6)); out != nil {
		t.Fatal("deny-all forwarded")
	}
	dp.ClearEndpointPolicy(1, podB)
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 5, 7)); out == nil {
		t.Fatalf("cleared pod still policied: %v", dp.Drops)
	}
}

// TestPolicyICMPEstablished: an allowed echo request creates a session keyed
// on the query id; the echo REPLY passes the sender's ingress deny-all.
func TestPolicyICMPEstablished(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(0, podA, true, nil, false, nil) // A ingress deny-all
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoICMP)}, // ICMP any
	}, false, nil)

	if out, _ := inject(t, dp, 0, mkICMP(podA, podB, 8, 77, 1)); out == nil {
		t.Fatalf("echo request dropped: %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 1, mkICMP(podB, podA, 0, 77, 1)); out == nil {
		t.Fatalf("echo reply dropped (icmp established broken): %v", dp.Drops)
	}
	// a reply with a DIFFERENT id is not established -> A's deny-all drops it
	if out, _ := inject(t, dp, 1, mkICMP(podB, podA, 0, 78, 1)); out != nil {
		t.Fatal("unrelated icmp id forwarded through deny-all")
	}
}

// TestPolicyFragmentPosture: a non-first fragment has no L4 header, so it
// matches only any-port rules (fail-closed through port-scoped rules).
func TestPolicyFragmentPosture(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}, false, nil)

	frag := mkTCP(podA, podB, 40000, 8080)
	ip := frag[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	binary.BigEndian.PutUint16(ip[6:8], 0x0064) // fragment offset 100, MF clear
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
	if out, _ := inject(t, dp, 0, frag); out != nil {
		t.Fatal("non-first fragment forwarded through a port-scoped rule")
	}
	// Nor after the connection the rule permits has a session: that session
	// is the connection's, with its ports, and does not vouch for the record
	// that every fragment between the two addresses would share.
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 40000, 8080)); out == nil {
		t.Fatalf("the connection the rule permits was dropped: %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 0, frag); out != nil || dp.pol.ct.Active() != 1 {
		t.Fatalf("a later fragment passed on a port-scoped permit, or made a record: %d sessions", dp.pol.ct.Active())
	}

	// with an any-port rule the fragment passes
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoTCP)},
	}, false, nil)
	if out, _ := inject(t, dp, 0, frag); out == nil {
		t.Fatalf("fragment dropped through any-port rule: %v", dp.Drops)
	}
}

// TestPolicyOnlyTCPFragmentsMakeAFragmentRecord: the later fragment of a UDP
// datagram gets a UDP session without ports, as it always did, and is no
// record of TCP fragments.
func TestPolicyOnlyTCPFragmentsMakeAFragmentRecord(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{{Net: podA, Mask: 0xffffffff}}, false, nil)
	frag := mkUDPPol(podA, podB, 40000, 5300)
	ip := frag[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	binary.BigEndian.PutUint16(ip[6:8], 0x0064) // fragment offset 100, MF clear
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
	if out, _ := inject(t, dp, 0, frag); out == nil {
		t.Fatalf("a later UDP fragment dropped through a rule without ports: %v", dp.Drops)
	}
	scope := uint32(dp.v4FibForIf(0).ID)
	ct := dp.pol.ct
	se := ct.session(natSessKey{proto: protoUDP, srcA: podA, dstA: podB, scope: scope})
	if se == nil || se.laterFragment || ct.session(natSessKey{proto: protoTCP, srcA: podA, dstA: podB, scope: scope}) != nil || ct.Active() != 1 {
		t.Fatalf("a later UDP fragment: session %+v, %d sessions; want a UDP session and no TCP fragment record", se, ct.Active())
	}
}

// TestPolicyNoStateShortCircuit: without InitPolicy the node forwards
// everything and creates nothing (the unpolicied-cluster fast path).
func TestPolicyNoStateShortCircuit(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{PolicyFeature()}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, podB, [6]byte{2, 2, 2, 2, 2, 0xb})
	dp.AddRouteV4(podB, 32, podB, 1)
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 1, 2)); out == nil {
		t.Fatalf("no-policy dataplane dropped traffic: %v", dp.Drops)
	}
	if dp.Pol.Denies != 0 || dp.Pol.Sessions != 0 {
		t.Fatal("counters moved with no policy state")
	}
}

// TestPolicyRuleHits: per-rule hit counters increment on the matching rule.
func TestPolicyRuleHits(t *testing.T) {
	dp := polRig(t)
	rules := []PolRuleSpec{
		{Net: extC, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 1, PortHi: 1}, // never hit
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}
	dp.SetEndpointPolicy(1, podB, true, rules, false, nil)
	inject(t, dp, 0, mkTCP(podA, podB, 40000, 8080))
	pg := dp.pol.byAddr[podB].ingress
	if pg.hits[0] != 0 || pg.hits[1] != 1 {
		t.Fatalf("hits = %v, want [0 1]", pg.hits)
	}
}

// --- steady-state policy cost (M3 P4 perf sanity) ---------------------------

// benchRig builds a policied rig and one crafted packet, and returns the
// pieces polCheck needs (the aclEval-style micro measurement).
func polBenchPkt(dp *Dataplane) (*PacketBuffer, []byte) {
	pkt := mkTCP(podA, podB, 40000, 8080)
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(pkt)), 0)
	m.L3Off = EthHeaderLen
	return m, dp.Pool.Bytes(id, m)
}

// BenchmarkPolCheckUnpolicied: the per-packet cost when policy state exists
// but NEITHER endpoint is policied (most traffic in a lightly-policied
// cluster): one slice index + one map probe.
func BenchmarkPolCheckUnpolicied(b *testing.B) {
	dp := polRig(&testing.T{})
	dp.SetEndpointPolicy(1, extC, true, nil, false, nil) // someone else policied
	m, data := polBenchPkt(dp)
	now := int64(1e9)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if dp.polCheck(dp.pol, m, data, now) != ErrNone {
			b.Fatal("dropped")
		}
	}
}

// polBenchTCP is a TCP packet with these flags in a buffer of dp, as it
// arrives on interface in.
func polBenchTCP(dp *Dataplane, in uint16, src, dst uint32, sport, dport uint16, flags uint8) (*PacketBuffer, []byte) {
	pkt := mkTCPFlags(src, dst, sport, dport, flags)
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	m := dp.Pool.Meta(id)
	m.Reset(Headroom, uint16(len(pkt)), in)
	m.L3Off = EthHeaderLen
	return m, dp.Pool.Bytes(id, m)
}

// BenchmarkPolCheckEstablished: the per-packet cost of an established
// connection into a policied pod: the handshake has gone through the node
// (SYN, SYN-ACK, ACK), and what is timed is one more ACK of the client.
func BenchmarkPolCheckEstablished(b *testing.B) {
	dp := polRig(&testing.T{})
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}, false, nil)
	now := int64(1e9)
	// Pod A is behind interface 0, pod B behind interface 1.
	for _, p := range []struct {
		in           uint16
		src, dst     uint32
		sport, dport uint16
		flags        uint8
	}{
		{0, podA, podB, 40000, 8080, tcpFlagSYN},
		{1, podB, podA, 8080, 40000, tcpFlagSYN | tcpFlagACK},
		{0, podA, podB, 40000, 8080, tcpFlagACK},
	} {
		m, data := polBenchTCP(dp, p.in, p.src, p.dst, p.sport, p.dport, p.flags)
		if dp.polCheck(dp.pol, m, data, now) != ErrNone {
			b.Fatal("a packet of the handshake was dropped")
		}
	}
	m, data := polBenchTCP(dp, 0, podA, podB, 40000, 8080, tcpFlagACK)
	key := natSessKey{proto: protoTCP, srcA: podA, dstA: podB, srcP: 40000, dstP: 8080, scope: uint32(dp.v4FibForIf(0).ID)}
	if se := dp.pol.ct.session(key); se == nil || se.list != sessListProtected || se.facts&sessEst == 0 {
		b.Fatalf("after the handshake the session is %+v, want an established connection", se)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if dp.polCheck(dp.pol, m, data, now) != ErrNone {
			b.Fatal("dropped")
		}
	}
}

// BenchmarkPolCheckUnansweredHit: the same packet again and again on a
// session nothing has come back on: a hit that is not an established
// connection (a client that keeps sending into silence).
func BenchmarkPolCheckUnansweredHit(b *testing.B) {
	dp := polRig(&testing.T{})
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}, false, nil)
	m, data := polBenchPkt(dp)
	now := int64(1e9)
	if dp.polCheck(dp.pol, m, data, now) != ErrNone { // first packet: program eval + session create
		b.Fatal("dropped")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if dp.polCheck(dp.pol, m, data, now) != ErrNone {
			b.Fatal("dropped")
		}
	}
}

// BenchmarkPolCheck16Rules: worst-case fresh-flow evaluation — a 16-rule
// program where the LAST rule matches (no session; created then removed via
// program churn is unrealistic, so measure the miss-then-match walk with the
// conntrack bypassed by varying the tuple).
func BenchmarkPolCheck16Rules(b *testing.B) {
	dp := polRig(&testing.T{})
	var rules []PolRuleSpec
	for i := 0; i < 15; i++ { // 15 non-matching + 1 matching
		rules = append(rules, PolRuleSpec{Net: extC, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 1, PortHi: 1})
	}
	rules = append(rules, PolRuleSpec{Net: podA, Mask: 0xffffffff, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080})
	dp.SetEndpointPolicy(1, podB, true, rules, false, nil)
	m, data := polBenchPkt(dp)
	pkt := mkTCP(podA, podB, 40000, 8080)
	now := int64(1e9)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// vary the source port so every packet is a fresh flow (program walk
		// + session create — the worst case)
		binary.BigEndian.PutUint16(pkt[EthHeaderLen+IPv4HeaderLen:], uint16(10000+i%50000))
		copy(data[:len(pkt)], pkt)
		if dp.polCheck(dp.pol, m, data, now) != ErrNone {
			b.Fatal("dropped")
		}
	}
}

// TestPolicyEgressDenyReplyEstablished is the NetworkPolicy conformance case
// (cyclonus "deny-all-egress on a dest that receives an allowed inbound
// connection"): pod B has EGRESS deny-all and NO ingress policy. An inbound
// connection A->B is default-allowed (B has no ingress restriction), and B's
// REPLY must be permitted as established DESPITE B's egress deny-all. This
// requires the forward pass to create a session even though neither
// forward-direction program exists (A has no egress program, B has no ingress
// program) — the bug was short-circuiting on that and dropping the reply.
func TestPolicyEgressDenyReplyEstablished(t *testing.T) {
	dp := polRig(t)
	// B: egress deny-all (selected egress, zero egress rules), ingress = nil (allow)
	dp.SetEndpointPolicy(1, podB, false, nil, true, nil)

	// forward A->B:8080 — B has no ingress policy, so it's allowed, and a
	// session MUST be created so B's reply is established.
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 40000, 8080)); out == nil {
		t.Fatalf("inbound to egress-deny pod dropped: %v", dp.Drops)
	}
	if dp.Pol.Sessions != 1 {
		t.Fatalf("sessions = %d, want 1 (inbound must establish so the reply passes egress-deny)", dp.Pol.Sessions)
	}
	// B's reply B->A: hits B's egress deny-all, permitted ONLY via established
	if out, _ := inject(t, dp, 1, mkTCP(podB, podA, 8080, 40000)); out == nil {
		t.Fatalf("reply dropped by egress deny-all (established broken): %v", dp.Drops)
	}
	// but a FRESH outbound connection from B is denied (egress deny-all holds)
	if out, _ := inject(t, dp, 1, mkTCP(podB, extC, 1, 2)); out != nil {
		t.Fatal("fresh outbound from egress-deny pod forwarded")
	}
}

// TestPolicyIngressDenyOutboundReplyEstablished is the mirror conformance case
// (cyclonus "allow all from source, deny all to dest", failing on the SOURCE
// row): pod A has INGRESS deny-all and no egress policy. A's OUTBOUND
// connection to an unpolicied peer must work — the peer's reply comes back to
// A's ingress deny-all and must pass as established. Requires the forward pass
// to create a session even though both forward-direction programs are nil (A
// has no egress program; the peer has no ingress program). Same fix as the
// egress-deny case, exercised from the ingress side.
func TestPolicyIngressDenyOutboundReplyEstablished(t *testing.T) {
	dp := polRig(t)
	// A: ingress deny-all, egress = nil (allow). extC (peer) has NO policy.
	dp.SetEndpointPolicy(0, podA, true, nil, false, nil)

	// A -> extC: A egress unrestricted, extC unpolicied -> allowed, session
	// MUST be created so extC's reply passes A's ingress deny-all.
	if out, _ := inject(t, dp, 0, mkTCP(podA, extC, 40000, 80)); out == nil {
		t.Fatalf("outbound from ingress-deny pod dropped: %v", dp.Drops)
	}
	if dp.Pol.Sessions != 1 {
		t.Fatalf("sessions = %d, want 1 (outbound must establish so the reply passes ingress-deny)", dp.Pol.Sessions)
	}
	// extC's reply -> A: hits A's ingress deny-all, permitted only via established
	if out, _ := inject(t, dp, 2, mkTCP(extC, podA, 80, 40000)); out == nil {
		t.Fatalf("reply dropped by ingress deny-all (established broken): %v", dp.Drops)
	}
	// a FRESH inbound connection to A is still denied (ingress deny-all holds)
	if out, _ := inject(t, dp, 2, mkTCP(extC, podA, 999, 40000)); out != nil {
		t.Fatal("fresh inbound to ingress-deny pod forwarded")
	}
}

// mkSCTP builds a minimal IPv4/SCTP frame. SCTP's common header (RFC 4960)
// places src/dst ports in the first 4 bytes, same offsets as TCP/UDP.
func mkSCTP(src, dst uint32, sport, dport uint16) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+12) // 12-byte SCTP common header
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+12))
	h[8], h[9] = 64, protoSCTP
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	l4 := p[EthHeaderLen+IPv4HeaderLen:]
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	return p
}

// TestPolicySCTPPortMatch: a port-scoped SCTP policy rule must match SCTP
// traffic (SCTP ports parse at the TCP/UDP offset). Found by conformance:
// pod-to-pod SCTP policy with a numbered port was silently dropped because
// polCheck only extracted TCP/UDP ports.
func TestPolicySCTPPortMatch(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{Net: podA, Mask: 0xffffffff, Proto: uint16(protoSCTP), PortLo: 80, PortHi: 80},
	}, false, nil)
	// SCTP to the allowed port passes
	if out, _ := inject(t, dp, 0, mkSCTP(podA, podB, 40000, 80)); out == nil {
		t.Fatalf("port-scoped SCTP allow dropped: %v", dp.Drops)
	}
	// SCTP to a different port is blocked (the port rule is honored)
	if out, _ := inject(t, dp, 0, mkSCTP(podA, podB, 40000, 81)); out != nil {
		t.Fatal("SCTP to non-allowed port forwarded")
	}
	// and the reply establishes (mirrored SCTP ports)
	if out, _ := inject(t, dp, 1, mkSCTP(podB, podA, 80, 40000)); out == nil {
		t.Fatalf("SCTP reply not established: %v", dp.Drops)
	}
}
