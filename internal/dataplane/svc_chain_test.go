package dataplane

// A service connection through the whole pre-lookup chain, in the order the
// runner installs it: acl-input, nat44, lb4, endpoint-policy, lb4-rev. Each
// test sends real packets in at a port and reads what leaves the other: the
// headers on the wire, the port and MAC it left by, the drop reason when it
// did not leave, and the counters of both session tables.
//
// The rig is svcChainDP (session_bench_test.go): a client reaches a backend
// through a DNAT VIP, and the backend's policy admits that client only, so a
// connection needs a session in the DNAT store (to restore the VIP on the way
// back) and one in the policy conntrack (to let the reply out).

import (
	"encoding/binary"
	"testing"
	"time"
)

const svcCliPort = 40000

type svcRig struct {
	t    *testing.T
	dp   *Dataplane
	dnat *LBDNATStore
	ct   *PolConntrack
	// now is the session clock: the nodes stamp sessions with it, and it
	// moves only when a test moves it.
	now time.Time
}

func newSvcRig(t *testing.T) *svcRig {
	t.Helper()
	dp := svcChainDP()
	r := &svcRig{t: t, dp: dp, dnat: dp.lb4.dnat, ct: dp.pol.ct, now: time.Unix(1_800_000_000, 0)}
	dp.SessionClock = func() int64 { return r.now.UnixNano() }
	return r
}

// wait lets time pass with no traffic.
func (r *svcRig) wait(d time.Duration) { r.now = r.now.Add(d) }

// svcWire is what one forwarded packet looks like on the wire.
type svcWire struct {
	src, dst     uint32
	sport, dport uint16
	flags        uint8
	ttl          uint8
	outIf        uint16
	dmac         [6]byte
}

// send puts one frame in at a port and returns what left, nil when nothing
// did. A packet that leaves must carry valid IP and TCP checksums.
func (r *svcRig) send(port uint16, pkt []byte) *svcWire {
	r.t.Helper()
	out, meta := inject(r.t, r.dp, port, pkt)
	if out == nil {
		return nil
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	tcp := out[EthHeaderLen+IPv4HeaderLen:]
	if !ChecksumValid(ip) || !tcpChecksumValid(ip, tcp) {
		r.t.Fatalf("checksums invalid on the wire: % x", out)
	}
	return &svcWire{
		src: binary.BigEndian.Uint32(ip[12:16]), dst: binary.BigEndian.Uint32(ip[16:20]),
		sport: binary.BigEndian.Uint16(tcp[0:2]), dport: binary.BigEndian.Uint16(tcp[2:4]),
		flags: tcp[13], ttl: ip[8], outIf: meta.OutputIf, dmac: dstMAC(out),
	}
}

// toVIP sends a client packet to the service and requires it to reach the
// backend translated: destination the backend's address and target port,
// source untouched, out of the backend's port.
func (r *svcRig) toVIP(cport uint16, flags uint8) {
	r.t.Helper()
	w := r.send(0, mkTCPFlags(svcClient, svcVIP, cport, svcPort, flags))
	if w == nil {
		r.t.Fatalf("client packet (port %d, flags %#x) dropped: %v", cport, flags, r.dropped())
	}
	want := svcWire{src: svcClient, dst: svcBackend, sport: cport, dport: svcTarget,
		flags: flags, ttl: 63, outIf: 1, dmac: svcBackendMAC}
	if *w != want {
		r.t.Fatalf("client packet on the wire:\n got %+v\nwant %+v", *w, want)
	}
}

// fromBackend sends the backend's packet of the same connection and requires
// it to reach the client with the service's address and port as its source.
func (r *svcRig) fromBackend(cport uint16, flags uint8) {
	r.t.Helper()
	w := r.send(1, mkTCPFlags(svcBackend, svcClient, svcTarget, cport, flags))
	if w == nil {
		r.t.Fatalf("backend packet (port %d, flags %#x) dropped: %v", cport, flags, r.dropped())
	}
	want := svcWire{src: svcVIP, dst: svcClient, sport: svcPort, dport: cport,
		flags: flags, ttl: 63, outIf: 0, dmac: svcClientMAC}
	if *w != want {
		r.t.Fatalf("backend packet on the wire:\n got %+v\nwant %+v", *w, want)
	}
}

func (r *svcRig) handshake(cport uint16) {
	r.t.Helper()
	r.toVIP(cport, tcpFlagSYN)
	r.fromBackend(cport, tcpFlagSYN|tcpFlagACK)
	r.toVIP(cport, tcpFlagACK)
}

// dropped lists the drop counters that are not zero, by name.
func (r *svcRig) dropped() map[string]uint64 {
	out := map[string]uint64{}
	for code, n := range r.dp.Drops {
		if n != 0 {
			out[ErrorNames[code]] = n
		}
	}
	return out
}

// wantDrops requires exactly these drop counters, and no other, to be set.
func (r *svcRig) wantDrops(want map[string]uint64) {
	r.t.Helper()
	got := r.dropped()
	if len(got) != len(want) {
		r.t.Fatalf("drops = %v, want %v", got, want)
	}
	for name, n := range want {
		if got[name] != n {
			r.t.Fatalf("drops = %v, want %v", got, want)
		}
	}
}

// wantSessions requires the number of sessions in each table and the number
// of policy sessions this worker has created.
func (r *svcRig) wantSessions(dnat, policy int) {
	r.t.Helper()
	if n := r.dnat.Active(); n != dnat {
		r.t.Fatalf("DNAT sessions = %d, want %d", n, dnat)
	}
	if n := r.ct.Active(); n != policy {
		r.t.Fatalf("policy sessions = %d, want %d", n, policy)
	}
	if n := r.dp.Pol.Sessions; n != uint64(policy) {
		r.t.Fatalf("policy sessions created = %d, want %d", n, policy)
	}
}

// svcDNATKey is the DNAT store's key for the connection from one client port:
// the tuple of the backend's packets.
func svcDNATKey(cport uint16) natSessKey {
	return natSessKey{proto: protoTCP, srcA: svcBackend, dstA: svcClient, srcP: svcTarget, dstP: cport}
}

// polKey is the policy conntrack's forward key for the connection from one
// client port: the client's packet as the policy node sees it, translated.
func (r *svcRig) polKey(cport uint16) natSessKey {
	return natSessKey{proto: protoTCP, srcA: svcClient, dstA: svcBackend, srcP: cport, dstP: svcTarget,
		scope: uint32(r.dp.v4FibForIf(0).ID)}
}

func (r *svcRig) dnatState(cport uint16) (lbDNATEntry, bool) {
	return r.dnat.lookup(svcDNATKey(cport))
}

func (r *svcRig) polState(cport uint16) (uint8, bool) {
	k := r.polKey(cport)
	sh := r.ct.shard(k)
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	fl, ok := sh.m[k]
	if !ok {
		return 0, false
	}
	return fl.s.facts, true
}

// TestSvcChainNewSessionAndReply: the first packet of a connection to the
// service makes one session in each table and leaves translated; the
// backend's answer passes the backend's own deny-all egress policy on the
// policy session and leaves with the service's address restored.
func TestSvcChainNewSessionAndReply(t *testing.T) {
	r := newSvcRig(t)
	r.toVIP(svcCliPort, tcpFlagSYN)
	r.wantSessions(1, 1)
	if e, ok := r.dnatState(svcCliPort); !ok || e.vip != svcVIP || e.vipPort != svcPort || e.facts != sessSyn {
		t.Fatalf("DNAT session after the SYN = %+v (found %v), want the VIP, its port, state new", e, ok)
	}
	// The policy session is keyed on the translated tuple and belongs to the
	// backend's endpoint.
	snap := r.ct.Snapshot(0)
	if len(snap) != 1 || snap[0].SrcA != svcClient || snap[0].DstA != svcBackend ||
		snap[0].SrcP != svcCliPort || snap[0].DstP != svcTarget || snap[0].Endpoint != 1 {
		t.Fatalf("policy session = %+v, want client:%d to backend:%d on endpoint 1", snap, svcCliPort, svcTarget)
	}
	if st := r.dp.LBStats(); len(st) != 1 || len(st[0].Backends) != 1 || st[0].Backends[0].Pkts != 1 {
		t.Fatalf("backend counters = %+v, want one packet", st)
	}

	r.fromBackend(svcCliPort, tcpFlagSYN|tcpFlagACK)
	r.wantSessions(1, 1)
	if e, _ := r.dnatState(svcCliPort); e.facts != sessSyn|sessReply {
		t.Fatalf("DNAT session state after the SYN-ACK = %d, want a SYN and a reply", e.facts)
	}
	if st, _ := r.polState(svcCliPort); st != sessSyn|sessReply {
		t.Fatalf("policy session state after the SYN-ACK = %#x, want replied and answered", st)
	}
	if r.dp.Pol.Denies != 0 {
		t.Fatalf("policy denies = %d, want 0", r.dp.Pol.Denies)
	}
	r.wantDrops(nil)

	// Without a session the same backend packet is what the policy forbids:
	// the reply above passed on the session, not on a rule.
	if w := r.send(1, mkTCPFlags(svcBackend, svcClient, svcTarget, svcCliPort+1, tcpFlagSYN|tcpFlagACK)); w != nil {
		t.Fatalf("a backend packet of no connection was forwarded: %+v", *w)
	}
	r.wantDrops(map[string]uint64{"netpol-deny": 1})
}

// TestSvcChainEstablishedConnection: once the handshake is complete both
// tables hold the connection as established, and its packets keep passing in
// both directions on the one session each table made for it.
func TestSvcChainEstablishedConnection(t *testing.T) {
	r := newSvcRig(t)
	r.handshake(svcCliPort)
	if e, _ := r.dnatState(svcCliPort); e.facts != sessSyn|sessReply|sessEst {
		t.Fatalf("DNAT session state after the handshake = %d, want established", e.facts)
	}
	if st, _ := r.polState(svcCliPort); st != sessSyn|sessReply|sessEst {
		t.Fatalf("policy session state after the handshake = %#x, want replied and established", st)
	}
	for i := 0; i < 3; i++ {
		r.toVIP(svcCliPort, tcpFlagACK|tcpFlagPSH)
		r.fromBackend(svcCliPort, tcpFlagACK|tcpFlagPSH)
	}
	r.wantSessions(1, 1)
	if st := r.dp.LBStats(); st[0].Backends[0].Pkts != 5 {
		t.Fatalf("backend packets = %d, want the client's 5", st[0].Backends[0].Pkts)
	}
	if snap := r.ct.Snapshot(0); len(snap) != 1 || snap[0].Pkts != 8 {
		// 9 packets; the one that creates the session is not counted on it.
		t.Fatalf("policy session = %+v, want 8 packets on one session", snap)
	}
	r.wantDrops(nil)
}

// TestSvcChainDNATStoreAtBound: with the DNAT store at its bound a new
// connection to the service is dropped before anything is translated, and
// the policy table never hears of it; the connection that holds the room
// keeps working in both directions.
func TestSvcChainDNATStoreAtBound(t *testing.T) {
	r := newSvcRig(t)
	r.handshake(svcCliPort)

	// One place in the whole store, held by a connection the backend has
	// answered: it does not make way.
	r.dnat.SetLimit(1)
	const second = svcCliPort + 1

	if w := r.send(0, mkTCPFlags(svcClient, svcVIP, second, svcPort, tcpFlagSYN)); w != nil {
		t.Fatalf("a connection the DNAT store has no room for was forwarded: %+v", *w)
	}
	r.wantDrops(map[string]uint64{"lb-dnat-full": 1})
	r.wantSessions(1, 1)
	if _, ok := r.dnatState(second); ok {
		t.Fatal("the refused connection has a DNAT session")
	}

	r.toVIP(svcCliPort, tcpFlagACK|tcpFlagPSH)
	r.fromBackend(svcCliPort, tcpFlagACK|tcpFlagPSH)
	if e, _ := r.dnatState(svcCliPort); e.facts != sessSyn|sessReply|sessEst {
		t.Fatalf("the existing DNAT session's state = %d, want established", e.facts)
	}
	r.wantDrops(map[string]uint64{"lb-dnat-full": 1})
	r.wantSessions(1, 1)
}

// TestSvcChainPolicyStoreAtBound: with the policy conntrack at its bound a
// new connection the policy permits is dropped, because its reply could not
// be recognised, and the drop is reported as a full table, not as a policy
// deny; the connection that holds the room keeps working in both directions,
// and the refused one is admitted once there is room.
func TestSvcChainPolicyStoreAtBound(t *testing.T) {
	r := newSvcRig(t)
	r.handshake(svcCliPort)

	// One place in the whole table, held by a connection that has been
	// answered: it does not make way.
	r.ct.SetLimit(1)
	const second = svcCliPort + 1

	if w := r.send(0, mkTCPFlags(svcClient, svcVIP, second, svcPort, tcpFlagSYN)); w != nil {
		t.Fatalf("a connection the policy table has no room for was forwarded: %+v", *w)
	}
	if n := r.ct.Active(); n != 1 {
		t.Fatalf("policy sessions = %d, want 1", n)
	}
	if n := r.dp.Pol.Sessions; n != 1 {
		t.Fatalf("policy sessions created = %d, want 1", n)
	}
	if _, ok := r.polState(second); ok {
		t.Fatal("the refused connection has a policy session")
	}
	r.wantDrops(map[string]uint64{"endpoint-policy-full": 1})
	if r.dp.Pol.Full != 1 || r.dp.Pol.Denies != 0 {
		t.Fatalf("policy counters: full %d, denies %d, want 1 and 0", r.dp.Pol.Full, r.dp.Pol.Denies)
	}

	r.toVIP(svcCliPort, tcpFlagACK|tcpFlagPSH)
	r.fromBackend(svcCliPort, tcpFlagACK|tcpFlagPSH)
	if st, _ := r.polState(svcCliPort); st != sessSyn|sessReply|sessEst {
		t.Fatalf("the existing policy session's state = %#x, want replied and established", st)
	}

	r.ct.SetLimit(4)
	r.handshake(second)
	if n := r.ct.Active(); n != 2 {
		t.Fatalf("policy sessions with room again = %d, want 2", n)
	}
	r.wantDrops(map[string]uint64{"endpoint-policy-full": 1})
	if r.dp.Pol.Full != 1 || r.dp.Pol.Denies != 0 {
		t.Fatalf("policy counters: full %d, denies %d, want 1 and 0", r.dp.Pol.Full, r.dp.Pol.Denies)
	}
}

// backendPkts is the packet counter of the one backend of the i-th VIP.
func (r *svcRig) backendPkts(i int) uint64 {
	r.t.Helper()
	st := r.dp.LBStats()
	if len(st) <= i || len(st[i].Backends) != 1 {
		r.t.Fatalf("load balancer stats = %+v, want VIP %d with one backend", st, i)
	}
	return st[i].Backends[0].Pkts
}

// TestSvcChainUnansweredConnectionMakesWay: with the DNAT store full, a
// connection the backend has not answered keeps its place for a second and
// then gives it to the next new connection. The backend's answer to the
// evicted one, arriving late, has no session to be translated by: it is
// forwarded as it is, from the backend's own address, the way a backend
// packet of no session always is, and is not dropped by the balancer.
func TestSvcChainUnansweredConnectionMakesWay(t *testing.T) {
	r := newSvcRig(t)
	r.dnat.SetLimit(1)
	const first, second = svcCliPort, svcCliPort + 1
	r.toVIP(first, tcpFlagSYN)

	r.wait(900 * time.Millisecond)
	if w := r.send(0, mkTCPFlags(svcClient, svcVIP, second, svcPort, tcpFlagSYN)); w != nil {
		t.Fatalf("a new connection displaced one that is 0.9 s old: %+v", *w)
	}
	r.wantDrops(map[string]uint64{"lb-dnat-full": 1})
	if n := r.backendPkts(0); n != 1 {
		t.Fatalf("backend packets = %d, want 1: the refused packet was not sent its way", n)
	}

	r.wait(100 * time.Millisecond)
	r.toVIP(second, tcpFlagSYN)
	if _, ok := r.dnatState(first); ok {
		t.Fatal("the unanswered connection still has its DNAT session")
	}
	if st := r.dnat.Stats(); st.Active != 1 || st.Evicted != 1 || st.Full != 1 || st.Created != 2 {
		t.Fatalf("DNAT store stats = %+v, want 1 active, 1 evicted, 1 refused, 2 created", st)
	}

	// The late answer to the evicted connection. The policy conntrack has
	// room and still knows the connection, so the policy lets it out; the
	// balancer has no session and leaves it untranslated.
	w := r.send(1, mkTCPFlags(svcBackend, svcClient, svcTarget, first, tcpFlagSYN|tcpFlagACK))
	if w == nil {
		t.Fatalf("the late answer was dropped: %v", r.dropped())
	}
	want := svcWire{src: svcBackend, dst: svcClient, sport: svcTarget, dport: first,
		flags: tcpFlagSYN | tcpFlagACK, ttl: 63, outIf: 0, dmac: svcClientMAC}
	if *w != want {
		t.Fatalf("the late answer on the wire:\n got %+v\nwant %+v", *w, want)
	}

	// The connection that took the place works.
	r.fromBackend(second, tcpFlagSYN|tcpFlagACK)
	r.toVIP(second, tcpFlagACK)
	r.wantDrops(map[string]uint64{"lb-dnat-full": 1})
}

// TestSvcChainBothTablesUnderPressure: with both tables full, the unanswered
// connection makes way in both, and the new connection completes. The late
// answer to the evicted one now has no policy session either, and the
// backend's policy, which allows it nothing of its own, drops it.
func TestSvcChainBothTablesUnderPressure(t *testing.T) {
	r := newSvcRig(t)
	r.dnat.SetLimit(1)
	r.ct.SetLimit(1)
	const first, second = svcCliPort, svcCliPort + 1
	r.toVIP(first, tcpFlagSYN)
	r.wait(time.Second)
	r.handshake(second)
	if d, p := r.dnat.Stats(), r.ct.Stats(); d.Active != 1 || d.Evicted != 1 || p.Active != 1 || p.Evicted != 1 {
		t.Fatalf("stats: DNAT %+v, policy %+v, want one active and one evicted in each", d, p)
	}
	r.wantDrops(nil)
	if w := r.send(1, mkTCPFlags(svcBackend, svcClient, svcTarget, first, tcpFlagSYN|tcpFlagACK)); w != nil {
		t.Fatalf("the late answer was forwarded past the backend's policy: %+v", *w)
	}
	r.wantDrops(map[string]uint64{"netpol-deny": 1})

	// An hour later the established connection is still there, and a new
	// one is refused in the balancer, before the policy.
	r.wait(time.Hour)
	if w := r.send(0, mkTCPFlags(svcClient, svcVIP, first, svcPort, tcpFlagSYN)); w != nil {
		t.Fatalf("a new connection displaced an established one: %+v", *w)
	}
	r.wantDrops(map[string]uint64{"netpol-deny": 1, "lb-dnat-full": 1})
	r.toVIP(second, tcpFlagACK|tcpFlagPSH)
	r.fromBackend(second, tcpFlagACK|tcpFlagPSH)
}

// TestSvcChainRefusedConnectionCostsTheBackendNothing: a connection the DNAT
// store has no room for is not counted on the backend and pins no flow to
// it, since nothing was sent there.
func TestSvcChainRefusedConnectionCostsTheBackendNothing(t *testing.T) {
	r := newSvcRig(t)
	r.dnat.SetLimit(1)
	r.handshake(svcCliPort)
	before := r.backendPkts(0)

	const second = svcCliPort + 1
	pkt := mkTCPFlags(svcClient, svcVIP, second, svcPort, tcpFlagSYN)
	fk := lbFlowKey{srcA: svcClient, dstA: svcVIP, srcP: second, dstP: svcPort, proto: protoTCP}
	fh := flowHash4(pkt, EthHeaderLen)
	if w := r.send(0, pkt); w != nil {
		t.Fatalf("forwarded: %+v", *w)
	}
	r.wantDrops(map[string]uint64{"lb-dnat-full": 1})
	if n := r.backendPkts(0); n != before {
		t.Fatalf("backend packets went from %d to %d on a refused packet", before, n)
	}
	if _, pinned := r.dp.lbFlow.lookup(fk, fh); pinned {
		t.Fatal("the refused connection is pinned to the backend")
	}

	// Admitted, it is counted and pinned.
	r.dnat.SetLimit(2)
	r.toVIP(second, tcpFlagSYN)
	if n := r.backendPkts(0); n != before+1 {
		t.Fatalf("backend packets = %d, want %d", n, before+1)
	}
	if _, pinned := r.dp.lbFlow.lookup(fk, fh); !pinned {
		t.Fatal("the admitted connection is not pinned to the backend")
	}
}

// TestSvcChainMappingConflict: two services with the same backend. A client
// that has a connection through the first, and opens one through the second
// from the same source port, would get replies the balancer cannot tell
// apart. The second is dropped as a mapping conflict, not as a full table,
// and not counted on its backend; the first goes on.
func TestSvcChainMappingConflict(t *testing.T) {
	const otherVIP = 0xc6336403 // 198.51.100.3
	r := newSvcRig(t)
	be := []LBBackendConfig{{Addr: svcBackend, Port: svcTarget, Weight: 1}}
	r.dp.SetLB(LBConfig{VIPs: []LBVIPConfig{
		{Addr: svcVIP, Proto: protoTCP, Port: svcPort, Mode: LBModeDNAT, Backends: be},
		{Addr: otherVIP, Proto: protoTCP, Port: svcPort, Mode: LBModeDNAT, Backends: be},
	}})
	r.dnat = r.dp.lb4.dnat
	r.handshake(svcCliPort)

	if w := r.send(0, mkTCPFlags(svcClient, otherVIP, svcCliPort, svcPort, tcpFlagSYN)); w != nil {
		t.Fatalf("a second mapping for the same backend conversation was forwarded: %+v", *w)
	}
	r.wantDrops(map[string]uint64{"lb-dnat-conflict": 1})
	if n := r.dnat.Conflicts(); n != 1 {
		t.Fatalf("conflicts = %d, want 1", n)
	}
	if st := r.dnat.Stats(); st.Active != 1 || st.Full != 0 {
		t.Fatalf("DNAT store stats = %+v, want one session and no refusal for room", st)
	}
	st := r.dp.LBStats()
	for _, v := range st {
		want := uint64(2) // the first service's SYN and ACK
		if v.Addr != v4str(svcVIP) {
			want = 0
		}
		if v.Backends[0].Pkts != want {
			t.Fatalf("service %s: backend packets = %d, want %d", v.Addr, v.Backends[0].Pkts, want)
		}
	}
	r.toVIP(svcCliPort, tcpFlagACK|tcpFlagPSH)
	r.fromBackend(svcCliPort, tcpFlagACK|tcpFlagPSH)

	// Another source port is another conversation.
	if w := r.send(0, mkTCPFlags(svcClient, otherVIP, svcCliPort+1, svcPort, tcpFlagSYN)); w == nil || w.dst != svcBackend {
		t.Fatalf("a connection through the second service from another port: %+v, drops %v", w, r.dropped())
	}
}

// TestSvcChainPolicyDeniedOpenerHoldsNoPlace: lb4 runs before the endpoint
// policy, so a client the backend's policy refuses still gets a DNAT session
// and is counted on the backend: the balancer sent the packet that way. The
// session is never answered, so it protects nothing: a second later it makes
// way for a client the policy admits.
func TestSvcChainPolicyDeniedOpenerHoldsNoPlace(t *testing.T) {
	r := newSvcRig(t)
	r.dnat.SetLimit(1)
	if w := r.send(2, mkTCPFlags(svcOther, svcVIP, 5000, svcPort, tcpFlagSYN)); w != nil {
		t.Fatalf("a client the policy refuses reached the backend: %+v", *w)
	}
	r.wantDrops(map[string]uint64{"netpol-deny": 1})
	if st := r.dnat.Stats(); st.Active != 1 || st.Unanswered != 1 {
		t.Fatalf("DNAT store stats = %+v, want the refused client's one unanswered session", st)
	}
	if n := r.backendPkts(0); n != 1 {
		t.Fatalf("backend packets = %d, want 1: the balancer chose the backend before the policy refused", n)
	}
	if n := r.ct.Active(); n != 0 {
		t.Fatalf("policy sessions = %d, want 0", n)
	}

	r.wait(time.Second)
	r.handshake(svcCliPort)
	if st := r.dnat.Stats(); st.Active != 1 || st.Evicted != 1 || st.Full != 0 {
		t.Fatalf("DNAT store stats = %+v, want the admitted client's session in the refused one's place", st)
	}
	r.wantDrops(map[string]uint64{"netpol-deny": 1})
}
