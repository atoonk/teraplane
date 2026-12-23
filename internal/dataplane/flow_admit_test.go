package dataplane

import (
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"
)

// A connection is established after a packet in either direction has passed
// the forwarding filters, and not because an input has seen it
// (flow_admit.go). Everything here goes through the node graph, and looks at
// the counters of the state terms as well as at what left: a packet can pass
// for the wrong reason.
//
// The rig has three interfaces:
//
//	if0  the inside, 10.0.0.0/24 and 2001:db8:1::/64
//	if1  the outside, 203.0.113.0/24 and 2001:db8:2::/64
//	if2  no traffic; a filter on its output makes the router one that has
//	     output filters while the interfaces under test have none

// admitFilters are the filters the tests attach. A term has one counter wherever
// its filter is attached: est and est-out, open and open-in, resume and resume-in
// are the same filters under two names, to tell two places of one test apart.
var admitFilters = []ACLSpec{
	{Name: "est", Rules: []ACLRuleSpec{stateTerm("est", aclStateEstablished, true)}},
	{Name: "est-out", Rules: []ACLRuleSpec{stateTerm("est", aclStateEstablished, true)}},
	{Name: "open", Rules: []ACLRuleSpec{
		stateTerm("est", aclStateEstablished, true),
		stateTerm("new", aclStateNew, true),
		stateTerm("inv", aclStateInvalid, false)}},
	{Name: "open-in", Rules: []ACLRuleSpec{
		stateTerm("est", aclStateEstablished, true),
		stateTerm("new", aclStateNew, true),
		stateTerm("inv", aclStateInvalid, false)}},
	{Name: "open-new", Rules: []ACLRuleSpec{
		stateTerm("est", aclStateEstablished, true),
		stateTerm("new", aclStateNew, true)}},
	{Name: "resume", Rules: []ACLRuleSpec{
		stateTerm("any", aclStateEstablished|aclStateNew|aclStateInvalid, true)}},
	{Name: "resume-in", Rules: []ACLRuleSpec{
		stateTerm("any", aclStateEstablished|aclStateNew|aclStateInvalid, true)}},
	{Name: "pickup", Rules: []ACLRuleSpec{
		stateTerm("est", aclStateEstablished, true),
		stateTerm("inv", aclStateInvalid, true)}},
	{Name: "server", Rules: []ACLRuleSpec{
		stateTerm("est", aclStateEstablished, true),
		stateDport("new80", 80)}},
	{Name: "all", Rules: []ACLRuleSpec{anyRule("all", true)}},
	{Name: "none", Rules: []ACLRuleSpec{anyRule("none", false)}},
}

// stateDport permits a new TCP connection to one port.
func stateDport(name string, port uint16) ACLRuleSpec {
	r := stateTerm(name, aclStateNew, true)
	r.Proto, r.DPLo, r.DPHi, r.MatchDP = protoTCP, port, port, true
	return r
}

func aclIn(names ...string) ACLAttach  { return ACLAttach{Ingress: names} }
func aclOut(names ...string) ACLAttach { return ACLAttach{Egress: names} }

var trackBoth = map[uint16]bool{0: true, 1: true}

// elsewhere is an output filter on the interface that carries no traffic.
func elsewhere(a map[uint16]ACLAttach) map[uint16]ACLAttach {
	a[2] = aclOut("open")
	return a
}

type admitRig struct {
	t  *testing.T
	dp *Dataplane
	h  *FlowHandle
}

// admitForwarder is the router, with extra nodes after the input features.
func admitForwarder(pre ...Feature) *Dataplane {
	return admitRouter(append([]Feature{{Name: "acl-input", Fn: AclInputFn},
		{Name: "nat44", Fn: Nat44Fn}, LBFeature(), LBRevFeature()}, pre...))
}

// admitForwarderWith has a node between acl-input and nat44.
func admitForwarderWith(f Feature) *Dataplane {
	return admitRouter([]Feature{{Name: "acl-input", Fn: AclInputFn}, f,
		{Name: "nat44", Fn: Nat44Fn}, LBFeature(), LBRevFeature()})
}

func admitRouter(v4 []Feature) *Dataplane {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features:       v4,
		IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn}},
		IPv6Features:       []Feature{{Name: "acl6-input", Fn: AclInput6Fn}},
		IPv6OutputFeatures: []Feature{{Name: "acl6-output", Fn: AclOutput6Fn}}})
	for i := uint16(0); i < 3; i++ {
		dp.SetPortMAC(i, [6]byte{0x02, 0, 0, 0, 0, byte(i + 1)})
	}
	dp.AddNeighborStatic(0, aLan, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(1, aWan, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0a000000, 24, aLan, 0)
	dp.AddRouteV4(0xcb007100, 24, aWan, 1)
	dp.AddNeighbor6Static(0, lanSrc6, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighbor6Static(1, wanDst6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(lanSrc6, 128, lanSrc6, 0)
	dp.AddRoute6(wanDst6, 128, wanDst6, 1)
	return dp
}

func admitACL(track map[uint16]bool, at map[uint16]ACLAttach) ACLConfig {
	return ACLConfig{MaxIf: 2, HasIn: true, HasOut: true, Filters: admitFilters, TrackAll: track,
		TrackFlows: len(track) != 0, Attach: at}
}

func newAdmitRig(t *testing.T, track map[uint16]bool, at map[uint16]ACLAttach) *admitRig {
	t.Helper()
	dp := admitForwarder()
	dp.SetACL(admitACL(track, at))
	h := NewFlowTable(4096, 1_000_000)
	dp.InitFlowsFromHandle(h)
	return &admitRig{t: t, dp: dp, h: h}
}

// send puts one packet in on a port and checks whether it comes out.
func (r *admitRig) send(what string, port uint16, pkt []byte, pass bool) []byte {
	r.t.Helper()
	o, _ := inject(r.t, r.dp, port, pkt)
	if (o != nil) != pass {
		r.t.Fatalf("%s: passed %v, want %v (drops %v)", what, o != nil, pass, r.dp.Drops)
	}
	return o
}

// hits checks one term's counter.
func (r *admitRig) hits(what, filter, term string, want uint64) {
	r.t.Helper()
	if got := termHits(r.t, r.dp, filter, term); got != want {
		r.t.Fatalf("%s: %s/%s matched %d packets, want %d", what, filter, term, got, want)
	}
}

// admitFam is a pair of hosts in one family.
type admitFam struct {
	name string
	out  func(sp, dp uint16) []byte              // inside to outside, UDP
	back func(sp, dp uint16) []byte              // outside to inside, UDP
	tout func(sp, dp uint16, flags uint8) []byte // the same, TCP
	tbck func(sp, dp uint16, flags uint8) []byte
}

func admitTCP6(src, dst IP6, sp, dp uint16, flags uint8) []byte {
	b := make([]byte, 20)
	binary.BigEndian.PutUint16(b, sp)
	binary.BigEndian.PutUint16(b[2:], dp)
	b[12], b[13] = 0x50, flags
	return mkV6(0, src, dst, protoTCP, b, 64)
}

var admitFams = []admitFam{
	{"IPv4",
		func(s, d uint16) []byte { return mkUDPPol(aLan, aWan, s, d) },
		func(s, d uint16) []byte { return mkUDPPol(aWan, aLan, s, d) },
		func(s, d uint16, f uint8) []byte { return mkTCPFlagsPkt(aLan, aWan, s, d, f) },
		func(s, d uint16, f uint8) []byte { return mkTCPFlagsPkt(aWan, aLan, s, d, f) }},
	{"IPv6",
		func(s, d uint16) []byte { return mkV6UDP(lanSrc6, wanDst6, s, d, nil) },
		func(s, d uint16) []byte { return mkV6UDP(wanDst6, lanSrc6, s, d, nil) },
		func(s, d uint16, f uint8) []byte { return admitTCP6(lanSrc6, wanDst6, s, d, f) },
		func(s, d uint16, f uint8) []byte { return admitTCP6(wanDst6, lanSrc6, s, d, f) }},
}

func eachFam(t *testing.T, fn func(t *testing.T, f admitFam)) {
	for _, f := range admitFams {
		t.Run(f.name, func(t *testing.T) { fn(t, f) })
	}
}

// routeAll is a forwarding policy that steers nothing and so only tracks.
func routeAll(dp *Dataplane, ifs ...uint16) {
	at := map[uint16]string{}
	for _, i := range ifs {
		at[i] = "p"
	}
	dp.SetForwarding(FwdConfig{Policies: []FwdPolicySpec{{Name: "p",
		Rules: []ACLRuleSpec{{Name: "fib", Proto: aclAnyProto}}, Groups: []int32{-1}}}, Attach: at, MaxIf: 2})
}

// An input that tracks makes the record, and the very first packet of an
// unsolicited connection finds it at the output. It is not established by that.
func TestAdmitObservationIsNotAPermit(t *testing.T) {
	for _, tc := range []struct {
		name string
		rig  func(t *testing.T) *admitRig
	}{
		{"system flows", func(t *testing.T) *admitRig {
			return newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est")})
		}},
		{"a forwarding policy", func(t *testing.T) *admitRig {
			r := newAdmitRig(t, nil, map[uint16]ACLAttach{0: aclOut("est")})
			routeAll(r.dp, 0, 1)
			return r
		}},
		{"a stateful input filter that permits it", func(t *testing.T) *admitRig {
			return newAdmitRig(t, nil, map[uint16]ACLAttach{0: aclOut("est"), 1: aclIn("open-in")})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachFam(t, func(t *testing.T, f admitFam) {
				r := tc.rig(t)
				for i := 0; i < 3; i++ {
					r.send(fmt.Sprintf("unsolicited packet %d", i+1), 1, f.back(1000, 53), false)
				}
				r.hits("after the refusals", "est", "est", 0)
				// The record is kept, and counts what was refused.
				if f := oneFlow(t, r.h); f.Packets != 3 {
					t.Fatalf("the refused conversation's record counts %d packets, want 3", f.Packets)
				}
			})
		})
	}
}

// admitFrame sends several packets as one vector and returns how many left.
func admitFrame(t *testing.T, dp *Dataplane, ports []uint16, pkts [][]byte) int {
	t.Helper()
	f := dp.GetFrame()
	for i, pkt := range pkts {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), ports[i])
		f.Buffers[i] = id
		f.N++
	}
	n := 0
	dp.TxHook = func(BufferID, *PacketBuffer, []byte) { n++ }
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	dp.TxHook = nil
	return n
}

// Two hosts that open towards each other on the same ports, in one vector:
// both inputs have seen both directions before either output looks. Neither
// output permits an opening, so neither packet leaves.
func TestAdmitOppositeOpenersInOneVector(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("est")})
		for i := 0; i < 2; i++ {
			if n := admitFrame(t, r.dp, []uint16{0, 1}, [][]byte{f.out(123, 123), f.back(123, 123)}); n != 0 {
				t.Fatalf("vector %d: %d of two opposite openers left, want none", i+1, n)
			}
		}
		r.hits("opposite openers", "est", "est", 0)
	})
}

// The same on two workers that share the table: each is held between its input
// and its output until the other has been through its input as well.
func TestAdmitOppositeOpenersOnTwoWorkers(t *testing.T) {
	h := NewFlowTable(4096, 1_000_000)
	var seen sync.WaitGroup
	gate := Feature{Name: "gate", Fn: func(dp *Dataplane, n *Node, in *Frame) {
		seen.Done()
		seen.Wait()
		var nexts [MaxFrame]uint8
		dp.EnqueueByNext(n, in, &nexts)
	}}
	var w [2]*Dataplane
	for i := range w {
		w[i] = admitForwarder(gate)
		w[i].SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("est")}))
		w[i].InitFlowsFromHandle(h)
	}
	for round := 0; round < 50; round++ {
		port := uint16(1000 + round)
		pkts := [2][]byte{mkUDPPol(aLan, aWan, port, port), mkUDPPol(aWan, aLan, port, port)}
		seen.Add(2)
		var left [2]int
		var wg sync.WaitGroup
		for i := range w {
			wg.Add(1)
			go func() {
				defer wg.Done()
				left[i] = admitFrame(t, w[i], []uint16{uint16(i)}, [][]byte{pkts[i]})
			}()
		}
		wg.Wait()
		if left != [2]int{} {
			t.Fatalf("round %d: %v packets left, want none", round, left)
		}
	}
	if got := termHits(t, w[0], "est", "est") + termHits(t, w[1], "est", "est"); got != 0 {
		t.Fatalf("%d packets were taken as established", got)
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("flow table: %+v", v)
	}
}

// Two workers create, permit and refuse the same conversations at once. Run
// with the race detector; what is asserted is what must hold for every
// interleaving.
func TestAdmitConcurrentPermitAndRefusal(t *testing.T) {
	h := NewFlowTable(4096, 1_000_000)
	var w [2]*Dataplane
	for i := range w {
		w[i] = admitForwarder()
		// The inside may open, the outside may not.
		w[i].SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("est-out"), 1: aclOut("open")}))
		w[i].InitFlowsFromHandle(h)
	}
	for round := 0; round < 200; round++ {
		port := uint16(1000 + round)
		var wg sync.WaitGroup
		wg.Add(2)
		opened := 0
		go func() {
			defer wg.Done()
			opened = admitFrame(t, w[0], []uint16{0}, [][]byte{mkUDPPol(aLan, aWan, port, port)})
		}()
		go func() {
			defer wg.Done()
			admitFrame(t, w[1], []uint16{1}, [][]byte{mkUDPPol(aWan, aLan, port, port)})
		}()
		wg.Wait()
		if opened != 1 {
			t.Fatalf("round %d: the permitted opener did not leave", round)
		}
		// Whoever made the record, the opener has passed: from here on the
		// answer is established.
		if n := admitFrame(t, w[1], []uint16{1}, [][]byte{mkUDPPol(aWan, aLan, port, port)}); n != 1 {
			t.Fatalf("round %d: the answer to a permitted opener was refused", round)
		}
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("flow table: %+v", v)
	}
}

// A refusal leaves nothing behind that a later packet could use, in either
// direction.
func TestAdmitRefusedThenReverseThenRetry(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		for _, first := range []string{"inside", "outside"} {
			t.Run(first+" first", func(t *testing.T) {
				r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("est")})
				pkts := [][]byte{f.out(123, 123), f.back(123, 123)}
				a := 0
				if first == "outside" {
					a = 1
				}
				r.send("first", uint16(a), pkts[a], false)
				r.send("reverse", uint16(1-a), pkts[1-a], false)
				r.send("retry", uint16(a), pkts[a], false)
				r.send("reverse again", uint16(1-a), pkts[1-a], false)
				r.hits("refusals", "est", "est", 0)
			})
		}
	})
}

// A packet refused by a stateless output filter, or dropped because there is
// no route, has not passed.
func TestAdmitDroppedOnTheWayOut(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		t.Run("stateless refusal", func(t *testing.T) {
			// Input filters, not `system flows`: that makes every filter a
			// tracked one, and this is about one that is not.
			r := newAdmitRig(t, nil, map[uint16]ACLAttach{
				0: {Ingress: []string{"open-in"}, Egress: []string{"est"}},
				1: {Ingress: []string{"open-in"}, Egress: []string{"none"}}})
			r.send("opener", 0, f.out(123, 123), false)
			r.hits("opener", "none", "none", 1)
			r.send("reverse", 1, f.back(123, 123), false)
			r.hits("reverse", "est", "est", 0)
		})
		t.Run("no route", func(t *testing.T) {
			r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est")})
			dst4, dst6 := uint32(0xc6336409), wanDst6
			dst6[3] = 0xb9
			o, b := mkUDPPol(aLan, dst4, 123, 123), mkUDPPol(dst4, aLan, 123, 123)
			if f.name == "IPv6" {
				o, b = mkV6UDP(lanSrc6, dst6, 123, 123, nil), mkV6UDP(dst6, lanSrc6, 123, 123, nil)
			}
			r.send("opener", 0, o, false)
			if r.dp.Drops[ErrNoRoute] != 1 {
				t.Fatalf("setup: the opener was not dropped for want of a route: %v", r.dp.Drops)
			}
			r.send("reverse", 1, b, false)
			r.hits("reverse", "est", "est", 0)
		})
	})
}

// Hosts that use one fixed port on both sides (NTP, IKE). The outside speaks
// first and is refused; when the inside then opens the same tuple, the record
// of the refused attempt must not stand in its way.
func TestAdmitFixedPortsAfterARefusal(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est-out"), 1: aclOut("open")})
		r.send("outside opens", 1, f.back(123, 123), false)
		r.send("inside opens", 0, f.out(123, 123), true)
		r.hits("inside opens", "open", "new", 1)
		r.hits("inside opens", "open", "est", 0)
		r.send("the answer", 1, f.back(123, 123), true)
		r.hits("the answer", "est-out", "est", 1)
		r.send("inside again", 0, f.out(123, 123), true)
		r.hits("inside again", "open", "est", 1)
		if n := r.h.Stats().Active; n != 1 {
			t.Fatalf("%d records, want one conversation", n)
		}
	})
}

// An interface admits what leaves by it with no output filter, a stateless one
// or a stateful one: none of the conversations below may stay a new one
// because the interface it leaves by has no state term to ask.
func TestAdmitWhateverFilterTheOutputHas(t *testing.T) {
	for _, tc := range []struct {
		name  string
		track map[uint16]bool
		at    map[uint16]ACLAttach
	}{
		{"no output filter on the exit", trackBoth, map[uint16]ACLAttach{0: aclOut("est-out")}},
		{"no output filter on the exit, input filters", nil, map[uint16]ACLAttach{
			0: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}}, 1: aclIn("est")}},
		{"a stateless output filter", nil, map[uint16]ACLAttach{
			0: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}},
			1: {Ingress: []string{"est"}, Egress: []string{"all"}}}},
		{"a stateful output filter", nil, map[uint16]ACLAttach{
			0: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}},
			1: {Ingress: []string{"est"}, Egress: []string{"open"}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eachFam(t, func(t *testing.T, f admitFam) {
				r := newAdmitRig(t, tc.track, tc.at)
				r.send("opener", 0, f.out(7000, 53), true)
				r.send("answer", 1, f.back(53, 7000), true)
				r.hits("answer", "est-out", "est", 1)
				if tc.at[1].Ingress != nil {
					r.hits("answer", "est", "est", 1)
				}
				r.send("second request", 0, f.out(7000, 53), true)
				if tc.at[0].Ingress != nil {
					r.hits("both requests", "open-in", "new", 1)
					r.hits("both requests", "open-in", "est", 1)
				}
				// TCP, where a packet that is not established is invalid.
				r.send("SYN", 0, f.tout(40000, 443, tcpFlagSYN), true)
				r.send("SYN-ACK", 1, f.tbck(443, 40000, tcpFlagSYN|tcpFlagACK), true)
				r.send("ACK", 0, f.tout(40000, 443, tcpFlagACK), true)
				r.send("data", 1, f.tbck(443, 40000, tcpFlagACK), true)
			})
		})
	}
}

// The control, and the pattern the documentation shows: filters on input only.
func TestAdmitInputFiltersOnly(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		r := newAdmitRig(t, nil, map[uint16]ACLAttach{0: aclIn("open-in"), 1: aclIn("est")})
		r.send("unsolicited", 1, f.back(1000, 53), false)
		// Three requests in one vector: the input is the last filter there
		// is, so the first admits the others.
		pkts := [][]byte{f.out(7000, 53), f.out(7000, 53), f.out(7000, 53)}
		if n := admitFrame(t, r.dp, []uint16{0, 0, 0}, pkts); n != 3 {
			t.Fatalf("%d of three requests left", n)
		}
		r.hits("requests", "open-in", "new", 1)
		r.hits("requests", "open-in", "est", 2)
		r.send("answer", 1, f.back(53, 7000), true)
		r.hits("answer", "est", "est", 1)
	})
}

// With no output filter on the router the input admits, but only what the
// forwarding policy lets through as well.
func TestAdmitForwardingPolicyDrop(t *testing.T) {
	drop := func(dp *Dataplane, f admitFam, live bool) {
		dp.SetForwarding(FwdConfig{
			Groups: []FwdGroupSpec{{Name: "g", FallbackDrop: true, Members: []FwdMemberSpec{
				{ID: fwdMemberBase, NextHop: aWan, NextHop6: wanDst6, V6: f.name == "IPv6", IfID: 1, Weight: 1, Live: live, Eligible: live}}}},
			Policies: []FwdPolicySpec{{Name: "p", Rules: []ACLRuleSpec{{Name: "all", Proto: aclAnyProto}}, Groups: []int32{0}}},
			Attach:   map[uint16]string{0: "p"}, MaxIf: 2})
	}
	eachFam(t, func(t *testing.T, f admitFam) {
		r := newAdmitRig(t, nil, map[uint16]ACLAttach{0: aclIn("open-in"), 1: aclIn("est")})
		drop(r.dp, f, false)
		r.send("opener with no path", 0, f.out(7000, 53), false)
		if r.dp.Drops[ErrNoForwardingMember] != 1 {
			t.Fatalf("setup: not the policy's drop: %v", r.dp.Drops)
		}
		r.send("reverse of a dropped opener", 1, f.back(53, 7000), false)
		r.hits("reverse", "est", "est", 0)
		drop(r.dp, f, true)
		r.send("opener with a path", 0, f.out(7000, 53), true)
		r.hits("opener", "open-in", "new", 2)
		// A SYN the policy lets through opens the connection.
		r.send("SYN", 0, f.tout(40000, 443, tcpFlagSYN), true)
		r.send("its retransmission", 0, f.tout(40000, 443, tcpFlagSYN), true)
		r.hits("the SYN", "open-in", "new", 3)
		r.hits("its retransmission", "open-in", "est", 1)
		r.send("answer", 1, f.back(53, 7000), true)
		r.hits("answer", "est", "est", 1)
	})
}

// TCP: what is not established and not a SYN is invalid, at the input and at
// the output, whether a record exists or not.
func TestAdmitTCP(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		t.Run("an ACK opens nothing", func(t *testing.T) {
			r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{1: aclOut("open")})
			for i := uint64(1); i <= 2; i++ { // the second finds the record
				r.send("bare ACK", 0, f.tout(40000, 443, tcpFlagACK), false)
				r.hits("bare ACK", "open", "inv", i)
			}
			r.hits("bare ACK", "open", "new", 0)
		})
		t.Run("a filter may pick up a connection in the middle", func(t *testing.T) {
			r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("pickup")})
			r.send("ACK", 0, f.tout(40000, 443, tcpFlagACK), true)
			r.send("data back", 1, f.tbck(443, 40000, tcpFlagACK), true)
			r.send("data", 0, f.tout(40000, 443, tcpFlagACK), true)
			r.hits("the first", "pickup", "inv", 1)
			r.hits("the third", "pickup", "est", 1)
			r.hits("data back", "est", "est", 1)
		})
		t.Run("a connection", func(t *testing.T) {
			r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("open")})
			r.send("SYN", 0, f.tout(40000, 443, tcpFlagSYN), true)
			r.send("SYN again", 0, f.tout(40000, 443, tcpFlagSYN), true)
			r.hits("SYN and its retransmission", "open", "new", 1)
			r.hits("SYN and its retransmission", "open", "est", 1)
			r.send("SYN-ACK", 1, f.tbck(443, 40000, tcpFlagSYN|tcpFlagACK), true)
			r.send("ACK", 0, f.tout(40000, 443, tcpFlagACK), true)
			r.send("data", 1, f.tbck(443, 40000, tcpFlagACK), true)
			r.hits("the server's side", "est", "est", 2)
			r.hits("no segment", "open", "inv", 0)
		})
	})
}

// UDP that nobody answers: once one datagram has passed, the conversation is
// established in its own direction too.
func TestAdmitUnansweredUDP(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{1: aclOut("open")})
		for i := 0; i < 3; i++ {
			r.send("datagram", 0, f.out(7000, 53), true)
		}
		r.hits("three datagrams", "open", "new", 1)
		r.hits("three datagrams", "open", "est", 2)

		r = newAdmitRig(t, trackBoth, map[uint16]ACLAttach{1: aclOut("est")})
		for i := 0; i < 3; i++ {
			r.send("datagram", 0, f.out(7000, 53), false)
		}
		r.hits("three refused datagrams", "est", "est", 0)
	})
}

// A refused packet does not take back an admission.
func TestAdmitSurvivesARefusal(t *testing.T) {
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("open")})
	o, b := mkUDPPol(aLan, aWan, 7000, 53), mkUDPPol(aWan, aLan, 53, 7000)
	r.send("opener", 0, o, true)
	r.dp.SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("none"), 1: aclOut("none")}))
	r.send("answer, refused", 1, b, false)
	r.send("request, refused", 0, o, false)
	r.dp.SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("est")}))
	r.send("answer", 1, b, true)
	r.send("request", 0, o, true)
}

// Filters that come and go while a conversation lives.
func TestAdmitLiveFilterChange(t *testing.T) {
	o, b := mkUDPPol(aLan, aWan, 7000, 53), mkUDPPol(aWan, aLan, 53, 7000)
	t.Run("the first output filter", func(t *testing.T) {
		r := newAdmitRig(t, trackBoth, nil)
		r.send("opener", 0, o, true)
		r.dp.SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("est-out")}))
		r.send("answer", 1, b, true)
		r.hits("answer", "est", "est", 1)
		r.send("request", 0, o, true)
		r.hits("request", "est-out", "est", 1)
		r.send("another conversation", 0, mkUDPPol(aLan, aWan, 7001, 53), false)
	})
	t.Run("the last output filter", func(t *testing.T) {
		r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{1: aclOut("est")})
		r.send("opener, refused", 0, o, false)
		r.dp.SetACL(admitACL(trackBoth, nil))
		r.send("opener", 0, o, true)
		r.dp.SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("est-out")}))
		r.send("answer", 1, b, true)
		r.hits("answer", "est", "est", 1)
	})
	t.Run("another filter while the opener waits for a neighbor", func(t *testing.T) {
		r := newAdmitRig(t, trackBoth, elsewhere(map[uint16]ACLAttach{0: aclOut("est")}))
		const far = uint32(0xc6336409)
		r.dp.SetInterfaceAddr(1, 0xc6336401)
		r.dp.AddConnectedV4(0xc6336400, 24, 1)
		// What leaves now is an ARP request; the packet is parked.
		inject(t, r.dp, 0, mkUDPPol(aLan, far, 7000, 53))
		r.dp.SetACL(admitACL(trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 2: aclOut("all")}))
		sent := false
		r.dp.TxHook = func(_ BufferID, _ *PacketBuffer, p []byte) {
			sent = sent || binary.BigEndian.Uint16(p[12:]) == EtherTypeIPv4
		}
		r.dp.AddNeighborStatic(1, far, [6]byte{2, 2, 2, 2, 2, 8})
		r.dp.RunPending()
		r.dp.TxHook = nil
		if !sent {
			t.Fatal("setup: the parked packet was not released")
		}
		r.send("answer", 1, mkUDPPol(far, aLan, 53, 7000), true)
	})
}

// A record that ends takes its admission with it: cleared or idle, the
// conversation has to open again.
func TestAdmitEndsWithTheRecord(t *testing.T) {
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("open")})
	now := int64(1_000_010)
	r.dp.Clock = func() time.Time { return time.Unix(now, 0) }
	o, b := mkUDPPol(aLan, aWan, 7000, 53), mkUDPPol(aWan, aLan, 53, 7000)
	r.send("opener", 0, o, true)
	r.send("answer", 1, b, true)
	r.h.Clear(FlowFilter{}, now)
	r.send("answer to a cleared conversation", 1, b, false)
	r.send("opener", 0, o, true)
	r.hits("two openers", "open", "new", 2)
	r.send("answer", 1, b, true)
	for i := 0; i < 400; i++ {
		now++
		r.h.SweepControlPlane(now)
	}
	if n := r.h.Stats().Active; n != 0 {
		t.Fatalf("setup: %d flows after 400 idle seconds", n)
	}
	r.send("answer to an idle conversation", 1, b, false)
}

// The record goes between the input and the output: the packet still leaves,
// and nothing is left admitted that no packet admitted.
func TestAdmitRecordClearedInBetween(t *testing.T) {
	for _, exit := range []string{"", "all", "open"} {
		t.Run("exit filter "+exit, func(t *testing.T) {
			h := NewFlowTable(4096, 1_000_000)
			clearing := true
			dp := admitForwarder(Feature{Name: "clear", Fn: func(dp *Dataplane, n *Node, in *Frame) {
				if clearing {
					h.Clear(FlowFilter{}, dp.now().Unix())
				}
				var nexts [MaxFrame]uint8
				dp.EnqueueByNext(n, in, &nexts)
			}})
			at := map[uint16]ACLAttach{0: {Ingress: []string{"open-in"}, Egress: []string{"est"}}}
			if exit != "" {
				at[1] = aclOut(exit)
			}
			dp.SetACL(admitACL(nil, at))
			dp.InitFlowsFromHandle(h)
			r := &admitRig{t: t, dp: dp, h: h}
			r.send("opener", 0, mkUDPPol(aLan, aWan, 7000, 53), true)
			clearing = false
			// A stateful output filter makes the record itself. Without one
			// the conversation is unknown until its next packet.
			r.send("answer", 1, mkUDPPol(aWan, aLan, 53, 7000), exit == "open")
			r.send("next request", 0, mkUDPPol(aLan, aWan, 7000, 53), true)
			r.send("answer", 1, mkUDPPol(aWan, aLan, 53, 7000), true)
			if v := h.Verify(); len(v) != 0 {
				t.Fatalf("flow table: %+v", v)
			}
		})
	}
}

// ---- paths that do not visit the output filter nodes ----

func TestAdmitThroughGRE(t *testing.T) {
	const far = uint32(0xc0a80209) // behind the tunnel
	far6 := mkIP6(0x2001, 0x0db8, 9)
	r := newAdmitRig(t, nil, elsewhere(map[uint16]ACLAttach{0: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}}}))
	r.dp.SetInterfaceAddr(1, 0xcb007101)
	tun := r.dp.AddGRETunnel(0xcb007101, aWan, GREOptions{})
	r.dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tun)
	r.dp.AddRouteViaGRE6(0, far6, 64, tun)
	c := admitACL(nil, elsewhere(map[uint16]ACLAttach{
		0: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}}, tun: aclIn("est")}))
	c.MaxIf = tun
	r.dp.SetACL(c)
	encap := func(inner []byte, proto uint16) []byte {
		g := make([]byte, 4, 4+len(inner))
		binary.BigEndian.PutUint16(g[2:], proto)
		return mkIP4([6]byte{2, 0, 0, 0, 0, 2}, [6]byte{2, 2, 2, 2, 2, 9}, 0, aWan, 0xcb007101, greProto,
			append(g, inner[EthHeaderLen:]...))
	}
	r.send("unsolicited", 1, encap(mkUDPPol(far, aLan, 53, 7000), EtherTypeIPv4), false)
	r.send("IPv4 opener", 0, mkUDPPol(aLan, far, 7000, 53), true)
	r.send("IPv4 answer", 1, encap(mkUDPPol(far, aLan, 53, 7000), EtherTypeIPv4), true)
	r.send("IPv6 opener", 0, mkV6UDP(lanSrc6, far6, 7000, 53, nil), true)
	r.send("IPv6 answer", 1, encap(mkV6UDP(far6, lanSrc6, 53, 7000, nil), EtherTypeIPv6), true)
	r.hits("answers at the tunnel", "est", "est", 2)
	r.hits("answers at the inside", "est-out", "est", 2)
}

// What leaves by a GRE tunnel over IPv6 is admitted.
func TestAdmitIntoAGREOverIPv6Tunnel(t *testing.T) {
	const far = uint32(0xc0a80209)
	far6 := mkIP6(0x2001, 0x0db8, 9)
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est-out")})
	local := wanDst6
	local[15] = 1
	r.dp.SetInterfaceAddr6(1, local)
	tun := r.dp.AddGRETunnel6(local, wanDst6, GREOptions{})
	r.dp.AddRouteViaGRE4(0, 0xc0a80200, 24, tun)
	r.dp.AddRouteViaGRE6(0, far6, 64, tun)
	r.send("IPv4 opener", 0, mkUDPPol(aLan, far, 7000, 53), true)
	r.send("IPv6 opener", 0, mkV6UDP(lanSrc6, far6, 7000, 53, nil), true)
	// The answers come in by the outside itself: the question is only whether
	// the conversations were admitted.
	r.send("IPv4 answer", 1, mkUDPPol(far, aLan, 53, 7000), true)
	r.send("IPv6 answer", 1, mkV6UDP(far6, lanSrc6, 53, 7000, nil), true)
	r.hits("answers", "est-out", "est", 2)
}

// A userspace tunnel (WireGuard, Tailscale) is a port of its own: packets
// leave by the output filter nodes, and arrive as bare IP.
func TestAdmitThroughAUserspaceTunnel(t *testing.T) {
	const far = uint32(0x64400009)
	far6 := mkIP6(0x2001, 0x0db8, 9)
	r := newAdmitRig(t, nil, nil)
	tun := r.dp.AddTunnelInterface([6]byte{2, 0, 0, 0, 7, 1})
	r.dp.AddConnectedViaTunnel4(far&^0xff, 24, tun)
	r.dp.AddConnectedViaTunnel6(far6, 64, tun)
	c := admitACL(nil, elsewhere(map[uint16]ACLAttach{
		0: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}}, tun: aclIn("est")}))
	c.MaxIf = tun
	r.dp.SetACL(c)
	arrive := func(frame []byte) (n int) {
		r.dp.TxHook = func(BufferID, *PacketBuffer, []byte) { n++ }
		b := r.dp.BeginTunnelRx(tun)
		b.Add(frame[EthHeaderLen:])
		b.Flush()
		r.dp.RunPending()
		r.dp.TxHook = nil
		return n
	}
	if n := arrive(mkUDPPol(far, aLan, 53, 7000)); n != 0 {
		t.Fatal("an unsolicited packet arrived")
	}
	r.send("IPv4 opener", 0, mkUDPPol(aLan, far, 7000, 53), true)
	r.send("IPv6 opener", 0, mkV6UDP(lanSrc6, far6, 7000, 53, nil), true)
	if n := arrive(mkUDPPol(far, aLan, 53, 7000)); n != 1 {
		t.Fatalf("the IPv4 answer did not arrive (drops %v)", r.dp.Drops)
	}
	if n := arrive(mkV6UDP(far6, lanSrc6, 53, 7000, nil)); n != 1 {
		t.Fatalf("the IPv6 answer did not arrive (drops %v)", r.dp.Drops)
	}
	r.hits("answers at the tunnel", "est", "est", 2)
	r.hits("answers at the inside", "est-out", "est", 2)
}

// A fragmented datagram: the first piece has the ports and admits, the later
// ones are known to no table and stay new.
func TestAdmitFirstFragment(t *testing.T) {
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("open")})
	r.send("first piece", 0, asFragment(mkUDPPol(aLan, aWan, 7000, 53), 0x4242, fragMF), true)
	r.send("later piece", 0, laterFragment(aLan, aWan, protoUDP, 0x4242, false), true)
	r.hits("two pieces", "open", "new", 2)
	r.send("answer", 1, mkUDPPol(aWan, aLan, 53, 7000), true)
	r.send("later piece of an answer", 1, laterFragment(aWan, aLan, protoUDP, 0x4343, false), false)
}

func TestAdmitThroughMPLS(t *testing.T) {
	const far = uint32(0x08080808)
	far6 := mkIP6(0x2001, 0x0db8, 9)
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est-out")})
	r.dp.SetInterfaceMpls(1, true)
	r.dp.AddRouteV4Labels(0x08080000, 16, aWan, 1, []uint32{16001})
	r.dp.AddRoute6Labels(far6, 64, wanDst6, 1, []uint32{16002})
	r.send("IPv4 opener", 0, mkUDPPol(aLan, far, 7000, 53), true)
	r.send("IPv4 answer", 1, mkUDPPol(far, aLan, 53, 7000), true)
	r.send("IPv6 opener", 0, mkV6UDP(lanSrc6, far6, 7000, 53, nil), true)
	r.send("IPv6 answer", 1, mkV6UDP(far6, lanSrc6, 53, 7000, nil), true)
	r.hits("answers", "est-out", "est", 2)
}

// A loopback pair between two tables: each side keeps a record of its own,
// and the first is admitted where the packet enters the cable.
func TestAdmitThroughALoopbackPair(t *testing.T) {
	r := newAdmitRig(t, nil, nil)
	dp := r.dp
	macA, macB := [6]byte{2, 0, 0, 0, 9, 0xa0}, [6]byte{2, 0, 0, 0, 9, 0xb0}
	a, b := dp.AddLoopbackPair(macA, macB)
	const far = uint32(0xc6336409)
	const nhA, nhB = uint32(0x0a090001), uint32(0x0a090002)
	dp.V4FibIndex(7)
	dp.BindInterfaceV4Fib(b, 7)
	dp.BindInterfaceV4Fib(2, 7)
	dp.AddNeighborStatic(a, nhB, macB)
	dp.AddRouteV4(0xc6336400, 24, nhB, a)
	dp.AddNeighborStatic(2, far, [6]byte{2, 2, 2, 2, 2, 8})
	dp.AddRouteV4(0xc6336400, 24, far, 2)
	dp.AddNeighborStatic(b, nhA, macA)
	dp.AddRouteV4(0x0a000000, 24, nhA, b)
	c := admitACL(map[uint16]bool{0: true, 1: true, 2: true, a: true, b: true},
		map[uint16]ACLAttach{0: aclOut("est-out")})
	c.MaxIf = b
	dp.SetACL(c)
	r.send("unsolicited", 2, mkUDPPol(far, aLan, 53, 7000), false)
	r.send("opener", 0, mkUDPPol(aLan, far, 7000, 53), true)
	r.send("answer", 2, mkUDPPol(far, aLan, 53, 7000), true)
	r.hits("answer", "est-out", "est", 1)
}

// An irb unit: routed into a bridge domain, past the output filter nodes.
func TestAdmitThroughABVI(t *testing.T) {
	for _, exit := range []string{"", "all", "open"} {
		t.Run("exit filter "+exit, func(t *testing.T) {
			r := newAdmitRig(t, nil, nil)
			r.dp.SetInterfaceL2Bridge(2, 1)
			bvi := r.dp.AddBVI(1, bviMAC)
			r.dp.BindInterfaceV4Fib(bvi, 0)
			const host = uint32(0xc6336409)
			r.dp.AddNeighborStatic(bvi, host, hostA)
			r.dp.AddRouteV4(0xc6336400, 24, host, bvi)
			at := map[uint16]ACLAttach{
				0:   {Ingress: []string{"open-in"}, Egress: []string{"est-out"}},
				bvi: {Ingress: []string{"est"}}}
			if exit != "" {
				at[bvi] = ACLAttach{Ingress: []string{"est"}, Egress: []string{exit}}
			}
			c := admitACL(nil, at)
			c.MaxIf = bvi
			r.dp.SetACL(c)
			back := func(sp, dp uint16) []byte {
				p := mkUDPPol(host, aLan, sp, dp)
				copy(p[0:6], bviMAC[:])
				copy(p[6:12], hostA[:])
				return p
			}
			r.send("unsolicited", 2, back(53, 7000), false)
			r.send("opener", 0, mkUDPPol(aLan, host, 7000, 53), true)
			r.send("answer", 2, back(53, 7000), true)
			r.hits("answer", "est", "est", 1)
			r.hits("answer", "est-out", "est", 1)
			// The opener was new where it came in.
			r.hits("opener", "open-in", "new", 1)
		})
	}
}

// A connection to the router itself leaves through no interface.
func TestAdmitToTheRouter(t *testing.T) {
	eachFam(t, func(t *testing.T, f admitFam) {
		r := newAdmitRig(t, nil, elsewhere(map[uint16]ACLAttach{1: aclIn("open-in")}))
		self6 := wanDst6
		self6[15] = 1
		r.dp.SetInterfaceAddr(1, 0xcb007101)
		r.dp.SetInterfaceAddr6(1, self6)
		mk := func(flags uint8) []byte {
			if f.name == "IPv6" {
				return admitTCP6(wanDst6, self6, 40000, 179, flags)
			}
			return mkTCPFlagsPkt(aWan, 0xcb007101, 40000, 179, flags)
		}
		stack := &recordingStack{}
		r.dp.SetLocalStack(stack)
		for _, fl := range []uint8{tcpFlagSYN, tcpFlagACK, tcpFlagACK} {
			inject(t, r.dp, 1, mk(fl))
		}
		if got := len(stack.pkts); got != 3 {
			t.Fatalf("the router was handed %d of three segments (drops %v)", got, r.dp.Drops)
		}
		r.hits("SYN", "open-in", "new", 1)
		r.hits("the rest", "open-in", "est", 2)
	})
}

// A super-frame that is cut up on the way out admits its conversation like a
// packet.
func TestAdmitSegmentedSuperFrame(t *testing.T) {
	r := newAdmitRig(t, trackBoth, map[uint16]ACLAttach{0: aclOut("est-out")})
	pay := make([]byte, 3000)
	pkt := make([]byte, EthHeaderLen+IPv4HeaderLen+20+len(pay))
	copy(pkt, mkTCPFlagsPkt(aLan, aWan, 40000, 443, tcpFlagSYN))
	ip := pkt[EthHeaderLen:]
	binary.BigEndian.PutUint16(ip[2:], uint16(len(pkt)-EthHeaderLen))
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:], ChecksumIPv4(ip[:IPv4HeaderLen]))
	ip[IPv4HeaderLen+12] = 0x50
	outs, _ := injectGSOChain(t, r.dp, 0, pkt, gsoTypeTCPv4, 1400, EthHeaderLen+IPv4HeaderLen+20, EthHeaderLen+IPv4HeaderLen)
	if len(outs) < 2 {
		t.Fatalf("setup: %d segments left (drops %v)", len(outs), r.dp.Drops)
	}
	r.send("answer", 1, mkTCPFlagsPkt(aWan, aLan, 443, 40000, tcpFlagACK), true)
	r.hits("answer", "est-out", "est", 1)
}

// A TCP connection whose record is lost, by `clear flows`, or because the
// daemon started again with an empty table. What comes next is a segment
// without a SYN and without a connection: invalid, wherever a filter asks. It
// goes on where no filter asks, where a filter permits invalid, and also once
// a segment has left through an interface that does not ask.
//
// The two outcomes are for the client and for the server being the first to
// send: that end, the same again, the other end, the first again. P has left, D
// was dropped.
func TestAdmitTCPThatLostItsRecord(t *testing.T) {
	io := func(in, out string) ACLAttach { return ACLAttach{Ingress: []string{in}, Egress: []string{out}} }
	for _, tc := range []struct {
		name   string
		track  map[uint16]bool
		at     map[uint16]ACLAttach
		client string
		server string
	}{
		{"system flows, no filters", trackBoth, nil, "PPPP", "PPPP"},
		{"system flows, stateless output filters", trackBoth, map[uint16]ACLAttach{0: aclOut("all"), 1: aclOut("all")}, "PPPP", "PPPP"},
		{"system flows, stateful filters on both outputs", trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("open")}, "DDDD", "DDDD"},
		{"system flows, a stateful filter on the outside output", trackBoth, map[uint16]ACLAttach{1: aclOut("open")}, "DDPP", "PPPP"},
		{"system flows, a stateful filter on the inside output", trackBoth, map[uint16]ACLAttach{0: aclOut("est")}, "PPPP", "DDPP"},
		{"system flows, both, the outside output permits invalid", trackBoth, map[uint16]ACLAttach{0: aclOut("est"), 1: aclOut("resume")}, "PPPP", "DDPP"},
		{"input filters", nil, map[uint16]ACLAttach{0: aclIn("open-in"), 1: aclIn("est")}, "DDDD", "DDDD"},
		{"input filters, the inside input permits invalid", nil, map[uint16]ACLAttach{0: aclIn("resume"), 1: aclIn("est")}, "PPPP", "DDPP"},
		{"input and output filters", nil, map[uint16]ACLAttach{0: io("open-in", "est-out"), 1: io("est", "open")}, "DDDD", "DDDD"},
		{"input and output filters, the inside input permits invalid", nil, map[uint16]ACLAttach{0: io("resume", "est-out"), 1: io("est", "open")}, "DDDD", "DDDD"},
		{"input and output filters, the outside output permits invalid", nil, map[uint16]ACLAttach{0: io("open-in", "est-out"), 1: io("est", "resume")}, "DDDD", "DDDD"},
		{"input and output filters, both on the way out permit invalid", nil, map[uint16]ACLAttach{0: io("resume", "est-out"), 1: io("est", "resume")}, "PPPP", "DDPP"},
	} {
		for _, lost := range []string{"clear flows", "a restart"} {
			for _, first := range []string{"client", "server"} {
				t.Run(tc.name+", "+lost+", "+first+" first", func(t *testing.T) {
					r := newAdmitRig(t, tc.track, tc.at)
					pkt := map[string]func(uint8) ([]byte, uint16){
						"client": func(f uint8) ([]byte, uint16) { return mkTCPFlagsPkt(aLan, aWan, 40000, 443, f), 0 },
						"server": func(f uint8) ([]byte, uint16) { return mkTCPFlagsPkt(aWan, aLan, 443, 40000, f), 1 },
					}
					send := func(who string, flags uint8) string {
						p, port := pkt[who](flags)
						if o, _ := inject(t, r.dp, port, p); o != nil {
							return "P"
						}
						return "D"
					}
					other := "server"
					want := tc.client
					if first == "server" {
						other, want = "client", tc.server
					}
					open := send("client", tcpFlagSYN) + send("server", tcpFlagSYN|tcpFlagACK) + send("client", tcpFlagACK)
					if open != "PPP" {
						t.Fatalf("setup: the connection did not open: %s", open)
					}
					if lost == "clear flows" {
						r.h.Clear(FlowFilter{}, r.dp.now().Unix())
					} else {
						r = newAdmitRig(t, tc.track, tc.at)
					}
					got := send(first, tcpFlagACK) + send(first, tcpFlagACK) + send(other, tcpFlagACK) + send(first, tcpFlagACK)
					if got != want {
						t.Fatalf("%s, want %s", got, want)
					}
				})
			}
		}
	}
}
