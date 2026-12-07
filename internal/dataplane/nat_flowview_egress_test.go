package dataplane

// A stateful filter on the way OUT of a `nat outside` interface.
//
// acl-output runs after nat44, so the packet it is handed already carries the
// pool address and the external port. The flow table keys the conversation by
// the subscriber's tuple, which the ingress filter created a moment earlier.
// Looked up as it stands on the wire the packet finds nothing: the filter read
// every outbound packet of a live conversation as `new`, and committed a
// second flow record under the pool address.
//
// The unit tests pin the resolver; the end-to-end ones at the bottom run the
// whole graph (acl-input, nat44, acl-output) over a flow table and count
// records and term hits.

import (
	"encoding/binary"
	"testing"
)

// srcViewOf runs the source-side resolver over a translated frame the way the
// egress ACL node does.
func srcViewOf(dp *Dataplane, pkt []byte) natInsideView {
	l3 := EthHeaderLen
	ihl := int(pkt[l3]&0x0f) * 4
	return dp.natSourceViewFor(pkt, l3, ihl, pkt[l3+9])
}

// keyOf builds the flow key the ACL node would build for pkt under view nv.
func keyOf(t *testing.T, pkt []byte, nv natInsideView) sessKey {
	t.Helper()
	l3, ihl := EthHeaderLen, IPv4HeaderLen
	proto := pkt[l3+9]
	var pf pktFields
	if proto == protoICMP {
		pf.hasICMP, pf.icmpType = true, pkt[l3+ihl]
	} else {
		parseL4For(t, pkt, l3, ihl, &pf)
	}
	k, ok := flowKeyFor(pkt, l3, ihl, proto, 0, &pf, nv)
	if !ok {
		t.Fatalf("no flow key for %x", pkt[l3:l3+ihl+8])
	}
	return k
}

// The property the fix exists for: the translated packet, seen through the
// source view, has the key the untranslated packet had at ingress. Identical,
// not mirrored: it is the same packet a few nodes later.
func TestNATSourceViewKeyEqualsIngressKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		pkt  func() []byte
	}{
		{"tcp", func() []byte { return mkTCP(lanHost, wanHost, 1234, 80) }},
		{"udp", func() []byte { return mkUDPPol(lanHost, wanHost, 5353, 53) }},
		{"icmp", func() []byte { return mkICMPEchoReq(lanHost, wanHost, 4321, 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp, _ := cgRig(t, 1024)
			want := keyOf(t, tc.pkt(), natInsideView{})

			out, _ := natInject(t, dp, 0, tc.pkt())
			if out == nil {
				t.Fatalf("outbound dropped: %v", dp.Drops)
			}
			if src := binary.BigEndian.Uint32(out[EthHeaderLen+12:]); src != natExt {
				t.Fatalf("setup: the packet left with source %08x, not the pool address", src)
			}
			v := srcViewOf(dp, out)
			if !v.valid || !v.onSrc {
				t.Fatalf("no source view for a translated packet of a live session: %+v", v)
			}
			if v.addr != lanHost || !v.hasPort {
				t.Fatalf("source view = %08x (hasPort %v), want %08x with a port", v.addr, v.hasPort, lanHost)
			}
			if got := keyOf(t, out, v); got != want {
				t.Fatalf("egress key %+v differs from the ingress key %+v: the egress filter would look up another conversation", got, want)
			}
			// Without the view the wire tuple is a different key. This is the
			// defect, and the reason the comparison above can fail at all.
			if got := keyOf(t, out, natInsideView{}); got == want {
				t.Fatal("the translated packet has the ingress key with no view: the test proves nothing")
			}
		})
	}
}

// The view carries the subscriber's port, not the wire's. Two sockets of one
// host share the pool address and must stay two conversations.
func TestNATSourceViewRestoresThePort(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	a, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 7000, 53))
	b, _ := natInject(t, dp, 0, mkUDPPol(lanHost, wanHost, 7001, 53))
	if a == nil || b == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	va, vb := srcViewOf(dp, a), srcViewOf(dp, b)
	if !va.valid || va.port != 7000 || !vb.valid || vb.port != 7001 {
		t.Fatalf("views = %+v and %+v, want ports 7000 and 7001", va, vb)
	}
	if keyOf(t, a, va) == keyOf(t, b, vb) {
		t.Fatal("two sockets resolved to one flow key")
	}

	// A second host on the same source port cannot keep it: its external port
	// differs from the one it sent from, which is the case where a view that
	// left the wire port in place would build the wrong key. (A lone socket is
	// usually given its own port number back, and would hide that.)
	orig := mkUDPPol(adfB, wanHost, 7000, 53)
	c, _ := natInject(t, dp, 0, mkUDPPol(adfB, wanHost, 7000, 53))
	if c == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	if _, _, ext, _ := tuple(c); ext == 7000 {
		t.Fatal("setup: the second host was given external port 7000 as well")
	}
	vc := srcViewOf(dp, c)
	if !vc.valid || vc.addr != adfB || vc.port != 7000 {
		t.Fatalf("view = %+v, want %08x:7000", vc, adfB)
	}
	if got, want := keyOf(t, c, vc), keyOf(t, orig, natInsideView{}); got != want {
		t.Fatalf("egress key %+v differs from the ingress key %+v", got, want)
	}
}

// A packet that is no session's outbound half does not resolve. It keeps its
// wire tuple and policy sees it for what it is.
func TestNATSourceViewRefusesWhatIsNotTranslated(t *testing.T) {
	dp, _ := cgRig(t, 1024)
	ext := extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 7000, 53))

	for _, tc := range []struct {
		name string
		pkt  []byte
	}{
		// The pool address with a port nobody was given.
		{"unallocated port", mkUDPPol(natExt, wanHost, ext+1, 53)},
		// The mapping exists, the session to this remote does not.
		{"other remote", mkUDPPol(natExt, 0xcb00710a, ext, 53)},
		{"other remote port", mkUDPPol(natExt, wanHost, ext, 54)},
		// A source nat44 never translated (transit, or the router's own).
		{"untranslated source", mkUDPPol(routerIP, wanHost, 7000, 53)},
		// The return half of the session, which the destination view owns.
		{"the return packet", mkUDPPol(wanHost, natExt, 53, ext)},
		// The same packet after nat44 restored it. Its tuple is the session's
		// inside key read backwards, which the store also finds; only a match
		// on the outside key is a translated source.
		{"the restored return", mkUDPPol(wanHost, lanHost, 53, 7000)},
		{"unknown echo id", mkICMPEchoReq(natExt, wanHost, 999, 1)},
	} {
		if v := srcViewOf(dp, tc.pkt); v.valid {
			t.Errorf("%s: resolved to %08x:%d", tc.name, v.addr, v.port)
		}
	}

	// No NAT at all.
	plain := NewForwarder(Config{Routes: -1, Outputs: 2})
	if v := srcViewOf(plain, mkUDPPol(natExt, wanHost, ext, 53)); v.valid {
		t.Errorf("a router with no NAT resolved a source view: %+v", v)
	}
}

// Static translations resolve the same way: the reply of a port-forwarded
// server leaves as the published address and port, and a 1:1 host leaves as
// its external address with its own port.
func TestNATSourceViewResolvesStatic(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP,
			ExtAddr: routerIP, ExtPort: 8080, IntAddr: lanHost, IntPort: 80}},
		Static: []NATStaticRule{{Name: "pin", Internal: 0x0a000006, External: natExt}},
	})

	// The server's reply as it leaves: published address, published port.
	v := srcViewOf(dp, mkTCP(routerIP, wanHost, 8080, 5555))
	if !v.valid || !v.onSrc || v.addr != lanHost || !v.hasPort || v.port != 80 {
		t.Fatalf("port-forward source view = %+v, want %08x:80", v, lanHost)
	}
	// Its key is the mirror of the key the inbound packet was tracked under at
	// the outside interface's ingress (through the destination view).
	in := mkTCP(wanHost, routerIP, 5555, 8080)
	inKey := keyOf(t, in, viewOf(dp, in))
	outKey := keyOf(t, mkTCP(routerIP, wanHost, 8080, 5555), v)
	if outKey.addrs.src != inKey.addrs.dst || outKey.addrs.dst != inKey.addrs.src ||
		outKey.srcPort() != inKey.dstPort() || outKey.dstPort() != inKey.srcPort() {
		t.Fatalf("reply key %+v is not the mirror of the request key %+v", outKey, inKey)
	}
	// A port that is not forwarded is not rewritten.
	if v := srcViewOf(dp, mkTCP(routerIP, wanHost, 8081, 5555)); v.valid {
		t.Fatalf("an unforwarded source port resolved: %+v", v)
	}

	// 1:1: the address changes, the port is the wire's.
	v = srcViewOf(dp, mkTCP(natExt, wanHost, 4444, 443))
	if !v.valid || !v.onSrc || v.addr != 0x0a000006 || !v.hasPort || v.port != 4444 {
		t.Fatalf("1:1 source view = %+v, want 0a000006:4444", v)
	}
	v = srcViewOf(dp, mkICMPEchoReq(natExt, wanHost, 77, 1))
	if !v.valid || v.addr != 0x0a000006 {
		t.Fatalf("1:1 source view for an echo = %+v", v)
	}
}

// Only a packet that came in on a `nat inside` interface and leaves on a `nat
// outside` one was source-translated. Everything else is a plain egress
// evaluation, including an id past the role table.
func TestNATEgressDir(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside, 3: natInside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})
	for _, tc := range []struct {
		out, in uint16
		want    aclDirection
	}{
		{1, 0, aclEgressTranslated},
		{1, 3, aclEgressTranslated},
		{0, 1, aclEgress},     // the return: destination already restored
		{1, 1, aclEgress},     // outside to outside (transit)
		{0, 3, aclEgress},     // inside to inside
		{1, 2, aclEgress},     // from an interface with no role
		{2, 0, aclEgress},     // to an interface with no role
		{1, 60000, aclEgress}, // arrival id past the table
		{60000, 0, aclEgress}, // egress id past the table
	} {
		if got := dp.natEgressDir(tc.out, tc.in); got != tc.want {
			t.Errorf("natEgressDir(out %d, in %d) = %d, want %d", tc.out, tc.in, got, tc.want)
		}
	}
	plain := NewForwarder(Config{Routes: -1, Outputs: 2})
	if got := plain.natEgressDir(1, 0); got != aclEgress {
		t.Errorf("no NAT: natEgressDir = %d, want aclEgress", got)
	}
}

// ---- end to end ----

// natFlowRig is cgRig with the four stateful filters an operator would write
// around a NAT, and a flow table:
//
//	if0 (inside)   ingress sub-out: new, established     egress sub-in: established
//	if1 (outside)  ingress pub-in:  established          egress pub-out: established (out-est), new (out-new)
//
// Every filter denies by default.
func natFlowRig(t *testing.T) (*Dataplane, *FlowHandle) {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{
			{Name: "acl-input", Fn: AclInputFn},
			{Name: "nat44", Fn: Nat44Fn}},
		IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(0, lanHost, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(1, wanHost, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0a000000, 24, lanHost, 0)
	dp.AddRouteV4(0xcb007100, 24, wanHost, 1)

	h := NewCGStore(1024, wholeRange(natExt), nil)
	nat := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
	}
	nat.SetCGStore(h)
	dp.SetNAT(nat)

	dp.SetACL(ACLConfig{MaxIf: 2, HasIn: true, HasOut: true,
		Attach: map[uint16]ACLAttach{
			0: {Ingress: []string{"sub-out"}, Egress: []string{"sub-in"}},
			1: {Ingress: []string{"pub-in"}, Egress: []string{"pub-out"}},
		},
		Filters: []ACLSpec{
			{Name: "sub-out", Rules: []ACLRuleSpec{
				stateTerm("opens", aclStateNew, true),
				stateTerm("established", aclStateEstablished, true)}},
			{Name: "sub-in", Rules: []ACLRuleSpec{
				stateTerm("in-est", aclStateEstablished, true)}},
			{Name: "pub-in", Rules: []ACLRuleSpec{
				stateTerm("returns", aclStateEstablished, true)}},
			{Name: "pub-out", Rules: []ACLRuleSpec{
				stateTerm("out-est", aclStateEstablished, true),
				stateTerm("out-new", aclStateNew, true)}},
		}})
	fh := NewFlowTable(4096, 1_000_000)
	dp.InitFlowsFromHandle(fh)
	return dp, fh
}

// termHits reads one term's hit counter.
func termHits(t *testing.T, dp *Dataplane, filter, term string) uint64 {
	t.Helper()
	stats, _ := dp.ACLStats()
	for _, s := range stats {
		if s.Filter == filter && s.Term == term {
			return s.Hits
		}
	}
	t.Fatalf("no term %s/%s in %+v", filter, term, stats)
	return 0
}

// One conversation through the NAT and all four filters is one flow record,
// under the subscriber's tuple, and the outside egress filter sees it as the
// conversation the ingress filter admitted.
func TestNATEgressFilterSharesTheFlow(t *testing.T) {
	for _, tc := range []struct {
		name string
		out  func() []byte
		back func(ext uint16) []byte
		// where the external port or id sits in the translated frame
		extOff int
	}{
		{"udp",
			func() []byte { return mkUDPPol(lanHost, wanHost, 7000, 53) },
			func(ext uint16) []byte { return mkUDPPol(wanHost, natExt, 53, ext) }, 0},
		{"icmp",
			func() []byte { return mkICMPEchoReq(lanHost, wanHost, 4321, 1) },
			func(ext uint16) []byte { return mkICMPEchoRep(wanHost, natExt, ext, 1) }, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp, fh := natFlowRig(t)

			var ext uint16
			for i := 1; i <= 3; i++ {
				out, _ := natInject(t, dp, 0, tc.out())
				if out == nil {
					t.Fatalf("outbound packet %d dropped: %v", i, dp.Drops)
				}
				if src := binary.BigEndian.Uint32(out[EthHeaderLen+12:]); src != natExt {
					t.Fatalf("outbound packet %d left untranslated (%08x)", i, src)
				}
				ext = binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+tc.extOff:])
				if got := fh.Stats().Active; got != 1 {
					flows, _ := fh.Snapshot(FlowFilter{}, 1_000_000)
					t.Fatalf("after outbound packet %d: %d flow records, want 1: %+v", i, got, flows)
				}
				back, _ := natInject(t, dp, 1, tc.back(ext))
				if back == nil {
					t.Fatalf("return packet %d dropped: %v", i, dp.Drops)
				}
				if dst := binary.BigEndian.Uint32(back[EthHeaderLen+16:]); dst != lanHost {
					t.Fatalf("return packet %d delivered to %08x", i, dst)
				}
			}

			flows, matched := fh.Snapshot(FlowFilter{}, 1_000_000)
			if matched != 1 || len(flows) != 1 {
				t.Fatalf("%d flow records for one conversation: %+v", matched, flows)
			}
			f := flows[0]
			if f.Src.String() != "10.0.0.5" || f.Dst.String() != "203.0.113.9" || !f.SeenReply {
				t.Fatalf("the record is %s -> %s (reply %v), want the subscriber's tuple with its reply seen",
					f.Src, f.Dst, f.SeenReply)
			}
			if v := fh.Verify(); len(v) != 0 {
				t.Fatalf("invariants: %s", v[0])
			}

			if got := termHits(t, dp, "pub-out", "out-new"); got != 0 {
				t.Errorf("pub-out read %d outbound packets of a live conversation as new", got)
			}
			if got := termHits(t, dp, "pub-out", "out-est"); got != 3 {
				t.Errorf("pub-out matched %d packets as established, want 3", got)
			}
			if got := termHits(t, dp, "sub-in", "in-est"); got != 3 {
				t.Errorf("sub-in matched %d returns as established, want 3", got)
			}
			if got := termHits(t, dp, "pub-in", "returns"); got != 3 {
				t.Errorf("pub-in matched %d returns as established, want 3", got)
			}
		})
	}
}

// The filters are still filters. A packet from outside that belongs to no
// conversation is denied at the outside ingress, and an established-only
// egress filter on the outside interface (no `new` term) lets a subscriber's
// first packet out, because the ingress filter has admitted the conversation
// by the time the packet reaches it.
func TestNATEgressFilterStillFilters(t *testing.T) {
	dp, fh := natFlowRig(t)
	ext := extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 7000, 53))

	for _, pkt := range [][]byte{
		mkUDPPol(wanHost, natExt, 53, ext+1),   // no such mapping
		mkUDPPol(wanHost, natExt, 54, ext),     // the mapping, another remote port
		mkUDPPol(0xcb00710a, natExt, 53, ext),  // the mapping, another remote
		mkICMPEchoReq(wanHost, natExt, 1, 1),   // a ping at the pool address
		mkICMPEchoRep(wanHost, natExt, 999, 1), // a reply nobody asked for
	} {
		if out, _ := natInject(t, dp, 1, pkt); out != nil {
			src, dst, sport, dport := tuple(out)
			t.Errorf("unsolicited packet delivered as %08x:%d -> %08x:%d", src, sport, dst, dport)
		}
	}
	if got := fh.Stats().Active; got != 1 {
		t.Fatalf("denied packets left %d flow records, want the one conversation", got)
	}
}

// Traffic the NAT does not translate keeps its wire tuple at the outside
// egress: a transit packet from another outside-facing host is looked up as
// it is, and does not borrow a subscriber's conversation.
func TestNATEgressFilterLeavesTransitAlone(t *testing.T) {
	dp, fh := natFlowRig(t)
	ext := extPortOf(t, dp, mkUDPPol(lanHost, wanHost, 7000, 53))
	if got := fh.Stats().Active; got != 1 {
		t.Fatalf("setup: %d flows", got)
	}
	est := termHits(t, dp, "pub-out", "out-est")

	// A packet arriving on the OUTSIDE interface with the pool address and the
	// subscriber's external port as its source, routed back out of the outside
	// interface. It is not the subscriber's packet: nat44 did not translate
	// it, so the egress filter must not match it to the subscriber's flow.
	// pub-in denies it first (it is no conversation's return), which is the
	// point: nothing about the egress view opens a path for it.
	if out, _ := natInject(t, dp, 1, mkUDPPol(natExt, wanHost, ext, 53)); out != nil {
		t.Fatal("a spoofed pool-address packet from outside was forwarded")
	}
	if got := termHits(t, dp, "pub-out", "out-est"); got != est {
		t.Fatalf("pub-out matched the spoofed packet as established (%d -> %d)", est, got)
	}
	if got := fh.Stats().Active; got != 1 {
		t.Fatalf("%d flow records after the spoofed packet, want 1", got)
	}
}
