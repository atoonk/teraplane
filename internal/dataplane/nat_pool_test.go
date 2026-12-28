package dataplane

// Pool-based CGNAT: the flagship configuration, and the one that had no test.
//
// Every CGNAT test until now used a single-address rule (`ExtAddr` set), which
// is what a plain masquerade compiles to. A real cgnat rule compiles with
// ExtAddr 0 and a POOL — the dataplane picks the address — and several things
// that were exercised and green on the single-address path were dead code on
// the pool path: recognising our own external address, and attributing return
// traffic to the rule that owns the flow.
//
// So these tests are shaped like the deployment: a pool, more than one rule,
// and assertions about what an operator sees.

import "testing"

const (
	poolLo = 0xcb007140 // 203.0.113.64
	poolHi = 0xcb007147 // 203.0.113.71
)

// poolRig is a two-rule cgnat deployment over one pool: two inside prefixes,
// no external address on either rule.
func poolRig(t *testing.T, maxSessions uint32) (*Dataplane, *CGStoreHandle) {
	t.Helper()
	var addrs []uint32
	for a := uint32(poolLo); a <= poolHi; a++ {
		addrs = append(addrs, a)
	}
	h := NewCGStore(maxSessions, wholeRange(addrs...), nil)
	pool := []NATExtRange{{Lo: poolLo, Hi: poolHi}}
	cfg := NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{
			{Name: "subs-a", Prefix: 0x0a000000, Mask: 0xffffff00, Pool: pool},
			{Name: "subs-b", Prefix: 0x0a000100, Mask: 0xffffff00, Pool: pool},
		},
	}
	cfg.SetCGStore(h)
	dp := natRig(t, cfg)
	dp.AddRouteV4(0x0a000100, 24, 0x0a000005, 0) // the second inside prefix
	return dp, h
}

// The external address a pool hands out is still one of ours. Without this the
// hairpin reply path below never runs, because it is gated on the question
// "is this destination one of my externals?" — which a pool rule answered no
// to for every address it had just allocated.
func TestPoolExternalIsRecognised(t *testing.T) {
	dp, _ := poolRig(t, 1024)
	tbl := dp.nat
	for a := uint32(poolLo); a <= poolHi; a++ {
		if !tbl.isExternal(a) {
			t.Fatalf("%08x is in the configured pool but the dataplane does not own it", a)
		}
	}
	for _, a := range []uint32{poolLo - 1, poolHi + 1, wanHost, lanHost} {
		if tbl.isExternal(a) {
			t.Fatalf("%08x is not in the pool but the dataplane claims it", a)
		}
	}
}

// Hairpinning through a pool, end to end (RFC 4787 REQ-9/REQ-12). Two inside
// subscribers, one reaching the other's public mapping, and the reply coming
// back — which is the half that was broken: the reply is addressed to a POOL
// address, and the inside-role path has to recognise it as ours to undo the
// translation.
func TestPoolHairpinRoundTrip(t *testing.T) {
	dp, h := poolRig(t, 1024)
	const hostA, hostB = lanHost, uint32(0x0a000105) // one per rule

	// B opens a socket and acquires a public mapping out of the pool.
	outB, _ := natInject(t, dp, 0, mkUDPPol(hostB, wanHost, 6000, 53))
	if outB == nil {
		t.Fatalf("B's outbound flow dropped: %v", dp.Drops)
	}
	extBAddr, _, extBPort, _ := tuple(outB)
	if extBAddr < poolLo || extBAddr > poolHi {
		t.Fatalf("B was translated to %08x, which is outside the pool", extBAddr)
	}

	// A dials B's public address:port.
	req, _ := natInject(t, dp, 0, mkUDPPol(hostA, extBAddr, 7000, extBPort))
	if req == nil {
		t.Fatalf("hairpinned request dropped: %v", dp.Drops)
	}
	src, dst, _, dport := tuple(req)
	if dst != hostB || dport != 6000 {
		t.Fatalf("hairpin destination %08x:%d, want the inside host %08x:6000", dst, dport, hostB)
	}
	if src < poolLo || src > poolHi {
		t.Fatalf("hairpinned source %08x is not a pool address: B would reply to a "+
			"private address and the answer would never come back", src)
	}
	if h.st.hairpin.Load() == 0 {
		t.Fatal("the hairpin was not counted")
	}
	_, _, sport, _ := tuple(req)

	// B answers the translated source it was given — addressed to a POOL
	// address, arriving on the INSIDE interface.
	reply, _ := natInject(t, dp, 0, mkUDPPol(hostB, src, 6000, sport))
	if reply == nil {
		t.Fatalf("hairpinned reply dropped: %v", dp.Drops)
	}
	rsrc, rdst, _, rdport := tuple(reply)
	if rdst != hostA || rdport != 7000 {
		t.Fatalf("reply destination %08x:%d, want the originator %08x:7000", rdst, rdport, hostA)
	}
	if rsrc != extBAddr {
		t.Fatalf("reply source %08x, want the public address A dialled %08x — "+
			"A will not accept an answer from an address it never contacted", rsrc, extBAddr)
	}
}

// Return traffic is credited to the rule that owns the flow. With a pool there
// is no external address to match a rule on, and crediting by external address
// put every return packet on the box against the first rule — so a per-rule
// byte counter reported one subscriber population's download as another's.
func TestPoolReturnTrafficAttribution(t *testing.T) {
	dp, _ := poolRig(t, 1024)

	// One flow per rule, then a reply for each.
	for _, f := range []struct{ in uint32 }{{lanHost}, {0x0a000105}} {
		out, _ := natInject(t, dp, 0, mkTCP(f.in, wanHost, 1234, 80))
		if out == nil {
			t.Fatalf("outbound from %08x dropped: %v", f.in, dp.Drops)
		}
		ext, _, extPort, _ := tuple(out)
		if back, _ := natInject(t, dp, 1, mkTCP(wanHost, ext, 80, extPort)); back == nil {
			t.Fatalf("return traffic for %08x dropped: %v", f.in, dp.Drops)
		}
	}

	stats := dp.NATRuleStats()
	if len(stats) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(stats))
	}
	for _, rs := range stats {
		// One outbound and one return packet each.
		if rs.Hits != 2 {
			t.Fatalf("rule %q got %d packets, want 2 (one out, one back): "+
				"return traffic is being credited to the wrong rule", rs.Name, rs.Hits)
		}
	}
}

// A pool's port-range clause is enforced, not just parsed. It used to be
// printed back by `show configuration`, be part of the store's identity, and
// have no effect whatsoever on which ports were handed out.
func TestPoolPortRangeIsEnforced(t *testing.T) {
	const lo, hi = uint16(20000), uint16(20049) // 50 ports
	st := newCGStore(4096, newCGPortSpace([]CGPoolSpec{{
		Addrs: []uint32{natExt}, PortLo: lo, PortHi: hi}}, nil))

	n := 0
	for i := 0; i < 200; i++ {
		se, _ := st.create(mkReq(protoUDP, lanHost, uint16(1024+i), wanHost, 53, 0))
		if se == nil {
			break
		}
		if se.extPort < lo || se.extPort > hi {
			t.Fatalf("allocated port %d is outside the configured range %d-%d", se.extPort, lo, hi)
		}
		n++
	}
	if n != int(hi-lo)+1 {
		t.Fatalf("the range %d-%d yielded %d ports, want %d", lo, hi, n, int(hi-lo)+1)
	}
	if st.noPort.Load() == 0 {
		t.Fatal("running out of a narrowed range was not counted as port exhaustion")
	}
	if p := st.ports.used()[natExt]; p.Cap != int(hi-lo)+1 {
		t.Fatalf("reported capacity %d, want %d: pool utilization would be wrong "+
			"by three orders of magnitude", p.Cap, int(hi-lo)+1)
	}

	// Everything comes back, and nothing outside the range was ever touched.
	var live []uint32
	st.eachSession(func(idx uint32, _ *cgSession) bool { live = append(live, idx); return true })
	for _, idx := range live {
		st.remove(st.sessions.at(idx).keyOf(cgFwd).hash(), idx, cgFwd)
		st.reclaim(idx)
	}
	if p := st.ports.used()[natExt]; p.Used != 0 {
		t.Fatalf("%d ports still held after reclaiming every session", p.Used)
	}
}

// Port preservation must not smuggle a port past the configured range: the
// subscriber's own source port is preferred only when it is inside the range.
func TestPoolPortRangeRefusesPreservationOutsideIt(t *testing.T) {
	st := newCGStore(64, newCGPortSpace([]CGPoolSpec{{
		Addrs: []uint32{natExt}, PortLo: 20000, PortHi: 20049}}, nil))
	se, _ := st.create(mkReq(protoUDP, lanHost, 40000, wanHost, 53, 0))
	if se == nil {
		t.Fatal("create failed")
	}
	if se.extPort == 40000 {
		t.Fatal("port preservation handed out a port outside the pool's range")
	}
}

// The hairpin counter reaches the operator. It was incremented in the store
// and read from a per-worker counter that only the static paths touch, so
// `show nat` and /metrics reported zero hairpins on a box doing nothing else.
func TestPoolHairpinCounterIsExported(t *testing.T) {
	dp, h := poolRig(t, 1024)
	const hostA, hostB = lanHost, uint32(0x0a000105)

	outB, _ := natInject(t, dp, 0, mkUDPPol(hostB, wanHost, 6000, 53))
	extAddr, _, extPort, _ := tuple(outB)
	natInject(t, dp, 0, mkUDPPol(hostA, extAddr, 7000, extPort))

	if _, _, hairpin := h.Mappings(); hairpin == 0 {
		t.Fatal("the store hairpinned a packet but reports none: this is the number " +
			"`show nat` and /metrics publish")
	}
}

// The key packs proto and VRF into one word, with the VRF truncated to 24 bits.
// This test exists because a silent truncation in a lookup key is a cross-wired
// session, not a crash.
func TestCGKeyPacking(t *testing.T) {
	const maxVRF = 1<<24 - 1
	base := cgMakeKey(protoTCP, lanHost, wanHost, 1234, 80, 7)

	// Every field participates: change one, get a different key.
	for name, k := range map[string]cgKey{
		"proto": cgMakeKey(protoUDP, lanHost, wanHost, 1234, 80, 7),
		"srcA":  cgMakeKey(protoTCP, lanHost+1, wanHost, 1234, 80, 7),
		"dstA":  cgMakeKey(protoTCP, lanHost, wanHost+1, 1234, 80, 7),
		"srcP":  cgMakeKey(protoTCP, lanHost, wanHost, 1235, 80, 7),
		"dstP":  cgMakeKey(protoTCP, lanHost, wanHost, 1234, 81, 7),
		"vrf":   cgMakeKey(protoTCP, lanHost, wanHost, 1234, 80, 8),
	} {
		if k == base {
			t.Fatalf("changing %s produced the same key: two different flows would share a session", name)
		}
	}

	// Ports must not bleed into each other across the 16-bit boundary.
	if cgMakeKey(protoTCP, lanHost, wanHost, 0, 65535, 0) ==
		cgMakeKey(protoTCP, lanHost, wanHost, 65535, 0, 0) {
		t.Fatal("source and destination ports are packed ambiguously")
	}

	// Proto must not bleed into the VRF's 24 bits, in either direction.
	if cgMakeKey(255, lanHost, wanHost, 1, 2, 0) == cgMakeKey(0, lanHost, wanHost, 1, 2, 0) {
		t.Fatal("protocol is lost from the key")
	}
	if cgMakeKey(0, lanHost, wanHost, 1, 2, maxVRF) == cgMakeKey(255, lanHost, wanHost, 1, 2, 0) {
		t.Fatal("a full-width VRF collides with a protocol number")
	}

	// The documented bound: a VRF at 2^24 aliases VRF 0. Table identifiers are
	// assigned per named `routing-instance`, so this is a limit no configuration
	// can approach — but it is a limit, and it should fail here rather than
	// cross-wire two subscribers on a box that somehow got there.
	if cgMakeKey(protoTCP, lanHost, wanHost, 1, 2, 1<<24) !=
		cgMakeKey(protoTCP, lanHost, wanHost, 1, 2, 0) {
		t.Fatal("the VRF field is wider than 24 bits now: revisit the packing and this bound")
	}
}
