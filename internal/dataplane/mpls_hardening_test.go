package dataplane

// Regression tests for the MPLS review round: the explicit-null self-arc
// (unbounded work + a TTL that was never carried across the pop) and
// dispositions whose payload family is not declared by the control plane.

import (
	"encoding/binary"
	"testing"
)

// nodeVectors returns one node's dispatched-packet count.
func nodeVectors(dp *Dataplane, name string) uint64 {
	for _, s := range dp.GraphStats() {
		if s.Name == name {
			return s.Vectors
		}
	}
	return 0
}

// TestMplsNullChainBounded: a frame stuffed with non-bottom-of-stack
// explicit-null words must cost a bounded number of mpls-input dispatches.
// Labels 0 and 2 are pre-installed on every MPLS-enabled router, so this
// needs no valid LFIB entry — before the bound, one MTU-sized frame bought
// ~370 node passes off a single packet.
func TestMplsNullChainBounded(t *testing.T) {
	dp := mplsRig(t)
	words := make([]uint32, 360)
	for i := range words {
		words[i] = mplsWord(MplsLabelIPv4ExplicitNull, 0, false, 255) // S=0: never terminates
	}
	pkt := mkMplsFrame(mIf1MAC, words, mplsPayload4(mHostIP, mHostIP, 64, 1000))

	before := nodeVectors(dp, "mpls-input")
	out, _ := inject(t, dp, 1, pkt)
	got := nodeVectors(dp, "mpls-input") - before

	if out != nil {
		t.Fatalf("an all-null stack was forwarded; want drop")
	}
	// The depth cap has its own reason so the defence is visible in `show
	// errors` rather than hidden among ordinary malformed stacks.
	if dp.Drops[ErrMPLSStackTooDeep] == 0 {
		t.Fatalf("want mpls-stack-too-deep, drops = %v", dp.Drops)
	}
	// The cap is on L3Off, which budgets for a VLAN tag, so an untagged frame
	// gets a couple of pops of slack over mplsMaxLabels. What matters is that
	// the count is a small constant and not a function of frame length. The
	// nulls carry TTL 255 and the self-arc does not decrement, so the bound is
	// the ONLY thing that can stop this walk: remove it and this is the
	// assertion that fires.
	maxDispatch := uint64((mplsMaxL3Off-EthHeaderLen)/4) + 2
	if got > maxDispatch {
		t.Fatalf("mpls-input dispatched %d times for one frame, want <= %d (offered %d label words)",
			got, maxDispatch, len(words))
	}
	checkNoLeak(t, dp)
}

// TestMplsNullChainTTLCarry: popping a non-BoS explicit null must carry the
// popped TTL onto the label it exposes (min, never copy). Without that a
// stack of nulls launders a nearly-expired TTL into a fresh one and a
// forwarding loop never expires — the uniform model's whole guarantee.
func TestMplsNullChainTTLCarry(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})

	// outer explicit null at TTL 3 over an inner label claiming TTL 255
	words := []uint32{
		mplsWord(MplsLabelIPv4ExplicitNull, 0, false, 3),
		mplsWord(16001, 0, true, 255),
	}
	pkt := mkMplsFrame(mIf1MAC, words, mplsPayload4(mHostIP, 0x08080808, 64, 1000))
	out, _ := inject(t, dp, 1, pkt)
	if out == nil {
		t.Fatalf("not switched: drops %v", dp.Drops)
	}
	got, _ := parseMplsOut(t, out)
	// The 255 cannot survive: it is clamped to the popped null's 3, then the
	// swap spends this LSR's single decrement. 2, not 254.
	if ttl := uint8(got[0]); ttl != 2 {
		t.Fatalf("egress label TTL = %d, want 2 (min(255,3) then one decrement)", ttl)
	}
	checkNoLeak(t, dp)
}

// TestMplsTTLDecrementsPerLSR: a stacked explicit-null pop is a lookup
// continuation inside ONE LSR, not a hop, so RFC 3443's uniform model spends
// exactly one decrement no matter how many nulls were stacked. Decrementing
// per popped label instead made a null stack age a packet artificially.
func TestMplsTTLDecrementsPerLSR(t *testing.T) {
	egress := func(t *testing.T, words []uint32) uint8 {
		t.Helper()
		dp := mplsRig(t)
		dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
		pkt := mkMplsFrame(mIf1MAC, words, mplsPayload4(mHostIP, 0x08080808, 64, 1000))
		out, _ := inject(t, dp, 1, pkt)
		if out == nil {
			t.Fatalf("not switched: drops %v", dp.Drops)
		}
		got, _ := parseMplsOut(t, out)
		checkNoLeak(t, dp)
		return uint8(got[0])
	}
	null := mplsWord(MplsLabelIPv4ExplicitNull, 0, false, 10)
	bos := mplsWord(16001, 0, true, 10)

	for _, tc := range []struct {
		name  string
		words []uint32
	}{
		{"no null", []uint32{bos}},
		{"one null", []uint32{null, bos}},
		{"two nulls", []uint32{null, null, bos}},
	} {
		if ttl := egress(t, tc.words); ttl != 9 {
			t.Errorf("%s: egress label TTL = %d, want 9 (one LSR, one decrement)", tc.name, ttl)
		}
	}
}

// TestMplsPhpCrossFamilyDrops: PHP at bottom-of-stack hands the packet to the
// family's rewrite node using the adjacency resolved for the NEXT HOP, and an
// adjacency carries a pre-built L2 header with the EtherType already in it.
// So the payload family must match the adjacency's, or the frame leaves
// mislabelled (and, while the adjacency is unresolved, ip4-rewrite mangles a
// parked v6 header). A mismatch is a counted drop until a payload-typed
// sibling adjacency exists.
//
// This is the case TestMplsPhpV6NextHopV6Payload cannot see: there the next
// hop and the payload are both v6, so adjacency-family and wire-family are
// indistinguishable.
func TestMplsPhpCrossFamilyDrops(t *testing.T) {
	host6 := mkIP6(0x2001, 0x0db8, 1)
	host6[15] = 5

	t.Run("v6 payload on a v4 next hop", func(t *testing.T) {
		dp := mplsRig(t)
		dp.AddMplsSwap(16050, []MplsPath{{NextHop: mCoreBNH, IfID: 2}}) // v4 PHP
		pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16050, 0, true, 60)}, mplsPayload6(host6, 64))
		out, _ := inject(t, dp, 1, pkt)
		if out != nil {
			t.Fatalf("forwarded a v6 payload on a v4 adjacency (EtherType %#x): wire corruption",
				binary.BigEndian.Uint16(out[12:14]))
		}
		if dp.Drops[ErrMPLSBadHeader] == 0 {
			t.Fatalf("want mpls-bad-header, drops = %v", dp.Drops)
		}
		checkNoLeak(t, dp)
	})

	t.Run("v4 payload on a v6 next hop", func(t *testing.T) {
		dp := mplsRig(t)
		nh6 := mkIP6(0x2001, 0x0db8, 2)
		nh6[15] = 2
		dp.SetInterfaceAddr6(1, mkIP6(0x2001, 0x0db8, 2))
		dp.AddNeighbor6Static(1, nh6, mCoreAMAC)
		dp.AddMplsSwap(16051, []MplsPath{{NextHop6: nh6, V6: true, IfID: 1}}) // v6 PHP

		pkt := mkMplsFrame(mIf2MAC, []uint32{mplsWord(16051, 0, true, 60)},
			mplsPayload4(0x08080808, mHostIP, 64, 1000))
		out, _ := inject(t, dp, 2, pkt)
		if out != nil {
			t.Fatalf("forwarded a v4 payload on a v6 adjacency (EtherType %#x): wire corruption",
				binary.BigEndian.Uint16(out[12:14]))
		}
		if dp.Drops[ErrMPLSBadHeader] == 0 {
			t.Fatalf("want mpls-bad-header, drops = %v", dp.Drops)
		}
		checkNoLeak(t, dp)
	})
}

// TestMplsNullChainTTLExpires: the same carry must actually expire the
// packet when the popped null is down to its last hop, rather than handing
// the inner label a fresh 255.
func TestMplsNullChainTTLExpires(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	words := []uint32{
		mplsWord(MplsLabelIPv4ExplicitNull, 0, false, 1), // expires here
		mplsWord(16001, 0, true, 255),
	}
	pkt := mkMplsFrame(mIf1MAC, words, mplsPayload4(mHostIP, 0x08080808, 64, 1000))
	out, _ := inject(t, dp, 1, pkt)
	if out != nil {
		// an ICMP Time Exceeded back to the sender is fine; a switched MPLS
		// frame is not.
		if binary.BigEndian.Uint16(out[12:14]) == EtherTypeMPLS {
			t.Fatalf("expired null-over-label was label-switched")
		}
	}
	if dp.Drops[ErrMPLSTTLExpired] == 0 {
		t.Fatalf("want mpls-ttl-expired, drops = %v", dp.Drops)
	}
	checkNoLeak(t, dp)
}

// TestMplsPopAnyFamily: one disposition whose family was never declared (the
// LDP-learned shape — neither LDP nor the kernel route states it) must route
// both an IPv4 and an IPv6 payload. Programmed as IPv4, the v6 half dropped
// as mpls-bad-header, which is how every LDP-learned IPv6 label went dark.
func TestMplsPopAnyFamily(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsPop(16020, MplsPayloadAny, 0, true)

	host6 := mkIP6(0x2001, 0x0db8, 1)
	host6[15] = 5

	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"ipv4", mplsPayload4(0x08080808, mHostIP, 64, 1000)},
		{"ipv6", mplsPayload6(host6, 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkt := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16020, 0, true, 60)}, tc.payload)
			out, meta := inject(t, dp, 1, pkt)
			if out == nil {
				t.Fatalf("%s payload not disposed: drops %v", tc.name, dp.Drops)
			}
			if meta.OutputIf != 0 {
				t.Fatalf("%s disposed out if%d, want if0 (access)", tc.name, meta.OutputIf)
			}
		})
	}
	if dp.Mpls.Disposed4 != 1 || dp.Mpls.Disposed6 != 1 {
		t.Fatalf("disposed v4=%d v6=%d, want 1 and 1", dp.Mpls.Disposed4, dp.Mpls.Disposed6)
	}
	checkNoLeak(t, dp)
}

// TestMplsPhpV6NextHopV6Payload: PHP at bottom-of-stack toward an IPv6 next
// hop. The adjacency is chosen by the NEXT HOP's family and the payload's is
// read off the wire; conflating them resolved an adjacency for 0.0.0.0 on
// every LDP-learned v6 label.
func TestMplsPhpV6NextHopV6Payload(t *testing.T) {
	dp := mplsRig(t)
	nh6 := mkIP6(0x2001, 0x0db8, 2)
	nh6[15] = 2
	dp.SetInterfaceAddr6(1, mkIP6(0x2001, 0x0db8, 2))
	dp.AddNeighbor6Static(1, nh6, mCoreAMAC)

	// LCP shape: a path with a v6 next hop and no declared payload family.
	dp.AddMplsSwap(16011, []MplsPath{{NextHop6: nh6, V6: true, IfID: 1}})

	dst6 := mkIP6(0x2001, 0x0db8, 7)
	dst6[15] = 9
	pkt := mkMplsFrame(mIf2MAC, []uint32{mplsWord(16011, 0, true, 60)}, mplsPayload6(dst6, 64))
	out, meta := inject(t, dp, 2, pkt)
	if out == nil {
		t.Fatalf("v6 PHP not forwarded: drops %v", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("v6 PHP egressed if%d, want if1", meta.OutputIf)
	}
	if et := binary.BigEndian.Uint16(out[12:14]); et != 0x86dd {
		t.Fatalf("PHP egress EtherType = %#x, want 0x86dd (label popped, IPv6 exposed)", et)
	}
	checkNoLeak(t, dp)
}
