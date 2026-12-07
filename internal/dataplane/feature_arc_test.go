package dataplane

import (
	"strings"
	"testing"
)

// The feature-arc oracle. A forwarder that registers every feature and
// switches some off must send a packet through exactly the nodes, in exactly
// the order, of a forwarder built with only the enabled features: that
// static build is the behaviour every existing test and lab was written
// against. Checked for every subset of every arc, and for every way of
// arriving at a subset (registered that way, switched on from nothing,
// switched off from everything).

var (
	arcTestV4In  = []string{"t-acl", "t-nat", "t-lb", "t-pol", "t-rev"}
	arcTestV4Out = []string{"t-out-a", "t-out-b"}
	arcTestV6In  = []string{"t6-acl", "t6-lb"}
	arcTestV6Out = []string{"t6-out"}
)

func arcTestPass(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8 // zero = NextForward
	dp.EnqueueByNext(n, in, &nexts)
}

// arcTestFeatures returns the features of names selected by mask. With
// register set it returns all of them, the unselected ones Off.
func arcTestFeatures(names []string, mask int, register bool) []Feature {
	var out []Feature
	for i, name := range names {
		on := mask&(1<<i) != 0
		if !on && !register {
			continue
		}
		out = append(out, Feature{Name: name, Fn: arcTestPass, Off: !on})
	}
	return out
}

func arcTestRig(v4in, v4out, v6in, v6out []Feature) *Dataplane {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: v4in, IPv4OutputFeatures: v4out,
		IPv6Features: v6in, IPv6OutputFeatures: v6out})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1)
	dp.SetInterfaceAddr6(0, lanGw6)
	dp.AddNeighbor6Static(1, nh6, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2}, 64, nh6, 1)
	return dp
}

// arcTestPaths forwards one IPv4 and one IPv6 packet and returns the node
// path each took.
func arcTestPaths(t *testing.T, dp *Dataplane) (v4, v6 string) {
	t.Helper()
	one := func(pkt []byte) string {
		tx0 := dp.TxPackets
		dp.ArmTrace(1)
		dp.RunVector(&rawSource{pkts: [][]byte{pkt}, port: 0}, 64, 1)
		if dp.TxPackets != tx0+1 {
			t.Fatalf("packet was not forwarded (drops %v)", dp.Drops)
		}
		if len(dp.Traces) != 1 {
			t.Fatalf("got %d traces, want 1", len(dp.Traces))
		}
		return strings.Join(dp.Traces[0], " -> ")
	}
	v4 = one(mkL4(0xc0a80005, 0xcb007109, protoTCP, 1, 80))
	v6 = one(mkV6L4(lanSrc6, wanDst6, protoTCP, 1, 80))
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d free of %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
	return v4, v6
}

func arcTestSwitch(t *testing.T, dp *Dataplane, names []string, mask int) {
	t.Helper()
	// Highest bit first, so members are enabled against arc order: the link
	// must not depend on the order of the switches.
	for i := len(names) - 1; i >= 0; i-- {
		if !dp.SetFeature(names[i], mask&(1<<i) != 0) {
			t.Fatalf("SetFeature(%q): not a feature", names[i])
		}
	}
}

func TestFeatureArcMatchesStaticBuild(t *testing.T) {
	const allV4In, allV4Out, allV6In, allV6Out = 1<<5 - 1, 1<<2 - 1, 1<<2 - 1, 1
	for mIn := 0; mIn <= allV4In; mIn++ {
		for mOut := 0; mOut <= allV4Out; mOut++ {
			// The v6 masks ride along: every v6 combination is covered
			// several times over while the v4 masks sweep.
			m6In, m6Out := mIn&allV6In, mOut&allV6Out

			static := arcTestRig(
				arcTestFeatures(arcTestV4In, mIn, false), arcTestFeatures(arcTestV4Out, mOut, false),
				arcTestFeatures(arcTestV6In, m6In, false), arcTestFeatures(arcTestV6Out, m6Out, false))
			want4, want6 := arcTestPaths(t, static)

			check := func(how string, dp *Dataplane) {
				t.Helper()
				got4, got6 := arcTestPaths(t, dp)
				if got4 != want4 {
					t.Fatalf("v4 in=%05b out=%02b, %s:\n got %s\nwant %s", mIn, mOut, how, got4, want4)
				}
				if got6 != want6 {
					t.Fatalf("v6 in=%02b out=%b, %s:\n got %s\nwant %s", m6In, m6Out, how, got6, want6)
				}
			}
			set := func(dp *Dataplane, in4, out4, in6, out6 int) {
				arcTestSwitch(t, dp, arcTestV4In, in4)
				arcTestSwitch(t, dp, arcTestV4Out, out4)
				arcTestSwitch(t, dp, arcTestV6In, in6)
				arcTestSwitch(t, dp, arcTestV6Out, out6)
			}
			rig := func(in4, out4, in6, out6 int) *Dataplane {
				return arcTestRig(
					arcTestFeatures(arcTestV4In, in4, true), arcTestFeatures(arcTestV4Out, out4, true),
					arcTestFeatures(arcTestV6In, in6, true), arcTestFeatures(arcTestV6Out, out6, true))
			}

			check("registered with the rest off", rig(mIn, mOut, m6In, m6Out))

			fromNone := rig(0, 0, 0, 0)
			set(fromNone, mIn, mOut, m6In, m6Out)
			check("switched on from nothing", fromNone)

			fromAll := rig(allV4In, allV4Out, allV6In, allV6Out)
			set(fromAll, mIn, mOut, m6In, m6Out)
			check("switched off from everything", fromAll)

			// There and back: the complement, then the subset again.
			set(fromAll, allV4In&^mIn, allV4Out&^mOut, allV6In&^m6In, allV6Out&^m6Out)
			set(fromAll, mIn, mOut, m6In, m6Out)
			check("after switching to the complement and back", fromAll)
		}
	}
}

// A switched-off feature is not run at all: no call, no packet, and it is
// absent from the operator's node list until it has run.
func TestFeatureOffIsNeverVisited(t *testing.T) {
	calls := 0
	count := func(dp *Dataplane, n *Node, in *Frame) {
		calls++
		arcTestPass(dp, n, in)
	}
	dp := arcTestRig([]Feature{{Name: "t-acl", Fn: count, Off: true}}, nil, nil, nil)
	var entry NodeStats
	listed := func() bool {
		for _, s := range dp.GraphStats() {
			if s.Name == "t-acl" {
				entry = s
				return true
			}
		}
		return false
	}
	send := func(n int) {
		t.Helper()
		pkts := make([][]byte, n)
		for i := range pkts {
			pkts[i] = mkL4(0xc0a80005, 0xcb007109, protoTCP, uint16(1+i), 80)
		}
		tx0 := dp.TxPackets
		dp.RunVector(&rawSource{pkts: pkts, port: 0}, 64, n)
		if dp.TxPackets != tx0+uint64(n) {
			t.Fatalf("forwarded %d of %d", dp.TxPackets-tx0, n)
		}
	}

	send(100)
	if calls != 0 {
		t.Fatalf("a feature that is off ran %d times", calls)
	}
	if on, ok := dp.FeatureEnabled("t-acl"); !ok || on {
		t.Fatalf("FeatureEnabled = %v, %v; want false, true", on, ok)
	}
	if listed() {
		t.Fatal("a feature that is off and never ran is in GraphStats")
	}

	dp.SetFeature("t-acl", true)
	send(100)
	if calls == 0 {
		t.Fatal("the feature did not run after it was switched on")
	}
	if !listed() {
		t.Fatal("a feature that is on is missing from GraphStats")
	}
	if entry.Off {
		t.Fatal("a feature that is on is listed as off")
	}

	seen := calls
	dp.SetFeature("t-acl", false)
	send(100)
	if calls != seen {
		t.Fatalf("the feature ran %d more times after it was switched off", calls-seen)
	}
	if !listed() {
		t.Fatal("a feature that has run dropped out of GraphStats, taking its counters with it")
	}
	if !entry.Off || entry.Calls == 0 {
		t.Fatalf("a feature switched off after it ran is listed as %+v; want its counters, marked off", entry)
	}

	if dp.SetFeature("ip4-lookup", false) {
		t.Fatal("SetFeature accepted a node that is not a feature")
	}
	if dp.SetFeature("no-such-node", true) {
		t.Fatal("SetFeature accepted an unknown node")
	}
}
