package dataplane

import (
	"fmt"
	"maps"
	"net/netip"
	"testing"
)

// A host gleaned under a covering connected route while a more specific
// route was away must follow that route when it returns. Interface 0 owns
// 10.1.2.0/24 and 2001:db8:1:2::/64, interface 1 the covering 10.1.0.0/16 and
// 2001:db8:1::/48. While interface 0 is down, traffic to .7 gleans a host
// route on interface 1. Before the fix the /32 and /128 outlived the
// restoration and kept the host on interface 1.

var (
	grNetA  = uint32(0x0a010200) // 10.1.2.0/24 on interface 0
	grNetB  = uint32(0x0a010000) // 10.1.0.0/16 on interface 1
	grHost  = uint32(0x0a010207) // 10.1.2.7, inside both
	grOther = uint32(0x0a010509) // 10.1.5.9, in B's subnet only

	grNetA6  = grIP6("2001:db8:1:2::")
	grNetB6  = grIP6("2001:db8:1::")
	grHost6  = grIP6("2001:db8:1:2::7")
	grOther6 = grIP6("2001:db8:1:5::9")
)

func grIP6(s string) IP6 { return IP6(netip.MustParseAddr(s).As16()) }

func grRig(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	for id := range uint16(2) {
		dp.SetPortMAC(id, [6]byte{2, 0, 0, 0, 0, byte(id + 1)})
	}
	dp.SetInterfaceAddr(0, grNetA+1)
	dp.SetInterfaceAddr(1, grNetB+0x0301)
	dp.SetInterfaceAddr6(0, grIP6("2001:db8:1:2::1"))
	dp.SetInterfaceAddr6(1, grIP6("2001:db8:1:3::1"))
	dp.AddConnectedV4(grNetB, 16, 1)
	dp.AddConnected6(grNetB6, 48, 1)
	return dp
}

func grPlan(rev uint64, aUp bool) ConnectedPlan {
	return ConnectedPlan{Rev: rev, Slots: map[ConnectedKey]ConnectedOwner{
		connected4(0, grNetA, 24):  {0, aUp},
		connected6(0, grNetA6, 64): {0, aUp},
		connected4(0, grNetB, 16):  {1, true},
		connected6(0, grNetB6, 48): {1, true},
	}, Down: map[uint16]bool{0: !aUp}}
}

// grVia names the interface and kind of what forwards ip (and ip6).
func grVia(dp *Dataplane, ip uint32, ip6 IP6) (v4, v6 string) {
	name := func(h uint32) string {
		if h == 0 || fwdIsObj(h) {
			return "none"
		}
		return soKind(dp, h) + "@" + string(rune('0'+dp.Adj[h].IfID))
	}
	return name(dp.ifFib(0).Lookup(ip)), name(dp.ifFib6(0).Lookup(&ip6))
}

func grGlean(dp *Dataplane, ip uint32, ip6 IP6, ifID uint16) {
	dp.gleanHostRouteIdx(ip, ifID)
	dp.glean6HostRouteIdx(ip6, ifID)
}

func grWant(t *testing.T, dp *Dataplane, ip uint32, ip6 IP6, want string) {
	t.Helper()
	if v4, v6 := grVia(dp, ip, ip6); v4 != want || v6 != want {
		t.Fatalf("forwarded by %s / %s, want %s", v4, v6, want)
	}
}

// grBooks checks that the bucket counts agree with the marks: a count that
// is never taken back makes every later insert in that /16 or /48 owe a
// review for nothing.
func grBooks(t *testing.T, dp *Dataplane) {
	t.Helper()
	f4, f6 := dp.ifFib(0), dp.ifFib6(0)
	b4 := map[uint16]int32{}
	for ip := range f4.gleaned {
		b4[uint16(ip>>16)]++
	}
	b6 := map[[6]byte]int32{}
	for ip := range f6.gleaned {
		b6[bucket6(ip)]++
	}
	if !maps.Equal(b4, f4.gleanBuckets) || !maps.Equal(b6, f6.gleanBuckets) {
		t.Fatalf("bucket counts drifted: v4 %v vs %v, v6 %v vs %v", f4.gleanBuckets, b4, f6.gleanBuckets, b6)
	}
}

func TestGleanUnderCoverYieldsToRestoredConnected(t *testing.T) {
	dp := grRig(t)
	dp.AddConnectedV4(grNetA, 24, 0)
	dp.AddConnected6(grNetA6, 64, 0)
	dp.ReconcileConnected(grPlan(1, true))
	grWant(t, dp, grHost, grHost6, "connected@0")

	dp.ReconcileConnected(grPlan(2, false))
	grWant(t, dp, grHost, grHost6, "connected@1")
	grGlean(dp, grHost, grHost6, 1)   // the outage's fallback
	grGlean(dp, grOther, grOther6, 1) // B's own host, outside A's prefix
	grWant(t, dp, grHost, grHost6, "next-hop@1")

	dp.ReconcileConnected(grPlan(3, true))
	grWant(t, dp, grHost, grHost6, "connected@0")
	grWant(t, dp, grOther, grOther6, "next-hop@1") // nothing returned over it
	grBooks(t, dp)

	// A glean on interface 0 under its own prefix survives another install
	// of that prefix (the same route coming back through a stand-in).
	grGlean(dp, grHost, grHost6, 0)
	dp.ReconcileConnected(grPlan(4, false))
	dp.ReconcileConnected(grPlan(5, true))
	grWant(t, dp, grHost, grHost6, "connected@0") // purged with its prefix, then gleaned again on demand
	grGlean(dp, grHost, grHost6, 0)
	dp.fibInsert4(dp.ifFib(0), grNetA, 24, dp.ifFib(0).routes[v4key{grNetA, 24}].adj)
	dp.ReviewGleans()
	grWant(t, dp, grHost, grHost6, "next-hop@0")
	grBooks(t, dp)
}

// The same for an ordinary route op: a static for 10.1.2.0/24 through a
// gateway on interface 0 comes back after its next hop was unreachable.
func TestGleanUnderCoverYieldsToRestoredRoute(t *testing.T) {
	dp := grRig(t)
	dp.SetInterfaceAddr(0, 0xc0000201)
	dp.AddConnectedV4(0xc0000200, 24, 0)
	dp.AddConnected6(grIP6("2001:db8:2::"), 64, 0)
	gw, gw6 := uint32(0xc0000202), grIP6("2001:db8:2::2")

	grGlean(dp, grHost, grHost6, 1)
	grGlean(dp, grOther, grOther6, 1)
	// An explicit host route through interface 1: the RIB's, not a glean's.
	explicit, explicit6 := grHost+1, grHost6
	explicit6[15]++
	dp.AddRouteV4(explicit, 32, grNetB+0x0302, 1)
	dp.AddRoute6(explicit6, 128, grIP6("2001:db8:1:3::2"), 1)
	// A more specific RIB route inside the prefix stays the longest match.
	dp.AddRouteV4(grNetA+0x80, 25, grNetB+0x0303, 1)

	dp.AddRouteV4(grNetA, 24, gw, 0)
	dp.AddRoute6(grNetA6, 64, gw6, 0)
	dp.ReviewGleans() // the end of the batch: the worker's command
	grWant(t, dp, grHost, grHost6, "next-hop@0")
	if a := dp.Adj[dp.ifFib(0).Lookup(grHost)]; a.NextHopIP != gw {
		t.Fatalf("v4 host forwarded to %x, want the gateway %x", a.NextHopIP, gw)
	}
	grWant(t, dp, grOther, grOther6, "next-hop@1")
	grWant(t, dp, explicit, explicit6, "next-hop@1")
	if _, ok := dp.ifFib(0).routes[v4key{grNetA + 0x80, 25}]; !ok {
		t.Fatal("lost the more specific route")
	}
	if n := dp.ifFib(0).hostRoutes() + dp.ifFib6(0).hostRoutes(); n != 2 {
		t.Fatalf("%d glean host routes, want 2 (B's own)", n)
	}

	// A route through a gateway on the glean's own interface still takes
	// the host: the glean sends to the host directly, the route to the
	// gateway.
	gwB := grNetB + 0x0302
	dp.AddRouteV4(grOther&0xffffff00, 24, gwB, 1)
	dp.ReviewGleans()
	if a := dp.Adj[dp.ifFib(0).Lookup(grOther)]; a.NextHopIP != gwB {
		t.Fatalf("B's host forwarded to %x, want B's gateway %x", a.NextHopIP, gwB)
	}
}

// A glean made under a /25 that lies inside a later /24 is not the /24's
// to review: the /25 still covers it.
func TestGleanUnderMoreSpecificStays(t *testing.T) {
	dp := grRig(t)
	dp.SetInterfaceAddr(0, grNetA+0x81)
	dp.AddConnectedV4(grNetA+0x80, 25, 0)
	h := grNetA + 0x85
	dp.gleanHostRouteIdx(h, 0)
	dp.AddRouteV4(grNetA, 24, grNetB+0x0302, 1)
	dp.ReviewGleans()
	if got := soKind(dp, dp.ifFib(0).Lookup(h)); got != "next-hop" || dp.Adj[dp.ifFib(0).Lookup(h)].NextHopIP != h {
		t.Fatalf("the /25's glean was removed by a /24 over it: %s", got)
	}
}

// A glean's cover may change after it was made: interface 1 owns
// 10.1.2.0/25 and 2001:db8:1:2::/65 inside interface 0's /24 and /64. While
// interface 0 is down a host in the overlap gleans on interface 1 (the
// longest cover then and before), and a commit widens interface 1's address
// to /16 and /48 (the glean stays, the wider prefix still covers it). Once
// interface 0 is back and the widen is done, its /24 and /64 are the longest
// covers, and the host must follow them, in either order:
//   - widen, then recover: keyed by the route it was made under, the glean
//     was never reviewed, as that route was the /25, which the /24 does not
//     contain;
//   - recover, then widen: the /24 came back under the /25, which rightly
//     kept the glean, and removing the /25 reviewed nothing, so the glean
//     outlived the only route that justified it.
func TestGleanUnderWidenedCoverYieldsToRestoredConnected(t *testing.T) {
	for _, recoverFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "widen-then-recover", true: "recover-then-widen"}[recoverFirst], func(t *testing.T) {
			grWidenAfterGlean(t, recoverFirst)
		})
	}
}

func grWidenAfterGlean(t *testing.T, recoverFirst bool) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	for id := range uint16(2) {
		dp.SetPortMAC(id, [6]byte{2, 0, 0, 0, 0, byte(id + 1)})
	}
	dp.SetInterfaceAddr(0, grNetA+1)
	dp.SetInterfaceAddr(1, grNetA+3)
	dp.SetInterfaceAddr6(0, grIP6("2001:db8:1:2::1"))
	dp.SetInterfaceAddr6(1, grIP6("2001:db8:1:2::3"))
	dp.AddConnectedV4(grNetA, 24, 0)
	dp.AddConnected6(grNetA6, 64, 0)
	dp.AddConnectedV4(grNetA, 25, 1)
	dp.AddConnected6(grNetA6, 65, 1)
	wide := false
	plan := func(rev uint64, aUp bool) ConnectedPlan {
		p := ConnectedPlan{Rev: rev, Slots: map[ConnectedKey]ConnectedOwner{
			connected4(0, grNetA, 24):  {0, aUp},
			connected6(0, grNetA6, 64): {0, aUp},
		}, Down: map[uint16]bool{0: !aUp}}
		if wide {
			p.Slots[connected4(0, grNetB, 16)] = ConnectedOwner{1, true}
			p.Slots[connected6(0, grNetB6, 48)] = ConnectedOwner{1, true}
		} else {
			p.Slots[connected4(0, grNetA, 25)] = ConnectedOwner{1, true}
			p.Slots[connected6(0, grNetA6, 65)] = ConnectedOwner{1, true}
		}
		return p
	}
	dp.ReconcileConnected(plan(1, true))
	grWant(t, dp, grHost, grHost6, "connected@1") // the /25 and /65 are the longest
	dp.ReconcileConnected(plan(2, false))
	grGlean(dp, grHost, grHost6, 1)
	grWant(t, dp, grHost, grHost6, "next-hop@1")

	rev := uint64(3)
	if recoverFirst {
		dp.ReconcileConnected(plan(rev, true))
		rev++
		grWant(t, dp, grHost, grHost6, "next-hop@1") // the /25 and /65 are still the longest
	}
	// The commit: the wider prefix first, then the narrow one goes, keeping
	// the hosts the wider one still covers. The runner gives each its own
	// worker command, and every command ends in a review: the wider
	// prefix's review sees the narrow one, which rightly keeps the glean.
	wide = true
	dp.AddConnectedV4(grNetB, 16, 1)
	dp.AddConnected6(grNetB6, 48, 1)
	dp.ReviewGleans()
	dp.RemoveConnected4(1, grNetA, 25, func(h uint32) bool { return h&0xffff0000 == grNetB })
	dp.RemoveConnected6(1, grNetA6, 65, func(h IP6) bool { return mask6(h, 48) == grNetB6 })
	dp.ReviewGleans()
	dp.ReconcileConnected(plan(rev, recoverFirst))
	rev++
	if !recoverFirst {
		grWant(t, dp, grHost, grHost6, "next-hop@1") // interface 0 is still down
		dp.ReconcileConnected(plan(rev, true))
	}
	grWant(t, dp, grHost, grHost6, "connected@0")
	grBooks(t, dp)
}

// grCostRig is interface 0 on 192.0.2.0/24 and interface 1 on a connected
// 10.0.0.0/8 with n gleans from 10.64.0.1 up: all in 10.64.0.0/16 for n up
// to 65535.
func grCostRig(n int) *Dataplane {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(0, 0xc0000201)
	dp.SetInterfaceAddr(1, 0x0a000001)
	dp.AddConnectedV4(0xc0000200, 24, 0)
	dp.AddConnectedV4(0x0a000000, 8, 1)
	for i := range n {
		dp.gleanHostRouteIdx(0x0a400001+uint32(i), 1)
	}
	return dp
}

// Inserting routes inside a broad connected prefix reviews its gleans once
// per batch, and not at all when no insert lands in a /16 that holds one. The
// review used to walk every glean on every insert under the glean's origin:
// 4096 /24s under a connected /8 with 16,384 gleans took 480 ms instead of
// half a millisecond.
func TestGleanReviewOncePerBatch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		base    uint32
		plen    uint8
		reviews int
		lookups int // gleans whose cover the review looked up
		count   int
	}{
		{"elsewhere in the /8", 0x0aa00000, 24, 0, 0, 4096},             // 10.160.0.0 up: no glean's /16
		{"in the gleans' /16", 0x0a408000, 28, 1, 0, 4096},              // 10.64.128.0 up: contains none
		{"shorter than a /16", 0x0b000000, 15, 1, 0, reviewKeysMax + 1}, // 11.0.0.0/15 up, past reviewKeysMax: every glean
		{"over a few gleans", 0x0a400000, 28, 1, 31, 2},                 // 10.64.0.0/28 and .16/28: .1 to .31
		{"over more gleans", 0x0a400000, 28, 1, 159, 10},                // past reviewListMax: .1 to .159
	} {
		dp := grCostRig(16384)
		f := dp.ifFib(0)
		for i := range tc.count {
			dp.AddRouteV4(tc.base+uint32(i)<<(32-tc.plen), tc.plen, 0xc0000202, 0)
		}
		dp.ReviewGleans()
		gleans := 16384 - tc.lookups // a route through a gateway takes the hosts it covers
		if tc.plen == 15 {
			tc.lookups = 16384 // one pass over all of them, which all stay
			gleans = 16384
		}
		if f.reviews != tc.reviews || f.coverLookups != tc.lookups || f.hostRoutes() != gleans {
			t.Errorf("%s: %d review passes, %d covers looked up, %d gleans, want %d, %d and %d",
				tc.name, f.reviews, f.coverLookups, f.hostRoutes(), tc.reviews, tc.lookups, gleans)
		}
		dp.ReviewGleans()
		if f.reviews != tc.reviews {
			t.Errorf("%s: a batch with no inserts reviewed again", tc.name)
		}
	}
}

// The same for IPv6, by /48.
func TestGleanReviewOncePerBatch6(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr6(0, grIP6("2001:db8:2::1"))
	dp.SetInterfaceAddr6(1, grIP6("2001:db8:1::1"))
	dp.AddConnected6(grIP6("2001:db8:2::"), 64, 0)
	dp.AddConnected6(grIP6("2001:db8::"), 32, 1)
	for i := range 1024 {
		h := grIP6("2001:db8:1::")
		h[13], h[14], h[15] = 1, byte(i>>8), byte(i)
		dp.glean6HostRouteIdx(h, 1)
	}
	f := dp.ifFib6(0)
	for i := range 1024 { // 2001:db8:100::/48 up: no glean's /48
		p := grIP6("2001:db8:100::")
		p[4], p[5] = byte(1+i>>8), byte(i)
		dp.AddRoute6(p, 48, grIP6("2001:db8:2::2"), 0)
	}
	dp.ReviewGleans()
	if f.reviews != 0 {
		t.Fatalf("%d review passes for inserts in no glean's /48", f.reviews)
	}
	for i := range 1024 { // inside the gleans' /48, containing none
		p := grIP6("2001:db8:1:8000::")
		p[6], p[7] = byte(0x80|i>>8), byte(i)
		dp.AddRoute6(p, 64, grIP6("2001:db8:2::2"), 0)
	}
	dp.ReviewGleans()
	if f.reviews != 1 || f.coverLookups != 0 || f.hostRoutes() != 1024 {
		t.Fatalf("%d review passes, %d covers looked up, %d gleans, want 1, 0 and 1024", f.reviews, f.coverLookups, f.hostRoutes())
	}
}

// BenchmarkGleanReviewInsert is one batch of one route inside the gleans'
// /16 (10.64.0.0/16, 16,384 gleans): the worst case for a single insert,
// which pays a whole review pass.
func BenchmarkGleanReviewInsert(b *testing.B) {
	dp := grCostRig(16384)
	for i := 0; b.Loop(); i++ {
		dp.AddRouteV4(0x0a408000+uint32(i&0xff)<<4, 28, 0xc0000202, 0)
		dp.ReviewGleans()
	}
}

// BenchmarkGleanReviewBatch is TestGleanReviewOncePerBatch's batch: 4096
// /24 inserts under the connected /8, none in the gleans' /16, then the
// batch's end.
func BenchmarkGleanReviewBatch(b *testing.B) {
	for _, n := range []int{0, 16384} {
		b.Run(fmt.Sprintf("gleans=%d", n), func(b *testing.B) {
			for b.Loop() {
				b.StopTimer()
				dp := grCostRig(n)
				b.StartTimer()
				for i := range 4096 {
					dp.AddRouteV4(0x0aa00000+uint32(i<<8), 24, 0xc0000202, 0)
				}
				dp.ReviewGleans()
			}
		})
	}
}
