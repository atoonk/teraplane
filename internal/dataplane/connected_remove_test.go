package dataplane

import (
	"fmt"
	"sort"
	"testing"
)

// RemoveConnected4/6 remove an address's connected route and nothing else. It
// is the half of an address removal that a changed prefix length needs:
// 10.2.0.1/24 -> 10.2.0.1/16 keeps the IP and its local route and loses only
// the /24.

// crDump is everything the default tables and interface 0 hold, in a form two
// dataplanes can be compared by.
func crDump(dp *Dataplane) []string {
	var out []string
	for i := range dp.ifs.entries {
		v4, v6 := dp.InterfaceAddrs(uint16(i))
		for _, a := range v4 {
			out = append(out, fmt.Sprintf("addr if%d %08x", i, a))
		}
		for _, a := range v6 {
			out = append(out, fmt.Sprintf("addr if%d %x", i, a[:]))
		}
	}
	for k, r := range dp.ifFib(0).routes {
		out = append(out, fmt.Sprintf("route %08x/%d %s if%d", k.prefix, k.plen, soKind(dp, r.adj), soIfOf(dp, r.adj)))
	}
	for k, h := range dp.ifFib6(0).routes {
		out = append(out, fmt.Sprintf("route %x/%d %s if%d", k.prefix[:], k.plen, soKind(dp, h), soIfOf(dp, h)))
	}
	used, _ := dp.AdjInUse()
	out = append(out, fmt.Sprintf("adjacencies %d", used),
		fmt.Sprintf("host routes v4 %d v6 %d", dp.ifFib(0).hostRoutes(), dp.ifFib6(0).hostRoutes()),
		fmt.Sprintf("neighbors v4 %d v6 %d", len(dp.neighbors), len(dp.neighbors6)))
	sort.Strings(out)
	return out
}

func crSame(t *testing.T, what string, got, want []string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s:\n  got  %q\n  want %q", what, got, want)
	}
}

func TestRemoveConnectedKeepsTheAddressAndItsLocalRoute(t *testing.T) {
	dp := soRig6(t)
	net6 := mask6(soAddr6, 64)
	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "connected/connected" {
		t.Fatalf("control: the rig's slots hold %s, want connected/connected", got)
	}

	dp.RemoveConnected4(0, soAddr, 24, nil) // the address, unmasked, as the runner passes it
	dp.RemoveConnected6(0, soAddr6, 64, nil)

	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "nothing/nothing" {
		t.Errorf("connected slots hold %s after the removal, want nothing/nothing", got)
	}
	if got := soSlot4(dp, soAddr, 32) + "/" + soSlot6(dp, soAddr6, 128); got != "local/local" {
		t.Errorf("local slots hold %s, want local/local: the address stays", got)
	}
	v4, v6 := dp.InterfaceAddrs(0)
	if len(v4) != 1 || v4[0] != soAddr || len(v6) != 1 || v6[0] != soAddr6 {
		t.Errorf("interface addresses %x %x, want the two the rig set", v4, v6)
	}

	// Idempotent: nothing left that is its to remove.
	before := crDump(dp)
	dp.RemoveConnected4(0, soAddr, 24, nil)
	dp.RemoveConnected6(0, soAddr6, 64, nil)
	crSame(t, "a second removal changed something", crDump(dp), before)
}

// Removing the connected route and then the address ends where removing the
// address alone ends: same routes, same adjacency count, same host-route
// count. Neighbors learned under the prefix leave with it either way.
func TestRemoveConnectedThenAddressEqualsRemovingTheAddress(t *testing.T) {
	build := func() *Dataplane {
		dp := soRig6(t)
		for _, h := range []uint32{soHost, soHost + 1, soHost + 2} {
			if dp.gleanHostRouteIdx(h, 0) == 0 {
				t.Fatal("control: no glean host route installed")
			}
		}
		h6 := soHost6
		for i := 0; i < 3; i++ {
			h6[15] = soHost6[15] + byte(i)
			if dp.glean6HostRouteIdx(h6, 0) == 0 {
				t.Fatal("control: no IPv6 glean host route installed")
			}
		}
		if dp.ifFib(0).hostRoutes() != 3 || dp.ifFib6(0).hostRoutes() != 3 {
			t.Fatalf("control: host routes %d/%d, want 3/3", dp.ifFib(0).hostRoutes(), dp.ifFib6(0).hostRoutes())
		}
		return dp
	}

	two := build()
	two.RemoveConnected4(0, soAddr, 24, nil)
	two.RemoveConnected6(0, soAddr6, 64, nil)
	if n := two.ifFib(0).hostRoutes() + two.ifFib6(0).hostRoutes(); n != 0 {
		t.Errorf("%d host routes left under a connected prefix that is gone", n)
	}
	if got := soSlot4(two, soHost, 32) + "/" + soSlot6(two, soHost6, 128); got != "nothing/nothing" {
		t.Errorf("host slots hold %s after the connected prefix went, want nothing/nothing", got)
	}
	two.RemoveInterfaceAddr(0, soAddr, 24)
	two.RemoveInterfaceAddr6(0, soAddr6, 64)

	one := build()
	one.RemoveInterfaceAddr(0, soAddr, 24)
	one.RemoveInterfaceAddr6(0, soAddr6, 64)

	crSame(t, "connected-then-address against address alone", crDump(two), crDump(one))
}

// covered keeps the host routes another connected prefix still reaches: with
// 10.2.0.1/16 and 10.2.0.2/24 on one interface, losing the /16 must not cost
// the /24 its neighbors.
func TestRemoveConnectedKeepsCoveredHostRoutes(t *testing.T) {
	dp := lcRig(t) // 10.2.0.1, connected 10.2.0.0/24
	dp.AddConnectedV4(0x0a020000, 16, 0)
	inside, outside := soHost, uint32(0x0a020505) // 10.2.0.99, 10.2.5.5
	if dp.gleanHostRouteIdx(inside, 0) == 0 || dp.gleanHostRouteIdx(outside, 0) == 0 {
		t.Fatal("control: glean host routes not installed")
	}

	dp.RemoveConnected4(0, 0x0a020000, 16, func(h uint32) bool { return h&0xffffff00 == soNet })

	if got := soSlot4(dp, 0x0a020000, 16); got != "nothing" {
		t.Errorf("the /16 slot holds %s, want nothing", got)
	}
	if got := soSlot4(dp, soNet, 24); got != "connected" {
		t.Errorf("the /24 slot holds %s, want connected: it was not the prefix removed", got)
	}
	if got := soSlot4(dp, inside, 32); got != "next-hop" {
		t.Errorf("the host route inside the remaining /24 holds %s, want next-hop", got)
	}
	if got := soSlot4(dp, outside, 32); got != "nothing" {
		t.Errorf("the host route outside the remaining /24 holds %s, want nothing", got)
	}
	if n := dp.ifFib(0).hostRoutes(); n != 1 {
		t.Errorf("host-route count %d, want 1", n)
	}

	// IPv6, the other way round: the /64 goes and the /48 covers everything.
	dp6 := soRig6(t)
	net48 := mask6(soAddr6, 48)
	dp6.AddConnected6(net48, 48, 0)
	if dp6.glean6HostRouteIdx(soHost6, 0) == 0 {
		t.Fatal("control: IPv6 glean host route not installed")
	}
	dp6.RemoveConnected6(0, soAddr6, 64, func(h IP6) bool { return mask6(h, 48) == net48 })
	if got := soSlot6(dp6, mask6(soAddr6, 64), 64) + "/" + soSlot6(dp6, net48, 48) + "/" + soSlot6(dp6, soHost6, 128); got != "nothing/connected/next-hop" {
		t.Errorf("IPv6 slots /64, /48, host hold %s, want nothing/connected/next-hop", got)
	}
	if n := dp6.ifFib6(0).hostRoutes(); n != 1 {
		t.Errorf("IPv6 host-route count %d, want 1", n)
	}
}

// The slot may by now hold a route the RIB selected (a static for the same
// prefix becomes best the moment the connected candidate is withdrawn). That
// route is not the interface's to remove.
func TestRemoveConnectedLeavesARibRouteInTheSlot(t *testing.T) {
	net6 := mask6(soAddr6, 64)
	for _, tc := range []struct {
		name    string
		install func(dp *Dataplane)
		want    string
	}{
		{"discard", func(dp *Dataplane) { dp.AddRouteV4Discard(0, soNet, 24); dp.AddRoute6Discard(0, net6, 64) }, "discard/discard"},
		{"next hop", func(dp *Dataplane) { dp.AddRouteV4(soNet, 24, 0x0a030009, 0); dp.AddRoute6(net6, 64, arGw6, 0) }, "next-hop/next-hop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := soRig6(t)
			tc.install(dp)
			if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != tc.want {
				t.Fatalf("control: slots hold %s after the RIB's install, want %s", got, tc.want)
			}
			before := crDump(dp)
			dp.RemoveConnected4(0, soAddr, 24, nil)
			dp.RemoveConnected6(0, soAddr6, 64, nil)
			crSame(t, "the removal touched a slot the RIB owns", crDump(dp), before)
		})
	}
}

// What it must not act on: a host prefix (an address installs no connected
// route for one, and the slot there is the local route), an interface that
// does not exist, and another interface's connected route.
func TestRemoveConnectedNoOps(t *testing.T) {
	dp := soRig6(t)
	before := crDump(dp)
	dp.RemoveConnected4(0, soAddr, 32, nil)
	dp.RemoveConnected6(0, soAddr6, 128, nil)
	crSame(t, "a host-length removal changed something", crDump(dp), before)
	dp.RemoveConnected4(4000, soAddr, 24, nil)
	dp.RemoveConnected6(4000, soAddr6, 64, nil)
	crSame(t, "a removal on a missing interface changed something", crDump(dp), before)

	two := NewForwarder(Config{Routes: -1, Outputs: 2})
	two.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	two.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0, 0, 2})
	two.SetInterfaceAddr(0, soAddr)
	two.AddConnectedV4(soNet, 24, 0)
	two.SetInterfaceAddr6(0, soAddr6)
	two.AddConnected6(mask6(soAddr6, 64), 64, 0)
	if two.gleanHostRouteIdx(soHost, 0) == 0 {
		t.Fatal("control: glean host route not installed")
	}
	if two.glean6HostRouteIdx(soHost6, 0) == 0 {
		t.Fatal("control: IPv6 glean host route not installed")
	}
	before = crDump(two)
	two.RemoveConnected4(1, soAddr, 24, nil) // interface 1 has no such prefix
	two.RemoveConnected6(1, soAddr6, 64, nil)
	crSame(t, "interface 1 removed interface 0's connected route or its neighbors", crDump(two), before)
}

// The route is removed from the table the interface is bound to, and a route
// for the same prefix in the default table is somebody else's.
func TestRemoveConnectedRespectsTheTableBinding(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	net6 := mask6(soAddr6, 64)
	dp.AddRouteV4Discard(0, soNet, 24) // default table, before the binding
	dp.AddRoute6Discard(0, net6, 64)
	dp.BindInterfaceV4Fib(0, 5)
	dp.BindInterfaceV6Fib(0, 5)
	dp.SetInterfaceAddr(0, soAddr)
	dp.AddConnectedV4(soNet, 24, 0)
	dp.SetInterfaceAddr6(0, soAddr6)
	dp.AddConnected6(net6, 64, 0)
	main4, main6 := dp.v4Fibs[dp.V4FibIndex(0)], dp.v6Fibs[dp.V6FibIndex(0)]

	dp.RemoveConnected4(0, soAddr, 24, nil)
	dp.RemoveConnected6(0, soAddr6, 64, nil)

	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "nothing/nothing" {
		t.Errorf("table 5 slots hold %s, want nothing/nothing", got)
	}
	if _, ok := main4.routes[v4key{soNet, 24}]; !ok {
		t.Error("the default table lost its IPv4 route for the prefix")
	}
	if _, ok := main6.routes[v6key{net6, 64}]; !ok {
		t.Error("the default table lost its IPv6 route for the prefix")
	}
}

// A userspace tunnel's connected route goes through the tunnel adjacency
// rather than a glean one. It is the interface's all the same.
func TestRemoveConnectedThroughATunnel(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	net6 := mask6(soAddr6, 64)
	dp.SetInterfaceAddr(0, soAddr)
	dp.AddConnectedViaTunnel4(soNet, 24, 0)
	dp.SetInterfaceAddr6(0, soAddr6)
	dp.AddConnectedViaTunnel6(net6, 64, 0)
	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "connected/connected" {
		t.Fatalf("control: slots hold %s, want connected/connected", got)
	}

	dp.RemoveConnected4(0, soAddr, 24, nil)
	dp.RemoveConnected6(0, soAddr6, 64, nil)

	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "nothing/nothing" {
		t.Errorf("slots hold %s after the removal, want nothing/nothing", got)
	}
	if got := soSlot4(dp, soAddr, 32) + "/" + soSlot6(dp, soAddr6, 128); got != "local/local" {
		t.Errorf("local slots hold %s, want local/local", got)
	}
}
