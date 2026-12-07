package dataplane

import (
	"fmt"
	"testing"
	"unsafe"
)

// A FIB slot has one occupant and two kinds of writer: the interface lifecycle
// (the connected route and the local host route of an address) and the RIB
// (everything it selects). Each may delete only what it put there. These tests
// pin that rule from both sides.
//
// The order that breaks an unconditional delete is the one a commit produces.
// Removing an address withdraws the connected candidate from the RIB first, so
// a static route for the same prefix becomes the best one and is installed over
// the connected route; only then does the interface lifecycle remove the
// address. Its delete of "the connected route" used to remove whatever the
// slot held by then: the static route. The RIB went on believing it installed.

var (
	soNet  uint32 = 0x0a020000 // 10.2.0.0/24, lcRig's connected prefix
	soAddr uint32 = 0x0a020001 // 10.2.0.1, lcRig's address
	soHost uint32 = 0x0a020063 // 10.2.0.99, a destination inside it

	soAddr6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}    // 2001:db8:2::1
	soHost6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x63} // 2001:db8:2::63
)

func soRig6(t *testing.T) *Dataplane {
	t.Helper()
	dp := lcRig(t)
	dp.SetInterfaceAddr6(0, soAddr6)
	dp.AddConnected6(mask6(soAddr6, 64), 64, 0)
	return dp
}

// soKind names what a slot holds, for failure messages and comparisons.
func soKind(dp *Dataplane, h uint32) string {
	switch {
	case h == 0:
		return "nothing"
	case fwdKind(h) == fwdDrop:
		return "discard"
	case fwdIsObj(h):
		return "object"
	}
	switch a := &dp.Adj[h]; {
	case a.Kind == AdjGlean, a.connected:
		return "connected"
	case a.Kind == AdjLocal:
		return "local"
	}
	return "next-hop"
}

func soSlot4(dp *Dataplane, prefix uint32, plen uint8) string {
	r, ok := dp.ifFib(0).routes[v4key{prefix & plenMask(plen), plen}]
	if !ok {
		return "nothing"
	}
	return soKind(dp, r.adj)
}

func soSlot6(dp *Dataplane, prefix IP6, plen uint8) string {
	h, ok := dp.ifFib6(0).routes[v6key{mask6(prefix, plen), plen}]
	if !ok {
		return "nothing"
	}
	return soKind(dp, h)
}

// The control: with no other writer involved, removing the address removes
// both of its routes. Without this the tests below would pass on a
// RemoveInterfaceAddr that deleted nothing at all.
func TestAddrRemovalDeletesItsOwnRoutes(t *testing.T) {
	dp := soRig6(t)
	if got := soSlot4(dp, soNet, 24); got != "connected" {
		t.Fatalf("rig: 10.2.0.0/24 holds %s, want connected", got)
	}
	if got := soSlot4(dp, soAddr, 32); got != "local" {
		t.Fatalf("rig: 10.2.0.1/32 holds %s, want local", got)
	}
	dp.RemoveInterfaceAddr(0, soAddr, 24)
	if got := soSlot4(dp, soNet, 24); got != "nothing" {
		t.Errorf("10.2.0.0/24 holds %s after its address went, want nothing", got)
	}
	if got := soSlot4(dp, soAddr, 32); got != "nothing" {
		t.Errorf("10.2.0.1/32 holds %s after its address went, want nothing", got)
	}
	if h := dp.ifFib(0).Lookup(soHost); h != 0 {
		t.Errorf("10.2.0.99 still resolves (%s) with no route left", soKind(dp, h))
	}

	dp.RemoveInterfaceAddr6(0, soAddr6, 64)
	if got := soSlot6(dp, soAddr6, 64); got != "nothing" {
		t.Errorf("2001:db8:2::/64 holds %s after its address went, want nothing", got)
	}
	if got := soSlot6(dp, soAddr6, 128); got != "nothing" {
		t.Errorf("2001:db8:2::1/128 holds %s after its address went, want nothing", got)
	}
}

// A route that took the connected slot survives the address removal that
// follows it.
func TestAddrRemovalLeavesTheRouteThatTookTheConnectedSlot(t *testing.T) {
	for _, tc := range []struct {
		name    string
		install func(dp *Dataplane)
		want    string
	}{
		{"discard", func(dp *Dataplane) { dp.AddRouteV4Discard(0, soNet, 24) }, "discard"},
		{"next-hop", func(dp *Dataplane) { dp.AddRouteV4(soNet, 24, 0x0a030009, 0) }, "next-hop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := lcRig(t)
			tc.install(dp)
			if got := soSlot4(dp, soNet, 24); got != tc.want {
				t.Fatalf("after install the slot holds %s, want %s", got, tc.want)
			}
			dp.RemoveInterfaceAddr(0, soAddr, 24)
			if got := soSlot4(dp, soNet, 24); got != tc.want {
				t.Fatalf("after the address went the slot holds %s, want %s", got, tc.want)
			}
			if got := soKind(dp, dp.ifFib(0).Lookup(soHost)); got != tc.want {
				t.Fatalf("10.2.0.99 resolves to %s, want %s", got, tc.want)
			}
			if got := soSlot4(dp, soAddr, 32); got != "nothing" {
				t.Fatalf("the local route outlived its address: %s", got)
			}
		})
	}
}

func TestAddrRemovalLeavesTheRouteThatTookTheConnectedSlot6(t *testing.T) {
	net6 := mask6(soAddr6, 64)
	gw6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}
	for _, tc := range []struct {
		name    string
		install func(dp *Dataplane)
		want    string
	}{
		{"discard", func(dp *Dataplane) { dp.AddRoute6Discard(0, net6, 64) }, "discard"},
		{"next-hop", func(dp *Dataplane) { dp.AddRoute6(net6, 64, gw6, 0) }, "next-hop"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := soRig6(t)
			tc.install(dp)
			if got := soSlot6(dp, net6, 64); got != tc.want {
				t.Fatalf("after install the slot holds %s, want %s", got, tc.want)
			}
			dp.RemoveInterfaceAddr6(0, soAddr6, 64)
			if got := soSlot6(dp, net6, 64); got != tc.want {
				t.Fatalf("after the address went the slot holds %s, want %s", got, tc.want)
			}
			h6 := soHost6
			if got := soKind(dp, dp.ifFib6(0).Lookup(&h6)); got != tc.want {
				t.Fatalf("2001:db8:2::63 resolves to %s, want %s", got, tc.want)
			}
			if got := soSlot6(dp, soAddr6, 128); got != "nothing" {
				t.Fatalf("the local route outlived its address: %s", got)
			}
		})
	}
}

// The same for the host route: a route for exactly the interface's address is
// shadowed by the local route while the address exists, and takes the slot
// when it goes.
func TestAddrRemovalLeavesTheRouteThatTookTheLocalSlot(t *testing.T) {
	dp := soRig6(t)
	dp.AddRouteV4Discard(0, soAddr, 32)
	dp.AddRoute6Discard(0, soAddr6, 128)

	dp.RemoveInterfaceAddr(0, soAddr, 24)
	if got := soSlot4(dp, soAddr, 32); got != "discard" {
		t.Errorf("10.2.0.1/32 holds %s after the address went, want discard", got)
	}
	if got := soSlot4(dp, soNet, 24); got != "nothing" {
		t.Errorf("the connected route outlived its address: %s", got)
	}

	dp.RemoveInterfaceAddr6(0, soAddr6, 64)
	if got := soSlot6(dp, soAddr6, 128); got != "discard" {
		t.Errorf("2001:db8:2::1/128 holds %s after the address went, want discard", got)
	}
	if got := soSlot6(dp, soAddr6, 64); got != "nothing" {
		t.Errorf("the connected route outlived its address: %s", got)
	}
}

// The other direction, which a reverted commit produces: the address comes
// back first (its routes overwrite whatever the RIB had there), then the RIB,
// now told the prefix is connected again, withdraws its own route. That
// withdrawal must not take the connected route with it.
func TestRibDeleteLeavesInterfaceRoutes(t *testing.T) {
	dp := soRig6(t)
	net6 := mask6(soAddr6, 64)

	dp.DeleteRouteV4ByFib(0, soNet, 24)
	if got := soSlot4(dp, soNet, 24); got != "connected" {
		t.Errorf("a RIB delete left %s at 10.2.0.0/24, want connected", got)
	}
	dp.DeleteRouteV4ByFib(0, soAddr, 32)
	if got := soSlot4(dp, soAddr, 32); got != "local" {
		t.Errorf("a RIB delete left %s at 10.2.0.1/32, want local", got)
	}
	dp.DeleteRoute6ByFib(0, net6, 64)
	if got := soSlot6(dp, net6, 64); got != "connected" {
		t.Errorf("a RIB delete left %s at 2001:db8:2::/64, want connected", got)
	}
	dp.DeleteRoute6ByFib(0, soAddr6, 128)
	if got := soSlot6(dp, soAddr6, 128); got != "local" {
		t.Errorf("a RIB delete left %s at 2001:db8:2::1/128, want local", got)
	}
}

// The control for the test above: a RIB delete still deletes what the RIB
// installs, of every kind it installs.
func TestRibDeleteRemovesRibRoutes(t *testing.T) {
	dp := soRig6(t)
	gw6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}
	p6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 9}
	q6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0xa}

	dp.AddRouteV4(0x01000000, 16, 0x0a020002, 0)
	dp.AddRouteV4Discard(0, 0x02000000, 16)
	dp.AddRoute6(p6, 48, gw6, 0)
	dp.AddRoute6Discard(0, q6, 48)
	for _, want := range []struct{ got, want string }{
		{soSlot4(dp, 0x01000000, 16), "next-hop"},
		{soSlot4(dp, 0x02000000, 16), "discard"},
		{soSlot6(dp, p6, 48), "next-hop"},
		{soSlot6(dp, q6, 48), "discard"},
	} {
		if want.got != want.want {
			t.Fatalf("rig: a slot holds %s, want %s", want.got, want.want)
		}
	}

	dp.DeleteRouteV4ByFib(0, 0x01000000, 16)
	dp.DeleteRouteV4ByFib(0, 0x02000000, 16)
	dp.DeleteRoute6ByFib(0, p6, 48)
	dp.DeleteRoute6ByFib(0, q6, 48)
	for i, got := range []string{
		soSlot4(dp, 0x01000000, 16), soSlot4(dp, 0x02000000, 16),
		soSlot6(dp, p6, 48), soSlot6(dp, q6, 48),
	} {
		if got != "nothing" {
			t.Errorf("route %d: a RIB delete left %s", i, got)
		}
	}
}

// The whole exchange leaks no adjacency: the connected and local adjacencies
// are released by the overwrite or by the address removal, never twice and
// never not at all.
func TestSlotHandoverKeepsAdjacencyCounts(t *testing.T) {
	bare := NewForwarder(Config{Routes: -1, Outputs: 1})
	base, _ := bare.AdjInUse()

	dp := lcRig(t)
	dp.AddRouteV4(soNet, 24, 0x0a030009, 0) // takes the connected slot
	dp.RemoveInterfaceAddr(0, soAddr, 24)   // must release only the local route
	dp.DeleteRouteV4ByFib(0, soNet, 24)     // the RIB withdraws its route
	if used, _ := dp.AdjInUse(); used != base {
		t.Fatalf("%d adjacencies in use after the handover, want %d", used, base)
	}
	if n := len(dp.ifFib(0).routes); n != 0 {
		t.Fatalf("%d routes left, want none", n)
	}

	// And the reverted order: the address returns over the RIB's route.
	dp.AddRouteV4(soNet, 24, 0x0a030009, 0)
	dp.SetInterfaceAddr(0, soAddr)
	dp.AddConnectedV4(soNet, 24, 0)
	dp.DeleteRouteV4ByFib(0, soNet, 24) // the RIB withdraws; the slot is not its own
	if got := soSlot4(dp, soNet, 24); got != "connected" {
		t.Fatalf("the slot holds %s, want connected", got)
	}
	dp.RemoveInterfaceAddr(0, soAddr, 24)
	if used, _ := dp.AdjInUse(); used != base {
		t.Fatalf("%d adjacencies in use after the reverted order, want %d", used, base)
	}
}

// A userspace tunnel has no L2, so the connected route of its address is not
// a glean: it forwards through the tunnel like any route via the tunnel. It
// still belongs to the address, and obeys the same rule from both sides.
func TestTunnelConnectedRouteIsTheInterfaces(t *testing.T) {
	const (
		net  uint32 = 0x0a090000 // 10.9.0.0/24
		addr uint32 = 0x0a090001
	)
	rig := func(t *testing.T) (*Dataplane, uint16) {
		dp := lcRig(t)
		tun := dp.AddTunnelInterface([6]byte{0x02, 0x74, 0x73, 0, 0, 7})
		dp.SetInterfaceAddr(tun, addr)
		dp.AddConnectedViaTunnel4(net, 24, tun)
		if got := soSlot4(dp, net, 24); got != "connected" {
			t.Fatalf("rig: 10.9.0.0/24 holds %s, want connected", got)
		}
		return dp, tun
	}

	t.Run("forwards as a route through the tunnel does", func(t *testing.T) {
		dp, tun := rig(t)
		c, s := dp.Adj[dp.tunnelConnAdj(tun, false)], dp.Adj[dp.tunnelAdj(tun, false)]
		if c.L2 != s.L2 || c.L2Len != s.L2Len || c.Port != s.Port || c.IfID != s.IfID ||
			c.Kind != s.Kind || c.rwArc != s.rwArc {
			t.Fatalf("the connected adjacency does not forward like the shared one:\n%+v\n%+v", c, s)
		}
	})

	t.Run("the state API calls it connected", func(t *testing.T) {
		// It has no glean adjacency to tell it by, and read as "static"; a
		// configured route through the same tunnel still does.
		dp, tun := rig(t)
		dp.AddRouteViaTunnelIn4(0, 0x0a630000, 16, tun)
		a6 := IP6{0xfd, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		dp.SetInterfaceAddr6(tun, a6)
		dp.AddConnectedViaTunnel6(mask6(a6, 64), 64, tun)
		got := map[string]string{}
		see := func(ri RouteInfo) {
			if ri.V6 {
				got[fmt.Sprintf("v6/%d", ri.Plen)] = ri.Origin
			} else {
				got[fmt.Sprintf("%08x/%d", ri.Prefix4, ri.Plen)] = ri.Origin
			}
		}
		dp.WalkRoutesV4(0, see)
		dp.WalkRoutesV6(0, see)
		for k, want := range map[string]string{
			"0a090000/24": "connected", "0a090001/32": "local", "0a630000/16": "static",
			"v6/64": "connected", "v6/128": "local",
		} {
			if got[k] != want {
				t.Errorf("route %s reads %q, want %q (all: %v)", k, got[k], want, got)
			}
		}
	})

	t.Run("address removal deletes it", func(t *testing.T) {
		dp, tun := rig(t)
		dp.RemoveInterfaceAddr(tun, addr, 24)
		if got := soSlot4(dp, net, 24); got != "nothing" {
			t.Fatalf("10.9.0.0/24 holds %s after its address went, want nothing", got)
		}
	})

	t.Run("address removal leaves a route through the same tunnel", func(t *testing.T) {
		// The hard case for telling the two apart: the route that took the
		// slot egresses the very same interface.
		dp, tun := rig(t)
		dp.AddRouteViaTunnelIn4(0, net, 24, tun)
		dp.RemoveInterfaceAddr(tun, addr, 24)
		if got := soSlot4(dp, net, 24); got != "next-hop" {
			t.Fatalf("10.9.0.0/24 holds %s after the address went, want next-hop", got)
		}
	})

	t.Run("a RIB delete leaves it", func(t *testing.T) {
		dp, _ := rig(t)
		dp.DeleteRouteV4ByFib(0, net, 24)
		if got := soSlot4(dp, net, 24); got != "connected" {
			t.Fatalf("a RIB delete left %s at 10.9.0.0/24, want connected", got)
		}
	})

	t.Run("a RIB delete removes a route through the tunnel", func(t *testing.T) {
		dp, tun := rig(t)
		dp.AddRouteViaTunnelIn4(0, 0x0a630000, 16, tun)
		dp.DeleteRouteV4ByFib(0, 0x0a630000, 16)
		if got := soSlot4(dp, 0x0a630000, 16); got != "nothing" {
			t.Fatalf("a RIB delete left %s at 10.99.0.0/16", got)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		dp := lcRig(t)
		tun := dp.AddTunnelInterface([6]byte{0x02, 0x74, 0x73, 0, 0, 7})
		a6 := IP6{0xfd, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		n6 := mask6(a6, 64)
		slot := func() string {
			h, ok := dp.ifFib6(tun).routes[v6key{n6, 64}]
			if !ok {
				return "nothing"
			}
			return soKind(dp, h)
		}
		dp.SetInterfaceAddr6(tun, a6)
		dp.AddConnectedViaTunnel6(n6, 64, tun)
		dp.DeleteRoute6ByFib(0, n6, 64)
		if got := slot(); got != "connected" {
			t.Fatalf("a RIB delete left %s at fd09::/64, want connected", got)
		}
		dp.AddRouteViaTunnelIn6(0, n6, 64, tun) // a route takes the slot
		dp.RemoveInterfaceAddr6(tun, a6, 64)
		if got := slot(); got != "next-hop" {
			t.Fatalf("fd09::/64 holds %s after the address went, want next-hop", got)
		}
		dp.SetInterfaceAddr6(tun, a6)
		dp.AddConnectedViaTunnel6(n6, 64, tun)
		dp.RemoveInterfaceAddr6(tun, a6, 64)
		if got := slot(); got != "nothing" {
			t.Fatalf("fd09::/64 holds %s after its address went, want nothing", got)
		}
	})
}

// The ownership mark lives in a pad byte. An adjacency is read per packet, and
// one more byte past the pad would move every field behind it.
func TestAdjacencyDidNotGrow(t *testing.T) {
	if got := unsafe.Sizeof(Adjacency{}); got != 136 {
		t.Fatalf("Adjacency is %d bytes, was 136 before the connected mark", got)
	}
}

// soIfOf is the interface the adjacency in a slot belongs to, and -1 for a slot
// that holds no adjacency.
func soIfOf(dp *Dataplane, h uint32) int {
	if h == 0 || fwdIsObj(h) {
		return -1
	}
	return int(dp.Adj[h].IfID)
}

// An address moves to another interface of the same table: a commit adds it
// there and removes it here, and the add may come first. Both routes are then
// the new interface's, and the removal on the old one must leave them. The rule
// is "this interface's route", not "an interface route".
func TestAddrRemovalLeavesAnotherInterfacesRoutes(t *testing.T) {
	dp := soRig6(t)
	vlan := dp.AddInterface(0, 100) // a second interface in the same table

	dp.SetInterfaceAddr(vlan, soAddr)
	dp.AddConnectedV4(soNet, 24, vlan)
	dp.RemoveInterfaceAddr(0, soAddr, 24)
	if got := soSlot4(dp, soNet, 24); got != "connected" {
		t.Errorf("10.2.0.0/24 holds %s after the old interface let go, want the new one's connected route", got)
	}
	if got := soSlot4(dp, soAddr, 32); got != "local" {
		t.Errorf("10.2.0.1/32 holds %s after the old interface let go, want the new one's local route", got)
	}
	if got := soIfOf(dp, dp.ifFib(0).routes[v4key{soNet, 24}].adj); got != int(vlan) {
		t.Errorf("10.2.0.0/24 is interface %d's route, want %d", got, vlan)
	}
	if got := soIfOf(dp, dp.ifFib(0).routes[v4key{soAddr, 32}].adj); got != int(vlan) {
		t.Errorf("10.2.0.1/32 is interface %d's route, want %d", got, vlan)
	}
	// and the new interface's own removal still takes them
	dp.RemoveInterfaceAddr(vlan, soAddr, 24)
	if a, b := soSlot4(dp, soNet, 24), soSlot4(dp, soAddr, 32); a != "nothing" || b != "nothing" {
		t.Errorf("after the new interface let go too: %s and %s, want nothing twice", a, b)
	}

	net6 := mask6(soAddr6, 64)
	dp.SetInterfaceAddr6(vlan, soAddr6)
	dp.AddConnected6(net6, 64, vlan)
	dp.RemoveInterfaceAddr6(0, soAddr6, 64)
	if got := soSlot6(dp, soAddr6, 64); got != "connected" {
		t.Errorf("2001:db8:2::/64 holds %s after the old interface let go, want connected", got)
	}
	if got := soSlot6(dp, soAddr6, 128); got != "local" {
		t.Errorf("2001:db8:2::1/128 holds %s after the old interface let go, want local", got)
	}
	if got := soIfOf(dp, dp.ifFib6(0).routes[v6key{net6, 64}]); got != int(vlan) {
		t.Errorf("2001:db8:2::/64 is interface %d's route, want %d", got, vlan)
	}
	if got := soIfOf(dp, dp.ifFib6(0).routes[v6key{soAddr6, 128}]); got != int(vlan) {
		t.Errorf("2001:db8:2::1/128 is interface %d's route, want %d", got, vlan)
	}
	dp.RemoveInterfaceAddr6(vlan, soAddr6, 64)
	if a, b := soSlot6(dp, soAddr6, 64), soSlot6(dp, soAddr6, 128); a != "nothing" || b != "nothing" {
		t.Errorf("after the new interface let go too: %s and %s, want nothing twice", a, b)
	}
}

// A host address is the address and nothing else: no connected route lands on
// the slot its local route holds, the router answers a ping to it, and it sends
// no ARP request for itself.
func TestHostAddressAnswersForItself(t *testing.T) {
	dp := lcRig(t)
	const lo uint32 = 0x0aff0001 // 10.255.0.1/32
	dp.SetInterfaceAddr(0, lo)
	dp.AddConnectedV4(lo, 32, 0)
	if got := soSlot4(dp, lo, 32); got != "local" {
		t.Fatalf("10.255.0.1/32 holds %s, want local", got)
	}
	out, _ := inject(t, dp, 0, mkEcho4(lo, 0x1234, 7))
	if out == nil || out[12] != 0x08 || out[13] != 0x00 {
		t.Fatalf("no echo reply from the host address (tx=%x, drops %v)", out, dp.Drops)
	}
	if dp.Arp.RequestsSent != 0 {
		t.Errorf("the router sent %d ARP request(s) for its own address", dp.Arp.RequestsSent)
	}
	dp.RemoveInterfaceAddr(0, lo, 32)
	if got := soSlot4(dp, lo, 32); got != "nothing" {
		t.Errorf("10.255.0.1/32 holds %s after the address went, want nothing", got)
	}

	lo6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	dp.SetInterfaceAddr6(0, lo6)
	dp.AddConnected6(lo6, 128, 0)
	if got := soSlot6(dp, lo6, 128); got != "local" {
		t.Errorf("2001:db8:ff::1/128 holds %s, want local", got)
	}
	dp.RemoveInterfaceAddr6(0, lo6, 128)
	if got := soSlot6(dp, lo6, 128); got != "nothing" {
		t.Errorf("2001:db8:ff::1/128 holds %s after the address went, want nothing", got)
	}
}
