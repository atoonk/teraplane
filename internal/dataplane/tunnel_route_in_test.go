package dataplane

import (
	"encoding/binary"
	"testing"
)

// A `tunnel` route is a RIB route (rib.KindTunnel), installed in the table it
// was written in by AddRouteViaTunnelIn4/6 and withdrawn by the RIB's ordinary
// delete. These tests pin the install on both kinds of tunnel interface, in a
// table other than the tunnel's own, and its refusal of an interface that is
// not a tunnel.

// tunInRig is TestGRETunnelInVRF's topology without its tunnel route: the
// customer port if0 in table 2, the underlay if1 in table 1 with the route to
// the remote endpoint, and a GRE tunnel bound to the underlay table.
func tunInRig(t *testing.T) (dp *Dataplane, tunIf uint16) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, greUnderlayMAC)
	dp.BindInterfaceV4Fib(1, 1)
	dp.BindInterfaceV6Fib(1, 1)
	dp.SetInterfaceAddr(1, greLocal)
	dp.AddNeighborStatic(1, greRemote, greNbrMAC)
	dp.AddRouteV4(greRemote, 32, greRemote, 1)
	dp.SetPortMAC(0, greIf0MAC)
	dp.BindInterfaceV4Fib(0, 2)
	dp.BindInterfaceV6Fib(0, 2)
	dp.SetInterfaceAddr(0, ingressIP)
	dp.SetInterfaceAddr6(0, mkIP6(0x2001, 0x0db8, 1))
	tunIf = dp.AddGRETunnel(greLocal, greRemote, GREOptions{})
	dp.BindInterfaceV4Fib(tunIf, 1)
	dp.BindInterfaceV6Fib(tunIf, 1)
	return dp, tunIf
}

func tunInSlot4(dp *Dataplane, fib FibID, prefix uint32, plen uint8) uint32 {
	return dp.v4Fibs[dp.V4FibIndex(fib)].routes[v4key{prefix & plenMask(plen), plen}].adj
}

func tunInSlot6(dp *Dataplane, fib FibID, prefix IP6, plen uint8) uint32 {
	return dp.v6Fibs[dp.V6FibIndex(fib)].routes[v6key{mask6(prefix, plen), plen}]
}

func TestTunnelRouteInGRE(t *testing.T) {
	const net4 uint32 = 0xc0a80200 // 192.168.2.0/24
	net6 := mkIP6(0x2001, 0x0db8, 2)
	dst6 := net6
	dst6[15] = 5

	t.Run("forwards from the table the route is in", func(t *testing.T) {
		dp, tun := tunInRig(t)
		if out, _ := inject(t, dp, 0, innerV4(net4|5, 64, 20)); out != nil {
			t.Fatal("control: forwarded before the route was installed")
		}
		if !dp.AddRouteViaTunnelIn4(2, net4, 24, tun) {
			t.Fatal("install into a GRE tunnel refused")
		}
		out, meta := inject(t, dp, 0, innerV4(net4|5, 64, 20))
		if out == nil || meta.OutputIf != 1 {
			t.Fatalf("not sent out the underlay: out=%v if=%d drops=%v", out != nil, meta.OutputIf, dp.Drops)
		}
		inner := checkOuterGRE(t, out, greProtoIPv4)
		if binary.BigEndian.Uint32(inner[16:20]) != net4|5 {
			t.Fatalf("inner destination %x", inner[16:20])
		}
		// in the route's table only: neither the tunnel's own nor the default
		for _, fib := range []FibID{0, 1} {
			if h := tunInSlot4(dp, fib, net4, 24); h != 0 {
				t.Fatalf("the route is also in table %d (handle %d)", fib, h)
			}
		}
		if dp.Pool.NumFree() != dp.Pool.Cap() {
			t.Fatal("buffer leak")
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		dp, tun := tunInRig(t)
		if out, _ := inject(t, dp, 0, innerV6(dst6, 64, 20)); out != nil {
			t.Fatal("control: forwarded before the route was installed")
		}
		if !dp.AddRouteViaTunnelIn6(2, net6, 64, tun) {
			t.Fatal("install into a GRE tunnel refused")
		}
		out, meta := inject(t, dp, 0, innerV6(dst6, 64, 20))
		if out == nil || meta.OutputIf != 1 {
			t.Fatalf("not sent out the underlay: out=%v if=%d drops=%v", out != nil, meta.OutputIf, dp.Drops)
		}
		checkOuterGRE(t, out, greProtoIPv6)
		for _, fib := range []FibID{0, 1} {
			if h := tunInSlot6(dp, fib, net6, 64); h != 0 {
				t.Fatalf("the route is also in table %d (handle %d)", fib, h)
			}
		}
	})

	t.Run("the RIB's delete withdraws it and the counts balance", func(t *testing.T) {
		dp, tun := tunInRig(t)
		a4, a6 := dp.fwdTunnelAdjs(tun)
		r4, r6 := dp.adjRefs[a4], dp.adjRefs[a6]
		used, _ := dp.AdjInUse()

		dp.AddRouteViaTunnelIn4(2, net4, 24, tun)
		dp.AddRouteViaTunnelIn4(2, net4, 24, tun) // the same route again: nothing to count
		dp.AddRouteViaTunnelIn4(0, 0x0a630000, 16, tun)
		dp.AddRouteViaTunnelIn6(2, net6, 64, tun)
		dp.AddRouteViaTunnelIn6(2, net6, 64, tun)
		if got := dp.adjRefs[a4]; got != r4+2 {
			t.Fatalf("v4 tunnel adjacency held %d times after two routes, want %d", got, r4+2)
		}
		if got := dp.adjRefs[a6]; got != r6+1 {
			t.Fatalf("v6 tunnel adjacency held %d times after one route, want %d", got, r6+1)
		}
		if tunInSlot4(dp, 2, net4, 24) != a4 || tunInSlot4(dp, 0, 0x0a630000, 16) != a4 || tunInSlot6(dp, 2, net6, 64) != a6 {
			t.Fatal("a route does not hold the tunnel's adjacency")
		}

		dp.DeleteRouteV4ByFib(2, net4, 24)
		dp.DeleteRouteV4ByFib(0, 0x0a630000, 16)
		dp.DeleteRoute6ByFib(2, net6, 64)
		if tunInSlot4(dp, 2, net4, 24) != 0 || tunInSlot4(dp, 0, 0x0a630000, 16) != 0 || tunInSlot6(dp, 2, net6, 64) != 0 {
			t.Fatal("a route survived the RIB's delete")
		}
		if dp.adjRefs[a4] != r4 || dp.adjRefs[a6] != r6 {
			t.Fatalf("tunnel adjacency counts %d/%d after the deletes, want %d/%d", dp.adjRefs[a4], dp.adjRefs[a6], r4, r6)
		}
		if now, _ := dp.AdjInUse(); now != used {
			t.Fatalf("%d adjacencies in use, want %d", now, used)
		}
		if out, _ := inject(t, dp, 0, innerV4(net4|5, 64, 20)); out != nil {
			t.Fatal("still forwards after the delete")
		}
	})

	t.Run("replaces and is replaced by a next-hop route", func(t *testing.T) {
		dp, tun := tunInRig(t)
		a4, _ := dp.fwdTunnelAdjs(tun)
		r4 := dp.adjRefs[a4]
		dp.AddNeighborStatic(0, 0xc0a80105, greHostMAC)
		used, _ := dp.AdjInUse()

		dp.AddRouteV4(net4, 24, 0xc0a80105, 0) // via the host on if0, in if0's table (2)
		if !dp.AddRouteViaTunnelIn4(2, net4, 24, tun) || tunInSlot4(dp, 2, net4, 24) != a4 {
			t.Fatal("the tunnel route did not take the slot")
		}
		if now, _ := dp.AdjInUse(); now != used {
			t.Fatalf("the displaced next-hop adjacency was not released: %d in use, want %d", now, used)
		}
		dp.AddRouteV4(net4, 24, 0xc0a80105, 0)
		if dp.adjRefs[a4] != r4 {
			t.Fatalf("tunnel adjacency held %d times after being displaced, want %d", dp.adjRefs[a4], r4)
		}
		dp.DeleteRouteV4ByFib(2, net4, 24)
		if now, _ := dp.AdjInUse(); now != used {
			t.Fatalf("%d adjacencies in use at the end, want %d", now, used)
		}
	})
}

func TestTunnelRouteInUserspace(t *testing.T) {
	const net4 uint32 = 0x0a630000 // 10.99.0.0/16
	net6 := IP6{0xfd, 0x63}
	dp, _ := tunInRig(t)
	tun := dp.AddTunnelInterface([6]byte{0x02, 0x77, 0x67, 0, 0, 7}) // in the default table
	a4, a6 := dp.fwdTunnelAdjs(tun)
	if a4 == 0 || a6 == 0 {
		t.Fatal("a userspace tunnel has no adjacency")
	}
	if !dp.AddRouteViaTunnelIn4(2, net4, 16, tun) || !dp.AddRouteViaTunnelIn6(2, net6, 16, tun) {
		t.Fatal("install into a userspace tunnel refused")
	}
	if tunInSlot4(dp, 2, net4, 16) != a4 || tunInSlot6(dp, 2, net6, 16) != a6 {
		t.Fatal("the routes are not in the table they were written in")
	}
	// not in the table the tunnel interface is bound to
	if tunInSlot4(dp, 0, net4, 16) != 0 || tunInSlot6(dp, 0, net6, 16) != 0 {
		t.Fatal("the routes landed in the tunnel interface's table")
	}
	// a customer packet leaves by the tunnel interface, whose port is its id
	out, meta := inject(t, dp, 0, innerV4(net4|5, 64, 20))
	if out == nil || meta.OutputIf != tun {
		t.Fatalf("not handed to the tunnel: out=%v if=%d want %d drops=%v", out != nil, meta.OutputIf, tun, dp.Drops)
	}
	dp.DeleteRouteV4ByFib(2, net4, 16)
	dp.DeleteRoute6ByFib(2, net6, 16)
	if tunInSlot4(dp, 2, net4, 16) != 0 || tunInSlot6(dp, 2, net6, 16) != 0 {
		t.Fatal("a route survived the RIB's delete")
	}
}

// An interface that is not a tunnel is refused and nothing is installed. The
// removed-tunnel case is the one that matters: its id is a tombstone, and the
// older AddRouteViaGRE4 dereferences the tunnel state it no longer has.
func TestTunnelRouteInRefusesNonTunnel(t *testing.T) {
	const net4 uint32 = 0xc0a80200
	net6 := mkIP6(0x2001, 0x0db8, 2)
	dp, tun := tunInRig(t)
	check := func(name string, ifID uint16) {
		t.Helper()
		if dp.AddRouteViaTunnelIn4(2, net4, 24, ifID) || dp.AddRouteViaTunnelIn6(2, net6, 64, ifID) {
			t.Fatalf("%s: install accepted", name)
		}
		if tunInSlot4(dp, 2, net4, 24) != 0 || tunInSlot6(dp, 2, net6, 64) != 0 {
			t.Fatalf("%s: refused, and a route is in the table", name)
		}
	}
	check("a routed port", 0)
	check("an id past the interface table", 9999)
	// control: the same call on the live tunnel is accepted
	if !dp.AddRouteViaTunnelIn4(2, net4, 24, tun) {
		t.Fatal("control: the live tunnel was refused")
	}
	dp.DeleteRouteV4ByFib(2, net4, 24)
	dp.RemoveGRETunnel(greLocal, greRemote)
	check("a removed tunnel", tun)
}
