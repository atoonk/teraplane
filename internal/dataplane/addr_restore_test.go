package dataplane

import "testing"

// RestoreAddrRoute4/6 put an address's route back after the RIB withdrew a
// route of its own from the same slot. These tests pin what it installs and,
// as much, when it installs nothing.

var arGw6 = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}

// The sequence a failed commit produces, on the dataplane alone: the RIB
// installs over the address's route, then withdraws. Without the restore the
// slot is empty and stays empty; the address is still on the interface.
func TestRestoreAddrRouteAfterRibWithdraws(t *testing.T) {
	net6 := mask6(soAddr6, 64)
	for _, tc := range []struct {
		name            string
		install, remove func(dp *Dataplane)
		slot            func(dp *Dataplane) string
		restore         func(dp *Dataplane)
		want            string
	}{
		{"v4 connected, discard",
			func(dp *Dataplane) { dp.AddRouteV4Discard(0, soNet, 24) },
			func(dp *Dataplane) { dp.DeleteRouteV4ByFib(0, soNet, 24) },
			func(dp *Dataplane) string { return soSlot4(dp, soNet, 24) },
			func(dp *Dataplane) { dp.RestoreAddrRoute4(0, soNet, 24, 0, false) }, "connected"},
		{"v4 connected, next hop",
			func(dp *Dataplane) { dp.AddRouteV4(soNet, 24, 0x0a030009, 0) },
			func(dp *Dataplane) { dp.DeleteRouteV4ByFib(0, soNet, 24) },
			func(dp *Dataplane) string { return soSlot4(dp, soNet, 24) },
			func(dp *Dataplane) { dp.RestoreAddrRoute4(0, soNet, 24, 0, false) }, "connected"},
		{"v4 local, discard",
			func(dp *Dataplane) { dp.AddRouteV4Discard(0, soAddr, 32) },
			func(dp *Dataplane) { dp.DeleteRouteV4ByFib(0, soAddr, 32) },
			func(dp *Dataplane) string { return soSlot4(dp, soAddr, 32) },
			func(dp *Dataplane) { dp.RestoreAddrRoute4(0, soAddr, 32, 0, false) }, "local"},
		{"v6 connected, discard",
			func(dp *Dataplane) { dp.AddRoute6Discard(0, net6, 64) },
			func(dp *Dataplane) { dp.DeleteRoute6ByFib(0, net6, 64) },
			func(dp *Dataplane) string { return soSlot6(dp, net6, 64) },
			func(dp *Dataplane) { dp.RestoreAddrRoute6(0, net6, 64, 0, false) }, "connected"},
		{"v6 connected, next hop",
			func(dp *Dataplane) { dp.AddRoute6(net6, 64, arGw6, 0) },
			func(dp *Dataplane) { dp.DeleteRoute6ByFib(0, net6, 64) },
			func(dp *Dataplane) string { return soSlot6(dp, net6, 64) },
			func(dp *Dataplane) { dp.RestoreAddrRoute6(0, net6, 64, 0, false) }, "connected"},
		{"v6 local, discard",
			func(dp *Dataplane) { dp.AddRoute6Discard(0, soAddr6, 128) },
			func(dp *Dataplane) { dp.DeleteRoute6ByFib(0, soAddr6, 128) },
			func(dp *Dataplane) string { return soSlot6(dp, soAddr6, 128) },
			func(dp *Dataplane) { dp.RestoreAddrRoute6(0, soAddr6, 128, 0, false) }, "local"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := soRig6(t)
			base, _ := dp.AdjInUse()
			tc.install(dp)
			tc.remove(dp)
			// The control: this is the state the restore exists for. If the
			// slot were not empty here the test would prove nothing.
			if got := tc.slot(dp); got != "nothing" {
				t.Fatalf("after the RIB's install and withdrawal the slot holds %s, want nothing", got)
			}
			tc.restore(dp)
			if got := tc.slot(dp); got != tc.want {
				t.Fatalf("after the restore the slot holds %s, want %s", got, tc.want)
			}
			// A second restore finds the slot taken and allocates nothing.
			used, _ := dp.AdjInUse()
			tc.restore(dp)
			if again, _ := dp.AdjInUse(); again != used {
				t.Errorf("a second restore allocated an adjacency (%d -> %d)", used, again)
			}
			if used != base {
				t.Errorf("adjacencies in use %d after the round trip, %d before", used, base)
			}
			// The restored route is the address's: removing the address
			// removes it, as it removes the one installed at the start.
			dp.RemoveInterfaceAddr(0, soAddr, 24)
			dp.RemoveInterfaceAddr6(0, soAddr6, 64)
			if got := tc.slot(dp); got != "nothing" {
				t.Errorf("the restored route outlived its address: %s", got)
			}
		})
	}
}

// What the restored connected route does with a packet: it resolves on the
// wire, as the original did.
func TestRestoredConnectedRouteGleans(t *testing.T) {
	dp := soRig6(t)
	was := dp.Adj[dp.ifFib(0).Lookup(soHost)]
	dp.AddRouteV4Discard(0, soNet, 24)
	dp.DeleteRouteV4ByFib(0, soNet, 24)
	dp.RestoreAddrRoute4(0, soNet, 24, 0, false)
	h := dp.ifFib(0).Lookup(soHost)
	if h == 0 {
		t.Fatal("10.2.0.99 has no route after the restore")
	}
	if got := dp.Adj[h]; got.Kind != AdjGlean || got.IfID != was.IfID || got.Port != was.Port || got.V6 {
		t.Errorf("restored adjacency kind=%v if=%d port=%d v6=%v, the original was kind=%v if=%d port=%d",
			got.Kind, got.IfID, got.Port, got.V6, was.Kind, was.IfID, was.Port)
	}

	h6 := soHost6
	was6 := dp.Adj[dp.ifFib6(0).Lookup(&h6)]
	net6 := mask6(soAddr6, 64)
	dp.AddRoute6Discard(0, net6, 64)
	dp.DeleteRoute6ByFib(0, net6, 64)
	dp.RestoreAddrRoute6(0, net6, 64, 0, false)
	g := dp.ifFib6(0).Lookup(&h6)
	if g == 0 {
		t.Fatal("2001:db8:2::63 has no route after the restore")
	}
	if got := dp.Adj[g]; got.Kind != AdjGlean || got.IfID != was6.IfID || got.Port != was6.Port || !got.V6 {
		t.Errorf("restored v6 adjacency kind=%v if=%d port=%d v6=%v, the original was kind=%v if=%d port=%d",
			got.Kind, got.IfID, got.Port, got.V6, was6.Kind, was6.IfID, was6.Port)
	}
}

// A slot somebody holds is left alone, whoever holds it.
func TestRestoreAddrRouteLeavesAnOccupiedSlot(t *testing.T) {
	dp := soRig6(t)
	net6 := mask6(soAddr6, 64)

	// the address's own route is already there
	before := dp.ifFib(0).routes[v4key{soNet, 24}].adj
	dp.RestoreAddrRoute4(0, soNet, 24, 0, false)
	if after := dp.ifFib(0).routes[v4key{soNet, 24}].adj; after != before {
		t.Errorf("restore replaced the connected route that was there (adj %d -> %d)", before, after)
	}

	// a route of the RIB's is there
	dp.AddRouteV4(soNet, 24, 0x0a030009, 0)
	dp.AddRouteV4Discard(0, soAddr, 32)
	dp.AddRoute6(net6, 64, arGw6, 0)
	dp.AddRoute6Discard(0, soAddr6, 128)
	dp.RestoreAddrRoute4(0, soNet, 24, 0, false)
	dp.RestoreAddrRoute4(0, soAddr, 32, 0, false)
	dp.RestoreAddrRoute6(0, net6, 64, 0, false)
	dp.RestoreAddrRoute6(0, soAddr6, 128, 0, false)
	for what, got := range map[string]string{
		"10.2.0.0/24":       soSlot4(dp, soNet, 24),
		"2001:db8:2::/64":   soSlot6(dp, net6, 64),
		"10.2.0.1/32":       soSlot4(dp, soAddr, 32),
		"2001:db8:2::1/128": soSlot6(dp, soAddr6, 128),
	} {
		want := "next-hop"
		if what == "10.2.0.1/32" || what == "2001:db8:2::1/128" {
			want = "discard"
		}
		if got != want {
			t.Errorf("%s holds %s after a restore over the RIB's route, want %s", what, got, want)
		}
	}
}

// No address, no route: the restore never makes one up. This is the commit
// that adds an address: the RIB hears of it first and withdraws its route, and
// the address's routes arrive with the address.
func TestRestoreAddrRouteNeedsTheAddress(t *testing.T) {
	dp := soRig6(t)
	other := uint32(0x0a090000) // 10.9.0.0/24: no address of the interface lies in it
	other6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 9}
	dp.RestoreAddrRoute4(0, other, 24, 0, false)
	dp.RestoreAddrRoute4(0, soHost, 32, 0, false) // inside the subnet, not the address
	dp.RestoreAddrRoute6(0, other6, 64, 0, false)
	dp.RestoreAddrRoute6(0, soHost6, 128, 0, false)
	for what, got := range map[string]string{
		"10.9.0.0/24":        soSlot4(dp, other, 24),
		"10.2.0.99/32":       soSlot4(dp, soHost, 32),
		"2001:db8:9::/64":    soSlot6(dp, other6, 64),
		"2001:db8:2::63/128": soSlot6(dp, soHost6, 128),
	} {
		if got != "nothing" {
			t.Errorf("%s holds %s: a route was restored for an address the interface does not have", what, got)
		}
	}

	// after the address is removed, too
	dp.RemoveInterfaceAddr(0, soAddr, 24)
	dp.RemoveInterfaceAddr6(0, soAddr6, 64)
	dp.RestoreAddrRoute4(0, soNet, 24, 0, false)
	dp.RestoreAddrRoute4(0, soAddr, 32, 0, false)
	dp.RestoreAddrRoute6(0, mask6(soAddr6, 64), 64, 0, false)
	dp.RestoreAddrRoute6(0, soAddr6, 128, 0, false)
	for what, got := range map[string]string{
		"10.2.0.0/24":       soSlot4(dp, soNet, 24),
		"10.2.0.1/32":       soSlot4(dp, soAddr, 32),
		"2001:db8:2::/64":   soSlot6(dp, soAddr6, 64),
		"2001:db8:2::1/128": soSlot6(dp, soAddr6, 128),
	} {
		if got != "nothing" {
			t.Errorf("%s holds %s: a route was restored for a removed address", what, got)
		}
	}
}

// An interface bound to another table gets nothing restored in this one, and
// an interface that does not exist is not an index out of range.
func TestRestoreAddrRouteRespectsTheTableBinding(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	dp.BindInterfaceV4Fib(0, 5)
	dp.BindInterfaceV6Fib(0, 5)
	dp.SetInterfaceAddr(0, soAddr)
	dp.AddConnectedV4(soNet, 24, 0)
	dp.SetInterfaceAddr6(0, soAddr6)
	dp.AddConnected6(mask6(soAddr6, 64), 64, 0)
	net6 := mask6(soAddr6, 64)

	dp.RestoreAddrRoute4(0, soNet, 24, 0, false)
	dp.RestoreAddrRoute4(0, soAddr, 32, 0, false)
	dp.RestoreAddrRoute6(0, net6, 64, 0, false)
	dp.RestoreAddrRoute6(0, soAddr6, 128, 0, false)
	main4, main6 := dp.v4Fibs[dp.V4FibIndex(0)], dp.v6Fibs[dp.V6FibIndex(0)]
	if n := len(main4.routes); n != 0 {
		t.Errorf("the default IPv4 table holds %d routes for an interface bound to table 5", n)
	}
	if n := len(main6.routes); n != 0 {
		t.Errorf("the default IPv6 table holds %d routes for an interface bound to table 5", n)
	}

	// In its own table it works as anywhere.
	dp.AddRouteV4Discard(5, soNet, 24)
	dp.DeleteRouteV4ByFib(5, soNet, 24)
	dp.AddRoute6Discard(5, net6, 64)
	dp.DeleteRoute6ByFib(5, net6, 64)
	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "nothing/nothing" {
		t.Fatalf("control: table 5 slots hold %s, want nothing/nothing", got)
	}
	dp.RestoreAddrRoute4(5, soNet, 24, 0, false)
	dp.RestoreAddrRoute6(5, net6, 64, 0, false)
	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "connected/connected" {
		t.Errorf("table 5 slots hold %s after the restore, want connected/connected", got)
	}

	// no such interface
	dp.RestoreAddrRoute4(0, soNet, 24, 4000, false)
	dp.RestoreAddrRoute6(0, net6, 64, 4000, false)
}

// A userspace tunnel's connected route goes through the tunnel, not through a
// glean adjacency (there is no L2 to resolve on), and it is still the
// interface's route: removing the address removes it.
func TestRestoreAddrRouteThroughATunnel(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0, 0, 1})
	dp.SetInterfaceAddr(0, soAddr)
	dp.AddConnectedViaTunnel4(soNet, 24, 0)
	dp.SetInterfaceAddr6(0, soAddr6)
	net6 := mask6(soAddr6, 64)
	dp.AddConnectedViaTunnel6(net6, 64, 0)
	was4 := dp.ifFib(0).routes[v4key{soNet, 24}].adj
	was6 := dp.ifFib6(0).routes[v6key{net6, 64}]

	dp.AddRouteV4Discard(0, soNet, 24)
	dp.DeleteRouteV4ByFib(0, soNet, 24)
	dp.AddRoute6Discard(0, net6, 64)
	dp.DeleteRoute6ByFib(0, net6, 64)
	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "nothing/nothing" {
		t.Fatalf("control: slots hold %s, want nothing/nothing", got)
	}
	dp.RestoreAddrRoute4(0, soNet, 24, 0, true)
	dp.RestoreAddrRoute6(0, net6, 64, 0, true)
	if got := dp.ifFib(0).routes[v4key{soNet, 24}].adj; got != was4 {
		t.Errorf("restored v4 tunnel route uses adjacency %d, the original used %d", got, was4)
	}
	if got := dp.ifFib6(0).routes[v6key{net6, 64}]; got != was6 {
		t.Errorf("restored v6 tunnel route uses adjacency %d, the original used %d", got, was6)
	}
	if a := dp.Adj[was4]; a.Kind == AdjGlean || !a.connected {
		t.Errorf("tunnel connected adjacency is kind=%v connected=%v, want a marked next hop", a.Kind, a.connected)
	}
	dp.RemoveInterfaceAddr(0, soAddr, 24)
	dp.RemoveInterfaceAddr6(0, soAddr6, 64)
	if got := soSlot4(dp, soNet, 24) + "/" + soSlot6(dp, net6, 64); got != "nothing/nothing" {
		t.Errorf("the restored tunnel routes outlived the address: %s", got)
	}
}
