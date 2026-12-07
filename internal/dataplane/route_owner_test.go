package dataplane

import "testing"

// A FIB slot has one occupant and several writers: the RIB (next-hop, discard
// and next-table routes), and the reconciler that writes tunnel-egress routes
// directly. A commit that changes a route from one kind to another can be two
// of them handing the slot over, and the incoming one usually writes first.
// The outgoing writer's removal must therefore delete the prefix only while the
// slot still holds what that writer put there. It used to delete
// unconditionally, so `tunnel` -> `next-hop` (and most of the other kind
// changes) ended with no route at all.
//
// The three RIB kinds never hand over to each other this way: the RIB answers a
// change of kind with one replacing add. Its delete of a slot a direct route
// took is filtered by the runner's claim, not here, so the RIB writers appear
// below only as the incoming side.
func TestRemovalLeavesAnotherOwnersRoute(t *testing.T) {
	const pfx, plen, dst = uint32(0xc0a80200), uint8(24), uint32(0xc0a80205) // 192.168.2.0/24
	pfx6 := mkIP6(0x2001, 0x0db8, 2)
	dst6 := pfx6
	dst6[15] = 5

	type writer struct {
		name   string
		rib    bool // written and withdrawn by the RIB
		add    func(dp *Dataplane, tun, tun2 uint16)
		remove func(dp *Dataplane, tun, tun2 uint16)
	}
	writers := []writer{
		{"next-hop", true,
			func(dp *Dataplane, _, _ uint16) { dp.AddRouteV4(pfx, plen, 0xc0a80105, 0) },
			func(dp *Dataplane, _, _ uint16) { dp.DeleteRouteV4(pfx, plen, 0) }},
		{"discard", true,
			func(dp *Dataplane, _, _ uint16) { dp.AddRouteV4Discard(0, pfx, plen) },
			func(dp *Dataplane, _, _ uint16) { dp.DeleteRouteV4ByFib(0, pfx, plen) }},
		{"next-table", true,
			func(dp *Dataplane, _, _ uint16) { dp.AddRouteV4NextTable(0, 7, pfx, plen) },
			func(dp *Dataplane, _, _ uint16) { dp.DeleteRouteV4ByFib(0, pfx, plen) }},
		{"gre", false,
			func(dp *Dataplane, tun, _ uint16) { dp.AddRouteViaGRE4(0, pfx, plen, tun) },
			func(dp *Dataplane, tun, _ uint16) { dp.RemoveRouteViaGRE4(0, pfx, plen, tun) }},
		{"gre2", false,
			func(dp *Dataplane, _, tun2 uint16) { dp.AddRouteViaGRE4(0, pfx, plen, tun2) },
			func(dp *Dataplane, _, tun2 uint16) { dp.RemoveRouteViaGRE4(0, pfx, plen, tun2) }},
	}
	rig := func(t *testing.T) (*Dataplane, uint16, uint16) {
		dp, tun := greRig(t)
		dp.RemoveRouteViaGRE4(0, pfx, plen, tun) // the rig's own route: start empty
		tun2 := dp.AddGRETunnel(greLocal, greRemote+1, GREOptions{})
		return dp, tun, tun2
	}
	look := func(dp *Dataplane) uint32 { return dp.v4Fibs[0].Lookup(dst) }

	// every writer's word must differ from every other's and from "no route",
	// or the comparisons below could not tell a kept route from a deleted one
	dp, tun, tun2 := rig(t)
	empty := look(dp)
	words := map[uint32]string{empty: "no route"}
	for _, w := range writers {
		w.add(dp, tun, tun2)
		got := look(dp)
		if prev, dup := words[got]; dup {
			t.Fatalf("%s reads the same as %s (%#x): the test cannot tell them apart", w.name, prev, got)
		}
		words[got] = w.name
		w.remove(dp, tun, tun2)
		if look(dp) != empty {
			t.Fatalf("%s: its own removal left %#x, want the empty slot %#x", w.name, look(dp), empty)
		}
	}

	for _, old := range writers {
		for _, cur := range writers {
			if old.name == cur.name || old.rib {
				continue
			}
			t.Run(old.name+" removed after "+cur.name+" took the slot", func(t *testing.T) {
				dp, tun, tun2 := rig(t)
				old.add(dp, tun, tun2)
				cur.add(dp, tun, tun2) // the new owner writes first
				want := look(dp)
				old.remove(dp, tun, tun2) // then the old owner withdraws
				if got := look(dp); got != want {
					t.Fatalf("the %s removal changed the %s route: %#x -> %#x (%s)", old.name, cur.name, want, got, words[got])
				}
			})
		}
	}

	t.Run("ipv6 tunnel removed after a RIB route took the slot", func(t *testing.T) {
		dp, tun := greRig(t)
		dp.RemoveRouteViaGRE6(0, pfx6, 64, tun)
		look6 := func() uint32 { return dp.v6Fibs[0].Lookup(&dst6) }
		empty := look6()
		host6 := mkIP6(0x2001, 0x0db8, 1)
		host6[15] = 0x05

		dp.AddRouteViaGRE6(0, pfx6, 64, tun)
		viaTun := look6()
		dp.AddRoute6Discard(0, pfx6, 64)
		disc := look6()
		if disc == viaTun || disc == empty || viaTun == empty {
			t.Fatalf("discard reads %#x, tunnel %#x, empty %#x: not distinct", disc, viaTun, empty)
		}
		dp.RemoveRouteViaGRE6(0, pfx6, 64, tun)
		if got := look6(); got != disc {
			t.Fatalf("the tunnel removal changed the discard route: %#x -> %#x", disc, got)
		}

		dp.AddRouteViaGRE6(0, pfx6, 64, tun)
		dp.AddRoute6(pfx6, 64, host6, 0)
		want := look6()
		if want == disc || want == viaTun || want == empty {
			t.Fatalf("next hop reads %#x, discard %#x, tunnel %#x, empty %#x: not distinct", want, disc, viaTun, empty)
		}
		dp.RemoveRouteViaGRE6(0, pfx6, 64, tun)
		if got := look6(); got != want {
			t.Fatalf("the tunnel removal changed the next-hop route: %#x -> %#x", want, got)
		}
		dp.DeleteRoute6ByFib(0, pfx6, 64)
		if got := look6(); got != empty {
			t.Fatalf("the RIB's own removal left %#x, want %#x", got, empty)
		}
	})
}
