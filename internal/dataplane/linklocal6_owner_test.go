package dataplane

import (
	"github.com/atoonk/teraplane/internal/wire"
	"testing"
)

// A port and its VLAN units share one link-local and one local /128, and the
// /128 names one of them (show route prints it). Which one must follow from
// who holds the address now, not from the order they took it and let go of
// it: a config reached by live commits shows what a boot of it shows.
func TestIPv6SharedLinkLocalOwnerIgnoresHistory(t *testing.T) {
	rig := func() *Dataplane {
		dp := NewForwarder(Config{Routes: -1, Outputs: 2})
		dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
		return dp
	}
	unit := func(dp *Dataplane, vid wire.VLAN) uint16 {
		id := dp.AddInterface(0, vid)
		if _, ok := dp.SetInterfaceLinkLocal6(id); !ok {
			t.Fatalf("vlan %d got no link-local", vid)
		}
		return id
	}
	// owner is the VLAN of the interface the /128 names (0: the port).
	owner := func(dp *Dataplane) wire.VLAN {
		for id := range dp.ifs.entries {
			if ll, ok := dp.LinkLocal6(uint16(id)); ok {
				adj := dp.ifFib6(uint16(id)).Lookup(&ll)
				if adj == 0 || fwdIsObj(adj) || dp.Adj[adj].Kind != AdjLocal {
					t.Fatalf("the link-local does not deliver locally")
				}
				if !dp.ifs.entries[dp.Adj[adj].IfID].hasAddr6(ll) {
					t.Fatalf("the /128 names interface %d, which does not hold the address", dp.Adj[adj].IfID)
				}
				return dp.ifs.entries[dp.Adj[adj].IfID].vlan
			}
		}
		t.Fatal("no interface holds a link-local")
		return 0
	}

	// With the port holding it too.
	boot := rig()
	boot.SetInterfaceLinkLocal6(0)
	unit(boot, 200)
	want := owner(boot)

	live := rig()
	live.SetInterfaceLinkLocal6(0)
	unit(live, 200)
	live.RemoveInterface(unit(live, 300))
	if got := owner(live); got != want {
		t.Errorf("after a second unit came and went the /128 names vlan %d; a boot names vlan %d", got, want)
	}

	live = rig()
	live.SetInterfaceLinkLocal6(0)
	u300 := unit(live, 300)
	unit(live, 200)
	live.RemoveInterface(u300)
	if got := owner(live); got != want {
		t.Errorf("units created 300 then 200, 300 removed: the /128 names vlan %d; a boot names vlan %d", got, want)
	}

	live = rig()
	live.SetInterfaceLinkLocal6(0)
	unit(live, 200)
	live.ClearInterfaceLinkLocal6(0) // the port moves table and comes back
	live.SetInterfaceLinkLocal6(0)
	if got := owner(live); got != want {
		t.Errorf("after the port re-took its link-local the /128 names vlan %d; a boot names vlan %d", got, want)
	}

	// Units only (the port itself holds none): boot creates them in VLAN
	// order, a live commit in any order.
	boot = rig()
	unit(boot, 200)
	unit(boot, 300)
	want = owner(boot)
	live = rig()
	unit(live, 300)
	unit(live, 200)
	if got := owner(live); got != want {
		t.Errorf("units created 300 then 200: the /128 names vlan %d; created 200 then 300 it names vlan %d", got, want)
	}
	// The named unit goes: the one left takes the /128.
	u200, _ := live.VLANInterface(0, 200)
	live.RemoveInterface(u200)
	if got := owner(live); got != 300 {
		t.Errorf("vlan 200 removed: the /128 names vlan %d, want the remaining 300", got)
	}
}
