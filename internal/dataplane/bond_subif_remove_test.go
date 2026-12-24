package dataplane

import (
	"github.com/atoonk/teraplane/internal/wire"
	"testing"
)

// A bond's 802.1Q subinterface is classified on every member, so retiring it
// has to stop the demux on every member, and the bundle has to forget it: a
// later membership change re-points each remaining subinterface's
// classification at the new members.
func TestRemoveBondSubinterface(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	bond := dp.AddBond([6]byte{2, 0, 0, 0, 0, 9}, []uint16{0, 1})
	s100 := dp.AddBondSubif(bond, 100)
	s200 := dp.AddBondSubif(bond, 200)
	is := func(port uint16, vid wire.VLAN) int {
		if id, ok := dp.VLANInterface(port, vid); ok {
			return int(id)
		}
		return -1
	}
	for _, p := range []uint16{0, 1} {
		if is(p, 100) != int(s100) || is(p, 200) != int(s200) {
			t.Fatalf("control: port %d classifies 100 as %d, 200 as %d", p, is(p, 100), is(p, 200))
		}
	}

	dp.RemoveInterface(s100)
	for _, p := range []uint16{0, 1} {
		if got := is(p, 100); got != -1 {
			t.Errorf("after the removal port %d still classifies vlan 100 as interface %d", p, got)
		}
		if got := is(p, 200); got != int(s200) {
			t.Errorf("the removal of vlan 100 moved vlan 200 on port %d to %d", p, got)
		}
	}

	// Port 2 joins, port 1 leaves: only the surviving subinterface follows.
	if !dp.SetBondMembers(bond, []uint16{0, 2}) {
		t.Fatal("SetBondMembers refused")
	}
	for _, p := range []uint16{0, 1, 2} {
		if got := is(p, 100); got != -1 {
			t.Errorf("after a membership change port %d classifies vlan 100 as retired interface %d", p, got)
		}
	}
	if is(0, 200) != int(s200) || is(2, 200) != int(s200) || is(1, 200) != -1 {
		t.Errorf("vlan 200 after the membership change: port0=%d port1=%d port2=%d, want %d %d -1", is(0, 200), is(1, 200), is(2, 200), s200, s200)
	}

	// A subinterface of a plain port that another registration has since
	// taken over is not the retiring interface's to clear.
	a := dp.AddInterface(2, 300)
	b := dp.AddInterface(2, 300)
	dp.RemoveInterface(a)
	if got := is(2, 300); got != int(b) {
		t.Errorf("retiring the superseded interface cleared port 2 vlan 300 (now %d, want %d)", got, b)
	}
}
