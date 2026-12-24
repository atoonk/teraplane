package dataplane

import (
	"testing"

	"github.com/atoonk/teraplane/internal/wire"
)

// The id of a removed interface is a tombstone and is not given again, a unit
// behind one tag as much as one behind two: FreeIfIDs is what is left, and it
// only goes down.
func TestFreeIfIDsOnlyShrinks(t *testing.T) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	start := dp.FreeIfIDs()
	for i := 0; i < 3; i++ {
		id := dp.AddInterface(0, 100)
		dp.RemoveInterface(id)
		id = dp.AddInterface(0, wire.Stacked(100, 20))
		dp.RemoveInterface(id)
	}
	if got, want := dp.FreeIfIDs(), start-6; got != want {
		t.Fatalf("FreeIfIDs = %d after 6 units were added and removed, want %d", got, want)
	}
}

// The slide that makes room for a pair's 22-byte header in front of a bare
// packet is for a dataplane that has a pair: without one, a GRE-over-IPv6
// packet the router originates is not copied for nothing.
func TestSlideForUnderlayPairOnlyWithAPair(t *testing.T) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	adj := &Adjacency{Midchain: true, OuterV6: true}
	adj.SetRewrite(make([]byte, 44)) // outer IPv6 + GRE
	try := func() (moved uint16) {
		buf := make([]byte, 2048)
		var m PacketBuffer
		m.Reset(Headroom, 1000, 0) // a bare packet at the head of its buffer
		dp.slideForUnderlayPair(&m, buf, adj)
		return m.DataOff - Headroom
	}
	if got := try(); got != 0 {
		t.Fatalf("slid by %d with no pair in the dataplane", got)
	}
	a := dp.AddInterface(0, wire.Stacked(100, 20))
	b := dp.AddInterface(0, wire.Stacked(100, 21))
	if got := try(); got != 2 {
		t.Fatalf("slid by %d with a pair, want 2 (44 bytes of encap leave 20 of 22)", got)
	}
	dp.RemoveInterface(a)
	if got := try(); got != 2 {
		t.Fatalf("slid by %d with one pair left, want 2", got)
	}
	dp.RemoveInterface(b)
	if got := try(); got != 0 {
		t.Fatalf("slid by %d after the last pair was removed", got)
	}
}
