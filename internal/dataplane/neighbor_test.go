package dataplane

import (
	"testing"
	"time"
)

// TestStaticNeighborImmuneToSpoof: a statically-configured neighbor's MAC must NOT
// be overwritten by a dynamically-learned (gratuitous/spoofed) update — that is
// the anti-spoofing point of pinning it. Only an explicit static update may move it.
func TestStaticNeighborImmuneToSpoof(t *testing.T) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	good := [6]byte{0x02, 0, 0, 0, 0, 0x11}
	evil := [6]byte{0xde, 0xad, 0xbe, 0xef, 0, 1}
	dp.AddNeighborStatic(0, 0x0a090002, good) // static 10.9.0.2 -> good
	// a spoofed dynamic learn (attacker's gratuitous ARP) must be ignored
	dp.neighborUpdate(0, 0x0a090002, evil, NeighborReachable, time.Now().Add(time.Minute))
	nb := dp.neighbors[neighborKey{0, 0x0a090002}]
	if nb == nil || nb.MAC != good {
		t.Fatalf("static neighbor MAC was overwritten by a spoofed ARP: got %x, want %x", nb.MAC, good)
	}
	if nb.State != NeighborStatic {
		t.Fatalf("static neighbor state changed to %d", nb.State)
	}
	// an explicit config change (static update) DOES move it
	good2 := [6]byte{0x02, 0, 0, 0, 0, 0x22}
	dp.AddNeighborStatic(0, 0x0a090002, good2)
	if dp.neighbors[neighborKey{0, 0x0a090002}].MAC != good2 {
		t.Fatal("an explicit static update should be able to change the MAC")
	}
}
