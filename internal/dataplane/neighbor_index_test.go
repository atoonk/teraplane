package dataplane

import (
	"testing"
	"time"
)

// The cost on one worker of one loss stamp on an interface with no
// neighbors, with 50k learned neighbors on other interfaces. Every irb
// member's loss is such a stamp (on the irb unit), and before neighbors
// were indexed by interface each one walked the whole table.
func BenchmarkForgetOnAnEmptyInterface(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	exp := time.Now().Add(time.Hour)
	for i := 0; i < 50000; i++ {
		dp.neighborUpdate(uint16(i%12), 0x0a000000+uint32(i), [6]byte{2, 0, 0, 0, byte(i >> 8), byte(i)}, NeighborReachable, exp)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dp.ReconcileConnected(ConnectedPlan{Rev: uint64(i + 1), LossRev: map[uint16]uint64{99: uint64(i + 1)}})
	}
	b.ReportMetric(float64(len(dp.neighbors)), "neighbors")
}

// The index by interface holds exactly the table's entries, through
// learning, a loss that forgets, and removal; and a loss forgets on the lost
// interface only.
func TestNeighborIndexFollowsTable(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	exp := time.Now().Add(time.Hour)
	for i := 0; i < 300; i++ {
		id := uint16(i % 3)
		dp.neighborUpdate(id, 0x0a000000+uint32(i), [6]byte{2, 0, 0, 0, 0, byte(i)}, NeighborReachable, exp)
		dp.neighbor6Update(id, IP6{0x20, 0x01, 0x0d, 0xb8, 15: byte(i)}, [6]byte{2, 0, 0, 0, 0, byte(i)}, NeighborReachable, exp)
	}
	check := func(when string) {
		t.Helper()
		n4, n6 := 0, 0
		for id, on := range dp.neighborsOn {
			for ip := range on {
				if dp.neighbors[neighborKey{id, ip}] == nil {
					t.Fatalf("%s: indexed %d/%x has no entry", when, id, ip)
				}
				n4++
			}
		}
		for id, on := range dp.neighbors6On {
			for ip := range on {
				if dp.neighbors6[neighbor6Key{id, ip}] == nil {
					t.Fatalf("%s: indexed %d/%x has no entry", when, id, ip)
				}
				n6++
			}
		}
		if n4 != len(dp.neighbors) || n6 != len(dp.neighbors6) {
			t.Fatalf("%s: index %d/%d, table %d/%d", when, n4, n6, len(dp.neighbors), len(dp.neighbors6))
		}
	}
	check("learned")
	dp.ReconcileConnected(ConnectedPlan{Rev: 1, LossRev: map[uint16]uint64{1: 1}})
	check("interface 1 lost")
	for k := range dp.neighbors {
		if k.ifID == 1 {
			t.Fatalf("interface 1 kept %x", k.ip)
		}
	}
	for k := range dp.neighbors6 {
		if k.ifID == 1 {
			t.Fatalf("interface 1 kept %x", k.ip)
		}
	}
	if len(dp.neighbors) != 200 || len(dp.neighbors6) != 200 {
		t.Fatalf("the others lost entries: %d/%d left, want 200/200", len(dp.neighbors), len(dp.neighbors6))
	}
	for k := range dp.neighbors {
		if k.ifID == 2 {
			dp.dropNeighbor(k)
		}
	}
	for k := range dp.neighbors6 {
		if k.ifID == 0 {
			dp.dropNeighbor6(k)
		}
	}
	check("dropped")
	_, on4 := dp.neighborsOn[2]
	_, on6 := dp.neighbors6On[0]
	if on4 || on6 {
		t.Fatalf("an emptied interface keeps its index: v4 %v v6 %v", on4, on6)
	}
}
