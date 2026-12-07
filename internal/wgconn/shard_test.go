package wgconn

import (
	"net/netip"
	"testing"
)

func TestNormalizeRxShards(t *testing.T) {
	for _, tc := range []struct{ in, want int }{
		{-4, 1}, {0, 1}, {1, 1}, {2, 2}, {3, 2}, {4, 4}, {7, 4}, {8, 8},
		{MaxRxShards, MaxRxShards}, {MaxRxShards + 100, MaxRxShards},
	} {
		if got := NormalizeRxShards(tc.in); got != tc.want {
			t.Errorf("NormalizeRxShards(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestShardSpreadsAFleetBehindOneAddress is the case that motivated hashing the
// PORT: a hundred clients generated from one box (or behind one NAT) share a
// source address and differ only by source port. Hashing the address alone
// would put every one of them in a single shard and change nothing.
func TestShardSpreadsAFleetBehindOneAddress(t *testing.T) {
	c := NewCore(CoreConfig{Shards: 8})
	defer c.Close()

	const peers = 100
	counts := map[int]int{}
	base := netip.MustParseAddr("192.168.43.2")
	for i := range peers {
		counts[c.ShardIndexFor(netip.AddrPortFrom(base, uint16(41000+i)))]++
	}
	if len(counts) != 8 {
		t.Fatalf("100 peers behind one address used %d of 8 shards", len(counts))
	}
	// Even spread would be 12.5 per shard. Demand only that no shard takes a
	// third of the fleet: this pins "it spreads", not the hash's exact output.
	for sh, n := range counts {
		if n > peers/3 {
			t.Errorf("shard %d took %d of %d peers", sh, n, peers)
		}
	}
}

// TestShardIsStablePerPeer is the ordering guarantee: sharding must never move
// a peer between queues, or its flow gets reordered across reader goroutines
// and WireGuard spends replay window instead of gaining throughput.
func TestShardIsStablePerPeer(t *testing.T) {
	c := NewCore(CoreConfig{Shards: 4})
	defer c.Close()

	for i := range 50 {
		from := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.7"), uint16(30000+i))
		want := c.ShardIndexFor(from)
		for range 20 {
			if got := c.ShardIndexFor(from); got != want {
				t.Fatalf("peer %v hashed to two different shards", from)
			}
		}
	}
}
