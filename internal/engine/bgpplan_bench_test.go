package engine

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// benchPlanConfig is a router with ifs interfaces, each with a /24, and
// neighbors directly connected neighbors spread over them, none with a
// local-address: every one's source is found from the interfaces.
func benchPlanConfig(ifs, neighbors int) *config.Config {
	cfg := &config.Config{Interfaces: map[string]*config.Interface{}}
	bg := &config.BGPConfig{LocalAS: 65001, RouterID: netip.MustParseAddr("10.0.0.1"),
		Neighbors: map[netip.Addr]*config.BGPNeighbor{}}
	for i := range ifs {
		cfg.Interfaces[fmt.Sprintf("eth%d", i)] = &config.Interface{
			Addrs: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 24)}}
	}
	for n := range neighbors {
		i := n % ifs
		bg.Neighbors[netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), byte(2 + n/ifs)})] = &config.BGPNeighbor{PeerAS: uint32(65100 + n)}
	}
	cfg.Routing.BGP = bg
	return cfg
}

// The plan is built at every commit and at every sync of the links: its
// cost at 500 neighbors on 200 interfaces. The interfaces are put in order
// once per plan; once per neighbor made this an order of magnitude slower.
func BenchmarkBGPPlan500Neighbors200Interfaces(b *testing.B) {
	cfg := benchPlanConfig(200, 500)
	b.ReportAllocs()
	for b.Loop() {
		if plan := bgpPlan(cfg); len(plan["main"].cfg.Neighbors) != 500 {
			b.Fatal("not the whole plan")
		}
	}
}

// The plan of that router has every neighbor sourced from its own
// interface, and is the same plan each time it is built.
func TestBGPPlanAtScale(t *testing.T) {
	cfg := benchPlanConfig(200, 500)
	first := bgpPlan(cfg)["main"]
	if len(first.cfg.Neighbors) != 500 || len(first.listenNets) != 200 || len(first.sources) != 500 {
		t.Fatalf("%d neighbors, %d listens, %d sources", len(first.cfg.Neighbors), len(first.listenNets), len(first.sources))
	}
	for peer, src := range first.sources {
		if want := netip.PrefixFrom(peer, 24).Masked().Addr().Next(); src != want {
			t.Fatalf("neighbor %s is sourced from %s, want %s", peer, src, want)
		}
	}
	for range 5 {
		again := bgpPlan(cfg)["main"]
		for peer, src := range first.sources {
			if again.sources[peer] != src {
				t.Fatalf("neighbor %s: sourced from %s, then from %s", peer, src, again.sources[peer])
			}
		}
	}
}
