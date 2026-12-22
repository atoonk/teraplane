package dataplane

import "testing"

// The host stack writes a resolved header to the egress port's netdev itself,
// past the forwarding graph. That is only right for an adjacency whose rewrite
// is the frame on its port. Through a BVI the frame is bridged (the MAC table
// picks the member, the member adds its tag), through a loopback pair it is
// received again on the other end, and through a tunnel the rewrite is an
// encapsulation: the resolver must say "graph" for those and name no port. A BVI's own port field reads 0, so the answer used to be the gateway's
// untagged header on port 0.
func TestResolveEgressL2SaysGraphForBVILoopbackAndTunnel(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		dp, bvi := irbHome6(t, vlan)
		dp.AddNeighborStatic(bvi, hostIP, hostA)
		if l2, port, graph, st := dp.ResolveEgressL2(0, hostIP); st != EgressOK || !graph || l2 != nil || port != 0 {
			t.Errorf("vlan %d: a host behind the BVI resolved to status=%v graph=%v port=%d l2=%x, want graph and no header",
				vlan, st, graph, port, l2)
		}
		dp.AddNeighbor6Static(bvi, lanV6, hostA)
		host6 := lanV6
		if l2, port, graph, st := dp.ResolveEgressL2v6(0, &host6); st != EgressOK || !graph || l2 != nil || port != 0 {
			t.Errorf("vlan %d: an IPv6 host behind the BVI resolved to status=%v graph=%v port=%d l2=%x, want graph and no header",
				vlan, st, graph, port, l2)
		}
		// Control: a destination by the routed WAN port is a header for that port.
		l2, port, graph, st := dp.ResolveEgressL2(0, wanDst)
		if st != EgressOK || graph || port != 2 || len(l2) != EthHeaderLen ||
			[6]byte(l2[0:6]) != wanNHMAC || [6]byte(l2[6:12]) != wanMAC {
			t.Errorf("vlan %d: a routed destination resolved to status=%v graph=%v port=%d l2=%x, want the WAN header on port 2",
				vlan, st, graph, port, l2)
		}
	}

	// A loopback pair: the rewrite is a frame for the other end, inside this
	// process. Its port is a virtual one, with no netdev behind it.
	lo, dst, _ := loopChainRig(t, 2)
	if l2, port, graph, st := lo.ResolveEgressL2(0, dst); st != EgressOK || !graph || l2 != nil || port != 0 {
		t.Errorf("a destination through a loopback pair resolved to status=%v graph=%v port=%d l2=%x, want graph and no header",
			st, graph, port, l2)
	}
	// Control: past the pair, in the second table, it is a header for port 1.
	if l2, port, graph, st := lo.ResolveEgressL2(lo.V4FibIndex(1), dst); st != EgressOK || graph || port != 1 || len(l2) != EthHeaderLen {
		t.Errorf("the same destination past the pair resolved to status=%v graph=%v port=%d l2=%x, want a header on port 1",
			st, graph, port, l2)
	}

	dp, _ := greRig(t)
	if l2, port, graph, st := dp.ResolveEgressL2(0, 0xc0a80207); st != EgressOK || !graph || l2 != nil || port != 0 {
		t.Errorf("a destination through a GRE tunnel resolved to status=%v graph=%v port=%d l2=%x, want graph and no header",
			st, graph, port, l2)
	}
}
