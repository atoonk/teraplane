package dataplane

import "testing"

// A neighbor's host route, the /32 or /128 the glean path installs on a
// connected subnet, reads "neighbor" in the route walk and in a lookup. It
// read "static": nobody had configured it, and an operator went looking for a
// route statement. A host route somebody did configure, through the host
// itself (the same adjacency shape), still reads "static".
func TestNeighborHostRouteReadsNeighbor(t *testing.T) {
	dp, _ := hroRig(t)
	const configured, learned = 0x0a010005, 0x0a010063
	dp.AddRouteV4(configured, 32, configured, 0)
	if dp.gleanHostRouteIdx(learned, 0) == 0 {
		t.Fatal("glean host route refused")
	}
	c6, l6 := ourV6, ourV6
	c6[15], l6[15] = 5, 0x63
	dp.AddRoute6(c6, 128, c6, 0)
	if dp.glean6HostRouteIdx(l6, 0) == 0 {
		t.Fatal("IPv6 glean host route refused")
	}

	want4 := map[uint32]string{configured: "static", learned: "neighbor"}
	seen := 0
	dp.WalkRoutesV4(0, func(ri RouteInfo) {
		if w, ok := want4[ri.Prefix4]; ok && ri.Plen == 32 {
			seen++
			if ri.Origin != w {
				t.Errorf("walk: %08x/32 origin %q, want %q", ri.Prefix4, ri.Origin, w)
			}
		}
	})
	if seen != 2 {
		t.Errorf("walk: saw %d of the 2 IPv4 host routes", seen)
	}
	want6 := map[IP6]string{c6: "static", l6: "neighbor"}
	seen = 0
	dp.WalkRoutesV6(0, func(ri RouteInfo) {
		if w, ok := want6[ri.Prefix6]; ok && ri.Plen == 128 {
			seen++
			if ri.Origin != w {
				t.Errorf("walk: %x/128 origin %q, want %q", ri.Prefix6, ri.Origin, w)
			}
		}
	})
	if seen != 2 {
		t.Errorf("walk: saw %d of the 2 IPv6 host routes", seen)
	}

	for ip, w := range want4 {
		if got := dp.ExplainLookup4(0, ip); !got.Matched || got.Plen != 32 || got.Origin != w {
			t.Errorf("lookup %08x: matched %v /%d origin %q, want /32 %q", ip, got.Matched, got.Plen, got.Origin, w)
		}
	}
	for ip, w := range want6 {
		if got := dp.ExplainLookup6(0, ip); !got.Matched || got.Plen != 128 || got.Origin != w {
			t.Errorf("lookup %x: matched %v /%d origin %q, want /128 %q", ip, got.Matched, got.Plen, got.Origin, w)
		}
	}
	// A lookup that lands on the connected subnet is still connected.
	if got := dp.ExplainLookup4(0, 0x0a010042); got.Origin != "connected" {
		t.Errorf("lookup of an unresolved host on the subnet: origin %q, want connected", got.Origin)
	}
}
