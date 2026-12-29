package engine

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// The plan gives a neighbor its group's settings, and the next hop of the
// family its session is not of from the interface of its source.
func TestBGPPlanGroupsAndOtherFamily(t *testing.T) {
	c, err := config.Parse("test", `
interfaces {
    eth0 { driver afpacket; address 10.0.0.1/24; address fe80::1/64; address fd00::1/64; }
    eth1 { driver afpacket; address 10.0.1.1/24; }
}
routing { bgp {
    local-as 65001; router-id 10.0.0.1; redistribute connected;
    filter all { permit 0.0.0.0/0 orlonger; permit ::/0 orlonger; }
    group both { peer-as 65002; import all; export all; family both; }
    neighbor 10.0.0.2 { group both; }
    neighbor 10.0.1.2 { group both; }
    neighbor 10.0.0.3 { peer-as 65003; import all; export all; }
} }`)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	inst := bgpPlan(c)["main"]
	for ip, want := range map[string]netip.Addr{
		"10.0.0.2": netip.MustParseAddr("fd00::1"), "10.0.1.2": {}, "10.0.0.3": {},
	} {
		n := inst.cfg.Neighbors[netip.MustParseAddr(ip)]
		if n.OtherNextHop != want || len(n.Export) != 1 {
			t.Errorf("%s: next hop %v, want %v; export %v", ip, n.OtherNextHop, want, n.Export)
		}
	}
	if n := c.Routing.BGP.Neighbors[netip.MustParseAddr("10.0.0.2")]; n.OtherNextHop.IsValid() || n.PeerAS != 0 {
		t.Errorf("the plan wrote into the configuration: %+v", n)
	}
	// No session is over IPv6, and one carries it: its subnets are originated.
	six := false
	for _, r := range redistributeRoutes(c, "main", inst.listenNets, nil, nil, nil, nil) {
		six = six || r.Prefix == netip.MustParsePrefix("fd00::/64")
	}
	if !six {
		t.Error("fd00::/64 is not originated")
	}
}
