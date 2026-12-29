package engine

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

const bgpDynamicText = `
interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
    b { driver afpacket; address 10.0.1.1/24; }
}
routing { bgp {
    local-as 65001; router-id 10.0.0.1;
    filter all { permit 0.0.0.0/0 orlonger; }
    group leaf { peer-as 65002; import all; export all; listen-range 10.0.0.0/24 limit 1; }
    neighbor 10.0.1.2 { peer-as 65003; import all; export all; }
} }`

// A peer that connects from a range becomes a neighbor with its group's
// filters, its routes go on to the others, a commit that is about something
// else leaves it, and one that takes the range away removes it.
func TestBGPDynamicNeighbor(t *testing.T) {
	r := bgpSpeakersStart(t, bgpDynamicText, nil)
	r.waitUp(t)
	n := r.neighbor("10.0.0.2")
	if len(n.Import) != 1 || n.PeerAS != 65002 {
		t.Fatalf("neighbor %+v", n)
	}
	if g := r.e.BGPRanges(); len(g) != 1 || g[0].Neighbors != 1 || g[0].Limit != 1 {
		t.Fatalf("ranges %+v", g)
	}
	if bg := r.e.active.Load().Effective.Routing.BGP; len(bg.Neighbors) != 1 {
		t.Fatalf("the configuration has %d neighbors", len(bg.Neighbors))
	}
	if c := r.e.BGPConfig().Neighbors[netip.MustParseAddr("10.0.0.2")]; c == nil || !c.Dynamic || c.Group != "leaf" {
		t.Fatalf("listed as %+v", c)
	}
	// The group is full: another is refused, and one outside is nobody's.
	local := netip.MustParseAddr("10.0.0.1")
	if m := r.e.bgpAdmit(local, netip.MustParseAddr("10.0.0.3")); m != nil {
		t.Error("admitted past the limit")
	}
	if g := r.e.BGPRanges(); g[0].Refused != 1 {
		t.Errorf("refused %d", g[0].Refused)
	}
	if r.e.bgpUnknownPeer(local, netip.MustParseAddr("192.0.2.1")) != nil {
		t.Error("a peer outside of the ranges waits")
	}

	up := r.neighbor("10.0.0.2").UptimeSecs
	commit := func(text string) {
		t.Helper()
		if err := r.commit(text); err != nil {
			t.Fatal(err)
		}
	}
	commit(strings.Replace(bgpDynamicText, "neighbor 10.0.1.2 {", "neighbor 10.0.1.2 { description x;", 1))
	if n := r.neighbor("10.0.0.2"); n.SessionState != "ESTABLISHED" || n.UptimeSecs < up {
		t.Fatalf("after another change: %+v", n)
	}
	// The group's security is there for a peer that is no neighbor yet.
	commit(strings.Replace(bgpDynamicText, "group leaf {", "group leaf { ttl-security 1;", 1))
	syn := make([]byte, 40)
	copy(syn, []byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 77, 10, 0, 0, 1, 0x30, 0, 0, 179})
	syn[32], syn[33] = 0x50, 2
	r.e.host.InjectInbound(syn)
	if d := r.e.BGPPeerDrops(netip.MustParseAddr("10.0.0.77")); d.TTL != 1 {
		t.Errorf("dropped %+v", d)
	}
	commit(strings.Replace(bgpDynamicText, " listen-range 10.0.0.0/24 limit 1;", "", 1))
	r.wait(t, "the neighbor gone with its range", 5*time.Second, func() bool {
		return r.neighbor("10.0.0.2").Address == "" && !r.atB()
	})
}

// One that has had no session for a while is removed, and comes back as it
// came.
func TestBGPDynamicNeighborExpires(t *testing.T) {
	was := bgpDynamicGrace
	bgpDynamicGrace = 3 * time.Second
	t.Cleanup(func() { bgpDynamicGrace = was })
	r := bgpSpeakersStart(t, bgpDynamicText, nil)
	r.waitUp(t)
	time.Sleep(bgpDynamicGrace + time.Second)
	if !r.established("10.0.0.2") {
		t.Fatal("removed with its session up")
	}
	r.a.Stop()
	r.wait(t, "the neighbor gone", 15*time.Second, func() bool {
		return r.neighbor("10.0.0.2").Address == "" && len(r.e.BGPRanges()) == 1 && r.e.BGPRanges()[0].Neighbors == 0
	})
}
