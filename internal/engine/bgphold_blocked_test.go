package engine

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v3/pkg/server"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
)

// bgpRawPeer plays neighbor A by hand on one TCP connection of the host
// stack: OPEN, KEEPALIVE, one UPDATE announcing A's prefix, and then it reads
// nothing more, so that what the router sends it backs up into the router's
// writer. The function it returns announces one more prefix.
func bgpRawPeer(t *testing.T, g *acRig) (announce func(prefix string)) {
	t.Helper()
	g.e.mu.Lock()
	stk := g.e.host
	g.e.mu.Unlock()
	var conn net.Conn
	vrWait(t, "A's connection to the router", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		c, err := stk.DialContextTCPFrom(ctx, netip.MustParseAddrPort("10.0.0.2:0"), netip.MustParseAddrPort("10.0.0.1:179"))
		conn = c
		return err == nil
	})
	t.Cleanup(func() { conn.Close() })
	send := func(m *gobgp.BGPMessage) {
		b, err := m.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	// until reads messages up to one of type want.
	until := func(want uint8) {
		for {
			h := make([]byte, gobgp.BGP_HEADER_LENGTH)
			if _, err := io.ReadFull(conn, h); err != nil {
				t.Fatalf("A: reading from the router: %v", err)
			}
			if _, err := io.ReadFull(conn, make([]byte, int(binary.BigEndian.Uint16(h[16:18]))-len(h))); err != nil {
				t.Fatalf("A: reading from the router: %v", err)
			}
			if h[18] == want {
				return
			}
		}
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	send(gobgp.NewBGPOpenMessage(65002, 90, "10.0.0.2", []gobgp.OptionParameterInterface{
		gobgp.NewOptionParameterCapability([]gobgp.ParameterCapabilityInterface{
			gobgp.NewCapMultiProtocol(gobgp.RF_IPv4_UC), gobgp.NewCapFourOctetASNumber(65002)})}))
	until(gobgp.BGP_MSG_OPEN)
	send(gobgp.NewBGPKeepAliveMessage())
	until(gobgp.BGP_MSG_KEEPALIVE)
	announce = func(prefix string) {
		send(gobgp.NewBGPUpdateMessage(nil, []gobgp.PathAttributeInterface{
			gobgp.NewPathAttributeOrigin(0),
			gobgp.NewPathAttributeAsPath([]gobgp.AsPathParamInterface{gobgp.NewAs4PathParam(gobgp.BGP_ASPATH_ATTR_TYPE_SEQ, []uint32{65002})}),
			gobgp.NewPathAttributeNextHop("10.0.0.2"),
		}, []*gobgp.IPAddrPrefix{gobgp.NewIPAddrPrefix(24, prefix)}))
	}
	announce("203.0.113.0")
	conn.SetDeadline(time.Time{})
	return announce
}

// bgpBlockedRig is the speakers rig on text with A played by hand
// (bgpRawPeer) and megabytes of UPDATEs for it queued behind a writer that is
// blocked: A has stopped reading. The bulk is C's, a third speaker on b's
// subnet. It returns the rig and A's announce.
func bgpBlockedRig(t *testing.T, text string) (r *bgpSpeakersRig, announce func(prefix string)) {
	t.Helper()
	text = replaceOnce(t, text, "neighbor 10.0.1.2", "neighbor 10.0.1.3 {peer-as 65004; import all; export all;}\n neighbor 10.0.1.2")
	g := acBoot(t, text)
	p, ip := netip.MustParsePrefix, netip.MustParseAddr
	g.e.mu.Lock()
	err := g.e.enableHostStackLocked([]netip.Prefix{p("10.0.0.1/24"), p("10.0.0.2/24"), p("10.0.1.1/24"), p("10.0.1.2/24"), p("10.0.1.3/24")}, 1500, slog.Default(), false)
	stk := g.e.host
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.e.StartBGP(slog.Default()); err != nil {
		t.Fatal(err)
	}
	b, err := bgp.Start(&config.BGPConfig{LocalAS: 65003, RouterID: ip("10.0.1.2"),
		Filters:   map[string]*config.BGPFilter{"all": {Rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("0.0.0.0/0"), Match: "orlonger"}}}},
		Neighbors: map[netip.Addr]*config.BGPNeighbor{ip("10.0.1.1"): {PeerAS: 65001, Import: []string{"all"}, Export: []string{"all"}}}},
		[]netip.Prefix{p("10.0.1.2/24")}, stk, slog.Default(), func([]bgp.Route) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Stop)
	r = &bgpSpeakersRig{acRig: g, b: b}
	// C, a plain speaker on b's subnet: the source of the bulk.
	c := gobgpsrv.NewBgpServer()
	go c.Serve()
	t.Cleanup(c.Stop)
	ctx := context.Background()
	if err := c.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: 65004, RouterId: "10.0.1.3", ListenPort: -1}}); err != nil {
		t.Fatal(err)
	}
	if err := c.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: "10.0.1.1", PeerAsn: 65001},
		Transport: &api.Transport{LocalAddress: "10.0.1.3"},
		Timers:    &api.Timers{Config: &api.TimersConfig{ConnectRetry: 1}},
	}}); err != nil {
		t.Fatal(err)
	}
	announce = bgpRawPeer(t, g)
	r.wait(t, "the sessions up and A's prefix at B", 45*time.Second, func() bool {
		return r.established("10.0.0.2") && r.established("10.0.1.2") && r.established("10.0.1.3") && r.atB()
	})
	// Each of C's routes has its own communities, some 3.8 kB of them: one
	// UPDATE a route, to A too, which reads none of them.
	origin, _ := anypb.New(&api.OriginAttribute{Origin: 0})
	nh, _ := anypb.New(&api.NextHopAttribute{NextHop: "10.0.1.3"})
	fat := func(i int) {
		comms := make([]uint32, 950)
		for j := range comms {
			comms[j] = uint32(i)<<16 | uint32(j)
		}
		cs, _ := anypb.New(&api.CommunitiesAttribute{Communities: comms})
		nlri, _ := anypb.New(&api.IPAddressPrefix{PrefixLen: 24, Prefix: fmt.Sprintf("100.%d.%d.0", i/256, i%256)})
		if _, err := c.AddPath(ctx, &api.AddPathRequest{Path: &api.Path{Nlri: nlri, Pattrs: []*anypb.Any{origin, nh, cs},
			Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}}}); err != nil {
			t.Fatal(err)
		}
	}
	sent := func() uint64 { return r.neighbor("10.0.0.2").MsgSent }
	blocked, n := false, 0
	for ; n < 8000 && !blocked; n += 500 {
		for i := n; i < n+500; i++ {
			fat(i)
		}
		// The router has them all (B does too, which reads), and what it
		// has sent A has stopped short of them.
		r.wait(t, "C's routes at the router", 30*time.Second, func() bool { return r.neighbor("10.0.1.3").Received >= uint64(n+500) })
		was := sent()
		time.Sleep(500 * time.Millisecond)
		blocked = sent() == was && was < uint64(n+500)
	}
	// The stack's buffers are its own, the same on every machine: megabytes
	// that are not read do block the writer, or the rig is broken.
	if !blocked {
		t.Fatalf("the router's writer to A did not block with %d routes queued", n)
	}
	t.Logf("the writer to A is blocked: %d of %d routes sent", sent(), n)
	return r, announce
}

// downWithin takes a's link down and waits for A's prefix to be gone from B, all of
// it within two seconds on a loaded machine (the time it took is returned,
// for the log): the sync that deletes A from the speaker included.
func (r *bgpSpeakersRig) downWithin(t *testing.T) time.Duration {
	t.Helper()
	start := time.Now()
	done := make(chan struct{})
	go func() { r.aDown(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the hold did not return within two seconds: it waits for the blocked writer")
	}
	r.wait(t, "A's prefix gone from B with the writer to A blocked", 2*time.Second-time.Since(start), func() bool { return !r.atB() })
	return time.Since(start)
}

// With the writer to A blocked, the hold still takes A's route from B at
// once: the neighbor is deleted from the speaker, which does not wait for
// its writer.
func TestBGPHoldBlockedWriter(t *testing.T) {
	r, _ := bgpBlockedRig(t, bgpSpeakersText)
	t.Logf("link lost to withdrawn at B, writer blocked: %v", r.downWithin(t))
	if !r.held("link down on a") {
		t.Fatalf("A: %+v", r.neighbor("10.0.0.2"))
	}
}

// A exceeds its prefix limit while the writer to it is blocked: the speaker
// has counted the prefixes and cannot send the notification that shuts the
// session down, so it does not have it shut down yet. Held then, with the
// count still over the limit, A is out for its limit all the same: the link
// back does not start it, and a clear does.
//
// Not covered, and not carried over by a hold: the same with A's count back
// within the limit at the hold (it withdrew). Nothing readable says then
// that a shutdown was on its way; A returns with its link, under its limit.
func TestBGPHoldLimitStillExceededBehindBlockedWriter(t *testing.T) {
	r, announce := bgpBlockedRig(t, replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; max-prefix 1;"))
	announce("203.0.114.0")
	r.wait(t, "A's second prefix counted", 5*time.Second, func() bool { return r.neighbor("10.0.0.2").Received == 2 })
	if n := r.neighbor("10.0.0.2"); n.ShutdownReason != "" || n.PrefixLimit == nil || n.PrefixLimit.Tripped {
		t.Fatalf("the speaker has A shut down already, with its writer blocked: %+v %+v", n, n.PrefixLimit)
	}
	r.downWithin(t)
	out := func() bool {
		n := r.neighbor("10.0.0.2")
		return n.SessionState == "IDLE" && n.PrefixLimit != nil && n.PrefixLimit.Tripped && n.ShutdownReason != "" && n.MsgSent == 0
	}
	if !r.held("link down on a") || !out() {
		t.Fatalf("A held over its limit: %+v", r.neighbor("10.0.0.2"))
	}
	r.links(nil)
	r.never(t, "the link back started a neighbor that had exceeded its limit", 2*time.Second, func() bool {
		return !out() || r.neighbor("10.0.0.2").Held != ""
	})
	if note, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil || !strings.Contains(note, "prefix-limit shutdown lifted") {
		t.Fatalf("clear: %q, %v", note, err)
	}
	if n := r.neighbor("10.0.0.2"); n.ShutdownReason != "" || n.PrefixLimit == nil || n.PrefixLimit.Tripped {
		t.Fatalf("after the clear: %+v", n)
	}
}
