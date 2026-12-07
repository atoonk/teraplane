package engine

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// The BMP receiver as the engine owns it: started from the routing block,
// bound to the forwarding members a commit created, and reporting the feed's
// freshness separately from the sessions the feed describes.

const bmpEngineConf = `
interfaces {
    lan0 { driver afpacket; address 10.0.0.1/24; forwarding-policy p; }
    wan0 { driver afpacket; address 192.0.2.2/30; }
    wan1 { driver afpacket; address 198.51.100.2/30; }
}
routing {
    table main { }
    bmp { listen "127.0.0.1:0"; table main; settle 100; expiry 3600; }
}
forwarding {
    group isp {
        bgp-eligibility;
        member a { next-hop 192.0.2.1; }
        member b { next-hop 198.51.100.1; }
    }
    policy p { term all { forward isp; } }
}
`

func bmpTestEngine(t *testing.T) (*Engine, *runner.Runner) {
	t.Helper()
	cfg, err := config.Parse("t", bmpEngineConf)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatal(err)
	}
	run := &runner.Runner{IfIDs: map[config.LogicalIf]uint16{
		{Device: "lan0"}: 0, {Device: "wan0"}: 1, {Device: "wan1"}: 2,
	}}
	// The members' target bits exist because the forwarding config was pushed,
	// which is what a commit does before the BMP reconcile runs.
	if err := run.SetForwarding(cfg.Effective()); err != nil {
		t.Fatal(err)
	}
	e := New(cfg, run, "", t.TempDir())
	t.Cleanup(e.Close)
	if err := e.StartBMP(nil); err != nil {
		t.Fatal(err)
	}
	return e, run
}

// bmpSend writes one BMP message to a connection, the way FRR would.
func bmpSend(t *testing.T, c net.Conn, msgType uint8, body []byte) {
	t.Helper()
	hdr := make([]byte, 6)
	hdr[0] = 3
	binary.BigEndian.PutUint32(hdr[1:5], uint32(6+len(body)))
	hdr[5] = msgType
	if _, err := c.Write(append(hdr, body...)); err != nil {
		t.Fatalf("send: %v", err)
	}
}

// bmpPerPeer builds a post-policy Per-Peer Header for an IPv4 peer.
func bmpPerPeer(peer string) []byte {
	b := make([]byte, 42)
	b[1] = 0x40 // L: post-policy
	a := netip.MustParseAddr(peer).As4()
	copy(b[22:26], a[:])
	binary.BigEndian.PutUint32(b[26:30], 64500)
	return b
}

func bmpPeerUp(t *testing.T, c net.Conn, peer string) { bmpSend(t, c, 3, bmpPerPeer(peer)) }

func bmpRoute(t *testing.T, c net.Conn, peer, prefix string) {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	upd := bgp.NewBGPUpdateMessage(nil, []bgp.PathAttributeInterface{
		bgp.NewPathAttributeOrigin(0), bgp.NewPathAttributeNextHop(peer),
	}, []*bgp.IPAddrPrefix{bgp.NewIPAddrPrefix(uint8(p.Bits()), p.Addr().String())})
	raw, err := upd.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	bmpSend(t, c, 0, append(bmpPerPeer(peer), raw...))
}

// TestEngineStartsBMPFromRoutingConfig: the receiver comes up from
// `routing { bmp { } }`, learns the bindings the forwarding config created, and
// installs what it learns as this table's eligibility.
func TestEngineStartsBMPFromRoutingConfig(t *testing.T) {
	e, run := bmpTestEngine(t)
	st := e.BMPStatus()
	if !st.Configured || st.Listen == "" {
		t.Fatalf("the receiver did not start: %+v", st)
	}
	if st.Table != "main" {
		t.Fatalf("table = %q, want main", st.Table)
	}
	// Both members infer their binding from their next-hop, so both peers are
	// targets before a single BMP message arrives.
	if len(st.Targets) != 2 {
		t.Fatalf("targets = %v, want the two members' next-hops", st.Targets)
	}
	if run.ForwardingEligState()["main"] == dataplane.EligFresh {
		t.Fatal("nothing has been learned yet; the table must not be fresh")
	}

	c, err := net.Dial("tcp", st.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	bmpPeerUp(t, c, "192.0.2.1")
	bmpRoute(t, c, "192.0.2.1", "203.0.113.0/24")

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && run.ForwardingEligState()["main"] != dataplane.EligFresh {
		time.Sleep(10 * time.Millisecond)
	}
	if got := run.ForwardingEligState()["main"]; got != dataplane.EligFresh {
		t.Fatalf("the engine never installed the feed's table (state %v)", got)
	}
}

// TestProvenanceIsNotSessionState: the feed's freshness and the sessions it
// reports are separate answers. A feed that drops does not take the sessions
// with it, and an operator told otherwise would go and debug the wrong daemon.
func TestProvenanceIsNotSessionState(t *testing.T) {
	e, _ := bmpTestEngine(t)
	c, err := net.Dial("tcp", e.BMPStatus().Listen)
	if err != nil {
		t.Fatal(err)
	}
	bmpPeerUp(t, c, "192.0.2.1")
	bmpPeerUp(t, c, "198.51.100.1")
	bmpRoute(t, c, "192.0.2.1", "203.0.113.0/24")
	bmpRoute(t, c, "198.51.100.1", "203.0.113.0/24")

	waitProv := func(want dataplane.EligState) FwdProvenance {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if p, ok := e.ForwardingProvenance()["main"]; ok && p.State == want {
				return p
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("provenance never reached %v (%+v)", want, e.ForwardingProvenance()["main"])
		return FwdProvenance{}
	}
	p := waitProv(dataplane.EligFresh)
	if p.Source != "bmp" {
		t.Fatalf("source = %q, want bmp", p.Source)
	}
	if got := p.Sessions[netip.MustParseAddr("192.0.2.1")]; got != "up" {
		t.Fatalf("session = %q, want up", got)
	}

	// The feed dies. The sessions did not.
	c.Close()
	p = waitProv(dataplane.EligStale)
	if got := p.Sessions[netip.MustParseAddr("192.0.2.1")]; got == "down" {
		t.Fatal("a lost feed must not be reported as a lost session")
	}
	if got := p.Sessions[netip.MustParseAddr("192.0.2.1")]; got == "up" {
		t.Fatal("a session nobody is watching must not be reported as plainly up")
	}
}

// TestBMPListenFailureIsReportedNotHidden: a listen address that cannot be
// bound left e.bmpSrv nil, so `show bmp` said "bmp not configured" to an
// operator who had just configured it -- while every gated group sat in its
// fallback. Port-in-use is the realistic version.
func TestBMPListenFailureIsReportedNotHidden(t *testing.T) {
	e, _ := bmpTestEngine(t)
	e.mu.Lock()
	e.stopBMPLocked() // drop the working receiver the harness started
	cfg := e.active.Load().Effective
	bad := cfg.Clone()
	bad.Routing.BMP.Listen = "192.0.2.222:11019" // an address no host here has
	e.startBMPLocked(bad, nil)
	e.mu.Unlock()

	st := e.BMPStatus()
	if !st.Configured {
		t.Fatal("a receiver that failed to bind is still CONFIGURED; reporting it as " +
			"not configured sends the operator to re-read a correct config block")
	}
	if st.Error == "" {
		t.Fatal("the bind error is not reported anywhere the operator looks")
	}
	if st.Listen != "192.0.2.222:11019" {
		t.Errorf("listen = %q, want the address that failed", st.Listen)
	}
}

// TestBMPStatusReportsTheAllowList: the allow list is the only credential BMP
// has, so an operator debugging a refused feed has to be able to see it. The
// published page shows it on the `show bmp` header line.
func TestBMPStatusReportsTheAllowList(t *testing.T) {
	e, _ := bmpTestEngine(t)
	st := e.BMPStatus()
	if !st.Configured {
		t.Fatal("the harness starts a configured receiver")
	}
	// The harness listens on loopback, which is the documented exemption:
	// empty means "the OS is the allow list", never "anyone".
	if len(st.Allow) != 0 {
		t.Fatalf("Allow = %v for a loopback listener, want empty", st.Allow)
	}

	e.mu.Lock()
	e.stopBMPLocked()
	cfg := e.active.Load().Effective.Clone()
	cfg.Routing.BMP.Allow = []string{"198.51.100.0/24", "203.0.113.7/32"}
	e.startBMPLocked(cfg, nil)
	e.mu.Unlock()

	st = e.BMPStatus()
	if len(st.Allow) != 2 {
		t.Fatalf("Allow = %v, want the two configured prefixes", st.Allow)
	}
	if st.Allow[0] != "198.51.100.0/24" || st.Allow[1] != "203.0.113.7/32" {
		t.Errorf("Allow = %v, want them in configured order", st.Allow)
	}
}
