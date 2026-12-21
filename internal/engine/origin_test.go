package engine

import (
	"errors"
	"log/slog"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// originRig stands a hook in for table main's speaker: what it would be
// handed is recorded, in prefix order (originateLocked). want waits for the
// asynchronous check (requestOriginCheck) to hand it exactly the prefixes
// given.
type originRig struct {
	g    *acRig
	mu   sync.Mutex
	last []string
	n    int // originations the hook took
	// fail makes the hook refuse that many originations; calls counts every
	// one it was asked for, refused or not.
	fail  int
	calls int
}

func newOriginRig(t *testing.T, g *acRig) *originRig {
	o := &originRig{g: g}
	g.e.mu.Lock()
	g.e.originateHook = func(_ string, routes []bgp.Route) error {
		var ps []string
		for _, r := range routes {
			ps = append(ps, r.Prefix.String())
		}
		slices.Sort(ps)
		o.mu.Lock()
		defer o.mu.Unlock()
		o.calls++
		if o.fail > 0 {
			o.fail--
			return errors.New("injected: the speaker refused the path")
		}
		o.last = ps
		o.n++
		return nil
	}
	if g.e.bgpMgrs == nil {
		g.e.bgpMgrs = map[string]*bgp.Manager{}
	}
	g.e.bgpMgrs["main"] = &bgp.Manager{} // never called: the hook stands in for it
	g.e.originCheckLocked(g.e.active.Load().Effective)
	g.e.mu.Unlock()
	t.Cleanup(func() { // before the rig's Close, which would stop the speaker
		g.e.mu.Lock()
		delete(g.e.bgpMgrs, "main")
		g.e.mu.Unlock()
	})
	return o
}

func (o *originRig) want(t *testing.T, want ...string) {
	t.Helper()
	slices.Sort(want)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		o.mu.Lock()
		got := slices.Clone(o.last)
		o.mu.Unlock()
		if slices.Equal(got, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("originated %v, want %v", got, want)
		}
	}
}

// A connected network whose interface goes down changes no route: the RIB's
// ops are empty, the slot is given to the workers apart. `redistribute
// connected` withdraws it all the same, and announces it when the interface
// is back.
func TestRedistributeConnectedFollowsAnOwnerWithNoRouteOps(t *testing.T) {
	g := acBoot(t, `interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
    b { driver afpacket; address 10.0.1.1/24; }
}
routing { bgp { local-as 64500; router-id 10.0.1.1; redistribute connected; neighbor 10.0.1.2 { peer-as 65010; } } }`)
	o := newOriginRig(t, g)
	o.want(t, "10.0.0.0/24", "10.0.1.0/24")
	a := config.LogicalIf{Device: "a"}
	feed := func(down ...config.LogicalIf) {
		t.Helper()
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		eff := g.e.active.Load().Effective
		g.e.operLinksOf = operLossView(map[string]uint64{"a": 1}, down...)
		ops := g.e.feedConnectedLocked(eff, g.e.operLinksLocked(eff))
		if len(ops) != 0 {
			t.Fatalf("the sync moved routes %v: this is about a change with none", ops)
		}
		if len(g.e.connChanged) == 0 {
			t.Fatal("the sync changed no connected network")
		}
		g.e.run.Load().ApplyRoutes(ops)
		g.e.connChanged = nil
	}
	feed(a)
	o.want(t, "10.0.1.0/24")
	feed()
	o.want(t, "10.0.0.0/24", "10.0.1.0/24")
}

// A leased subnet is a connected network the RIB has, but not one the
// configuration names: `redistribute connected` announced only configured
// addresses before it followed the RIB, and does not start announcing
// leases now.
func TestRedistributeConnectedLeavesLeasesOut(t *testing.T) {
	g := acBoot(t, `interfaces {
    a { driver afpacket; dhcp; }
    b { driver afpacket; address 10.0.1.1/24; }
}
routing { bgp { local-as 64500; router-id 10.0.1.1; redistribute connected; neighbor 10.0.1.2 { peer-as 65010; } } }`)
	o := newOriginRig(t, g)
	o.want(t, "10.0.1.0/24")
	g.r.AddAddress("a", 0, dhLeaseA)
	g.e.mu.Lock()
	g.e.dhcpLeases = dhLeases(map[config.LogicalIf]netip.Prefix{{Device: "a"}: dhLeaseA})
	g.e.mu.Unlock()
	g.operSet()
	g.e.mu.Lock()
	owned := g.e.connectedOwnedLocked("main", dhLeaseA)
	g.e.originCheckLocked(g.e.active.Load().Effective) // a check that would pick it up
	g.e.mu.Unlock()
	if !owned {
		t.Fatalf("the lease's subnet %s has no owner: nothing here asks the question", dhLeaseA.Masked())
	}
	o.want(t, "10.0.1.0/24")
}

// The audit of issue #40 with real speakers: router R peers with A over
// interface a and with B over b, and redistributes connected and static. Port
// a going down withdraws, at B, its connected subnet, the static route
// through it and the floating route (distance 30) through it; the discard
// aggregate stays. Port a back announces them all again.
func TestRedistributeFollowsLinkWithSpeakers(t *testing.T) {
	g := acBoot(t, `interfaces {
 a { driver afpacket; address 10.0.0.1/24; }
 b { driver afpacket; address 10.0.1.1/24; }
 }
 routing {
 table main {
 route 198.18.5.0/24 { next-hop 10.0.0.2; }
 route 198.18.6.0/24 { next-hop 10.0.0.2 distance 30; }
 route 198.18.7.0/24 { discard; }
 }
 bgp {
 local-as 65001; router-id 10.0.0.1;
 redistribute connected; redistribute static;
 filter all { permit 0.0.0.0/0 orlonger; }
 neighbor 10.0.0.2 {peer-as 65002; import all; export all;}
 neighbor 10.0.1.2 {peer-as 65003; import all; export all;}
 }
 }`)
	p := netip.MustParsePrefix
	ip := netip.MustParseAddr
	g.e.mu.Lock()
	err := g.e.enableHostStackLocked([]netip.Prefix{p("10.0.0.1/24"), p("10.0.0.2/24"), p("10.0.1.1/24"), p("10.0.1.2/24")}, 1500, slog.Default(), false)
	stk := g.e.host
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.e.StartBGP(slog.Default()); err != nil {
		t.Fatal(err)
	}
	// The peers ride the router's own host stack, on the other address of
	// each subnet.
	peer := func(local, other string, asn uint32) *bgp.Manager {
		m, err := bgp.Start(&config.BGPConfig{LocalAS: asn, RouterID: ip(local),
			Filters:   map[string]*config.BGPFilter{"all": {Rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("0.0.0.0/0"), Match: "orlonger"}}}},
			Neighbors: map[netip.Addr]*config.BGPNeighbor{ip(other): {PeerAS: 65001, Import: []string{"all"}, Export: []string{"all"}}}},
			[]netip.Prefix{p(local + "/24")}, stk, slog.Default(), func([]bgp.Route) {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Stop)
		return m
	}
	peer("10.0.0.2", "10.0.0.1", 65002)
	b := peer("10.0.1.2", "10.0.1.1", 65003)
	atB := func() []string {
		var out []string
		for _, r := range b.AdjRIB("10.0.1.1", false) {
			out = append(out, r.Prefix.String())
		}
		slices.Sort(out)
		return out
	}
	wait := func(what string, want ...string) {
		t.Helper()
		slices.Sort(want)
		for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if slices.Equal(atB(), want) {
				return
			}
		}
		t.Fatalf("%s: B has %v, want %v", what, atB(), want)
	}
	all := []string{"10.0.0.0/24", "10.0.1.0/24", "198.18.5.0/24", "198.18.6.0/24", "198.18.7.0/24"}
	wait("up", all...)
	g.operSet(config.LogicalIf{Device: "a"})
	g.operWant(t, "10.0.0.0/24", "")
	g.operWant(t, "198.18.5.0/24", "")
	g.operWant(t, "198.18.7.0/24", "discard")
	wait("port a down", "10.0.1.0/24", "198.18.7.0/24")
	// And it stays so: nothing announces them again behind the check.
	time.Sleep(time.Second)
	if got := atB(); !slices.Equal(got, []string{"10.0.1.0/24", "198.18.7.0/24"}) {
		t.Fatalf("port a down, a second later: B has %v", got)
	}
	g.operSet()
	wait("port a back", all...)
	src, _ := g.e.RIB().ActiveSource("main", p("198.18.5.0/24"))
	if src != rib.SourceStatic {
		t.Fatalf("198.18.5.0/24 back from %q", src)
	}
}

// A commit that fails is undone before the speakers hear of it. This one adds
// an address covering the discard aggregate (the aggregate loses its prefix to
// the connected network while the step stands) and removes the following
// virtual router, whose step re-read the virtual routers; then geoip fails.
// The aggregate is never withdrawn, not even for the length of the commit.
func TestRedistributeKeepsAggregateThroughRejectedCommit(t *testing.T) {
	const agg = "203.0.113.0/24"
	text := func(follower, addr string) string {
		return `interfaces { a { driver afpacket; ` + vrOwn + ` ` + vrGroup + ` ` + addr + ` }
 b { driver afpacket; ` + follower + ` } }
 routing { table main { route 203.0.113.0/24 { discard; } } bgp { local-as 64500; router-id 192.0.2.2; redistribute static; neighbor 192.0.2.9 { peer-as 65001; } } }`
	}
	g := acBoot(t, text(vfFollow, ""))
	vrWait(t, "follower", func() bool { return vfRIB(g, "198.51.100.0/24", rib.SourceConnected) })
	var mu sync.Mutex
	var handed [][]string
	g.e.mu.Lock()
	g.e.bgpMgrs = map[string]*bgp.Manager{"main": {}} // never called: the hook stands in for it
	g.e.originateHook = func(_ string, routes []bgp.Route) error {
		var ps []string
		for _, r := range routes {
			ps = append(ps, r.Prefix.String())
		}
		mu.Lock()
		handed = append(handed, ps)
		mu.Unlock()
		return nil
	}
	eff := g.e.active.Load().Effective
	g.e.originateLocked(eff, "main", g.e.bgpMgrs["main"], bgpPlan(eff)["main"].listenNets)
	g.e.mu.Unlock()
	t.Cleanup(func() {
		g.e.mu.Lock()
		delete(g.e.bgpMgrs, "main")
		g.e.mu.Unlock()
	})
	err := g.commit(acBadGeo + text("", "address 203.0.113.1/24;"))
	if err == nil || !strings.Contains(err.Error(), "geoip") {
		t.Fatalf("commit: %v, want the geoip failure", err)
	}
	time.Sleep(200 * time.Millisecond) // and any check the undo rang
	mu.Lock()
	defer mu.Unlock()
	if len(handed) == 0 || !slices.Contains(handed[0], agg) {
		t.Fatalf("the speaker was first handed %v, want %s", handed, agg)
	}
	for i, ps := range handed {
		if !slices.Contains(ps, agg) {
			t.Fatalf("origination %d of %d during the rejected commit withdrew %s: %v", i+1, len(handed), agg, handed)
		}
	}
}

// A BGP push is one change of the RIB, both its halves: a check between the
// eBGP and the iBGP source updates would see neither path at a prefix whose
// route moves from eBGP (20) to iBGP (200) and originate the static route
// standing behind them (250), withdrawing it again at once.
func TestRedistributeSeesWholeBGPPushes(t *testing.T) {
	g := acBoot(t, `interfaces { a { driver afpacket; address 10.0.0.1/24; } b { driver afpacket; address 10.0.1.1/24; } }
routing {
    table main { route 203.0.113.0/24 { next-hop 10.0.0.2 distance 250; } }
    bgp { local-as 65001; router-id 10.0.1.1; redistribute static; neighbor 10.0.1.2 { peer-as 65002; } neighbor 10.0.0.3 { peer-as 65001; } }
}`)
	e := g.e
	if err := e.RegisterEphemeral(ebgpSource, bgpDistance, 0); err != nil {
		t.Fatal(err)
	}
	if err := e.RegisterEphemeral(ibgpSource, ibgpDistance, 0); err != nil {
		t.Fatal(err)
	}
	push := e.bgpOnBest("main", 0)
	p := netip.MustParsePrefix("203.0.113.0/24")
	ebgp := []bgp.Route{{Prefix: p, NextHop: netip.MustParseAddr("10.0.1.2")}}
	ibgp := []bgp.Route{{Prefix: p, NextHop: netip.MustParseAddr("10.0.0.3"), IsIBGP: true}}
	push(ebgp)
	o := newOriginRig(t, g)
	o.want(t)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { // checks as often as they can be asked for
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				e.requestOriginCheck()
				runtime.Gosched()
			}
		}
	}()
	for range 500 {
		push(ibgp)
		push(ebgp)
	}
	close(stop)
	<-done
	time.Sleep(30 * time.Millisecond)
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.n != 0 {
		t.Fatalf("%d originations while BGP carried the prefix throughout, last %v", o.n, o.last)
	}
}

// A speaker that stops takes what it was last handed with it: the record of
// a stopped speaker is not kept, and a speaker started again is compared with
// nothing.
func TestRedistributeForgetsAStoppedSpeaker(t *testing.T) {
	g := acBoot(t, `interfaces { a { driver afpacket; address 10.0.0.1/24; } b { driver afpacket; address 10.0.1.1/24; } }
routing { table main { route 192.0.2.0/24 { discard; } } bgp { local-as 65001; router-id 10.0.0.1; redistribute static; neighbor 10.0.0.2 { peer-as 65002; } } }`)
	e := g.e
	e.mu.Lock()
	err := e.enableHostStackLocked([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, slog.Default(), false)
	e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.StartBGP(slog.Default()); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.originated["main"]) != 1 {
		t.Fatalf("started: originated %v, want the discard", e.originated["main"])
	}
	e.bgpStopSpeakerLocked("main")
	if r, ok := e.originated["main"]; ok {
		t.Fatalf("stopped: the speaker's record is kept (%v)", r)
	}
}

// The BFD guard withdraws a route whose session's interface routing may no
// longer use, inside any sync of the connected networks: one of them runs in
// a commit after its steps and before the commit installs its export
// policies (syncMirrorsLocked). The guard originates nothing itself, there or
// anywhere: the origin check does once the lock is released, under the
// policies that stand by then.
func TestBFDGuardOriginatesThroughTheCheck(t *testing.T) {
	text := `interfaces { a { driver afpacket; address 192.0.2.1/24; } b { driver afpacket; address 10.0.1.1/24; } }
routing { table main { ` + bfRoute + ` }
 bgp { local-as 64500; router-id 10.0.1.1; redistribute static; neighbor 10.0.1.2 { peer-as 65010; } } }`
	g, _ := bfBoot(t, text, false)
	vrWait(t, "the session up and the route installed", func() bool { return bfUp(g) && bfInstalled(g, bfDest) })
	o := newOriginRig(t, g)
	o.want(t, bfDest.String())
	g.e.mu.Lock()
	o.mu.Lock()
	n := o.n
	o.mu.Unlock()
	eff := g.e.active.Load().Effective
	g.e.operLinksOf = operLossView(map[string]uint64{"a": 1}, config.LogicalIf{Device: "a"})
	ops := g.e.feedConnectedLocked(eff, g.e.operLinksLocked(eff))
	g.e.run.Load().ApplyRoutes(ops)
	o.mu.Lock()
	during := o.n - n
	o.mu.Unlock()
	g.e.mu.Unlock()
	if during != 0 {
		t.Fatalf("the guard originated %d time(s) under the lock", during)
	}
	o.want(t) // and the check withdraws it
}

// An origination the speaker refused is not recorded as done: the check
// tries again, with no other change to ring it, until the speaker has the
// routes.
func TestRedistributeRetriesARefusedOrigination(t *testing.T) {
	fastRetry(t, 20*time.Millisecond, 20*time.Millisecond)
	g := acBoot(t, `interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
    b { driver afpacket; address 10.0.1.1/24; }
}
routing { bgp { local-as 64500; router-id 10.0.1.1; redistribute connected; neighbor 10.0.1.2 { peer-as 65010; } } }`)
	o := newOriginRig(t, g)
	o.want(t, "10.0.0.0/24", "10.0.1.0/24")
	o.mu.Lock()
	o.fail = 2
	o.mu.Unlock()
	g.operSet(config.LogicalIf{Device: "a"})
	o.want(t, "10.0.1.0/24")
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.calls < 3 {
		t.Fatalf("the speaker was asked %d times, want two refusals and the origination it took", o.calls)
	}
}

// A change of what a speaker originates is logged once, with what was
// withdrawn and announced; an origination that changes nothing is not.
func TestRedistributeLogsAChange(t *testing.T) {
	g := acBoot(t, `interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
    b { driver afpacket; address 10.0.1.1/24; }
}
routing { bgp { local-as 64500; router-id 10.0.1.1; redistribute connected; neighbor 10.0.1.2 { peer-as 65010; } } }`)
	var mu sync.Mutex
	var buf strings.Builder
	g.e.mu.Lock()
	g.e.bgpLog = slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), nil))
	g.e.mu.Unlock()
	o := newOriginRig(t, g)
	o.want(t, "10.0.0.0/24", "10.0.1.0/24")
	lines := func() []string {
		mu.Lock()
		defer mu.Unlock()
		var out []string
		for _, l := range strings.Split(buf.String(), "\n") {
			if strings.Contains(l, "originated routes changed") {
				out = append(out, l)
			}
		}
		return out
	}
	g.operSet(config.LogicalIf{Device: "a"})
	o.want(t, "10.0.1.0/24")
	g.e.mu.Lock()
	eff := g.e.active.Load().Effective
	g.e.originateLocked(eff, "main", g.e.bgpMgrs["main"], bgpPlan(eff)["main"].listenNets) // the same set again
	g.e.mu.Unlock()
	got := lines()
	if len(got) != 2 {
		t.Fatalf("logged %d change(s), want 2 (boot, port a down): %q", len(got), got)
	}
	if !strings.Contains(got[1], `withdrawn=[10.0.0.0/24]`) || !strings.Contains(got[1], `announced=[]`) {
		t.Fatalf("port a down logged %q", got[1])
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

const winningRoutes = `route 203.0.113.0/24 { next-hop 198.51.100.2; next-hop 10.2.0.2 distance 30; }
        route 192.0.2.0/24 { next-hop 10.2.0.3; }`

// `redistribute static` announces a static route only while it wins its
// prefix: a floating route and a route of one distance alike.
func TestRedistributeStaticOnlyWhileItWins(t *testing.T) {
	c, err := config.Parse("t", acText("address 198.51.100.1/24;", winningRoutes)+`
routing { bgp { local-as 64500; router-id 10.2.0.1; redistribute static; } }`)
	if err != nil {
		t.Fatal(err)
	}
	listen := []netip.Prefix{netip.MustParsePrefix("10.2.0.1/24")}
	announced := func(wins string) []string {
		var out []string
		for _, r := range redistributeRoutes(c, "main", listen, nil, nil,
			func(_ string, p netip.Prefix) bool { return p.String() == wins }, nil) {
			out = append(out, r.Prefix.String())
		}
		slices.Sort(out)
		return out
	}
	if got := announced("203.0.113.0/24"); !slices.Equal(got, []string{"203.0.113.0/24"}) {
		t.Fatalf("floating route winning: %v", got)
	}
	if got := announced("192.0.2.0/24"); !slices.Equal(got, []string{"192.0.2.0/24"}) {
		t.Fatalf("one-distance route winning: %v", got)
	}
	if got := announced(""); len(got) != 0 {
		t.Fatalf("neither winning: %v", got)
	}
}
