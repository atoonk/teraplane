package engine

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/bfd"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

var (
	bfLocal = netip.MustParseAddr("192.0.2.1")
	bfPeerA = netip.MustParseAddr("192.0.2.2")
	bfDest  = netip.MustParsePrefix("198.51.100.0/24")
	bfDest2 = netip.MustParsePrefix("203.0.113.0/24")
	bfParms = bfd.Params{Interval: 100 * time.Millisecond, Multiplier: 5}
)

// bfCands is the connected and local entries of cfg, by table: what bfdWants
// resolves the peers in.
func bfCands(t *testing.T, text string) (*config.Config, func(string) []rib.Entry) {
	t.Helper()
	cfg, err := config.Parse("t", text)
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.Effective()
	ms := mirrorsOf(eff)
	return eff, func(table string) []rib.Entry {
		var out []rib.Entry
		for _, m := range ms {
			if m.Table == table {
				out = append(out, m)
			}
		}
		return out
	}
}

// Three routes through one next-hop and a BGP neighbor at that address share
// one session, with the smallest interval and the smallest multiplier any of
// them asks for, sourced from the interface's address in the peer's network.
func TestBFDWantsShared(t *testing.T) {
	eff, cands := bfCands(t, `interfaces { a { driver afpacket; address 192.0.2.1/24; } }
routing {
    table main {
        route 198.51.100.0/24 { next-hop 192.0.2.2; bfd { interval 300; multiplier 5; } }
        route 203.0.113.0/24 { next-hop 192.0.2.2; bfd { interval 100; multiplier 4; } }
        route 0.0.0.0/0 { next-hop 192.0.2.2; bfd; }
    }
    bgp { local-as 65001; router-id 1.1.1.1; neighbor 192.0.2.2 { peer-as 65000; bfd { interval 200; multiplier 2; } } }
}`)
	wants, ifs := bfdWants(eff, cands)
	want := []runner.BFDWant{{If: vrIfA, Peer: bfPeerA, Local: bfLocal,
		Params: bfd.Params{Interval: 100 * time.Millisecond, Multiplier: 2}}}
	if !reflect.DeepEqual(wants, want) {
		t.Fatalf("wants %+v, want %+v", wants, want)
	}
	if got := ifs[bfdKey{"main", bfPeerA}]; got != vrIfA || len(ifs) != 1 {
		t.Fatalf("resolved %v", ifs)
	}
	clients := bfdClientsOf(eff)[bfdKey{"main", bfPeerA}]
	if wantC := []string{"bgp 192.0.2.2", "static 0.0.0.0/0", "static 198.51.100.0/24", "static 203.0.113.0/24"}; !slices.Equal(clients, wantC) {
		t.Fatalf("clients %v, want %v", clients, wantC)
	}
}

// One peer address in two tables (overlapping address plans) is two sessions,
// each on the interface of its own table. A peer in no connected network is
// listed, unresolved, with the reason.
func TestBFDWantsOverlappingVRF(t *testing.T) {
	eff, cands := bfCands(t, `interfaces {
    a { driver afpacket; address 192.0.2.1/24; }
    b { driver afpacket; table blue; address 192.0.2.1/24; }
}
routing {
    table main { route 198.51.100.0/24 { next-hop 192.0.2.2; bfd; } }
    table blue { route 198.51.100.0/24 { next-hop 192.0.2.2; bfd; } }
    table red { route 198.51.100.0/24 { next-hop 10.9.9.9; bfd; } }
}`)
	wants, ifs := bfdWants(eff, cands)
	def := bfd.Params{Interval: 300 * time.Millisecond, Multiplier: 3}
	want := []runner.BFDWant{
		{If: dhIfB, Peer: bfPeerA, Local: bfLocal, Params: def},
		{If: vrIfA, Peer: bfPeerA, Local: bfLocal, Params: def},
		{Peer: netip.MustParseAddr("10.9.9.9"), Params: def, Reason: "no connected network"},
	}
	if !reflect.DeepEqual(wants, want) {
		t.Fatalf("wants\n %+v\nwant\n %+v", wants, want)
	}
	if ifs[bfdKey{"main", bfPeerA}] != vrIfA || ifs[bfdKey{"blue", bfPeerA}] != dhIfB {
		t.Fatalf("resolved %v", ifs)
	}
	if l, ok := ifs[bfdKey{"red", netip.MustParseAddr("10.9.9.9")}]; !ok || l != (config.LogicalIf{}) {
		t.Fatalf("unresolved peer: %v %v", l, ok)
	}
}

// A bfd route keeps only its usable next-hops, with their weights and labels;
// with none it is no route. A route without bfd is not filtered.
func TestStaticsBFDFiltersHop(t *testing.T) {
	h1, h2, h3 := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.6"), netip.MustParseAddr("192.0.2.9")
	ecmp := config.Route{NextHop: h1, NextHops: []netip.Addr{h1, h2, h3}, Weights: []uint16{1, 2, 3},
		Labels: [][]uint32{{100}, {200}, {300}}, BFD: &config.BFDConfig{}}
	plain := ecmp
	plain.BFD = nil
	c := &config.Config{Routing: config.Routing{Tables: map[string]*config.RouteTable{
		"main": {Routes: map[netip.Prefix]config.Route{bfDest: ecmp}},
		"blue": {Routes: map[netip.Prefix]config.Route{bfDest: plain}},
	}}}
	only := func(ok ...netip.Addr) func(string, netip.Addr) bool {
		return func(table string, nh netip.Addr) bool { return table == "main" && slices.Contains(ok, nh) }
	}
	get := func(es []rib.Entry, table string) (rib.Entry, bool) {
		for _, e := range es {
			if e.Table == table {
				return e, true
			}
		}
		return rib.Entry{}, false
	}

	es := staticsOf(c, only(h1, h3))
	m, ok := get(es, "main")
	if !ok || !slices.Equal(m.NextHops, []netip.Addr{h1, h3}) || m.NextHop != h1 ||
		!slices.Equal(m.Weights, []uint16{1, 3}) || !reflect.DeepEqual(m.Labels, [][]uint32{{100}, {300}}) {
		t.Fatalf("two of three hops kept: %+v", m)
	}
	if b, _ := get(es, "blue"); len(b.NextHops) != 3 {
		t.Fatalf("the route without bfd was filtered: %+v", b)
	}

	m, ok = get(staticsOf(c, only(h3)), "main")
	if !ok || m.NextHop != h3 || len(m.NextHops) > 1 || m.Weights != nil || !reflect.DeepEqual(m.Labels, [][]uint32{{300}}) {
		t.Fatalf("one hop kept: %+v", m)
	}

	if m, ok := get(staticsOf(c, only()), "main"); ok {
		t.Fatalf("a route with no usable hop: %+v", m)
	}
}

// bfPeer plays the BFD peer at bfPeerA on interface a: a bfd.Session that
// hears what the router sends (SetTestBFDTx) and answers through the worker's
// receive path, on the wall clock. Muted, it neither hears nor sends: a dead
// link.
type bfPeer struct {
	mu   sync.Mutex
	s    *bfd.Session
	in   [][]byte
	mute bool
}

func (p *bfPeer) setMute(m bool) { p.mu.Lock(); p.mute = m; p.mu.Unlock() }

func (p *bfPeer) shutdown() { p.mu.Lock(); p.s.Shutdown(time.Now()); p.mu.Unlock() }

// bfBoot boots the rig on text with the peer running, muted if muted.
func bfBoot(t *testing.T, text string, muted bool) (*acRig, *bfPeer) {
	t.Helper()
	g := acBoot(t, text)
	p := &bfPeer{s: bfd.NewSession(0x7777, bfParms, time.Now()), mute: muted}
	g.r.SetTestBFDTx(func(out []runner.LocalInject) {
		p.mu.Lock()
		for _, x := range out {
			p.in = append(p.in, append([]byte(nil), x.IP...))
		}
		p.mu.Unlock()
	})
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			var send [][]byte
			p.mu.Lock()
			now := time.Now()
			for _, pk := range p.in {
				_, _, _, payload, ok := bfd.Unframe(pk)
				if pp, err := bfd.ParsePacket(payload); ok && err == nil && !p.mute {
					p.s.Receive(pp, now)
				}
			}
			p.in = nil
			if w := p.s.Wake(); !w.IsZero() && !now.Before(w) {
				p.s.Advance(now)
			}
			for _, pp := range p.s.Packets() {
				if !p.mute {
					send = append(send, bfd.Frame(netip.AddrPortFrom(bfPeerA, 49999),
						netip.AddrPortFrom(bfLocal, bfd.Port), pp.Marshal()))
				}
			}
			p.mu.Unlock()
			for _, ip := range send {
				f := make([]byte, 14, 14+len(ip))
				copy(f, []byte{0x02, 0x0d, 0x57, 0, 0, 1, 0x02, 0, 0, 0, 0, 0xfe})
				binary.BigEndian.PutUint16(f[12:], 0x0800)
				dhInject(g, 0, append(f, ip...))
			}
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() { close(done); <-ended })
	return g, p
}

// bfText is interface a on 192.0.2.1/24 with routes in main.
func bfText(routes string) string {
	return `interfaces { a { driver afpacket; address 192.0.2.1/24; } b { driver afpacket; } }
routing { table main { ` + routes + ` } }`
}

const bfRoute = "route 198.51.100.0/24 { next-hop 192.0.2.2; bfd { interval 100; multiplier 5; } }"

// bfInstalled reports whether the worker has a route for pfx in main.
func bfInstalled(g *acRig, pfx netip.Prefix) bool {
	for _, l := range g.state() {
		if strings.HasPrefix(l, "route "+pfx.String()+" ") {
			return true
		}
	}
	return false
}

// bfSession is the router's live session to bfPeerA.
func bfSession(g *acRig) (runner.BFDStatus, bool) {
	for _, s := range g.r.BFDSessions() {
		if s.Peer == bfPeerA && s.State != bfd.StateAdminDown {
			return s, true
		}
	}
	return runner.BFDStatus{}, false
}

func bfUp(g *acRig) bool { s, _ := bfSession(g); return s.State == bfd.StateUp }

// A route with bfd is in the FIB only while its next-hop's session is Up: not
// before, not after detection takes it down, and not after the peer says
// AdminDown, which is no failure but leaves a static route nothing to go by
// (RFC 5882 3.2).
func TestBFDRouteWaitsForUp(t *testing.T) {
	g, p := bfBoot(t, bfText(""), true)
	if err := g.commit(bfText(bfRoute)); err != nil {
		t.Fatal(err)
	}
	if _, ok := bfSession(g); !ok {
		t.Fatalf("no session after the commit: %+v", g.r.BFDSessions())
	}
	time.Sleep(100 * time.Millisecond)
	if bfInstalled(g, bfDest) {
		t.Fatal("the route is installed before its session is up")
	}

	p.setMute(false)
	vrWait(t, "the session up", func() bool { return bfUp(g) })
	vrWait(t, "the route installed", func() bool { return bfInstalled(g, bfDest) })

	p.setMute(true)
	vrWait(t, "the route withdrawn on detection", func() bool { return !bfInstalled(g, bfDest) })
	if s, _ := bfSession(g); s.State != bfd.StateDown || !s.LastDownFailed {
		t.Fatalf("session %+v, want down by detection", s)
	}

	// The peer times out too, then the two come up again.
	time.Sleep(700 * time.Millisecond)
	p.setMute(false)
	vrWait(t, "the route back", func() bool { return bfInstalled(g, bfDest) })

	// The peer's AdminDown: a static route has no liveness detection of its
	// own, so it is withdrawn (RFC 5882 3.2).
	p.shutdown()
	vrWait(t, "the peer's AdminDown heard", func() bool {
		s, _ := bfSession(g)
		return s.State == bfd.StateDown && s.Remote == bfd.StateAdminDown
	})
	vrWait(t, "the route withdrawn on the peer's AdminDown", func() bool { return !bfInstalled(g, bfDest) })
	if s, _ := bfSession(g); s.LastDownFailed {
		t.Fatal("the peer's AdminDown counted as a failure")
	}
}

// Only a session that failed since the last read (detection, or the peer
// saying Down) resets its BGP neighbors: not the peer's AdminDown, not a session never up, not one
// that is gone; several downs between two reads are one.
func TestBFDDownResetsBGP(t *testing.T) {
	k := func(i byte) bfdKey { return bfdKey{"main", netip.AddrFrom4([4]byte{192, 0, 2, i})} }
	prev := map[bfdKey]runner.BFDStatus{k(1): {Downs: 1}, k(2): {Downs: 1}, k(3): {}, k(4): {Downs: 1}, k(5): {Downs: 1}}
	cur := map[bfdKey]runner.BFDStatus{
		k(1): {Downs: 2, LastDownFailed: true},  // up, then lost: reset
		k(2): {Downs: 2},                        // the peer said AdminDown: none
		k(3): {},                                // never up: none
		k(4): {Downs: 1, LastDownFailed: true},  // already seen: none
		k(6): {Downs: 3, LastDownFailed: true},  // new key, downs: reset
		k(7): {Downs: 0, LastDownFailed: false}, // none
		k(8): {Downs: 1, LastDownFailed: true},  // the peer said Down (it detected us): reset
	}
	got := bfdLost(prev, cur)
	slices.SortFunc(got, func(a, b bfdKey) int { return a.Peer.Compare(b.Peer) })
	if want := []bfdKey{k(1), k(6), k(8)}; !slices.Equal(got, want) {
		t.Fatalf("lost %v, want %v", got, want)
	}
	if got := bfdLost(cur, cur); len(got) != 0 {
		t.Fatalf("the same read twice resets again: %v", got)
	}
	// Two downs between two reads: one reset.
	cur2 := map[bfdKey]runner.BFDStatus{k(1): {Downs: 4, LastDownFailed: true}}
	if got := bfdLost(prev, cur2); len(got) != 1 {
		t.Fatalf("two downs: %v", got)
	}
}

// A commit that does not touch the session keeps it and the route; one that
// adds a client to it installs the new route at once, through the session
// already up.
func TestBFDCommitKeepsRoute(t *testing.T) {
	// Booted without bfd: the test seam is set before any session exists.
	g, _ := bfBoot(t, bfText(""), false)
	if err := g.commit(bfText(bfRoute)); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the route installed", func() bool { return bfInstalled(g, bfDest) })
	before, _ := bfSession(g)

	if err := g.commit(bfText(bfRoute + " route 10.99.0.0/16 { next-hop 192.0.2.3; }")); err != nil {
		t.Fatal(err)
	}
	if !bfInstalled(g, bfDest) {
		t.Fatal("an unrelated commit withdrew the route")
	}
	two := bfRoute + " route 203.0.113.0/24 { next-hop 192.0.2.2; bfd { interval 100; multiplier 5; } }"
	if err := g.commit(bfText(two)); err != nil {
		t.Fatal(err)
	}
	if !bfInstalled(g, bfDest) || !bfInstalled(g, bfDest2) {
		t.Fatalf("after a second client: routes %v %v", bfInstalled(g, bfDest), bfInstalled(g, bfDest2))
	}
	if s, _ := bfSession(g); s.State != bfd.StateUp || s.Downs != before.Downs || s.Since != before.Since {
		t.Fatalf("the session was disturbed: %+v, was %+v", s, before)
	}

	// The same route without bfd is a plain route: installed whatever the
	// session, which goes away with its last client.
	plain := "route 198.51.100.0/24 { next-hop 192.0.2.2; }"
	if err := g.commit(bfText(plain)); err != nil {
		t.Fatal(err)
	}
	if !bfInstalled(g, bfDest) {
		t.Fatal("the route without bfd is not installed")
	}
	vrWait(t, "the session gone", func() bool {
		s, ok := bfSession(g)
		return !ok || s.State == bfd.StateAdminDown
	})
}

// A peer whose network comes from a DHCP lease that arrives after the commit
// (a multihop-style BGP neighbor sourced from b's address: a static next-hop,
// or a neighbor without local-address, must be on a configured subnet): the
// session is listed with no connected network until the lease, runs on the
// leased interface once it is there, and is unresolved again when the lease
// goes.
func TestBFDFollowsDHCPLease(t *testing.T) {
	peer := dhRouter(dhLeaseA)
	text := func(a string) string {
		return `interfaces { a { driver afpacket; ` + a + ` } b { driver afpacket; address 10.0.0.1/32; } }
routing { table main { }
    bgp { local-as 65001; router-id 10.0.0.1; neighbor ` + peer.String() + ` { peer-as 65000; local-address 10.0.0.1; bfd; } } }`
	}
	g := dhBoot(t, text(""))
	sess := func() (runner.BFDStatus, bool) {
		for _, s := range g.r.BFDSessions() {
			if s.Peer == peer && s.State != bfd.StateAdminDown {
				return s, true
			}
		}
		return runner.BFDStatus{}, false
	}
	if s, ok := sess(); !ok || s.If != (config.LogicalIf{}) || s.Reason != "no connected network" {
		t.Fatalf("before the lease: %+v %v", s, ok)
	}
	if err := g.commit(text("dhcp;")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the session on the leased interface", func() bool {
		s, _ := sess()
		return s.If == vrIfA && s.Local == netip.MustParseAddr("10.0.0.1")
	})
	if err := g.commit(text("")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the session unresolved again", func() bool {
		s, ok := sess()
		return ok && s.If == (config.LogicalIf{}) && s.Reason == "no connected network"
	})
}

func TestBFDState(t *testing.T) {
	ap := netip.MustParseAddr
	since := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	vlan := config.LogicalIf{Device: "wan0", VLAN: 100}
	k1, k2 := bfdKey{"main", ap("192.0.2.2")}, bfdKey{"main", ap("198.51.100.9")}
	got := bfdState([]runner.BFDStatus{
		{If: config.LogicalIf{}, Peer: ap("198.51.100.9"), State: bfd.StateDown, Remote: bfd.StateDown, Reason: "no connected network"},
		{If: vlan, Peer: ap("192.0.2.2"), Local: ap("192.0.2.1"), State: bfd.StateUp, Remote: bfd.StateUp, Downs: 2,
			Tx: 300 * time.Millisecond, Detect: 900 * time.Millisecond, Since: since},
		{If: vlan, Peer: ap("192.0.2.77"), State: bfd.StateAdminDown}, // going away: no client
	}, map[bfdKey]runner.BFDStatus{k1: {If: vlan}, k2: {}},
		map[bfdKey][]string{k1: {"bgp 192.0.2.2", "static 0.0.0.0/0"}, k2: {"static 10.0.0.0/8"}})
	want := []api.BFDInfo{
		{Table: "main", Peer: "198.51.100.9", State: "down", RemoteState: "down", Diag: "none", Clients: []string{"static 10.0.0.0/8"}, Reason: "no connected network"},
		{Interface: "wan0.100", Table: "main", Peer: "192.0.2.2", Local: "192.0.2.1", State: "up", RemoteState: "up", Diag: "none",
			TxMs: 300, DetectMs: 900, Since: "2026-12-17T10:00:00Z", Downs: 2, Clients: []string{"bgp 192.0.2.2", "static 0.0.0.0/0"}},
	}
	if !reflect.DeepEqual(got.Sessions, want) {
		t.Fatalf("got %+v\nwant %+v", got.Sessions, want)
	}
}

// A session the boot configuration asks for is in `show bfd` before it ever
// changes state: a peer that never answers is listed, down, not left out
// until its first transition.
func TestBFDStateAtBoot(t *testing.T) {
	g, _ := bfBoot(t, bfText(bfRoute), true)
	vrWait(t, "the session listed", func() bool {
		st := g.e.BFDState()
		return len(st.Sessions) == 1 && st.Sessions[0].State == "down" && st.Sessions[0].Interface == "a"
	})
}
