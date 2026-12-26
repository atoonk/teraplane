package bgp

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/hoststack"
)

// speakerOpts configures the two-speaker fixture. Zero value = IPv4, both sides
// permitting everything.
type speakerOpts struct {
	importA []config.BGPFilterRule // A's import chain (nil = permit everything)
	exportA []config.BGPFilterRule // A's export chain (nil = permit everything)
	v6      bool                   // peer over IPv6 instead of IPv4
	// maxPrefixA caps how many prefixes A accepts from B (0 = no limit), and
	// warnOnlyA makes that limit report instead of tearing the session down.
	maxPrefixA uint32
	warnOnlyA  bool
}

// twoSpeakers starts a pair of Teraplane speakers that really peer with each
// other, in process: one host stack owns both addresses and loops the session's
// TCP between them, so this is a genuine eBGP session with genuine UPDATEs --
// the only fixture in which a LEARNED path (one carrying a peer in NeighborIp)
// exists without a wire. B always permits everything, so what A's filters do is
// the only variable.
//
// The session negotiates the address family of the peer address alone, so an
// IPv6 test needs an IPv6-addressed pair: opts.v6 gives one.
//
// It returns the two managers and a channel of each one's pushes.
func twoSpeakersOpts(t *testing.T, opts speakerOpts) (a, b *Manager, pushA, pushB <-chan []Route) {
	t.Helper()
	localA, localB, plen := "10.0.0.1", "10.0.0.2", "/24"
	if opts.v6 {
		localA, localB, plen = "fd00::1", "fd00::2", "/64"
	}
	stk, err := hoststack.New([]netip.Prefix{
		netip.MustParsePrefix(localA + plen),
		netip.MustParsePrefix(localB + plen),
	}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stk.Close() })

	start := func(local, peer, routerID string, localAS, peerAS uint32, imp, exp []config.BGPFilterRule,
		maxPfx uint32, warnOnly bool) (*Manager, chan []Route) {
		pushes := make(chan []Route, 256)
		m, err := Start(&config.BGPConfig{
			LocalAS: localAS,
			// A router-id is a 32-bit value however the session is addressed,
			// so a v6 speaker still needs a dotted quad here.
			RouterID: netip.MustParseAddr(routerID),
			Filters: map[string]*config.BGPFilter{
				"in": {Rules: imp}, "out": {Rules: exp}},
			Neighbors: map[netip.Addr]*config.BGPNeighbor{netip.MustParseAddr(peer): {
				PeerAS: peerAS, Import: []string{"in"}, Export: []string{"out"},
				MaxPrefix: maxPfx, MaxPrefixWarnOnly: warnOnly}},
		}, []netip.Prefix{netip.MustParsePrefix(local + plen)}, stk, slog.Default(),
			func(r []Route) { pushes <- r })
		if err != nil {
			t.Fatalf("start speaker %s: %v", local, err)
		}
		t.Cleanup(m.Stop)
		return m, pushes
	}
	permit := permitAllRules
	if opts.v6 {
		permit = permitAllV6Rules
	}
	imp, exp := opts.importA, opts.exportA
	if imp == nil {
		imp = permit
	}
	if exp == nil {
		exp = permit
	}
	a, chA := start(localA, localB, "10.0.0.1", 65001, 65002, imp, exp, opts.maxPrefixA, opts.warnOnlyA)
	b, chB := start(localB, localA, "10.0.0.2", 65002, 65001, permit, permit, 0, false)
	return a, b, chA, chB
}

// twoSpeakers is the IPv4 fixture with one filter chain used in both directions,
// which is what most callers want.
func twoSpeakers(t *testing.T, rulesA []config.BGPFilterRule) (a, b *Manager, pushA, pushB <-chan []Route) {
	t.Helper()
	return twoSpeakersOpts(t, speakerOpts{importA: rulesA, exportA: rulesA})
}

// permitAllRules is the filter chain a neighbor needs to do anything at all: with
// no filters a neighbor is default-deny in both directions.
var permitAllRules = []config.BGPFilterRule{
	{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"}}

var permitAllV6Rules = []config.BGPFilterRule{
	{Action: "permit", Prefix: netip.MustParsePrefix("::/0"), Match: "orlonger"}}

// TestManagerBestPathToRIB proves the full pipeline on a real session: a route
// one speaker originates is advertised, LEARNED by the other, and reaches its RIB
// injection callback -- with the next-hop the receiver must use.
//
// The originator announces it with the UNSPECIFIED next-hop, which is what
// `redistribute connected` does (engine.redistributeRoutes): the next-hop the
// PEER sees must then be the announcing speaker's own session address, per
// session, and never 0.0.0.0.
func TestManagerBestPathToRIB(t *testing.T) {
	a, _, _, pushB := twoSpeakers(t, nil)

	// Announced the way a redistributed route is: no next-hop of our own.
	if err := a.Announce(netip.MustParsePrefix("10.99.0.0/24"), netip.IPv4Unspecified()); err != nil {
		t.Fatalf("announce: %v", err)
	}

	// Generous deadline: the session has to establish and the
	// WatchEvent -> ListPath -> onBest pipeline relies on gobgp's internal
	// goroutines and timers, which can be starved when the whole test suite runs
	// in parallel. Correctness is binary, not timing, so wait long enough that
	// CPU contention never turns a pass into a flake.
	deadline := time.After(60 * time.Second)
	for {
		select {
		case rs := <-pushB:
			for _, rt := range rs {
				if rt.Prefix.String() != "10.99.0.0/24" {
					continue
				}
				if rt.NextHop != netip.MustParseAddr("10.0.0.1") {
					t.Fatalf("learned %s via %s, want the peer's own session address "+
						"10.0.0.1 (next-hop-self on an unspecified next-hop)", rt.Prefix, rt.NextHop)
				}
				t.Logf("learned path reached the RIB callback: %s via %s", rt.Prefix, rt.NextHop)
				return
			}
		case <-deadline:
			t.Fatal("a route learned from a real peer never reached the RIB injection callback")
		}
	}
}

// TestSelfOriginatedNeverReachesTheRIB is the RIB-import bug on a live speaker.
//
// `redistribute connected` puts this router's own prefixes into gobgp's global
// table with an UNSPECIFIED next-hop, so that each session applies its own
// next-hop-self. Those paths are not learned routes and must not be pushed as
// such: 0.0.0.0 is not a gateway, the engine's RIB refuses it, and it refuses the
// whole table's batch with it -- so one redistributed prefix stopped every route
// genuinely learned from a peer from installing. The symptom was a router with an
// ESTABLISHED session, accepted routes, and an empty RIB.
//
// The route IS in gobgp's own table throughout (asserted, so this cannot pass by
// the announce having silently failed), and the peer DOES learn it -- proof that
// excluding it from the push is a decision about the RIB and not a lost route.
func TestSelfOriginatedNeverReachesTheRIB(t *testing.T) {
	a, _, pushA, pushB := twoSpeakers(t, nil)

	pfx := netip.MustParsePrefix("10.99.0.0/24")
	if err := a.Announce(pfx, netip.IPv4Unspecified()); err != nil {
		t.Fatalf("announce: %v", err)
	}

	// Wait until the far side has learned it: by then A has certainly walked its
	// own table (the same announce fired A's watch first).
	deadline := time.After(60 * time.Second)
	learned := false
	for !learned {
		select {
		case rs := <-pushB:
			for _, rt := range rs {
				if rt.Prefix == pfx {
					learned = true
				}
			}
		case <-deadline:
			t.Fatal("the peer never learned the announced route")
		}
	}

	if !inGlobalTable(t, a, pfx) {
		t.Fatal("the announced route is not in the originator's own BGP table: the " +
			"announce failed, so this test proves nothing")
	}

	// Nothing A pushed may carry it, and nothing it pushed may carry an
	// unspecified next-hop at all.
	for {
		select {
		case rs := <-pushA:
			for _, rt := range rs {
				if rt.Prefix == pfx {
					t.Fatalf("the originator pushed its OWN route %s via %s into the "+
						"learned-route RIB source", rt.Prefix, rt.NextHop)
				}
				if rt.NextHop.IsUnspecified() {
					t.Fatalf("pushed %s with an unspecified next-hop: the RIB refuses "+
						"the batch and every learned route in it is lost", rt.Prefix)
				}
			}
		default:
			return
		}
	}
}

// inGlobalTable reports whether a prefix is in a speaker's own IPv4 best-path
// table -- the table pushBest reads.
func inGlobalTable(t *testing.T, m *Manager, pfx netip.Prefix) bool {
	t.Helper()
	found := false
	err := m.s.ListPath(m.ctx, &api.ListPathRequest{TableType: api.TableType_GLOBAL,
		Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}},
		func(d *api.Destination) {
			if d.Prefix == pfx.String() {
				found = true
			}
		})
	if err != nil {
		t.Fatalf("list paths: %v", err)
	}
	return found
}

// TestNeedsRestart pins the global-parameter change matrix: only local-as,
// or router-id force a speaker restart; a neighbor-set change does not.
func TestNeedsRestart(t *testing.T) {
	base := &config.BGPConfig{
		LocalAS:  65001,
		RouterID: netip.MustParseAddr("10.0.0.1"),
		Neighbors: map[netip.Addr]*config.BGPNeighbor{
			netip.MustParseAddr("10.0.0.2"): {PeerAS: 65002},
		},
	}
	clone := func(mut func(*config.BGPConfig)) *config.BGPConfig {
		c := *base
		c.Neighbors = map[netip.Addr]*config.BGPNeighbor{}
		for k, v := range base.Neighbors {
			n := *v
			c.Neighbors[k] = &n
		}
		mut(&c)
		return &c
	}
	cases := []struct {
		name string
		new  *config.BGPConfig
		want bool
	}{
		{"identical", clone(func(*config.BGPConfig) {}), false},
		{"add-neighbor", clone(func(c *config.BGPConfig) {
			c.Neighbors[netip.MustParseAddr("10.0.0.3")] = &config.BGPNeighbor{PeerAS: 65003}
		}), false},
		{"change-local-as", clone(func(c *config.BGPConfig) { c.LocalAS = 65999 }), true},
		{"change-router-id", clone(func(c *config.BGPConfig) { c.RouterID = netip.MustParseAddr("10.0.0.9") }), true},
	}
	for _, tc := range cases {
		if got := NeedsRestart(base, tc.new); got != tc.want {
			t.Errorf("%s: NeedsRestart=%v want %v", tc.name, got, tc.want)
		}
	}
}

// TestTableForNeighbor checks the peer-IP -> table lookup used to tag learned
// routes: configured table, default-main, and unknown peer.
func TestTableForNeighbor(t *testing.T) {
	m := &Manager{neighborTable: neighborTableOf(map[netip.Addr]*config.BGPNeighbor{
		netip.MustParseAddr("10.0.0.2"): {PeerAS: 2, Table: "red"},
		netip.MustParseAddr("10.0.0.3"): {PeerAS: 3}, // main
	})}
	if got := m.tableForNeighbor(netip.MustParseAddr("10.0.0.2")); got != "red" {
		t.Errorf("peer .2: got %q want red", got)
	}
	if got := m.tableForNeighbor(netip.MustParseAddr("10.0.0.3")); got != "" {
		t.Errorf("peer .3: got %q want main(empty)", got)
	}
	if got := m.tableForNeighbor(netip.MustParseAddr("10.9.9.9")); got != "" {
		t.Errorf("unknown peer: got %q want main(empty)", got)
	}
}

// TestReconcileNeighbors drives a live speaker: add, remove, and change-AS of
// neighbors are reflected in ListPeer, and the neighbor->table map is refreshed.
func TestReconcileNeighbors(t *testing.T) {
	stk, err := hoststack.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stk.Close()

	cfg := &config.BGPConfig{
		LocalAS:  65001,
		RouterID: netip.MustParseAddr("10.0.0.1"),
		Neighbors: map[netip.Addr]*config.BGPNeighbor{
			netip.MustParseAddr("10.0.0.2"): {PeerAS: 65002},
		},
	}
	m, err := Start(cfg, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, stk, slog.Default(), func([]Route) {})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer m.Stop()

	newCfg := &config.BGPConfig{
		LocalAS: 65001, RouterID: netip.MustParseAddr("10.0.0.1"),
		Neighbors: map[netip.Addr]*config.BGPNeighbor{
			netip.MustParseAddr("10.0.0.2"): {PeerAS: 65999, Table: "red"}, // AS changed + table set
			netip.MustParseAddr("10.0.0.3"): {PeerAS: 65003},               // added
			// 10.0.0.4 not present -> stays absent
		},
	}
	if err := m.Reconcile(cfg, newCfg); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	// peer set now {.2 (as 65999), .3}
	peers := map[string]uint32{}
	for _, n := range m.Neighbors() {
		peers[n.Address] = n.PeerAS
	}
	if peers["10.0.0.2"] != 65999 {
		t.Errorf(".2 peer-as not updated: %v", peers)
	}
	if _, ok := peers["10.0.0.3"]; !ok {
		t.Errorf(".3 not added: %v", peers)
	}
	if len(peers) != 2 {
		t.Errorf("want 2 peers, got %v", peers)
	}
	// neighbor->table refreshed
	if got := m.tableForNeighbor(netip.MustParseAddr("10.0.0.2")); got != "red" {
		t.Errorf("neighborTable not refreshed for .2: %q", got)
	}
}

// TestStoppingSpeakerDoesNotPushATruncatedTable: a push must never publish a
// partial read of the best-path table.
//
// The push is level-triggered -- the batch IS the complete desired set, so
// anything missing from it is withdrawn from the RIB. gobgp's ListPath stops
// calling the callback the moment its context is done and returns nil, so a read
// racing this speaker's own shutdown returns a truncated table that looks exactly
// like a table whose routes went away. Pushing it would withdraw live routes from
// the RIB on the way out.
func TestStoppingSpeakerDoesNotPushATruncatedTable(t *testing.T) {
	a, _, pushed, _ := twoSpeakers(t, nil)

	if err := a.Announce(netip.MustParsePrefix("10.99.0.0/24"), netip.IPv4Unspecified()); err != nil {
		t.Fatalf("announce: %v", err)
	}
	a.cancel() // what Stop does first
	// The coalescer may have had a push under way when the context ended:
	// let it land before calling pushBest by hand.
	for quiet := time.After(300 * time.Millisecond); quiet != nil; {
		select {
		case <-pushed:
			quiet = time.After(300 * time.Millisecond)
		case <-quiet:
			quiet = nil
		}
	}

	a.pushBest()
	select {
	case r := <-pushed:
		t.Fatalf("a speaker whose context was already cancelled pushed %d route(s): "+
			"the read it is built from stops early and silently", len(r))
	default:
	}
}

// TestUninstallableFilterDeniesRatherThanPermits: when a filter rule cannot be
// installed in the speaker, the direction must end up denying, not permitting.
//
// gobgp compiles an as-path regex when the defined-set is added and refuses one
// it cannot compile. The rule built on it then does not exist, and since a filter
// chain is first-match-wins with a permit at the end, the routes the dropped rule
// was written to stop are advertised instead. Config validation now rejects such
// a regex before it can be committed; this is the layer below, where a rule that
// cannot be installed for ANY reason costs the direction rather than opening it.
func TestUninstallableFilterDeniesRatherThanPermits(t *testing.T) {
	// deny anything transiting AS 174, then permit the rest -- except the regex
	// does not compile, which is exactly how the deny goes missing.
	broken := []config.BGPFilterRule{
		{Action: "deny", AsPath: `*_174_`},
		{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"},
	}
	a, _, _, pushB := twoSpeakers(t, broken)

	pfx := netip.MustParsePrefix("10.99.0.0/24")
	if err := a.Announce(pfx, netip.IPv4Unspecified()); err != nil {
		t.Fatalf("announce: %v", err)
	}

	// The session establishes in ~1s and a route follows within the coalescing
	// window; five seconds of silence is the whole point of the test.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case rs := <-pushB:
			for _, rt := range rs {
				if rt.Prefix == pfx {
					t.Fatalf("%s was advertised through a filter chain whose deny rule "+
						"could not be installed: the chain fell through to the permit "+
						"behind it", pfx)
				}
			}
		case <-deadline:
			return // nothing got through, which is the safe direction
		}
	}
}

// TestWithdrawFailureDoesNotStrandAnAdvertisedRoute: a redistributed prefix that
// leaves the config must actually stop being advertised.
//
// SetOriginated withdraws by the path uuid gobgp handed back at AddPath, then
// forgets the prefix. If that delete fails -- and gobgp fails it with "can't find
// a specified path" whenever its uuid map and the path have drifted apart -- the
// prefix is forgotten while still IN the speaker, advertised to every peer, with
// nothing left that will ever withdraw it. A subnet the router no longer has,
// announced to the internet until the process restarts.
func TestWithdrawFailureDoesNotStrandAnAdvertisedRoute(t *testing.T) {
	a, _, _, _ := twoSpeakers(t, nil)
	pfx := netip.MustParsePrefix("10.99.0.0/24")

	a.SetOriginated([]Route{{Prefix: pfx, NextHop: netip.IPv4Unspecified()}})
	if !inGlobalTable(t, a, pfx) {
		t.Fatal("the redistributed route was never originated; the fixture is wrong")
	}

	// The drift, forced: a uuid the speaker does not know. Everything else about
	// the path is exactly as it was.
	a.originated[pfx] = originatedPath{uuid: make([]byte, 16), nextHop: netip.IPv4Unspecified()}

	a.SetOriginated(nil) // the prefix left the config
	if inGlobalTable(t, a, pfx) {
		t.Fatalf("%s is still in the speaker's table after being withdrawn: it is "+
			"still advertised, and nothing tracks it any more", pfx)
	}
}

// TestReconcileRepairsAPeerTheSpeakerLost: a neighbor missing from the speaker
// must come back on the next commit.
//
// Reconcile decided what to add by diffing the new config against the OLD config.
// A neighbor whose re-add failed (an AS change is a delete + add, and only the
// delete succeeded) is then absent from the speaker while both configs list it,
// so every later commit computes "no change" and leaves it absent. The session
// stays down until someone edits that neighbor. Diffing against the peers the
// speaker actually holds is what makes the next commit repair it.
func TestReconcileRepairsAPeerTheSpeakerLost(t *testing.T) {
	stk, err := hoststack.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stk.Close()

	lost := netip.MustParseAddr("10.0.0.3")
	cfg := &config.BGPConfig{
		LocalAS:  65001,
		RouterID: netip.MustParseAddr("10.0.0.1"),
		Neighbors: map[netip.Addr]*config.BGPNeighbor{
			netip.MustParseAddr("10.0.0.2"): {PeerAS: 65002},
			lost:                            {PeerAS: 65003},
		},
	}
	m, err := Start(cfg, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, stk,
		slog.Default(), func([]Route) {})
	if err != nil {
		t.Fatalf("start bgp: %v", err)
	}
	defer m.Stop()
	if !m.PeersInSync(cfg) {
		t.Fatal("the speaker did not start with both neighbors; the fixture is wrong")
	}

	// What a half-failed re-add leaves behind: the peer is gone from the speaker
	// and unchanged in the config.
	if err := m.deletePeer(lost); err != nil {
		t.Fatalf("delete peer: %v", err)
	}
	if m.PeersInSync(cfg) {
		t.Fatal("PeersInSync says yes with a neighbor missing from the speaker")
	}

	// The next commit: same config in, same config out.
	if err := m.Reconcile(cfg, cfg); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if !m.PeersInSync(cfg) {
		t.Fatalf("neighbor %s is still missing from the speaker after a reconcile: "+
			"nothing will re-add it until its own config changes", lost)
	}
}

// TestOriginatedNextHopChangeIsAdvertised: re-originating a prefix with a
// different next-hop must replace what the speaker advertises, not be skipped as
// "already originated". The set is keyed by prefix, so a next-hop that changed
// under it is a change like any other.
func TestOriginatedNextHopChangeIsAdvertised(t *testing.T) {
	a, _, _, pushB := twoSpeakers(t, nil)
	pfx := netip.MustParsePrefix("10.99.0.0/24")

	a.SetOriginated([]Route{{Prefix: pfx, NextHop: netip.MustParseAddr("10.0.0.9")}})
	a.SetOriginated([]Route{{Prefix: pfx, NextHop: netip.MustParseAddr("10.0.0.8")}})

	deadline := time.After(30 * time.Second)
	for {
		select {
		case rs := <-pushB:
			for _, rt := range rs {
				if rt.Prefix != pfx {
					continue
				}
				if rt.NextHop == netip.MustParseAddr("10.0.0.8") {
					return // the new next-hop reached the peer
				}
				t.Logf("peer still holds %s via %s", rt.Prefix, rt.NextHop)
			}
		case <-deadline:
			t.Fatalf("the peer never learned %s via the CHANGED next-hop 10.0.0.8: "+
				"the speaker is still advertising the one the config replaced", pfx)
		}
	}
}

// TestInstalledPoliciesReportsWhatIsRunning: the effective-policy view must read
// the speaker, not the configuration.
//
// A filter that failed to install, or a direction whose policy was never
// assigned, is indistinguishable from a working one in `show config` -- which is
// exactly the situation this view exists for. So it is checked against a speaker
// whose filters are healthy AND one whose import policy could not be built.
func TestInstalledPoliciesReportsWhatIsRunning(t *testing.T) {
	peer := netip.MustParseAddr("10.0.0.2")

	t.Run("healthy speaker renders the chain in evaluation order", func(t *testing.T) {
		a, _, _, _ := twoSpeakers(t, []config.BGPFilterRule{
			{Action: "deny", Prefix: netip.MustParsePrefix("10.99.0.0/24")},
			{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"},
		})
		pols, err := a.InstalledPolicies(peer)
		if err != nil {
			t.Fatalf("reading the installed policies: %v", err)
		}
		if len(pols) != 2 {
			t.Fatalf("got %d directions, want import and export", len(pols))
		}
		for _, p := range pols {
			if !p.Assigned {
				t.Errorf("%s: policy not assigned", p.Direction)
			}
			// Two rules plus the trailing per-neighbor deny that IS default-deny.
			if len(p.Rules) != 3 {
				t.Fatalf("%s: got %d rules, want 3 (2 configured + the trailing deny): %+v",
					p.Direction, len(p.Rules), p.Rules)
			}
			if p.Rules[0].Action != "reject" || p.Rules[0].Match != "10.99.0.0/24" {
				t.Errorf("%s rule 1 = %+v, want the deny first (order is semantics)",
					p.Direction, p.Rules[0])
			}
			last := p.Rules[len(p.Rules)-1]
			if last.Action != "reject" || last.Match != "any" {
				t.Errorf("%s: last rule = %+v, want the trailing default-deny", p.Direction, last)
			}
			if h := a.PolicyHealth(); h.State != PolicyEnforced {
				t.Errorf("health = %q, want %q", h.State, PolicyEnforced)
			}
		}
	})

	t.Run("a failed install is visible, not hidden", func(t *testing.T) {
		// An uncompilable as-path regex: gobgp refuses the defined-set, the
		// direction denies everything rather than falling through.
		a, _, _, _ := twoSpeakers(t, []config.BGPFilterRule{
			{Action: "deny", AsPath: `*_174_`},
			{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"},
		})
		if h := a.PolicyHealth(); h.State != PolicyDenyAll {
			t.Fatalf("health = %q, want %q: a filter that did not install must say so",
				h.State, PolicyDenyAll)
		}
		pols, err := a.InstalledPolicies(peer)
		if err != nil {
			t.Fatalf("reading the installed policies: %v", err)
		}
		for _, p := range pols {
			if p.Assigned {
				t.Errorf("%s: reports an assigned policy after the install failed", p.Direction)
			}
			if p.DefaultAction != "reject" {
				t.Errorf("%s: fall-through is %q, want reject -- the direction must be closed",
					p.Direction, p.DefaultAction)
			}
		}
	})
}

// TestFilterRebuildNeverOpensAWindow is the window test, and it watches
// the EXPORT side because that is where the damage is permanent.
//
// Filters used to be rebuilt by tearing down and reinstalling: reset both
// directions to accept-all, delete the old policy, build the new one. Each step
// is a separate gobgp management call and gobgp services the peer FSMs between
// them on the same goroutine, so for the length of a rebuild the speaker
// advertised everything. An import leak is repaired by the soft reset that ends
// the rebuild; an export leak is already on the wire, and nothing withdraws it.
// That is a route leak triggered by any commit touching a filter or a neighbor.
//
// So: A originates and withdraws a prefix its own export filter denies, over and
// over, while rebuilding its filters as fast as it can. B must never receive it.
// The churn is what makes the race real -- a best-path change landing inside the
// window is exactly what gets advertised under an accept-all policy.
func TestFilterRebuildNeverOpensAWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("window soak")
	}
	secret := netip.MustParsePrefix("10.66.0.0/24")
	// A may advertise anything EXCEPT the prefix it keeps originating.
	rules := []config.BGPFilterRule{
		{Action: "deny", Prefix: secret},
		{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"},
	}
	a, _, _, pushB := twoSpeakers(t, rules)
	cfg := speakerConfig("10.0.0.1", "10.0.0.2", 65001, 65002, rules)

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// A churns the prefix its export filter denies.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			a.SetOriginated([]Route{{Prefix: secret, NextHop: netip.IPv4Unspecified()}})
			a.SetOriginated(nil)
		}
	}()

	// B fails the test the moment it ever hears about it.
	leaked := make(chan netip.Prefix, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			case rs := <-pushB:
				for _, r := range rs {
					if r.Prefix == secret {
						select {
						case leaked <- r.Prefix:
						default:
						}
					}
				}
			}
		}
	}()

	// A third goroutine watches what the speaker is ENFORCING, which is the
	// invariant this is really about: while any peer exists, each direction must
	// always name a complete policy. An assignment with no policies and a
	// default of accept is the accept-all window, and observing one is the bug
	// whether or not an UPDATE happened to land in it.
	openWindow := make(chan string, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			for _, dir := range []api.PolicyDirection{
				api.PolicyDirection_IMPORT, api.PolicyDirection_EXPORT} {
				_ = a.s.ListPolicyAssignment(a.ctx, &api.ListPolicyAssignmentRequest{
					Name: "global", Direction: dir}, func(pa *api.PolicyAssignment) {
					if len(pa.Policies) == 0 && pa.DefaultAction == api.RouteAction_ACCEPT {
						select {
						case openWindow <- dirTag(dir):
						default:
						}
					}
				})
			}
		}
	}()

	// And A rebuilds its filters underneath all of it.
	for i := 0; i < 300; i++ {
		if err := a.Reconcile(cfg, cfg); err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("reconcile %d: %v", i, err)
		}
		select {
		case p := <-leaked:
			close(stop)
			wg.Wait()
			t.Fatalf("the peer received %s during filter rebuild %d: the rebuild passed "+
				"through a state that advertised a route the export filter denies", p, i)
		case dir := <-openWindow:
			close(stop)
			wg.Wait()
			t.Fatalf("during filter rebuild %d the %s direction was assigned NO policy "+
				"with a default of accept: for that moment the speaker accepted and "+
				"advertised everything, which is a leak waiting for an UPDATE", i, dir)
		default:
		}
	}
	close(stop)
	wg.Wait()
	// Drain anything still in flight.
	time.Sleep(500 * time.Millisecond)
	for {
		select {
		case rs := <-pushB:
			for _, r := range rs {
				if r.Prefix == secret {
					t.Fatalf("the peer received %s: it was advertised through a filter "+
						"that denies it", secret)
				}
			}
			continue
		case p := <-leaked:
			t.Fatalf("the peer received %s during a filter rebuild", p)
		default:
		}
		break
	}
}

// speakerConfig is the config twoSpeakers builds, rebuilt here so a test can
// hand the same thing back to Reconcile.
func speakerConfig(local, peer string, localAS, peerAS uint32, rules []config.BGPFilterRule) *config.BGPConfig {
	return &config.BGPConfig{
		LocalAS:  localAS,
		RouterID: netip.MustParseAddr(local),
		Filters:  map[string]*config.BGPFilter{"all": {Rules: rules}},
		Neighbors: map[netip.Addr]*config.BGPNeighbor{netip.MustParseAddr(peer): {
			PeerAS: peerAS, Import: []string{"all"}, Export: []string{"all"}}},
	}
}

// TestExportTightenWithdrawsAdvertisedRoute: tightening an export filter must
// take effect on what the peer ALREADY holds.
//
// gobgp's soft reset out re-runs the export policy over the local RIB and sends
// what passes; what no longer passes is dropped from the send list and never
// withdrawn (getBestFromLocal hands it back in a list the caller discards, and
// filterpath's withdraw branch only fires when replacing an older path). gobgp
// keeps no real adj-rib-out, so nothing notices the discrepancy either. The peer
// therefore kept announcing a prefix the operator had just forbidden, until the
// session happened to bounce -- a filter change that does not take effect, which
// for an export filter means a leak that outlives the commit meant to stop it.
func TestExportTightenWithdrawsAdvertisedRoute(t *testing.T) {
	keep := netip.MustParsePrefix("10.55.0.0/24")
	drop := netip.MustParsePrefix("10.66.0.0/24")

	open := []config.BGPFilterRule{
		{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"},
	}
	a, _, _, pushB := twoSpeakers(t, open)
	a.SetOriginated([]Route{
		{Prefix: keep, NextHop: netip.IPv4Unspecified()},
		{Prefix: drop, NextHop: netip.IPv4Unspecified()},
	})

	// Both reach the peer under the permissive filter.
	held := map[netip.Prefix]bool{}
	deadline := time.After(60 * time.Second)
	for !(held[keep] && held[drop]) {
		select {
		case rs := <-pushB:
			for _, r := range rs {
				held[r.Prefix] = true
			}
		case <-deadline:
			t.Fatalf("the peer never learned both prefixes (%v); nothing to tighten", held)
		}
	}

	// Now forbid one of them, the way a commit would.
	tightened := []config.BGPFilterRule{
		{Action: "deny", Prefix: drop},
		{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"},
	}
	if err := a.Reconcile(
		speakerConfig("10.0.0.1", "10.0.0.2", 65001, 65002, open),
		speakerConfig("10.0.0.1", "10.0.0.2", 65001, 65002, tightened),
	); err != nil {
		t.Fatalf("reconcile: %v", err)
	}

	// The peer must lose it, and must NOT lose the other one.
	deadline = time.After(60 * time.Second)
	for {
		select {
		case rs := <-pushB:
			now := map[netip.Prefix]bool{}
			for _, r := range rs {
				now[r.Prefix] = true
			}
			if !now[drop] {
				if !now[keep] {
					t.Fatalf("%s was withdrawn too: tightening one rule took the "+
						"permitted route with it", keep)
				}
				return // withdrawn, and only the right one
			}
		case <-deadline:
			t.Fatalf("%s is still advertised to the peer 60s after the export filter "+
				"denied it: the peer will keep announcing it until the session bounces", drop)
		}
	}
}

// filterCell is one square of the match matrix: a rule chain fragment and the
// prefixes that must and must not survive it.
type filterCell struct {
	name  string
	rules []config.BGPFilterRule
	in    []string // must pass the filter
	out   []string // must not
}

// v4Cells covers every prefix match type in both actions, with boundary probes
// chosen so that each cell's answer is decided by its own rule and not by a
// neighbouring one: each cell owns a /16 and the probes sit either side of the
// length window the rule describes.
//
// A `deny` cell needs a permit behind it for its own block, or the trailing
// per-neighbor deny would answer for the "out" probe and the cell would pass
// whether the deny worked or not.
func v4Cells() []filterCell {
	p := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	return []filterCell{
		{
			name:  "permit exact",
			rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("10.1.0.0/24")}},
			in:    []string{"10.1.0.0/24"},
			out:   []string{"10.1.0.0/25", "10.1.0.0/16"},
		}, {
			name: "deny exact",
			rules: []config.BGPFilterRule{
				{Action: "deny", Prefix: p("10.2.0.0/24")},
				{Action: "permit", Prefix: p("10.2.0.0/16"), Match: "orlonger"}},
			in:  []string{"10.2.1.0/24", "10.2.0.0/25"},
			out: []string{"10.2.0.0/24"},
		}, {
			name:  "permit orlonger",
			rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("10.3.0.0/16"), Match: "orlonger"}},
			in:    []string{"10.3.0.0/16", "10.3.1.0/24", "10.3.1.128/25"},
			out:   []string{"10.3.0.0/15"},
		}, {
			name: "deny orlonger",
			rules: []config.BGPFilterRule{
				{Action: "deny", Prefix: p("10.4.1.0/24"), Match: "orlonger"},
				{Action: "permit", Prefix: p("10.4.0.0/16"), Match: "orlonger"}},
			in:  []string{"10.4.2.0/24"},
			out: []string{"10.4.1.0/24", "10.4.1.128/25"},
		}, {
			name:  "permit upto",
			rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("10.5.0.0/16"), Match: "upto", UpTo: 24}},
			in:    []string{"10.5.0.0/16", "10.5.0.0/20", "10.5.0.0/24"},
			out:   []string{"10.5.0.0/25"},
		}, {
			name: "deny upto",
			rules: []config.BGPFilterRule{
				{Action: "deny", Prefix: p("10.6.0.0/16"), Match: "upto", UpTo: 24},
				{Action: "permit", Prefix: p("10.6.0.0/16"), Match: "orlonger"}},
			in:  []string{"10.6.0.0/25"},
			out: []string{"10.6.0.0/16", "10.6.0.0/24"},
		}, {
			name:  "permit range",
			rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("10.7.0.0/16"), Match: "range", Min: 24, Max: 25}},
			in:    []string{"10.7.0.0/24", "10.7.0.0/25"},
			out:   []string{"10.7.0.0/16", "10.7.0.0/26"},
		}, {
			name: "deny range",
			rules: []config.BGPFilterRule{
				{Action: "deny", Prefix: p("10.8.0.0/16"), Match: "range", Min: 24, Max: 25},
				{Action: "permit", Prefix: p("10.8.0.0/16"), Match: "orlonger"}},
			in:  []string{"10.8.0.0/26", "10.8.0.0/16"},
			out: []string{"10.8.0.0/24", "10.8.0.0/25"},
		}, {
			// Nothing names this block at all: the trailing per-neighbor deny
			// is what answers, which is default-deny itself.
			name: "unmatched is denied",
			in:   nil,
			out:  []string{"10.9.0.0/24"},
		},
	}
}

// v6Cells is the same matrix in IPv6. LenBounds picks its family ceiling off the
// prefix, and nothing had ever exercised the v6 branch on a live session.
func v6Cells() []filterCell {
	p := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	return []filterCell{
		{
			name:  "permit exact",
			rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("2001:db8:1::/48")}},
			in:    []string{"2001:db8:1::/48"},
			out:   []string{"2001:db8:1::/64"},
		}, {
			name: "deny exact",
			rules: []config.BGPFilterRule{
				{Action: "deny", Prefix: p("2001:db8:2::/48")},
				// /48 orlonger, NOT a shorter prefix: 2001:db8:2::/46 masks to
				// 2001:db8:0::/46 and would swallow the neighbouring cells'
				// blocks, making this cell answer for them too.
				{Action: "permit", Prefix: p("2001:db8:2::/48"), Match: "orlonger"}},
			in:  []string{"2001:db8:2::/64"},
			out: []string{"2001:db8:2::/48"},
		}, {
			name:  "permit orlonger",
			rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("2001:db8:3::/48"), Match: "orlonger"}},
			in:    []string{"2001:db8:3::/48", "2001:db8:3::/64", "2001:db8:3::/128"},
			out:   []string{"2001:db8:4::/48"},
		}, {
			name: "deny orlonger",
			rules: []config.BGPFilterRule{
				{Action: "deny", Prefix: p("2001:db8:5:1::/64"), Match: "orlonger"},
				{Action: "permit", Prefix: p("2001:db8:5::/48"), Match: "orlonger"}},
			in:  []string{"2001:db8:5:2::/64"},
			out: []string{"2001:db8:5:1::/64", "2001:db8:5:1::/96"},
		}, {
			name:  "permit upto",
			rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("2001:db8:6::/48"), Match: "upto", UpTo: 64}},
			in:    []string{"2001:db8:6::/48", "2001:db8:6::/64"},
			out:   []string{"2001:db8:6::/96"},
		}, {
			name:  "permit range",
			rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("2001:db8:7::/48"), Match: "range", Min: 64, Max: 96}},
			in:    []string{"2001:db8:7::/64", "2001:db8:7::/96"},
			out:   []string{"2001:db8:7::/48", "2001:db8:7::/128"},
		}, {
			name: "unmatched is denied",
			in:   nil,
			out:  []string{"2001:db8:9::/48"},
		},
	}
}

// TestFilterMatrix runs every prefix match type, in both actions and both
// directions, on a real session.
//
// Coverage before this: `upto` was never installed at runtime anywhere, `deny`
// was only ever tested with an exact match, and no `deny` of any kind had been
// tested on the EXPORT side. A filter language is a promise about what each
// keyword means, and most of the keywords had never been asked.
//
// One session per (family, direction): every cell's rules are concatenated into
// one chain and every probe announced at once, which works because each cell
// owns its own block. A permitted canary is announced last -- SetOriginated
// originates in the caller's order, and BGP delivers a session's UPDATEs in
// order, so once the canary arrives every earlier prefix has been decided. That
// is what makes the negative half of the matrix cost no wall time.
func TestFilterMatrix(t *testing.T) {
	for _, fam := range []struct {
		name     string
		v6       bool
		cells    []filterCell
		canary   string
		catchAll config.BGPFilterRule
	}{
		{"ipv4", false, v4Cells(), "192.0.2.0/24",
			config.BGPFilterRule{Action: "permit", Prefix: netip.MustParsePrefix("192.0.2.0/24")}},
		{"ipv6", true, v6Cells(), "2001:db8:ffff::/48",
			config.BGPFilterRule{Action: "permit", Prefix: netip.MustParsePrefix("2001:db8:ffff::/48")}},
	} {
		for _, dir := range []string{"import", "export"} {
			t.Run(fam.name+"/"+dir, func(t *testing.T) {
				var chain []config.BGPFilterRule
				var want, unwanted []netip.Prefix
				announce := []Route{}
				for _, c := range fam.cells {
					chain = append(chain, c.rules...)
					for _, p := range c.in {
						pfx := netip.MustParsePrefix(p)
						want = append(want, pfx)
						announce = append(announce, Route{Prefix: pfx, NextHop: unspecFor(pfx)})
					}
					for _, p := range c.out {
						pfx := netip.MustParsePrefix(p)
						unwanted = append(unwanted, pfx)
						announce = append(announce, Route{Prefix: pfx, NextHop: unspecFor(pfx)})
					}
				}
				chain = append(chain, fam.catchAll) // the canary
				canary := netip.MustParsePrefix(fam.canary)
				announce = append(announce, Route{Prefix: canary, NextHop: unspecFor(canary)})

				opts := speakerOpts{v6: fam.v6}
				if dir == "import" {
					opts.importA = chain
				} else {
					opts.exportA = chain
				}
				a, b, pushA, pushB := twoSpeakersOpts(t, opts)

				// On import B announces and A filters; on export A originates
				// and B is the observer.
				src, watch := b, pushA
				if dir == "export" {
					src, watch = a, pushB
				}
				src.SetOriginated(announce)

				got := map[netip.Prefix]bool{}
				deadline := time.After(90 * time.Second)
				for !got[canary] {
					select {
					case rs := <-watch:
						for _, r := range rs {
							got[r.Prefix] = true
						}
					case <-deadline:
						t.Fatalf("the canary %s never arrived; %d of %d permitted prefixes seen",
							canary, len(got), len(want))
					}
				}
				for _, p := range want {
					if !got[p] {
						t.Errorf("%s was DENIED but the filter permits it", p)
					}
				}
				for _, p := range unwanted {
					if got[p] {
						t.Errorf("%s was PERMITTED but the filter denies it", p)
					}
				}
			})
		}
	}
}

// unspecFor is the unspecified address of a prefix's family, which is what an
// originated route carries so each session applies its own next-hop-self.
func unspecFor(p netip.Prefix) netip.Addr {
	if p.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

// announceWithASPath makes a speaker originate a prefix carrying a chosen
// AS-path, so a test can aim at an as-path regex. The speaker prepends its own
// AS on the eBGP hop, so a path injected here as [64599] reaches the peer as
// [65002 64599] -- which is what the anchors below are written against.
func announceWithASPath(t *testing.T, m *Manager, pfx netip.Prefix, asns []uint32) {
	t.Helper()
	nlri, err := anypb.New(&api.IPAddressPrefix{
		PrefixLen: uint32(pfx.Bits()), Prefix: pfx.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	origin, _ := anypb.New(&api.OriginAttribute{Origin: 0})
	nh, _ := anypb.New(&api.NextHopAttribute{NextHop: "0.0.0.0"})
	pattrs := []*anypb.Any{origin, nh}
	if len(asns) > 0 {
		asp, _ := anypb.New(&api.AsPathAttribute{Segments: []*api.AsSegment{
			{Type: api.AsSegment_AS_SEQUENCE, Numbers: asns}}})
		pattrs = append(pattrs, asp)
	}
	if _, err := m.s.AddPath(m.ctx, &api.AddPathRequest{Path: &api.Path{
		Nlri: nlri, Pattrs: pattrs,
		Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}}}); err != nil {
		t.Fatalf("announce %s: %v", pfx, err)
	}
}

// TestFilterMatrixASPath covers the as-path half of the language, which had even
// less coverage than the prefix half: `permit as-path` was never exercised at
// all, and no anchored regex had ever run on a live session -- the lab named
// "aspath-anchors" uses only the unanchored `_X_` form.
//
// Anchors are where an operator gets hurt: `^65010` means "this neighbour
// originated it" and `_65010_` means "it passed through them", and a filter
// written for one meaning while matching the other is a filter that does not do
// what its author believes.
func TestFilterMatrixASPath(t *testing.T) {
	// Paths arrive at A as [65002 <injected...>] -- B prepends its own AS.
	cases := []struct {
		name    string
		rules   []config.BGPFilterRule
		in, out map[string][]uint32 // prefix -> AS-path injected at B
	}{
		{
			name: "deny unanchored matches anywhere in the path",
			rules: []config.BGPFilterRule{
				{Action: "deny", AsPath: `_64599_`},
				{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"}},
			in:  map[string][]uint32{"10.20.1.0/24": {64500, 64501}},
			out: map[string][]uint32{"10.20.2.0/24": {64599}, "10.20.3.0/24": {64500, 64599, 64501}},
		}, {
			name: "permit as-path (the action that was never tested)",
			rules: []config.BGPFilterRule{
				{Action: "permit", AsPath: `_64599_`}},
			in:  map[string][]uint32{"10.21.1.0/24": {64599}},
			out: map[string][]uint32{"10.21.2.0/24": {64500}},
		}, {
			name: "leftmost anchor matches only the neighbour that sent it",
			rules: []config.BGPFilterRule{
				{Action: "permit", AsPath: `^65002`},
			},
			// Everything from B is leftmost-65002, so both pass; the anchor is
			// pinned negatively by the next case.
			in:  map[string][]uint32{"10.22.1.0/24": {64599}},
			out: map[string][]uint32{},
		}, {
			name: "leftmost anchor does NOT match an AS further along the path",
			rules: []config.BGPFilterRule{
				{Action: "permit", AsPath: `^64599`},
			},
			in: map[string][]uint32{},
			// 64599 is in the path but not leftmost (65002 is), so an operator
			// filtering on origin must not match it.
			out: map[string][]uint32{"10.23.1.0/24": {64599}},
		}, {
			name: "origin anchor matches the end of the path",
			rules: []config.BGPFilterRule{
				{Action: "permit", AsPath: `64599$`},
			},
			in:  map[string][]uint32{"10.24.1.0/24": {64500, 64599}},
			out: map[string][]uint32{"10.24.2.0/24": {64599, 64500}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The canary needs a rule of its own in every chain: several of
			// these chains permit almost nothing, and a canary that the chain
			// under test happens to deny would just hang the test.
			chain := append(append([]config.BGPFilterRule{}, tc.rules...),
				config.BGPFilterRule{Action: "permit", Prefix: netip.MustParsePrefix("192.0.2.0/24")})
			a, b, pushA, _ := twoSpeakersOpts(t, speakerOpts{importA: chain})
			for p, asns := range tc.in {
				announceWithASPath(t, b, netip.MustParsePrefix(p), asns)
			}
			for p, asns := range tc.out {
				announceWithASPath(t, b, netip.MustParsePrefix(p), asns)
			}
			// A canary that every chain above permits, announced last.
			// ...and an AS-path no chain filters on, so only the prefix rule
			// above decides its fate.
			canary := netip.MustParsePrefix("192.0.2.0/24")
			announceWithASPath(t, b, canary, []uint32{64500})

			got := map[netip.Prefix]bool{}
			deadline := time.After(30 * time.Second)
			for !got[canary] {
				select {
				case rs := <-pushA:
					for _, r := range rs {
						got[r.Prefix] = true
					}
				case <-deadline:
					t.Fatalf("canary never arrived; saw %v", got)
				}
			}
			for p := range tc.in {
				if !got[netip.MustParsePrefix(p)] {
					t.Errorf("%s (as-path %v) was DENIED but the filter permits it", p, tc.in[p])
				}
			}
			for p := range tc.out {
				if got[netip.MustParsePrefix(p)] {
					t.Errorf("%s (as-path %v) was PERMITTED but the filter denies it", p, tc.out[p])
				}
			}
			_ = a
		})
	}
}

// TestFilterChainFirstMatchAcrossFilters: `import [ a b ]` concatenates two
// named filters into ONE chain, and the first matching rule across the whole
// chain wins. That is documented on the model and had never been executed --
// only parsed. It is also order-sensitive in a way an operator can get wrong: a
// broad permit in the first filter makes everything in the second unreachable.
func TestFilterChainFirstMatchAcrossFilters(t *testing.T) {
	blocked := netip.MustParsePrefix("10.30.1.0/24")
	other := netip.MustParsePrefix("10.30.2.0/24")

	denyFirst := []config.BGPFilterRule{{Action: "deny", Prefix: blocked}}
	permitAll := []config.BGPFilterRule{
		{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"}}

	for _, tc := range []struct {
		name      string
		order     [][]config.BGPFilterRule
		wantBlock bool
	}{
		{"deny filter first: its rule decides", [][]config.BGPFilterRule{denyFirst, permitAll}, true},
		{"permit filter first: the deny behind it is dead", [][]config.BGPFilterRule{permitAll, denyFirst}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Two named filters, referenced as a chain by one neighbor.
			stk, err := hoststack.New([]netip.Prefix{
				netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("10.0.0.2/24")}, 1500, false, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer stk.Close()

			pushA := make(chan []Route, 64)
			a, err := Start(&config.BGPConfig{
				LocalAS: 65001, RouterID: netip.MustParseAddr("10.0.0.1"),
				Filters: map[string]*config.BGPFilter{
					"one": {Rules: tc.order[0]}, "two": {Rules: tc.order[1]}},
				Neighbors: map[netip.Addr]*config.BGPNeighbor{netip.MustParseAddr("10.0.0.2"): {
					PeerAS: 65002, Import: []string{"one", "two"}, Export: []string{"one", "two"}}},
			}, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, stk, slog.Default(),
				func(r []Route) { pushA <- r })
			if err != nil {
				t.Fatal(err)
			}
			defer a.Stop()
			b, err := Start(&config.BGPConfig{
				LocalAS: 65002, RouterID: netip.MustParseAddr("10.0.0.2"),
				Filters: map[string]*config.BGPFilter{"all": {Rules: permitAll}},
				Neighbors: map[netip.Addr]*config.BGPNeighbor{netip.MustParseAddr("10.0.0.1"): {
					PeerAS: 65001, Import: []string{"all"}, Export: []string{"all"}}},
			}, []netip.Prefix{netip.MustParsePrefix("10.0.0.2/24")}, stk, slog.Default(),
				func([]Route) {})
			if err != nil {
				t.Fatal(err)
			}
			defer b.Stop()

			b.SetOriginated([]Route{
				{Prefix: blocked, NextHop: netip.IPv4Unspecified()},
				{Prefix: other, NextHop: netip.IPv4Unspecified()},
			})
			got := map[netip.Prefix]bool{}
			deadline := time.After(30 * time.Second)
			for !got[other] {
				select {
				case rs := <-pushA:
					for _, r := range rs {
						got[r.Prefix] = true
					}
				case <-deadline:
					t.Fatalf("the always-permitted prefix never arrived; saw %v", got)
				}
			}
			if tc.wantBlock && got[blocked] {
				t.Fatalf("%s was accepted: the deny in the FIRST filter of the chain "+
					"did not decide", blocked)
			}
			if !tc.wantBlock && !got[blocked] {
				t.Fatalf("%s was denied: a rule behind a matching permit must never "+
					"be reached (first match wins across the whole chain)", blocked)
			}
		})
	}
}

// TestRedistributedRoutesSurviveDefaultDeny pins the asymmetry the whole design
// rests on: the GLOBAL default action stays ACCEPT so that locally-originated
// paths -- which carry no source peer and therefore match no neighbor-set
// statement -- are not caught by anyone's default-deny.
//
// Get this wrong and `redistribute connected` stops working the moment a filter
// exists, which is every real configuration. The import chain here denies
// everything explicitly, which is stronger than the "no filter" case.
func TestRedistributedRoutesSurviveDefaultDeny(t *testing.T) {
	denyAll := []config.BGPFilterRule{
		{Action: "deny", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"}}
	ours := netip.MustParsePrefix("10.40.0.0/24")
	a, _, _, pushB := twoSpeakersOpts(t, speakerOpts{
		importA: denyAll,        // accept nothing from the peer
		exportA: permitAllRules, // but still advertise our own
	})
	a.SetOriginated([]Route{{Prefix: ours, NextHop: netip.IPv4Unspecified()}})

	if !inGlobalTable(t, a, ours) {
		t.Fatal("our own redistributed route was rejected by our own import filter: " +
			"the global default action is no longer ACCEPT")
	}
	deadline := time.After(30 * time.Second)
	for {
		select {
		case rs := <-pushB:
			for _, r := range rs {
				if r.Prefix == ours {
					return
				}
			}
		case <-deadline:
			t.Fatalf("%s never reached the peer: a redistributed route was lost to "+
				"a filter that only applies to peers", ours)
		}
	}
}

// TestPolicyBuildFailureKeepsTheOldFilters covers the OTHER fail-closed site and
// the generational fallback together.
//
// The as-path case (TestUninstallableFilterDeniesRatherThanPermits) fails while
// building a defined set. This one fails at AddPolicy, by pre-seeding a policy
// under the exact name the next generation will use -- names are deterministic,
// which is what makes the collision reachable from a test at all.
//
// The speaker must then keep enforcing the generation it already had, rather
// than reverting to accept-all or tearing everything down: a stale filter that
// still denies beats both.
func TestPolicyBuildFailureKeepsTheOldFilters(t *testing.T) {
	blocked := netip.MustParsePrefix("10.50.1.0/24")
	rules := []config.BGPFilterRule{
		{Action: "deny", Prefix: blocked},
		{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"},
	}
	a, b, pushA, _ := twoSpeakersOpts(t, speakerOpts{importA: rules, exportA: rules})
	if h := a.PolicyHealth(); h.State != PolicyEnforced {
		t.Fatalf("health = %q before the fault, want enforced", h.State)
	}

	// Claim a STATEMENT name the next generation will want. gobgp's statement
	// namespace is global and AddPolicy refuses a duplicate, which is what makes
	// the whole build fail -- and what makes the collision reachable from here,
	// since generation names are deterministic.
	// n0: the only neighbour, first in sorted order. Object names are built from
	// the peer's index, so the name the next generation will want is predictable.
	stolen := fmt.Sprintf("deny-g%d-imp-n0", a.polGen+1)
	if err := a.s.AddPolicy(a.ctx, &api.AddPolicyRequest{
		Policy: &api.Policy{Name: "squatter", Statements: []*api.Statement{{
			Name:    stolen,
			Actions: &api.Actions{RouteAction: api.RouteAction_ACCEPT},
		}}}}); err != nil {
		t.Fatalf("could not pre-seed the colliding statement: %v", err)
	}

	cfg := speakerConfig("10.0.0.1", "10.0.0.2", 65001, 65002, rules)
	if err := a.Reconcile(cfg, cfg); err == nil {
		t.Fatal("the reconcile reported success though its policy could not be built")
	}
	if h := a.PolicyHealth(); h.State != PolicyStale {
		t.Fatalf("health = %q, want %q: the speaker is enforcing the previous "+
			"generation and should say so", h.State, PolicyStale)
	}

	// And it is still FILTERING, with the old generation.
	b.SetOriginated([]Route{
		{Prefix: blocked, NextHop: netip.IPv4Unspecified()},
		{Prefix: netip.MustParsePrefix("10.50.2.0/24"), NextHop: netip.IPv4Unspecified()},
	})
	canary := netip.MustParsePrefix("10.50.2.0/24")
	got := map[netip.Prefix]bool{}
	deadline := time.After(30 * time.Second)
	for !got[canary] {
		select {
		case rs := <-pushA:
			for _, r := range rs {
				got[r.Prefix] = true
			}
		case <-deadline:
			t.Fatalf("nothing arrived after the failed rebuild; the speaker stopped "+
				"filtering rather than keeping the old filters: %v", got)
		}
	}
	if got[blocked] {
		t.Fatalf("%s was accepted after a failed filter rebuild: the speaker fell "+
			"back to accepting instead of keeping the filters it had", blocked)
	}
}

// TestReconcileRefusesAPeerTheFiltersDoNotCover pins the ordering rule that a
// lab cannot see: a peer must never exist while the running filters have no
// statements for it.
//
// Every statement is scoped to a neighbor-set, so a peer the assigned generation
// does not cover matches NOTHING -- not even the trailing deny -- and falls
// through to the global default, which is ACCEPT so that redistribution works.
// An uncovered peer is therefore an unfiltered peer. When the generation
// carrying a new peer's statements cannot be built, the right answer is to leave
// the session down and retry on the next commit, because no session beats an
// unfiltered one.
//
// From outside the daemon this is invisible: a session takes seconds to
// establish and the policy install takes microseconds, so the window never shows
// up in a lab even when the ordering is wrong.
func TestReconcileRefusesAPeerTheFiltersDoNotCover(t *testing.T) {
	rules := []config.BGPFilterRule{
		{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"}}
	a, _, _, _ := twoSpeakersOpts(t, speakerOpts{importA: rules, exportA: rules})

	oldCfg := speakerConfig("10.0.0.1", "10.0.0.2", 65001, 65002, rules)
	newCfg := speakerConfig("10.0.0.1", "10.0.0.2", 65001, 65002, rules)
	newPeer := netip.MustParseAddr("10.0.0.3")
	newCfg.Neighbors[newPeer] = &config.BGPNeighbor{
		PeerAS: 65003, Import: []string{"all"}, Export: []string{"all"}}

	// Make the generation that would cover the new peer impossible to build.
	// n1: 10.0.0.3 sorts after 10.0.0.2, so the new peer is index 1.
	stolen := fmt.Sprintf("deny-g%d-imp-n1", a.polGen+1)
	if err := a.s.AddPolicy(a.ctx, &api.AddPolicyRequest{
		Policy: &api.Policy{Name: "squatter", Statements: []*api.Statement{{
			Name:    stolen,
			Actions: &api.Actions{RouteAction: api.RouteAction_ACCEPT},
		}}}}); err != nil {
		t.Fatalf("pre-seed: %v", err)
	}

	if err := a.Reconcile(oldCfg, newCfg); err == nil {
		t.Fatal("the reconcile reported success though the new peer's filters could not be built")
	}
	if a.configuredPeers()[newPeer] {
		t.Fatalf("%s was added to the speaker while the running filters carry no "+
			"statements for it: that session would accept and advertise everything",
			newPeer)
	}
}

// TestUnfilteredStateLatches: "this speaker ran without filters" is a fact about
// the past that a later success must not erase.
//
// Every other health state describes the present. This one does not: routes were
// accepted and advertised while nothing was filtering, and an operator needs to
// know that happened even if the next commit fixed it. The latch clears only when
// the speaker is rebuilt.
func TestUnfilteredStateLatches(t *testing.T) {
	a, _, _, _ := twoSpeakers(t, nil)
	if got := a.PolicyHealth().State; got != PolicyEnforced {
		t.Fatalf("health = %q at start, want %q", got, PolicyEnforced)
	}
	a.setPolicyHealth(PolicyUnfiltered, errors.New("the fallback deny failed too"))
	if got := a.PolicyHealth().State; got != PolicyUnfiltered {
		t.Fatalf("health = %q, want %q", got, PolicyUnfiltered)
	}
	// A later clean install must NOT report plain "enforced" and pretend it never
	// happened.
	a.setPolicyHealth(PolicyEnforced, nil)
	if got := a.PolicyHealth().State; got != PolicyWasUnfiltered {
		t.Fatalf("health = %q after recovering, want %q: a speaker that ran unfiltered "+
			"must keep saying so until it is rebuilt", got, PolicyWasUnfiltered)
	}
}

// TestSwapFailureRollsBack: a partial swap must not leave import enforcing one
// generation while export enforces another.
//
// Both halves would be complete filters, so it is not unsafe -- but nothing else
// models that state. `assigned` names one generation, so the covered gate and
// the retirement bookkeeping would both describe a speaker that does not exist,
// and the health would report "still enforcing the previously committed filters"
// while half of them are the new ones.
func TestSwapFailureRollsBack(t *testing.T) {
	rules := []config.BGPFilterRule{
		{Action: "deny", Prefix: netip.MustParsePrefix("10.71.0.0/24")},
		{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"},
	}
	a, b, pushA, _ := twoSpeakersOpts(t, speakerOpts{importA: rules, exportA: rules})
	gen0 := a.assigned

	// Make the EXPORT half of the next swap fail: the policy it will name is
	// built, then deleted out from under it, so SetPolicyAssignment cannot find
	// it. Import will already have swapped by then.
	next, err := a.buildGeneration(speakerConfig("10.0.0.1", "10.0.0.2", 65001, 65002, rules), a.polGen+1)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if err := a.s.DeletePolicy(a.ctx, &api.DeletePolicyRequest{
		Policy: &api.Policy{Name: policyName(bgpExportPolicy, next.gen)}, All: true}); err != nil {
		t.Fatalf("could not remove the export policy to force the failure: %v", err)
	}
	if err := a.swapGeneration(next); err == nil {
		t.Fatal("the swap reported success though its export policy was gone")
	}

	// Rolled back: both directions are on the generation that was enforcing.
	for _, dir := range []api.PolicyDirection{api.PolicyDirection_IMPORT, api.PolicyDirection_EXPORT} {
		var names []string
		if err := a.s.ListPolicyAssignment(a.ctx, &api.ListPolicyAssignmentRequest{
			Name: "global", Direction: dir}, func(pa *api.PolicyAssignment) {
			for _, p := range pa.Policies {
				names = append(names, p.Name)
			}
		}); err != nil {
			t.Fatal(err)
		}
		want := gen0.policyFor(dir)
		if len(names) != 1 || names[0] != want {
			t.Fatalf("%s is assigned %v, want the generation that was enforcing (%s)",
				dirTag(dir), names, want)
		}
	}

	// And it is still FILTERING with those.
	b.SetOriginated([]Route{
		{Prefix: netip.MustParsePrefix("10.71.0.0/24"), NextHop: netip.IPv4Unspecified()},
		{Prefix: netip.MustParsePrefix("10.72.0.0/24"), NextHop: netip.IPv4Unspecified()},
	})
	canary := netip.MustParsePrefix("10.72.0.0/24")
	got := map[netip.Prefix]bool{}
	deadline := time.After(30 * time.Second)
	for !got[canary] {
		select {
		case rs := <-pushA:
			for _, r := range rs {
				got[r.Prefix] = true
			}
		case <-deadline:
			t.Fatalf("nothing arrived after the failed swap: %v", got)
		}
	}
	if got[netip.MustParsePrefix("10.71.0.0/24")] {
		t.Fatal("the denied prefix was accepted after a failed swap: the rollback " +
			"did not restore a filtering generation")
	}
}

// TestMaxPrefixTearsDownTheSession: a peer that sends more than its limit loses
// the session, which is the entire point -- a customer leaking the full table
// should cost one session, not the router.
//
// The count gobgp compares is the peer's adj-rib-in, BEFORE import filtering,
// because what a leak costs is receiving and holding the routes whether or not a
// filter would drop them. So this asserts with an import filter that permits
// everything AND that the session drops, not merely that routes were rejected.
func TestMaxPrefixTearsDownTheSession(t *testing.T) {
	const limit = 5
	a, b, _, _ := twoSpeakersOpts(t, speakerOpts{maxPrefixA: limit})

	// Wait for the session before overrunning it, or the test proves nothing.
	deadline := time.After(60 * time.Second)
	for !established(a) {
		select {
		case <-deadline:
			t.Fatal("the session never established")
		case <-time.After(100 * time.Millisecond):
		}
	}

	// Now send more than the limit.
	var routes []Route
	for i := 0; i < limit*3; i++ {
		routes = append(routes, Route{
			Prefix:  netip.MustParsePrefix(fmt.Sprintf("10.80.%d.0/24", i)),
			NextHop: netip.IPv4Unspecified()})
	}
	b.SetOriginated(routes)

	deadline = time.After(60 * time.Second)
	for established(a) {
		select {
		case <-deadline:
			t.Fatalf("the peer sent %d prefixes against a limit of %d and the session "+
				"is still up: nothing is enforcing max-prefix", len(routes), limit)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestMaxPrefixWarnOnlyKeepsTheSession: warn-only is what an operator uses to
// size a limit on a live peer, so it must NOT tear the session down -- gobgp has
// no such mode, so the limit is deliberately withheld from it and counted here.
func TestMaxPrefixWarnOnlyKeepsTheSession(t *testing.T) {
	const limit = 5
	a, b, pushA, _ := twoSpeakersOpts(t, speakerOpts{maxPrefixA: limit, warnOnlyA: true})

	var routes []Route
	for i := 0; i < limit*3; i++ {
		routes = append(routes, Route{
			Prefix:  netip.MustParsePrefix(fmt.Sprintf("10.81.%d.0/24", i)),
			NextHop: netip.IPv4Unspecified()})
	}
	b.SetOriginated(routes)

	// Everything arrives, and the session stays up.
	got := map[netip.Prefix]bool{}
	deadline := time.After(60 * time.Second)
	for len(got) < len(routes) {
		select {
		case rs := <-pushA:
			for _, r := range rs {
				got[r.Prefix] = true
			}
		case <-deadline:
			t.Fatalf("only %d of %d prefixes arrived under warn-only", len(got), len(routes))
		}
	}
	if !established(a) {
		t.Fatal("warn-only tore the session down: it is meant to report, not enforce")
	}
	if l := a.prefixLimitFor(netip.MustParseAddr("10.0.0.2"), uint64(len(routes))); l == nil || !l.Over {
		t.Fatalf("the limit is not reported as exceeded: %+v", l)
	}
}

// established reports whether a speaker's single neighbor is up.
func established(m *Manager) bool {
	for _, n := range m.Neighbors() {
		if n.SessionState == "ESTABLISHED" {
			return true
		}
	}
	return false
}

// TestLimitLevelForHysteresis pins the transition a peer drives, without needing
// a peer to drive it.
//
// Two properties matter and neither is obvious from reading the caller. A level
// must be entered as soon as its boundary is passed, or a warning arrives late.
// And it must be LEFT only once the count has fallen clear of that boundary, or
// a peer parked exactly on it -- announcing and withdrawing a single prefix --
// produces a warning and an all-clear on every push, forever, at whatever rate
// it chooses to flap.
func TestLimitLevelForHysteresis(t *testing.T) {
	l := prefixLimit{max: 100, threshold: 80} // near = 80
	for _, tc := range []struct {
		name string
		got  uint64
		was  limitLevel
		want limitLevel
	}{
		{"quiet", 10, limitNormal, limitNormal},
		{"crosses the threshold", 81, limitNormal, limitNear},
		{"at the threshold exactly is not yet near", 80, limitNormal, limitNormal},
		{"crosses the limit", 101, limitNear, limitOver},
		{"sits just under the threshold again: still near, not an all-clear", 73, limitNear, limitNear},
		{"falls well clear of the threshold", 71, limitNear, limitNormal},
		{"sits just under the limit again: still over", 91, limitOver, limitOver},
		{"falls clear of the limit into the near band", 85, limitOver, limitNear},
		{"falls all the way", 5, limitOver, limitNormal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := limitLevelFor(tc.got, l, tc.was); got != tc.want {
				t.Fatalf("limitLevelFor(%d, was=%v) = %v, want %v", tc.got, tc.was, got, tc.want)
			}
		})
	}

	// The boundary flap the hysteresis exists for: one prefix either side of the
	// threshold must not produce a new report each time.
	state := limitNormal
	state = limitLevelFor(81, l, state) // -> near, reported once
	reports := 1
	for i := 0; i < 20; i++ {
		for _, n := range []uint64{80, 81} {
			if next := limitLevelFor(n, l, state); next != state {
				state, reports = next, reports+1
			}
		}
	}
	if reports != 1 {
		t.Fatalf("a peer flapping one prefix across the threshold produced %d reports; "+
			"the latch is meant to make a crossing report once", reports)
	}
}

// TestNoAllClearWhileTheSessionIsDown: an enforcing limit tears the session down,
// and gobgp empties the adj-rib-in when it does. A count read afterwards is zero,
// which looks exactly like a peer that stopped sending too much.
//
// Reporting that as "back under its prefix limit" is an all-clear published
// during the outage it should be describing, and it clears any alert built on it.
// Enforcing peers are gobgp's to police, so the check must not consider them at
// all.
func TestNoAllClearWhileTheSessionIsDown(t *testing.T) {
	const limit = 5
	a, b, _, _ := twoSpeakersOpts(t, speakerOpts{maxPrefixA: limit})
	deadline := time.After(60 * time.Second)
	for !established(a) {
		select {
		case <-deadline:
			t.Fatal("no session")
		case <-time.After(100 * time.Millisecond):
		}
	}
	var routes []Route
	for i := 0; i < limit*3; i++ {
		routes = append(routes, Route{
			Prefix:  netip.MustParsePrefix(fmt.Sprintf("10.90.%d.0/24", i)),
			NextHop: netip.IPv4Unspecified()})
	}
	b.SetOriginated(routes)
	deadline = time.After(60 * time.Second)
	for established(a) {
		select {
		case <-deadline:
			t.Fatal("the limit did not tear the session down")
		case <-time.After(100 * time.Millisecond):
		}
	}

	// The peer is down. Whatever the check does now, it must not have decided
	// this peer is fine -- an enforcing peer is not tracked here at all.
	a.checkPrefixLimits()
	a.mu.RLock()
	_, tracked := a.prefixLimitWarned[netip.MustParseAddr("10.0.0.2")]
	a.mu.RUnlock()
	if tracked {
		t.Fatal("an enforcing peer is being tracked by the warn-only check: once gobgp " +
			"drops the session its empty adj-rib-in reads as a recovery")
	}
}

// TestShutdownReasonNamesThePrefixLimit: a peer the speaker shut down reads IDLE
// like any other, and an operator's next question is why. gobgp knows; this is
// the path that carries the answer out.
func TestShutdownReasonNamesThePrefixLimit(t *testing.T) {
	const limit = 5
	a, b, _, _ := twoSpeakersOpts(t, speakerOpts{maxPrefixA: limit})
	deadline := time.After(60 * time.Second)
	for !established(a) {
		select {
		case <-deadline:
			t.Fatal("no session")
		case <-time.After(100 * time.Millisecond):
		}
	}
	var routes []Route
	for i := 0; i < limit*3; i++ {
		routes = append(routes, Route{
			Prefix:  netip.MustParsePrefix(fmt.Sprintf("10.91.%d.0/24", i)),
			NextHop: netip.IPv4Unspecified()})
	}
	b.SetOriginated(routes)

	peer := netip.MustParseAddr("10.0.0.2")
	deadline = time.After(60 * time.Second)
	for {
		if r := a.ShutdownReason(peer); strings.Contains(r, "prefix limit") {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("the session went down without the speaker being able to say why: %q",
				a.ShutdownReason(peer))
		case <-time.After(100 * time.Millisecond):
		}
	}

	// The neighbor state says the limit is why, in a field of its own: the
	// teardown withdrew what the peer sent, so the count is under the limit
	// again and `Over` alone read as "ok" beside a session held down.
	limitOf := func() *PrefixLimitState {
		for _, n := range a.Neighbors() {
			if n.Address == peer.String() {
				return n.PrefixLimit
			}
		}
		return nil
	}
	if l := limitOf(); l == nil || !l.Tripped {
		t.Fatalf("the neighbor's prefix limit does not say it shut the session down: %+v", l)
	}
	// The cheap per-session read says so too: `teractl status` lists a tripped
	// neighbor from it, and status cannot afford Neighbors' RIB walk.
	sessionOf := func() Session {
		for _, s := range a.Sessions() {
			if s.Address == peer.String() {
				return s
			}
		}
		return Session{}
	}
	if s := sessionOf(); !s.PrefixLimitTripped || s.Down.IsZero() {
		t.Fatalf("the session list does not report the tripped limit and when: %+v", s)
	}

	// And it can be cleared: gobgp latches this shutdown, so the peer does not
	// return on its own however little it sends (a raised max-prefix brings it
	// back too).
	if _, err := a.ClearPeer(peer, false); err != nil {
		t.Fatalf("clear: %v", err)
	}
	// The clear is posted to the peer's state machine, so it takes effect a
	// moment later -- poll, which also proves it was ACTED on rather than just
	// accepted.
	deadline = time.After(30 * time.Second)
	for {
		if r := a.ShutdownReason(peer); !strings.Contains(r, "prefix limit") {
			if l := limitOf(); l == nil || l.Tripped {
				t.Errorf("after the clear the limit still reads as tripped: %+v", l)
			}
			if s := sessionOf(); s.PrefixLimitTripped {
				t.Errorf("after the clear the session still reads as tripped: %+v", s)
			}
			return
		}
		select {
		case <-deadline:
			t.Fatal("the peer is still latched down 30s after being cleared: without a " +
				"working clear there is no way back short of a config change")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestResetPeerHard: a hard reset drops an established session at once and it
// comes back by itself.
func TestResetPeerHard(t *testing.T) {
	a, _, _, _ := twoSpeakers(t, nil)
	wait := func(what string, want bool) {
		t.Helper()
		deadline := time.After(60 * time.Second)
		for established(a) != want {
			select {
			case <-deadline:
				t.Fatalf("timeout waiting for %s", what)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	wait("the session up", true)
	if err := a.ResetPeer(netip.MustParseAddr("10.0.0.2"), "BFD down"); err != nil {
		t.Fatal(err)
	}
	wait("the session to drop", false)
	wait("the session to come back", true)
}

// SetOriginated says when the speaker did not take the routes: a caller that
// records them as originated regardless never hands them again.
func TestSetOriginatedReportsARefusal(t *testing.T) {
	a, _, _, _ := twoSpeakers(t, nil)
	pfx := netip.MustParsePrefix("10.99.0.0/24")
	if err := a.SetOriginated([]Route{{Prefix: pfx, NextHop: netip.IPv4Unspecified()}}); err != nil {
		t.Fatalf("a speaker that runs: %v", err)
	}
	a.Stop() // every call into the speaker fails from here on
	if err := a.SetOriginated([]Route{{Prefix: netip.MustParsePrefix("10.98.0.0/24"), NextHop: netip.IPv4Unspecified()}}); err == nil {
		t.Fatal("neither the origination nor the withdrawal could be made, and SetOriginated said nothing")
	}
}
