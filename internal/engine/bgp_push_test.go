package engine

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// TestStoppedSpeakerCannotResurrectItsRoutes: a best-path push that was already
// in flight when its speaker was stopped must not write the stopped speaker's
// routes back into the RIB.
//
// The push runs on the speaker's own goroutine and blocks on e.mu for the
// duration of a commit -- by design, so it cannot deadlock. But a commit that
// takes BGP away from a table stops the speaker and clears that table's learned
// routes while holding e.mu, so the blocked push resumes AFTER the clear and
// re-installs everything it read from a speaker that no longer exists. Nothing
// ever pushes that table again (there is no speaker left to push), so the routes
// stay in the RIB and the FIB for the life of the process.
func TestStoppedSpeakerCannotResurrectItsRoutes(t *testing.T) {
	e := pushTestEngine(t)

	pfx := netip.MustParsePrefix("10.99.0.0/24")
	learned := []bgp.Route{{Prefix: pfx, NextHop: netip.MustParseAddr("10.0.0.2")}}
	e.mu.Lock()
	push := e.bgpOnBest("main", e.bgpEpoch["main"])
	e.mu.Unlock()
	push(learned) // the speaker is alive: this one belongs in the RIB
	if _, ok := e.rib.Lookup("main", netip.MustParseAddr("10.99.0.5")); !ok {
		t.Fatal("the learned route never reached the RIB; the fixture is wrong")
	}

	// The race. The push is in flight (blocked on e.mu) when the commit stops the
	// speaker and clears its table.
	var wg sync.WaitGroup
	wg.Add(1)
	e.mu.Lock()
	go func() {
		defer wg.Done()
		push(learned)
	}()
	time.Sleep(100 * time.Millisecond) // let it reach the lock
	e.bgpStopSpeakerLocked("main")     // what a commit does when BGP leaves a table
	e.clearBGPTableLocked("main")
	e.mu.Unlock()
	wg.Wait()

	if m, ok := e.rib.Lookup("main", netip.MustParseAddr("10.99.0.5")); ok {
		t.Fatalf("a stopped speaker's route came back into the RIB after its table "+
			"was cleared: %s via %v -- nothing will ever withdraw it", pfx, m.Best.NextHop)
	}
}

// TestRestartedSpeakerStillPushes is the other half of the epoch guard, and the
// one that fails catastrophically if the guard is wrong in the safe-looking
// direction: after a restart, the NEW speaker's pushes must land. A guard that
// retires generations too eagerly gives a router whose sessions come up, whose
// peers send routes, and whose RIB stays empty for good.
func TestRestartedSpeakerStillPushes(t *testing.T) {
	e := pushTestEngine(t)
	pfx := netip.MustParsePrefix("10.99.0.0/24")
	learned := []bgp.Route{{Prefix: pfx, NextHop: netip.MustParseAddr("10.0.0.2")}}

	e.mu.Lock()
	old := e.bgpOnBest("main", e.bgpEpoch["main"])
	e.mu.Unlock()
	old(learned)

	// A restart: stop, clear, start again -- exactly what a local-as change does.
	e.mu.Lock()
	e.bgpStopSpeakerLocked("main")
	e.clearBGPTableLocked("main")
	fresh := e.bgpOnBest("main", e.bgpEpoch["main"])
	e.mu.Unlock()

	fresh(learned)
	if _, ok := e.rib.Lookup("main", netip.MustParseAddr("10.99.0.5")); !ok {
		t.Fatal("the restarted speaker's routes never reached the RIB: the epoch " +
			"guard is retiring the live speaker, not the dead one")
	}
	// And the retired speaker still cannot write.
	old([]bgp.Route{{Prefix: netip.MustParsePrefix("10.98.0.0/24"),
		NextHop: netip.MustParseAddr("10.0.0.2")}})
	if _, ok := e.rib.Lookup("main", netip.MustParseAddr("10.98.0.5")); ok {
		t.Fatal("a retired speaker wrote a route after a newer one replaced it")
	}
}

// TestBGPPushSplitsEBGPFromIBGP: the two peer types land in separate RIB sources
// so they carry different administrative distances (20 vs 200). Sharing one
// source would make an iBGP path compete with an eBGP one on equal terms, and
// the RIB would pick between them by tiebreak rather than by preference.
func TestBGPPushSplitsEBGPFromIBGP(t *testing.T) {
	e := pushTestEngine(t)
	ext := netip.MustParsePrefix("10.99.0.0/24")
	int_ := netip.MustParsePrefix("10.98.0.0/24")
	e.mu.Lock()
	push := e.bgpOnBest("main", e.bgpEpoch["main"])
	e.mu.Unlock()
	push([]bgp.Route{
		{Prefix: ext, NextHop: netip.MustParseAddr("10.0.0.2")},
		{Prefix: int_, NextHop: netip.MustParseAddr("10.0.0.3"), IsIBGP: true},
	})

	for _, tc := range []struct {
		what     string
		probe    netip.Addr
		source   string
		distance uint8
	}{
		{"eBGP", netip.MustParseAddr("10.99.0.5"), ebgpSource, bgpDistance},
		{"iBGP", netip.MustParseAddr("10.98.0.5"), ibgpSource, ibgpDistance},
	} {
		m, ok := e.rib.Lookup("main", tc.probe)
		if !ok {
			t.Fatalf("%s route missing from the RIB", tc.what)
		}
		if m.Best.Source != tc.source || m.Best.Distance != tc.distance {
			t.Errorf("%s route: source %q distance %d, want %q / %d",
				tc.what, m.Best.Source, m.Best.Distance, tc.source, tc.distance)
		}
	}
}

// TestOneUnusableRouteRejectsTheWholeBatch pins the property that made the
// import bug lethal rather than cosmetic, and that the speaker-side filtering
// exists to respect: a table's batch is all-or-nothing, so a single route the
// RIB refuses costs every other route in the same push. Nothing here is a
// defect -- it is the contract collectDest has to meet.
func TestOneUnusableRouteRejectsTheWholeBatch(t *testing.T) {
	e := pushTestEngine(t)
	good := netip.MustParsePrefix("10.99.0.0/24")
	err := e.EphemeralApplyTable(ebgpSource, "main", []EphemeralRoute{
		{Prefix: good, NextHop: netip.MustParseAddr("10.0.0.2")},
		{Prefix: netip.MustParsePrefix("10.98.0.0/24"), NextHop: netip.IPv4Unspecified()},
	})
	if err == nil {
		t.Fatal("a batch carrying an unspecified next-hop was accepted")
	}
	if _, ok := e.rib.Lookup("main", netip.MustParseAddr("10.99.0.5")); ok {
		t.Fatal("the batch was applied partially; it is documented as all-or-nothing")
	}
}

// pushTestEngine is an engine with the two BGP RIB sources registered and no
// speakers: enough to drive the push callback directly.
func pushTestEngine(t *testing.T) *Engine {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	for _, s := range []struct {
		name string
		dist uint8
	}{{ebgpSource, bgpDistance}, {ibgpSource, ibgpDistance}} {
		if err := e.RegisterEphemeral(s.name, s.dist, 0); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// TestBGPProblemsReachTheCommitResult: a BGP speaker that did not come up the
// way the config asked must be reported on the commit that caused it.
//
// The reconcile is non-fatal by design -- the rest of the configuration is
// applied and working -- but "non-fatal" used to mean "logged and otherwise
// invisible": the commit returned success and the operator learned about it by
// noticing missing routes. Filtering is the case that makes this unacceptable,
// since a filter that did not install is either denying everything or, worse,
// nothing.
func TestBGPProblemsReachTheCommitResult(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.0.0.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	// --no-host-stack: BGP sessions ride the host stack, so with it suppressed
	// no speaker can start. That is the class of failure that used to be a log
	// line only -- the config commits, the router reports success, and BGP is
	// simply not running.
	e.mu.Lock()
	e.hostStackAllowed = false
	e.mu.Unlock()

	// BGP configured with no host stack: the speaker cannot start.
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.BGP = &config.BGPConfig{
			LocalAS:  65001,
			RouterID: netip.MustParseAddr("10.0.0.1"),
			Filters: map[string]*config.BGPFilter{"f": {Rules: []config.BGPFilterRule{
				{Action: "permit", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Match: "orlonger"}}}},
			Neighbors: map[netip.Addr]*config.BGPNeighbor{
				netip.MustParseAddr("10.0.0.2"): {PeerAS: 65002,
					Import: []string{"f"}, Export: []string{"f"}},
			},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	res, err := e.Commit(CommitOpts{Comment: "bgp with no host stack"})
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if !res.Committed {
		t.Fatal("the commit did not go through; the config itself is valid")
	}
	var found string
	for _, w := range res.Warnings {
		if strings.Contains(w, "bgp") {
			found = w
		}
	}
	if found == "" {
		t.Fatalf("the commit reported success with no mention of BGP not starting: %v",
			res.Warnings)
	}
	t.Logf("commit carried: %s", found)
}
