package engine

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

func isoEngine(t *testing.T) *Engine {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	return e
}

// stagePending puts an operator's half-finished work in the shared candidate.
func stagePending(t *testing.T, e *Engine, pfx netip.Prefix) {
	t.Helper()
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[pfx] = config.Route{
			NextHop: netip.MustParseAddr("10.1.0.2")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// TestImperativeCommitLeavesStagedWorkAlone: POST /v1/routes is a "transaction
// of one" (docs/DESIGN-MGMT.md 5) and must not commit an operator's staged
// candidate as a side effect.
//
// It used to: the handler edited the SHARED candidate and committed it, so a
// routing daemon adding a route would push whatever an operator had staged into
// the active config, under the comment "api: route add".
func TestImperativeCommitLeavesStagedWorkAlone(t *testing.T) {
	e := isoEngine(t)
	staged := netip.MustParsePrefix("10.50.0.0/24") // the operator's work
	added := netip.MustParsePrefix("10.60.0.0/24")  // what the daemon adds
	stagePending(t, e, staged)

	set := func(c *config.Config) {
		c.Routing.Tables["main"].Routes[added] = config.Route{
			NextHop: netip.MustParseAddr("10.1.0.3")}
	}
	if _, err := e.CommitIsolated(func(c *config.Config) error {
		set(c)
		return nil
	}, set, CommitOpts{Comment: "api: route add"}); err != nil {
		t.Fatalf("CommitIsolated: %v", err)
	}

	active := e.ActiveConfig().Effective.Routing.Tables["main"].Routes
	if _, ok := active[added]; !ok {
		t.Error("the imperative route was not committed")
	}
	if _, ok := active[staged]; ok {
		t.Error("the operator's STAGED route was committed as a side effect: " +
			"an imperative endpoint published work nobody asked it to publish")
	}

	cand := e.CandidateConfig().Effective().Routing.Tables["main"].Routes
	if _, ok := cand[staged]; !ok {
		t.Error("the operator's staged work was lost from the candidate")
	}
	// The staged candidate must also carry the committed route, or the
	// operator's eventual commit would withdraw what the daemon just installed.
	if _, ok := cand[added]; !ok {
		t.Error("the candidate does not carry the imperative route: committing " +
			"the staged work later would withdraw it")
	}
}

// TestFailedImperativeCommitKeepsStagedWork: the old handlers called
// engine.Discard() when the commit failed, resetting the candidate to active
// and destroying an operator's staged edits over an unrelated failure.
func TestFailedImperativeCommitKeepsStagedWork(t *testing.T) {
	e := isoEngine(t)
	staged := netip.MustParsePrefix("10.50.0.0/24")
	stagePending(t, e, staged)
	genBefore := e.ActiveConfig().Generation

	// A next-hop on no configured subnet: rejected in validate, so the commit
	// fails after the isolated candidate is in place.
	_, err := e.CommitIsolated(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.70.0.0/24")] =
			config.Route{NextHop: netip.MustParseAddr("192.0.2.99")}
		return nil
	}, nil, CommitOpts{Comment: "api: route add"})
	if err == nil {
		t.Fatal("expected an unresolvable next-hop to fail validation")
	}

	if g := e.ActiveConfig().Generation; g != genBefore {
		t.Errorf("generation moved on a failed commit: %d -> %d", genBefore, g)
	}
	cand := e.CandidateConfig().Effective().Routing.Tables["main"].Routes
	if _, ok := cand[staged]; !ok {
		t.Fatal("a FAILED imperative commit destroyed the operator's staged work")
	}
	if _, ok := cand[netip.MustParsePrefix("10.70.0.0/24")]; ok {
		t.Error("the failed route leaked into the shared candidate")
	}
}

// TestImperativeCommitOnCleanCandidate: with nothing staged, the candidate must
// simply track the new active (ordinary Junos behaviour) rather than keeping a
// stale copy.
func TestImperativeCommitOnCleanCandidate(t *testing.T) {
	e := isoEngine(t)
	added := netip.MustParsePrefix("10.60.0.0/24")
	if _, err := e.CommitIsolated(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[added] = config.Route{
			NextHop: netip.MustParseAddr("10.1.0.3")}
		return nil
	}, nil, CommitOpts{Comment: "api: route add"}); err != nil {
		t.Fatalf("CommitIsolated: %v", err)
	}
	candText := config.Print(e.CandidateConfig())
	if !strings.Contains(candText, "10.60.0.0/24") {
		t.Error("candidate did not track the new active config")
	}
	if _, err := e.Commit(CommitOpts{Comment: "no-op"}); err != nil {
		t.Fatalf("a follow-up commit of the untouched candidate failed: %v", err)
	}
	if _, ok := e.ActiveConfig().Effective.Routing.Tables["main"].Routes[added]; !ok {
		t.Error("committing the untouched candidate withdrew the imperative route")
	}
}

// TestCommitIsolatedRunsTheEditExactlyOnce is the regression for the bug this
// function's first version reintroduced.
//
// It replayed the caller's closure onto the operator's staged candidate. That
// put the closure somewhere it was never written to run: routeDelete's set a
// `found` flag, so a second call reported success for a route that was never in
// the active config and deleted it from the operator's staged work; a batch
// with replace:true wiped their staged routes outright. Exactly the destroyed
// work this function exists to prevent.
func TestCommitIsolatedRunsTheEditExactlyOnce(t *testing.T) {
	e := isoEngine(t)
	stagePending(t, e, netip.MustParsePrefix("10.50.0.0/24")) // dirty candidate

	calls := 0
	added := netip.MustParsePrefix("10.60.0.0/24")
	if _, err := e.CommitIsolated(func(c *config.Config) error {
		calls++
		c.Routing.Tables["main"].Routes[added] = config.Route{
			NextHop: netip.MustParseAddr("10.1.0.3")}
		return nil
	}, func(c *config.Config) {
		c.Routing.Tables["main"].Routes[added] = config.Route{
			NextHop: netip.MustParseAddr("10.1.0.3")}
	}, CommitOpts{Comment: "api: route add"}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("the edit ran %d times; it must run exactly once, against the "+
			"isolated copy only", calls)
	}
}

// TestCommitIsolatedReportsWhoRejected: the HTTP layer has to tell "your
// request was bad" from "the commit failed" without matching message text.
func TestCommitIsolatedReportsWhoRejected(t *testing.T) {
	e := isoEngine(t)
	sentinel := errors.New("no such table")

	_, err := e.CommitIsolated(func(*config.Config) error { return sentinel },
		nil, CommitOpts{Comment: "x"})
	if !errors.Is(err, ErrEditRejected) {
		t.Errorf("edit failure not tagged ErrEditRejected: %v", err)
	}
	if !errors.Is(err, sentinel) {
		t.Errorf("caller's own error was not preserved for errors.Is: %v", err)
	}

	// A commit-side failure (unresolvable next-hop) must NOT look like one.
	_, err = e.CommitIsolated(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.70.0.0/24")] =
			config.Route{NextHop: netip.MustParseAddr("192.0.2.99")}
		return nil
	}, nil, CommitOpts{Comment: "x"})
	if err == nil {
		t.Fatal("expected the commit to fail validation")
	}
	if errors.Is(err, ErrEditRejected) {
		t.Error("a commit failure was mislabelled as an edit rejection")
	}
}

// TestNoOpCommitDoesNotChurnTheRing: imperative endpoints commit on every call.
// Without a short circuit, a routing daemon withdrawing routes it never had
// bumps the generation and evicts real commits from the rollback ring within
// seconds -- and moves the generation an If-Match holder is waiting on.
func TestNoOpCommitDoesNotChurnTheRing(t *testing.T) {
	e := isoEngine(t)
	gen := e.ActiveConfig().Generation

	for i := 0; i < 3; i++ {
		if _, err := e.Commit(CommitOpts{Comment: "no-op"}); err != nil {
			t.Fatalf("no-op commit %d: %v", i, err)
		}
	}
	if got := e.ActiveConfig().Generation; got != gen {
		t.Errorf("generation moved %d -> %d across three no-op commits", gen, got)
	}

	// A real change still commits.
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.80.0.0/24")] =
			config.Route{NextHop: netip.MustParseAddr("10.1.0.2")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(CommitOpts{Comment: "real"}); err != nil {
		t.Fatal(err)
	}
	if got := e.ActiveConfig().Generation; got != gen+1 {
		t.Errorf("a real change did not bump the generation: %d -> %d", gen, got)
	}
}
