package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// unpersistableEngine is an engine whose config file cannot be written: its
// parent is a regular FILE, so creating the temp file beside it is ENOTDIR.
// Permission bits would not do -- these tests run as root, which ignores them.
func unpersistableEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	blocker := filepath.Join(dir, "notadir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse("t", `interfaces { a { driver afpacket; address 10.1.0.1/24; } }
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, filepath.Join(blocker, "teraplane.conf"), t.TempDir())
	t.Cleanup(e.Close)
	return e
}

// TestCommitThatCannotBeSavedIsStillACommit.
//
// A commit whose file write fails has already validated, applied, published
// and been recorded in the rollback ring. It is running. Returning an error
// for it made the API answer 400, which tells a client the change did not
// happen and invites a retry of a change that did -- and nothing at all was
// written to the degraded list, so an operator reading /v1/status saw a
// perfectly healthy router that would lose this configuration on restart.
func TestCommitThatCannotBeSavedIsStillACommit(t *testing.T) {
	e := unpersistableEngine(t)
	before := e.ActiveConfig().Generation

	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.5.0.0/24")] =
			config.Route{NextHop: netip.MustParseAddr("10.1.0.2")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	res, err := e.Commit(CommitOpts{Comment: "unsaveable"})
	if err != nil {
		t.Fatalf("a commit that applied was reported as failed: %v", err)
	}
	if !res.Committed {
		t.Error("res.Committed is false for a commit that published a generation")
	}
	if res.Generation != before+1 {
		t.Errorf("res.Generation = %d, want %d", res.Generation, before+1)
	}
	if got := e.ActiveConfig().Generation; got != res.Generation {
		t.Errorf("the result reports generation %d, the engine published %d",
			res.Generation, got)
	}
	if res.Persisted {
		t.Error("res.Persisted is true although the config file could not be written")
	}
	if res.PersistErr == nil {
		t.Error("res.PersistErr is nil, so a caller cannot say WHY it was not saved")
	}

	notes := e.Degraded()
	if len(notes) == 0 {
		t.Fatal("nothing was recorded as degraded: an operator reading status sees " +
			"a healthy router that will lose this configuration on restart")
	}
	last := notes[len(notes)-1].Detail
	if !strings.Contains(last, "restart") {
		t.Errorf("the degraded note does not say what the consequence is: %q", last)
	}
}

// TestOrdinaryCommitReportsItselfPersisted keeps the flag honest in the
// direction that matters more often.
func TestOrdinaryCommitReportsItselfPersisted(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "teraplane.conf")
	cfg, err := config.Parse("t", `interfaces { a { driver afpacket; address 10.1.0.1/24; } }
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, conf, t.TempDir())
	t.Cleanup(e.Close)

	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.6.0.0/24")] =
			config.Route{NextHop: netip.MustParseAddr("10.1.0.2")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	res, err := e.Commit(CommitOpts{Comment: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Persisted || res.PersistErr != nil {
		t.Errorf("a commit that wrote its file reports Persisted=%v err=%v",
			res.Persisted, res.PersistErr)
	}
	if _, err := os.Stat(conf); err != nil {
		t.Errorf("Persisted was true but there is no file: %v", err)
	}
	if len(e.Degraded()) != 0 {
		t.Errorf("a healthy commit recorded a degraded note: %v", e.Degraded())
	}
}

// TestNoOpCommitReportsTheCurrentGeneration: nothing to do is not a commit,
// but the caller still needs a generation it can guard its next write with.
func TestNoOpCommitReportsTheCurrentGeneration(t *testing.T) {
	e := isoEngine(t)
	res, err := e.Commit(CommitOpts{Comment: "nothing"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Committed {
		t.Error("a no-op reported itself as a commit")
	}
	if got := e.ActiveConfig().Generation; res.Generation != got {
		t.Errorf("a no-op reported generation %d, the current one is %d", res.Generation, got)
	}
}
