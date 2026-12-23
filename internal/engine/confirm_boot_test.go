package engine

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

func TestConfirmedCommitRequiresRestorableConfig(t *testing.T) {
	const boot = `interfaces { p0 { driver afpacket; bridge-domain lan; } irb { mtu 32; unit 0 { address 10.0.0.1/24; } } }
bridge-domains { lan { l3-interface irb.0; } }
routing { table main { } }`
	cfg, err := config.Parse("boot", boot)
	if err != nil {
		t.Fatal(err)
	}
	if warnings, err := config.ValidateBoot(cfg.Effective()); err != nil || len(warnings) == 0 {
		t.Fatalf("expected boot warning, got %v, %v", warnings, err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	before := e.active.Load()
	// The test runner has no packet buffers. Isolate config validation from its MTU ceiling.
	run := e.run.Swap(nil)
	defer e.run.Store(run)
	fixed, err := config.Parse("fixed", strings.Replace(boot, "mtu 32;", "mtu 1500;", 1))
	if err != nil {
		t.Fatal(err)
	}
	e.candidate = fixed
	if _, err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(CommitOpts{ConfirmSeconds: 300}); err == nil || !strings.Contains(err.Error(), "rollback target") {
		t.Fatalf("expected rollback target error, got %v", err)
	}
	if e.active.Load() != before {
		t.Fatal("refused commit changed active config")
	}
	if _, armed := e.PendingConfirm(); armed {
		t.Fatal("refused commit armed a timer")
	}
}
