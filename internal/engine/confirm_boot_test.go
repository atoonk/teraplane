package engine

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A confirmed commit over a configuration with a boot warning is taken, and
// at its timeout the router is back on that configuration.
func TestConfirmedCommitOverABootWarningIsTakenAndRolledBack(t *testing.T) {
	boot := restoreIRBText("mtu 32;")
	cfg, err := config.Parse("boot", boot)
	if err != nil {
		t.Fatal(err)
	}
	if warnings, err := config.ValidateBoot(cfg.Effective()); err != nil || len(warnings) == 0 {
		t.Fatalf("expected boot warning, got %v, %v", warnings, err)
	}
	g := restoreIRBBoot(t, boot)
	e := g.e
	before := e.active.Load()
	if got := g.irbMTU(); got != 32 {
		t.Fatalf("booted with gateway mtu %d", got)
	}
	fixed, err := config.Parse("fixed", strings.Replace(boot, "mtu 32;", "mtu 1500;", 1))
	if err != nil {
		t.Fatal(err)
	}
	e.candidate = fixed
	if _, err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	// The rollback target has a boot warning and is restorable: the timer
	// puts it back as the boot started it, so the commit is taken.
	if _, err := e.Commit(CommitOpts{ConfirmSeconds: 300}); err != nil {
		t.Fatalf("confirmed commit over a restorable config refused: %v", err)
	}
	if e.active.Load() == before || g.irbMTU() != 1500 {
		t.Fatal("confirmed commit did not change active config")
	}
	deadline, armed := e.PendingConfirm()
	if !armed {
		t.Fatal("confirmed commit armed no timer")
	}
	e.autoRollback(deadline)
	if got := g.irbMTU(); got != 32 {
		t.Fatalf("after the timeout the gateway mtu is %d, want the booted 32", got)
	}
	g.asBooted(before.Generation + 2)
}
