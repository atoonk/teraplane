package engine

import (
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// The check of the candidate makes every refusal a commit makes before it applies
// anything. One was the commit's alone: a commit is waiting to be confirmed, its
// rollback takes `system dpdk` out again, and the candidate has the first dpdk port.
// The check said that the candidate was in order, and the commit was refused.
func TestCheckRefusesWhatACommitRefusesBeforeItApplies(t *testing.T) {
	cfg, err := config.Parse("t", dpdkSys+dpdkKern)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	was := dpdkEALStarted
	dpdkEALStarted = func() bool { return false }
	t.Cleanup(func() { dpdkEALStarted = was })

	e.mu.Lock()
	e.armConfirmLocked(dpdkParse(t, dpdkKern), e.active.Load().Generation, time.Hour)
	e.mu.Unlock()
	if err := e.SetCandidate(dpdkSys + dpdkPort); err != nil {
		t.Fatal(err)
	}
	gen := e.active.Load().Generation
	// The diff is not the check: it shows what the candidate is while that commit
	// waits, as it did. (`show diff`, and `config load`, which ends with one.)
	if changes, err := e.Validate(); err != nil || len(changes) != 2 {
		t.Errorf("the diff under the waiting commit: %d changes, %v; want its 2 changes", len(changes), err)
	}
	_, checkErr := e.CheckCandidate()
	_, commitErr := e.Commit(CommitOpts{Comment: "t"})
	if commitErr == nil || !strings.Contains(commitErr.Error(), "a commit is waiting to be confirmed") {
		t.Fatalf("the premise is gone: the commit was not refused for the waiting rollback: %v", commitErr)
	}
	if e.active.Load().Generation != gen {
		t.Fatalf("the refused commit moved the generation")
	}
	if checkErr == nil || checkErr.Error() != commitErr.Error() {
		t.Errorf("the check says %v, the commit %v: want the same refusal", checkErr, commitErr)
	}
}

// What a commit would do besides the changes that are planned, for the check to say:
// whether it would make a new generation at all, and which commit it would confirm.
func TestCheckSaysWhatACommitWouldDoBesidesThePlan(t *testing.T) {
	cfg, err := config.Parse("t", dpdkKern)
	if err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)

	// The candidate is what runs: a commit makes no generation.
	if c, err := e.CheckCandidate(); err != nil || c.Publishes || c.ConfirmPending != 0 {
		t.Errorf("a candidate that is what runs, nothing waiting: %+v, %v", c, err)
	}
	// A commit waits to be confirmed: the check names it, in the same answer.
	e.mu.Lock()
	e.armConfirmLocked(dpdkParse(t, dpdkKern), e.active.Load().Generation, time.Hour)
	e.mu.Unlock()
	if c, err := e.CheckCandidate(); err != nil || c.ConfirmPending != e.active.Load().Generation {
		t.Errorf("a commit waits: the check names generation %d, %v", c.ConfirmPending, err)
	}
	// An inactive interface more: no change is planned, and a commit is a commit.
	if err := e.SetCandidate(dpdkInactive); err != nil {
		t.Fatal(err)
	}
	c, err := e.CheckCandidate()
	if err != nil || len(c.Changes) != 0 {
		t.Fatalf("an inactive interface more: %d changes, %v; want none planned", len(c.Changes), err)
	}
	if !c.Publishes {
		t.Error("an inactive interface more: a commit is not said to make a new generation")
	}
	gen := e.active.Load().Generation
	if _, err := e.Commit(CommitOpts{Comment: "t"}); err != nil || e.active.Load().Generation == gen {
		t.Fatalf("the premise is gone: that commit made no new generation: %v", err)
	}
	if c, err := e.CheckCandidate(); err != nil || c.Publishes {
		t.Error("after the commit the candidate is what runs again")
	}
}
