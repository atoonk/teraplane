package engine

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
)

// TestAutoRollbackFailureIsReported covers the branch that used to be
// `_, _ = e.commitLocked(...)`.
//
// Commit-confirmed exists so an operator who breaks their own reachability
// gets it back. If the rollback commit itself fails, the timer has ALREADY
// been disarmed, so PendingConfirm reports nothing pending and a status poll
// cannot distinguish this from a rollback that worked — while the box keeps
// running the config nobody confirmed. The failure it most needs to surface is
// restartRunner reporting the dataplane down.
//
// The stored pre-commit config is invalid here so the rollback commit fails at
// the validate gate. That is white-box (only this package can arm a confirm
// with a chosen config), but it is the only way to reach the branch: in a unit
// test the real trigger — a port restart failing to reopen hardware — cannot
// be produced.
func TestAutoRollbackFailureIsReported(t *testing.T) {
	e := isoEngine(t)
	events, cancel := e.Subscribe(0)
	defer cancel()

	bad := e.ActiveConfig().Config.Clone()
	bad.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.70.0.0/24")] =
		config.Route{NextHop: netip.MustParseAddr("192.0.2.99")} // resolves nowhere

	e.mu.Lock()
	e.armConfirmLocked(bad, e.active.Load().Generation, time.Hour) // long: we fire it by hand below
	deadline := e.confirm.deadline
	e.mu.Unlock()

	e.autoRollback(deadline)

	notes := e.Degraded()
	if len(notes) == 0 {
		t.Fatal("a failed auto-rollback recorded nothing: the box is running an " +
			"unconfirmed config and the operator has no way to find out")
	}
	last := notes[len(notes)-1].Detail
	if !strings.Contains(last, "auto-rollback") {
		t.Errorf("degraded note does not mention the auto-rollback: %q", last)
	}
	if !strings.Contains(last, "UNCONFIRMED") {
		t.Errorf("degraded note does not say the running config is unconfirmed: %q", last)
	}

	// And it must reach subscribers, not just the local ring.
	sawDegraded := false
	for draining := true; draining; {
		select {
		case ev := <-events:
			if ev.Type == api.EventDegraded {
				sawDegraded = true
			}
		case <-time.After(200 * time.Millisecond):
			draining = false
		}
	}
	if !sawDegraded {
		t.Error("no degraded event was published to subscribers")
	}
}

// TestAutoRollbackSuccessIsQuiet: the success path must not record degradation,
// or the signal is worthless.
func TestAutoRollbackSuccessIsQuiet(t *testing.T) {
	e := isoEngine(t)
	prev := e.ActiveConfig().Config.Clone()

	// Commit a change, arming a confirm that stores the pre-change config.
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.80.0.0/24")] =
			config.Route{NextHop: netip.MustParseAddr("10.1.0.2")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(CommitOpts{Comment: "breakme"}); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.armConfirmLocked(prev, e.active.Load().Generation, time.Hour)
	deadline := e.confirm.deadline
	e.mu.Unlock()

	e.autoRollback(deadline)

	if n := e.Degraded(); len(n) != 0 {
		t.Fatalf("a SUCCESSFUL auto-rollback recorded degradation: %+v", n)
	}
	if _, ok := e.ActiveConfig().Effective.Routing.Tables["main"].
		Routes[netip.MustParsePrefix("10.80.0.0/24")]; ok {
		t.Error("auto-rollback did not withdraw the unconfirmed route")
	}
	if _, armed := e.PendingConfirm(); armed {
		t.Error("confirm still armed after the rollback fired")
	}
}
