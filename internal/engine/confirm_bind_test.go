package engine

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

func addRoute(t *testing.T, e *Engine, pfx string) Result {
	t.Helper()
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix(pfx)] =
			config.Route{NextHop: netip.MustParseAddr("10.1.0.2")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	res, err := e.Commit(CommitOpts{Comment: pfx, ConfirmSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestConfirmingIsBoundToTheCommitItConfirms.
//
// Two operators arm confirmed commits. Any commit disarms the pending confirm
// and re-arms against itself, and Confirm() disarmed whatever was armed with
// no idea whose it was -- so A's delayed confirmation silently removed B's
// safety net. B then believes an auto-rollback is protecting a change that
// nothing is watching.
func TestConfirmingIsBoundToTheCommitItConfirms(t *testing.T) {
	e := isoEngine(t)

	a := addRoute(t, e, "10.10.0.0/24") // operator A arms a five-minute net
	b := addRoute(t, e, "10.11.0.0/24") // operator B arms one over the top

	if _, armed := e.PendingConfirm(); !armed {
		t.Fatal("B's commit did not arm a timer")
	}
	if a.Generation == b.Generation {
		t.Fatal("the two commits share a generation; the test proves nothing")
	}

	// A's confirmation arrives late, naming its own commit.
	ok, _, err := e.ConfirmIf(&Precondition{Generation: a.Generation})
	if err == nil {
		t.Errorf("A confirmed something while B's commit (generation %d) was the "+
			"one armed: B's auto-rollback has been cancelled by an operator who "+
			"was confirming a different change (ok=%v)", b.Generation, ok)
	}
	if _, armed := e.PendingConfirm(); !armed {
		t.Error("B's safety net is gone: nothing will roll B's change back now")
	}

	// B's own confirmation works.
	ok, gen, err := e.ConfirmIf(&Precondition{Generation: b.Generation})
	if err != nil || !ok {
		t.Errorf("B could not confirm its own commit: ok=%v err=%v", ok, err)
	}
	if gen != b.Generation {
		t.Errorf("ConfirmIf reported generation %d, it confirmed %d", gen, b.Generation)
	}
	if _, armed := e.PendingConfirm(); armed {
		t.Error("B's confirmation did not disarm the timer")
	}
}

// TestUnqualifiedConfirmStillWorks: naming the commit is optional, as
// If-Match is everywhere else in this API.
func TestUnqualifiedConfirmStillWorks(t *testing.T) {
	e := isoEngine(t)
	addRoute(t, e, "10.12.0.0/24")
	ok, _, err := e.ConfirmIf(nil)
	if err != nil || !ok {
		t.Errorf("an unqualified confirm failed: ok=%v err=%v", ok, err)
	}
	if _, armed := e.PendingConfirm(); armed {
		t.Error("the timer is still armed after an unqualified confirm")
	}
}

// TestConfirmWithNothingArmed keeps "there is no pending commit" distinct from
// "that is not the pending commit". The first is the caller's mistake about
// state; the second means somebody else committed.
func TestConfirmWithNothingArmed(t *testing.T) {
	e := isoEngine(t)
	ok, _, err := e.ConfirmIf(nil)
	if ok || err != nil {
		t.Errorf("confirm with no timer armed: ok=%v err=%v, want false/nil", ok, err)
	}
	ok, _, err = e.ConfirmIf(&Precondition{Generation: 99})
	if ok || err != nil {
		t.Errorf("named confirm with no timer armed: ok=%v err=%v, want false/nil "+
			"(nothing is pending, which is not a precondition failure)", ok, err)
	}
}

// TestPendingConfirmNamesItsGeneration: a client cannot bind to a commit it
// cannot identify.
func TestPendingConfirmNamesItsGeneration(t *testing.T) {
	e := isoEngine(t)
	res := addRoute(t, e, "10.13.0.0/24")
	_, gen, armed := e.PendingConfirmDetail()
	if !armed {
		t.Fatal("no timer armed")
	}
	if gen != res.Generation {
		t.Errorf("the armed timer reports generation %d, the commit that armed it "+
			"published %d", gen, res.Generation)
	}
}
