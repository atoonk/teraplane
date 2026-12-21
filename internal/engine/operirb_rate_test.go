package engine

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// irbUnrated stamps every member's loss at once for the rest of t: for the
// tests of which losses are stamped, which sync faster than the rate.
func irbUnrated(t *testing.T) {
	was := irbMemberLossEvery
	irbMemberLossEvery = 0
	t.Cleanup(func() { irbMemberLossEvery = was })
}

// A member that flaps inside its up hold, while another member keeps the
// unit eligible, takes the unit at most one stamp per irbMemberLossEvery
// (each stamp forgets every neighbor of the domain), and its last loss is
// always stamped: at the end of the window, never dropped. A loss that
// leaves the unit ineligible is stamped at once, inside the window too.
func TestDeriveIRBMemberLossRated(t *testing.T) {
	good := config.LogicalIf{Device: "eth1"}
	bad := config.LogicalIf{Device: "eth2"}
	unit := config.LogicalIf{Device: config.IRBDevice, VLAN: 10}
	d := irbDomain{bridge: "bd", members: []irbMember{{good, true}, {bad, true}}}
	att := irbAttachmentOf(unit, d, nil)
	var seq, stamp uint64
	var track irbTrack
	had := false
	now := time.Unix(1_700_000_000, 0)
	goodUp, badRev := true, uint64(1)
	derive := func() irbState {
		view := func(l config.LogicalIf) runner.OperLink {
			if l == good {
				return runner.OperLink{Eligible: goodUp, LossRev: 1}
			}
			return runner.OperLink{Eligible: false, LossRev: badRev}
		}
		s := deriveIRB(irbDerive{d: d, attach: att, prev: track, had: had, stamp: stamp, now: now}, view, &seq)
		track, had = s.track, true
		return s
	}
	derive() // first seen
	stamp = seq
	const losses = 1000
	period := 10 * time.Second
	stamps := 0
	var due time.Time
	for i := 0; i < losses; i++ {
		now = now.Add(period / losses)
		badRev++ // a loss of eth2, read inside its up hold: never eligible
		s := derive()
		if !s.Eligible {
			t.Fatal("the unit should stay eligible")
		}
		if s.lossRev != stamp {
			stamps++
		} else if s.due.IsZero() {
			t.Fatalf("loss %d was neither stamped nor waits for a stamp", i)
		}
		stamp, due = s.lossRev, s.due
	}
	// The first loss at once, then one per window: 10 s of losses.
	if max := int(period/irbMemberLossEvery) + 1; stamps > max || stamps < max-1 {
		t.Fatalf("%d losses over %v: %d stamps, want about %d", losses, period, stamps, max)
	}
	// One more, just after: it waits.
	now = now.Add(time.Millisecond)
	badRev++
	if s := derive(); s.lossRev != stamp || s.due.IsZero() {
		t.Fatalf("a loss just after a stamp: stamp %d -> %d, due %v, want it to wait", stamp, s.lossRev, s.due)
	} else {
		due = s.due
	}
	// The sync at the window's end, with no loss since, stamps the last one.
	now = due
	if s := derive(); s.lossRev == stamp || !s.due.IsZero() || s.track.memberOwed {
		t.Fatalf("at the window's end: stamp %d -> %d, due %v: the last loss was dropped", stamp, s.lossRev, s.due)
	} else {
		stamp = s.lossRev
	}
	now = now.Add(irbMemberLossEvery / 2)
	if s := derive(); s.lossRev != stamp {
		t.Fatal("a sync with nothing lost stamped")
	}
	// Inside a window, a loss that leaves the unit ineligible is at once.
	badRev++
	s := derive()
	if s.lossRev != stamp || s.due.IsZero() {
		t.Fatalf("a loss inside the window: stamp %d -> %d, due %v, want it to wait", stamp, s.lossRev, s.due)
	}
	goodUp = false
	if s = derive(); s.lossRev == stamp || s.Eligible || s.track.memberOwed {
		t.Fatalf("the unit went ineligible inside the window: stamp %d -> %d, owed %v", stamp, s.lossRev, s.track.memberOwed)
	}
}

// The engine syncs again when a waiting stamp is due, with nothing else to
// ring for it, and feeds the stamp to the workers.
func TestOperIRBMemberLossDue(t *testing.T) {
	was := irbMemberLossEvery
	irbMemberLossEvery = 150 * time.Millisecond
	t.Cleanup(func() { irbMemberLossEvery = was })
	g := irbPairRigOf(t, func(bound bool) string {
		return replaceOnce(t, irbPairOf(bound), "    b { driver afpacket; bridge-domain bd1; }\n",
			"    b { driver afpacket; bridge-domain bd1; }\n    c { driver afpacket; bridge-domain bd1; }\n")
	})
	g.r.SetBridge("c", 0, "bd1")
	held := func(rev uint64) func() func(config.LogicalIf) runner.OperLink {
		return func() func(config.LogicalIf) runner.OperLink {
			return func(l config.LogicalIf) runner.OperLink {
				if l.Device == "c" {
					return runner.OperLink{LossRev: rev}
				}
				return runner.OperLink{Eligible: true}
			}
		}
	}
	fed := func() uint64 {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		l := g.e.operFed[irbUnit(0)]
		if !l.Eligible {
			t.Fatal("irb.0 is not eligible with b up")
		}
		return l.LossRev
	}
	g.primeSet(held(0))
	first := fed()
	time.Sleep(irbMemberLossEvery) // no member's loss in a while
	g.primeSet(held(1))
	second := fed()
	if second == first {
		t.Fatal("the first loss in a while was not stamped at once")
	}
	g.primeSet(held(2))
	if fed() != second {
		t.Fatal("a second loss inside the window was stamped at once")
	}
	deadline := time.Now().Add(2 * time.Second)
	for fed() == second {
		if time.Now().After(deadline) {
			t.Fatal("the waiting loss was never stamped")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
