package runner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"golang.org/x/sys/unix"
)

// A port that was lost and reads up again is in its up hold, and that hold
// has a stamp of its own (OperLink.PrimeRev), published with a ring of the
// prime hook as it begins (the oper hook is for the decision alone): the
// engine asks for the port's next hops then. The stamp goes when the hold
// ends, in routing or in another loss, with no ring of the prime hook; a hold
// that begins again has a new one. A loss that ends the hold takes a loss
// stamp and rings the oper hook, as any loss does: what the workers learned
// in the hold is forgotten. A link never lost has none, and a VLAN unit has
// its port's.
func TestOperPrimeStampsTheUpHold(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	r := linkRunner()
	rings := 0
	r.SetPrimeHook(func() { rings++ })
	operRings := 0
	r.SetOperHook(func() { operRings++ })
	r.linkMu.Lock()
	r.operAttachLocked(t0)
	r.linkMu.Unlock()
	at := t0
	read := func(up bool, after time.Duration) (OperLink, int) {
		t.Helper()
		at = at.Add(after)
		before := rings
		r.linkSeen(7, rawLink("eth0", up), at)
		r.operRing()
		v := r.OperLinks()
		if u := v(operUnit); u != v(operEth0) {
			t.Fatalf("the unit %+v, its port %+v", u, v(operEth0))
		}
		return v(operEth0), rings - before
	}
	if l, _ := read(true, time.Second); !l.Eligible || l.PrimeRev != 0 {
		t.Fatalf("up and never lost: %+v, want no stamp", l)
	}
	if l, _ := read(true, 2*time.Second); l.PrimeRev != 0 {
		t.Fatalf("still up: %+v, want no stamp", l)
	}
	if l, _ := read(false, time.Second); l.Eligible || l.PrimeRev != 0 {
		t.Fatalf("lost: %+v, want no stamp: the link is down", l)
	}
	hold, rung := read(true, time.Second)
	if hold.Eligible || hold.PrimeRev == 0 || rung != 1 {
		t.Fatalf("up again: %+v, %d rings; want a stamp, rung once", hold, rung)
	}
	if l, rung := read(true, 100*time.Millisecond); l.PrimeRev != hold.PrimeRev || rung != 0 {
		t.Fatalf("still in the hold: %+v, %d rings; want the same stamp %d, no ring", l, rung, hold.PrimeRev)
	}
	lostIn, rung := read(false, 100*time.Millisecond)
	if lostIn.PrimeRev != 0 || rung != 0 {
		t.Fatalf("lost in the hold: %+v, %d rings; want the stamp gone, no ring", lostIn, rung)
	}
	// The workers learned there during the hold: a loss in it is a loss.
	if lostIn.Eligible || lostIn.LossRev <= hold.LossRev {
		t.Fatalf("lost in the hold: %+v, want a loss stamp greater than the hold's %d", lostIn, hold.LossRev)
	}
	again, rung := read(true, 100*time.Millisecond)
	if again.PrimeRev <= hold.PrimeRev || rung != 1 {
		t.Fatalf("up again: %+v, %d rings; want a stamp greater than %d, rung once", again, rung, hold.PrimeRev)
	}
	back, _ := read(true, defaultOperHold.up)
	if !back.Eligible || back.PrimeRev != 0 {
		t.Fatalf("after the hold: %+v, want eligible and no stamp", back)
	}
	if back.LossRev != lostIn.LossRev {
		t.Fatalf("after the hold: %+v, want the stamp of the loss in the hold (%d)", back, lostIn.LossRev)
	}
	if operRings != 3 {
		t.Fatalf("%d rings of the oper hook, want 3: the loss, the loss in the hold and the return to routing, no hold", operRings)
	}
	if s := operStatus(t, r); s.Reason == OperReasonHoldUp {
		t.Fatalf("status %+v still in the hold", s)
	}
}

// The questions leave once every worker has its entry: an answer may land on
// any of them, and an IPv6 advertisement that finds no entry creates none.
// Worker 1 is held busy while the next hops are primed: worker 0 makes its
// entry and asks nothing until worker 1 has made its own.
func TestPrimeAsksOnceEveryWorkerHasTheEntry(t *testing.T) {
	r := greTestRunner(t)
	lif := config.LogicalIf{Device: "eth1"}
	r.IfIDs[lif] = 1
	gw := netip.MustParseAddr("10.0.0.9")
	on := func(w int, fn func(dp *dataplane.Dataplane)) {
		done := make(chan struct{})
		r.Workers[w].post(func(dp *dataplane.Dataplane) { defer close(done); fn(dp) })
		<-done
	}
	gate := make(chan struct{})
	r.Workers[1].post(func(*dataplane.Dataplane) { <-gate })
	pending := make(chan int, 1)
	go func() { pending <- r.PrimeNeighbors(lif, []netip.Addr{gw}, true, nil) }()
	eventually(t, "worker 0's entry", func() (ok bool) {
		on(0, func(dp *dataplane.Dataplane) { _, ok = dp.LookupNeighbor(1, 0x0a000009) })
		return ok
	})
	var probes uint64
	on(0, func(dp *dataplane.Dataplane) { probes = dp.Prime.Probes })
	close(gate)
	if probes != 0 {
		t.Fatalf("worker 0 asked %d times while worker 1 had no entry", probes)
	}
	if n := <-pending; n != 1 {
		t.Fatalf("pending %d, want 1", n)
	}
	on(0, func(dp *dataplane.Dataplane) { probes = dp.Prime.Probes })
	var has bool
	on(1, func(dp *dataplane.Dataplane) { _, has = dp.LookupNeighbor(1, 0x0a000009) })
	if probes != 1 || !has {
		t.Fatalf("after: worker 0 asked %d times, worker 1 has the entry %v; want once, and it has", probes, has)
	}
}

// Carrier lost, back (an up hold, in which the workers ask for the port's
// next hops and learn them), and lost again before the hold is over: the
// second loss takes a new loss stamp and rings the oper hook, though routing
// never used the port in between, so that what was learned in the hold is
// forgotten. The next hold has a stamp of its own. (Review 9d54a5f8,
// TestJobHold.)
func TestOperLossInTheUpHold(t *testing.T) {
	at := time.Unix(1_700_000_000, 0)
	r := linkRunner()
	rings := 0
	r.SetOperHook(func() { rings++ })
	r.linkMu.Lock()
	r.operAttachLocked(at)
	r.linkMu.Unlock()
	var seen []OperLink
	var rung []int
	for _, up := range []bool{true, false, true, false, true} {
		at = at.Add(100 * time.Millisecond)
		before := rings
		r.linkSeen(7, rawLink("eth0", up), at)
		r.operRing()
		seen = append(seen, r.OperLinks()(operEth0))
		rung = append(rung, rings-before)
	}
	first, hold, second, again := seen[1], seen[2], seen[3], seen[4]
	if first.LossRev == 0 || hold.PrimeRev == 0 || hold.LossRev != first.LossRev {
		t.Fatalf("lost and back: %+v then %+v, want a loss stamp and a hold", first, hold)
	}
	if second.Eligible || second.LossRev <= hold.LossRev || rung[3] != 1 {
		t.Fatalf("lost in the hold: %+v, %d rings; want a loss stamp greater than %d, rung once", second, rung[3], hold.LossRev)
	}
	if again.LossRev != second.LossRev || again.PrimeRev <= hold.PrimeRev {
		t.Fatalf("back again: %+v, want the second loss's stamp %d and a new hold (past %d)", again, second.LossRev, hold.PrimeRev)
	}
}

// An up hold that ends in no answer (a read that failed, or evidence that
// went stale) is not a loss: nothing says the link went. But the workers may
// have learned their next hops in it, and the next loss that is confirmed,
// whatever came in between, takes a loss stamp, so that what they learned
// is forgotten before the link is used again. (Review lf-b304,
// TestClosingLost.)
func TestOperUncertainHoldKeepsTheLossOwed(t *testing.T) {
	for _, mode := range []string{"control", "error", "gap"} {
		t.Run(mode, func(t *testing.T) {
			at := time.Unix(1_700_000_000, 0)
			r := linkRunner()
			r.linkMu.Lock()
			r.operAttachLocked(at)
			r.linkMu.Unlock()
			read := func(up bool) OperLink {
				at = at.Add(150 * time.Millisecond)
				r.linkSeen(7, rawLink("eth0", up), at)
				r.operRing()
				return r.OperLinks()(operEth0)
			}
			read(true)
			read(false)
			hold := read(true)
			if hold.PrimeRev == 0 {
				t.Fatalf("up again: %+v, want an up hold", hold)
			}
			switch mode {
			case "error":
				at = at.Add(150 * time.Millisecond)
				r.linkUnreadable(7, at, unix.EMFILE)
				r.operRing()
			case "gap":
				at = at.Add(16 * time.Second)
				r.linkMu.Lock()
				m := r.operMachines["eth0"]
				r.operNoteLocked(m, m.tick(at))
				r.linkMu.Unlock()
			}
			if l := r.OperLinks()(operEth0); mode != "control" && (l.PrimeRev != 0 || l.LossRev != hold.LossRev) {
				t.Fatalf("hold ended in no answer: %+v, want no hold and no loss stamp yet (%d)", l, hold.LossRev)
			}
			down := read(false)
			next := read(true)
			if down.LossRev <= hold.LossRev || next.LossRev != down.LossRev || next.PrimeRev == 0 {
				t.Fatalf("hold %+v, down %+v, back %+v: want a loss stamp at the confirmed loss, kept into the next hold", hold, down, next)
			}
			again := read(false)
			if again.LossRev <= down.LossRev {
				t.Fatalf("lost in the next hold: %+v, want a new stamp past %d", again, down.LossRev)
			}
			// Owed once: a link that stays down has nothing more to forget.
			if still := read(false); still.LossRev != again.LossRev {
				t.Fatalf("still down: %+v, want the stamp %d kept", still, again.LossRev)
			}
			// A hold that ends in routing owes nothing: the loss of the routed
			// port is one change, with one stamp and one revision.
			read(true)
			at = at.Add(defaultOperHold.up)
			if l := read(true); !l.Eligible {
				t.Fatalf("after the hold: %+v, want routed", l)
			}
			rev := r.OperRevision()
			if l := read(false); l.Eligible || r.OperRevision() != rev+1 {
				t.Fatalf("routed and lost: %+v, %d revisions, want one", l, r.OperRevision()-rev)
			}
		})
	}
}

// A port that flaps faster than it can be routed (each up hold ends in
// another loss) is not one loss stamp a flap: the first loss is stamped at
// once, those within operLossCoalesce of the last stamp are one stamp, which
// the monitor issues at the end of the window, told by nothing else. The
// decision is never held back: the port is out of routing from the first
// loss on. A loss after the window is stamped at once again. (Security
// review F2.)
func TestOperLossStampsCoalesce(t *testing.T) {
	k := operKernel(t, true)
	clk := newOperClock(t)
	r := operMonitor(t, k, "afpacket", 7, nil)
	operSet(t, k, false)
	first := r.OperLinks()(operEth0)
	if first.Eligible || first.LossRev == 0 {
		t.Fatalf("lost: %+v, want out of routing with a stamp", first)
	}
	for range 5 {
		clk.advance(8 * time.Millisecond)
		operSet(t, k, true)
		if l := r.OperLinks()(operEth0); l.Eligible || l.PrimeRev == 0 {
			t.Fatalf("back: %+v, want in its up hold", l)
		}
		clk.advance(8 * time.Millisecond)
		operSet(t, k, false)
		if l := r.OperLinks()(operEth0); l.Eligible || l.LossRev != first.LossRev {
			t.Fatalf("lost in the hold within the window: %+v, want the stamp %d kept until the window ends", l, first.LossRev)
		}
	}
	rev := r.OperRevision()
	clk.advance(operLossCoalesce) // past the window's end: the monitor issues the stamp owed
	eventually(t, "the owed stamp issued at the window's end", func() bool { return r.OperLinks()(operEth0).LossRev > first.LossRev })
	owed := r.OperLinks()(operEth0)
	if owed.Eligible || r.OperRevision() != rev+1 {
		t.Fatalf("window ended: %+v, %d revisions; want one, out of routing", owed, r.OperRevision()-rev)
	}
	// Nothing more is owed: the window passes with no stamp.
	clk.advance(operLossCoalesce)
	k.processed(t)
	if l := r.OperLinks()(operEth0); l.LossRev != owed.LossRev {
		t.Fatalf("nothing owed: %+v, want the stamp %d kept", l, owed.LossRev)
	}
	// Past the window: the next loss is stamped at once.
	operSet(t, k, true)
	operSet(t, k, false)
	if l := r.OperLinks()(operEth0); l.LossRev <= owed.LossRev {
		t.Fatalf("a loss after the window: %+v, want a stamp past %d at once", l, owed.LossRev)
	}
}
