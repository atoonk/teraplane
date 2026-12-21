package engine

import (
	"slices"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// An irb unit that is down comes back the moment a member's up hold ends,
// so it waits out that hold with the member, and its next hops are asked
// for meanwhile, on the unit, as a port's are in its own hold. irb.0's only
// member is b; its route 203.0.113.0/24 names 10.50.0.2 on its subnet.
// irb.5, whose member a stays up, asks for nothing.
func TestOperIRBPrimedInItsMembersHold(t *testing.T) {
	g := irbPairRig(t)
	b := config.LogicalIf{Device: "b"}
	view := func(bHold uint64, bUp bool) func() func(config.LogicalIf) runner.OperLink {
		return func() func(config.LogicalIf) runner.OperLink {
			return func(l config.LogicalIf) runner.OperLink {
				if l.Device == "b" {
					return runner.OperLink{Eligible: bUp, LossRev: 1, PrimeRev: bHold}
				}
				return runner.OperLink{Eligible: true}
			}
		}
	}
	g.primeSet(view(0, false))
	g.irbWant("b down", false, true)
	if hops := g.primeHops(irbUnit(0)); hops != nil {
		t.Fatalf("asked for %v with b down and in no hold", hops)
	}

	g.primeSet(view(7, false))
	g.irbWant("b in its hold", false, true)
	hops := g.primeHops(irbUnit(0))
	if !slices.Equal(hops, []string{"10.50.0.2"}) {
		t.Fatalf("irb.0 asked for %v, want [10.50.0.2]", hops)
	}
	if len(g.primeHops(b)) != 0 || g.primeHops(irbUnit(5)) != nil {
		t.Fatal("asked on an interface with no next hop in the hold")
	}
	id, _ := g.r.IfID(irbUnit(0))
	g.primeWait()
	var primed int
	g.r.Exec(func(dp *dataplane.Dataplane) { primed = dp.PrimedOn(id) })
	if primed != 1 {
		t.Fatalf("%d entries asked for on irb.0's interface, want 1", primed)
	}
	// While the hold lasts the asking is live; the end of b's hold ends it.
	g.e.mu.Lock()
	j := g.e.primeJobs[irbUnit(0)]
	g.e.mu.Unlock()
	if !g.e.primeLive(irbUnit(0), j) {
		t.Fatal("the asking does not see the unit's hold")
	}
	if l := g.e.primeViewOf(irbUnit(9))()(irbUnit(9)); !l.Eligible || l.PrimeRev != 0 {
		t.Fatalf("a unit the last sync did not derive reads %+v, want no hold", l)
	}
	g.primeSet(view(0, true))
	g.irbWant("b's hold over", true, true)
	if g.primeHops(irbUnit(0)) != nil || g.e.primeLive(irbUnit(0), j) {
		t.Fatal("the asking outlived the hold")
	}
}

// The same for an irb unit: its member's deferred loss stamp in the member's
// hold makes the unit's asking begin again, for the gateway the stamp made
// the workers forget.
func TestOperIRBPrimeAgainAfterADeferredStamp(t *testing.T) {
	g := irbPairRig(t)
	unit := irbUnit(0)
	id, _ := g.r.IfID(unit)
	view := func(loss uint64) func() func(config.LogicalIf) runner.OperLink {
		return primeView(map[string]uint64{"b": loss}, map[string]uint64{"b": 7})
	}
	g.primeSet(primeView(map[string]uint64{"b": 1}, nil, "b"))
	g.primeSet(view(1))
	g.e.mu.Lock()
	first := g.e.primeJobs[unit]
	g.e.mu.Unlock()
	if first == nil {
		t.Fatal("no asking on irb.0 in b's hold")
	}
	g.r.Exec(func(dp *dataplane.Dataplane) {
		dp.ApplyNeighborEvent(dataplane.NeighborEvent{IfID: id, IP4: 0x0a320002, MAC: [6]byte{2, 1, 2, 3, 4, 5},
			State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute), LossRev: dp.LossApplied(id)})
		if dp.PrimedOn(id) != 0 {
			t.Fatal("the answer left the entry primed")
		}
	})
	g.primeSet(view(2))
	vrWait(t, "irb.0 asked again after the stamp", func() bool {
		var primed int
		g.r.Exec(func(dp *dataplane.Dataplane) { primed = dp.PrimedOn(id) })
		return primed == 1
	})
	g.e.mu.Lock()
	j := g.e.primeJobs[unit]
	g.e.mu.Unlock()
	if j == nil || j == first {
		t.Fatal("irb.0's asking did not begin again")
	}
}
