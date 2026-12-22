package runner

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// A link that is not eligible and whose reason starts, or ceases, to say it
// is lost is published and rung for, though the decision does not change:
// the device read not-present and then down for no carrier, and the reverse.
// A reading that changes nothing of that is not.
func TestOperReasonLostIsPublished(t *testing.T) {
	at := time.Now()
	a := newOperMachine(defaultOperHold, 1, at)
	r := &Runner{operMachines: map[string]*operMachine{"a": a}}
	lif := config.LogicalIf{Device: "a"}
	step := 0
	observe := func(state OperState, why OperReason) (OperLink, bool) {
		step++
		rev := r.OperRevision()
		r.operBell.Store(false)
		r.operNoteLocked(a, a.observe(at.Add(time.Duration(step)*time.Second), state, why))
		return r.OperLinks()(lif), r.OperRevision() != rev && r.operBell.Load()
	}
	if l, rung := observe(OperDown, OperReasonCarrier); l.Eligible || !l.Reason.Lost() || !rung {
		t.Fatalf("read down: published %+v, rung %v", l, rung)
	}
	// Carrier, then not-present: the decision stands, the reason no longer
	// says the link is lost.
	if l, rung := observe(OperUnknown, OperReasonNotPresent); l.Eligible || l.Reason != OperReasonNotPresent || !rung {
		t.Fatalf("read not-present after carrier: published %+v, rung %v (the machine says %v)", l, rung, a.status().Reason)
	}
	if l, rung := observe(OperUnknown, OperReasonNotPresent); l.Reason != OperReasonNotPresent || rung {
		t.Fatalf("read not-present again: published %+v, rung %v", l, rung)
	}
	// Not-present, then carrier: lost again.
	if l, rung := observe(OperDown, OperReasonCarrier); l.Eligible || l.Reason != OperReasonCarrier || !rung {
		t.Fatalf("read down after not-present: published %+v, rung %v (the machine says %v)", l, rung, a.status().Reason)
	}
	// Carrier, then admin-down: both say lost, and nothing is rung.
	for i := 0; i < 5; i++ {
		why := OperReasonCarrier
		if i%2 == 0 {
			why = OperReasonAdminDown
		}
		if l, rung := observe(OperDown, why); !l.Reason.Lost() || rung {
			t.Fatalf("read down again (%v): published %+v, rung %v", why, l, rung)
		}
	}
}
