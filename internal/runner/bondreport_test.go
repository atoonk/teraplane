package runner

import (
	"testing"

	"github.com/atoonk/teraplane/internal/lacp"
)

// The words `show bonds` and the bond events use for a member. Each names
// the one thing that keeps the member out of the bundle.
func TestLACPMemberState(t *testing.T) {
	heard := lacp.PortStatus{LinkUp: true, Rx: lacp.RxCurrent, Mux: lacp.MuxDistributing, Selected: lacp.IsSelected, RxPDUs: 9}
	with := func(f func(*lacp.PortStatus)) lacp.PortStatus { ps := heard; f(&ps); return ps }
	for _, tc := range []struct {
		name  string
		ps    lacp.PortStatus
		below bool
		want  string
	}{
		{"in the bundle", heard, false, "distributing"},
		{"link down", with(func(p *lacp.PortStatus) { p.LinkUp = false; p.Rx = lacp.RxPortDisabled; p.Mux = lacp.MuxAttached }), false, "attached (link down)"},
		{"link down wins over min-links", with(func(p *lacp.PortStatus) { p.LinkUp = false; p.Rx = lacp.RxPortDisabled; p.Mux = lacp.MuxWaiting }), true, "waiting (link down)"},
		{"held below min-links", with(func(p *lacp.PortStatus) { p.Mux = lacp.MuxWaiting; p.Selected = lacp.Standby }), true, "waiting (below min-links)"},
		{"held back by the partner", with(func(p *lacp.PortStatus) { p.Mux = lacp.MuxWaiting; p.Selected = lacp.Standby; p.HeldBack = true }), true, "waiting (held out of sync by the partner)"},
		{"other partner", with(func(p *lacp.PortStatus) { p.Mux = lacp.MuxWaiting; p.Selected = lacp.Standby }), false, "waiting (other partner)"},
		{"partner went silent", with(func(p *lacp.PortStatus) { p.Rx = lacp.RxExpired; p.Mux = lacp.MuxDetached }), false, "detached (partner silent)"},
		{"new member", with(func(p *lacp.PortStatus) { p.Rx = lacp.RxExpired; p.Mux = lacp.MuxDetached; p.RxPDUs = 0 }), false, "detached (no partner yet)"},
		{"no partner", with(func(p *lacp.PortStatus) {
			p.Rx = lacp.RxDefaulted
			p.Mux = lacp.MuxDetached
			p.Actor.State |= lacp.Defaulted
		}), false, "detached (no partner)"},
	} {
		if got := LACPMemberState(tc.ps, tc.below); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The notice queue is bounded: a bond that flaps with nobody draining it
// costs a fixed amount of memory, and the newest notices are the ones kept.
func TestNoticesAreBounded(t *testing.T) {
	r := &Runner{}
	for i := 0; i < 3*maxNotes; i++ {
		r.note(BondChange{Bond: "bond0", From: "up", To: "down"})
	}
	if n := len(r.DrainNotices()); n == 0 || n > maxNotes {
		t.Errorf("%d notices kept, want at most %d", n, maxNotes)
	}
	if n := len(r.DrainNotices()); n != 0 {
		t.Errorf("%d notices left after a drain", n)
	}
}
