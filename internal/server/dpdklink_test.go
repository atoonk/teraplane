package server

import (
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/runner"
)

// A dpdk port's link in the API is the link monitor's reading now, with the
// PMD's speed: a port whose PMD said up at open and reads down now is down,
// and one whose reading is not known is unknown, not down and not up.
func TestDpdkLinkNow(t *testing.T) {
	atOpen := runner.DpdkPortInfo{LinkUp: true, SpeedMbps: 10000}
	for _, tc := range []struct {
		why         string
		up, known   bool
		speed       uint32
		d           runner.DpdkPortInfo
		wantUp      bool
		wantSpeed   uint32
		wantUnknown bool
	}{
		{"the PMD reads up at 25G", true, true, 25000, atOpen, true, 25000, false},
		{"the PMD reads down, though it was up at open", false, true, 0, atOpen, false, 0, false},
		{"a netdev under the device reads up: the PMD's speed", true, true, 0, atOpen, true, 10000, false},
		{"a netdev under the device reads down: the PMD's word is not taken", false, true, 0, atOpen, false, 0, false},
		{"not known", false, false, 0, atOpen, false, 0, true},
		{"not known, whatever the PMD said", true, false, 25000, atOpen, false, 0, true},
	} {
		up, speed, unknown := dpdkLinkNow(tc.up, tc.known, tc.speed, tc.d)
		if up != tc.wantUp || speed != tc.wantSpeed || unknown != tc.wantUnknown {
			t.Errorf("%s: up %v speed %d unknown %v, want %v %d %v", tc.why, up, speed, unknown, tc.wantUp, tc.wantSpeed, tc.wantUnknown)
		}
	}
}

// A dpdk port's live link fields are of the read its Link is from: a link that
// changes while the answer is put together is shown one way in both. They used
// to be read on their own, so a port could be "down" with dpdkLinkUp true.
// Only the port's own row has them, and a port with no device reported none.
func TestDpdkLinkIsTheRowsRead(t *testing.T) {
	rows := []api.Interface{{Name: "a", Driver: "dpdk"}, {Name: "a.10", Parent: "a", Driver: "dpdk"},
		{Name: "z", Driver: "dpdk"}, {Name: "gone", Driver: "dpdk"}}
	reads := map[string]int{}
	state := func(name string) runner.PortState {
		reads[name]++
		switch {
		case name == "gone":
			return runner.PortState{Link: runner.LinkStatus{State: runner.LinkStateUnknown}, LinkOK: true}
		case reads[name] == 1:
			// The link is up at the first read of it, down at any later one.
			return runner.PortState{Link: runner.LinkStatus{State: runner.LinkStateUp}, LinkOK: true, SpeedMbps: 25000}
		}
		return runner.PortState{Link: runner.LinkStatus{State: runner.LinkStateDown}, LinkOK: true}
	}
	devices := map[string]runner.DpdkPortInfo{"a": {LinkUp: true, SpeedMbps: 10000}, "gone": {LinkUp: true, SpeedMbps: 10000}}
	withDpdkLink(rows, withPorts(rows, state), devices)
	for _, r := range rows {
		t.Logf("%s: link %s dpdkLinkUp %v speed %d unknown %v", r.Name, r.Link, r.DpdkLinkUp, r.DpdkSpeedMbps, r.DpdkLinkUnknown)
	}
	if a := rows[0]; a.Link != "up" || !a.DpdkLinkUp || a.DpdkSpeedMbps != 25000 || a.DpdkLinkUnknown {
		t.Errorf("a: %+v, want up in both, at the read's 25000", a)
	}
	if u := rows[1]; u.DpdkLinkUp || u.DpdkSpeedMbps != 0 || u.DpdkLinkUnknown {
		t.Errorf("a VLAN unit has the port's dpdk link fields: %+v", u)
	}
	if z := rows[2]; z.DpdkLinkUp || z.DpdkLinkUnknown {
		t.Errorf("z, with no device reported, has dpdk link fields: %+v", z)
	}
	if g := rows[3]; g.Link != "unknown" || g.DpdkLinkUp || !g.DpdkLinkUnknown {
		t.Errorf("gone: %+v, want unknown in both", g)
	}
	if reads["a"] != 1 {
		t.Errorf("a was read %d times, want once", reads["a"])
	}
}
