package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// The hold left, the damping level and the flaps are the port's, on the port
// and on its VLAN units, and absent when there is nothing to say.
func TestWithPortsHoldDampFlaps(t *testing.T) {
	last := time.Date(2026, 12, 21, 6, 0, 0, 0, time.UTC)
	rows := []api.Interface{{Name: "eth0"}, {Name: "eth0.100", Parent: "eth0"}, {Name: "eth1"}, {Name: "eth2"}, {Name: "eth3"}, {Name: "eth4"}}
	withPorts(rows, operOnly(func(n string) (runner.OperStatus, bool) {
		switch n {
		case "eth0":
			return runner.OperStatus{Reason: runner.OperReasonHoldUp, HoldUntil: time.Now().Add(6200 * time.Millisecond),
				DampLevel: 3, Flaps: 7, Since: last}, true
		case "eth1":
			return runner.OperStatus{Eligible: true}, true
		case "eth2":
			// A hold whose time has passed waits on a read: nothing is left of it.
			return runner.OperStatus{Reason: runner.OperReasonHoldUp, HoldUntil: time.Now().Add(-time.Second), Since: last}, true
		case "eth3":
			// A loss believed while a restart grace runs: the grace's end
			// decides nothing more, and is no hold to show.
			return runner.OperStatus{Reason: runner.OperReasonCarrier, HoldUntil: time.Now().Add(5 * time.Second)}, true
		case "eth4":
			// Eligible in a restart grace: a loss would wait for its end.
			return runner.OperStatus{Eligible: true, Reason: runner.OperReasonRestarting, HoldUntil: time.Now().Add(4 * time.Second)}, true
		}
		return runner.OperStatus{}, false
	}))
	for _, i := range rows[:2] {
		if i.HoldRemainingMs < 5000 || i.HoldRemainingMs > 6200 || i.DampLevel != 3 || i.Flaps != 7 || i.LastFlap != "2026-12-21T06:00:00Z" {
			t.Fatalf("%s: %+v", i.Name, i)
		}
	}
	if i := rows[5]; i.HoldRemainingMs < 3000 || i.HoldRemainingMs > 4000 {
		t.Fatalf("eligible in a grace: %+v, want the grace left", i)
	}
	for _, i := range rows[2:5] {
		b, _ := json.Marshal(i)
		for _, f := range []string{"holdRemainingMs", "dampLevel", "flaps", "lastFlap", "linkFollowDisabled"} {
			if strings.Contains(string(b), f) {
				t.Fatalf("%s: %s has %s", i.Name, b, f)
			}
		}
	}
}

// link-follow disable: the port and its units are eligible and say why; the
// link, the flaps and every other port stay as read.
func TestWithLinkFollow(t *testing.T) {
	no := false
	rows := []api.Interface{
		{Name: "eth0", Link: api.LinkDown, Eligible: &no, OperReason: "carrier", Flaps: 2},
		{Name: "eth0.100", Parent: "eth0", Link: api.LinkDown, Eligible: &no, OperReason: "carrier"},
		{Name: "eth1", Link: api.LinkDown, Eligible: &no, OperReason: "carrier"},
		{Name: "m0"},
	}
	cfg, err := config.Parse("t", `interfaces {
    eth0 { driver afpacket; link-follow disable; vlan 100 { } }
    eth1 { driver afpacket; }
    m0 { driver afpacket; link-follow disable; }
}`)
	if err != nil {
		t.Fatal(err)
	}
	withLinkFollow(rows, cfg)
	for _, i := range rows[:2] {
		if !i.LinkFollowDisabled || i.Eligible == nil || !*i.Eligible || i.OperReason != "link-follow-disabled" || i.Link != api.LinkDown {
			t.Fatalf("%s: %+v", i.Name, i)
		}
	}
	if rows[0].Flaps != 2 {
		t.Fatal("the flaps were lost")
	}
	if i := rows[2]; i.LinkFollowDisabled || *i.Eligible || i.OperReason != "carrier" {
		t.Fatalf("eth1 follows its link: %+v", i)
	}
	if i := rows[3]; !i.LinkFollowDisabled || i.Eligible != nil {
		t.Fatalf("m0 has no link to follow: %+v", i)
	}
}

// Each irb unit shows its own bridge domain's answer, irb.0 included, and
// never the irb's or another unit's: the irb is not a port, and a runner
// answer for a device named irb does not reach its units. link-follow
// disable on the irb makes every unit eligible.
func TestWithIRB(t *testing.T) {
	rows := func() []api.Interface {
		return []api.Interface{{Name: "irb"}, {Name: "irb.0", Parent: "irb"}, {Name: "irb.5", Parent: "irb"}, {Name: "irb.6", Parent: "irb"}}
	}
	units := map[config.LogicalIf]engine.IRBOper{
		{Device: "irb", VLAN: 0}: {Bridge: "bd1", Eligible: false, Reason: "members-down"},
		{Device: "irb", VLAN: 5}: {Bridge: "bd2", Eligible: true},
	}
	r := rows()
	withPorts(r, operOnly(func(string) (runner.OperStatus, bool) { return runner.OperStatus{Eligible: true}, true }))
	withIRB(r, units)
	if r[0].Eligible != nil {
		t.Fatalf("the irb itself: %+v", r[0])
	}
	if i := r[1]; i.Eligible == nil || *i.Eligible || i.OperReason != "members-down" {
		t.Fatalf("irb.0: %+v", i)
	}
	if i := r[2]; i.Eligible == nil || !*i.Eligible || i.OperReason != "" {
		t.Fatalf("irb.5: %+v", i)
	}
	if i := r[3]; i.Eligible != nil {
		t.Fatalf("irb.6, not derived: %+v", i)
	}

	cfg, err := config.Parse("t", `interfaces { irb { link-follow disable; unit 0 { } unit 5 { } } }`)
	if err != nil {
		t.Fatal(err)
	}
	r = rows()
	withIRB(r, units)
	withLinkFollow(r, cfg)
	for _, i := range r[1:3] {
		if i.Eligible == nil || !*i.Eligible || !i.LinkFollowDisabled {
			t.Fatalf("%s with link-follow disabled on the irb: %+v", i.Name, i)
		}
	}
}
