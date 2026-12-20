package server

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/runner"
)

func TestWithLinks(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 14, 3, 7, 0, time.UTC)
	rows := []api.Interface{{Name: "eth0"}, {Name: "eth0.100", Parent: "eth0"}, {Name: "m0"}, {Name: "m0.5", Parent: "m0"}}
	withLinks(rows, func(n string) (runner.LinkStatus, bool) {
		return runner.LinkStatus{State: runner.LinkStateDown, Since: t0, Reason: runner.LinkReasonGone}, n == "eth0"
	})
	for _, i := range rows[:2] {
		if i.Link != api.LinkDown || i.LinkSince != "2026-12-19T14:03:07Z" || i.LinkReason != api.LinkReasonNetdevGone {
			t.Fatalf("%s: %q %q %q", i.Name, i.Link, i.LinkSince, i.LinkReason)
		}
	}
	for _, i := range rows[2:] {
		if i.Link != "" || i.LinkSince != "" || i.LinkReason != "" {
			t.Fatalf("%s has a link: %q %q %q", i.Name, i.Link, i.LinkSince, i.LinkReason)
		}
	}
	rows = []api.Interface{{Name: "eth0"}}
	withLinks(rows, func(string) (runner.LinkStatus, bool) {
		return runner.LinkStatus{State: runner.LinkStateUp, Since: t0}, true
	})
	if rows[0].Link != api.LinkUp || rows[0].LinkReason != "" {
		t.Fatalf("up: %+v", rows[0])
	}
	rows = []api.Interface{{Name: "eth0"}}
	withLinks(rows, func(string) (runner.LinkStatus, bool) {
		return runner.LinkStatus{State: runner.LinkStateUnknown, Reason: runner.LinkReasonNotOpen}, true
	})
	if rows[0].Link != api.LinkUnknown || rows[0].LinkSince != "" || rows[0].LinkReason != api.LinkReasonPortsNotOpen {
		t.Fatalf("unknown: %+v", rows[0])
	}
}

// Every runner state and reason has its API value.
func TestWithLinksMapsEveryValue(t *testing.T) {
	for _, s := range []runner.LinkState{runner.LinkStateUnknown, runner.LinkStateUp, runner.LinkStateDown} {
		if apiLinkState[s] == "" {
			t.Errorf("state %d has no API value", s)
		}
	}
	for _, r := range []runner.LinkReason{runner.LinkReasonGone, runner.LinkReasonNotOpen, runner.LinkReasonUnreadable} {
		if apiLinkReason[r] == "" {
			t.Errorf("reason %d has no API value", r)
		}
	}
}

// A port and its VLAN units agree within one answer, even if the link
// changes while the rows are filled: each port is read once.
func TestWithLinksOneReadingPerPort(t *testing.T) {
	rows := []api.Interface{{Name: "p"}, {Name: "p.10", Parent: "p"}, {Name: "p.20", Parent: "p"}}
	calls := 0
	withLinks(rows, func(string) (runner.LinkStatus, bool) {
		calls++
		st := runner.LinkStateDown
		if calls == 1 {
			st = runner.LinkStateUp
		}
		return runner.LinkStatus{State: st, Since: time.Unix(int64(calls), 0)}, true // changes on every read
	})
	for _, r := range rows {
		if r.Link != api.LinkUp || r.LinkSince != rows[0].LinkSince {
			t.Fatalf("%s: %s since %s, want %s's", r.Name, r.Link, r.LinkSince, rows[0].Name)
		}
	}
	if calls != 1 {
		t.Fatalf("%d reads for one port", calls)
	}
}
