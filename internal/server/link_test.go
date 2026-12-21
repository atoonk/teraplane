package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/runner"
)

// linkOnly is a port state with a link and no operational state.
func linkOnly(link func(string) (runner.LinkStatus, bool)) func(string) runner.PortState {
	return func(n string) runner.PortState {
		s, ok := link(n)
		return runner.PortState{Link: s, LinkOK: ok}
	}
}

// operOnly is a port state with an operational state and no link.
func operOnly(oper func(string) (runner.OperStatus, bool)) func(string) runner.PortState {
	return func(n string) runner.PortState {
		s, ok := oper(n)
		return runner.PortState{Oper: s, OperOK: ok}
	}
}

func TestWithLinks(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 14, 3, 7, 0, time.UTC)
	rows := []api.Interface{{Name: "eth0"}, {Name: "eth0.100", Parent: "eth0"}, {Name: "m0"}, {Name: "m0.5", Parent: "m0"}}
	withPorts(rows, linkOnly(func(n string) (runner.LinkStatus, bool) {
		return runner.LinkStatus{State: runner.LinkStateDown, Since: t0, Reason: runner.LinkReasonGone}, n == "eth0"
	}))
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
	withPorts(rows, linkOnly(func(string) (runner.LinkStatus, bool) {
		return runner.LinkStatus{State: runner.LinkStateUp, Since: t0}, true
	}))
	if rows[0].Link != api.LinkUp || rows[0].LinkReason != "" {
		t.Fatalf("up: %+v", rows[0])
	}
	rows = []api.Interface{{Name: "eth0"}}
	withPorts(rows, linkOnly(func(string) (runner.LinkStatus, bool) {
		return runner.LinkStatus{State: runner.LinkStateUnknown, Reason: runner.LinkReasonNotOpen}, true
	}))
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
	withPorts(rows, linkOnly(func(string) (runner.LinkStatus, bool) {
		calls++
		st := runner.LinkStateDown
		if calls == 1 {
			st = runner.LinkStateUp
		}
		return runner.LinkStatus{State: st, Since: time.Unix(int64(calls), 0)}, true // changes on every read
	}))
	for _, r := range rows {
		if r.Link != api.LinkUp || r.LinkSince != rows[0].LinkSince {
			t.Fatalf("%s: %s since %s, want %s's", r.Name, r.Link, r.LinkSince, rows[0].Name)
		}
	}
	if calls != 1 {
		t.Fatalf("%d reads for one port", calls)
	}
}

// Eligible and OperReason are the port's, on the port and on its VLAN units:
// eligible is there, true or false, on what the monitor follows and on
// nothing else, and the reason is left out when there is none to give.
func TestWithOper(t *testing.T) {
	rows := []api.Interface{{Name: "eth0"}, {Name: "eth0.100", Parent: "eth0"}, {Name: "eth1"}, {Name: "m0"}, {Name: "m0.5", Parent: "m0"}}
	calls := map[string]int{}
	withPorts(rows, operOnly(func(n string) (runner.OperStatus, bool) {
		calls[n]++
		switch n {
		case "eth0":
			return runner.OperStatus{Eligible: false, Reason: runner.OperReasonHoldUp}, true
		case "eth1":
			return runner.OperStatus{Eligible: true}, true
		}
		return runner.OperStatus{}, false
	}))
	for _, i := range rows[:2] {
		if i.Eligible == nil || *i.Eligible || i.OperReason != "hold-up" {
			t.Fatalf("%s: eligible %v, reason %q", i.Name, i.Eligible, i.OperReason)
		}
	}
	if i := rows[2]; i.Eligible == nil || !*i.Eligible || i.OperReason != "" {
		t.Fatalf("%s: eligible %v, reason %q", i.Name, i.Eligible, i.OperReason)
	}
	for _, i := range rows[3:] {
		if i.Eligible != nil || i.OperReason != "" {
			t.Fatalf("%s is not followed: has eligible %v, reason %q", i.Name, i.Eligible != nil, i.OperReason)
		}
	}
	if calls["eth0"] != 1 {
		t.Fatalf("%d reads for one port and its unit", calls["eth0"])
	}
	for i, want := range []string{`"eligible":false,"operReason":"hold-up"`, `"eligible":false,"operReason":"hold-up"`, `"eligible":true`, "", ""} {
		b, err := json.Marshal(rows[i])
		if err != nil {
			t.Fatal(err)
		}
		if got := string(b); strings.Contains(got, "eligible") != (want != "") || !strings.Contains(got, want) || (i >= 2 && strings.Contains(got, "operReason")) {
			t.Fatalf("%s: %s, want %q in it", rows[i].Name, got, want)
		}
	}
}

// A row's link and its eligibility are of one read: the port is read once,
// for both, however the link changes between reads. Two reads (the link, then
// the state) could show a link up that is out of routing for no carrier.
func TestWithPortsOneReadForBoth(t *testing.T) {
	rows := []api.Interface{{Name: "p"}, {Name: "p.10", Parent: "p"}}
	calls := 0
	withPorts(rows, func(string) runner.PortState {
		calls++
		if calls == 1 {
			return runner.PortState{Link: runner.LinkStatus{State: runner.LinkStateUp}, LinkOK: true,
				Oper: runner.OperStatus{Observed: runner.OperUp, Eligible: true}, OperOK: true}
		}
		return runner.PortState{Link: runner.LinkStatus{State: runner.LinkStateDown}, LinkOK: true,
			Oper: runner.OperStatus{Observed: runner.OperDown, Reason: runner.OperReasonCarrier}, OperOK: true}
	})
	for _, r := range rows {
		if r.Link != api.LinkUp || r.Eligible == nil || !*r.Eligible || r.OperReason != "" {
			t.Fatalf("%s: link %s, eligible %v, reason %q: not of the one read", r.Name, r.Link, r.Eligible, r.OperReason)
		}
	}
	if calls != 1 {
		t.Fatalf("%d reads for one port", calls)
	}
}
