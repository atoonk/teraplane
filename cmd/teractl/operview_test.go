package main

import (
	"encoding/json"
	"testing"

	"github.com/atoonk/teraplane/api"
)

func TestIfaceStateEligibility(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		i    api.Interface
		want string
	}{
		{api.Interface{Driver: "afpacket", Link: "up", Eligible: &yes}, "up"},
		{api.Interface{Driver: "afpacket", Link: "up", Eligible: &no, OperReason: "hold-up", HoldRemainingMs: 6200}, "up(hold-up:6.2s)"},
		{api.Interface{Driver: "afpacket", Link: "up", Eligible: &no, OperReason: "hold-up", HoldRemainingMs: 3950, DampLevel: 2},
			"up(hold-up:4.0s,damp-level:2)"},
		{api.Interface{Driver: "afxdp", Link: "up", Eligible: &yes, OperReason: "restarting", HoldRemainingMs: 800}, "up(restarting:0.8s)"},
		{api.Interface{Driver: "afpacket", Link: "down", Eligible: &no, OperReason: "carrier"}, "down(carrier)"},
		{api.Interface{Driver: "afpacket", Link: "down", Eligible: &no, OperReason: "admin-down"}, "down(admin-down)"},
		{api.Interface{Driver: "afpacket", Link: "down", Eligible: &no, OperReason: "gone"}, "down(gone:port-restart-needed)"},
		{api.Interface{Driver: "afpacket", Link: "down", Eligible: &yes, OperReason: "link-follow-disabled", LinkFollowDisabled: true},
			"down(link-follow-disabled:routed)"},
		{api.Interface{Driver: "afpacket", Link: "up", Eligible: &no}, "up(not-routed)"},
		{api.Interface{Driver: "afpacket", Link: "down", Eligible: &no, OperReason: "carrier", Inactive: true}, "inactive"},
		{api.Interface{Name: "irb.0", Parent: "irb", Eligible: &no, OperReason: "members-down"}, "down(members-down)"},
		{api.Interface{Name: "irb.5", Parent: "irb", Eligible: &yes}, "up"},
		{api.Interface{Name: "irb.6", Parent: "irb", Eligible: &yes, OperReason: "link-follow-disabled", LinkFollowDisabled: true},
			"up(link-follow-disabled:routed)"},
	} {
		if got := ifaceState(c.i); got != c.want {
			t.Errorf("%+v: %q, want %q", c.i, got, c.want)
		}
	}
}

func TestOperLine(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		i    api.Interface
		want string
	}{
		{api.Interface{Name: "eth0"}, ""},
		{api.Interface{Name: "eth0", Eligible: &yes}, "eth0 routing: eligible"},
		{api.Interface{Name: "eth0", Eligible: &no, OperReason: "hold-up", HoldRemainingMs: 6200, DampLevel: 2, Flaps: 5, LastFlap: "2026-12-21T06:00:00Z"},
			"eth0 routing: not eligible (hold-up, 6.2s left), damp-level 2, 5 flaps, the last at 2026-12-21T06:00:00Z"},
		{api.Interface{Name: "eth0", Eligible: &yes, OperReason: "link-follow-disabled", LinkFollowDisabled: true},
			"eth0 routing: used whatever the link reads (link-follow disabled)"},
	} {
		if got := operLine(c.i); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

func TestRibMultipathRendering(t *testing.T) {
	for _, c := range []struct {
		e         api.RibEntry
		nh, iface string
	}{
		{api.RibEntry{Status: "active", NextHop: "10.0.0.2", Interface: "a", NextHops: []string{"10.0.0.2", "10.0.1.2"},
			Paths: []api.RibPath{{NextHop: "10.0.0.2", Interface: "a"}, {NextHop: "10.0.1.2", Interface: "b"}}},
			"10.0.0.2,10.0.1.2 (ecmp)", "a,b"},
		{api.RibEntry{Status: "active", NextHop: "10.0.1.2", Interface: "b", NextHops: []string{"10.0.0.2", "10.0.1.2"},
			Paths: []api.RibPath{{NextHop: "10.0.1.2", Interface: "b"}}},
			"10.0.1.2 (ecmp, 10.0.0.2 not usable)", "b"},
		{api.RibEntry{Status: "unresolved", NextHop: "10.0.0.2", NextHops: []string{"10.0.0.2", "10.0.1.2"}},
			"10.0.0.2,10.0.1.2 (ecmp)", ""},
		{api.RibEntry{Status: "active", NextHop: "203.0.113.1", Interface: "b", NextHops: []string{"198.51.100.1", "203.0.113.1"},
			ImmediateNextHop: "10.0.1.2", ResolvedVia: "203.0.113.0/24", Paths: []api.RibPath{{NextHop: "10.0.1.2", Interface: "b"}}},
			"198.51.100.1,203.0.113.1 (ecmp)", "b"},
	} {
		if got := ribNextHop(c.e); got != c.nh {
			t.Errorf("next hop %q, want %q", got, c.nh)
		}
		if got := ribIface(c.e); got != c.iface {
			t.Errorf("iface %q, want %q", got, c.iface)
		}
	}
}

func TestRouteEventSummary(t *testing.T) {
	ev := api.RouteEvent{Source: "connected", Cause: "link", Interfaces: []string{"eth0"}, Total: 3,
		Ops: []string{"del main 10.0.0.0/24 (connected eth0)", "del main 198.18.5.0/24"}}
	d, _ := json.Marshal(ev)
	want := "  connected (link eth0): 3 changes\n    del main 10.0.0.0/24 (connected eth0)\n    del main 198.18.5.0/24\n    ... and 1 more"
	if got := eventSummary(api.Event{Type: api.EventRoute, Data: d}); got != want {
		t.Fatalf("%q\nwant %q", got, want)
	}
	d, _ = json.Marshal(api.RouteEvent{Source: "static", Total: 1, Ops: []string{"add main 192.0.2.0/24 via 10.0.0.2 (static)"}})
	if got := eventSummary(api.Event{Type: api.EventRoute, Data: d}); got != "  static: 1 change\n    add main 192.0.2.0/24 via 10.0.0.2 (static)" {
		t.Fatalf("%q", got)
	}
}
