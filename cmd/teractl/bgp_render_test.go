package main

import (
	"bytes"
	"strings"
	"testing"
	"text/tabwriter"
	"time"

	"github.com/atoonk/teraplane/api"
)

func neighborDetail(n api.BGPNeighborInfo) string {
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 2, 4, 2, ' ', 0)
	bgpNeighborDetail(tw, api.BGPState{LocalAS: 65001}, n)
	tw.Flush()
	return b.String()
}

// A session shut down for its prefix limit printed `max-prefix: 20 (...) -- ok`
// under the line saying it had exceeded that limit: "over" is a comparison
// against what the peer has sent, and a peer that was torn down has sent
// nothing. The line now says the limit was exceeded, and the hint to raise the
// limit or clear the session appears for that case only.
func TestNeighborDetailPrefixLimitTripped(t *testing.T) {
	base := api.BGPNeighborInfo{Address: "192.0.2.2", PeerAS: 65002, SessionState: "IDLE"}

	tripped := base
	tripped.ShutdownReason = "shut down: it exceeded its prefix limit"
	tripped.PrefixLimit = &api.BGPPrefixLimit{Max: 20, Tripped: true}
	out := neighborDetail(tripped)
	if !strings.Contains(out, "EXCEEDED (session shut down until cleared)") || strings.Contains(out, "-- ok") {
		t.Errorf("a tripped limit does not read as exceeded:\n%s", out)
	}
	if !strings.Contains(out, "clear bgp neighbor 192.0.2.2") {
		t.Errorf("a tripped limit does not name the way back:\n%s", out)
	}

	// Down for another reason, with a limit configured and not tripped.
	admin := base
	admin.ShutdownReason = "administratively down"
	admin.PrefixLimit = &api.BGPPrefixLimit{Max: 20}
	out = neighborDetail(admin)
	if strings.Contains(out, "raise its max-prefix") || strings.Contains(out, "EXCEEDED") {
		t.Errorf("a session that is down for another reason is told to raise its max-prefix:\n%s", out)
	}
	if !strings.Contains(out, "-- ok") {
		t.Errorf("an untripped limit no longer reads ok:\n%s", out)
	}

	// Up and over a warn-only limit: unchanged.
	warn := base
	warn.SessionState = "ESTABLISHED"
	warn.PrefixLimit = &api.BGPPrefixLimit{Max: 20, WarnOnly: true, Over: true}
	if out = neighborDetail(warn); !strings.Contains(out, "OVER THE LIMIT (warn-only") {
		t.Errorf("a warn-only overrun lost its line:\n%s", out)
	}
}

// A neighbor held because routing uses none of its links reads IDLE with the
// reason and how long, in the table and in the detail, and does not read as
// shut down: nothing is to be cleared. How long is the router's count, and
// not this machine's clock against the router's.
func TestNeighborHeldForItsLink(t *testing.T) {
	held := api.BGPNeighborInfo{Address: "192.0.2.2", PeerAS: 65002, SessionState: "IDLE",
		Held: "link down on eth1", HeldInterfaces: []string{"eth1"}, HeldSecs: 90,
		HeldSince: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}
	if got := bgpStateStr(held); got != "IDLE (link down on eth1, held 1m30s)" {
		t.Errorf("state %q", got)
	}
	out := neighborDetail(held)
	if !strings.Contains(out, "IDLE (link down on eth1, held 1m30s)") ||
		!strings.Contains(out, "not shut down: it starts by itself when eth1 is up and routed again\n") {
		t.Errorf("a held neighbor's detail:\n%s", out)
	}
	for in, want := range map[string]string{
		"eth1 is up, in hold-up":        "IDLE (eth1 is up, in hold-up; held 10s)",
		"eth1, eth2 are up, in hold-up": "IDLE (eth1, eth2 are up, in hold-up; held 10s)",
		"bond0 below min-links":         "IDLE (bond0 below min-links, held 10s)",
		"link down on eth1, eth2":       "IDLE (link down on eth1, eth2; held 10s)",
		"link down on eth1":             "IDLE (link down on eth1, held 10s)",
	} {
		n := api.BGPNeighborInfo{SessionState: "IDLE", Held: in, HeldSecs: 10, HeldSince: held.HeldSince}
		if got := bgpStateStr(n); got != want {
			t.Errorf("held for %q: state %q, want %q", in, got, want)
		}
	}
	two := held
	two.HeldInterfaces = []string{"eth1", "eth2"}
	if out := neighborDetail(two); !strings.Contains(out, "not shut down: it starts by itself when eth1 or eth2 is up and routed again\n") {
		t.Errorf("a neighbor held over two interfaces:\n%s", out)
	}
	if strings.Contains(out, "clear bgp neighbor") || strings.Contains(out, "administratively") || strings.Contains(out, "timers:") {
		t.Errorf("a held neighbor reads as shut down, or shows timers it does not have:\n%s", out)
	}
	// Held, and shut down for its limit before it was: both are said.
	held.ShutdownReason = "shut down: it exceeded its prefix limit"
	held.PrefixLimit = &api.BGPPrefixLimit{Max: 20, Tripped: true}
	// It is shut down, so "not shut down" is not said: it needs both.
	out = neighborDetail(held)
	if !strings.Contains(out, "link down on eth1") || !strings.Contains(out, "clear bgp neighbor 192.0.2.2") ||
		!strings.Contains(out, "it starts when eth1 is up and routed again and the shutdown below is cleared\n") {
		t.Errorf("held and over its limit:\n%s", out)
	}
	if strings.Contains(out, "not shut down") {
		t.Errorf("held and over its limit reads as not shut down:\n%s", out)
	}
	owed := api.BGPNeighborInfo{Address: "192.0.2.2", SessionState: "IDLE", NotStarted: "refused", NotStartedRetrying: true}
	if got := bgpStateStr(owed); got != "IDLE (not started: refused, retrying)" {
		t.Errorf("a neighbor whose add is owed: %q", got)
	}
	// One that waits for a commit is not said to be retried.
	owed.NotStartedRetrying = false
	if got := bgpStateStr(owed); got != "IDLE (not started: refused)" {
		t.Errorf("a neighbor whose add waits for a commit: %q", got)
	}
	up := api.BGPNeighborInfo{Address: "192.0.2.2", SessionState: "ESTABLISHED"}
	if got := bgpStateStr(up); got != "ESTABLISHED" {
		t.Errorf("state %q", got)
	}
	if e := eventSummary(api.Event{Type: api.EventBGPNeighbor, Data: []byte(`{"address":"192.0.2.2","peerAS":65002,"table":"main","from":"","to":"","reason":"held: link down on eth1"}`)}); !strings.Contains(e, "192.0.2.2 AS65002 (main): held: link down on eth1") {
		t.Errorf("event %q", e)
	}
}

// The address a session is sourced from, the one a restart would choose when
// that is another, and the one that is tried next while the session is down; and a neighbor held for its source, not for a link.
func TestNeighborSource(t *testing.T) {
	n := api.BGPNeighborInfo{Address: "10.0.0.2", PeerAS: 65002, SessionState: "ESTABLISHED", Source: "10.0.0.5"}
	if out := neighborDetail(n); !strings.Contains(out, "source:") || !strings.Contains(out, "10.0.0.5") || strings.Contains(out, "a restart") {
		t.Errorf("a session from the address a restart would choose:\n%s", out)
	}
	n.PlannedSource, n.LastSource = "10.0.0.3", "10.0.0.5"
	if out := neighborDetail(n); !strings.Contains(out, "kept while the router has it; a restart of the router would use 10.0.0.3; `local-address` on the neighbor pins one") ||
		strings.Contains(out, "in turn") || strings.Contains(out, "last session") {
		t.Errorf("a session that keeps its source:\n%s", out)
	}
	n.SessionState, n.NextSource = "ACTIVE", "10.0.0.3"
	if out := neighborDetail(n); !strings.Contains(out, "the last session was from this address") ||
		!strings.Contains(out, "the router tries this address and 10.0.0.3 in turn, each for about a minute, until the session is up") ||
		!strings.Contains(out, "a restart of the router would use 10.0.0.3") || strings.Contains(out, "kept while") {
		t.Errorf("a session that is down with two sources to try:\n%s", out)
	}
	other := n
	other.Source, other.PlannedSource, other.NextSource = "10.0.0.3", "", "10.0.0.5"
	if out := neighborDetail(other); !strings.Contains(out, "the last session was from 10.0.0.5\n") || !strings.Contains(out, "this address and 10.0.0.5 in turn") {
		t.Errorf("the other one's turn:\n%s", out)
	}
	other.NextSource = ""
	if out := neighborDetail(other); !strings.Contains(out, "the last session was from 10.0.0.5; the router goes back to it when it can be used and its link is up") {
		t.Errorf("the other one is away:\n%s", out)
	}
	n.SessionState, n.Held, n.HeldInterfaces = "IDLE", "link down on a", []string{"a"}
	if out := neighborDetail(n); !strings.Contains(out, "it starts by itself when a is up and routed again") || strings.Contains(out, "in turn") ||
		!strings.Contains(out, "after about a minute the router tries to connect from 10.0.0.3 instead, whose link is up") {
		t.Errorf("a neighbor held for its link, with another source:\n%s", out)
	}
	n.HeldInterfaces, n.NextSource, n.Held = nil, "", "source address 10.0.0.5 is not available"
	if out := neighborDetail(n); !strings.Contains(out, "it starts by itself when its source address can be used") {
		t.Errorf("a neighbor held for its source:\n%s", out)
	}
}
