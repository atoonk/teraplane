package main

import (
	"bytes"
	"strings"
	"testing"
	"text/tabwriter"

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
	if !strings.Contains(out, "EXCEEDED") || strings.Contains(out, "-- ok") {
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
