package engine

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// tsOwnAddrs programs ts0's own tailnet addresses, as the node does once the
// control plane has assigned them.
func tsOwnAddrs(t *testing.T, g *acRig) {
	t.Helper()
	id, ok := g.r.IfID(config.LogicalIf{Device: "ts0"})
	if !ok {
		t.Fatal("ts0 has no interface id")
	}
	g.r.SetTailscaleAddrs(id, []netip.Prefix{
		netip.MustParsePrefix("100.81.117.12/32"),
		netip.MustParsePrefix("fd7a:115c:a1e0::12/128"),
	})
}

// tsLocalLines is the local entries of a state listing: the addresses the
// router answers for, per table.
func tsLocalLines(g *acRig) []string {
	var out []string
	for _, l := range g.state() {
		if strings.Contains(l, " local ") {
			out = append(out, l)
		}
	}
	return out
}

// TestTailscaleTableMoveTakesTheRoutersOwnAddress: the address the tailnet
// assigned to the router is a local address in the table its interface is
// bound to, and a commit that moves the interface to another table moves it.
//
// It did not. The rebind moved the configured addresses and knew nothing of
// the assigned one, which stayed a local address of the old table. In the new
// table the address then matched the tailnet range, a route back into the
// tunnel: every packet a peer sent to the router itself was sent back to the
// peer, and a BGP session across the tunnel went down until the node restarted.
func TestTailscaleTableMoveTakesTheRoutersOwnAddress(t *testing.T) {
	inMain := tsConf([]string{tsIface("ts0", "", "")}, tsDefault, "cust")
	inCust := tsConf([]string{tsIface("ts0", "table cust;", "")}, tsDefault, "cust")
	boot := func(text string) []string {
		b := tsBoot(t, text)
		tsOwnAddrs(t, b)
		return tsLocalLines(b)
	}
	mainLocal, custLocal := boot(inMain), boot(inCust)
	if strings.Join(mainLocal, "\n") == strings.Join(custLocal, "\n") {
		t.Fatal("the two configurations boot to the same local addresses: this test cannot see a move")
	}
	if !strings.Contains(strings.Join(mainLocal, "\n"), "100.81.117.12/32") ||
		!strings.Contains(strings.Join(mainLocal, "\n"), "fd7a:115c:a1e0::12/128") {
		t.Fatalf("the router's tailnet addresses are not local addresses at boot:\n%s",
			strings.Join(mainLocal, "\n"))
	}

	g := tsBoot(t, inMain)
	tsOwnAddrs(t, g)
	acDiff(t, "local addresses before the move", tsLocalLines(g), mainLocal)
	for i, step := range []struct {
		text  string
		local []string
	}{{inCust, custLocal}, {inMain, mainLocal}, {inCust, custLocal}} {
		if err := g.e.SetCandidate(step.text); err != nil {
			t.Fatalf("move %d: candidate: %v", i, err)
		}
		res, err := g.e.Commit(CommitOpts{Comment: "t"})
		if err != nil {
			t.Fatalf("move %d: %v", i, err)
		}
		if !res.Committed {
			t.Fatalf("move %d changed nothing", i)
		}
		for _, c := range res.Changes {
			if c.PortRestart {
				t.Fatalf("move %d restarted the ports (%v): the test meant a live rebind", i, c)
			}
		}
		acDiff(t, fmt.Sprintf("local addresses after move %d", i), tsLocalLines(g), step.local)
	}
}
