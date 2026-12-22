package engine

import (
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
)

// A reconcile can fail in part: the filters install and then a peer cannot
// be added, or the other way round. The next commit reconciles from the
// configuration that stood, as for any other change: what it undoes is
// undone, and later redistributed routes are not held up by the failure.

// partialText is the router at 10.0.0.1 with one peer, 10.0.0.2, exporting
// to it what permit allows, and the given extra neighbors and statics.
func partialText(permit, peers, routes string) string {
	return `interfaces { a { driver afpacket; address 10.0.0.1/24; } b { driver afpacket; } }
routing {
 table main { route 198.18.1.0/24 { discard; } ` + routes + ` }
 bgp { local-as 65000; router-id 10.0.0.1; redistribute static; filter all { permit ` + permit + `; }
  neighbor 10.0.0.2 { peer-as 65002; export all; } ` + peers + ` }
}`
}

func partialBoot(t *testing.T, text string) *acRig {
	t.Helper()
	g := acBoot(t, text)
	g.e.mu.Lock()
	err := g.e.enableHostStackLocked([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("10.0.0.2/24")}, 1500, slog.Default(), false)
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.e.StartBGP(slog.Default()); err != nil {
		t.Fatal(err)
	}
	return g
}

// partialCommit commits text; a BGP fault is a problem of the commit, not
// its failure. A later commit may repeat an earlier fault's warning (filters
// that are still the previous ones), so it is not checked for here.
func partialCommit(t *testing.T, g *acRig, text string) {
	t.Helper()
	partialCommitResult(t, g, text)
}

// faultyCommit commits text with a fault set, and requires the commit to
// report it: a fault that never fired would leave the test proving nothing.
func faultyCommit(t *testing.T, g *acRig, text string) {
	t.Helper()
	if hit := partialCommitResult(t, g, text); !hit {
		t.Fatal("the injected fault did not reach the commit: nothing was refused")
	}
}

func partialCommitResult(t *testing.T, g *acRig, text string) (injected bool) {
	t.Helper()
	if err := g.e.SetCandidate(text); err != nil {
		t.Fatal(err)
	}
	res, err := g.e.Commit(CommitOpts{})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "injected") {
			injected = true
		}
	}
	return injected
}

const partialPeers = `neighbor 10.0.0.3 { peer-as 65003; export all; } neighbor 10.0.0.4 { peer-as 65004; export all; }`

// The commit that relaxes the export and adds a peer installs the export but
// not the peer. Going back to the earlier configuration narrows the export
// again: the peer loses the prefix only the relaxed export let through.
func TestRollbackAfterAPartialReconcileWithdrawsTheDeniedPrefix(t *testing.T) {
	const target = "203.0.113.0/24"
	old := partialText("198.18.1.0/24 orlonger", "", "route "+target+" { discard; }")
	g := partialBoot(t, old)
	ip, p := netip.MustParseAddr, netip.MustParsePrefix
	g.e.mu.Lock()
	stk := g.e.host
	g.e.mu.Unlock()
	peer, err := bgp.Start(&config.BGPConfig{LocalAS: 65002, RouterID: ip("10.0.0.2"),
		Filters:   map[string]*config.BGPFilter{"all": {Rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("0.0.0.0/0"), Match: "orlonger"}}}},
		Neighbors: map[netip.Addr]*config.BGPNeighbor{ip("10.0.0.1"): {PeerAS: 65000, Import: []string{"all"}}}},
		[]netip.Prefix{p("10.0.0.2/24")}, stk, slog.Default(), func([]bgp.Route) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peer.Stop)
	has := func(s string) bool {
		for _, r := range peer.AdjRIB("10.0.0.1", false) {
			if r.Prefix.String() == s {
				return true
			}
		}
		return false
	}
	wait := func(s string) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); !has(s); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the peer never had %s: %v", s, peer.AdjRIB("10.0.0.1", false))
			}
		}
	}
	wait("198.18.1.0/24")
	if has(target) {
		t.Fatalf("the narrow export let %s through", target)
	}
	bgp.FailNextPeerAdd(ip("10.0.0.3"))
	faultyCommit(t, g, partialText("0.0.0.0/0 orlonger", "neighbor 10.0.0.3 { peer-as 65003; export all; }", "route "+target+" { discard; }"))
	wait(target) // the relaxed export is in
	partialCommit(t, g, old)
	g.e.mu.Lock()
	err = g.e.bgpMgrs["main"].Announce(p("198.18.1.1/32"), netip.IPv4Unspecified())
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	wait("198.18.1.1/32") // everything sent before it has arrived
	if has(target) {
		t.Fatalf("after going back to the narrow export the peer still has %s", target)
	}
}

// The commit that adds two peers adds one; going back to the earlier
// configuration removes it again.
func TestRollbackAfterAPartialReconcileRemovesTheAddedPeer(t *testing.T) {
	old := partialText("0.0.0.0/0 orlonger", "", "")
	g := partialBoot(t, old)
	bgp.FailNextPeerAdd(netip.MustParseAddr("10.0.0.3"))
	faultyCommit(t, g, partialText("0.0.0.0/0 orlonger", partialPeers, ""))
	partialCommit(t, g, old)
	if s := g.e.BGPSessions(); len(s) != 1 || s[0].Address != "10.0.0.2" {
		t.Fatalf("after going back the speaker has peers %+v, want 10.0.0.2 alone", s)
	}
}

// One reconcile that failed, once, in a peer or in the filters: a static
// route a later commit adds is originated all the same.
func TestAOneOffReconcileFailureDoesNotHoldUpRedistribution(t *testing.T) {
	for _, fault := range []string{"peer", "filters"} {
		t.Run(fault, func(t *testing.T) {
			g := partialBoot(t, partialText("0.0.0.0/0 orlonger", "neighbor 10.0.0.5 { peer-as 65005; export all; }", ""))
			next := partialText("0.0.0.0/0 orlonger", partialPeers, "")
			if fault == "peer" {
				bgp.FailNextPeerAdd(netip.MustParseAddr("10.0.0.3"))
			} else {
				bgp.FailNextPolicyBuild()
				next = partialText("198.18.0.0/16 orlonger", "", "")
			}
			faultyCommit(t, g, next)
			time.Sleep(2300 * time.Millisecond) // past a first retry
			partialCommit(t, g, strings.Replace(next, "table main {", "table main { route 198.18.2.0/24 { discard; }", 1))
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				g.e.mu.Lock()
				held, _ := g.e.bgpMgrs["main"].Originated()
				g.e.mu.Unlock()
				if len(held) == 2 {
					return
				}
				if time.Now().After(end) {
					t.Fatalf("the speaker originates %v, want 198.18.1.0/24 and the new 198.18.2.0/24", held)
				}
			}
		})
	}
}
