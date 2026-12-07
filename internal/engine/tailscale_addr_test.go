package engine

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// The addresses a tailnet assigns to a tailscale interface are the router's
// own, programmed by the runner when the node learns them. The RIB did not
// know: a host route for one of them from any other source went into the
// table over the address's local route, and the withdrawal of that route left
// the address with no route at all. These tests run the engine over a live
// worker, as tailscale_routes_test.go does.

const (
	taAddr4 = "100.100.1.1/32"
	taAddr6 = "fd7a:115c:a1e0::1/128"
	taVia4  = "203.0.113.1"
)

// taGive programs the addresses on the interface and hands them to the engine,
// the two things a node's goroutine does when control assigns them, in the
// order asked for (the engine half runs on a goroutine of its own, so either
// can come first).
func taGive(g *acRig, n *tsNode, engineFirst bool, addrs ...string) {
	id, _ := g.r.IfID(config.LogicalIf{Device: n.name})
	set := tsPrefixes(addrs...)
	if engineFirst {
		g.e.tsBindLearnedAddrs(n, n.addrGen.Add(1), set, nil)
		g.r.SetTailscaleAddrs(id, set)
		return
	}
	g.r.SetTailscaleAddrs(id, set)
	g.e.tsBindLearnedAddrs(n, n.addrGen.Add(1), set, nil)
}

// taAt is the table's routes at the given host addresses, as state() prints
// them.
func taAt(g *acRig, addrs ...string) []string {
	var out []string
	for _, l := range g.state() {
		for _, a := range addrs {
			if strings.HasPrefix(l, "route") && strings.Contains(l, " "+a+" ") {
				out = append(out, l)
			}
		}
	}
	return out
}

func taBGP(t *testing.T, g *acRig) {
	t.Helper()
	if err := g.e.RegisterEphemeral("bgp", 20, 0); err != nil {
		t.Fatal(err)
	}
}

func taAnnounce(t *testing.T, g *acRig, pfx, via string) {
	t.Helper()
	if err := g.e.EphemeralApply("bgp", []EphemeralRoute{{
		Prefix: netip.MustParsePrefix(pfx), NextHop: netip.MustParseAddr(via)}}, false); err != nil {
		t.Fatalf("announce %s: %v", pfx, err)
	}
}

func taWithdraw(t *testing.T, g *acRig, table, pfx string) {
	t.Helper()
	if err := g.e.EphemeralDelete("bgp", table, netip.MustParsePrefix(pfx)); err != nil {
		t.Fatalf("withdraw %s: %v", pfx, err)
	}
}

var taLocal = []string{
	"route 100.100.1.1/32 local if:ts0",
	"route fd7a:115c:a1e0::1/128 local if:ts0",
}

// A host route for the router's own tailnet address, announced by a peer and
// withdrawn again, leaves the address where it was.
func TestTailscaleAddressOutranksARouteForIt(t *testing.T) {
	for _, engineFirst := range []bool{false, true} {
		g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
		n := tsFake(t, g, "ts0")
		taBGP(t, g)
		taGive(g, n, engineFirst, taAddr4, taAddr6)
		acDiff(t, "control: the addresses once learned", taAt(g, taAddr4, taAddr6), taLocal)

		taAnnounce(t, g, taAddr4, taVia4)
		acDiff(t, "a peer announces the router's own tailnet address", taAt(g, taAddr4, taAddr6), taLocal)
		for _, l := range g.selection() {
			if strings.Contains(l, taAddr4) {
				t.Errorf("the RIB selected a route for the router's own address: %s", l)
			}
		}
		taWithdraw(t, g, "main", taAddr4)
		acDiff(t, "the announcement withdrawn", taAt(g, taAddr4, taAddr6), taLocal)
	}
}

// The other order: the route is in the table when the node learns the
// address. The address takes the slot, and gives nothing back to the route
// when the route is withdrawn.
func TestTailscaleAddressTakesTheSlotOfARouteAlreadyThere(t *testing.T) {
	for _, engineFirst := range []bool{false, true} {
		g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
		n := tsFake(t, g, "ts0")
		taBGP(t, g)
		taAnnounce(t, g, taAddr4, taVia4)
		acDiff(t, "control: the route before the address is learned", taAt(g, taAddr4),
			[]string{"route 100.100.1.1/32 static via 203.0.113.1 if0"})

		taGive(g, n, engineFirst, taAddr4, taAddr6)
		acDiff(t, "the address learned over the route", taAt(g, taAddr4, taAddr6), taLocal)
		taWithdraw(t, g, "main", taAddr4)
		acDiff(t, "the route withdrawn", taAt(g, taAddr4, taAddr6), taLocal)
	}
}

// Control reassigns the node's address. The old address is no longer the
// router's: a route for it is a route again, and the new one is protected.
func TestTailscaleAddressReassigned(t *testing.T) {
	const newAddr = "100.100.2.2/32"
	for _, engineFirst := range []bool{false, true} {
		g := tsBoot(t, tsConf([]string{tsIface("ts0", "", "")}, tsDefault))
		n := tsFake(t, g, "ts0")
		taBGP(t, g)
		taGive(g, n, engineFirst, taAddr4)
		taAnnounce(t, g, taAddr4, taVia4)
		taAnnounce(t, g, newAddr, taVia4)
		acDiff(t, "control: before the reassignment", taAt(g, taAddr4, newAddr), []string{
			"route 100.100.1.1/32 local if:ts0",
			"route 100.100.2.2/32 static via 203.0.113.1 if0",
		})

		taGive(g, n, engineFirst, newAddr)
		acDiff(t, "after the reassignment", taAt(g, taAddr4, newAddr), []string{
			"route 100.100.1.1/32 static via 203.0.113.1 if0",
			"route 100.100.2.2/32 local if:ts0",
		})
	}
}

// The address stays the router's through everything that rebuilds the mirror
// set from the configuration: a live commit, and the sync a boot, a revert and
// a port restart run.
func TestTailscaleAddressSurvivesAMirrorResync(t *testing.T) {
	ifs := []string{tsIface("ts0", "", "")}
	g := tsBoot(t, tsConf(ifs, tsDefault))
	n := tsFake(t, g, "ts0")
	taBGP(t, g)
	taGive(g, n, false, taAddr4, taAddr6)

	if err := g.commit(tsConf(ifs, tsDefault+" route 198.51.100.0/24 { next-hop 203.0.113.1; }")); err != nil {
		t.Fatalf("commit: %v", err)
	}
	taAnnounce(t, g, taAddr4, taVia4)
	acDiff(t, "a route for the address after a live commit", taAt(g, taAddr4, taAddr6), taLocal)
	taWithdraw(t, g, "main", taAddr4)

	tsApplyConfig(t, g, tsConf(ifs, tsDefault))
	taAnnounce(t, g, taAddr4, taVia4)
	acDiff(t, "a route for the address after a resync from the config", taAt(g, taAddr4, taAddr6), taLocal)
	taWithdraw(t, g, "main", taAddr4)
	acDiff(t, "and withdrawn", taAt(g, taAddr4, taAddr6), taLocal)
}

// The entry is in the interface's table, and only there.
func TestTailscaleAddressIsLocalInItsOwnTable(t *testing.T) {
	g := tsBoot(t, tsConf([]string{tsIface("ts0", "table red;", "")}, tsDefault, "red"))
	n := tsFake(t, g, "ts0")
	taBGP(t, g)
	taGive(g, n, false, taAddr4)

	// In main the address is somebody else's: a route for it is a route.
	taAnnounce(t, g, taAddr4, taVia4)
	acDiff(t, "the address in the main table", taAt(g, taAddr4), []string{
		"route 100.100.1.1/32 static via 203.0.113.1 if0",
		"route[fib1] 100.100.1.1/32 local if:ts0",
	})
	locals := 0
	for _, tb := range []string{"main", "red"} {
		for _, e := range g.e.rib.Candidates(tb) {
			if e.Prefix != netip.MustParsePrefix(taAddr4) || e.Source != "local" {
				continue
			}
			locals++
			if tb != "red" || e.If.Device != "ts0" {
				t.Errorf("a local entry for the address in table %s on %s", tb, e.If.Device)
			}
		}
	}
	if locals != 1 {
		t.Errorf("%d local entries for the address, want one, in red", locals)
	}

	// And in red a route for it loses to the address.
	if err := g.e.EphemeralApply("bgp", []EphemeralRoute{{Table: "red",
		Prefix: netip.MustParsePrefix(taAddr4), NextHop: netip.MustParseAddr(taVia4)}}, false); err != nil {
		t.Logf("a route in red through a next hop in main is not accepted (%v): nothing to outrank", err)
	}
	if got := taAt(g, taAddr4); len(got) != 2 || got[1] != "route[fib1] 100.100.1.1/32 local if:ts0" {
		t.Errorf("after a route for the address in red: %q", got)
	}
}

// A hand-over that a newer one overtook, or from a node that is no longer the
// interface's, changes nothing. An interface that stops being a tailscale
// interface gives its addresses up.
func TestTailscaleAddressStaleHandOverAndForget(t *testing.T) {
	ifs := []string{tsIface("ts0", "", "")}
	g := tsBoot(t, tsConf(ifs, tsDefault))
	n := tsFake(t, g, "ts0")
	taBGP(t, g)
	taGive(g, n, false, taAddr4)
	taAnnounce(t, g, "100.100.9.9/32", taVia4)
	want := []string{"route 100.100.9.9/32 static via 203.0.113.1 if0"}

	old := n.addrGen.Load()
	n.addrGen.Add(1)
	g.e.tsBindLearnedAddrs(n, old, tsPrefixes("100.100.9.9/32"), nil)
	acDiff(t, "after an overtaken hand-over", taAt(g, "100.100.9.9/32"), want)

	stranger := &tsNode{name: "ts0"}
	stranger.cfg.Store(n.conf())
	g.e.tsBindLearnedAddrs(stranger, stranger.addrGen.Add(1), tsPrefixes("100.100.9.9/32"), nil)
	acDiff(t, "after a hand-over from a node that is not the interface's", taAt(g, "100.100.9.9/32"), want)

	// The interface leaves the configuration. Its address is a destination
	// like any other from then on.
	taAnnounce(t, g, taAddr4, taVia4)
	// A commit syncs the mirrors before it stops the node: the set for a
	// config without the interface must not name it.
	gone := tsParse(t, tsConf(nil, tsDefault)).Effective()
	g.e.mu.Lock()
	for _, e := range g.e.mirrorsLocked(gone) {
		if e.If.Device == "ts0" {
			t.Errorf("the mirror set of a config without ts0 has %s on it", e.Prefix)
		}
	}
	g.e.mu.Unlock()
	tsDrop(g, "ts0")
	tsApplyConfig(t, g, tsConf(nil, tsDefault))
	g.e.mu.Lock()
	left := len(g.e.tsAddrs)
	g.e.mu.Unlock()
	if left != 0 {
		t.Errorf("%d interface(s) still have tailnet addresses recorded after the interface left the config", left)
	}
	found := false
	for _, l := range g.selection() {
		if strings.Contains(l, taAddr4) {
			found = true
		}
	}
	if !found {
		t.Error("the route for the address is not selected after the interface left the config")
	}
}
