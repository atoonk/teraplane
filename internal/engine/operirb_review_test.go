package engine

import (
	"github.com/atoonk/teraplane/internal/wire"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// More cases for the irb's loss stamp: each has the worker learn a neighbor
// on an irb unit as a learner that is up to date would (stamped with what the
// workers were last given), does something to the domain, and asks whether
// the neighbor is still used.

// irbLearnStamped is irbLearn stamped with the unit's stamp as last fed.
func irbLearnStamped(t *testing.T, g *acRig, unit uint16) func() bool {
	t.Helper()
	id, ok := g.r.IfID(irbUnit(unit))
	if !ok {
		t.Fatal("no BVI")
	}
	ev := dataplane.NeighborEvent{IfID: id, IP4: 0x0a320002, MAC: [6]byte{2, 1, 2, 3, 4, 5}, State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute), LossRev: irbFedRev(g, unit)}
	dest := uint32(0xcb007101)
	if unit == 5 {
		ev.IP4 = 0x0a3c0002
		dest += 256
	}
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.ApplyNeighborEvent(ev) })
	check := func() bool {
		t.Helper()
		var l dataplane.LookupExplain
		g.r.Exec(func(dp *dataplane.Dataplane) { l = dp.ExplainLookup4(0, dest) })
		if l.Plen != 24 || l.IfID != id {
			t.Fatalf("bad route %+v, expected id=%d", l, id)
		}
		t.Logf("irb.%d ifID=%d rev=%d resolved=%v mac=%x", unit, id, irbFedRev(g, unit), l.Resolved, l.NeighborMAC)
		return l.Resolved
	}
	if !check() {
		t.Fatal("learn failed")
	}
	return check
}

// irbWorkerLearn has the worker learn 10.50.0.2 on interface id as it would
// from an ARP packet there: stamped with what it applied last.
func irbWorkerLearn(dp *dataplane.Dataplane, id uint16) {
	dp.ApplyNeighborEvent(dataplane.NeighborEvent{IfID: id, IP4: 0x0a320002, MAC: [6]byte{2, 6, 7, 8, 9, 10},
		State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute), LossRev: dp.LossApplied(id)})
}

// A static VXLAN domain whose VNI changes, or whose remote is replaced by
// another, forgets the irb's neighbors: they may have been behind what went.
// One that only gains a remote keeps them.
func TestOperIRBStaticVXLANChangeForgets(t *testing.T) {
	for _, mode := range []string{"vni", "remote", "add", "local"} {
		t.Run(mode, func(t *testing.T) {
			text := func(b bool) string { return replaceOnce(t, irbEVPNOf(t)(b), "evpn;", "remote 198.51.100.2;") }
			g := irbPairRigOf(t, text)
			g.r.SetBridgeVXLAN(g.e.active.Load().Effective, "bd2")
			g.operSet()
			check := irbLearnStamped(t, g, 5)
			s := text(true)
			switch mode {
			case "vni":
				s = replaceOnce(t, s, "5000", "5001")
			case "remote":
				s = replaceOnce(t, s, "100.2;", "100.3;")
			case "add":
				s = replaceOnce(t, s, "100.2;", "100.2; remote 198.51.100.3;")
			case "local":
				s = strings.ReplaceAll(s, "198.51.100.1", "198.51.100.9") // the local address, and a's
			}
			if err := g.commit(s); err != nil {
				t.Fatal(err)
			}
			if check() != (mode == "add") {
				t.Error("wrong neighbor retention after tunnel change")
			}
		})
	}
}

// A unit that is removed, unbound or renamed away and comes back forgets
// what was learned before, a late event from then included.
func TestOperIRBUnitBackForgetsLateLearn(t *testing.T) {
	for _, mode := range []string{"remove", "unbind", "rename"} {
		t.Run(mode, func(t *testing.T) {
			g := irbPairRig(t)
			g.operSet()
			check := irbLearnStamped(t, g, 0)
			id, _ := g.r.IfID(irbUnit(0))
			ev := dataplane.NeighborEvent{IfID: id, IP4: 0x0a320002, MAC: [6]byte{2, 1, 2, 3, 4, 5}, State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute), LossRev: irbFedRev(g, 0)}
			s := replaceOnce(t, irbPairBound(), "l3-interface irb.0;", "")
			if mode == "remove" {
				s = replaceOnce(t, s, "unit 0 { address 10.50.0.1/24; }", "")
				s = replaceOnce(t, s, "route 203.0.113.0/24 { next-hop 10.50.0.2; }", "")
			}
			s = replaceOnce(t, s, "bridge-domain bd1;", "bridge-domain bd2;")
			if mode == "rename" {
				s = replaceOnce(t, irbPairBound(), "unit 0 {", "unit 9 {")
				s = replaceOnce(t, s, "l3-interface irb.0;", "l3-interface irb.9;")
			}
			if err := g.commit(s); err != nil {
				t.Fatal(err)
			}
			g.operSet(config.LogicalIf{Device: "b"})
			g.operSet()
			if err := g.commit(irbPairBound()); err != nil {
				t.Fatal(err)
			}
			check()
			g.r.Exec(func(dp *dataplane.Dataplane) { t.Log("worker", dp.LossApplied(id)); dp.ApplyNeighborEvent(ev) })
			if check() {
				t.Error("kept old neighbor event after loss")
			}
		})
	}
}

// A second loss of a disabled member is a loss.
func TestOperIRBDisabledMemberSecondLoss(t *testing.T) {
	irbUnrated(t) // the stamp rule, not its rate (operirb_rate_test.go)
	g := irbPairRig(t)
	g.operSet()
	if err := g.commit(strings.Replace(irbPairBound(), "b { driver afpacket;", "b { driver afpacket; link-follow disable;", 1)); err != nil {
		t.Fatal(err)
	}
	g.operSet(config.LogicalIf{Device: "b"})
	check := irbLearnStamped(t, g, 0)
	irbCoalesced(g, map[string]uint64{"b": 2})
	if check() {
		t.Error("missed second loss")
	}
}

// Two members that trade domains in a commit: a neighbor learned on irb.0
// while the steps move them, or while a commit that fails is undone, is
// forgotten once the commit (or its undoing) is done.
func TestOperIRBMemberSwapForgetsLearnDuringCommit(t *testing.T) {
	for _, mode := range []string{"apply", "reject", "control"} {
		t.Run(mode, func(t *testing.T) {
			text := func(b bool) string {
				return replaceOnce(t, irbPairOf(b), "linux-cp on; address 198.51.100.1/24; vlan 30 { bridge-domain bd2; }", "bridge-domain bd2;")
			}
			g := irbPairRigOf(t, text)
			g.r.SetBridge("a", 0, "bd2")
			g.operSet()
			id, _ := g.r.IfID(irbUnit(0))
			check := irbLearnStamped(t, g, 0)
			s := strings.NewReplacer("bridge-domain bd1;", "bridge-domain bd2;", "bridge-domain bd2;", "bridge-domain bd1;").Replace(text(true))
			if mode == "reject" {
				s = acBadGeo + s
			}
			injected := false
			n := 0
			g.r.SetTestBridgeHook(func(dev string, _ wire.VLAN, bridge string) {
				n++
				g.r.Exec(func(dp *dataplane.Dataplane) {
					t.Logf("SetBridge %s -> %s, bd1 ports=%v worker stamp=%d", dev, bridge, dp.BridgePorts(g.r.BdIDs["bd1"]), dp.LossApplied(id))
					if (mode == "apply" && n == 1) || (mode == "reject" && n == 3) {
						injected = true
						irbWorkerLearn(dp, id)
					}
				})
			})
			defer g.r.SetTestBridgeHook(nil)
			err := g.commit(s)
			if mode == "reject" {
				if err == nil || !strings.Contains(err.Error(), "geoip") {
					t.Fatal(err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if !injected && mode != "control" {
				t.Fatal("no event")
			}
			if check() {
				t.Error("neighbor from previous membership survived")
			}
		})
	}
}

// Detached, a VLAN unit added to a domain reads its port as the last sync
// that followed the runner read it: down here, so the irb stays down.
func TestOperIRBDetachedNewUnitReadsLastLinks(t *testing.T) {
	g := irbPairRig(t)
	g.operSet(config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"})
	g.irbWant("down", false, false)
	g.e.mu.Lock()
	g.e.operDetachLocked()
	g.e.mu.Unlock()
	s := replaceOnce(t, irbPairBound(), "vlan 30 {", "vlan 31 { bridge-domain bd1; } vlan 30 {")
	if err := g.commit(s); err != nil {
		t.Fatal(err)
	}
	g.irbWant("after add", false, false)
}

// A gateway handed from one domain to another, by a swap of the members or
// by a rename of the unit, forgets the old domain's neighbors.
func TestOperIRBGatewayHandoffForgetsOldDomain(t *testing.T) {
	for _, mode := range []string{"swap", "same", "swap-stamped", "absent"} {
		t.Run(mode, func(t *testing.T) {
			text := func(b bool) string {
				return replaceOnce(t, irbPairOf(b), "linux-cp on; address 198.51.100.1/24; vlan 30 { bridge-domain bd2; }", "bridge-domain bd2;")
			}
			g := irbPairRigOf(t, text)
			g.r.SetBridge("a", 0, "bd2")
			g.operSet()
			if mode == "swap-stamped" {
				g.operSet(config.LogicalIf{Device: "b"})
				g.operSet()
			}
			check := irbLearnStamped(t, g, 0)
			s := text(true)
			if mode != "same" {
				s = strings.NewReplacer("bridge-domain bd1;", "bridge-domain bd2;", "bridge-domain bd2;", "bridge-domain bd1;").Replace(s)
			}
			if mode == "absent" {
				off := replaceOnce(t, s, "l3-interface irb.0;", "")
				off = replaceOnce(t, off, "unit 0 { address 10.50.0.1/24; }", "")
				off = replaceOnce(t, off, "route 203.0.113.0/24 { next-hop 10.50.0.2; }", "")
				if err := g.commit(off); err != nil {
					t.Fatal(err)
				}
				s = text(true)
			} else {
				s = replaceOnce(t, s, "unit 0 {", "unit 9 {")
				s = replaceOnce(t, s, "l3-interface irb.0;", "l3-interface irb.9;")
			}
			if err := g.commit(s); err != nil {
				t.Fatal(err)
			}
			if check() && mode != "same" {
				t.Error("MAC on old bd1 survived transfer")
			}
		})
	}
}

// Two irb units in ECMP: a member's flap forgets its own unit's neighbors
// and not the other's, and the route keeps both legs while each unit is up.
func TestOperIRBECMPForgetsOnlyItsUnit(t *testing.T) {
	g := irbPairRigOf(t, func(bound bool) string {
		return replaceOnce(t, irbPairOf(bound), "table main {", "table main { route 192.0.2.0/24 { next-hop 10.50.0.2; next-hop 10.60.0.2; }")
	})
	g.operSet()
	c0, c5 := irbLearnStamped(t, g, 0), irbLearnStamped(t, g, 5)
	count := func(want int) {
		t.Helper()
		for _, ri := range g.r.Routes("main") {
			if !ri.V6 && ri.Prefix4 == 0xc0000200 && ri.Plen == 24 {
				if want == 2 && (len(ri.Paths) != 2 || ri.Paths[0].IfID == ri.Paths[1].IfID) {
					t.Fatalf("bad ECMP %+v", ri)
				}
				if want == 1 && len(ri.Paths) > 1 {
					t.Fatalf("both legs still present %+v", ri)
				}
				return
			}
		}
		t.Fatal("route gone")
	}
	count(2)
	irbCoalesced(g, map[string]uint64{"b": 100})
	if c0() || !c5() {
		t.Error("wrong flush")
	}
	count(2)
	irbCoalesced(g, map[string]uint64{"b": 101}, config.LogicalIf{Device: "b"})
	count(1)
	irbCoalesced(g, map[string]uint64{"b": 101})
	count(2)
}

// A member that is down, learns while it waits (an up hold), and is lost
// again before routing uses it: the second loss forgets what was learned.
func TestOperIRBLossInUpHoldForgetsLearned(t *testing.T) {
	irbUnrated(t) // the stamp rule, not its rate (operirb_rate_test.go)
	for _, mode := range []string{"normal", "disable", "control"} {
		t.Run(mode, func(t *testing.T) {
			g := irbPairRig(t)
			g.operSet()
			if mode == "disable" {
				if err := g.commit(strings.Replace(irbPairBound(), "b { driver afpacket;", "b { driver afpacket; link-follow disable;", 1)); err != nil {
					t.Fatal(err)
				}
			}
			g.operSet(config.LogicalIf{Device: "b"})
			id, _ := g.r.IfID(irbUnit(0))
			g.r.Exec(func(dp *dataplane.Dataplane) {
				irbWorkerLearn(dp, id)
				if _, ok := dp.LookupNeighbor(id, 0x0a320002); !ok {
					t.Error("no learn")
				}
			})
			rev := uint64(2)
			if mode == "control" {
				rev = 1
			}
			irbCoalesced(g, map[string]uint64{"b": rev})
			g.r.Exec(func(dp *dataplane.Dataplane) {
				l := dp.ExplainLookup4(0, 0xcb007101)
				if l.Resolved && mode != "control" {
					t.Error("stale across second loss")
				}
				if !l.Resolved && mode == "control" {
					t.Error("forgot with no loss")
				}
			})
		})
	}
}

// An irb's new stamp is past every port's stamp read in the same view,
// whichever order the interfaces are walked in.
func TestOperIRBStampPastLinksInAnyOrder(t *testing.T) {
	irbUnrated(t) // the stamp rule, not its rate (operirb_rate_test.go)
	g := irbPairRig(t)
	g.operSet()
	lag := 0
	for i := uint64(1); i <= 50; i++ {
		irbCoalesced(g, map[string]uint64{"a": i * 100, "b": i*100 - 1})
		if irbFedRev(g, 0) <= i*100 {
			lag++
		}
	}
	if lag != 0 {
		t.Errorf("same sample stamp not above unrelated link: %d/50", lag)
	}
}
