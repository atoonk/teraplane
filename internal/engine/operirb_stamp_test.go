package engine

import (
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// irbFedRev is the loss stamp the workers were last given for an irb unit.
func irbFedRev(g *acRig, unit uint16) uint64 {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	return g.e.operFed[irbUnit(unit)].LossRev
}

// irbLearn has the worker learn a neighbor on an irb unit (irb.0:
// 10.50.0.2, irb.5: 10.60.0.2), from a learner that has seen every cleanup
// so far, and returns a check of whether the static through it still
// resolves to it.
func irbLearn(t *testing.T, g *acRig, unit uint16) func() bool {
	t.Helper()
	id, ok := g.r.IfID(irbUnit(unit))
	if !ok {
		t.Fatalf("irb.%d has no interface", unit)
	}
	ip, dest := uint32(0x0a320002), uint32(0xcb007101) // 10.50.0.2, 203.0.113.1
	if unit == 5 {
		ip, dest = 0x0a3c0002, 0xcb007201 // 10.60.0.2, 203.0.114.1
	}
	ev := dataplane.NeighborEvent{IfID: id, IP4: ip, MAC: [6]byte{2, 1, 2, 3, 4, 5},
		State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute), LossRev: math.MaxUint64}
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.ApplyNeighborEvent(ev) })
	check := func() bool {
		t.Helper()
		var l dataplane.LookupExplain
		g.r.Exec(func(dp *dataplane.Dataplane) { l = dp.ExplainLookup4(0, dest) })
		if l.Plen != 24 || l.IfID != id {
			t.Fatalf("irb.%d: lookup %+v, want the /24 via interface %d", unit, l, id)
		}
		return l.Resolved
	}
	if !check() {
		t.Fatal("the neighbor was not learned")
	}
	return check
}

// irbCoalesced is one sync that reads lost and down: what happened since the
// last one was not seen by any.
func irbCoalesced(g *acRig, lost map[string]uint64, down ...config.LogicalIf) {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	g.e.operLinksOf = operLossView(lost, down...)
	g.e.operSyncLocked(g.e.active.Load().Effective)
}

// irbEVPNOf is irbPairOf with bd2 extended only by EVPN.
func irbEVPNOf(t *testing.T) func(bool) string {
	return func(bound bool) string {
		s := replaceOnce(t, irbPairOf(bound), "bd2 {", "bd2 { vxlan { vni 5000; local 198.51.100.1; evpn; }")
		return replaceOnce(t, s, " vlan 30 { bridge-domain bd2; }", "")
	}
}

func evpnDomain(addrs ...string) map[string]runner.LcpEVPNDomain {
	d := runner.LcpEVPNDomain{Tunnels: map[netip.Addr]bool{}}
	for _, a := range addrs {
		d.Tunnels[netip.MustParseAddr(a)] = true
	}
	return map[string]runner.LcpEVPNDomain{"bd2": d}
}

// With two members in bd1 (a and b), the irb forgets its neighbors when a
// member is lost, seen or not, and also when the other stays up: the unit
// cannot tell which member a neighbor was learned through (deriveIRB).
func TestOperIRBLastMemberLoss(t *testing.T) {
	irbUnrated(t) // the stamp rule, not its rate (operirb_rate_test.go)
	for _, tc := range []string{"other-down", "other-up", "both-flap", "visible-loss"} {
		t.Run(tc, func(t *testing.T) {
			g := irbPairRigOf(t, func(bound bool) string {
				return replaceOnce(t, irbPairOf(bound), "linux-cp on; address 198.51.100.1/24; vlan 30 { bridge-domain bd2; }", "bridge-domain bd1;")
			})
			g.r.SetBridge("a", 0, "bd1")
			a, b := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"}
			g.operSet()
			if tc != "other-up" {
				g.operSet(a) // a down (stamp 1) from here on
			}
			check := irbLearn(t, g, 0)
			switch tc {
			case "other-down": // b, the last one up, lost and back
				irbCoalesced(g, map[string]uint64{"a": 1, "b": 2}, a)
			case "other-up": // b lost and back, a up all along
				irbCoalesced(g, map[string]uint64{"b": 2})
			case "both-flap":
				irbCoalesced(g, map[string]uint64{"a": 3, "b": 2}, a)
			case "visible-loss":
				g.operSet(a, b)
				g.operSet(a)
			}
			if kept := check(); kept {
				t.Errorf("neighbor kept %v after %s", kept, tc)
			}
		})
	}
}

// The irb's stamp is kept by its name for the life of the engine: a commit
// that would remove the unit and is undone, or one that unbinds it and one
// that binds it again, leaves the next loss stamped past whatever the
// workers applied.
func TestOperIRBStampSurvivesCommits(t *testing.T) {
	for _, how := range []string{"reject", "rebind", "control"} {
		t.Run(how, func(t *testing.T) {
			g := irbPairRig(t)
			g.operSet()
			// b to bd2 and back: irb.0 emptied and stamped.
			move := replaceOnce(t, irbPairBound(), "b { driver afpacket; bridge-domain bd1; }", "b { driver afpacket; bridge-domain bd2; }")
			if err := g.commit(move); err != nil {
				t.Fatal(err)
			}
			if err := g.commit(irbPairBound()); err != nil {
				t.Fatal(err)
			}
			g.irbWant("back", true, true)
			then := irbFedRev(g, 0)
			if then == 0 {
				t.Fatal("irb.0 was emptied and not stamped")
			}
			unbound := replaceOnce(t, irbPairBound(), "l3-interface irb.0;", "")
			switch how {
			case "reject":
				unbound = replaceOnce(t, unbound, "unit 0 { address 10.50.0.1/24; }", "")
				unbound = replaceOnce(t, unbound, "route 203.0.113.0/24 { next-hop 10.50.0.2; }", "")
				if err := g.commit(acBadGeo + unbound); err == nil || !strings.Contains(err.Error(), "geoip") {
					t.Fatalf("expected the geoip failure, got %v", err)
				}
			case "rebind":
				if err := g.commit(unbound); err != nil {
					t.Fatal(err)
				}
				if err := g.commit(irbPairBound()); err != nil {
					t.Fatal(err)
				}
			}
			g.irbWant("restored", true, true)
			if now := irbFedRev(g, 0); now < then {
				t.Fatalf("irb.0 stamp went back from %d to %d", then, now)
			}
			check := irbLearn(t, g, 0)
			irbCoalesced(g, map[string]uint64{"b": 1}) // b, its only member, lost and back
			if check() {
				t.Error("neighbor kept after the last member's loss")
			}
		})
	}
}

// What a member's link did is evidence whatever `link-follow disable` says,
// on the member or on the irb: a loss is not consumed by a commit that
// disables it and is undone, nor hidden while it is disabled.
func TestOperIRBDisableKeepsEvidence(t *testing.T) {
	for _, how := range []string{"reject", "parent-reject", "ordinary", "enable", "parent-enable"} {
		t.Run(how, func(t *testing.T) {
			g := irbPairRig(t)
			g.operSet()
			check := irbLearn(t, g, 0)
			off := replaceOnce(t, irbPairBound(), "b { driver afpacket;", "b { driver afpacket; link-follow disable;")
			if strings.HasPrefix(how, "parent-") {
				off = replaceOnce(t, irbPairBound(), "    irb {", "    irb { link-follow disable;")
			}
			if strings.HasSuffix(how, "enable") {
				if err := g.commit(off); err != nil {
					t.Fatal(err)
				}
			}
			// b, irb.0's only member, lost and back, read first by the
			// commit below.
			g.e.mu.Lock()
			g.e.operLinksOf = operLossView(map[string]uint64{"b": 1})
			g.e.mu.Unlock()
			if strings.HasSuffix(how, "reject") {
				if err := g.commit(acBadGeo + off); err == nil || !strings.Contains(err.Error(), "geoip") {
					t.Fatalf("expected the geoip failure, got %v", err)
				}
			}
			irbCoalesced(g, map[string]uint64{"b": 1})
			if strings.HasSuffix(how, "enable") {
				if err := g.commit(irbPairBound()); err != nil {
					t.Fatal(err)
				}
			}
			if check() {
				t.Error("neighbor kept after its only member's loss")
			}
		})
	}
}

// A disabled member is eligible whatever its link reads, and its link is
// still the evidence: when it is the domain's only way in, its unseen flap
// stamps the irb.
func TestOperIRBDisabledMemberFlap(t *testing.T) {
	g := irbPairRig(t)
	if err := g.commit(replaceOnce(t, irbPairBound(), "b { driver afpacket;", "b { driver afpacket; link-follow disable;")); err != nil {
		t.Fatal(err)
	}
	g.operSet()
	before := irbFedRev(g, 0)
	irbCoalesced(g, map[string]uint64{"b": 7})
	g.irbWant("b flapped", true, true)
	if after := irbFedRev(g, 0); after <= before {
		t.Fatalf("irb.0 stamp %d -> %d: its only member flapped", before, after)
	}
	// Down while disabled: eligible, stamped once, and not again.
	irbCoalesced(g, map[string]uint64{"b": 8}, config.LogicalIf{Device: "b"})
	down := irbFedRev(g, 0)
	irbCoalesced(g, map[string]uint64{"b": 8}, config.LogicalIf{Device: "b"})
	g.irbWant("b down, disabled", true, true)
	if again := irbFedRev(g, 0); again != down {
		t.Fatalf("irb.0 stamped again (%d -> %d) with nothing new", down, again)
	}
}

// The last remote VTEP withdrawn and a new one learned before the engine
// reads either still forgets the irb's neighbors.
func TestOperIRBEVPNWithdrawAndRelearn(t *testing.T) {
	g := irbPairRigOf(t, irbEVPNOf(t))
	g.operSet()
	e := g.e
	settle := func() {
		vrWait(t, "settle", func() bool { e.mu.Lock(); defer e.mu.Unlock(); return !e.operPending.Load() })
	}
	e.noteEVPNTunnels(evpnDomain("192.0.2.1"))
	settle()
	check := irbLearn(t, g, 5)
	e.noteEVPNTunnels(evpnDomain("192.0.2.1", "192.0.2.2"))
	settle()
	if !check() {
		t.Fatal("a second VTEP forgot the neighbors")
	}
	e.mu.Lock() // both before the sync reads
	e.noteEVPNTunnels(nil)
	e.noteEVPNTunnels(evpnDomain("192.0.2.2"))
	e.mu.Unlock()
	settle()
	if check() {
		t.Error("neighbor kept across the last VTEP's withdrawal")
	}
}

// Detached, a commit's sync reads EVPN as it was when the runner was last
// followed, as it reads the links.
func TestOperIRBDetachedEVPNFrozen(t *testing.T) {
	cfg := irbEVPNOf(t)
	g := irbPairRigOf(t, cfg)
	g.operSet()
	e := g.e
	e.mu.Lock()
	if e.operFed[irbUnit(5)].Eligible {
		e.mu.Unlock()
		t.Fatal("irb.5 up with nothing learned")
	}
	e.operDetachLocked()
	e.noteEVPNTunnels(evpnDomain("192.0.2.1"))
	e.mu.Unlock()
	if err := g.commit(replaceOnce(t, cfg(true), "route 203.0.113.0/24", "route 203.0.115.0/24")); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	up := e.operFed[irbUnit(5)].Eligible
	e.mu.Unlock()
	if up {
		t.Fatal("detached: irb.5 brought up by a VTEP learned after the detach")
	}
	e.mu.Lock()
	e.operAttachLocked(g.r)
	e.operSyncLocked(e.active.Load().Effective)
	up = e.operFed[irbUnit(5)].Eligible
	e.mu.Unlock()
	if !up {
		t.Fatal("attached again: irb.5 still down with a VTEP learned")
	}
}

// A commit that is undone leaves the irb as it was, and a detached sync
// reads the links as they were last read, not as the runner has them now.
func TestOperIRBUndoAndDetached(t *testing.T) {
	g := irbPairRig(t)
	b := config.LogicalIf{Device: "b"}
	g.operSet(b)
	g.operSet()
	old := irbFedRev(g, 0)
	bad := replaceOnce(t, irbPairBound(), "    irb {", "    irb { link-follow disable;")
	if err := g.commit(acBadGeo + bad); err == nil || !strings.Contains(err.Error(), "geoip") {
		t.Fatalf("expected the geoip failure, got %v", err)
	}
	g.irbWant("undone", true, true)
	if now := irbFedRev(g, 0); now != old {
		t.Fatalf("irb.0 stamp %d -> %d after a commit that was undone", old, now)
	}
	g.e.mu.Lock()
	g.e.operDetachLocked()
	g.e.operLinksOf = operView(b)
	g.e.syncConnectedLocked(g.e.active.Load().Effective)
	g.e.mu.Unlock()
	g.irbWant("detached", true, true)
}

// The irb's stamp only grows, whatever a unit does: unbound, bound again,
// removed, added again, a commit undone. And while the unit is gone no
// other's stamp catches up with it.
func TestOperIRBStampOnlyGrows(t *testing.T) {
	g := irbPairRig(t)
	g.operSet()
	var last uint64
	want := func(when string) {
		t.Helper()
		g.e.mu.Lock()
		s := g.e.irbStamp[irbUnit(0)]
		g.e.mu.Unlock()
		if s < last {
			t.Fatalf("%s: irb.0 stamp went back from %d to %d", when, last, s)
		}
		last = s
	}
	unbound := replaceOnce(t, irbPairBound(), "l3-interface irb.0;", "")
	removed := replaceOnce(t, unbound, "unit 0 { address 10.50.0.1/24; }", "")
	removed = replaceOnce(t, removed, "route 203.0.113.0/24 { next-hop 10.50.0.2; }", "")
	for i, c := range []string{unbound, irbPairBound(), removed, irbPairBound(), unbound, removed, irbPairBound()} {
		if err := g.commit(c); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
		want("commit")
		// irb.5 loses its member meanwhile: the engine's counter moves on.
		g.operSet(config.LogicalIf{Device: "a"})
		g.operSet()
		want("a flapped")
		if err := g.commit(acBadGeo + unbound); err == nil {
			t.Fatal("the geoip commit was taken")
		}
		want("undone")
	}
	g.irbWant("end", true, true)
	g.e.mu.Lock()
	s0, s5, seq := g.e.irbStamp[irbUnit(0)], g.e.irbStamp[irbUnit(5)], g.e.irbSeq
	g.e.mu.Unlock()
	if s0 == s5 || max(s0, s5) > seq {
		t.Fatalf("stamps irb.0 %d irb.5 %d, engine %d: each new stamp is the engine's next", s0, s5, seq)
	}
	// The next loss of irb.0 is past every stamp any unit had.
	check := irbLearn(t, g, 0)
	irbCoalesced(g, map[string]uint64{"b": 99})
	if got := irbFedRev(g, 0); got <= seq || check() {
		t.Fatalf("irb.0's next loss: stamp %d (engine was at %d), neighbor kept %v", got, seq, check())
	}
}

// A commit that is undone saw a domain the router never had: here irb.0
// emptied, which the router never was. The sync that undoes it is held
// against what was seen before the commit, so that a loss of b while the
// commit was applied, after a neighbor was learned through it, still
// forgets that neighbor.
func TestOperIRBUndoForgetsCandidateEvidence(t *testing.T) {
	g := irbPairRig(t)
	g.operSet()
	id, ok := g.r.IfID(irbUnit(0))
	if !ok {
		t.Fatal("irb.0 has no interface")
	}
	reads := 0
	g.e.mu.Lock()
	g.e.operLinksOf = func() func(config.LogicalIf) runner.OperLink {
		reads++
		if reads == 1 { // the candidate's sync: b up as before
			return operLossView(nil)()
		}
		if reads == 2 {
			// The worker took the candidate's plan and learned a neighbor
			// through b; then b was lost and came back.
			g.r.Exec(func(dp *dataplane.Dataplane) {
				dp.ApplyNeighborEvent(dataplane.NeighborEvent{IfID: id, IP4: 0x0a320002, MAC: [6]byte{2, 1, 2, 3, 4, 5},
					State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute), LossRev: math.MaxUint64})
			})
		}
		return operLossView(map[string]uint64{"b": 5})()
	}
	g.e.mu.Unlock()
	moved := replaceOnce(t, irbPairBound(), "b { driver afpacket; bridge-domain bd1; }", "b { driver afpacket; bridge-domain bd2; }")
	if err := g.commit(acBadGeo + moved); err == nil || !strings.Contains(err.Error(), "geoip") {
		t.Fatalf("expected the geoip failure, got %v", err)
	}
	if reads < 2 {
		t.Fatalf("%d syncs in the commit, want the candidate's and the undo's", reads)
	}
	g.irbWant("undone", true, true)
	var l dataplane.LookupExplain
	g.r.Exec(func(dp *dataplane.Dataplane) { l = dp.ExplainLookup4(0, 0xcb007101) })
	if l.IfID != id || l.Plen != 24 {
		t.Fatalf("lookup %+v", l)
	}
	if l.Resolved {
		t.Error("neighbor kept after b's loss while the commit was applied")
	}
}

// An irb's new stamp is past every stamp the workers were given, a port's
// too, though the runner counts its own: an irb unit whose dataplane
// interface takes a number a port had is not behind it.
func TestOperIRBStampPastEveryLink(t *testing.T) {
	g := irbPairRig(t)
	g.operSet()
	// Port a, which is in no domain (its unit a.30 is), lost at 50, then b,
	// irb.0's only member, lost and back at 1.
	sync := func(b uint64) {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		g.e.operLinksOf = func() func(config.LogicalIf) runner.OperLink {
			return func(lif config.LogicalIf) runner.OperLink {
				switch lif {
				case config.LogicalIf{Device: "a"}:
					return runner.OperLink{Eligible: true, LossRev: 50}
				case config.LogicalIf{Device: "b"}:
					return runner.OperLink{Eligible: true, LossRev: b}
				}
				return runner.OperLink{Eligible: true}
			}
		}
		g.e.operSyncLocked(g.e.active.Load().Effective)
	}
	sync(0)
	check := irbLearn(t, g, 0)
	sync(1)
	if got := irbFedRev(g, 0); got <= 50 || check() {
		t.Fatalf("irb.0 stamp %d after a port's 50, neighbor kept %v", got, check())
	}
}

// A commit undone before any sync in it saw the irb's domain change (a step
// ahead of the first sync failed) still stamps every unit the candidate
// attaches otherwise: the steps that ran may have moved members, and the
// undo moves them back.
func TestOperIRBUndoBeforeAnySync(t *testing.T) {
	g := irbPairRig(t)
	g.operSet()
	check := irbLearn(t, g, 0)
	check5 := irbLearn(t, g, 5)
	moved, err := config.Parse("t", replaceOnce(t, irbPairBound(), "b { driver afpacket; bridge-domain bd1; }", "b { driver afpacket; bridge-domain bd2; }"))
	if err != nil {
		t.Fatal(err)
	}
	g.e.mu.Lock()
	g.e.applying, g.e.irbHold = true, true
	g.e.revert(nil, moved.Effective(), g.e.active.Load().Effective)
	g.e.applying, g.e.irbHold = false, false
	g.e.mu.Unlock()
	g.irbWant("undone", true, true)
	if check() {
		t.Error("irb.0 kept its neighbors: the candidate took b from its domain")
	}
	if check5() {
		t.Error("irb.5 kept its neighbors: the candidate put b in its domain")
	}
}
