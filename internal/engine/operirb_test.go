package engine

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

func irbUnit(n uint16) config.LogicalIf {
	return config.LogicalIf{Device: config.IRBDevice, VLAN: wire.VLAN(n)}
}

// The topology is read from the bridge configuration, with every member by
// its configured name, as the runner keys its links: a DPDK port by its
// name and not its PCI address, a VLAN unit as itself, a bond, a memif and a
// vhost-user port. A VXLAN domain with a remote has a tunnel member; an EVPN
// one has it once EVPN has learned a remote VTEP. A unit no domain names, a
// domain with no member and an inactive member are empty.
func TestIRBTopology(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    dp0 { driver dpdk; dpdk { device 0000:01:00.0; } bridge-domain bd1; }
    e1 { driver afpacket; vlan 30 { bridge-domain bd1; } vlan 31 { bridge-domain bd2; } }
    bond0 { bond { member m1; } bridge-domain bd2; }
    m1 { driver afpacket; }
    mi0 { driver memif; memif { socket /run/x.sock; } bridge-domain bd2; }
    vh0 { driver vhostuser; vhost-user { socket /run/y.sock; } bridge-domain bd2; link-follow disable; }
    inactive: off0 { driver afpacket; bridge-domain bd4; }
    irb {
        unit 0 { address 10.50.0.1/24; }
        unit 5 { address 10.60.0.1/24; }
        unit 6 { address 10.70.0.1/24; }
        unit 7 { address 10.80.0.1/24; }
        unit 8 { address 10.90.0.1/24; }
        unit 9 { address 10.91.0.1/24; }
        unit 11 { address 10.92.0.1/24; }
    }
}
bridge-domains {
    bd1 { l3-interface irb.0; }
    bd2 { l3-interface irb.5; }
    bd3 { l3-interface irb.6; vxlan { vni 5000; local 10.50.0.1; remote 192.0.2.9; } }
    bd4 { l3-interface irb.7; }
    bd5 { l3-interface irb.8; vxlan { vni 5001; local 10.50.0.1; evpn; } }
    bd6 { l3-interface irb.11; vxlan { vni 5002; local 10.50.0.1; } }
}`)
	if err != nil {
		t.Fatal(err)
	}
	eff := cfg.Effective()
	got := func(learned map[string]bool) map[config.LogicalIf]string {
		out := map[config.LogicalIf]string{}
		for lif, d := range irbTopology(eff, evpnView{learned: learned}) {
			s := d.bridge + ":"
			for _, m := range d.members {
				s += fmt.Sprintf(" %s/%v", lifString(m.lif), m.follow)
			}
			if d.tunnel() {
				s += " tunnel"
			}
			out[lif] = s
		}
		return out
	}
	want := map[config.LogicalIf]string{
		irbUnit(0):  "bd1: dp0/true e1.30/true",
		irbUnit(5):  "bd2: bond0/true e1.31/true mi0/true vh0/false",
		irbUnit(6):  "bd3: tunnel",
		irbUnit(7):  "bd4:",
		irbUnit(8):  "bd5:",
		irbUnit(9):  ":",
		irbUnit(11): "bd6:",
	}
	if g := got(nil); !maps.Equal(g, want) {
		t.Fatalf("topology:\n got %v\nwant %v", g, want)
	}
	want[irbUnit(8)] = "bd5: tunnel"
	if g := got(map[string]bool{"bd5": true, "bd4": true, "bd6": true}); !maps.Equal(g, want) {
		t.Fatalf("with bd5 learned (bd4 and bd6 have no evpn):\n got %v\nwant %v", g, want)
	}
}

// irbView is a runner view in which each device of state is as given there;
// a device not in it is not followed (eligible, never lost).
func irbView(state map[string]runner.OperLink) func(config.LogicalIf) runner.OperLink {
	return func(lif config.LogicalIf) runner.OperLink {
		if l, ok := state[lif.Device]; ok {
			return l
		}
		return runner.OperLink{Eligible: true}
	}
}

// The rules of an irb unit's eligibility, from its domain's members.
func TestDeriveIRBEligibility(t *testing.T) {
	p, q := config.LogicalIf{Device: "p"}, config.LogicalIf{Device: "q", VLAN: 7}
	up, down := runner.OperLink{Eligible: true}, runner.OperLink{LossRev: 3}
	for _, c := range []struct {
		name   string
		d      irbDomain
		view   map[string]runner.OperLink
		want   bool
		reason string
	}{
		{"empty domain", irbDomain{bridge: "bd"}, nil, false, "no-members"},
		{"unit no domain names", irbDomain{}, nil, false, "no-members"},
		{"one member up", irbDomain{bridge: "bd", members: []irbMember{{p, true}, {q, true}}}, map[string]runner.OperLink{"p": up, "q": down}, true, ""},
		{"the VLAN unit's port up", irbDomain{bridge: "bd", members: []irbMember{{q, true}}}, map[string]runner.OperLink{"q": up}, true, ""},
		{"the VLAN unit's port down", irbDomain{bridge: "bd", members: []irbMember{{q, true}}}, map[string]runner.OperLink{"q": down}, false, "members-down"},
		{"every member down", irbDomain{bridge: "bd", members: []irbMember{{p, true}, {q, true}}}, map[string]runner.OperLink{"p": down, "q": down}, false, "members-down"},
		{"a member not followed", irbDomain{bridge: "bd", members: []irbMember{{p, true}}}, map[string]runner.OperLink{}, true, ""},
		{"down, with link-follow disable", irbDomain{bridge: "bd", members: []irbMember{{p, true}, {q, false}}}, map[string]runner.OperLink{"p": down, "q": down}, true, ""},
		{"VXLAN only", irbDomain{bridge: "bd", static: true}, nil, true, ""},
		{"EVPN learned", irbDomain{bridge: "bd", evpn: true}, nil, true, ""},
		{"VXLAN with its local members down", irbDomain{bridge: "bd", members: []irbMember{{p, true}}, static: true}, map[string]runner.OperLink{"p": down}, true, ""},
	} {
		var seq uint64
		s := deriveIRB(irbDerive{d: c.d}, irbView(c.view), &seq)
		if s.Eligible != c.want || s.Reason != c.reason || s.Bridge != c.d.bridge {
			t.Errorf("%s: eligible %v reason %q bridge %q, want %v %q %q", c.name, s.Eligible, s.Reason, s.Bridge, c.want, c.reason, c.d.bridge)
		}
	}
}

// irbStepper derives one irb unit sync after sync, as operLinksLocked does,
// and checks whether each sync stamped it.
type irbStepper struct {
	t     *testing.T
	track irbTrack
	had   bool
	owed  bool
	stamp uint64
	seq   uint64
}

// step is one sync of d with the members as view has them; held says a
// commit's steps are being applied.
func (st *irbStepper) step(what string, d irbDomain, view map[string]runner.OperLink, held, wantEligible, wantBump bool) {
	st.t.Helper()
	was, seqWas := st.stamp, st.seq
	ids := func(lif config.LogicalIf) (uint16, bool) {
		if lif.Device == config.IRBDevice {
			return 9, true
		}
		return uint16(len(lif.Device)), true
	}
	s := deriveIRB(irbDerive{d: d, attach: irbAttachmentOf(irbUnit(0), d, ids), prev: st.track, had: st.had,
		held: held, owed: st.owed, stamp: st.stamp}, irbView(view), &st.seq)
	st.track, st.had, st.owed, st.stamp = s.track, true, s.owed, s.lossRev
	if s.Eligible != wantEligible {
		st.t.Errorf("%s: eligible %v, want %v", what, s.Eligible, wantEligible)
	}
	if bumped := s.lossRev != was; bumped != wantBump {
		st.t.Errorf("%s: stamp %d -> %d, want a new one %v", what, was, s.lossRev, wantBump)
	}
	if s.lossRev < was || st.seq < seqWas || (s.lossRev != was && (s.lossRev <= seqWas || s.lossRev != st.seq)) {
		st.t.Errorf("%s: stamp %d -> %d, seq %d -> %d: a new stamp is the next of the engine's", what, was, s.lossRev, seqWas, st.seq)
	}
}

// The conservative rule: an irb unit forgets its neighbors whenever a way
// into its domain may have gone, whichever member it was and whatever the
// others did: first seen, any member's loss (seen or not, up or down,
// `link-follow disable` or not), the last learned VTEP withdrawn, something
// it is attached by lost, or the unit no longer eligible. A member that
// comes back, or one that is added, forgets nothing.
func TestDeriveIRBStamp(t *testing.T) {
	p, q := config.LogicalIf{Device: "p"}, config.LogicalIf{Device: "qq"}
	two := irbDomain{bridge: "bd", members: []irbMember{{p, true}, {q, true}}}
	up := func(rev uint64) runner.OperLink { return runner.OperLink{Eligible: true, LossRev: rev} }
	down := func(rev uint64) runner.OperLink { return runner.OperLink{LossRev: rev} }
	type step struct {
		what     string
		p, q     runner.OperLink
		eligible bool
		bump     bool
	}
	for _, c := range []struct {
		name  string
		d     irbDomain
		steps []step
	}{
		{"both up, nothing lost", two, []step{
			{"first seen up", up(0), up(0), true, true},
			{"again", up(0), up(0), true, false},
		}},
		{"one flaps unseen, the other stays up", two, []step{
			{"both up", up(0), up(0), true, true},
			{"p lost and back", up(1), up(0), true, true},
			{"p down, seen", down(2), up(0), true, true},
			{"p back", up(2), up(0), true, false},
		}},
		{"the last one flaps unseen, the other down all along", two, []step{
			{"q down", up(0), down(1), true, true},
			{"p lost and back", up(2), down(1), true, true},
			{"again, nothing lost", up(2), down(1), true, false},
		}},
		{"down, and back", two, []step{
			{"both up", up(0), up(0), true, true},
			{"both down", down(1), down(2), false, true},
			{"still down", down(1), down(2), false, false},
			{"lost again while down", down(3), down(2), false, true},
			{"p back", up(3), down(2), true, false},
			{"q back", up(3), up(2), true, false},
		}},
		{"a member's stamp goes back (a port restart): nothing new", two, []step{
			{"both up", up(5), up(4), true, true},
			{"restarted", up(0), up(0), true, false},
		}},
		{"a disabled member flaps, the other down", irbDomain{bridge: "bd", members: []irbMember{{p, true}, {q, false}}}, []step{
			{"p down", down(1), up(0), true, true},
			{"q lost and back", down(1), up(2), true, true},
			{"q down: eligible (disabled), and lost", down(1), down(3), true, true},
		}},
		{"a configured remote stays, a member flaps", irbDomain{bridge: "bd", members: []irbMember{{p, true}}, static: true}, []step{
			{"first seen", up(0), up(0), true, true},
			{"p lost and back", up(3), up(0), true, true},
			{"p down, the tunnel up", down(4), up(0), true, true},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := &irbStepper{t: t, seq: 100}
			for _, s := range c.steps {
				st.step(s.what, c.d, map[string]runner.OperLink{"p": s.p, "qq": s.q}, false, s.eligible, s.bump)
			}
		})
	}

	// The attachment: a member gone or a domain changed is a loss; a
	// member added is not.
	none := map[string]runner.OperLink{}
	st := &irbStepper{t: t}
	st.step("bd1 with p", irbDomain{bridge: "bd1", members: []irbMember{{p, true}}}, none, false, true, true)
	st.step("q added", irbDomain{bridge: "bd1", members: []irbMember{{p, true}, {q, true}}}, none, false, true, false)
	st.step("p leaves", irbDomain{bridge: "bd1", members: []irbMember{{q, true}}}, none, false, true, true)
	st.step("bound to bd2, q in it", irbDomain{bridge: "bd2", members: []irbMember{{q, true}}}, none, false, true, true)
	st.step("emptied", irbDomain{bridge: "bd2"}, none, false, false, true)
	st.step("unbound", irbDomain{}, none, false, false, true)
	st.step("still", irbDomain{}, none, false, false, false)

	// No longer eligible with no new loss: the only member, down all along,
	// has `link-follow disable` taken off.
	st = &irbStepper{t: t}
	st.step("p down, disabled", irbDomain{bridge: "bd", members: []irbMember{{p, false}}}, map[string]runner.OperLink{"p": down(3)}, false, true, true)
	st.step("again", irbDomain{bridge: "bd", members: []irbMember{{p, false}}}, map[string]runner.OperLink{"p": down(3)}, false, true, false)
	st.step("enabled", irbDomain{bridge: "bd", members: []irbMember{{p, true}}}, map[string]runner.OperLink{"p": down(3)}, false, false, true)

	// The VXLAN tunnel: a remote added is not a loss; one gone, another
	// VNI or another local address is.
	vx := func(vni uint32, local string, remotes ...string) irbDomain {
		c := &config.VXLANConfig{VNI: vni, Local: netip.MustParseAddr(local)}
		for _, r := range remotes {
			c.Remotes = append(c.Remotes, netip.MustParseAddr(r))
		}
		return irbDomain{bridge: "bd", vxlan: c, static: len(remotes) > 0}
	}
	st = &irbStepper{t: t}
	st.step("tunnel", vx(5, "192.0.2.1", "192.0.2.7"), none, false, true, true)
	st.step("a remote added", vx(5, "192.0.2.1", "192.0.2.7", "192.0.2.8"), none, false, true, false)
	st.step("one gone", vx(5, "192.0.2.1", "192.0.2.8"), none, false, true, true)
	st.step("another VNI", vx(6, "192.0.2.1", "192.0.2.8"), none, false, true, true)
	st.step("another local", vx(6, "192.0.2.2", "192.0.2.8"), none, false, true, true)

	// In a commit, a change of attachment is owed until its steps are done,
	// however many syncs it has; a unit first seen in one is stamped then
	// too, and again once they are.
	st = &irbStepper{t: t}
	st.step("bd1 with p", irbDomain{bridge: "bd1", members: []irbMember{{p, true}}}, none, false, true, true)
	st.step("commit: p leaves (held)", irbDomain{bridge: "bd1", members: []irbMember{{q, true}}}, none, true, true, false)
	st.step("commit: again (held)", irbDomain{bridge: "bd1", members: []irbMember{{q, true}}}, none, true, true, false)
	st.step("the steps done", irbDomain{bridge: "bd1", members: []irbMember{{q, true}}}, none, false, true, true)
	st.step("after", irbDomain{bridge: "bd1", members: []irbMember{{q, true}}}, none, false, true, false)
	st = &irbStepper{t: t}
	st.step("first seen in a commit (held)", irbDomain{bridge: "bd1", members: []irbMember{{p, true}}}, none, true, true, true)
	st.step("again (held)", irbDomain{bridge: "bd1", members: []irbMember{{p, true}}}, none, true, true, false)
	st.step("the steps done", irbDomain{bridge: "bd1", members: []irbMember{{p, true}}}, none, false, true, true)
	// A loss in a commit is stamped at once.
	st.step("p lost (held)", irbDomain{bridge: "bd1", members: []irbMember{{p, true}}}, map[string]runner.OperLink{"p": up(7)}, true, true, true)

	// EVPN: the domain's count of last-VTEP withdrawals. A withdrawal and a
	// new VTEP between two syncs stamp the unit.
	st = &irbStepper{t: t}
	st.step("learned", irbDomain{bridge: "bd", evpn: true, evpnGone: 4}, nil, false, true, true)
	st.step("again", irbDomain{bridge: "bd", evpn: true, evpnGone: 4}, nil, false, true, false)
	st.step("withdrawn and relearned", irbDomain{bridge: "bd", evpn: true, evpnGone: 5}, nil, false, true, true)
	st.step("withdrawn", irbDomain{bridge: "bd", evpnGone: 6}, nil, false, false, true)

	// A new stamp is past every member's stamp too.
	var seq uint64 = 3
	s := deriveIRB(irbDerive{d: two, stamp: 1}, irbView(map[string]runner.OperLink{"p": down(9), "qq": down(2)}), &seq)
	if s.lossRev != 10 || seq != 10 {
		t.Fatalf("first seen down, members at 9: stamp %d seq %d, want 10 10", s.lossRev, seq)
	}
}

const irbPairText = `interfaces {
    a { driver afpacket; linux-cp on; address 198.51.100.1/24; vlan 30 { bridge-domain bd2; } }
    b { driver afpacket; bridge-domain bd1; }
    irb {
        unit 0 { address 10.50.0.1/24; }
        unit 5 { address 10.60.0.1/24; }
    }
}
bridge-domains {
    bd1 { %s mac 02:00:00:00:10:01; }
    bd2 { %s mac 02:00:00:00:10:02; }
}
routing { table main {
    route 203.0.113.0/24 { next-hop 10.50.0.2; }
    route 203.0.114.0/24 { next-hop 10.60.0.2; }
} }`

// irbPairRig boots with two irb units, irb.0 on bd1 (member b) and irb.5 on
// bd2 (member a.30), and binds them in a commit so that the dataplane has
// both.
func irbPairRig(t *testing.T) *acRig { return irbPairRigOf(t, irbPairOf) }

// irbPairOf is the rig's configuration, with its units bound or not.
func irbPairOf(bound bool) string {
	if !bound {
		return fmt.Sprintf(irbPairText, "", "")
	}
	return fmt.Sprintf(irbPairText, "l3-interface irb.0;", "l3-interface irb.5;")
}

func irbPairBound() string { return irbPairOf(true) }

// irbPairRigOf is irbPairRig on text's configuration.
func irbPairRigOf(t *testing.T, text func(bound bool) string) *acRig {
	g := acBoot(t, text(false))
	g.r.BdIDs = map[string]dataplane.BdID{}
	g.r.Exec(func(dp *dataplane.Dataplane) {
		dp.BdIndex(g.r.CreateBridge("bd1"))
		dp.BdIndex(g.r.CreateBridge("bd2"))
	})
	g.r.SetBridge("b", 0, "bd1")
	if err := g.commit(text(true)); err != nil {
		t.Fatal(err)
	}
	for _, u := range []uint16{0, 5} {
		if !g.r.IfPresent(irbUnit(u)) {
			t.Fatalf("irb.%d has no interface", u)
		}
	}
	return g
}

func (g *acRig) active(p string) bool {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	_, ok := g.e.rib.ActiveSource("main", netip.MustParsePrefix(p))
	return ok
}

// irbWant checks each irb unit's connected subnet and the static through it,
// and what the API is given (Engine.IRBOper).
func (g *acRig) irbWant(when string, u0, u5 bool) {
	g.t.Helper()
	for p, up := range map[string]bool{
		"10.50.0.0/24": u0, "203.0.113.0/24": u0,
		"10.60.0.0/24": u5, "203.0.114.0/24": u5,
	} {
		if got := g.active(p); got != up {
			g.t.Errorf("%s: %s active=%v, want %v", when, p, got, up)
		}
	}
	o := g.e.IRBOper()
	if o[irbUnit(0)].Eligible != u0 || o[irbUnit(5)].Eligible != u5 {
		g.t.Errorf("%s: IRBOper %+v, want irb.0 %v irb.5 %v", when, o, u0, u5)
	}
}

// Two irb units in two domains follow their own members, opposite ways, and
// irb.0 is a unit like any other: its change is named irb.0, and does not
// hide irb.5's.
func TestOperIRBOppositeUnits(t *testing.T) {
	g := irbPairRig(t)
	a, b := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"}
	g.irbWant("both up", true, true)

	from := g.operNextEvent()
	g.operSet(a)
	g.irbWant("a down", true, false)
	if evs := g.routeEventsFrom(from); len(evs) != 1 || !slices.Equal(evs[0].Interfaces, []string{"a", "irb.5"}) {
		t.Fatalf("a down: events %+v, want one naming a and irb.5", evs)
	}
	if o := g.e.IRBOper()[irbUnit(5)]; o.Reason != "members-down" || o.Bridge != "bd2" {
		t.Fatalf("irb.5: %+v", o)
	}
	if r, _ := g.e.operReasonOf(irbUnit(5)); r != "members-down" {
		t.Fatalf("irb.5 logged as %q", r)
	}

	from = g.operNextEvent()
	g.operSet(b)
	g.irbWant("b down, a back", false, true)
	if evs := g.routeEventsFrom(from); len(evs) != 1 || !slices.Equal(evs[0].Interfaces, []string{"a", "b", "irb.0", "irb.5"}) {
		t.Fatalf("b down: events %+v, want one naming a, b, irb.0 and irb.5", evs)
	}

	from = g.operNextEvent()
	g.operSet(a, b)
	g.irbWant("both down", false, false)
	g.operSet()
	g.irbWant("both back", true, true)
}

// A member that moves to another domain in a commit moves the units with
// it, with no carrier event; a commit that fails puts them back.
func TestOperIRBMemberMove(t *testing.T) {
	g := irbPairRig(t)
	g.operSet(config.LogicalIf{Device: "a"})
	g.irbWant("a down", true, false)

	// b leaves bd1 for bd2: irb.0 is empty, irb.5 has b, which is up.
	moved := irbPairBound()
	moved = replaceOnce(t, moved, "b { driver afpacket; bridge-domain bd1; }", "b { driver afpacket; bridge-domain bd2; }")
	bad := acBadGeo + replaceOnce(t, moved, "10.60.0.1/24", "10.60.0.1/23")
	if err := g.commit(bad); err == nil {
		t.Fatal("the commit that cannot apply was taken")
	}
	g.irbWant("a failed commit", true, false)
	if err := g.commit(moved); err != nil {
		t.Fatal(err)
	}
	g.irbWant("b moved to bd2", false, true)
	if o := g.e.IRBOper()[irbUnit(0)]; o.Reason != "no-members" {
		t.Fatalf("irb.0 after the move: %+v", o)
	}
	if err := g.commit(irbPairBound()); err != nil {
		t.Fatal(err)
	}
	g.irbWant("b back in bd1", true, false)
}

// The irb's loss stamp goes with its links to the RIB and the workers
// (operFed, which the runner turns into the workers' ConnectedPlan as it
// does a port's), so its neighbors are forgotten like a port's.
func TestOperIRBLossStampFed(t *testing.T) {
	g := irbPairRig(t)
	g.operSet(config.LogicalIf{Device: "a"})
	g.e.mu.Lock()
	l, fed := g.e.operLinks[irbUnit(5)], g.e.operFed[irbUnit(5)]
	g.e.mu.Unlock()
	if l.Eligible || l.LossRev == 0 || fed != l {
		t.Fatalf("irb.5: sampled %+v, fed %+v, want down with a stamp, fed as sampled", l, fed)
	}
	g.operSet()
	g.e.mu.Lock()
	back := g.e.operFed[irbUnit(5)]
	g.e.mu.Unlock()
	if !back.Eligible || back.LossRev != l.LossRev {
		t.Fatalf("irb.5 back: %+v, want eligible with the stamp kept (%d)", back, l.LossRev)
	}
}

// `link-follow disable` on the irb makes every unit eligible, as on a port
// for its VLAN units, and the API still shows what the members give.
func TestOperIRBLinkFollowDisable(t *testing.T) {
	g := irbPairRig(t)
	g.operSet(config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"})
	g.irbWant("both down", false, false)
	off := replaceOnce(t, irbPairBound(), "    irb {\n", "    irb {\n        link-follow disable;\n")
	if err := g.commit(off); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"10.50.0.0/24", "10.60.0.0/24", "203.0.113.0/24", "203.0.114.0/24"} {
		if !g.active(p) {
			t.Errorf("%s withdrawn with link-follow disabled on the irb", p)
		}
	}
	if o := g.e.IRBOper(); o[irbUnit(0)].Eligible || o[irbUnit(5)].Eligible {
		t.Fatalf("IRBOper %+v: the members are down", o)
	}
	if r, _ := g.e.operReasonOf(irbUnit(0)); r != "link-follow disabled" {
		t.Fatalf("irb.0 logged as %q", r)
	}
}

func replaceOnce(t *testing.T, s, old, new string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("%q not found once in\n%s", old, s)
	}
	return strings.Replace(s, old, new, 1)
}

// An EVPN-only domain is empty until EVPN learns a remote VTEP: the first
// one brings its irb unit up, and the last one withdrawn takes it down, each
// with no commit and no link event (noteEVPNTunnels rings the bell).
func TestOperIRBEVPNFirstAndLastVTEP(t *testing.T) {
	// Booted with the vxlan block: a test runner cannot build one live.
	g := irbPairRigOf(t, func(bound bool) string {
		s := replaceOnce(t, irbPairOf(bound), "bd2 {", "bd2 { vxlan { vni 5000; local 198.51.100.1; evpn; }")
		return replaceOnce(t, s, " vlan 30 { bridge-domain bd2; }", "")
	})
	g.operSet()
	g.irbWant("EVPN with nothing learned", true, false)
	if o := g.e.IRBOper()[irbUnit(5)]; o.Reason != "no-members" {
		t.Fatalf("irb.5: %+v", o)
	}
	// ring hands the engine one EVPN scan and waits for the bell's reader to
	// have derived irb.5 as want.
	ring := func(domains map[string]runner.LcpEVPNDomain, want bool) {
		t.Helper()
		g.e.noteEVPNTunnels(domains)
		vrWait(t, "irb.5 re-derived", func() bool {
			g.e.mu.Lock()
			defer g.e.mu.Unlock()
			return !g.e.operPending.Load() && g.e.operLinks[irbUnit(5)].Eligible == want
		})
	}
	vtep := func(addrs ...string) runner.LcpEVPNDomain {
		d := runner.LcpEVPNDomain{Tunnels: map[netip.Addr]bool{}}
		for _, a := range addrs {
			d.Tunnels[netip.MustParseAddr(a)] = true
		}
		return d
	}
	ring(map[string]runner.LcpEVPNDomain{"bd2": vtep("192.0.2.7")}, true)
	g.irbWant("the first remote VTEP", true, true)
	ring(map[string]runner.LcpEVPNDomain{"bd2": vtep("192.0.2.7", "192.0.2.8")}, true)
	g.irbWant("a second remote VTEP", true, true)
	ring(map[string]runner.LcpEVPNDomain{"bd2": vtep()}, false)
	g.irbWant("the last remote VTEP withdrawn", true, false)
	ring(map[string]runner.LcpEVPNDomain{"bd2": vtep("192.0.2.8")}, true)
	g.irbWant("one again", true, true)
	ring(nil, false)
	g.irbWant("the domain gone from the scan", true, false)
}
