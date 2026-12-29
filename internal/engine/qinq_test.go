package engine

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/wire"
)

var (
	qq20 = config.LogicalIf{Device: "a", VLAN: wire.Stacked(100, 20)}
	qq30 = config.LogicalIf{Device: "a", VLAN: wire.Stacked(100, 30)}
)

// pairText is interface a with the pair 100.<c> carrying addr, behind an outer
// unit with an address of its own.
func pairText(c int, addr string) string { return pairTextIn(false, c, addr) }

// pairTextIn is pairText with the service-vlan of protocol 802.1q when q is
// set: a unit `vlan 100` cannot share its outer tag then, so there is none.
func pairTextIn(q bool, c int, addr string) string {
	if c == 0 {
		return acText("", "")
	}
	if q {
		return acText("service-vlan 100 { protocol 802.1q; vlan "+strconv.Itoa(c)+" { "+addr+" } }", "")
	}
	return acText("vlan 100 { address 198.51.100.1/24; } service-vlan 100 { vlan "+strconv.Itoa(c)+" { "+addr+" } }", "")
}

func hasLine(lines []string, sub string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, sub) })
}

// A pair is added, moved to another customer tag with its address, and removed
// by commits, and the dataplane after each is what the equivalent single-tag
// unit leaves: the interface, its addresses, its connected route.
func TestStackedCommitLifecycle(t *testing.T) {
	t.Run("802.1ad", func(t *testing.T) { stackedCommitLifecycle(t, false) })
	t.Run("802.1q", func(t *testing.T) { stackedCommitLifecycle(t, true) })
}

func stackedCommitLifecycle(t *testing.T, q bool) {
	const addr = "address 192.0.2.1/24; address 2001:db8:20::1/64;"
	pairText := func(c int, addr string) string { return pairTextIn(q, c, addr) }
	// what the dataplane is asked for: the pair as the runner hands it over
	tags := func(v wire.VLAN) wire.VLAN {
		if q {
			return v.WithOuter8021Q()
		}
		return v
	}
	g := acBoot(t, pairText(0, ""))
	empty := g.state()

	if err := g.commit(pairText(20, addr)); err != nil {
		t.Fatal(err)
	}
	id, ok := g.r.IfID(qq20)
	if !ok {
		t.Fatal("no interface for a.100.20 after the commit")
	}
	if n := g.r.IfNames()[id]; n != "a.100.20" {
		t.Fatalf("the pair is named %q", n)
	}
	var got uint16
	var found bool
	g.r.Exec(func(dp *dataplane.Dataplane) { got, found = dp.VLANInterface(0, tags(qq20.VLAN)) })
	if !found || got != id {
		t.Fatalf("port 0 classifies 100.20 as %d (%v), want %d", got, found, id)
	}
	st := g.state()
	for _, want := range []string{"connected if:a.100.20", "addr"} {
		if !hasLine(st, want) {
			t.Errorf("state lacks %q:\n%s", want, strings.Join(st, "\n"))
		}
	}

	// refused after it was applied: nothing of it is left
	// (a second pair is added next to it: moving an address between units and
	// undoing it loses the v4 local route on a single tag too, which is not
	// what is under test)
	both := acText("vlan 100 { address 198.51.100.1/24; } service-vlan 100 { vlan 20 { "+addr+" } vlan 30 { address 192.0.3.1/24; } }", "")
	if q {
		both = acText("service-vlan 100 { protocol 802.1q; vlan 20 { "+addr+" } vlan 30 { address 192.0.3.1/24; } }", "")
	}
	if err := g.commit(acBadGeo + both); err == nil {
		t.Fatal("the commit with an unreadable geoip database succeeded")
	}
	if _, ok := g.r.IfID(qq30); ok {
		t.Fatal("a.100.30 exists after its commit was refused")
	}
	if id2, ok := g.r.IfID(qq20); !ok || id2 != id {
		t.Fatalf("a.100.20 after the refused commit: %d %v, want it back as %d", id2, ok, id)
	}
	acDiff(t, "after the refused commit", g.state(), st)

	// moved, keeping its address
	if err := g.commit(pairText(30, addr)); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.r.IfID(qq20); ok {
		t.Fatal("a.100.20 survived being moved to 100.30")
	}
	g.r.Exec(func(dp *dataplane.Dataplane) { _, found = dp.VLANInterface(0, tags(qq20.VLAN)) })
	if found {
		t.Fatal("port 0 still classifies 100.20")
	}
	if st := g.state(); !hasLine(st, "connected if:a.100.30") || hasLine(st, "a.100.20") {
		t.Fatalf("after the move:\n%s", strings.Join(st, "\n"))
	}

	// a commit confirmed that is not confirmed goes back
	g2 := acBoot(t, pairText(0, ""))
	if err := g2.commit(pairText(20, addr)); err != nil {
		t.Fatal(err)
	}
	before := g2.state()
	if err := g2.e.SetCandidate(pairText(30, addr)); err != nil {
		t.Fatal(err)
	}
	if _, err := g2.e.Commit(CommitOpts{Comment: "t", ConfirmSeconds: 300}); err != nil {
		t.Fatal(err)
	}
	deadline, armed := g2.e.PendingConfirm()
	if !armed {
		t.Fatal("no timer armed")
	}
	g2.e.autoRollback(deadline)
	acDiff(t, "after the unconfirmed commit expired", g2.state(), before)
	if _, ok := g2.r.IfID(qq20); !ok {
		t.Fatal("a.100.20 is not back after the rollback")
	}

	// removed with their service-vlan: nothing left
	if err := g.commit(pairText(0, "")); err != nil {
		t.Fatal(err)
	}
	acDiff(t, "after everything was removed", g.state(), empty)
}

// The unit of a port that goes down goes with it, pair included, and comes
// back with it; `link-follow disable` on the port keeps it.
func TestStackedFollowsPortLink(t *testing.T) {
	text := func(follow, units string) string {
		return strings.Replace(acText("address 198.51.100.1/24; "+units, coverRoutes), "a { driver afpacket;", "a { driver afpacket; "+follow, 1)
	}
	const pair = "vlan 100 { address 192.0.3.1/24; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }"
	a := config.LogicalIf{Device: "a"}
	g := acBoot(t, text("", ""))
	if err := g.commit(text("", pair)); err != nil {
		t.Fatal(err)
	}
	g.operWant(t, "192.0.2.0/24", "connected if:a.100.20")
	g.operSet(a)
	g.operWant(t, "192.0.2.0/24", "")
	g.operSet()
	g.operWant(t, "192.0.2.0/24", "connected if:a.100.20")

	g = acBoot(t, text("link-follow disable;", ""))
	if err := g.commit(text("link-follow disable;", pair)); err != nil {
		t.Fatal(err)
	}
	g.operSet(a)
	g.operWant(t, "192.0.2.0/24", "connected if:a.100.20")
}

// A lease on a pair is given back when the pair goes: the RIB, the worker and
// the runner hold nothing of it afterwards.
func TestStackedDHCPDeleteWithdraws(t *testing.T) {
	const pair = "service-vlan 100 { vlan 20 { dhcp; } }"
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	before := g.state()
	if err := g.commit(dhText(pair, "address 10.2.0.1/24;", "")); err != nil {
		t.Fatalf("commit adding dhcp on a pair: %v", err)
	}
	vrWait(t, "the lease on the pair", func() bool { return dhMirrored(g, "main", qq20, dhLeaseA) })
	if _, ok := dhRoute(g, "main"); !ok {
		t.Fatal("no default route from the lease")
	}
	if err := g.commit(dhText("", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatalf("commit removing the pair: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := dhRoute(g, "main"); ok || dhMirrored(g, "main", qq20, dhLeaseA) {
		t.Fatalf("the lease is still in the RIB: %v", g.e.RIB().Candidates("main"))
	}
	if got := g.r.DHCPLeases(); len(got) != 0 {
		t.Fatalf("the runner still holds %v", got)
	}
	if st := g.r.DHCPStatus(); len(st) != 0 {
		t.Fatalf("a client still runs: %+v", st)
	}
	acDiff(t, "the worker after the pair went", g.state(), before)
}

// The pool's buffers were sized at start for the largest mtu with no pair in
// the config; a pair carries 4 bytes more behind its two tags, so the same
// mtu is refused on one (added, or raised) and accepted 4 below.
func TestStackedMTUCeilingIsFourLower(t *testing.T) {
	ceil := config.PoolMTUCeiling(config.PoolBufSizeDefault) // 1966
	base := func(pair string) string {
		return acText("mtu "+strconv.Itoa(ceil)+"; vlan 100 { address 198.51.100.1/24; } service-vlan 100 { "+pair+" }", "")
	}
	g := acBoot(t, base(""))
	g.e.run.Store(g.r)

	err := g.commit(base("vlan 20 { address 192.0.2.1/24; }")) // inherits the port's mtu
	if err == nil || !strings.Contains(err.Error(), "behind two tags") {
		t.Fatalf("a pair at the pool's ceiling: %v, want the refusal naming two tags", err)
	}
	if _, ok := g.r.IfID(qq20); ok {
		t.Fatal("the refused pair exists")
	}
	if err := g.commit(base("vlan 20 { address 192.0.2.1/24; mtu " + strconv.Itoa(ceil-4) + "; }")); err != nil {
		t.Fatalf("a pair 4 below the ceiling: %v", err)
	}
	if err := g.commit(base("vlan 20 { address 192.0.2.1/24; mtu " + strconv.Itoa(ceil-3) + "; }")); err == nil {
		t.Fatal("raising the pair's mtu above the ceiling was accepted")
	}
}

// The virtual routers of a pair under a deactivated service-vlan bring no subnet:
// vrrpAway reads the full tree, where the pair is still present.
func TestVRRPAwayIgnoresAPairUnderAnInactiveServiceVLAN(t *testing.T) {
	const pair = "vlan 20 { address 192.0.2.254/24; vrrp 20 { address 192.0.2.1/24; follow a vrrp 10; } }"
	nh := config.Route{NextHop: netip.MustParseAddr("192.0.2.7")}
	for _, c := range []struct {
		prefix string
		want   bool
	}{{"", true}, {"inactive: ", false}} {
		cfg, err := config.Parse("t", "interfaces { a { driver afpacket; vrrp 10 { address 198.51.100.1/24; } "+
			"vlan 100 { address 198.51.100.254/24; } "+c.prefix+"service-vlan 100 { "+pair+" } } } routing { table main { } }")
		if err != nil {
			t.Fatal(err)
		}
		if got := vrrpAway(cfg, "main", nil)(nh); got != c.want {
			t.Errorf("%q service-vlan: vrrpAway = %v, want %v", c.prefix, got, c.want)
		}
	}
}

// Deactivating the service-vlan takes its pairs out of the dataplane, activating
// it puts them back, and the pair's own addresses are gone and back with it.
func TestStackedFollowsItsServiceVLANsDeactivation(t *testing.T) {
	const addr = "address 192.0.2.1/24; address 2001:db8:20::1/64;"
	g := acBoot(t, pairText(0, ""))
	if err := g.commit(pairText(20, addr)); err != nil {
		t.Fatal(err)
	}
	on := g.state()
	off := strings.Replace(pairText(20, addr), "service-vlan 100 {", "inactive: service-vlan 100 {", 1)
	if err := g.commit(off); err != nil {
		t.Fatal(err)
	}
	if _, ok := g.r.IfID(qq20); ok {
		t.Fatal("a.100.20 is still programmed under an inactive service-vlan")
	}
	if st := g.state(); hasLine(st, "a.100.") {
		t.Fatalf("something of the units is left:\n%s", strings.Join(st, "\n"))
	}
	if err := g.commit(pairText(20, addr)); err != nil {
		t.Fatal(err)
	}
	acDiff(t, "after activating the service-vlan again", g.state(), on)
}

// A commit whose pair the kernel cannot carry (the netdev refuses the larger
// MTU) is refused by AddVLAN itself, and nothing of the commit stays: neither
// the pair nor the outer unit that was applied before it. It needs no root.
func TestStackedCommitRefusedByTheNetdev(t *testing.T) {
	const addr = "address 192.0.2.1/24; address 2001:db8:20::1/64;"
	g := acBoot(t, pairText(0, ""))
	before := g.state()
	g.r.SetTestNetdev("a", 1500)

	err := g.commit(pairText(20, addr))
	if err == nil || !strings.Contains(err.Error(), "raising it failed") {
		t.Fatalf("the commit: %v, want the netdev's refusal", err)
	}
	for _, lif := range []config.LogicalIf{qq20, {Device: "a", VLAN: 100}} {
		if _, ok := g.r.IfID(lif); ok {
			t.Errorf("%s exists after the refused commit", lif.Name())
		}
	}
	acDiff(t, "after the refused commit", g.state(), before)

	// the same commit on a netdev already at 1508 goes through
	g2 := acBoot(t, pairText(0, ""))
	g2.r.SetTestNetdev("a", 1508)
	if err := g2.commit(pairText(20, addr)); err != nil {
		t.Fatal(err)
	}
	if _, ok := g2.r.IfID(qq20); !ok {
		t.Fatal("no a.100.20 on a netdev at 1508")
	}
}

// One commit that adds pairs (8 service-vlans of 64, or 4096 pairs in 64
// service-vlans with TERAPLANE_TEST_4096_PAIRS set: a minute and a half, as long as
// the same commit of 4094 single-tag units takes), and one that removes them:
// it must finish, leave the interfaces it was asked for, and leave nothing when
// undone. The times are logged.
func TestStackedCommitOfManyPairs(t *testing.T) {
	outers := 8
	if os.Getenv("TERAPLANE_TEST_4096_PAIRS") != "" {
		outers = 64
	}
	var body strings.Builder
	for s := 1; s <= outers; s++ {
		fmt.Fprintf(&body, "service-vlan %d { ", s)
		for c := 1; c <= 64; c++ {
			fmt.Fprintf(&body, "vlan %d { address 10.%d.%d.1/24; } ", c, s, c)
		}
		body.WriteString("} ")
	}
	g := acBoot(t, pairText(0, ""))
	empty := g.state()
	start := time.Now()
	if err := g.commit(acText(body.String(), "")); err != nil {
		t.Fatal(err)
	}
	t.Logf("commit of %d pairs in %d service-vlans: %v", outers*64, outers, time.Since(start))
	if _, ok := g.r.IfID(config.LogicalIf{Device: "a", VLAN: wire.Stacked(uint16(outers), 64)}); !ok {
		t.Fatal("the last pair is not there")
	}
	start = time.Now()
	if err := g.commit(pairText(0, "")); err != nil {
		t.Fatal(err)
	}
	t.Logf("commit that removes them: %v", time.Since(start))
	acDiff(t, "after removing all", g.state(), empty)
}

// linux-cp on a pair is refused by validation, which sees the effective tree;
// a pair that is deactivated (or under a deactivated outer unit) is not in
// that tree, so the refusal never fires, and the readers of the full tree must
// not ask for a twin of it either.
func TestLCPWantedSkipsAPairUnderALinuxCPUnit(t *testing.T) {
	for _, c := range []struct{ name, vlans string }{
		{"pair inactive", "vlan 100 { linux-cp on; address 198.51.100.1/24; } service-vlan 100 { inactive: vlan 20 { linux-cp on; address 192.0.2.1/24; } }"},
		{"service-vlan inactive", "vlan 100 { linux-cp on; address 198.51.100.1/24; } inactive: service-vlan 100 { vlan 20 { linux-cp on; address 192.0.2.1/24; } }"},
		{"active (refused by validation)", "vlan 100 { linux-cp on; address 198.51.100.1/24; } service-vlan 100 { vlan 20 { linux-cp on; address 192.0.2.1/24; } }"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := config.Parse("t", "interfaces { a { driver afpacket; linux-cp on; "+c.vlans+" } } routing { table main {} }")
			if err != nil {
				t.Fatal(err)
			}
			for name := range lcpWanted(cfg) {
				if strings.Contains(name, "100.20") {
					t.Errorf("a twin is wanted for %s", name)
				}
			}
		})
	}
}

// A confirmed commit whose rollback would put a pair back above what the
// dataplane carries behind two tags is refused when it is asked for, not when
// the timer fires: the rollback checks a pair against the ceiling less the 4
// bytes of its second tag, as the commit that adds one does.
func TestConfirmWithAPairAtTheCeiling(t *testing.T) {
	ceil := config.PoolMTUCeiling(config.PoolBufSizeDefault) // 1966
	text := func(pair string) string {
		return acText("mtu "+strconv.Itoa(ceil)+"; "+pair, "")
	}
	pair := func(mtu int) string {
		own := ""
		if mtu != 0 {
			own = "mtu " + strconv.Itoa(mtu) + ";"
		}
		return "service-vlan 100 { vlan 20 { address 192.0.2.1/24; " + own + " } }"
	}
	blocker := func(g *acRig, target, cand string, forward []config.Change) error {
		tc, err := config.Parse("t", target)
		if err != nil {
			t.Fatal(err)
		}
		cc, err := config.Parse("t", cand)
		if err != nil {
			t.Fatal(err)
		}
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		return g.e.rollbackBlockerLocked(tc.Effective(), cc.Effective(), forward)
	}
	restart := []config.Change{{Kind: config.KindPort, PortRestart: true}}

	// the ports restart and the rollback finds buffers sized from the
	// candidate, which has no pair
	g := acBoot(t, text(""))
	g.e.run.Store(g.r)
	err := blocker(g, text(pair(0)), text(""), restart)
	if err == nil || !strings.Contains(err.Error(), "cannot arm confirmed commit") ||
		!strings.Contains(err.Error(), "put vlan a.100.20 back at "+strconv.Itoa(ceil)) ||
		!strings.Contains(err.Error(), "carry at most "+strconv.Itoa(ceil-4)) {
		t.Fatalf("a pair at the ceiling, after a port restart: %v", err)
	}
	if err := blocker(g, text(pair(ceil-4)), text(""), restart); err != nil {
		t.Fatalf("a pair 4 below the ceiling: %v", err)
	}

	// the ports stay: the rollback is held to the buffers that run now
	err = blocker(g, text(pair(0)), text(""), nil)
	if err == nil || !strings.Contains(err.Error(), "put vlan a.100.20 back at "+strconv.Itoa(ceil)) {
		t.Fatalf("a pair at the ceiling, ports kept: %v", err)
	}
	if err := blocker(g, text(pair(ceil-4)), text(""), nil); err != nil {
		t.Fatalf("ports kept, a pair 4 below the ceiling: %v", err)
	}
	// a single tag at the ceiling is what it was
	if err := blocker(g, text("vlan 100 { address 198.51.100.1/24; mtu "+strconv.Itoa(ceil)+"; }"), text(""), nil); err != nil {
		t.Fatalf("a single-tag unit at the ceiling: %v", err)
	}
}

// The interface ids of removed units are never given again, so a container of
// many pairs that is switched off and on burns its size in ids each time. A
// commit that needs more than are left is refused whole, with the reason,
// before the dataplane is touched (a wrapped id would put a pair's frames on
// interface 0).
func TestCommitRefusedWhenInterfaceIDsRunOut(t *testing.T) {
	pairs := func(n int, state string) string {
		var b strings.Builder
		fmt.Fprintf(&b, "%sservice-vlan 100 { ", state)
		for c := 1; c <= n; c++ {
			fmt.Fprintf(&b, "vlan %d { address 10.1.%d.1/24; } ", c, c)
		}
		b.WriteString("}")
		return acText(b.String(), "")
	}
	g := acBoot(t, pairText(0, ""))
	// leave room for 100 more interfaces
	g.r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
		for dp.FreeIfIDs() > 100 {
			dp.RemoveInterface(dp.AddInterface(0, wire.Stacked(4000, 1)))
		}
	})
	before := g.state()
	err := g.commit(pairs(150, ""))
	if err == nil || !strings.Contains(err.Error(), "interface ids") {
		t.Fatalf("150 pairs with 100 ids left: %v, want a refusal that names the ids", err)
	}
	acDiff(t, "after the refused commit", g.state(), before)

	// 60 fit once; switched off and on they do not fit a second time, and the
	// refusal leaves the 60 as they were
	if err := g.commit(pairs(60, "")); err != nil {
		t.Fatalf("60 pairs with 100 ids left: %v", err)
	}
	if err := g.commit(pairs(60, "inactive: ")); err != nil {
		t.Fatal(err)
	}
	off := g.state()
	err = g.commit(pairs(60, ""))
	if err == nil || !strings.Contains(err.Error(), "interface ids") {
		t.Fatalf("switching 60 pairs on with 40 ids left: %v", err)
	}
	acDiff(t, "after the refused activation", g.state(), off)
}

// Validating a candidate, and so showing its diff, changes nothing outside the
// daemon: a port that would join a bond carrying pairs is not raised to carry
// them until the commit is applied.
func TestValidateDoesNotWriteTheKernel(t *testing.T) {
	text := func(members string) string {
		return `interfaces {
    a { driver afpacket; }
    b { driver afpacket; }
    bond0 { bond { ` + members + ` } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } } }
}
routing { table main { } }`
	}
	g := acBoot(t, text("member a;"))
	writes := g.r.SetTestNetdevs(map[string]int{"a": 1500, "b": 1500})
	if err := g.e.SetCandidate(text("member a; member b;")); err != nil {
		t.Fatal(err)
	}
	if _, err := g.e.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if w := writes(); len(w) != 0 {
		t.Errorf("validating wrote to the kernel: %v", w)
	}
}

// A commit under -confirm is checked for the way back as well: the ids it takes
// and the ones its rollback takes are spent one after the other. Five ids left,
// three pairs replaced by three others: each way fits, both do not.
func TestConfirmedCommitCountsTheIDsOfItsRollback(t *testing.T) {
	pairs := func(from int) string {
		var b strings.Builder
		b.WriteString("service-vlan 100 { ")
		for c := from; c < from+3; c++ {
			fmt.Fprintf(&b, "vlan %d { address 10.1.%d.1/24; } ", c, c)
		}
		b.WriteString("}")
		return acText(b.String(), "")
	}
	g := acBoot(t, pairs(1))
	g.r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
		for dp.FreeIfIDs() > 5 {
			dp.RemoveInterface(dp.AddInterface(0, wire.Stacked(4000, 1)))
		}
	})
	if err := g.e.SetCandidate(pairs(11)); err != nil {
		t.Fatal(err)
	}
	_, err := g.e.Commit(CommitOpts{Comment: "t", ConfirmSeconds: 300})
	if err == nil || !strings.Contains(err.Error(), "interface ids") {
		t.Fatalf("a confirmed commit of 3 new pairs with 5 ids left: %v, want its rollback's ids counted", err)
	}
	// without -confirm there is no rollback to keep ids for
	if _, err := g.e.Commit(CommitOpts{Comment: "t"}); err != nil {
		t.Fatalf("the same commit unconfirmed: %v", err)
	}
}

// An irb unit takes no interface id of its own when it is added.
func TestNewUnitsSkipsTheIRB(t *testing.T) {
	add := func(dev string) config.Change {
		return config.Change{Kind: config.KindVLAN, Verb: config.Add, Path: dev + " unit", If: &config.IfChange{Device: dev}}
	}
	if n, _ := newUnits([]config.Change{add("a"), add(config.IRBDevice), add("b")}); n != 2 {
		t.Errorf("newUnits = %d, want 2 (the irb unit takes no id)", n)
	}
}
