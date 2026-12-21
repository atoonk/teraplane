package runner

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A bond's routing follows its bundle: one machine of its own, given what
// syncBond works out from the members' raw readings (the link monitor's) and
// from LACP. These tests run the link monitor on the fake kernel with eth0 at
// ifindex 7 and eth1 at 8, and the bond on a booted two-port runner.

var (
	bondLif  = config.LogicalIf{Device: "bond0"}
	bondUnit = config.LogicalIf{Device: "bond0", VLAN: 100}
)

// bondFollow is a bond rig (lacp_test.go) whose members are read by the link
// monitor on the fake kernel, not by the rig's linkState, and whose bond has
// its machine. The bond monitor does not run: the test takes its turns
// (bondRig.step, or look), so what the bond sees, and when, is the test's.
type bondFollow struct {
	*bondRig
	k   *fakeKernel
	clk *operClock
}

func newBondFollow(t *testing.T, members, bond string, eth0, eth1 bool) *bondFollow {
	t.Helper()
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", eth0), 8: rawLink("eth1", eth1), linkMark: rawLink("mark0", true)})
	clk := newOperClock(t)
	linkRetryMin = time.Hour // the fake kernel's cleanup puts it back
	b := &bondFollow{bondRig: newBondRigMembers(t, members, bond), k: k, clk: clk}
	b.mu.Lock()
	b.up["eth0"], b.up["eth1"] = eth0, eth1
	b.mu.Unlock()
	b.peer.SetLink(0, eth0, b.now)
	b.peer.SetLink(1, eth1, b.now)
	b.r.linkState = nil // the members are the link monitor's readings
	b.r.runWatches(b.watches())
	t.Cleanup(b.r.stopLinkMonitor)
	eventually(t, "the monitor's first reads", func() bool { return k.subscriptions() == 1 && k.toldOf(7) >= 2 && k.toldOf(linkMark) >= 2 })
	return b
}

// watches is what startLinkMonitor follows for this rig: the two members,
// the marker, and the bond.
func (b *bondFollow) watches() []*linkWatch {
	ws := []*linkWatch{
		{name: "eth0", driver: "afpacket", index: 7, dev: "eth0", id: linkNetdev(7)},
		{name: "eth1", driver: "afpacket", index: 8, dev: "eth1", id: linkNetdev(8)},
		{name: "mark0", driver: "afpacket", index: linkMark, dev: "mark0", id: linkNetdev(linkMark)},
	}
	return append(ws, b.r.bondWatchesOf(ws)...)
}

// member sets a member's carrier on the fake kernel (and on the partner's
// side of the wire), and returns once the link monitor has read it. The bond
// has not looked yet.
func (b *bondFollow) member(name string, up bool) {
	b.t.Helper()
	idx := map[string]int{"eth0": 7, "eth1": 8}[name]
	b.k.set(func() { b.k.dev[idx] = rawLink(name, up) })
	b.link(name, up)
	b.k.notify(linkUpdate(unix.RTM_NEWLINK, idx, netlink.OperUp))
	b.k.processed(b.t)
}

// look is one turn of the bond monitor at the test's time.
func (b *bondFollow) look() { b.step() }

func (b *bondFollow) bond() OperLink { return b.r.OperLinks()(bondLif) }

func (b *bondFollow) status() OperStatus {
	b.t.Helper()
	s, ok := b.r.OperStatusOf("bond0")
	if !ok {
		b.t.Fatal("bond0 has no machine")
	}
	return s
}

// A static bond over two members: one lost leaves the bundle, and routing,
// alone; both lost withdraw the bond and its VLAN units at once, for no
// carrier; one back returns them after the up hold, by the bond's hold alone
// (a member's own hold is not stacked on it).
func TestBondFollowStatic(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, true)
	b.look()
	if l := b.bond(); !l.Eligible || !b.r.OperLinks()(bondUnit).Eligible {
		t.Fatalf("both members up: bond %+v, unit eligible %v", l, b.r.OperLinks()(bondUnit).Eligible)
	}
	rev, loss := b.r.OperRevision(), b.bond().LossRev

	b.member("eth0", false)
	b.look()
	if l := b.bond(); !l.Eligible || l.LossRev != loss {
		t.Fatalf("one member down: bond %+v; want eligible and no loss", l)
	}
	if s := b.status(); s.Flaps != 0 || s.Reason != OperReasonNone {
		t.Fatalf("one member down: %+v; the bundle never went", s)
	}
	b.member("eth0", true)
	b.look()

	b.member("eth0", false)
	b.member("eth1", false)
	b.look()
	if l := b.bond(); l.Eligible || l.LossRev == loss {
		t.Fatalf("both members down: bond %+v; want withdrawn with a loss", l)
	}
	if b.r.OperLinks()(bondUnit).Eligible {
		t.Fatal("both members down: the bond's VLAN unit is still routed")
	}
	if s := b.status(); s.Reason != OperReasonCarrier || s.Observed != OperDown {
		t.Fatalf("both members down: %+v; want down for no carrier", s)
	}
	if b.r.OperRevision() == rev {
		t.Fatal("both members down: no revision")
	}

	b.clk.advance(5 * time.Second)
	b.member("eth1", true)
	up := b.clk.Now()
	b.look()
	if s := b.status(); s.Eligible || s.Reason != OperReasonHoldUp || !s.HoldUntil.Equal(up.Add(time.Second)) {
		t.Fatalf("one member back: %+v; want held up until +1s, the bond's hold alone", s)
	}
	b.clk.advance(time.Second)
	eventually(t, "the bond back after its hold", func() bool { return b.bond().Eligible })
	if !b.r.OperLinks()(bondUnit).Eligible {
		t.Fatal("the bond is back and its VLAN unit is not")
	}
}

// The members' machines decide nothing for the bond: a member that comes back
// is a member to send on at once (its raw reading), and the bond's own hold
// is the only one. Were a member's eligibility the bond's input, the bond
// would wait the member's hold and then its own.
func TestBondFollowMemberHoldNotStacked(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", false, false)
	b.look()
	if b.bond().Eligible {
		t.Fatal("no member up: the bond is routed")
	}
	b.member("eth0", true)
	b.look()
	if s, _ := b.r.OperStatusOf("eth0"); s.Eligible {
		t.Fatalf("the member is past its own hold already: %+v", s)
	}
	if !b.r.BondSends("bond0") {
		t.Fatal("a member read up is not sent on: the bond waits on the member's hold")
	}
	b.clk.advance(time.Second)
	eventually(t, "the bond up after one hold", func() bool { return b.bond().Eligible })
}

// min-links: a bond with fewer usable members than its min-links is out of
// routing, and says why.
func TestBondFollowMinLinks(t *testing.T) {
	b := newBondFollow(t, bothMembers, "min-links 2;", true, true)
	b.look()
	if !b.bond().Eligible {
		t.Fatal("both members up, min-links 2: not routed")
	}
	b.member("eth0", false)
	b.look()
	if s := b.status(); s.Eligible || s.Reason != OperReasonMinLinks {
		t.Fatalf("one member of min-links 2: %+v; want withdrawn for min-links", s)
	}
	b.member("eth1", false)
	b.look()
	if s := b.status(); s.Reason != OperReasonCarrier {
		t.Fatalf("no member up: %+v; want no carrier, which says more than min-links", s)
	}
}

// An LACP bond is routed once its partner agrees, and withdrawn when the
// partner stops speaking LACP while every carrier stays up. One member's
// partner going silent leaves the bundle, and routing, alone.
func TestBondFollowLACP(t *testing.T) {
	b := newBondFollow(t, bothMembers, "lacp active;", true, true)
	b.look()
	if s := b.status(); s.Eligible || s.Reason != OperReasonLACP {
		t.Fatalf("before the partner agreed: %+v; want out of routing for lacp", s)
	}
	b.run(5 * time.Second)
	b.want("negotiated", ports(0, 1), ports(0, 1))
	b.clk.advance(time.Second)
	b.look()
	eventually(t, "the bond routed after the agreement and the hold", func() bool { return b.bond().Eligible })
	loss := b.bond().LossRev

	b.mute[0] = true
	b.run(5 * time.Second)
	if l := b.bond(); !l.Eligible || l.LossRev != loss {
		t.Fatalf("one member's partner silent: bond %+v; the other carries it", l)
	}

	b.mute[1] = true
	b.run(5 * time.Second)
	if b.r.BondSends("bond0") {
		t.Fatal("the partner is silent on both links and the bond still sends")
	}
	if s := b.status(); s.Eligible || s.Reason != OperReasonLACP {
		t.Fatalf("partner silent, carrier up: %+v; want withdrawn for lacp", s)
	}
	if o, _ := b.r.OperStatusOf("eth0"); !o.Eligible {
		t.Fatalf("the member's carrier is up and its machine says %+v", o)
	}
}

// A bundle that keeps going and coming back is damped once, at the bundle:
// its up hold grows as a port's does (operDampHold).
func TestBondFollowDampedOnce(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, true)
	b.look()
	var holds []time.Duration
	for range 4 {
		b.member("eth0", false)
		b.member("eth1", false)
		b.look()
		if b.bond().Eligible {
			t.Fatal("the last member lost and the bond is still routed")
		}
		b.member("eth0", true)
		b.member("eth1", true)
		b.look()
		s := b.status()
		holds = append(holds, s.UpHold)
		b.clk.advance(s.UpHold)
		eventually(t, "back after the hold", func() bool { return b.bond().Eligible })
	}
	if holds[0] != time.Second || holds[1] <= holds[0] || holds[3] <= holds[1] {
		t.Fatalf("up holds %v: want 1s, then growing", holds)
	}
	for _, m := range []string{"eth0", "eth1"} {
		if s, _ := b.r.OperStatusOf(m); s.Eligible != true {
			t.Fatalf("member %s: %+v", m, s)
		}
	}
}

// Every member lost and back between two looks of the bond: the bond never
// saw itself without a member, and is routed throughout, but its loss stamp
// moves, for the workers to forget the neighbors they learned on it.
func TestBondFollowCoalescedLoss(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, true)
	b.look()
	loss := b.bond().LossRev
	for _, m := range []string{"eth0", "eth1"} {
		b.member(m, false)
		b.member(m, true)
	}
	b.look()
	if l := b.bond(); !l.Eligible || l.LossRev == loss {
		t.Fatalf("both members lost and back unseen: bond %+v (stamp was %d); want routed, with a new stamp", l, loss)
	}
	// One member lost and back while the other stayed: nothing to forget.
	loss = b.bond().LossRev
	b.member("eth0", false)
	b.member("eth0", true)
	b.look()
	if l := b.bond(); l.LossRev != loss {
		t.Fatalf("one member lost and back, the other up throughout: stamp %d, was %d", l.LossRev, loss)
	}
}

// A member that cannot be read is not down: the bond keeps what it last knew
// of it. A bond none of whose members can be read gives its machine no
// answer, which decides nothing.
func TestBondFollowUnknownIsNotDown(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, false)
	b.look()
	b.k.set(func() { b.k.err[7] = unix.EMFILE })
	b.k.notify(linkUpdate(unix.RTM_NEWLINK, 7, netlink.OperUp))
	b.k.processed(t)
	b.look()
	if !b.r.BondSends("bond0") || !b.bond().Eligible {
		t.Fatalf("its one up member unreadable: sends %v, %+v", b.r.BondSends("bond0"), b.bond())
	}
	b.k.set(func() { b.k.err[8] = unix.EMFILE })
	b.k.notify(linkUpdate(unix.RTM_NEWLINK, 8, netlink.OperUp))
	b.k.processed(t)
	b.look()
	if !b.bond().Eligible {
		t.Fatalf("every member unreadable: %+v", b.status())
	}
}

// The first answer the runner publishes has the bonds worked out: a bond
// whose members are all down at start is out of routing before the bond
// monitor has run at all.
func TestBondFollowFirstAnswerAtStart(t *testing.T) {
	for _, tc := range []struct {
		name string
		bond string
	}{{"static", ""}, {"lacp", "lacp active;"}} {
		t.Run(tc.name, func(t *testing.T) {
			k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", false), 8: rawLink("eth1", false), linkMark: rawLink("mark0", true)})
			newOperClock(t)
			b := &bondFollow{bondRig: newBondRigMembers(t, bothMembers, tc.bond), k: k}
			b.r.linkState = nil
			var seen []bool
			b.r.SetOperHook(func() { seen = append(seen, b.r.OperLinks()(bondLif).Eligible) })
			b.r.runWatches(b.watches())
			t.Cleanup(b.r.stopLinkMonitor)
			if b.r.OperLinks()(bondLif).Eligible || b.r.OperLinks()(bondUnit).Eligible {
				t.Fatal("the runner started with a bond routed whose members are all down")
			}
			for i, e := range seen {
				if e {
					t.Fatalf("answer %d of the start had the bond routed: %v", i, seen)
				}
			}
			if len(seen) == 0 {
				t.Fatal("the start rang nothing")
			}
		})
	}
}

// A dpdk port on a kernel netdev (driver dpdk, named after the netdev) may be
// a bond member, and is read like any netdev port: the bond follows it.
func TestBondFollowKernelNamedDpdkMember(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    eth0 { driver dpdk; }
    eth1 { driver dpdk; }
    bond0 { bond { member eth0; member eth1; } address 10.0.9.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("a kernel-named dpdk member refused: %v", err)
	}
	k := newFakeKernel(t, map[int]linkRaw{7: rawLink("eth0", true), 8: rawLink("eth1", true), linkMark: rawLink("mark0", true)})
	clk := newOperClock(t)
	r := bondBoot(t, cfg)
	r.dpdkLinks = map[string]dpdkLink{"eth0": {kernelIfIndex: 7}, "eth1": {kernelIfIndex: 8}}
	ws := r.driverWatchesOf(cfg)
	if len(ws) != 2 || ws[0].src != linkSrcNetdev || ws[1].src != linkSrcNetdev {
		t.Fatalf("the dpdk members are not followed on their netdevs: %+v", ws)
	}
	ws = append(ws, &linkWatch{name: "mark0", driver: "afpacket", index: linkMark, dev: "mark0", id: linkNetdev(linkMark)})
	ws = append(ws, r.bondWatchesOf(ws)...)
	r.runWatches(ws)
	t.Cleanup(r.stopLinkMonitor)
	eventually(t, "the monitor's first reads", func() bool { return k.subscriptions() == 1 && k.toldOf(7) >= 2 && k.toldOf(linkMark) >= 2 })
	if !r.OperLinks()(bondLif).Eligible {
		t.Fatal("both dpdk members up: the bond is not routed")
	}
	for _, i := range []int{7, 8} {
		k.set(func() { k.dev[i] = rawLink("eth", false) })
		k.notify(linkUpdate(unix.RTM_NEWLINK, i, netlink.OperUp))
	}
	k.processed(t)
	r.bondStep(clk.Now(), true, nil)
	if r.OperLinks()(bondLif).Eligible {
		t.Fatal("both dpdk members down: the bond is still routed")
	}
}

// A bond is carried across a port restart by its name, its members and how
// it aggregates them: the same bond goes on from what it knew, another is a
// new bundle.
func TestBondIdentity(t *testing.T) {
	a := bondApplied{members: []string{"eth0", "eth1"}}
	same := bondApplied{members: []string{"eth0", "eth1"}, lacpRate: config.LACPSlow}
	for what, other := range map[string]bondApplied{
		"members":   {members: []string{"eth0"}},
		"order":     {members: []string{"eth1", "eth0"}},
		"lacp":      {members: []string{"eth0", "eth1"}, lacp: config.LACPActive},
		"min-links": {members: []string{"eth0", "eth1"}, minLinks: 2},
	} {
		if bondIdentity("bond0", a).same(bondIdentity("bond0", other)) {
			t.Errorf("another %s, the same bundle", what)
		}
	}
	if !bondIdentity("bond0", a).same(bondIdentity("bond0", same)) {
		t.Error("a timer changed, and the bundle is another")
	}
	if bondIdentity("bond0", a).same(bondIdentity("bond1", a)) {
		t.Error("two bonds, one bundle")
	}
}

// A member's reading that changes wakes the bond monitor (bondKick): the
// bond is worked out again then, not at its next poll.
func TestBondFollowMemberChangeWakesTheBond(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, true)
	select {
	case <-b.r.bondWake: // the first reads' own
	default:
	}
	b.member("eth0", false)
	select {
	case <-b.r.bondWake:
	default:
		t.Fatal("a member went down and the bond monitor was not woken")
	}
}

// The bond hooks are a fan-out, rung with no runner lock held: a hook may
// call back into the runner. Run under -race with the link monitor, the bond
// monitor and a stream of member changes, hooks that read everything a
// consumer would must neither deadlock nor race.
func TestBondFollowHooksDuringLinkChanges(t *testing.T) {
	b := newBondFollow(t, bothMembers, "", true, true)
	r := b.r
	var rings, adds atomic.Int32
	// A hook rung with bondMu or linkMu held deadlocks here: BondSends
	// takes the one, OperStatusOf the other.
	consumer := func(n *atomic.Int32) func() {
		return func() {
			n.Add(1)
			r.BondSends("bond0")
			r.BondLACPUp("bond0")
			r.OperLinks()(bondLif)
			r.OperStatusOf("bond0")
			r.PortStateOf("bond0")
			r.Link("eth0")
		}
	}
	r.AddBondHook(consumer(&rings))
	remove := r.AddBondHook(consumer(&adds))
	r.SetOperHook(func() { r.OperLinks()(bondLif); r.BondSends("bond0") })
	r.startBondMonitor()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // a consumer reading the bond from outside, all along
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				r.BondBriefOf("bond0")
				r.OperStatusOf("bond0")
			}
		}
	}()
	for i := range 40 {
		up := i%2 == 1
		for _, idx := range []int{7, 8} {
			b.k.set(func() { b.k.dev[idx] = rawLink("eth", up) })
			b.k.notify(linkUpdate(unix.RTM_NEWLINK, idx, netlink.OperUp))
		}
		b.clk.advance(300 * time.Millisecond)
		time.Sleep(2 * time.Millisecond)
	}
	b.k.processed(t)
	close(stop)
	wg.Wait()
	eventually(t, "the hooks rung", func() bool { return rings.Load() > 0 && adds.Load() > 0 })
	remove()
	n := adds.Load()
	r.bondBell.Store(true)
	r.bondRing()
	if adds.Load() != n {
		t.Fatal("a removed hook was rung")
	}
}

// A bond's restart grace: the longest of its members', and the whole grace
// for an LACP bond, which is down after a restart until its partner agrees.
func TestBondFollowGrace(t *testing.T) {
	for _, tc := range []struct {
		name, bond, driver, kdrv string
		want                     time.Duration
	}{
		{"static on afpacket", "", "afpacket", "", 0},
		{"static on afxdp over veth", "", "afxdp", "veth", 0},
		{"static on afxdp over a NIC", "", "afxdp", "ixgbe", operGraceAFXDP},
		{"lacp on afpacket", "lacp active;", "afpacket", "", operGraceLACP},
		{"lacp on afxdp over a NIC", "lacp active;", "afxdp", "ixgbe", operGraceLACP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bondBoot(t, bondParse(t, bothMembers, tc.bond))
			ws := []*linkWatch{
				{name: "eth0", driver: tc.driver, kdrv: tc.kdrv, src: linkSrcNetdev},
				{name: "eth1", driver: "afpacket", src: linkSrcNetdev},
			}
			bw := r.bondWatchesOf(ws)
			if len(bw) != 1 || bw[0].src != linkSrcBond {
				t.Fatalf("bond watches %+v", bw)
			}
			if got := operGraceFor(bw[0]); got != tc.want {
				t.Fatalf("grace %v, want %v", got, tc.want)
			}
		})
	}
}

// The member carrying the bond lost and another one back, both between two
// looks: up at both looks, but no member was up throughout, so the bundle
// may have had none in between, and its loss stamp moves. With the other
// member up throughout, it does not. (Review lf-b304, TestClosingBondSwap.)
func TestBondFollowSwappedMembers(t *testing.T) {
	for _, steady := range []bool{true, false} {
		t.Run(map[bool]string{true: "continuous", false: "disjoint"}[steady], func(t *testing.T) {
			b := newBondFollow(t, bothMembers, "", true, steady)
			b.look()
			before := b.bond()
			if !before.Eligible {
				t.Fatalf("initial bond %+v, want routed", before)
			}
			b.member("eth0", false)
			if !steady {
				b.member("eth1", true)
			}
			b.look()
			after := b.bond()
			if !after.Eligible || (after.LossRev == before.LossRev) != steady {
				t.Fatalf("before %+v, after %+v: want routed, a new stamp only when no member was up throughout", before, after)
			}
		})
	}
}

// An LACP bond in its up hold whose members are both lost before the bond
// monitor looks at their links again: an LACP timer pass (and a partner's
// LACPDU, which takes the same path) works the bundle out from the links as
// last read, and must not end the hold on them. The members read otherwise
// since are read again first. (Review lf-b304, TestClosingLACP.)
func TestBondFollowLACPTimerReadsStaleMembers(t *testing.T) {
	b := newBondFollow(t, bothMembers, "lacp active;", true, true)
	b.look()
	b.run(5 * time.Second)
	b.want("negotiated", ports(0, 1), ports(0, 1))
	if l := b.bond(); l.Eligible || l.PrimeRev == 0 {
		t.Fatalf("negotiated: %+v, want in its up hold", l)
	}
	b.member("eth0", false)
	b.member("eth1", false)
	b.clk.advance(time.Second)
	b.r.bondStep(b.now.Add(100*time.Millisecond), false, nil)
	if l := b.bond(); l.Eligible {
		t.Fatalf("both members down, LACP timer pass: %+v, want not routed", l)
	}
	if s := b.status(); s.Reason != OperReasonCarrier {
		t.Fatalf("both members down: %+v, want out of routing for no carrier", s)
	}
}
