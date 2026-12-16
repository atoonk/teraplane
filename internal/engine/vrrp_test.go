package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/vrrp"
)

// These tests run real virtual routers on the commit rig's one worker: the
// runner's monitor on the wall clock, with an advertisement interval short
// enough (20 ms, so a Backup takes over after some 70 ms of silence) that a
// test waits for a takeover and does not arrange one.

const (
	vrGroup = "vrrp 10 { address 192.0.2.1; address 2001:db8::1; advertise-interval 0.02; }"
	vrOwn   = "address 192.0.2.2/24; address 2001:db8::2/64;"
)

func vrText(a, routes string) string { return acText(vrOwn+" "+a, routes) }

var (
	vrVIP4 = netip.MustParsePrefix("192.0.2.1/32")
	vrVIP6 = netip.MustParsePrefix("2001:db8::1/128")
	vrIfA  = config.LogicalIf{Device: "a"}
)

// vrLocal reports whether the RIB holds p as a local entry of interface a in
// table.
func vrLocal(g *acRig, table string, p netip.Prefix) bool {
	for _, c := range g.e.RIB().Candidates(table) {
		if c.Prefix == p && c.Source == rib.SourceLocal && c.If == vrIfA {
			return true
		}
	}
	return false
}

func vrHas(state []string, line string) bool { return slices.Contains(state, line) }

// vrWait polls until ok, for as long as a slow machine may need.
func vrWait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("never happened: %s", what)
}

// vrHolds is the whole of "this router is the Active Router" as the engine's
// side sees it: the worker answers for the addresses and has their routes, and
// the RIB has them as local entries.
func vrHolds(g *acRig) bool {
	st := g.state()
	return vrLocal(g, "main", vrVIP4) && vrLocal(g, "main", vrVIP6) &&
		vrHas(st, "addr a 192.0.2.1") && vrHas(st, "addr a 2001:db8::1") &&
		vrHas(st, "route 192.0.2.1/32 local if0") && vrHas(st, "route 2001:db8::1/128 local if0")
}

// vrGone is the opposite, in full: no trace on the worker or in the RIB.
func vrGone(g *acRig) bool {
	if vrLocal(g, "main", vrVIP4) || vrLocal(g, "main", vrVIP6) {
		return false
	}
	for _, l := range g.state() {
		if strings.Contains(l, "192.0.2.1/32") || strings.Contains(l, "2001:db8::1/128") ||
			l == "addr a 192.0.2.1" || l == "addr a 2001:db8::1" {
			return false
		}
	}
	return true
}

// vrBetter keeps a better router's advertisements arriving on interface a
// until the returned stop is called: both families, priority 200.
func vrBetter(g *acRig) (stop func()) {
	g.t.Helper()
	var frames [][]byte
	for _, src := range []string{"192.0.2.3", "fe80::3"} {
		s := netip.MustParseAddr(src)
		a := vrrp.Advert{Version: 3, VRID: 10, Priority: 200, Interval: 20 * time.Millisecond,
			Addrs: []netip.Addr{vrVIP4.Addr()}}
		if s.Is6() {
			a.Addrs = []netip.Addr{vrrp.LinkLocal(10), vrVIP6.Addr()}
		}
		frames = append(frames, a.Frame(s, 0))
	}
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			g.r.Exec(func(dp *dataplane.Dataplane) {
				for _, fr := range frames {
					id, ok := dp.Pool.AllocChainFrom(fr)
					if !ok {
						continue
					}
					dp.Pool.Meta(id).InputIf = 0
					f := dp.GetFrame()
					f.Buffers[0], f.N = id, 1
					dp.SendFrame(dp.EthernetInput, f)
					dp.RunPending()
				}
			})
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	return func() { close(done); <-ended }
}

// The addresses a router holds as Active Router are local entries in the RIB
// for exactly as long as it holds them, whether a commit or the protocol moved
// them.
func TestVRRPAddressesFollowTheRouterIntoTheRIB(t *testing.T) {
	g := acBoot(t, vrText(vrGroup, ""))
	if g.e.vrrpAddrs == nil {
		t.Fatal("the engine did not attach to the runner's virtual routers at boot")
	}
	vrWait(t, "takeover after boot", func() bool { return vrHolds(g) })

	// A better router appears: nothing of the addresses stays.
	stop := vrBetter(g)
	vrWait(t, "yield to a better router", func() bool { return vrGone(g) })
	// It goes silent: back, with no commit in between.
	stop()
	vrWait(t, "takeover from a silent router", func() bool { return vrHolds(g) })

	// A commit takes the virtual router away. The RIB and the worker agree
	// when the commit returns, not when a reader catches up.
	if err := g.commit(vrText("", "")); err != nil {
		t.Fatalf("commit without the virtual router: %v", err)
	}
	if !vrGone(g) {
		t.Fatalf("after the commit that removed the virtual router:\n%s\nRIB: %v",
			strings.Join(g.state(), "\n"), g.e.RIB().Candidates("main"))
	}
	// And one puts it back: a new router starts as Backup.
	if err := g.commit(vrText(vrGroup, "")); err != nil {
		t.Fatalf("commit with the virtual router: %v", err)
	}
	if vrLocal(g, "main", vrVIP4) {
		t.Fatal("a virtual router one commit old is in the RIB as if Active")
	}
	vrWait(t, "takeover after the commit", func() bool { return vrHolds(g) })

	// One address fewer in the group: the instance is replaced, and the
	// address taken out is gone from the RIB at once.
	if err := g.commit(vrText("vrrp 10 { address 192.0.2.1; advertise-interval 0.02; }", "")); err != nil {
		t.Fatalf("commit without the IPv6 address: %v", err)
	}
	if vrLocal(g, "main", vrVIP6) {
		t.Fatal("an address no longer in the group is still a local entry")
	}
	vrWait(t, "IPv4 alone", func() bool {
		st := g.state()
		return vrLocal(g, "main", vrVIP4) && vrHas(st, "addr a 192.0.2.1") &&
			!vrLocal(g, "main", vrVIP6) && !vrHas(st, "addr a 2001:db8::1")
	})
}

// A commit that replaces a virtual router (here: one more address in it) puts
// a new one in its place, which starts as Backup. The address the old one held
// is still configured, so nothing but a look at the runner takes it out of the
// RIB, and the commit takes that look itself: with the lock held throughout,
// the runner's bell has had no reader.
func TestVRRPCommitLeavesTheRIBExact(t *testing.T) {
	g := acBoot(t, vrText("vrrp 10 { address 192.0.2.1; advertise-interval 0.02; }", ""))
	vrWait(t, "takeover after boot", func() bool {
		return vrLocal(g, "main", vrVIP4) && vrHas(g.state(), "addr a 192.0.2.1")
	})
	if err := g.e.SetCandidate(vrText("vrrp 10 { address 192.0.2.1; address 192.0.2.9; advertise-interval 0.02; }", "")); err != nil {
		t.Fatal(err)
	}
	g.e.mu.Lock()
	_, err := g.e.commitLocked(CommitOpts{Comment: "t"}, api.EventCommit)
	held, cands := g.e.vrrpAddrs, g.e.rib.Candidates("main")
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if len(held) != 0 {
		t.Errorf("the engine believes the router still holds %v", held)
	}
	for _, c := range cands {
		if c.Prefix == vrVIP4 {
			t.Errorf("still in the RIB when the commit returned: %+v", c)
		}
	}
	vrWait(t, "takeover with both addresses", func() bool {
		st := g.state()
		return vrLocal(g, "main", vrVIP4) && vrLocal(g, "main", netip.MustParsePrefix("192.0.2.9/32")) &&
			vrHas(st, "addr a 192.0.2.1") && vrHas(st, "addr a 192.0.2.9")
	})
}

// A host route for a virtual address from another source is behind the
// address while the router holds it and installed when it does not, any number
// of times, and the worker ends each round exactly as it ended the last.
func TestVRRPAddressAndACompetingRoute(t *testing.T) {
	const routes = "route 192.0.2.1/32 { next-hop 10.2.0.9; } route 2001:db8::1/128 { next-hop 2001:db8:2::9; }"
	const static4, static6 = "route 192.0.2.1/32 static via 10.2.0.9 if1", "route 2001:db8::1/128 static via 2001:db8:2::9 if1"
	g := acBoot(t, vrText(vrGroup, routes))
	held := func() bool {
		st := g.state()
		return vrHolds(g) && !vrHas(st, static4) && !vrHas(st, static6)
	}
	yielded := func() bool {
		st := g.state()
		return vrHas(st, static4) && vrHas(st, static6) && !vrLocal(g, "main", vrVIP4) &&
			!vrHas(st, "addr a 192.0.2.1") && !vrHas(st, "addr a 2001:db8::1")
	}
	source := func(want string) {
		t.Helper()
		for _, p := range []netip.Prefix{vrVIP4, vrVIP6} {
			if got, _ := g.e.RIB().ActiveSource("main", p); got != want {
				t.Errorf("%s is the RIB's %q route, want %q", p, got, want)
			}
		}
	}
	vrWait(t, "takeover over the static routes", held)
	source(rib.SourceLocal)
	first := g.state()
	var firstYield []string
	for round := range 3 {
		stop := vrBetter(g)
		vrWait(t, "the static routes while a better router has the address", yielded)
		source(rib.SourceStatic)
		if round == 0 {
			firstYield = g.state()
		} else if got := g.state(); !slices.Equal(got, firstYield) {
			t.Fatalf("round %d, yielded:\n%s\nfirst round:\n%s", round, strings.Join(got, "\n"), strings.Join(firstYield, "\n"))
		}
		stop()
		vrWait(t, "the address back over the static routes", held)
		source(rib.SourceLocal)
		if got := g.state(); !slices.Equal(got, first) {
			t.Fatalf("round %d, held:\n%s\nfirst:\n%s", round, strings.Join(got, "\n"), strings.Join(first, "\n"))
		}
	}
	// One commit that takes the virtual router away and brings the routes,
	// and one that does the reverse: the slot changes hands inside a commit.
	if err := g.commit(vrText(vrGroup, "")); err != nil {
		t.Fatal(err)
	}
	if !held() {
		t.Fatalf("after the commit that removed the static routes:\n%s", strings.Join(g.state(), "\n"))
	}
	alone := g.state()
	if err := g.commit(vrText("", routes)); err != nil {
		t.Fatal(err)
	}
	if got := g.state(); !slices.Equal(got, firstYield) {
		t.Fatalf("routes for the virtual router, in one commit:\n%s\nyielded to a router:\n%s", strings.Join(got, "\n"), strings.Join(firstYield, "\n"))
	}
	source(rib.SourceStatic)
	if err := g.commit(vrText(vrGroup, "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the address back, the routes gone", held)
	if got := g.state(); !slices.Equal(got, alone) {
		t.Fatalf("the virtual router for the routes, in one commit:\n%s\nbefore:\n%s", strings.Join(got, "\n"), strings.Join(alone, "\n"))
	}
	if err := g.commit(vrText(vrGroup, routes)); err != nil {
		t.Fatal(err)
	}
	if got := g.state(); !slices.Equal(got, first) {
		t.Fatalf("the routes added behind the address:\n%s\nfirst:\n%s", strings.Join(got, "\n"), strings.Join(first, "\n"))
	}
	// The same by commit.
	if err := g.commit(vrText("", routes)); err != nil {
		t.Fatal(err)
	}
	if !yielded() {
		t.Fatalf("after the commit that removed the virtual router:\n%s", strings.Join(g.state(), "\n"))
	}
	if got := g.state(); !slices.Equal(got, firstYield) {
		t.Fatalf("removed by commit:\n%s\nyielded to a router:\n%s", strings.Join(got, "\n"), strings.Join(firstYield, "\n"))
	}
	if err := g.commit(vrText(vrGroup, routes)); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the address back after the commit", held)
	if got := g.state(); !slices.Equal(got, first) {
		t.Fatalf("back by commit:\n%s\nfirst:\n%s", strings.Join(got, "\n"), strings.Join(first, "\n"))
	}
}

// A commit that fails after it changed the virtual routers puts them back, and
// the RIB with them.
func TestVRRPCommitThatFailsIsUndone(t *testing.T) {
	g := acBoot(t, vrText(vrGroup, ""))
	vrWait(t, "takeover after boot", func() bool { return vrHolds(g) })
	// Removing the group is applied (vrrp) before the geo database that is
	// not there fails the commit.
	if err := g.commit(acBadGeo + vrText("", "")); err == nil {
		t.Fatal("a commit with a country database that does not exist succeeded")
	}
	// The old router is back as a new instance: Backup first, then Active.
	vrWait(t, "the virtual router back after the failed commit", func() bool { return vrHolds(g) })
	if got := g.e.active.Load().Effective.Interfaces["a"].VRRP[10]; got == nil {
		t.Fatal("the active configuration lost the virtual router to a failed commit")
	}

	// And the other way: a failed commit that added one leaves none.
	g2 := acBoot(t, vrText("", ""))
	if err := g2.commit(acBadGeo + vrText(vrGroup, "")); err == nil {
		t.Fatal("a commit with a country database that does not exist succeeded")
	}
	time.Sleep(300 * time.Millisecond) // four times what a takeover needs
	if !vrGone(g2) {
		t.Fatalf("a virtual router from a failed commit took over:\n%s", strings.Join(g2.state(), "\n"))
	}
	if got := g2.r.VRRPActiveAddrs(); len(got) != 0 {
		t.Fatalf("the runner still runs a virtual router from a failed commit: %v", got)
	}
}

// An interface that moves to another table takes the addresses it holds as
// Active Router with it, in the RIB as on the worker.
func TestVRRPAddressesMoveTablesWithTheInterface(t *testing.T) {
	text := func(table string) string {
		return `interfaces {
    a { driver afpacket; ` + table + ` ` + vrOwn + ` ` + vrGroup + ` }
    b { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } table blue { } }`
	}
	g := acBoot(t, text(""))
	vrWait(t, "takeover after boot", func() bool { return vrHolds(g) })
	if err := g.commit(text("table blue;")); err != nil {
		t.Fatal(err)
	}
	if vrLocal(g, "main", vrVIP4) || vrLocal(g, "main", vrVIP6) {
		t.Error("the virtual addresses are still local in main")
	}
	if !vrLocal(g, "blue", vrVIP4) || !vrLocal(g, "blue", vrVIP6) {
		t.Errorf("the virtual addresses are not local in blue: %v", g.e.RIB().Candidates("blue"))
	}
	st := g.state()
	for _, want := range []string{"route[fib1] 192.0.2.1/32 local if0", "route[fib1] 2001:db8::1/128 local if0"} {
		if !vrHas(st, want) {
			t.Errorf("missing %q in:\n%s", want, strings.Join(st, "\n"))
		}
	}
	for _, l := range st {
		if l == "route 192.0.2.1/32 local if0" || l == "route 2001:db8::1/128 local if0" {
			t.Errorf("left behind in main: %s", l)
		}
	}
}

// The bell after Close is for nobody: a runner that stops later must not
// reach into an engine that is gone.
func TestVRRPBellAfterClose(t *testing.T) {
	g := acBoot(t, vrText(vrGroup, ""))
	vrWait(t, "takeover after boot", func() bool { return vrHolds(g) })
	g.e.Close()
	before := g.e.rib.Candidates("main")
	stop := vrBetter(g)
	vrWait(t, "the runner yields", func() bool { return len(g.r.VRRPActiveAddrs()) == 0 })
	stop()
	time.Sleep(50 * time.Millisecond)
	g.e.mu.Lock()
	after, addrs := g.e.rib.Candidates("main"), g.e.vrrpAddrs
	g.e.mu.Unlock()
	if len(after) != len(before) || len(addrs) == 0 {
		t.Fatalf("a closed engine followed the runner: %d RIB entries (were %d), addresses %v", len(after), len(before), addrs)
	}
}

// The engine attaches to a runner whose virtual routers already run: a router
// that took over before anyone listened is read, not waited for, and the next
// change rings.
func TestVRRPAttachToARunningRouter(t *testing.T) {
	g := acBoot(t, vrText(vrGroup, ""))
	vrWait(t, "takeover after boot", func() bool { return vrHolds(g) })
	// As a new engine finds it: no bell, nothing known, nothing in the RIB.
	g.e.mu.Lock()
	g.r.SetVRRPHook(nil)
	g.e.vrrpAddrs = nil
	g.e.rib.SyncConnected(g.e.mirrorsLocked(g.e.active.Load().Effective))
	g.e.mu.Unlock()
	if vrLocal(g, "main", vrVIP4) {
		t.Fatal("the rig did not forget the virtual address")
	}
	g.e.mu.Lock()
	g.e.vrrpAttachLocked(g.r)
	g.r.ApplyRoutes(g.e.syncRoutesFromConfig(g.e.active.Load().Effective))
	held := g.e.vrrpAddrs[vrIfA]
	g.e.mu.Unlock()
	if want := hostPfx(vrVIP4.Addr(), vrVIP6.Addr()); !slices.Equal(held, want) {
		t.Fatalf("attached and read %v, want %v", held, want)
	}
	if !vrHolds(g) {
		t.Fatal("the addresses a running router held are not in the RIB after the attach")
	}
	stop := vrBetter(g)
	defer stop()
	vrWait(t, "the bell after the attach", func() bool { return vrGone(g) })
}

// Which of the addresses the runner holds are local entries under a given
// configuration: the ones it still has, in the table it has them in.
func TestVRRPMirrors(t *testing.T) {
	vlan := config.LogicalIf{Device: "a", VLAN: 100}
	e := &Engine{vrrpAddrs: map[config.LogicalIf][]netip.Prefix{
		vrIfA:            hostPfx(vrVIP4.Addr(), vrVIP6.Addr()),
		vlan:             hostPfx(netip.MustParseAddr("203.0.113.1")),
		{Device: "gone"}: hostPfx(netip.MustParseAddr("198.51.100.1")),
	}}
	const v100 = "address 203.0.113.2/24; vrrp 7 { address 203.0.113.1; }"
	text := func(a, table, sub string) string {
		return `interfaces {
    ` + a + ` { driver afpacket; ` + table + ` ` + vrOwn + ` ` + vrGroup + ` ` + sub + ` }
}
routing { table main { } table blue { } table red { } }`
	}
	for _, tc := range []struct {
		name, text string
		want       []string
	}{
		{"all of it", text("a", "", "vlan 100 { "+v100+" }"),
			[]string{"main 192.0.2.1/32 a", "main 2001:db8::1/128 a", "main 203.0.113.1/32 a.100"}},
		{"each in its table", text("a", "table blue;", "vlan 100 { table red; "+v100+" }"),
			[]string{"blue 192.0.2.1/32 a", "blue 2001:db8::1/128 a", "red 203.0.113.1/32 a.100"}},
		{"VLAN removed", text("a", "", ""),
			[]string{"main 192.0.2.1/32 a", "main 2001:db8::1/128 a"}},
		{"VLAN deactivated", text("a", "", "inactive: vlan 100 { "+v100+" }"),
			[]string{"main 192.0.2.1/32 a", "main 2001:db8::1/128 a"}},
		{"the VLAN's router removed", text("a", "", "vlan 100 { address 203.0.113.2/24; }"),
			[]string{"main 192.0.2.1/32 a", "main 2001:db8::1/128 a"}},
		{"another address in the VLAN's router", text("a", "", "vlan 100 { address 203.0.113.2/24; vrrp 7 { address 203.0.113.9; } }"),
			[]string{"main 192.0.2.1/32 a", "main 2001:db8::1/128 a"}},
		{"interface deactivated", text("inactive: a", "", "vlan 100 { "+v100+" }"), nil},
		{"interface removed", strings.Replace(text("b", "", ""), vrGroup, "", 1), nil},
	} {
		cfg, err := config.Parse("t", tc.text)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, m := range e.vrrpMirrors(cfg) {
			if m.Source != rib.SourceLocal {
				t.Errorf("%s: %s is a %q entry", tc.name, m.Prefix, m.Source)
			}
			name := m.If.Device
			if m.If.VLAN != 0 {
				name += fmt.Sprintf(".%d", m.If.VLAN)
			}
			got = append(got, fmt.Sprintf("%s %s %s", m.Table, m.Prefix, name))
		}
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", tc.name, got, tc.want)
		}
	}
}

// One family of an interface's virtual router changing hands while the other
// stays is a change: the interface is in both sets, with other addresses.
func TestVRRPSameAddrs(t *testing.T) {
	v4, v6 := vrVIP4.Addr(), vrVIP6.Addr()
	b := config.LogicalIf{Device: "b"}
	set := func(lif config.LogicalIf, addrs ...netip.Addr) map[config.LogicalIf][]netip.Prefix {
		return map[config.LogicalIf][]netip.Prefix{lif: hostPfx(addrs...)}
	}
	sub := map[config.LogicalIf][]netip.Prefix{vrIfA: {netip.PrefixFrom(v4, 24)}}
	for _, tc := range []struct {
		name string
		a, b map[config.LogicalIf][]netip.Prefix
		same bool
	}{
		{"nothing and nothing", nil, map[config.LogicalIf][]netip.Prefix{}, true},
		{"the same", set(vrIfA, v4, v6), set(vrIfA, v4, v6), true},
		{"IPv6 gone, IPv4 held", set(vrIfA, v4, v6), set(vrIfA, v4), false},
		{"another address", set(vrIfA, v4), set(vrIfA, v6), false},
		{"another interface", set(vrIfA, v4), set(b, v4), false},
		{"one more interface", set(vrIfA, v4), map[config.LogicalIf][]netip.Prefix{vrIfA: hostPfx(v4), b: hostPfx(v6)}, false},
		{"the address with its subnet", set(vrIfA, v4), sub, false},
		{"none left", set(vrIfA, v4), nil, false},
	} {
		if got := sameVRRPAddrs(tc.a, tc.b); got != tc.same {
			t.Errorf("%s: same = %t, want %t", tc.name, got, tc.same)
		}
		if got := sameVRRPAddrs(tc.b, tc.a); got != tc.same {
			t.Errorf("%s, the other way round: same = %t, want %t", tc.name, got, tc.same)
		}
	}
}

// A commit that changes only the interface's addresses reaches the virtual
// router on it: with the virtual address now the interface's own, the router
// is its owner, and back.
func TestVRRPAddressCommitReachesTheRouter(t *testing.T) {
	const group = "vrrp 10 { address 192.0.2.1; advertise-interval 0.02; }"
	g := acBoot(t, acText("address 192.0.2.2/24; "+group, ""))
	owner := func() (owner, active bool) {
		g.r.Exec(func(dp *dataplane.Dataplane) {
			for _, vg := range dp.VRRPGroups(0) {
				owner, active = vg.Owner, vg.Active
			}
		})
		return
	}
	vrWait(t, "takeover as a backup", func() bool { return vrLocal(g, "main", vrVIP4) })
	if o, a := owner(); o || !a {
		t.Fatalf("before: owner=%t active=%t", o, a)
	}
	if err := g.commit(acText("address 192.0.2.1/24; "+group, "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the router as the owner of its address", func() bool { o, a := owner(); return o && a })
	if got := g.r.VRRPActiveAddrs(); len(got) != 0 {
		t.Errorf("an owner's addresses are the interface's, not the router's to mirror: %v", got)
	}
	if !vrLocal(g, "main", vrVIP4) || !vrHas(g.state(), "route 192.0.2.1/32 local if0") {
		t.Errorf("the address is not local as the interface's own:\n%s", strings.Join(g.state(), "\n"))
	}
	if err := g.commit(acText("address 192.0.2.2/24; "+group, "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "a backup again, and Active", func() bool {
		o, a := owner()
		return !o && a && vrLocal(g, "main", vrVIP4) && vrHas(g.state(), "route 192.0.2.1/32 local if0")
	})
	if !vrHas(g.state(), "addr a 192.0.2.2") || vrHas(g.state(), "addr a 192.0.2.1/24") {
		t.Errorf("the interface's addresses after the way back:\n%s", strings.Join(g.state(), "\n"))
	}
}

func hostPfx(addrs ...netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}
