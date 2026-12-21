package engine

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/bfd"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// operView is one view of the links as the runner gives it: every interface
// of a device in down is down, a VLAN unit with its port. A unit that is down
// on a port that is up is not a state the runner has. No link was ever lost.
func operView(down ...config.LogicalIf) func() func(config.LogicalIf) runner.OperLink {
	return operLossView(nil, down...)
}

// operLossView is operView with the loss stamps of the devices in lost (a
// VLAN unit has its port's).
func operLossView(lost map[string]uint64, down ...config.LogicalIf) func() func(config.LogicalIf) runner.OperLink {
	return func() func(config.LogicalIf) runner.OperLink {
		return func(lif config.LogicalIf) runner.OperLink {
			return runner.OperLink{
				Eligible: !slices.ContainsFunc(down, func(d config.LogicalIf) bool { return d.Device == lif.Device }),
				LossRev:  lost[lif.Device],
			}
		}
	}
}

// Change eligibility with the same locking and snapshot as an engine
// reader. The worker and its mailbox are real (acBoot). A device that goes
// down takes a new loss stamp, as the runner's do, and keeps it when it is
// back.
func (g *acRig) operSet(down ...config.LogicalIf) {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	if g.lost == nil {
		g.lost = make(map[string]uint64)
	}
	for _, d := range down {
		if !slices.ContainsFunc(g.down, func(was config.LogicalIf) bool { return was.Device == d.Device }) {
			g.lostRev++
			g.lost[d.Device] = g.lostRev
		}
	}
	g.down = slices.Clone(down)
	g.e.operLinksOf = operLossView(maps.Clone(g.lost), down...)
	g.e.operSyncLocked(g.e.active.Load().Effective)
}

func (g *acRig) operWant(t *testing.T, prefix, kind string) {
	t.Helper()
	want := "route " + prefix + " "
	for _, s := range g.state() {
		if !strings.HasPrefix(s, want) {
			continue
		}
		if s != want+kind {
			t.Fatalf("got %q, want %s %q", s, prefix, kind)
		}
		return
	}
	if kind != "" {
		t.Fatalf("missing %s %s in %v", prefix, kind, g.state())
	}
}

const operText = `interfaces {
    a { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; }
    b { driver afpacket; address 10.0.1.1/24; address 2001:db8:1::1/64; }
}
routing { table main {
    route 203.0.113.0/24 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }
    route 2001:db8:100::/48 { next-hop 2001:db8::2; next-hop 2001:db8:1::2 distance 30; }
    route 192.0.2.0/24 { next-hop 10.0.0.2; next-hop 10.0.1.2; }
    route 198.18.5.0/24 { next-hop 10.0.0.2; }
    route 0.0.0.0/0 { next-hop 10.0.1.2; }
} }`

func TestOperRouteFailover(t *testing.T) {
	g := acBoot(t, operText)
	a := config.LogicalIf{Device: "a"}
	b := config.LogicalIf{Device: "b"}
	check := func(up bool) {
		t.Helper()
		g.operWant(t, "10.0.0.1/32", "local if0")
		g.operWant(t, "2001:db8::1/128", "local if0")
		g.operWant(t, "0.0.0.0/0", "static via 10.0.1.2 if1")
		if up {
			g.operWant(t, "10.0.0.0/24", "connected if0")
			g.operWant(t, "2001:db8::/64", "connected if0")
			g.operWant(t, "203.0.113.0/24", "static via 10.0.0.2 if0")
			g.operWant(t, "2001:db8:100::/48", "static via 2001:db8::2 if0")
			g.operWant(t, "198.18.5.0/24", "static via 10.0.0.2 if0")
			found := false
			for _, ri := range g.r.Routes("main") {
				if !ri.V6 && ri.Prefix4 == 0xc0000200 && ri.Plen == 24 {
					found = len(ri.Paths) == 2 && ri.Paths[0].IfID != ri.Paths[1].IfID
				}
			}
			if !found {
				t.Fatal("missing ECMP pair in FIB")
			}
		} else {
			g.operWant(t, "10.0.0.0/24", "")
			g.operWant(t, "2001:db8::/64", "")
			g.operWant(t, "203.0.113.0/24", "static via 10.0.1.2 if1")
			g.operWant(t, "2001:db8:100::/48", "static via 2001:db8:1::2 if1")
			g.operWant(t, "198.18.5.0/24", "")
			g.operWant(t, "192.0.2.0/24", "static via 10.0.1.2 if1")
		}
		for _, s := range []string{"10.0.0.0/24", "2001:db8::/64", "198.18.5.0/24"} {
			if src, ok := g.e.RIB().ActiveSource("main", netip.MustParsePrefix(s)); ok != up {
				t.Fatalf("%s up=%v active=%v source=%q", s, up, ok, src)
			}
		}
	}
	check(true)
	g.operSet(a)
	check(false)
	g.operSet(a, b)
	for _, p := range []string{"0.0.0.0/0", "203.0.113.0/24", "2001:db8:100::/48", "192.0.2.0/24"} {
		g.operWant(t, p, "")
	}
	g.operSet(a)
	check(false)
	g.operSet()
	check(true)
}

func TestOperSameSlotCommitAndUndo(t *testing.T) {
	const route = "route 10.0.0.0/24 { next-hop 10.0.1.2; }"
	add := strings.Replace(operText, "table main {", "table main { "+route, 1)
	g := acBoot(t, operText)
	a := config.LogicalIf{Device: "a"}
	g.operSet(a)
	if err := g.commit(add); err != nil {
		t.Fatal(err)
	}
	g.operWant(t, "10.0.0.0/24", "static via 10.0.1.2 if1")
	g.operWant(t, "198.18.5.0/24", "") // equal-length static cannot resolve the gateway
	bad := strings.Replace(add, "10.0.0.1/24", "10.0.0.1/23", 1)
	if err := g.commit(acBadGeo + bad); err == nil || !strings.Contains(err.Error(), "geoip") {
		t.Fatalf("want apply geoip failure, got %v", err)
	}
	g.operWant(t, "10.0.0.0/23", "")
	g.operWant(t, "10.0.0.0/24", "static via 10.0.1.2 if1")
	g.operSet()
	g.operWant(t, "10.0.0.0/24", "connected if0")
	g.operWant(t, "198.18.5.0/24", "static via 10.0.0.2 if0")
	g.operSet(a)
	g.operWant(t, "10.0.0.0/24", "static via 10.0.1.2 if1")
	if err := g.commit(operText); err != nil {
		t.Fatal(err)
	}
	g.operWant(t, "10.0.0.0/24", "")
	g.operSet()
	g.operWant(t, "10.0.0.0/24", "connected if0")
}

func TestOperScopedLink(t *testing.T) {
	g := acBoot(t, `interfaces { a { driver afpacket; } b { driver afpacket; } }`)
	lif := config.LogicalIf{Device: "a"}
	g.operSet()
	if err := g.e.RegisterEphemeral("scoped", 20, 0); err != nil {
		t.Fatal(err)
	}
	const dst = "2001:db8:55::/48"
	if err := g.e.EphemeralApplyTable("scoped", "main", []EphemeralRoute{{Prefix: netip.MustParsePrefix(dst), NextHop: netip.MustParseAddr("fe80::1"), NextHopIf: lif}}); err != nil {
		t.Fatal(err)
	}
	g.operWant(t, dst, "static via fe80::1 if0")
	g.operSet(lif)
	g.operWant(t, dst, "")
	g.operSet()
	g.operWant(t, dst, "static via fe80::1 if0")
}

func TestOperSharedOwners(t *testing.T) {
	g := acBoot(t, `interfaces { a { driver afpacket; address 10.0.0.1/24; } b { driver afpacket; address 10.0.0.3/24; } }
routing { table main { route 203.0.113.0/24 { next-hop 10.0.0.2; } } }`)
	for _, id := range []string{"if0", "if1", "if0"} {
		if id == "if1" {
			g.operSet(config.LogicalIf{Device: "a"})
		} else {
			g.operSet()
		}
		g.operWant(t, "10.0.0.0/24", "connected "+id)
		g.operWant(t, "203.0.113.0/24", "static via 10.0.0.2 "+id)
		if src, _ := g.e.RIB().ActiveSource("main", netip.MustParsePrefix("10.0.0.0/24")); src != rib.SourceConnected {
			t.Fatal(src)
		}
	}
}

// A client can install a lease while the engine is busy. By the time it
// samples the lease the link is down. The worker has overwritten a static
// route which the RIB never stopped selecting.
func TestOperLeaseAndLossBeforeSync(t *testing.T) {
	g := acBoot(t, dhText("dhcp;", "address 10.2.0.1/24;", "route 192.0.2.0/24 { next-hop 10.2.0.2; }"))
	a := config.LogicalIf{Device: "a"}
	g.operSet()
	g.operWant(t, "192.0.2.0/24", "static via 10.2.0.2 if1")
	g.r.AddAddress("a", 0, dhLeaseA)
	g.operWant(t, "192.0.2.0/24", "connected if0")
	g.e.mu.Lock()
	g.e.dhcpLeases = dhLeases(map[config.LogicalIf]netip.Prefix{a: dhLeaseA})
	g.e.mu.Unlock()
	g.operSet(a)
	g.operWant(t, "192.0.2.0/24", "static via 10.2.0.2 if1")
	g.operSet()
	g.operWant(t, "192.0.2.0/24", "connected if0")
}

// A VLAN unit follows its port. One made by a commit while the port is down
// stays out with it and comes with it, and a unit of a port that is up is up
// whatever another port does.
func TestOperVLANOnDownPort(t *testing.T) {
	const base = "address 198.51.100.1/24;"
	const unit = base + " vlan 270 { address 198.51.100.3/25; }"
	g := acBoot(t, acText(base, coverRoutes))
	a, b := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"}
	g.operSet(a)
	if err := g.commit(acText(unit, coverRoutes)); err != nil {
		t.Fatal(err)
	}
	g.operWant(t, "198.51.100.0/24", "")
	g.operWant(t, "198.51.100.0/25", "")
	g.operWant(t, "203.0.113.0/24", "")
	g.operSet(b) // the other port: a and its unit are up
	g.operWant(t, "198.51.100.0/24", "connected if0")
	g.operWant(t, "198.51.100.0/25", "connected if:a.270")
	g.operWant(t, "203.0.113.0/24", "static via 198.51.100.2 if:a.270")
	g.operSet(a)
	if err := g.commit(acText(base, coverRoutes)); err != nil {
		t.Fatal(err)
	}
	g.operWant(t, "203.0.113.0/24", "")
	g.operSet()
	g.operWant(t, "203.0.113.0/24", "static via 198.51.100.2 if0")
}

// A more specific subnet on a port that is down stops a next hop inside it,
// although a less specific one on a port that is up contains it too; and the
// stop goes with the subinterface, while its port is still down.
func TestOperVLANBoundaryOverUpPort(t *testing.T) {
	const base = "address 198.51.100.1/24;"
	text := func(b string) string {
		return strings.Replace(acText(base, coverRoutes), "b { driver afpacket;", "b { driver afpacket; "+b, 1)
	}
	const unit = "vlan 270 { address 198.51.100.3/25; }"
	g := acBoot(t, text(""))
	b := config.LogicalIf{Device: "b"}
	g.operSet(b)
	if err := g.commit(text(unit)); err != nil {
		t.Fatal(err)
	}
	g.operWant(t, "198.51.100.0/24", "connected if0")
	g.operWant(t, "198.51.100.0/25", "")
	g.operWant(t, "203.0.113.0/24", "")
	g.operSet()
	g.operWant(t, "198.51.100.0/25", "connected if:b.270")
	g.operWant(t, "203.0.113.0/24", "static via 198.51.100.2 if:b.270")
	g.operSet(b)
	g.operWant(t, "203.0.113.0/24", "")
	if err := g.commit(text("")); err != nil {
		t.Fatal(err)
	}
	g.operWant(t, "203.0.113.0/24", "static via 198.51.100.2 if0")
}

// Replacing the runner while the primary is down does not change a
// single RIB candidate. Both the replacement and the runner restored
// after a failed restart start with all the address routes programmed.
func TestOperReinstallWithoutDelta(t *testing.T) {
	g := acBoot(t, operText)
	a := config.LogicalIf{Device: "a"}
	g.operSet(a)
	want := g.state()
	// Two independent test workers. Only the one engine drives their
	// mailboxes. Read each worker back separately after the reinstall.
	fresh := func() *runner.Runner {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
		for i := range uint16(2) {
			dp.SetPortMAC(i, [6]byte{0x02, 0x0d, 0x57, 0, 0, byte(i + 1)})
			dp.SetInterfaceLinkLocal6(i)
		}
		r, stop := runner.NewTestRunner(dp)
		t.Cleanup(stop)
		return r
	}
	next, second := fresh(), fresh()
	next.Workers = append(next.Workers, second.Workers...)
	next.IfIDs = g.r.IfIDs
	next.FibIDs = g.r.FibIDs
	eff := g.e.active.Load().Effective
	for name, ifc := range eff.Interfaces {
		for _, addr := range ifc.Addrs {
			next.AddAddress(name, 0, addr)
		}
	}
	// The fresh address lifecycle initially installed the primary on
	// both workers. The RIB already has the primary down.
	check := func(restored bool) {
		t.Helper()
		for _, w := range next.Workers {
			view := &runner.Runner{Workers: []*runner.Worker{w}, IfIDs: next.IfIDs, FibIDs: next.FibIDs}
			one := &acRig{t: t, r: view}
			if !restored {
				one.operWant(t, "10.0.0.0/24", "connected if0")
				continue
			}
			acDiff(t, "fresh worker against the live Down transition", one.state(), want)
		}
	}
	check(false)
	g.e.mu.Lock()
	g.e.run.Store(next)
	g.e.reinstallRoutes(next, eff)
	g.e.run.Store(g.r)
	g.e.mu.Unlock()
	check(true)
}

// One view of the runner per sync. The link here changes right after a view
// is taken, so a sync that asked again for each interface would give a port
// and its VLAN unit, or two ports, different answers.
func TestOperOneSnapshotPerSync(t *testing.T) {
	const base = "address 198.51.100.1/24;"
	g := acBoot(t, acText(base, ""))
	if err := g.commit(acText(base+" vlan 270 { address 192.0.2.1/24; }", "")); err != nil {
		t.Fatal(err)
	}
	port, unit := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "a", VLAN: 270}
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	calls := 0
	g.e.operLinksOf = func() func(config.LogicalIf) runner.OperLink {
		calls++
		up := calls == 1 // the first view has a up, every later one has it down
		return func(lif config.LogicalIf) runner.OperLink { return runner.OperLink{Eligible: up || lif.Device != "a"} }
	}
	for i, up := range []bool{true, false} {
		g.e.operSyncLocked(g.e.active.Load().Effective)
		if calls != i+1 {
			t.Fatalf("sync %d took %d views, want one per sync", i+1, calls-i)
		}
		if l := g.e.operLinks; l[port].Eligible != up || l[unit].Eligible != up {
			t.Fatalf("sync %d: port eligible=%v, unit eligible=%v, want both %v", i+1, l[port].Eligible, l[unit].Eligible, up)
		}
		_, p := g.e.rib.ActiveSource("main", netip.MustParsePrefix("198.51.100.0/24"))
		_, u := g.e.rib.ActiveSource("main", netip.MustParsePrefix("192.0.2.0/24"))
		if p != up || u != up {
			t.Fatalf("sync %d: the port's subnet active=%v, the unit's active=%v, want both %v", i+1, p, u, up)
		}
	}
}

// A lease whose `dhcp` statement a commit removes keeps its entries in the
// table it was in until it is given back. When the same commit moves the
// interface to another table, its link is in the new table: the connected
// entry must not stay behind in the old one, where the RIB would take it for
// a network whose only owner is down and stop every next hop inside it.
func TestOperDHCPMirrorTable(t *testing.T) {
	const routes = "route 198.18.7.0/24 { next-hop 192.0.2.77; } route 0.0.0.0/0 { next-hop 10.2.0.2; }"
	g := acBoot(t, dhText("dhcp;", "address 10.2.0.1/24;", routes))
	a := config.LogicalIf{Device: "a"}
	lease, host := dhLeaseA.Masked(), netip.PrefixFrom(dhLeaseA.Addr(), 32)
	via := netip.MustParsePrefix("198.18.7.0/24")
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	g.e.operLinksOf = operView() // every link up
	g.e.dhcpLeases = dhLeases(map[config.LogicalIf]netip.Prefix{a: dhLeaseA})
	g.e.operSyncLocked(g.e.active.Load().Effective)
	if src, _ := g.e.rib.ActiveSource("main", lease); src != rib.SourceConnected {
		t.Fatalf("the lease's network in main is %q before the commit", src)
	}
	if _, ok := g.e.rib.ActiveSource("main", via); !ok {
		t.Fatal("the route through the lease's network is not active before the commit")
	}
	has := func(ms []rib.Entry, table string, p netip.Prefix, source string) bool {
		return slices.ContainsFunc(ms, func(m rib.Entry) bool {
			return m.Table == table && m.Prefix == p && m.Source == source && m.If == a
		})
	}
	effOf := func(aText string) *config.Config {
		c, err := config.Parse("t", dhText(aText, "address 10.2.0.1/24;", routes))
		if err != nil {
			t.Fatal(err)
		}
		return c.Effective()
	}

	// dhcp removed, the interface stays in main: the entries are kept as
	// they were, for the RELEASE to be routed by.
	eff := effOf("")
	if ms := g.e.mirrorsLocked(eff); !has(ms, "main", lease, rib.SourceConnected) || !has(ms, "main", host, rib.SourceLocal) {
		t.Fatalf("dhcp removed: the lease's entries are not kept in main: %v", ms)
	}

	// dhcp removed and the interface moved to blue.
	eff = effOf("table blue;")
	links, ms := g.e.operLinksLocked(eff), g.e.mirrorsLocked(eff)
	for _, m := range ms {
		if l, ok := links[m.If]; m.Source == rib.SourceConnected && ok && l.Table != m.Table {
			t.Errorf("%s is a connected network of %v in table %q, and the link of %v is in %q", m.Prefix, m.If, m.Table, m.If, l.Table)
		}
	}
	if !has(ms, "main", host, rib.SourceLocal) {
		t.Errorf("the leased address is not kept as a local entry in main: %v", ms)
	}
	_, slots := g.e.rib.SyncInterfaces(ms, links)
	for _, sl := range slots {
		if !sl.Active {
			t.Errorf("%s in %q has owners and none usable, with every link up", sl.Prefix, sl.Table)
		}
	}
	// With no owner left in main, the next hop inside the lease's network
	// resolves like any other address: over the default route.
	if _, ok := g.e.rib.ActiveSource("main", via); !ok {
		t.Error("the route through the lease's network is stopped, with every link up")
	}
}

// operEvents is the route changes published from event id from on, as text.
func (g *acRig) operEvents(from uint64) []string {
	h := g.e.events
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, ev := range h.replay {
		if ev.ID < from || ev.Type != api.EventRoute {
			continue
		}
		var re api.RouteEvent
		if err := json.Unmarshal(ev.Data, &re); err != nil {
			g.t.Fatal(err)
		}
		out = append(out, re.Ops...)
	}
	return out
}

func (g *acRig) operNextEvent() uint64 {
	h := g.e.events
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.nextID
}

// Two interfaces carry the subnet of a static route's next hop, and the
// route's BFD session is up on the first. When that one loses its link the
// connected route moves to the second, and the route must not move with it on
// the word of the session that is still up on the first: not for as long as
// the session stays up, and not for the moment between two steps of the sync.
// The route is back when the first interface is, and not before the connected
// route is back there.
func TestOperBFDNotThroughAnotherInterface(t *testing.T) {
	text := strings.Replace(bfText(bfRoute), "b { driver afpacket;", "b { driver afpacket; address 192.0.2.3/24;", 1)
	g, _ := bfBoot(t, strings.Replace(text, bfRoute, "", 1), false)
	if err := g.commit(text); err != nil {
		t.Fatal(err)
	}
	a := config.LogicalIf{Device: "a"}
	onA := func(when string) {
		t.Helper()
		if s, ok := bfSession(g); !ok || s.If != a || s.State != bfd.StateUp {
			t.Fatalf("%s: session %+v (found %v), want it on %v and up", when, s, ok, a)
		}
	}
	// The changes of the route's prefix among the route changes published
	// from event id from on. A connected network that changes hands is no
	// change of the table (the workers are given it apart), so a route that
	// went with it to the other interface shows here as one more "add".
	changes := func(from uint64) []string {
		var out []string
		for _, op := range g.operEvents(from) {
			if strings.Contains(op, " main "+bfDest.String()) {
				out = append(out, op)
			}
		}
		return out
	}
	vrWait(t, "the session up and the route installed", func() bool { return bfUp(g) && bfInstalled(g, bfDest) })
	// Every sync places the session again: on the first of the two owners
	// each time, whatever order the interfaces were walked in.
	for range 20 {
		g.e.mu.Lock()
		g.e.bfdSyncLocked(g.e.active.Load().Effective)
		g.e.mu.Unlock()
		onA("with both links up")
	}
	g.operWant(t, bfDest.String(), "static via 192.0.2.2 if0")

	from := g.operNextEvent()
	g.operSet(a) // the peer goes on answering: the session on a stays up
	onA("with the link of a down")
	g.operWant(t, "192.0.2.0/24", "connected if1")
	g.operWant(t, bfDest.String(), "")
	if got := changes(from); !slices.Equal(got, []string{"del main " + bfDest.String()}) {
		t.Fatalf("link down: the route changed as %v, want it deleted and never installed through b", got)
	}
	time.Sleep(100 * time.Millisecond) // more than a few turns of the session
	onA("a while after the link of a went down")
	g.operWant(t, bfDest.String(), "")

	from = g.operNextEvent()
	g.operSet()
	onA("with the link of a back")
	g.operWant(t, "192.0.2.0/24", "connected if0")
	g.operWant(t, bfDest.String(), "static via 192.0.2.2 if0")
	if got := changes(from); !slices.Equal(got, []string{"add main " + bfDest.String() + " via 192.0.2.2 (static)"}) {
		t.Fatalf("link back: the route changed as %v, want it installed once, when the connected network is back on a", got)
	}
}

// The same, with the change of the link read first by another caller of
// syncConnectedLocked than the bell's: a lease update, a virtual router, a
// tailscale address, outside a commit and inside one (where no session is
// synced until the commit ends). Whoever reads it, the route leaves before the
// connected network moves to b, and is never installed through b.
func TestOperBFDWhoeverReadsTheLinkFirst(t *testing.T) {
	text := strings.Replace(bfText(bfRoute), "b { driver afpacket;", "b { driver afpacket; address 192.0.2.3/24;", 1)
	a := config.LogicalIf{Device: "a"}
	for _, c := range []struct {
		name     string
		applying bool
		read     func(g *acRig)
	}{
		{"a lease update", false, func(g *acRig) {
			g.e.dhcpLeases = dhLeases(map[config.LogicalIf]netip.Prefix{{Device: "nx"}: dhLeaseA}) // the runner has none: a change
			g.e.dhcpSyncLocked(g.e.active.Load().Effective)
		}},
		{"a lease update inside a commit", true, func(g *acRig) {
			g.e.dhcpLeases = dhLeases(map[config.LogicalIf]netip.Prefix{{Device: "nx"}: dhLeaseA})
			g.e.dhcpSyncLocked(g.e.active.Load().Effective)
		}},
		{"a virtual router update", false, func(g *acRig) {
			g.e.vrrpAddrs = map[config.LogicalIf][]netip.Prefix{{Device: "nx"}: {netip.MustParsePrefix("198.18.0.1/24")}}
			g.e.vrrpSyncLocked(g.e.active.Load().Effective)
		}},
		{"a tailscale address", false, func(g *acRig) {
			g.e.tsMirrorAddrsLocked("ts-none", nil)
		}},
		{"a commit's sync of the mirrors", true, func(g *acRig) {
			g.e.syncMirrorsLocked(g.e.active.Load().Effective)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, _ := bfBoot(t, strings.Replace(text, bfRoute, "", 1), false)
			if err := g.commit(text); err != nil {
				t.Fatal(err)
			}
			vrWait(t, "the session up and the route installed", func() bool { return bfUp(g) && bfInstalled(g, bfDest) })
			g.operWant(t, bfDest.String(), "static via 192.0.2.2 if0")
			from := g.operNextEvent()
			g.e.mu.Lock()
			g.e.operLinksOf = operView(a) // the link of a is down, and no bell is rung for it
			g.e.applying = c.applying
			c.read(g)
			g.e.applying = false
			g.e.mu.Unlock()
			if s, ok := bfSession(g); !ok || s.If != a || s.State != bfd.StateUp {
				t.Fatalf("session %+v (found %v), want it on %v and up", s, ok, a)
			}
			g.operWant(t, "192.0.2.0/24", "connected if1")
			g.operWant(t, bfDest.String(), "")
			for _, op := range g.operEvents(from) {
				if strings.Contains(op, " main "+bfDest.String()) && !strings.HasPrefix(op, "del ") {
					t.Fatalf("the route changed as %q: installed through b on the word of the session on a", op)
				}
			}
			// The bell's reader, and the link back: the route is back on a.
			g.operSet()
			g.operWant(t, "192.0.2.0/24", "connected if0")
			g.operWant(t, bfDest.String(), "static via 192.0.2.2 if0")
		})
	}
}

// The session answers for its next hop only on the interface that owns the
// next hop's network, which is not always a matter of links: a lease that
// brings the network to an interface ahead of the session's in the RIB's order
// takes the network there, with every link up. The route must leave then too,
// before it is installed through the lease's interface.
func TestOperBFDGuardFollowsTheOwner(t *testing.T) {
	g := acBoot(t, dhText("dhcp;", "address 192.0.2.3/24;", bfRoute))
	eff := g.e.active.Load().Effective
	b := config.LogicalIf{Device: "b"}
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	g.e.operLinksOf = operView() // every link up
	// The session on b is up (as bfdSyncLocked would have read it).
	g.e.bfdStatus = map[bfdKey]runner.BFDStatus{{"main", bfPeerA}: {If: b, Peer: bfPeerA, State: bfd.StateUp, Usable: true}}
	ops, _ := g.e.rib.SyncSource(rib.SourceStatic, staticsOf(eff, g.e.bfdUsable))
	g.r.ApplyRoutes(append(g.e.syncConnectedLocked(eff), ops...))
	g.operWant(t, bfDest.String(), "static via 192.0.2.2 if1")
	from := g.operNextEvent()
	// A lease on a in the peer's network (dhLeaseA is 192.0.2.10/24): a is
	// ahead of b, and the network is a's now.
	g.e.dhcpLeases = dhLeases(map[config.LogicalIf]netip.Prefix{{Device: "a"}: dhLeaseA})
	g.r.ApplyRoutes(g.e.syncConnectedLocked(eff))
	// The RIB's owner (the workers have the lease's network from the runner's
	// own lease, which this one is not).
	if !slices.ContainsFunc(g.e.mirrorsLocked(eff), func(m rib.Entry) bool { return m.If.Device == "a" && m.Source == rib.SourceConnected }) {
		t.Fatal("the lease is no connected network of a")
	}
	if g.e.bfdUsable("main", bfPeerA) {
		t.Fatal("the next hop is usable on the word of a session on b, with its network on a")
	}
	g.operWant(t, bfDest.String(), "")
	if _, active := g.e.rib.ActiveSource("main", bfDest); active {
		t.Fatal("the route is active in the RIB")
	}
	for _, op := range g.operEvents(from) {
		if strings.Contains(op, " main "+bfDest.String()) && !strings.HasPrefix(op, "del ") {
			t.Fatalf("the route changed as %q: installed through a on the word of the session on b", op)
		}
	}
}

// The guard only withdraws. A commit that takes the BFD route away (its
// session stops answering at the first feed of the connected networks) and
// moves another static route onto a subinterface the same commit creates must
// leave that route to the commit's route step: given the RIB by the guard with
// the rest of the candidate, before the subinterface exists, it resolved over
// the default route out b.
func TestOperBFDGuardOnlyWithdraws(t *testing.T) {
	const addr = "address 192.0.2.1/24;"
	const def = "route 0.0.0.0/0 { next-hop 10.2.0.2; } "
	g, _ := bfBoot(t, acText(addr, def+"route 203.0.113.0/24 { next-hop 192.0.2.3; }"), false)
	if err := g.commit(acText(addr, def+"route 203.0.113.0/24 { next-hop 192.0.2.3; }"+bfRoute)); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the session up and the route installed", func() bool { return bfUp(g) && bfInstalled(g, bfDest) })
	if err := g.e.SetCandidate(acText(addr+" vlan 270 { address 10.55.0.1/24; }", def+"route 203.0.113.0/24 { next-hop 10.55.0.2; }")); err != nil {
		t.Fatal(err)
	}
	seen := g.egressDuring(t)
	v, ok := g.r.IfID(config.LogicalIf{Device: "a", VLAN: 270})
	if !ok {
		t.Fatal("no a.270")
	}
	onlyVia(t, seen, 0, v)
	g.operWant(t, bfDest.String(), "")
}

// A session answers for a next hop only while routing may use the interface
// it runs on. The link here is down and the session has not noticed yet.
func TestOperBFDUnusableWhileLinkDown(t *testing.T) {
	g, _ := bfBoot(t, bfText(""), false)
	if err := g.commit(bfText(bfRoute)); err != nil {
		t.Fatal(err)
	}
	a := config.LogicalIf{Device: "a"}
	usable := func() bool {
		g.e.mu.Lock()
		defer g.e.mu.Unlock()
		return g.e.bfdUsable("main", bfPeerA)
	}
	vrWait(t, "the session up and the route installed", func() bool { return bfUp(g) && bfInstalled(g, bfDest) })
	g.operSet(a)
	if s, ok := bfSession(g); !ok || s.If != a || s.State != bfd.StateUp {
		t.Fatalf("session %+v (found %v), want it kept on %v, still up", s, ok, a)
	}
	if usable() {
		t.Fatal("the next hop is usable on a session whose interface is down")
	}
	g.operWant(t, bfDest.String(), "")
	g.operSet()
	if !bfUp(g) || !usable() {
		t.Fatalf("link back, session up=%v, usable=%v", bfUp(g), usable())
	}
	g.operWant(t, bfDest.String(), "static via 192.0.2.2 if0")
}

// Both attempts of a port restart failed: the runner that was stopped for it
// stays the current one, and what it says about its links is followed no
// more. Not by the reader of a bell it rang while the restart held the lock,
// and not by any other sync, until a runner is attached again.
func TestOperFrozenAfterFailedRestart(t *testing.T) {
	// Device names no host has: both Starts fail on the first port.
	cfg, err := config.Parse("t", `interfaces {
    tpnx0 { driver afpacket; address 10.0.0.1/24; }
    tpnx1 { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { route 198.18.5.0/24 { next-hop 10.0.0.2; } } }`)
	if err != nil {
		t.Fatal(err)
	}
	// Not acBoot: the restart stops this runner, and acBoot's cleanup would
	// stop its worker a second time.
	r, _ := runner.NewTestRunner(dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2}))
	p0, p1 := config.LogicalIf{Device: "tpnx0"}, config.LogicalIf{Device: "tpnx1"}
	r.IfIDs = map[config.LogicalIf]uint16{p0: 0, p1: 1}
	r.FibIDs = map[string]dataplane.FibID{"main": 0}
	r.Ports = map[string]uint16{"tpnx0": 0, "tpnx1": 1}
	e := New(cfg, r, "", t.TempDir())
	defer e.Close()
	eff := e.active.Load().Effective
	static, conn := netip.MustParsePrefix("198.18.5.0/24"), netip.MustParsePrefix("10.0.0.0/24")
	// want checks the RIB for the static route and the connected network of
	// the first port, under the lock.
	want := func(when string, up bool) {
		t.Helper()
		e.mu.Lock()
		defer e.mu.Unlock()
		_, s := e.rib.ActiveSource("main", static)
		_, c := e.rib.ActiveSource("main", conn)
		if s != up || c != up {
			t.Fatalf("%s: static active=%v, connected active=%v, want both %v", when, s, c, up)
		}
	}
	// ring is the runner's bell and its reader, to the end.
	ring := func() {
		t.Helper()
		e.operBell()
		vrWait(t, "the bell's reader done", func() bool { return !e.operPending.Load() })
	}
	fed := func() uintptr {
		e.mu.Lock()
		defer e.mu.Unlock()
		return reflect.ValueOf(e.operFed).Pointer()
	}

	want("before the restart", true)
	// The link goes down while the restart holds the lock: the runner says
	// so from here on, and has rung.
	e.mu.Lock()
	e.operLinksOf = operView(p0)
	e.operBell()
	err = e.restartRunner(eff)
	e.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "AND restore failed") {
		t.Fatalf("restart: %v, want both attempts to fail", err)
	}
	vrWait(t, "the bell's reader done", func() bool { return !e.operPending.Load() })
	want("after the bell the stopped runner rang", true)

	// Any other reader samples the links too.
	e.mu.Lock()
	ops := e.syncConnectedLocked(eff)
	links := e.operLinks
	e.mu.Unlock()
	if len(ops) != 0 || !links[p0].Eligible || !links[p1].Eligible {
		t.Fatalf("a sync after the failed restart: route changes %v, links %+v, want none and the links as last sampled", ops, links)
	}
	// And the bell's reader gives the RIB nothing at all.
	before := fed()
	ring()
	if fed() != before {
		t.Fatal("the reader of a bell gave the RIB links after the failed restart")
	}
	want("after a later bell", true)

	// A runner is attached again (the next restart that works): followed.
	e.mu.Lock()
	e.operAttachLocked(r)
	e.mu.Unlock()
	ring()
	want("after the attach", false)
}

// operTap is a runner whose SetOperHook is seen. The runner keeps its hook to
// itself and rings it from its link monitor, which a test runner has none of.
type operTap struct {
	*runner.Runner
	hook func()
}

func (o *operTap) SetOperHook(fn func()) {
	o.hook = fn
	o.Runner.SetOperHook(fn)
}

// The doorbell from end to end: attaching registers it with the runner, a
// ring leads to one reader that takes the lock, takes one view and gives the
// RIB and the worker the change, rings while that reader waits start no
// second one, a ring after it is read again, and one after Close is not.
func TestOperBellEndToEnd(t *testing.T) {
	g := acBoot(t, operText)
	a := config.LogicalIf{Device: "a"}
	e := g.e
	var views atomic.Int32
	set := func(down ...config.LogicalIf) {
		view := operView(down...)
		e.operLinksOf = func() func(config.LogicalIf) runner.OperLink {
			views.Add(1)
			return view()
		}
	}
	tap := &operTap{Runner: g.r}
	e.mu.Lock()
	set()
	e.operAttachLocked(tap)
	if tap.hook == nil {
		e.mu.Unlock()
		t.Fatal("attaching registered no hook with the runner")
	}
	// The link goes down, and the runner rings three times before anyone
	// gets the lock.
	set(a)
	base := views.Load()
	tap.hook()
	tap.hook()
	tap.hook()
	if !e.operPending.Load() {
		e.mu.Unlock()
		t.Fatal("a ring left nothing pending")
	}
	g.operWant(t, "198.18.5.0/24", "static via 10.0.0.2 if0") // the reader waits for the lock
	e.mu.Unlock()
	vrWait(t, "the route out of the worker", func() bool { return !bfInstalled(g, netip.MustParsePrefix("198.18.5.0/24")) })
	g.operWant(t, "10.0.0.0/24", "")
	if _, ok := e.RIB().ActiveSource("main", netip.MustParsePrefix("198.18.5.0/24")); ok {
		t.Fatal("the worker lost the route and the RIB still has it")
	}
	// A second reader, had one been started, has had the lock by now.
	time.Sleep(50 * time.Millisecond)
	e.mu.Lock()
	n := views.Load() - base
	pending := e.operPending.Load()
	// A ring after the read is a new one.
	set()
	base = views.Load()
	e.mu.Unlock()
	if n != 1 || pending {
		t.Fatalf("three rings before the lock was free: %d reads (want 1), pending after=%v", n, pending)
	}
	tap.hook()
	vrWait(t, "the route back", func() bool { return bfInstalled(g, netip.MustParsePrefix("198.18.5.0/24")) })
	g.operWant(t, "198.18.5.0/24", "static via 10.0.0.2 if0")
	g.operWant(t, "10.0.0.0/24", "connected if0")

	// After Close the runner rings for nobody.
	vrWait(t, "the reader done", func() bool { return !e.operPending.Load() })
	e.Close()
	e.mu.Lock()
	set(a)
	base = views.Load()
	e.mu.Unlock()
	tap.hook()
	vrWait(t, "the reader done", func() bool { return !e.operPending.Load() })
	time.Sleep(20 * time.Millisecond)
	if n := views.Load() - base; n != 0 {
		t.Fatalf("a ring after Close was read (%d views)", n)
	}
	g.operWant(t, "198.18.5.0/24", "static via 10.0.0.2 if0")
	g.operWant(t, "10.0.0.0/24", "connected if0")
}

// The BFD guard rebuilds the statics from the config they were synced with and
// the edits of the commit under way. A commit that stands makes its config the
// base again: kept past it, the edits grew with every route a commit ever
// touched, deleted ones included, and the guard walked them all.
func TestStaticEditsEndWithTheCommit(t *testing.T) {
	g := acBoot(t, acText("", ""))
	for j := 0; j < 3; j++ {
		var b strings.Builder
		for i := 0; i < 64; i++ {
			fmt.Fprintf(&b, "route 198.%d.%d.0/24 { next-hop 10.2.0.2; }\n", j, i)
		}
		for _, txt := range []string{b.String(), ""} {
			if err := g.commit(acText("", txt)); err != nil {
				t.Fatal(err)
			}
		}
	}
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	if n := len(g.e.staticEdits); n != 0 {
		t.Fatalf("%d route edits kept after the commits that made them stood", n)
	}
}

// A host gleaned on b while a was down must follow a's subnet once a has
// recovered and a commit has widened b's covering prefix, in either order.
// b's /25 and /65 lie inside a's /24 and /64; the commit widens them to /16
// and /48 (the same address), which keeps the glean (the wider prefix still
// covers it). Once both are done a's prefixes are the longest covers.
//   - widen, then recover: keyed by the route it was made under, the glean
//     was reviewed only by an insert inside that route: the /25, which a's
//     /24 is not;
//   - recover, then widen: a's /24 came back under b's /25, which rightly
//     kept the glean, and the commit reviewed the /16 while the /25 was still
//     there; removing the /25 reviewed nothing.
func TestOperGleanFollowsRestoredSubnetAfterWiden(t *testing.T) {
	for _, recoverFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "widen-then-recover", true: "recover-then-widen"}[recoverFirst], func(t *testing.T) {
			operGleanWiden(t, recoverFirst)
		})
	}
}

func operGleanWiden(t *testing.T, recoverFirst bool) {
	const narrow = `interfaces {
    a { driver afpacket; address 10.1.2.1/24; address 2001:db8:1:2::1/64; }
    b { driver afpacket; address 10.1.2.3/25; address 2001:db8:1:2::3/65; }
}
routing { table main { } }
`
	wide := strings.Replace(strings.Replace(narrow, ".3/25", ".3/16", 1), "::3/65", "::3/48", 1)
	g := acBoot(t, narrow)
	g.operSet()
	g.operSet(config.LogicalIf{Device: "a"})
	v4 := uint32(0x0a010207)
	v6 := dataplane.IP6(netip.MustParseAddr("2001:db8:1:2::7").As16())
	via := func(when string, want uint16) {
		t.Helper()
		g.r.Exec(func(dp *dataplane.Dataplane) {
			x, y := dp.ExplainLookup4(0, v4), dp.ExplainLookup6(0, v6)
			if x.IfID != want || y.IfID != want {
				t.Errorf("%s: v4 /%d via %d, v6 /%d via %d, want via %d", when, x.Plen, x.IfID, y.Plen, y.IfID, want)
			}
		})
	}
	aID, _ := g.r.IfID(config.LogicalIf{Device: "a"})
	bID, _ := g.r.IfID(config.LogicalIf{Device: "b"})
	g.r.Exec(func(dp *dataplane.Dataplane) {
		dp.ResolveLocalEgress4(0, v4) // gleans the host on b
		dp.ResolveLocalEgress6(0, &v6)
		for _, six := range []bool{false, true} {
			dp.ApplyNeighborEvent(dataplane.NeighborEvent{IfID: bID, IP4: v4, IP6: v6, V6: six, MAC: [6]byte{2, 1, 2, 3, 4, 5},
				State: dataplane.NeighborReachable, Expires: time.Now().Add(time.Minute)})
		}
	})
	via("gleaned", bID)
	if recoverFirst {
		g.operSet()
		via("recovered under the /25", bID) // b's /25 and /65 are still the longest
	}
	if err := g.commit(wide); err != nil {
		t.Fatal(err)
	}
	if !recoverFirst {
		via("widened", bID)
		g.operSet()
	}
	via("recovered and widened", aID)
	g.r.Exec(func(dp *dataplane.Dataplane) {
		if x, y := dp.ExplainLookup4(0, v4), dp.ExplainLookup6(0, v6); x.Plen != 24 || y.Plen != 64 {
			t.Errorf("v4 matched a /%d and v6 a /%d, want a's /24 and /64", x.Plen, y.Plen)
		}
	})
}

// The same for a static route that returns: 10.1.2.0/24 through a gateway on
// a is withdrawn while a is down, and a host inside it gleans on b's covering
// /16 meanwhile. When a recovers the static is installed by a route batch of
// its own, and the batch's end removes the glean that would outrank it.
func TestOperGleanFollowsRestoredStatic(t *testing.T) {
	const text = `interfaces {
    a { driver afpacket; address 192.0.2.1/24; address 2001:db8:2::1/64; }
    b { driver afpacket; address 10.1.0.1/16; address 2001:db8:1::1/48; }
}
routing { table main {
    route 10.1.2.0/24 { next-hop 192.0.2.2; }
    route 2001:db8:1:2::/64 { next-hop 2001:db8:2::2; }
} }`
	g := acBoot(t, text)
	g.operSet()
	g.operSet(config.LogicalIf{Device: "a"})
	g.operWant(t, "10.1.2.0/24", "")
	v4 := uint32(0x0a010207)
	v6 := dataplane.IP6(netip.MustParseAddr("2001:db8:1:2::7").As16())
	bID, _ := g.r.IfID(config.LogicalIf{Device: "b"})
	aID, _ := g.r.IfID(config.LogicalIf{Device: "a"})
	g.r.Exec(func(dp *dataplane.Dataplane) {
		dp.ResolveLocalEgress4(0, v4)
		dp.ResolveLocalEgress6(0, &v6)
		if x, y := dp.ExplainLookup4(0, v4), dp.ExplainLookup6(0, v6); x.Plen != 32 || y.Plen != 128 || x.IfID != bID || y.IfID != bID {
			t.Fatalf("no glean on b: v4 /%d via %d, v6 /%d via %d", x.Plen, x.IfID, y.Plen, y.IfID)
		}
	})
	g.operSet()
	g.operWant(t, "10.1.2.0/24", "static via 192.0.2.2 if0")
	g.r.Exec(func(dp *dataplane.Dataplane) {
		if x, y := dp.ExplainLookup4(0, v4), dp.ExplainLookup6(0, v6); x.Plen != 24 || y.Plen != 64 || x.IfID != aID || y.IfID != aID {
			t.Errorf("recovered: v4 /%d via %d, v6 /%d via %d, want the static's /24 and /64 via %d", x.Plen, x.IfID, y.Plen, y.IfID, aID)
		}
	})
}
