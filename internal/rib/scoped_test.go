package rib

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"math/rand"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// The oracle for the scoped settle (scoped.go). A link or mirror change is
// settled by recomputing what depends on the prefixes it changes; the answer
// must be the one a RIB gets that is built from nothing with the same
// candidates, mirrors and links, and the delta the one a RIB forced to the full
// settle returns. The world is built for the cases the scoping can get wrong:
// one connected prefix with several owners, connected prefixes inside each
// other, routes inside connected prefixes, recursion two levels deep, default
// routes, floating static routes, ECMP and link-local next hops scoped to a
// link, in two tables a link can move between.

var (
	scIfs = []config.LogicalIf{{Device: "eth0"}, {Device: "eth1"}, {Device: "eth2"}, {Device: "eth3"},
		{Device: "eth3", VLAN: 100}, {Device: "eth4"}, {Device: "eth5"}, {Device: "eth5", VLAN: 200}, {Device: "eth9"}}

	// The mirrors: each is in or out, and may move to another owner.
	scMirrors = func() []Entry {
		c := func(table, pfx, dev string, vlan wire.VLAN, src string) Entry {
			return Entry{Table: table, Prefix: netip.MustParsePrefix(pfx), Source: src,
				If: config.LogicalIf{Device: dev, VLAN: vlan}}
		}
		return []Entry{
			c("main", "192.0.2.0/24", "eth0", 0, SourceConnected), // shared by eth0 and eth1
			c("main", "192.0.2.0/24", "eth1", 0, SourceConnected),
			c("main", "192.0.2.0/25", "eth2", 0, SourceConnected), // inside it
			c("main", "198.51.100.0/30", "eth3", 0, SourceConnected),
			c("main", "198.51.100.4/30", "eth3", 100, SourceConnected),
			c("main", "10.0.0.0/24", "eth4", 0, SourceConnected),
			c("main", "2001:db8::/64", "eth0", 0, SourceConnected),
			c("main", "2001:db8::/64", "eth1", 0, SourceConnected),
			c("main", "2001:db8::/96", "eth2", 0, SourceConnected),
			c("red", "192.0.2.0/24", "eth5", 0, SourceConnected),
			c("red", "10.0.0.0/24", "eth5", 200, SourceConnected),
			c("red", "2001:db8::/64", "eth5", 0, SourceConnected),
			c("main", "192.0.2.254/32", "eth0", 0, SourceLocal),
			c("main", "10.0.0.1/32", "eth4", 0, SourceLocal),
			c("main", "198.51.100.1/32", "eth3", 0, SourceLocal),
			c("main", "172.16.1.1/32", "eth9", 0, SourceLocal), // a local address on a route's next hop
			c("red", "192.0.2.254/32", "eth5", 0, SourceLocal),
		}
	}()

	// Next hops on the connected prefixes (192.0.2.1 is inside the /25 and
	// the /24, 192.0.2.200 inside the /24 alone), next hops inside routes,
	// and one only the default route covers.
	scNH0v4 = mustAddrs("192.0.2.1", "192.0.2.200", "198.51.100.2", "198.51.100.6", "10.0.0.2", "10.0.0.9")
	scNH0v6 = mustAddrs("2001:db8::1", "2001:db8::5:0:1", "2001:db8::7")
	scNH1v4 = mustAddrs("172.16.1.1", "172.16.9.9", "203.0.113.7", "8.8.8.8", "192.0.2.10")
	scNH1v6 = mustAddrs("2001:db8:f::1", "2001:db8:f:1::1")

	// Prefixes of the routes the first level resolves through, and of the
	// routes that resolve through them. 192.0.2.0/26 lies inside the connected
	// /25 and holds next hops of both levels.
	scPfx0v4 = mustPrefixes("0.0.0.0/0", "172.16.0.0/16", "172.16.1.0/24", "203.0.113.0/24", "192.0.2.0/26", "8.0.0.0/8",
		"198.51.100.0/30", "10.0.0.0/24", "192.0.2.0/25")
	scPfx0v6 = mustPrefixes("::/0", "2001:db8:f::/48", "2001:db8:f:1::/64", "2001:db8::/64", "2001:db8::/96")
	scPfx1v4 = mustPrefixes("100.64.0.0/24", "100.64.1.0/24", "100.64.2.0/24", "100.64.3.0/24", "100.64.0.0/16",
		"100.65.0.0/16", "9.9.9.0/24")
	scPfx1v6 = mustPrefixes("2001:db8:100::/48", "2001:db8:101::/48", "2001:db8:102::/48")

	scTables = []string{"main", "main", "main", "red"}
	// Every source has its own distance, and no floating group shares one,
	// so no prefix is ever a tie: a RIB built from nothing knows no
	// incumbent, and it must not need one to agree.
	scSources = []string{SourceStatic, "api", "lcp", "bgp"}
)

type scGen struct {
	rng     *rand.Rand
	w       world
	mirrors []bool             // scMirrors[i] is synced
	owner   []config.LogicalIf // its interface as synced
	links   Links
}

func (g *scGen) pickAddr(pool []netip.Addr) netip.Addr { return pool[g.rng.Intn(len(pool))] }

// route draws a candidate. Level 0 names next hops on connected prefixes (and
// link-local ones); level 1 names next hops inside level-0 routes as well.
func (g *scGen) route() Entry {
	rng := g.rng
	v6 := rng.Intn(4) == 0
	level := rng.Intn(2)
	e := Entry{Table: scTables[rng.Intn(len(scTables))], Source: scSources[rng.Intn(len(scSources))]}
	nh0, nh1, p0, p1 := scNH0v4, scNH1v4, scPfx0v4, scPfx1v4
	if v6 {
		nh0, nh1, p0, p1 = scNH0v6, scNH1v6, scPfx0v6, scPfx1v6
	}
	pool := nh0
	e.Prefix = p0[rng.Intn(len(p0))]
	if level == 1 {
		pool = append(append([]netip.Addr{}, nh0...), nh1...)
		e.Prefix = p1[rng.Intn(len(p1))]
	}
	switch k := rng.Intn(20); {
	case k == 0:
		e.Kind = KindDiscard
		return e
	case k < 4 && e.Source == SourceStatic:
		// a floating static route: two or three groups, on-link next hops
		dists := [][]uint8{{3, 7}, {3, 250}, {7, 250}, {3, 7, 250}}[rng.Intn(4)]
		sg := &StaticGroups{}
		for _, d := range dists {
			grp := StaticGroup{Distance: d}
			for i := 1 + rng.Intn(2); i > 0; i-- {
				grp.NextHops = append(grp.NextHops, g.pickAddr(nh0))
			}
			sg.Groups = append(sg.Groups, grp)
		}
		e.Static = sg
		return e
	case k < 6 && v6:
		// a link-local next hop scoped to a link
		e.NextHop = netip.MustParseAddr("fe80::1")
		e.NextHopIf = []config.LogicalIf{{Device: "eth0"}, {Device: "eth1"}, {Device: "eth3", VLAN: 100}, {Device: "eth5"}}[rng.Intn(4)]
		return e
	case k < 10:
		// ECMP, sometimes weighted
		n := 2 + rng.Intn(2)
		for i := 0; i < n; i++ {
			e.NextHops = append(e.NextHops, g.pickAddr(pool))
		}
		if rng.Intn(2) == 0 {
			e.Weights = make([]uint16, n)
			for i := range e.Weights {
				e.Weights[i] = uint16(1 + rng.Intn(3))
			}
		}
		return e
	}
	e.NextHop = g.pickAddr(pool)
	return e
}

type scStep struct {
	name  string
	run   func(r *RIB) []Op
	model func()
	base  bool // a link or mirror change: settled by the scoped settle
}

func (g *scGen) syncedMirrors() []Entry {
	var out []Entry
	for i, on := range g.mirrors {
		if on {
			m := scMirrors[i]
			m.If = g.owner[i]
			out = append(out, m)
		}
	}
	return out
}

func (g *scGen) next() scStep {
	rng := g.rng
	switch k := rng.Intn(100); {
	case k < 45: // a link changes
		links := Links{}
		for lif, l := range g.links {
			links[lif] = l
		}
		lif := scIfs[rng.Intn(len(scIfs))]
		l, present := links[lif]
		what := "flips"
		switch n := rng.Intn(10); {
		case !present:
			links[lif], what = Link{Table: scHome(lif), Eligible: true}, "returns"
		case n == 0:
			delete(links, lif)
			what = "leaves"
		case n == 1:
			l.Table = map[string]string{"main": "red", "red": "main"}[l.Table]
			links[lif], what = l, "moves to "+l.Table
		default:
			l.Eligible = !l.Eligible
			links[lif] = l
		}
		mirrors := g.syncedMirrors()
		return scStep{name: fmt.Sprintf("link %s.%d %s", lif.Device, lif.VLAN, what), base: true,
			run:   func(r *RIB) []Op { o, _ := r.SyncInterfaces(mirrors, links); return o },
			model: func() { g.links = links }}
	case k < 70: // a mirror comes, goes or moves to another interface
		i := rng.Intn(len(scMirrors))
		on, owner := append([]bool{}, g.mirrors...), append([]config.LogicalIf{}, g.owner...)
		what := ""
		switch {
		case on[i] && rng.Intn(3) == 0:
			owner[i] = scIfs[rng.Intn(len(scIfs))]
			what = "moves to " + owner[i].Device
		case on[i]:
			on[i], what = false, "leaves"
		default:
			on[i], what = true, "returns"
		}
		saved, savedOwner := g.mirrors, g.owner
		g.mirrors, g.owner = on, owner
		mirrors := g.syncedMirrors()
		g.mirrors, g.owner = saved, savedOwner
		links := g.links
		m := scMirrors[i]
		return scStep{name: fmt.Sprintf("mirror %s %s %s %s", m.Table, m.Prefix, m.Source, what), base: true,
			run: func(r *RIB) []Op { o, _ := r.SyncInterfaces(mirrors, links); return o },
			model: func() {
				g.mirrors, g.owner = on, owner
				for kk := range g.w {
					if kk.src == SourceConnected || kk.src == SourceLocal {
						delete(g.w, kk)
					}
				}
				for _, e := range mirrors {
					g.w.set(e)
				}
			}}
	case k < 88: // a route is set
		e := g.route()
		return scStep{name: "set " + short(e),
			run: func(r *RIB) []Op {
				o, err := r.Set(e)
				if err != nil {
					panic(err)
				}
				return o
			},
			model: func() { g.w.set(e) }}
	default: // a route is withdrawn
		e := g.route()
		if routes := g.w.sorted(func(k wkey) bool { return k.src != SourceConnected && k.src != SourceLocal }); len(routes) > 0 && rng.Intn(4) > 0 {
			e = routes[rng.Intn(len(routes))]
		}
		return scStep{name: fmt.Sprintf("delete %s %s %s", e.Table, e.Prefix, e.Source),
			run:   func(r *RIB) []Op { return r.Delete(e.Table, e.Prefix, e.Source) },
			model: func() { delete(g.w, wkey{e.Table, e.Prefix.Masked(), e.Source}) }}
	}
}

// scHome is the table a link starts in.
func scHome(lif config.LogicalIf) string {
	if lif.Device == "eth5" {
		return "red"
	}
	return "main"
}

func scRIB() *RIB {
	r := New()
	r.RegisterSource("api", 10)
	r.RegisterSource("lcp", 20)
	r.RegisterSource("bgp", 200)
	return r
}

// scFresh is a RIB built from nothing with the world's routes and the links.
func scFresh(t testing.TB, g *scGen) *RIB {
	r := scRIB()
	r.SyncInterfaces(g.syncedMirrors(), g.links)
	for _, e := range g.w.sorted(func(k wkey) bool { return k.src != SourceConnected && k.src != SourceLocal }) {
		if _, err := r.Set(e); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

type scTotals struct {
	steps, rejected, base, withOps, unavailable, floating, recursive int
	regionPrefixes, candidates                                       uint64
}

func runScoped(t testing.TB, seed int64, nsteps int) scTotals {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	g := &scGen{rng: rng, w: world{}, mirrors: make([]bool, len(scMirrors)), owner: make([]config.LogicalIf, len(scMirrors)), links: Links{}}
	for i, m := range scMirrors {
		g.mirrors[i], g.owner[i] = rng.Intn(4) > 0, m.If
	}
	for _, lif := range scIfs {
		g.links[lif] = Link{Table: scHome(lif), Eligible: true}
	}
	for _, e := range g.syncedMirrors() {
		g.w.set(e)
	}
	inc, full := scRIB(), scRIB()
	full.noFast = true
	inc.SyncInterfaces(g.syncedMirrors(), g.links)
	full.SyncInterfaces(g.syncedMirrors(), g.links)
	// a populated table to start from
	for i := 0; i < 60; i++ {
		e := g.route()
		saved := g.w.clone()
		g.w.set(e)
		if !g.w.shallow(8) {
			g.w = saved
			continue
		}
		for _, r := range []*RIB{inc, full} {
			if _, err := r.Set(e); err != nil {
				t.Fatal(err)
			}
		}
	}
	type slot struct {
		table string
		pfx   netip.Prefix
	}
	fib := map[slot]installed{}
	for tname, tb := range inc.tables {
		for p, in := range tb.installed {
			fib[slot{tname, p}] = in
		}
	}
	var tot scTotals
	var history []string
	fail := func(format string, args ...any) {
		t.Helper()
		from := max(0, len(history)-15)
		t.Fatalf("seed %d, after %d steps: %s\nlast steps:\n  %s", seed, len(history),
			fmt.Sprintf(format, args...), strings.Join(history[from:], "\n  "))
	}
	for tries := 0; tot.steps < nsteps && tries < nsteps*6; tries++ {
		st := g.next()
		saved := g.w.clone()
		savedM, savedO, savedL := g.mirrors, g.owner, g.links
		st.model()
		if !g.w.shallow(8) {
			// A circle of routes has no answer independent of map order.
			g.w, g.mirrors, g.owner, g.links = saved, savedM, savedO, savedL
			tot.rejected++
			continue
		}
		tot.steps++
		history = append(history, st.name)
		before := inc.Stats()
		oInc := st.run(inc)
		oFull := st.run(full)
		after := inc.Stats()
		if st.base {
			tot.base++
			if after.Full != before.Full {
				fail("a link or mirror change took a full settle (%s)", after.LastFullCause)
			}
			tot.regionPrefixes += after.FastPrefixes - before.FastPrefixes
			for _, tb := range inc.tables {
				tot.candidates += uint64(len(tb.cands))
			}
		}
		if len(oInc) > 0 {
			tot.withOps++
		}
		if a, b := renderOps(oInc), renderOps(oFull); a != b {
			fail("%s: FIB delta differs.\nscoped:\n%sfull settle:\n%s", st.name, a, b)
		}
		fresh := scFresh(t, g)
		want, wantC := renderInstalled(fresh), renderCandidates(fresh)
		if a := renderInstalled(inc); a != want {
			fail("%s: installed set differs.\nscoped:\n%s\nbuilt from nothing:\n%s", st.name, a, want)
		}
		if a := renderInstalled(full); a != want {
			fail("%s: the full settle's installed set differs.\nfull:\n%s\nbuilt from nothing:\n%s", st.name, a, want)
		}
		if a := renderCandidates(inc); a != wantC {
			fail("%s: candidates differ.\nscoped:\n%sbuilt from nothing:\n%s", st.name, a, wantC)
		}
		if err := checkIndex(inc, true); err != nil {
			fail("%s: %v", st.name, err)
		}
		// the delta carries the FIB from the old installed set to the new
		for _, o := range oInc {
			s := slot{o.Table, o.Prefix}
			if o.Add {
				fib[s] = installed{NextHop: o.NextHop, If: o.If, Source: o.Source, Paths: o.Paths, Kind: o.Kind}
				continue
			}
			if _, had := fib[s]; !had {
				fail("%s: delete of %s %s, which the FIB does not hold", st.name, o.Table, o.Prefix)
			}
			delete(fib, s)
		}
		n := 0
		for tname, tb := range inc.tables {
			n += len(tb.installed)
			for p, w := range tb.installed {
				if got, ok := fib[slot{tname, p}]; !ok || !sameInstalled(got, w) || got.If != w.If {
					fail("%s: the FIB built from the ops has %+v for %s %s (present %v), the RIB %+v", st.name, got, tname, p, ok, w)
				}
			}
		}
		if n != len(fib) {
			fail("%s: the FIB built from the ops holds %d routes, the RIB %d", st.name, len(fib), n)
		}
		// what the world reached
		for _, tb := range inc.tables {
			if len(tb.blocked) > 0 {
				tot.unavailable++
				break
			}
		}
		var floating, recursive bool
		for tname := range inc.tables {
			for _, e := range inc.Candidates(tname) {
				if e.Status != StatusActive || e.mirror() {
					continue
				}
				if e.Static != nil && e.sel > 1 {
					floating = true // a backup group stands in
				}
				if e.ViaPrefix.IsValid() && inc.tables[tname].cands[e.ViaPrefix].get(SourceConnected) == nil &&
					e.ViaPrefix.Bits() != e.ViaPrefix.Addr().BitLen() {
					recursive = true
				}
			}
		}
		if floating {
			tot.floating++
		}
		if recursive {
			tot.recursive++
		}
	}
	return tot
}

// TestScopedSettleMatchesAFreshRIB is the property: after every link and
// mirror change the scoped RIB holds what a RIB built from nothing holds, and
// returned the delta a full settle returns.
func TestScopedSettleMatchesAFreshRIB(t *testing.T) {
	seeds, steps := 30, 300
	if testing.Short() || raceEnabled {
		seeds = 6
	}
	if v, _ := strconv.Atoi(os.Getenv("TP_RIB_SEEDS")); v > 0 {
		seeds = v
	}
	var sum scTotals
	for seed := int64(1); seed <= int64(seeds); seed++ {
		tot := runScoped(t, seed, steps)
		sum.steps += tot.steps
		sum.rejected += tot.rejected
		sum.base += tot.base
		sum.withOps += tot.withOps
		sum.unavailable += tot.unavailable
		sum.floating += tot.floating
		sum.recursive += tot.recursive
		sum.regionPrefixes += tot.regionPrefixes
		sum.candidates += tot.candidates
	}
	t.Logf("%d steps (%d rejected as circular), %d link or mirror changes, %d with FIB changes; a prefix unavailable after %d, a floating backup in use after %d, a recursive route after %d",
		sum.steps, sum.rejected, sum.base, sum.withOps, sum.unavailable, sum.floating, sum.recursive)
	t.Logf("a link or mirror change recomputed %.1f prefixes of %.1f on average",
		float64(sum.regionPrefixes)/float64(sum.base), float64(sum.candidates)/float64(sum.base))
	if sum.base < sum.steps/2 || sum.withOps < sum.steps/4 || sum.unavailable < sum.steps/4 ||
		sum.floating < sum.steps/50 || sum.recursive < sum.steps/4 {
		t.Fatalf("the generator no longer reaches the cases: %+v", sum)
	}
}

// TestLinkChangeCostsItsDependants: a port nothing resolves through costs
// nothing near the table, and the port the table resolves through costs the
// table.
func TestLinkChangeCostsItsDependants(t *testing.T) {
	const n = 20_000
	r := New()
	r.RegisterSource("ebgp", 20)
	p := netip.MustParsePrefix
	transit, cust, cpe := config.LogicalIf{Device: "transit"}, config.LogicalIf{Device: "cust"}, config.LogicalIf{Device: "cust2"}
	mirrors := []Entry{
		{Table: "main", Source: SourceConnected, Prefix: p("203.0.113.0/24"), If: transit},
		{Table: "main", Source: SourceConnected, Prefix: p("198.51.100.0/30"), If: cust},
		{Table: "main", Source: SourceConnected, Prefix: p("198.51.100.4/30"), If: cpe},
	}
	links := Links{transit: {Table: "main", Eligible: true}, cust: {Table: "main", Eligible: true}, cpe: {Table: "main", Eligible: true}}
	r.SyncInterfaces(mirrors, links)
	mustSet(t, r, "main", "192.0.2.0/24", SourceStatic, "198.51.100.6")
	ents := make([]Entry, n)
	for i := range ents {
		a := 20<<24 + uint32(i)<<8
		ents[i] = Entry{Table: "main", Source: "ebgp", NextHop: netip.MustParseAddr("203.0.113.2"),
			Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), 0}), 24)}
	}
	if _, err := r.SyncSource("ebgp", ents); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		lif       config.LogicalIf
		ops, cost int // per flip: FIB changes, prefixes recomputed
	}{{cust, 0, 1}, {cpe, 1, 2}, {transit, n, n + 1}} {
		for _, up := range []bool{false, true} {
			links[c.lif] = Link{Table: "main", Eligible: up}
			before := r.Stats()
			ops, _ := r.SyncInterfaces(mirrors, links)
			after := r.Stats()
			if after.Full != before.Full || after.Scoped != before.Scoped+1 {
				t.Fatalf("%s up %v: %d full and %d scoped settles", c.lif.Device, up, after.Full-before.Full, after.Scoped-before.Scoped)
			}
			if got := int(after.FastPrefixes - before.FastPrefixes); len(ops) != c.ops || got != c.cost {
				t.Fatalf("%s up %v: %d ops, %d prefixes recomputed; want %d and %d", c.lif.Device, up, len(ops), got, c.ops, c.cost)
			}
		}
	}
}
