package rib

import (
	"fmt"
	"maps"
	"math/rand"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// The oracle for the leaf fast path (leaf.go) is the settle it replaces. Three
// RIBs are fed the same operations: one as shipped, one forced to the full
// settle on every change (noFast), one with the debug cross-check on. After
// every operation the three must agree on the FIB delta they returned, on the
// installed set, and on every candidate's status, reason and resolved paths.

// --- the operation generator --------------------------------------------------

var (
	twTables  = []string{"main", "main", "main", "red"}
	twSources = []string{SourceStatic, "lcp", "bgp", "api"}
	// The tables a next-table route points at. No route is drawn in them, so
	// an entry keeps a valid target whichever table an operation moves it to.
	twLeakTo = []string{"blue", "green"}
	// The interfaces a tunnel route sends into. The RIB does not know which
	// interfaces exist; two names are enough to tell a route that moved.
	twTunnels = []string{"gre1", "wg0"}

	// Route prefixes: chosen to nest inside each other, to sit on top of the
	// connected subnets, and to cover each other's next hops.
	twPfx4 = mustPrefixes("0.0.0.0/0", "10.0.0.0/8", "10.0.0.0/16", "10.0.0.0/24", "10.0.0.0/25",
		"10.0.0.128/25", "10.0.0.9/32", "10.0.0.200/32", "10.1.0.0/16", "10.1.1.0/24", "10.1.1.1/32",
		"10.2.0.0/16", "10.2.2.0/24", "10.2.2.2/32", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.1/32",
		"192.0.0.0/16", "172.16.0.0/12", "172.16.5.0/24", "198.51.100.0/24", "8.0.0.0/8")
	twPfx6 = mustPrefixes("::/0", "2001:db8::/32", "2001:db8::/64", "2001:db8::1/128", "2001:db8:100::/48",
		"2001:db8:100:1::/64", "2001:db8:100:1::1/128", "2001:db8:200::/48", "2001:db8:1::/64")

	// Next hops: on a connected subnet, inside a route (recursive), nowhere.
	twNH4 = mustAddrs("192.0.2.1", "192.0.2.2", "192.0.2.129", "198.51.100.1", "10.0.0.9", "10.0.0.130",
		"10.0.0.200", "10.1.1.1", "10.1.0.5", "10.2.2.2", "10.2.0.7", "172.16.5.5", "8.8.8.8")
	twNH6 = mustAddrs("2001:db8::1", "2001:db8::2", "2001:db8:1::1", "2001:db8:100:1::1",
		"2001:db8:100::5", "2001:db8:200::9", "2001:db8::1%eth0")

	// The mirror entries a SyncConnected draws from.
	twMirrors = []Entry{
		{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
		{Table: "main", Prefix: netip.MustParsePrefix("198.51.100.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth1"}},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.0.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth2"}},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.0.128/25"), Source: SourceConnected, If: config.LogicalIf{Device: "eth3"}},
		{Table: "main", Prefix: netip.MustParsePrefix("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
		{Table: "main", Prefix: netip.MustParsePrefix("2001:db8:1::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth1"}},
		{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.254/32"), Source: SourceLocal, If: config.LogicalIf{Device: "eth0"}},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.0.9/32"), Source: SourceLocal, If: config.LogicalIf{Device: "eth2"}},
		{Table: "main", Prefix: netip.MustParsePrefix("2001:db8::1/128"), Source: SourceLocal, If: config.LogicalIf{Device: "eth0"}},
		{Table: "red", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth5"}},
		{Table: "red", Prefix: netip.MustParsePrefix("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth5"}},
	}
)

func mustPrefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i := range s {
		out[i] = netip.MustParsePrefix(s[i])
	}
	return out
}

func mustAddrs(s ...string) []netip.Addr {
	out := make([]netip.Addr, len(s))
	for i := range s {
		out[i] = netip.MustParseAddr(s[i])
	}
	return out
}

// wkey names a candidate; world is the test's own record of the candidates the
// RIBs hold, kept so an operation can be checked before it is applied.
type wkey struct {
	table string
	pfx   netip.Prefix
	src   string
}

type world map[wkey]Entry

func (w world) clone() world {
	c := make(world, len(w))
	for k, v := range w {
		c[k] = v
	}
	return c
}

func (w world) set(e Entry) {
	e.Prefix = e.Prefix.Masked()
	w[wkey{e.Table, e.Prefix, e.Source}] = e
}

// sorted returns the entries that match keep, in a fixed order.
func (w world) sorted(keep func(wkey) bool) []Entry {
	var keys []wkey
	for k := range w {
		if keep(k) {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.table != b.table {
			return a.table < b.table
		}
		if c := a.pfx.Addr().Compare(b.pfx.Addr()); c != 0 {
			return c < 0
		}
		if a.pfx.Bits() != b.pfx.Bits() {
			return a.pfx.Bits() < b.pfx.Bits()
		}
		return a.src < b.src
	})
	out := make([]Entry, len(keys))
	for i, k := range keys {
		out[i] = w[k]
	}
	return out
}

// shallow reports whether the routes in w can depend on each other only in
// chains of at most maxDepth and never in a circle.
//
// Route Q depends on route B when a next hop of Q, looked up longest prefix
// first, can arrive at B before a connected subnet stops it. With circles the
// full settle's answer depends on map iteration order (it reads the installed
// set while a pass is filling it), and past 16 links it does not converge at
// all, so neither is a state two RIBs can be compared in. This is written from
// resolve's definition, not from the fast path's index, on purpose.
func (w world) shallow(maxDepth int) bool {
	type node struct {
		table string
		pfx   netip.Prefix
	}
	conn := map[node]bool{}
	routes := map[node][]netip.Addr{}
	for k, e := range w {
		n := node{k.table, k.pfx}
		switch k.src {
		case SourceConnected:
			conn[n] = true
			continue
		case SourceLocal:
			continue
		}
		nhs := e.NextHops
		if len(nhs) == 0 && e.NextHop.IsValid() {
			nhs = []netip.Addr{e.NextHop}
		}
		// A discard names no next hop and depends on nothing, but it is a
		// route other routes' next hops resolve into, so it is a node all the
		// same. (The walk below does not stop at it as resolve does: it counts
		// the shorter routes too, which only rejects more.)
		if _, ok := routes[n]; !ok {
			routes[n] = nil
		}
		routes[n] = append(routes[n], nhs...)
	}
	const (
		inProgress = 1
		done       = 2
	)
	state := map[node]int{}
	depth := map[node]int{}
	var visit func(n node) bool
	visit = func(n node) bool {
		switch state[n] {
		case inProgress:
			return false // a circle
		case done:
			return true
		}
		state[n] = inProgress
		d := 0
		for _, nh := range routes[n] {
			if !nh.IsValid() || (nh.Is6() && nh.IsLinkLocalUnicast()) {
				continue
			}
			for l := nh.BitLen(); l >= 0; l-- {
				p, err := nh.Prefix(l)
				if err != nil {
					continue
				}
				m := node{n.table, p}
				if m == n {
					continue // a route never resolves through itself
				}
				if conn[m] {
					break
				}
				if _, isRoute := routes[m]; isRoute {
					if !visit(m) {
						return false
					}
					if depth[m]+1 > d {
						d = depth[m] + 1
					}
				}
			}
		}
		depth[n], state[n] = d, done
		return d <= maxDepth
	}
	for n := range routes {
		if !visit(n) {
			return false
		}
	}
	return true
}

// twinOp is one operation: what it does to a RIB and what it does to the
// candidates.
type twinOp struct {
	name  string
	run   func(r *RIB) ([]Op, string) // ops and any error text
	model func(w world)
	// refused: the RIB must return an error, no op, and change nothing
	refused bool
	// link: a SyncInterfaces that changes one link and no mirror
	link bool
}

type twinGen struct {
	rng     *rand.Rand
	w       world
	mirrors map[int]Entry // index into twMirrors -> entry as last synced
	links   Links         // as last synced; nil until the first SyncInterfaces
}

// twLinks are the interfaces a SyncInterfaces draws from: the owners of the
// mirrors, the scopes of the link-local next hops (eth0, eth1), and three
// that own nothing and that nothing is scoped to.
var twLinks = []config.LogicalIf{{Device: "eth0"}, {Device: "eth1"}, {Device: "eth2"}, {Device: "eth3"},
	{Device: "eth5"}, {Device: "eth9"}, {Device: "br0"}, {Device: "bond0"}, {Device: "eth0", VLAN: 100}}

// twLinkTable is the table each of them starts in: where its mirrors are.
func twLinkTable(lif config.LogicalIf) string {
	if lif.Device == "eth5" {
		return "red"
	}
	return "main"
}

// syncedMirrors is the mirror set as last synced, in twMirrors order.
func (g *twinGen) syncedMirrors() []Entry {
	var ents []Entry
	for i := range twMirrors {
		if e, ok := g.mirrors[i]; ok {
			ents = append(ents, e)
		}
	}
	return ents
}

func (g *twinGen) pick(n int) int { return g.rng.Intn(n) }

func (g *twinGen) prefix(v6 bool) netip.Prefix {
	rng := g.rng
	if v6 {
		if rng.Intn(5) > 0 {
			return twPfx6[rng.Intn(len(twPfx6))]
		}
		a := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, []byte{0, 1, 0x64, 0xc8}[rng.Intn(4)], 0, byte(rng.Intn(3)),
			0, 0, 0, 0, 0, 0, 0, byte(rng.Intn(3))})
		return netip.PrefixFrom(a, []int{32, 48, 56, 64, 128}[rng.Intn(5)]).Masked()
	}
	if rng.Intn(5) > 0 {
		return twPfx4[rng.Intn(len(twPfx4))]
	}
	a := netip.AddrFrom4([4]byte{10, byte(rng.Intn(4)), byte(rng.Intn(4)), byte(rng.Intn(256))})
	return netip.PrefixFrom(a, 14+rng.Intn(19)).Masked()
}

func (g *twinGen) entry() Entry {
	rng := g.rng
	e := Entry{Table: twTables[rng.Intn(len(twTables))], Source: twSources[rng.Intn(len(twSources))]}
	v6 := rng.Intn(4) == 0
	e.Prefix = g.prefix(v6)
	if rng.Intn(8) == 0 {
		// a discard: a route with no next hop, which other routes' next hops
		// can land inside
		e.Kind = KindDiscard
		if rng.Intn(5) == 0 {
			e.Metric = uint32(1 + rng.Intn(2))
		}
		if rng.Intn(20) == 0 {
			e.Distance = uint8(1 + rng.Intn(250))
		}
		return e
	}
	if rng.Intn(10) == 0 {
		// a next-table leak: no next hop either, and a route other routes'
		// next hops stop at and cannot resolve through
		e.Kind, e.NextTable = KindNextTable, twLeakTo[rng.Intn(len(twLeakTo))]
		if rng.Intn(5) == 0 {
			e.Metric = uint32(1 + rng.Intn(2))
		}
		if rng.Intn(20) == 0 {
			e.Distance = uint8(1 + rng.Intn(250))
		}
		return e
	}
	if rng.Intn(10) == 0 {
		// a tunnel route: no next hop, always installable, and like a leak the
		// end of the walk for a next hop inside it
		e.Kind, e.Tunnel = KindTunnel, twTunnels[rng.Intn(len(twTunnels))]
		if rng.Intn(5) == 0 {
			e.Metric = uint32(1 + rng.Intn(2))
		}
		if rng.Intn(20) == 0 {
			e.Distance = uint8(1 + rng.Intn(250))
		}
		return e
	}
	pool := twNH4
	if v6 {
		pool = twNH6
	}
	n := 1
	if rng.Intn(10) < 3 {
		n = 2 + rng.Intn(2)
	}
	nhs := make([]netip.Addr, n)
	for i := range nhs {
		nhs[i] = pool[rng.Intn(len(pool))]
	}
	if v6 {
		switch rng.Intn(12) {
		case 0, 1: // link-local with its interface: on-link when it is the only next hop
			nhs[0] = netip.MustParseAddr("fe80::1")
			e.NextHopIf = config.LogicalIf{Device: []string{"eth0", "eth1"}[rng.Intn(2)]}
		case 2: // link-local with no interface: unresolved
			nhs[rng.Intn(n)] = netip.MustParseAddr("fe80::2")
		}
	}
	switch {
	case n == 1 && rng.Intn(4) > 0:
		e.NextHop = nhs[0]
	default:
		e.NextHops = nhs
		if rng.Intn(2) == 0 {
			e.NextHop = nhs[0]
		}
		if n > 1 && rng.Intn(2) == 0 {
			e.Weights = make([]uint16, n)
			for i := range e.Weights {
				e.Weights[i] = uint16(rng.Intn(5))
			}
			if rng.Intn(10) == 0 {
				e.Weights = e.Weights[:n-1] // wrong length: ignored
			}
		}
	}
	if rng.Intn(5) == 0 {
		e.Labels = make([][]uint32, n)
		for i := range e.Labels {
			for j := rng.Intn(3); j > 0; j-- {
				e.Labels[i] = append(e.Labels[i], uint32(16+rng.Intn(4)))
			}
		}
	}
	if rng.Intn(5) == 0 {
		e.Metric = uint32(1 + rng.Intn(2))
	}
	if rng.Intn(20) == 0 {
		e.Distance = uint8(1 + rng.Intn(250))
	}
	return e
}

// existing returns a candidate the RIBs hold (false when they hold none).
func (g *twinGen) existing() (Entry, bool) {
	routes := g.w.sorted(func(k wkey) bool { return k.src != SourceConnected && k.src != SourceLocal })
	if len(routes) == 0 {
		return Entry{}, false
	}
	return routes[g.rng.Intn(len(routes))], true
}

func (g *twinGen) change() Change {
	if g.rng.Intn(3) == 0 {
		if e, ok := g.existing(); ok && g.rng.Intn(5) > 0 {
			return Change{Delete: true, Entry: Entry{Table: e.Table, Prefix: e.Prefix, Source: e.Source}}
		}
		e := g.entry()
		return Change{Delete: true, Entry: Entry{Table: e.Table, Prefix: e.Prefix, Source: e.Source}}
	}
	if e, ok := g.existing(); ok && g.rng.Intn(4) == 0 {
		// edit a route that is there: same key, new attributes
		n := g.entry()
		n.Table, n.Prefix, n.Source = e.Table, e.Prefix, e.Source
		if sameFamily(n) {
			return Change{Entry: n}
		}
	}
	return Change{Entry: g.entry()}
}

// sameFamily: the entry's next hops are of its prefix's family. A discard has
// none and fits any prefix.
func sameFamily(e Entry) bool {
	nhs := e.effectiveNextHops()
	return len(nhs) == 0 || e.Prefix.Addr().Is4() == nhs[0].Is4()
}

func applyChange(w world, c Change) {
	if c.Delete {
		delete(w, wkey{c.Entry.Table, c.Entry.Prefix.Masked(), c.Entry.Source})
		return
	}
	w.set(c.Entry)
}

// short renders an entry as one readable token for a failure report.
func short(e Entry) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %s", e.Table, e.Prefix, e.Source)
	if e.Kind != KindNextHop {
		fmt.Fprintf(&b, " %s", e.Kind)
	}
	if e.NextTable != "" {
		fmt.Fprintf(&b, " to %s", e.NextTable)
	}
	if e.Tunnel != "" {
		fmt.Fprintf(&b, " into %s", e.Tunnel)
	}
	if e.NextHop.IsValid() {
		fmt.Fprintf(&b, " via %s", e.NextHop)
	}
	if len(e.NextHops) > 0 {
		fmt.Fprintf(&b, " vias %v", e.NextHops)
	}
	if len(e.Weights) > 0 {
		fmt.Fprintf(&b, " w%v", e.Weights)
	}
	if len(e.Labels) > 0 {
		fmt.Fprintf(&b, " l%v", e.Labels)
	}
	if e.Metric != 0 {
		fmt.Fprintf(&b, " m%d", e.Metric)
	}
	if e.Distance != 0 {
		fmt.Fprintf(&b, " d%d", e.Distance)
	}
	if e.If.Device != "" {
		fmt.Fprintf(&b, " if %s", e.If.Device)
	}
	if e.NextHopIf.Device != "" {
		fmt.Fprintf(&b, " nhif %s", e.NextHopIf.Device)
	}
	return b.String()
}

func shorts(es []Entry) string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = short(e)
	}
	return "{" + strings.Join(out, "; ") + "}"
}

func shortChanges(cs []Change) string {
	out := make([]string, len(cs))
	for i, c := range cs {
		if c.Delete {
			out[i] = "del " + short(c.Entry)
		} else {
			out[i] = "set " + short(c.Entry)
		}
	}
	return "{" + strings.Join(out, "; ") + "}"
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// next draws one operation.
func (g *twinGen) next() twinOp {
	rng := g.rng
	switch k := rng.Intn(100); {
	case k < 45:
		c := g.change()
		if c.Delete {
			e := c.Entry
			return twinOp{name: fmt.Sprintf("Delete %s %s %s", e.Table, e.Prefix, e.Source),
				run:   func(r *RIB) ([]Op, string) { return r.Delete(e.Table, e.Prefix, e.Source), "" },
				model: func(w world) { applyChange(w, c) }}
		}
		e := c.Entry
		return twinOp{name: "Set " + short(e),
			run:   func(r *RIB) ([]Op, string) { o, err := r.Set(e); return o, errText(err) },
			model: func(w world) { applyChange(w, c) }}

	case k < 62:
		batch := make([]Change, 1+rng.Intn(12))
		for i := range batch {
			batch[i] = g.change()
		}
		return twinOp{name: "Apply " + shortChanges(batch),
			run: func(r *RIB) ([]Op, string) {
				o, errs := r.Apply(batch)
				return o, fmt.Sprint(errs)
			},
			model: func(w world) {
				for _, c := range batch {
					applyChange(w, c)
				}
			}}

	case k < 70: // SyncSource: the source's set, edited
		src := twSources[rng.Intn(len(twSources))]
		ents := g.edited(func(k wkey) bool { return k.src == src }, func(e *Entry) { e.Source = src })
		return twinOp{name: fmt.Sprintf("SyncSource %s %s", src, shorts(ents)),
			run: func(r *RIB) ([]Op, string) { o, err := r.SyncSource(src, ents); return o, errText(err) },
			model: func(w world) {
				for k := range w {
					if k.src == src {
						delete(w, k)
					}
				}
				for _, e := range ents {
					w.set(e)
				}
			}}

	case k < 78: // SyncSourceTable
		src := twSources[rng.Intn(len(twSources))]
		tbl := twTables[rng.Intn(len(twTables))]
		ents := g.edited(func(k wkey) bool { return k.src == src && k.table == tbl },
			func(e *Entry) { e.Source, e.Table = src, tbl })
		return twinOp{name: fmt.Sprintf("SyncSourceTable %s %s %s", src, tbl, shorts(ents)),
			run: func(r *RIB) ([]Op, string) {
				o, err := r.SyncSourceTable(src, tbl, ents)
				return o, errText(err)
			},
			model: func(w world) {
				for k := range w {
					if k.src == src && k.table == tbl {
						delete(w, k)
					}
				}
				for _, e := range ents {
					w.set(e)
				}
			}}

	case k < 80:
		src := twSources[rng.Intn(len(twSources))]
		return twinOp{name: "FlushSource " + src,
			run: func(r *RIB) ([]Op, string) { return r.FlushSource(src), "" },
			model: func(w world) {
				for k := range w {
					if k.src == src {
						delete(w, k)
					}
				}
			}}

	case k < 84:
		src := twSources[1+rng.Intn(len(twSources)-1)]
		d := []uint8{1, 5, 10, 20, 200}[rng.Intn(5)]
		return twinOp{name: fmt.Sprintf("RegisterSource %s %d", src, d),
			run: func(r *RIB) ([]Op, string) { return r.RegisterSource(src, d), "" },
			model: func(w world) {
				for k, e := range w {
					if k.src == src {
						e.Distance = d
						w[k] = e
					}
				}
			}}

	case k < 88: // SyncInterfaces: one link changes, the mirrors stay
		links := Links{}
		if g.links == nil {
			for _, lif := range twLinks {
				links[lif] = Link{Table: twLinkTable(lif), Eligible: true}
			}
		}
		for lif, l := range g.links {
			links[lif] = l
		}
		lif := twLinks[rng.Intn(len(twLinks))]
		l, present := links[lif]
		what := "flips"
		switch n := rng.Intn(8); {
		case !present:
			links[lif], what = Link{Table: twLinkTable(lif), Eligible: rng.Intn(2) == 0}, "appears"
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
		ents := g.syncedMirrors()
		return twinOp{name: fmt.Sprintf("SyncInterfaces %s.%d %s", lif.Device, lif.VLAN, what), link: true,
			run:   func(r *RIB) ([]Op, string) { o, _ := r.SyncInterfaces(ents, links); return o, "" },
			model: func(w world) { g.links = links }}

	case k < 94: // SyncConnected: one mirror in or out, or on another interface
		next := map[int]Entry{}
		for i, e := range g.mirrors {
			next[i] = e
		}
		i := rng.Intn(len(twMirrors))
		switch _, has := next[i]; {
		case has && rng.Intn(4) == 0:
			e := next[i]
			e.If = config.LogicalIf{Device: "eth9"}
			next[i] = e
		case has:
			delete(next, i)
		default:
			next[i] = twMirrors[i]
		}
		var ents []Entry
		for i := range twMirrors {
			if e, ok := next[i]; ok {
				ents = append(ents, e)
			}
		}
		return twinOp{name: "SyncConnected " + shorts(ents),
			run: func(r *RIB) ([]Op, string) { return r.SyncConnected(ents), "" },
			model: func(w world) {
				for k := range w {
					if k.src == SourceConnected || k.src == SourceLocal {
						delete(w, k)
					}
				}
				for _, e := range ents {
					w.set(e)
				}
				g.mirrors = next
			}}

	case k < 97: // a sync with one bad entry anywhere in it: none of it is taken
		src := twSources[rng.Intn(len(twSources))]
		ents := g.edited(func(k wkey) bool { return k.src == src }, func(e *Entry) { e.Source = src })
		bad := g.entry()
		bad.Source = "nobody"
		at := rng.Intn(len(ents) + 1)
		ents = append(ents[:at:at], append([]Entry{bad}, ents[at:]...)...)
		if rng.Intn(3) == 0 { // the per-table form, and its own way to be bad
			tbl := twTables[rng.Intn(len(twTables))]
			ents = g.edited(func(k wkey) bool { return k.src == src && k.table == tbl },
				func(e *Entry) { e.Source, e.Table = src, tbl })
			bad = g.entry()
			bad.Source, bad.Table = src, tbl
			switch rng.Intn(3) {
			case 0:
				bad.Source = "nobody"
			case 1:
				// Another table, found by stepping and not by drawing again: the
				// fuzzer's byte source answers zero for ever once its input is
				// spent, and a draw-until-different loop over it never ended.
				for i, at := 0, rng.Intn(len(twTables)); i < len(twTables) && bad.Table == tbl; i++ {
					bad.Table = twTables[(at+i)%len(twTables)]
				}
			default:
				bad.Kind, bad.NextTable, bad.Tunnel, bad.Labels = KindDiscard, "", "", [][]uint32{{17}}
			}
			at = rng.Intn(len(ents) + 1)
			ents = append(ents[:at:at], append([]Entry{bad}, ents[at:]...)...)
			return twinOp{name: fmt.Sprintf("SyncSourceTable (entry %d bad) %s %s %s", at, src, tbl, shorts(ents)), refused: true,
				run:   func(r *RIB) ([]Op, string) { o, err := r.SyncSourceTable(src, tbl, ents); return o, errText(err) },
				model: func(w world) {}}
		}
		if rng.Intn(2) == 0 { // the right source, and a discard that names labels
			bad.Source, bad.Kind, bad.NextTable, bad.Tunnel, bad.Labels = src, KindDiscard, "", "", [][]uint32{{17}}
			ents[at] = bad
		}
		return twinOp{name: fmt.Sprintf("SyncSource (entry %d bad) %s %s", at, src, shorts(ents)), refused: true,
			run:   func(r *RIB) ([]Op, string) { o, err := r.SyncSource(src, ents); return o, errText(err) },
			model: func(w world) {}}

	case k < 98: // a discard that names a next hop, or a mirror that discards:
		// refused before anything is stored, over an existing route or not
		e := g.entry()
		if x, ok := g.existing(); ok && rng.Intn(2) == 0 {
			e.Table, e.Prefix, e.Source = x.Table, x.Prefix, x.Source
		}
		bare := Entry{Table: e.Table, Prefix: e.Prefix, Source: e.Source}
		to := twLeakTo[rng.Intn(len(twLeakTo))]
		tun := twTunnels[rng.Intn(len(twTunnels))]
		switch which := rng.Intn(4); {
		case which == 0:
			// The same for a tunnel route: one that names no interface, one
			// with a next hop, one from a mirror; an interface on a route of
			// another kind; and a tunnel route that also names a table.
			switch rng.Intn(7) {
			case 0:
				e = bare
				e.Kind = KindTunnel
			case 1:
				e.Kind, e.Tunnel, e.NextTable = KindTunnel, tun, ""
				if len(e.effectiveNextHops()) == 0 {
					e.NextHop = twNH4[rng.Intn(len(twNH4))]
				}
			case 2:
				e = Entry{Table: e.Table, Prefix: e.Prefix, Source: SourceConnected, Kind: KindTunnel,
					Tunnel: tun, If: config.LogicalIf{Device: "eth0"}}
			case 3:
				e = bare
				e.Kind, e.Tunnel = KindDiscard, tun
			case 4:
				e = bare
				e.NextHop, e.Tunnel = twNH4[rng.Intn(len(twNH4))], tun
			case 5:
				e = bare
				e.Kind, e.NextTable, e.Tunnel = KindNextTable, to, tun
			default:
				e = bare
				e.Kind, e.Tunnel, e.NextTable = KindTunnel, tun, to
			}
		case which == 1:
			// The same for next-table: a leak with no target, into its own
			// table, with a next hop, from a mirror; and a target on a route
			// of another kind.
			switch rng.Intn(6) {
			case 0:
				e = bare
				e.Kind = KindNextTable
			case 1:
				e = bare
				e.Kind, e.NextTable = KindNextTable, e.Table
			case 2:
				e.Kind, e.NextTable, e.Tunnel = KindNextTable, to, ""
				if len(e.effectiveNextHops()) == 0 {
					e.NextHop = twNH4[rng.Intn(len(twNH4))]
				}
			case 3:
				e = Entry{Table: e.Table, Prefix: e.Prefix, Source: SourceConnected, Kind: KindNextTable,
					NextTable: to, If: config.LogicalIf{Device: "eth0"}}
			case 4:
				e = bare
				e.Kind, e.NextTable = KindDiscard, to
			default:
				e = bare
				e.NextHop, e.NextTable = twNH4[rng.Intn(len(twNH4))], to
			}
		default:
			e.Kind, e.NextTable, e.Tunnel = KindDiscard, "", ""
			switch rng.Intn(4) {
			case 0:
				e = Entry{Table: e.Table, Prefix: e.Prefix, Source: SourceConnected, Kind: KindDiscard,
					If: config.LogicalIf{Device: "eth0"}}
			case 1:
				e.NextHop, e.NextHops, e.Weights, e.Labels = netip.Addr{}, nil, nil, [][]uint32{{17}}
				e.NextHopIf = config.LogicalIf{}
			case 2:
				e.NextHop, e.NextHops, e.Weights, e.Labels = netip.Addr{}, nil, nil, nil
				e.NextHopIf = config.LogicalIf{Device: "eth1"}
			default:
				if len(e.effectiveNextHops()) == 0 {
					e.NextHop = twNH4[rng.Intn(len(twNH4))]
				}
			}
		}
		if rng.Intn(3) == 0 {
			batch := []Change{{Entry: e}}
			return twinOp{name: "Apply (refused) {set " + short(e) + "}", refused: true,
				run: func(r *RIB) ([]Op, string) {
					o, errs := r.Apply(batch)
					if len(errs) != 1 || errs[0] == nil {
						return o, ""
					}
					return o, errs[0].Error()
				},
				model: func(w world) {}}
		}
		return twinOp{name: "Set (refused) " + short(e), refused: true,
			run:   func(r *RIB) ([]Op, string) { o, err := r.Set(e); return o, errText(err) },
			model: func(w world) {}}

	default: // the same again: nothing may happen
		if e, ok := g.existing(); ok {
			return twinOp{name: "Set (unchanged) " + short(e),
				run:   func(r *RIB) ([]Op, string) { o, err := r.Set(e); return o, errText(err) },
				model: func(w world) {}}
		}
		return twinOp{name: "Apply (empty)",
			run:   func(r *RIB) ([]Op, string) { o, _ := r.Apply(nil); return o, "" },
			model: func(w world) {}}
	}
}

// edited returns the candidates keep selects with some dropped, some replaced
// and a few added: what a protocol's next full table looks like.
func (g *twinGen) edited(keep func(wkey) bool, own func(*Entry)) []Entry {
	rng := g.rng
	var out []Entry
	for _, e := range g.w.sorted(func(k wkey) bool {
		return keep(k) && k.src != SourceConnected && k.src != SourceLocal
	}) {
		switch rng.Intn(8) {
		case 0:
			continue
		case 1:
			n := g.entry()
			n.Table, n.Prefix, n.Source = e.Table, e.Prefix, e.Source
			if sameFamily(n) {
				e = n
			}
		}
		out = append(out, e)
	}
	for i := rng.Intn(4); i > 0; i-- {
		e := g.entry()
		own(&e)
		out = append(out, e)
	}
	return out
}

// --- the comparison ------------------------------------------------------------

func twinRIB() *RIB {
	r := New()
	r.RegisterSource("lcp", 20)
	r.RegisterSource("bgp", 200)
	r.RegisterSource("api", 10)
	return r
}

func renderOps(ops []Op) string {
	var b strings.Builder
	for _, o := range ops {
		fmt.Fprintf(&b, "%+v\n", o)
	}
	return b.String()
}

func renderInstalled(r *RIB) string {
	var lines []string
	for tname, t := range r.tables {
		for p, inst := range t.installed {
			lines = append(lines, fmt.Sprintf("%s %s %+v", tname, p, inst))
		}
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func renderCandidates(r *RIB) string {
	var b strings.Builder
	names := make([]string, 0, len(r.tables))
	for tname := range r.tables {
		names = append(names, tname)
	}
	sort.Strings(names)
	for _, tname := range names {
		for _, e := range r.Candidates(tname) {
			fmt.Fprintf(&b, "%+v\n", e)
		}
	}
	return b.String()
}

// checkIndex: the next-hop index is what a rebuild from the candidates gives,
// and nothing is left pending after a settle.
func checkIndex(r *RIB, settled bool) error {
	if settled && (r.dirty || r.connDirty || r.ntouched != 0) {
		return fmt.Errorf("after a settle: dirty %v connDirty %v ntouched %d", r.dirty, r.connDirty, r.ntouched)
	}
	touched := 0
	for tname, t := range r.tables {
		touched += len(t.touched)
		want := map[netip.Addr]int32{}
		users := map[netip.Addr]map[*Entry]struct{}{}
		scoped := map[config.LogicalIf]map[netip.Prefix]int32{}
		mirrored := map[netip.Prefix]struct{}{}
		for _, bySrc := range t.cands {
			for _, e := range bySrc {
				if e.Source == SourceConnected || e.Source == SourceLocal {
					mirrored[e.Prefix] = struct{}{}
					continue
				}
				if e.NextHopIf.Device != "" {
					if scoped[e.NextHopIf] == nil {
						scoped[e.NextHopIf] = map[netip.Prefix]int32{}
					}
					scoped[e.NextHopIf][e.Prefix]++
				}
				nhs := e.NextHops
				if len(nhs) == 0 && e.NextHop.IsValid() {
					nhs = []netip.Addr{e.NextHop}
				}
				if e.Static != nil { // a floating route names every group's
					nhs = nil
					for _, g := range e.Static.Groups {
						nhs = append(nhs, g.NextHops...)
					}
				}
				for _, nh := range nhs {
					if nh.IsValid() && !(nh.Is6() && nh.IsLinkLocalUnicast()) {
						a := nh.WithZone("")
						want[a]++
						if users[a] == nil {
							users[a] = map[*Entry]struct{}{}
						}
						users[a][e] = struct{}{}
					}
				}
			}
		}
		if !maps.Equal(mirrored, t.mirrored) && len(mirrored)+len(t.mirrored) != 0 {
			return fmt.Errorf("table %s: the index holds mirrors at %v, the candidates at %v", tname, t.mirrored, mirrored)
		}
		if !maps.EqualFunc(scoped, t.scoped, maps.Equal) && len(scoped)+len(t.scoped) != 0 {
			return fmt.Errorf("table %s: the scoped next hops are counted as %v, the candidates name %v", tname, t.scoped, scoped)
		}
		if len(want) != len(t.nh) {
			return fmt.Errorf("table %s: index holds %d next hops, the candidates name %d", tname, len(t.nh), len(want))
		}
		for a, n := range want {
			ref, ok := t.nh[a]
			if !ok || ref.refs != n {
				return fmt.Errorf("table %s: next hop %s: index refs %d (present %v), candidates %d", tname, a, ref.refs, ok, n)
			}
			if !maps.Equal(ref.users, users[a]) {
				return fmt.Errorf("table %s: next hop %s: index users %v, candidates %v", tname, a, ref.users, users[a])
			}
			conn := int16(-1)
			for p, bySrc := range t.cands {
				if bySrc.get(SourceConnected) != nil && p.Contains(a) && int16(p.Bits()) > conn {
					conn = int16(p.Bits())
				}
			}
			for p := range t.blocked { // an unavailable subnet is a boundary too
				if p.Contains(a) && int16(p.Bits()) > conn {
					conn = int16(p.Bits())
				}
			}
			if settled && ref.conn != conn {
				return fmt.Errorf("table %s: next hop %s: index says its connected subnet is /%d, it is /%d", tname, a, ref.conn, conn)
			}
		}
		n := 0
		if t.nhOrder != nil {
			n = t.nhOrder.Len()
			var prev netip.Addr
			bad := ""
			t.nhOrder.Ascend(func(a netip.Addr) bool {
				if _, ok := want[a]; !ok {
					bad = fmt.Sprintf("the order holds %s, which no candidate names", a)
				}
				if prev.IsValid() && !prev.Less(a) {
					bad = fmt.Sprintf("the order has %s before %s", prev, a)
				}
				prev = a
				return bad == ""
			})
			if bad != "" {
				return fmt.Errorf("table %s: %s", tname, bad)
			}
		}
		if n != len(want) {
			return fmt.Errorf("table %s: the order holds %d next hops, the candidates name %d", tname, n, len(want))
		}
	}
	if touched != r.ntouched {
		return fmt.Errorf("ntouched %d, the tables hold %d", r.ntouched, touched)
	}
	return nil
}

// lookupByScan is Lookup as it was before the probe: every prefix that
// contains the address, longest first.
func lookupByScan(r *RIB, tableName string, ip netip.Addr) (Match, bool) {
	t := r.tables[tableName]
	if t == nil {
		return Match{}, false
	}
	var prefixes []netip.Prefix
	for pfx := range t.cands {
		if pfx.Contains(ip) {
			prefixes = append(prefixes, pfx)
		}
	}
	sort.Slice(prefixes, func(i, j int) bool { return prefixes[i].Bits() > prefixes[j].Bits() })
	var m Match
	for _, pfx := range prefixes {
		best := r.activeBest(t, pfx)
		if best == nil {
			if !m.Prefix.IsValid() {
				m.InactiveLonger = append(m.InactiveLonger, pfx)
			}
			continue
		}
		m.Prefix, m.Best = pfx, *best
		for _, e := range sortedCandidates(t.cands[pfx]) {
			m.Candidates = append(m.Candidates, *e)
		}
		return m, true
	}
	return m, false
}

type twinTotals struct {
	ops, rejected    int
	fast, full, base uint64
	scoped           uint64 // of the fast ones: a link or mirror change settled in scope
	verified         uint64
	// operations after which the fast RIB had: a discard installed from a
	// discard candidate; a next-hop route installed as a discard because its
	// next hops lie inside one; a route with paths and a next hop inside a
	// discard that was left out
	discards, inherited, partial int
	// ... and: a next-table leak installed; a next-hop route unresolved because
	// a next hop of it stops at a leak; a route with paths and a next hop
	// inside a leak that was left out
	leaks, blocked, leakPartial int
	// ... and the same three for a tunnel route
	tunnels, tunBlocked, tunPartial int
	refused                         int
	// link changes that settled, and that settled nothing (the link owns no
	// connected prefix and scopes no next hop, or its usability is unchanged)
	linkSettled, linkQuiet int
	// operations after which a connected prefix was unavailable
	unavailable int
}

// runTwins drives the three RIBs with operations from rng until nops have been
// applied or stop says so, and fails on the first disagreement.
func runTwins(t testing.TB, rng *rand.Rand, nops int, stop func() bool) twinTotals {
	t.Helper()
	fast, full, ver := twinRIB(), twinRIB(), twinRIB()
	full.noFast = true
	var mismatches []string
	var verified uint64
	ver.SetVerify(func(n int, mm string) {
		verified++
		if mm != "" {
			mismatches = append(mismatches, mm)
		}
	})
	g := &twinGen{rng: rng, w: world{}, mirrors: map[int]Entry{}}
	type slot struct {
		table  string
		prefix netip.Prefix
	}
	fib := map[slot]installed{} // what the fast RIB's ops have built
	var tot twinTotals
	var history []string
	fail := func(format string, args ...any) {
		t.Helper()
		from := 0
		if len(history) > 12 {
			from = len(history) - 12
		}
		t.Fatalf("after %d operations: %s\nlast operations:\n  %s", len(history),
			fmt.Sprintf(format, args...), strings.Join(history[from:], "\n  "))
	}
	for tries := 0; tot.ops < nops && tries < nops*6 && !stop(); tries++ {
		op := g.next()
		next := g.w.clone()
		savedMirrors, savedLinks := g.mirrors, g.links
		op.model(next)
		if !next.shallow(8) {
			g.mirrors, g.links = savedMirrors, savedLinks
			tot.rejected++
			continue
		}
		g.w = next
		tot.ops++
		history = append(history, op.name)

		before := fast.settles
		candsBefore := ""
		if op.refused {
			candsBefore = renderCandidates(full)
		}
		oFast, eFast := op.run(fast)
		oFull, eFull := op.run(full)
		oVer, eVer := op.run(ver)

		if eFast != eFull || eVer != eFull {
			fail("errors differ: fast %q, full %q, verified %q", eFast, eFull, eVer)
		}
		if a, b := renderOps(oFast), renderOps(oFull); a != b {
			fail("FIB delta differs.\nfast path:\n%sfull settle:\n%s", a, b)
		}
		if a, b := renderOps(oVer), renderOps(oFull); a != b {
			fail("FIB delta of the verified RIB differs.\nverified:\n%sfull settle:\n%s", a, b)
		}
		if a, b := renderInstalled(fast), renderInstalled(full); a != b {
			fail("installed set differs.\nfast path:\n%s\nfull settle:\n%s", a, b)
		}
		if a, b := renderInstalled(ver), renderInstalled(full); a != b {
			fail("installed set of the verified RIB differs.\nverified:\n%s\nfull settle:\n%s", a, b)
		}
		cFull := renderCandidates(full)
		if a := renderCandidates(fast); a != cFull {
			fail("candidates differ.\nfast path:\n%sfull settle:\n%s", a, cFull)
		}
		if a := renderCandidates(ver); a != cFull {
			fail("candidates of the verified RIB differ.\nverified:\n%sfull settle:\n%s", a, cFull)
		}
		if len(mismatches) > 0 {
			fail("the cross-check reported: %s", mismatches[0])
		}
		if fast.settles != full.settles || ver.settles != full.settles {
			fail("settle counts: fast %d, full %d, verified %d", fast.settles, full.settles, ver.settles)
		}
		if op.link {
			// A link that reaches no route settles nothing, in any of the
			// three (the settle counts were compared above), and has no ops.
			if fast.settles == before {
				tot.linkQuiet++
				if len(oFast) != 0 {
					fail("a link change that settled nothing returned %d ops", len(oFast))
				}
				// ... and was right not to: all three skip the settle by the
				// same rule, so ask one of them for the settle it skipped.
				full.dirty = true
				if owed := full.settle(nil); len(owed) != 0 {
					fail("a link change settled nothing, and a full settle after it changes the FIB:\n%s", renderOps(owed))
				}
				full.settles--
			} else {
				tot.linkSettled++
			}
		}
		for _, tb := range fast.tables {
			if len(tb.blocked) != 0 {
				tot.unavailable++
				break
			}
		}
		if op.refused {
			tot.refused++
			if eFast == "" {
				fail("the RIB took an entry it must refuse")
			}
			if len(oFast) != 0 || fast.settles != before {
				fail("a refused call returned %d ops and settled %d times", len(oFast), fast.settles-before)
			}
			if candsBefore != cFull {
				fail("a refused entry changed the candidates.\nbefore:\n%safter:\n%s", candsBefore, cFull)
			}
		}
		for name, r := range map[string]*RIB{"fast": fast, "full": full, "verified": ver} {
			if err := checkIndex(r, true); err != nil {
				fail("%s RIB: %v", name, err)
			}
		}

		// the delta must carry a FIB from the old installed set to the new one
		for _, o := range oFast {
			s := slot{o.Table, o.Prefix}
			if o.Add {
				fib[s] = installed{NextHop: o.NextHop, If: o.If, Source: o.Source, Paths: o.Paths, Kind: o.Kind, NextTable: o.NextTable, Tunnel: o.Tunnel}
				if (o.Kind != KindNextHop) != (len(o.Paths) == 0) || (o.Kind != KindNextHop && (o.NextHop.IsValid() || o.If.Device != "")) {
					fail("op %+v: a discard, a leak and a tunnel route carry no path and a next-hop route carries one", o)
				}
				if (o.Kind == KindNextTable) != (o.NextTable != "") {
					fail("op %+v: a leak names its table and no other route names one", o)
				}
				if (o.Kind == KindTunnel) != (o.Tunnel != "") {
					fail("op %+v: a tunnel route names its interface and no other route names one", o)
				}
			} else {
				if _, had := fib[s]; !had {
					fail("delete of %s %s, which the FIB does not hold", o.Table, o.Prefix)
				}
				delete(fib, s)
			}
		}
		n := 0
		for tname, tb := range fast.tables {
			n += len(tb.installed)
			for p, want := range tb.installed {
				got, ok := fib[slot{tname, p}]
				if !ok || !sameInstalled(got, want) || got.NextHop != want.NextHop || got.If != want.If {
					fail("FIB built from the ops has %+v for %s %s (present %v), the RIB installed %+v", got, tname, p, ok, want)
				}
			}
		}
		if n != len(fib) {
			fail("FIB built from the ops holds %d routes, the RIB installed %d", len(fib), n)
		}

		// what the generator reached (the test below refuses to pass on a
		// generator that never built these)
		var sawDiscard, sawInherited, sawPartial, sawLeak, sawBlocked, sawLeakPartial bool
		var sawTunnel, sawTunBlocked, sawTunPartial bool
		for tname := range fast.tables {
			for _, e := range fast.Candidates(tname) {
				byLeak, byTunnel := strings.Contains(e.Reason, "next-table route"), strings.Contains(e.Reason, "tunnel route")
				if e.Status != StatusUnresolved && (byLeak || byTunnel) {
					fail("%s %s %s is %s and gives a reason: %s", tname, e.Prefix, e.Source, e.Status, e.Reason)
				}
				if byLeak || byTunnel {
					// unresolved for a leak or a tunnel route: none of its next
					// hops resolves, every one that stops does so at an
					// installed route of those kinds, and the reason names the
					// route the first of them stops at, and its kind
					if byLeak == byTunnel {
						fail("%s %s %s names both kinds: %s", tname, e.Prefix, e.Source, e.Reason)
					}
					sawBlocked = sawBlocked || byLeak
					sawTunBlocked = sawTunBlocked || byTunnel
					stopped := false
					for _, nh := range e.effectiveNextHops() {
						_, via, _, ok := fast.resolveNextHop(tname, &e, nh, e.Prefix)
						if ok {
							fail("%s %s %s is unresolved for a route in its way and its next hop %s resolves", tname, e.Prefix, e.Source, nh)
						}
						if !via.IsValid() {
							continue
						}
						in := fast.tables[tname].installed[via]
						leak := in.Kind == KindNextTable && in.NextTable != "" && in.Tunnel == ""
						tunnel := in.Kind == KindTunnel && in.Tunnel != "" && in.NextTable == ""
						if !leak && !tunnel {
							fail("%s %s %s: next hop %s stops at %s, which is neither an installed leak nor an installed tunnel route: %+v",
								tname, e.Prefix, e.Source, nh, via, in)
						}
						if !stopped && (leak != byLeak || !strings.Contains(e.Reason, "route "+via.String()+" ") && !strings.Contains(e.Reason, "route "+via.String()+",")) {
							fail("%s %s %s: the first next hop that stops is %s at %s (%+v), and the reason is %q",
								tname, e.Prefix, e.Source, nh, via, in, e.Reason)
						}
						stopped = true
					}
					if !stopped {
						fail("%s %s %s is unresolved for a route in its way (%s) and no next hop of it stops at one", tname, e.Prefix, e.Source, e.Reason)
					}
				}
				if e.Status != StatusActive || e.mirror() {
					continue
				}
				if e.Kind == KindNextTable {
					sawLeak = true
					if e.Drop || len(e.Paths) != 0 || e.ViaPrefix.IsValid() || e.If.Device != "" {
						fail("%s %s %s: an active leak with a path: %+v", tname, e.Prefix, e.Source, e)
					}
					if in := fast.tables[tname].installed[e.Prefix]; in.Kind != KindNextTable || in.NextTable != e.NextTable || in.Tunnel != "" {
						fail("%s %s %s leaks to %s, installed is %+v", tname, e.Prefix, e.Source, e.NextTable, in)
					}
					continue
				}
				if e.Kind == KindTunnel {
					sawTunnel = true
					if e.Drop || len(e.Paths) != 0 || e.ViaPrefix.IsValid() || e.If.Device != "" {
						fail("%s %s %s: an active tunnel route with a path: %+v", tname, e.Prefix, e.Source, e)
					}
					if in := fast.tables[tname].installed[e.Prefix]; in.Kind != KindTunnel || in.Tunnel != e.Tunnel || in.NextTable != "" {
						fail("%s %s %s sends into %s, installed is %+v", tname, e.Prefix, e.Source, e.Tunnel, in)
					}
					continue
				}
				switch {
				case e.Kind == KindDiscard:
					sawDiscard = true
				case e.Drop:
					sawInherited = true
					if !e.ViaPrefix.IsValid() || fast.tables[tname].installed[e.ViaPrefix].Kind != KindDiscard {
						fail("%s %s %s discards through %s, which is not an installed discard", tname, e.Prefix, e.Source, e.ViaPrefix)
					}
				default:
					for _, nh := range e.effectiveNextHops() {
						_, via, drop, ok := fast.resolveNextHop(tname, &e, nh, e.Prefix)
						if ok && drop {
							sawPartial = true
						}
						if !ok && via.IsValid() {
							// a member inside a leak or a tunnel route, left out
							if fast.tables[tname].installed[via].Kind == KindTunnel {
								sawTunPartial = true
							} else {
								sawLeakPartial = true
							}
						}
					}
				}
				if e.Drop != (len(e.Paths) == 0) {
					fail("%s %s %s: drop %v with %d paths", tname, e.Prefix, e.Source, e.Drop, len(e.Paths))
				}
			}
		}
		if sawDiscard {
			tot.discards++
		}
		if sawInherited {
			tot.inherited++
		}
		if sawPartial {
			tot.partial++
		}
		if sawLeak {
			tot.leaks++
		}
		if sawBlocked {
			tot.blocked++
		}
		if sawLeakPartial {
			tot.leakPartial++
		}
		if sawTunnel {
			tot.tunnels++
		}
		if sawTunBlocked {
			tot.tunBlocked++
		}
		if sawTunPartial {
			tot.tunPartial++
		}

		// observability: Lookup and ActiveSources against their old forms
		for i := 0; i < 4; i++ {
			tname := twTables[rng.Intn(len(twTables))]
			var ip netip.Addr
			switch rng.Intn(4) {
			case 0:
				ip = twNH6[rng.Intn(len(twNH6))]
			case 1:
				ip = netip.AddrFrom4([4]byte{10, byte(rng.Intn(3)), byte(rng.Intn(3)), byte(rng.Intn(256))})
			default:
				ip = twNH4[rng.Intn(len(twNH4))]
			}
			m, ok := fast.Lookup(tname, ip)
			wm, wok := lookupByScan(fast, tname, ip)
			if ok != wok || fmt.Sprintf("%+v", m) != fmt.Sprintf("%+v", wm) {
				fail("Lookup %s %s = %+v, %v; the scan gives %+v, %v", tname, ip, m, ok, wm, wok)
			}
		}
		for tname := range fast.tables {
			want := map[netip.Prefix]string{}
			for _, e := range fast.Candidates(tname) {
				if e.Status == StatusActive {
					want[e.Prefix] = e.Source
				}
			}
			got := fast.ActiveSources(tname)
			if len(got) != len(want) {
				fail("ActiveSources %s has %d prefixes, the candidates have %d active", tname, len(got), len(want))
			}
			for p, src := range want {
				if got[p] != src {
					fail("ActiveSources %s %s = %q, want %q", tname, p, got[p], src)
				}
				if s, ok := fast.ActiveSource(tname, p); !ok || s != src {
					fail("ActiveSource %s %s = %q, %v, want %q", tname, p, s, ok, src)
				}
			}
		}
	}
	if s := full.Stats(); s.Fast != 0 {
		t.Fatalf("the reference RIB took the fast path %d times", s.Fast)
	}
	s := fast.Stats()
	tot.fast, tot.full, tot.base, tot.scoped, tot.verified = s.Fast, s.FullResolver, s.FullBase, s.Scoped, verified
	if verified != s.Fast {
		t.Fatalf("the fast path answered %d settles, the cross-check saw %d", s.Fast, verified)
	}
	return tot
}

// TestLeafFastPathMatchesFullSettle is the property: whatever is done to a RIB,
// the fast path and the full settle report the same thing.
func TestLeafFastPathMatchesFullSettle(t *testing.T) {
	seeds, nops := 40, 250
	if testing.Short() || raceEnabled {
		seeds = 8 // the race detector makes each seed cost ten times as much
	}
	if v, _ := strconv.Atoi(os.Getenv("TP_RIB_SEEDS")); v > 0 {
		seeds = v
	}
	base := int64(1)
	if v, _ := strconv.ParseInt(os.Getenv("TP_RIB_SEED_BASE"), 10, 64); v > 0 {
		base = v
	}
	var sum twinTotals
	for seed := base; seed < base+int64(seeds); seed++ {
		tot := runTwins(t, rand.New(rand.NewSource(seed)), nops, func() bool { return false })
		sum.ops += tot.ops
		sum.rejected += tot.rejected
		sum.fast += tot.fast
		sum.full += tot.full
		sum.base += tot.base
		sum.scoped += tot.scoped
		sum.verified += tot.verified
		sum.discards += tot.discards
		sum.inherited += tot.inherited
		sum.partial += tot.partial
		sum.leaks += tot.leaks
		sum.blocked += tot.blocked
		sum.leakPartial += tot.leakPartial
		sum.tunnels += tot.tunnels
		sum.tunBlocked += tot.tunBlocked
		sum.tunPartial += tot.tunPartial
		sum.refused += tot.refused
		sum.linkSettled += tot.linkSettled
		sum.linkQuiet += tot.linkQuiet
		sum.unavailable += tot.unavailable
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
	t.Logf("%d operations (%d more rejected as circular or deep): %d incremental settles (%d of them scoped to a link or mirror change), %d full for a covering prefix, %d full for a distance change",
		sum.ops, sum.rejected, sum.fast, sum.scoped, sum.full, sum.base)
	t.Logf("discards: installed after %d operations, inherited by a next-hop route after %d, one ECMP member left out after %d; %d refused entries",
		sum.discards, sum.inherited, sum.partial, sum.refused)
	t.Logf("leaks: installed after %d operations, a route unresolved for one after %d, one ECMP member left out after %d",
		sum.leaks, sum.blocked, sum.leakPartial)
	t.Logf("tunnel routes: installed after %d operations, a route unresolved for one after %d, one ECMP member left out after %d",
		sum.tunnels, sum.tunBlocked, sum.tunPartial)
	t.Logf("links: %d changes settled, %d settled nothing; a connected prefix was unavailable after %d operations",
		sum.linkSettled, sum.linkQuiet, sum.unavailable)
	// The test is worth nothing if one side of it never ran.
	if sum.fast < uint64(sum.ops/10) || sum.full < uint64(sum.ops/20) || sum.base < uint64(sum.ops/100) || sum.scoped < uint64(sum.ops/40) {
		t.Fatalf("the generator no longer exercises all four settle paths: %+v", sum)
	}
	if sum.discards < sum.ops/4 || sum.inherited < sum.ops/20 || sum.partial < sum.ops/100 || sum.refused < sum.ops/200 {
		t.Fatalf("the generator no longer exercises discard routes: %+v", sum)
	}
	if sum.leaks < sum.ops/4 || sum.blocked < sum.ops/20 || sum.leakPartial < sum.ops/100 {
		t.Fatalf("the generator no longer exercises next-table routes: %+v", sum)
	}
	if sum.tunnels < sum.ops/4 || sum.tunBlocked < sum.ops/20 || sum.tunPartial < sum.ops/100 {
		t.Fatalf("the generator no longer exercises tunnel routes: %+v", sum)
	}
	if sum.linkSettled < sum.ops/200 || sum.linkQuiet < sum.ops/200 || sum.unavailable < sum.ops/20 {
		t.Fatalf("the generator no longer exercises link changes: %+v", sum)
	}
}

// byteSource makes a fuzz input the random stream of the generator.
type byteSource struct {
	b []byte
	i int
}

func (s *byteSource) Seed(int64) {}
func (s *byteSource) Int63() int64 {
	var v uint64
	for k := 0; k < 8; k++ {
		v <<= 8
		if s.i < len(s.b) {
			v |= uint64(s.b[s.i])
			s.i++
		}
	}
	return int64(v >> 1)
}

// FuzzLeafFastPath lets the fuzzer choose the operations.
func FuzzLeafFastPath(f *testing.F) {
	for seed := int64(1); seed <= 8; seed++ {
		b := make([]byte, 4096)
		rand.New(rand.NewSource(seed)).Read(b)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		src := &byteSource{b: data}
		runTwins(t, rand.New(src), 300, func() bool { return src.i >= len(src.b) })
	})
}

// --- the rule, case by case ----------------------------------------------------

func leafRig(t *testing.T) *RIB {
	t.Helper()
	r := twinRIB()
	r.SyncConnected([]Entry{
		{Table: "main", Prefix: pfx("192.0.2.0/24"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
		{Table: "main", Prefix: pfx("2001:db8::/64"), Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}},
	})
	return r
}

func mustSet(t *testing.T, r *RIB, table, prefix, source string, nhs ...string) {
	t.Helper()
	e := Entry{Table: table, Prefix: pfx(prefix), Source: source}
	if len(nhs) == 1 {
		e.NextHop = ip(nhs[0])
	} else {
		for _, nh := range nhs {
			e.NextHops = append(e.NextHops, ip(nh))
		}
	}
	if _, err := r.Set(e); err != nil {
		t.Fatal(err)
	}
}

// TestLeafRule: which changes may skip the full settle, and which may not.
func TestLeafRule(t *testing.T) {
	cases := []struct {
		name   string
		routes [][]string // table-less: prefix, source, next hops...
		pfx    string
		leaf   bool
	}{
		{"a prefix that covers no next hop",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}}, "10.9.0.0/16", true},
		{"the default route, every next hop on a connected subnet",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}, {"10.2.0.0/16", "bgp", "192.0.2.2"}}, "0.0.0.0/0", true},
		{"the default route, one next hop reached through a route",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}, {"10.2.0.0/16", "bgp", "10.1.0.5"}}, "0.0.0.0/0", false},
		{"the route such a next hop is reached through",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}, {"10.2.0.0/16", "bgp", "10.1.0.5"}}, "10.1.0.0/16", false},
		{"a prefix beside it",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}, {"10.2.0.0/16", "bgp", "10.1.0.5"}}, "10.3.0.0/16", true},
		{"a prefix covering a next hop nothing reaches",
			[][]string{{"10.1.0.0/16", "bgp", "8.8.8.8"}}, "8.0.0.0/8", false},
		{"a host route for a next hop inside its connected subnet",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}}, "192.0.2.1/32", false},
		{"a longer prefix inside the connected subnet, over a next hop",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}}, "192.0.2.0/25", false},
		{"a longer prefix inside the connected subnet, beside the next hop",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}}, "192.0.2.128/25", true},
		{"the connected subnet's own prefix (the connected entry answers first)",
			[][]string{{"10.1.0.0/16", "bgp", "192.0.2.1"}}, "192.0.2.0/24", true},
		{"the default route, when the connected subnet is announced back from inside it",
			[][]string{{"192.0.2.0/24", "bgp", "192.0.2.1"}}, "0.0.0.0/0", false},
		{"that announcement itself",
			[][]string{{"192.0.2.0/24", "bgp", "192.0.2.1"}}, "192.0.2.0/24", true},
		{"a route named by its own next hop only",
			[][]string{{"10.5.0.0/16", "bgp", "10.5.0.1"}}, "10.5.0.0/16", false},
		{"IPv6: the default route over connected next hops",
			[][]string{{"2001:db8:100::/48", "bgp", "2001:db8::1"}}, "::/0", true},
		{"IPv6: the default route over a recursive next hop",
			[][]string{{"2001:db8:100::/48", "bgp", "2001:db8::1"}, {"2001:db8:200::/48", "bgp", "2001:db8:100::5"}}, "::/0", false},
		{"IPv6: link-local next hops are no prefix's business",
			[][]string{{"2001:db8:100::/48", "bgp", "fe80::1"}}, "fe80::/10", true},
		{"IPv4 next hops are not inside ::/0",
			[][]string{{"10.2.0.0/16", "bgp", "10.1.0.5"}}, "::/0", true},
		{"a multipath route: one recursive next hop is enough",
			[][]string{{"10.2.0.0/16", "bgp", "192.0.2.1", "10.1.0.5"}}, "10.0.0.0/8", false},
	}
	for _, c := range cases {
		r := leafRig(t)
		for _, rt := range c.routes {
			mustSet(t, r, "main", rt[0], rt[1], rt[2:]...)
		}
		got, why := r.tables["main"].leaf(pfx(c.pfx))
		if got != c.leaf {
			t.Errorf("%s: %s leaf = %v (next hop %v), want %v", c.name, c.pfx, got, why, c.leaf)
		}
		// and the settle takes the path the rule names
		before := r.Stats()
		mustSet(t, r, "main", c.pfx, "api", "192.0.2.77")
		after := r.Stats()
		if fastRan := after.Fast == before.Fast+1; fastRan != c.leaf {
			t.Errorf("%s: a change to %s: fast %d->%d, full %d->%d (%s)", c.name, c.pfx,
				before.Fast, after.Fast, before.Full, after.Full, after.LastFullCause)
		}
	}
	// another table's next hops do not count
	r := leafRig(t)
	mustSet(t, r, "red", "10.2.0.0/16", "bgp", "10.1.0.5")
	if ok, _ := r.tables["main"].leaf(pfx("0.0.0.0/0")); !ok {
		t.Error("a next hop in table red made main's default route a non-leaf")
	}
}

// TestMutualRecursionIsNotALeafChange: two routes that resolve through each
// other, let in by a third. "Nothing resolves through the default route today"
// is true of it, and rescoring it alone when it goes would leave the pair
// holding each other up; a settle from empty installs neither. The rule has to
// see that the pair's next hops rest on nothing fixed.
func TestMutualRecursionIsNotALeafChange(t *testing.T) {
	for _, withFast := range []bool{true, false} {
		r := leafRig(t)
		r.noFast = !withFast
		mustSet(t, r, "main", "0.0.0.0/0", SourceStatic, "192.0.2.1")
		mustSet(t, r, "main", "10.1.0.0/16", "bgp", "10.2.0.1")
		mustSet(t, r, "main", "10.2.0.0/16", "bgp", "10.1.0.1")
		inst := r.tables["main"].installed
		if len(inst) != 3 {
			t.Fatalf("fast %v: want all three installed through the default route, have %v", withFast, inst)
		}
		// replace the default: the pair must follow it
		mustSet(t, r, "main", "0.0.0.0/0", SourceStatic, "192.0.2.2")
		for _, p := range []string{"10.1.0.0/16", "10.2.0.0/16"} {
			if got := r.tables["main"].installed[pfx(p)]; len(got.Paths) != 1 || got.Paths[0].NextHop != ip("192.0.2.2") {
				t.Errorf("fast %v: %s did not follow the default route to 192.0.2.2: %+v", withFast, p, got)
			}
		}
		// remove it: nothing is left to stand on
		ops := r.Delete("main", pfx("0.0.0.0/0"), SourceStatic)
		if len(r.tables["main"].installed) != 0 {
			t.Errorf("fast %v: routes still installed with the default gone: %v", withFast, r.tables["main"].installed)
		}
		if len(ops) != 3 {
			t.Errorf("fast %v: want 3 deletes, got %v", withFast, ops)
		}
		for _, e := range r.Candidates("main") {
			if e.Source == "bgp" && e.Status != StatusUnresolved {
				t.Errorf("fast %v: %s is %s, want unresolved", withFast, e.Prefix, e.Status)
			}
		}
		if s := r.Stats(); withFast && s.FullResolver < 2 {
			t.Errorf("the default-route changes were not full settles: %+v", s)
		}
	}
}

// TestAnnouncedConnectedSubnetFollowsItsResolver: a peer announces the shared
// subnet back. That candidate never wins, but show rib says what it resolved
// through, and that is the default route; when the default goes, it must say
// unresolved.
func TestAnnouncedConnectedSubnetFollowsItsResolver(t *testing.T) {
	r := leafRig(t)
	mustSet(t, r, "main", "198.51.100.0/24", SourceStatic, "192.0.2.9") // a route to hold the default's next hop
	mustSet(t, r, "main", "0.0.0.0/0", SourceStatic, "192.0.2.1")
	mustSet(t, r, "main", "192.0.2.0/24", "bgp", "192.0.2.1")
	status := func() (Status, netip.Prefix) {
		for _, e := range r.Candidates("main") {
			if e.Source == "bgp" {
				return e.Status, e.ViaPrefix
			}
		}
		t.Fatal("no bgp candidate")
		return "", netip.Prefix{}
	}
	if s, via := status(); s != StatusShadowed || via != pfx("0.0.0.0/0") {
		t.Fatalf("want shadowed, resolved through the default route; got %s via %s", s, via)
	}
	r.Delete("main", pfx("0.0.0.0/0"), SourceStatic)
	if s, _ := status(); s != StatusUnresolved {
		t.Errorf("with the default route gone the announcement is %s, want unresolved", s)
	}
}

// TestVerifyCatchesAWrongFastPath is the cross-check's own positive control:
// with the index made to lie, the fast path gives a wrong answer, and the
// check has to report it and let the full settle's answer stand.
func TestVerifyCatchesAWrongFastPath(t *testing.T) {
	r := leafRig(t)
	var reports []string
	checked := 0
	r.SetVerify(func(n int, mm string) {
		checked++
		if mm != "" {
			reports = append(reports, mm)
		}
	})
	mustSet(t, r, "main", "10.1.0.0/16", SourceStatic, "192.0.2.1")
	mustSet(t, r, "main", "10.2.0.0/16", "bgp", "10.1.0.5") // resolves through 10.1/16
	if checked == 0 || len(reports) != 0 {
		t.Fatalf("honest index: %d checked, reports %v", checked, reports)
	}
	// the lie: 10.1.0.5 is on a connected /32
	tb := r.tables["main"]
	ref := tb.nh[ip("10.1.0.5")]
	ref.conn = 32
	tb.nh[ip("10.1.0.5")] = ref
	ops := r.Delete("main", pfx("10.1.0.0/16"), SourceStatic)
	if len(reports) != 1 {
		t.Fatalf("the cross-check reported %d mismatches, want 1: %v", len(reports), reports)
	}
	if len(tb.installed) != 0 || len(ops) != 2 {
		t.Errorf("the full settle's answer did not stand: installed %v, ops %v", tb.installed, ops)
	}
	if s := r.Stats(); s.VerifyMismatch != 1 || s.VerifyOK == 0 {
		t.Errorf("stats: %+v", s)
	}
}

// --- cost ----------------------------------------------------------------------

// TestOneChangeDoesNotCostTheTable: one route change at 200k routes costs what
// it costs at 10k. Before the fast path it cost the whole RIB: 28 ms at 10k,
// 465 ms at 100k, 5.4 s at a million, all under the engine lock.
//
//	TP_RIB_BIG=1000000 go test ./internal/rib -run TestOneChangeDoesNotCostTheTable -v
func TestOneChangeDoesNotCostTheTable(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a 200k-route RIB")
	}
	big := 200_000
	if v, _ := strconv.Atoi(os.Getenv("TP_RIB_BIG")); v > 0 {
		big = v
	}
	cost := func(n int) (set, del, deflt time.Duration) {
		r := scaleRIB()
		ents := make([]Entry, n)
		for i := range ents {
			ents[i] = scaleEntry(i)
		}
		if _, err := r.SyncSource(SourceStatic, ents); err != nil {
			t.Fatal(err)
		}
		before := r.Stats()
		extra := scaleEntry(n + 7)
		hops := []netip.Addr{netip.MustParseAddr("192.168.49.5"), netip.MustParseAddr("192.168.49.4")}
		i := 0
		set = median(41, func() {
			extra.NextHop = hops[i%2]
			i++
			if ops, err := r.Set(extra); err != nil || len(ops) != 1 {
				t.Fatalf("Set: %v, %d ops", err, len(ops))
			}
		})
		k := 0
		del = median(41, func() {
			if ops := r.Delete("main", scaleEntry(k).Prefix, SourceStatic); len(ops) != 1 {
				t.Fatalf("Delete: %d ops", len(ops))
			}
			k++
		})
		// the default route covers every next hop in the table, and every one of
		// them is on the connected subnet
		dflt := Entry{Table: "main", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Source: SourceStatic,
			NextHop: scaleEntry(0).NextHop}
		deflt = median(41, func() {
			dflt.NextHop = hops[i%2]
			i++
			if ops, err := r.Set(dflt); err != nil || len(ops) != 1 {
				t.Fatalf("Set default: %v, %d ops", err, len(ops))
			}
		})
		after := r.Stats()
		if after.Full != before.Full {
			t.Fatalf("at %d routes: %d of the single changes settled the whole table (%s)", n,
				after.Full-before.Full, after.LastFullCause)
		}
		if got := after.Fast - before.Fast; got != 3*41 {
			t.Fatalf("at %d routes: %d fast settles, want %d", n, got, 3*41)
		}
		return set, del, deflt
	}
	sSet, sDel, sDef := cost(10_000)
	bSet, bDel, bDef := cost(big)
	t.Logf("one Set: %v at 10k, %v at %d; one Delete: %v, %v; the default route: %v, %v",
		sSet, bSet, big, sDel, bDel, sDef, bDef)
	// The counters above are the guard that cannot flake. The clock is a loose
	// second one: the old cost grew 16x per 10x of table, this allows 8x for
	// 20x (cache misses in a larger map are real) and ignores anything under
	// 200 us, where a busy machine decides the number.
	for name, p := range map[string][2]time.Duration{"Set": {sSet, bSet}, "Delete": {sDel, bDel}, "default route": {sDef, bDef}} {
		if p[1] > 200*time.Microsecond && p[1] > 8*p[0] {
			t.Errorf("one %s costs %v at %d routes and %v at 10k: it grows with the table", name, p[1], big, p[0])
		}
	}
}
