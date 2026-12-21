package rib

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

func TestConnectedBoundary(t *testing.T) {
	for _, tc := range []struct{ a, b, gw, via, dest, def string }{
		{"192.0.2.0/24", "10.2.0.0/24", "192.0.2.2", "10.2.0.2", "203.0.113.0/24", "0.0.0.0/0"},
		{"2001:db8::/64", "2001:db8:1::/64", "2001:db8::2", "2001:db8:1::2", "2001:db8:2::/48", "::/0"},
	} {
		t.Run(tc.a, func(t *testing.T) {
			r := sgRIB(t)
			p, ip := netip.MustParsePrefix, netip.MustParseAddr
			m := []Entry{{Table: "main", Source: SourceConnected, Prefix: p(tc.a), If: sgA}, {Table: "main", Source: SourceConnected, Prefix: p(tc.b), If: sgB}}
			links := Links{sgA: {Table: "main", Eligible: true}, sgB: {Table: "main", Eligible: true}}
			r.SyncInterfaces(m, links)
			set := func(dst netip.Prefix, nh, src string) {
				t.Helper()
				if _, err := r.Set(Entry{Table: "main", Source: src, Prefix: dst, NextHop: ip(nh)}); err != nil {
					t.Fatal(err)
				}
			}
			want := func(dst netip.Prefix, lif config.LogicalIf) {
				t.Helper()
				got, ok := r.tables["main"].installed[dst]
				if ok != (lif.Device != "") || got.If != lif {
					t.Fatalf("%s installed=%v via %v, want %v", dst, ok, got.If, lif)
				}
			}
			dst, sub := p(tc.dest), p(tc.a)
			set(p(tc.def), tc.via, SourceStatic)
			set(dst, tc.gw, "ebgp")
			want(dst, sgA)
			links[sgA] = Link{Table: "main", Eligible: false}
			r.SyncInterfaces(m, links)
			want(dst, config.LogicalIf{})
			set(sub, tc.via, SourceStatic) // a destination winner, never a resolver
			want(sub, sgB)
			want(dst, config.LogicalIf{})
			host := netip.PrefixFrom(ip(tc.gw), ip(tc.gw).BitLen())
			set(host, tc.via, SourceStatic)
			want(dst, sgB)
			r.Delete("main", host, SourceStatic)
			want(dst, config.LogicalIf{})
			r.SyncInterfaces(m[1:], links) // nothing changed in the projected mirrors
			want(dst, sgB)
			r.SyncInterfaces(m, links)
			want(dst, config.LogicalIf{})
			r.Delete("main", sub, SourceStatic)
			set(sub, tc.gw, SourceStatic) // self exclusion must not skip a boundary
			want(sub, config.LogicalIf{})
			r.Delete("main", sub, SourceStatic)
			r.SyncInterfaces(m[1:], links)
			want(dst, sgB) // ordinary recursion through the default again
			links[sgA] = Link{Table: "main", Eligible: true}
			r.SyncInterfaces(m, links)
			want(dst, sgA)
		})
	}
}

func TestConnectedOwnerOrder(t *testing.T) {
	r := sgRIB(t)
	a, b, c := config.LogicalIf{Device: "a", VLAN: 2}, config.LogicalIf{Device: "a", VLAN: 10}, sgB
	links := Links{a: {Table: "main", Eligible: true}, b: {Table: "main", Eligible: true}, c: {Table: "main", Eligible: true}}
	var m []Entry
	for _, lif := range []config.LogicalIf{c, b, a, b} {
		m = append(m, Entry{Table: "main", Prefix: sgFloat, If: lif, Source: SourceConnected})
	}
	for _, lif := range []config.LogicalIf{a, b, c, {}} {
		slices.Reverse(m)
		ops, slots := r.SyncInterfaces(m, links)
		if len(ops) != 0 || len(slots) != 1 || slots[0].Owner != lif || slots[0].Active != (lif.Device != "") {
			t.Fatalf("expected %v, got %+v ops %v", lif, slots, ops)
		}
		if e, ok := r.Candidate("main", sgFloat, SourceConnected); ok != (lif.Device != "") || e.If != lif {
			t.Fatalf("mirror %+v %v", e, ok)
		}
		links[lif] = Link{Table: "main", Eligible: false}
	}
}

func TestConnectedBoundaryPaths(t *testing.T) {
	r := sgRIB(t)
	links := Links{sgA: {Table: "main", Eligible: false}, sgB: {Table: "main", Eligible: true}}
	m := sgConn(true)
	// B has a wider connected prefix too. The unavailable /24 still
	// stops a floating group from using it for A's gateway.
	m = append(m, Entry{Table: "main", If: sgB, Source: SourceConnected, Prefix: netip.MustParsePrefix("192.0.0.0/16")})
	r.SyncInterfaces(m, links)
	if _, err := r.Set(sgEntry(1, 30)); err != nil {
		t.Fatal(err)
	}
	if sgDist(r) != 30 || sgVia(r) != "static 10.2.0.2 b" {
		t.Fatal(sgVia(r))
	}
	if src, _ := r.ActiveSource("main", netip.MustParsePrefix("192.0.2.1/32")); src != SourceLocal {
		t.Fatal(src)
	}
	e := Entry{Table: "main", Prefix: sgFloat, Source: SourceStatic, NextHops: []netip.Addr{netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("10.2.0.2")}, Weights: []uint16{2, 3}, Labels: [][]uint32{{111}, {222}}}
	if _, err := r.Set(e); err != nil {
		t.Fatal(err)
	}
	if pp := sgStatic(r).Paths; len(pp) != 1 || pp[0].If != sgB || !slices.Equal(pp[0].Labels, []uint32{222}) {
		t.Fatal(pp)
	}
	links[sgA] = Link{Table: "main", Eligible: true}
	r.SyncInterfaces(m, links)
	if pp := sgStatic(r).Paths; len(pp) != 2 || pp[0].Weight != 2 || pp[1].Weight != 3 {
		t.Fatal(pp)
	}
}

func TestScopedLinkWithoutAddress(t *testing.T) {
	r := sgRIB(t)
	e := Entry{Table: "main", Source: "ebgp", Prefix: netip.MustParsePrefix("2001:db8::/48"), NextHop: netip.MustParseAddr("fe80::1"), NextHopIf: sgA}
	if _, err := r.Set(e); err != nil {
		t.Fatal(err)
	}
	links := Links{}
	for _, l := range []Link{{Table: "main", Eligible: false}, {Table: "main", Eligible: true}, {Table: "other", Eligible: true}, {Table: "main", Eligible: true}, {}} {
		if l.Table == "" {
			delete(links, sgA)
		} else {
			links[sgA] = l
		}
		r.SyncInterfaces(nil, links)
		if _, ok := r.ActiveSource("main", e.Prefix); ok != (l.Table == "main" && l.Eligible) {
			t.Fatalf("%+v: active=%v", l, ok)
		}
	}
}

func TestConnectedFeedDelta(t *testing.T) {
	r := sgRIB(t)
	m := sgConn(true)
	links := Links{sgA: {Table: "main", Eligible: true}, sgB: {Table: "main", Eligible: true}}
	r.SyncInterfaces(m, links)
	const n = 64
	var edits []Change
	for i := 0; i < n; i++ {
		edits = append(edits, Change{Entry: Entry{Table: "main", Source: "ebgp", Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 32), NextHop: netip.MustParseAddr("192.0.2.2")}})
	}
	if ops, _ := r.Apply(edits); len(ops) != n {
		t.Fatal(len(ops))
	}
	links[sgB] = Link{Table: "main", Eligible: false}
	if ops, _ := r.SyncInterfaces(m, links); len(ops) != 0 {
		t.Fatal(ops)
	}
	for _, up := range []bool{false, true} {
		links[sgA] = Link{Table: "main", Eligible: up}
		ops, _ := r.SyncInterfaces(m, links)
		if len(ops) != n {
			t.Fatal(len(ops))
		}
		for _, op := range ops {
			if op.Add != up {
				t.Fatal(op)
			}
		}
		if again, _ := r.SyncInterfaces(m, links); len(again) != 0 {
			t.Fatal(again)
		}
	}
	if r.Stats().Fast == 0 {
		t.Fatal("never crossed the leaf verifier")
	}
}

// A link that owns no connected prefix and that no next hop is scoped to (a
// bridge or bond member, an unnumbered port) reaches no route: its changes
// are recorded and settle nothing. A full settle costs the whole table.
func TestUnrelatedLinkSettlesNothing(t *testing.T) {
	r := sgRIB(t)
	m := sgConn(true)
	member, bare := config.LogicalIf{Device: "member"}, config.LogicalIf{Device: "bare", VLAN: 7}
	links := Links{sgA: {Table: "main", Eligible: true}, sgB: {Table: "main", Eligible: true}, member: {Table: "main", Eligible: true}, bare: {Table: "main", Eligible: true}}
	r.SyncInterfaces(m, links)
	for _, e := range []Entry{
		{Table: "main", Source: "ebgp", Prefix: netip.MustParsePrefix("198.51.100.0/24"), NextHop: netip.MustParseAddr("192.0.2.2")},
		{Table: "main", Source: SourceStatic, Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("10.2.0.2")},
		{Table: "main", Source: "ebgp", Prefix: netip.MustParsePrefix("2001:db8::/48"), NextHop: netip.MustParseAddr("fe80::1"), NextHopIf: sgB},
	} {
		if _, err := r.Set(e); err != nil {
			t.Fatal(err)
		}
	}
	sync := func() (settled bool, ops []Op, slots []ConnectedSlot) {
		before, n := r.Stats(), r.settles
		ops, slots = r.SyncInterfaces(m, links)
		after := r.Stats()
		return after.Full != before.Full || after.Fast != before.Fast || r.settles != n, ops, slots
	}
	for _, lif := range []config.LogicalIf{member, bare} {
		for _, step := range []struct {
			what string
			link Link // the zero Link: absent
		}{{"goes down", Link{Table: "main", Eligible: false}}, {"moves to another table", Link{Table: "other", Eligible: false}},
			{"leaves", Link{}}, {"returns", Link{Table: "main", Eligible: true}}} {
			if step.link == (Link{}) {
				delete(links, lif)
			} else {
				links[lif] = step.link
			}
			settled, ops, slots := sync()
			if settled || len(ops) != 0 {
				t.Fatalf("%v %s: settled %v, ops %v; the link reaches no route", lif, step.what, settled, ops)
			}
			if len(slots) != 2 || !slots[0].Active || !slots[1].Active {
				t.Fatalf("%v %s: slots %+v", lif, step.what, slots)
			}
			if got, ok := r.links[lif]; ok != (step.link != Link{}) || got != step.link {
				t.Fatalf("%v %s: the RIB holds %+v (present %v), not the new snapshot", lif, step.what, got, ok)
			}
		}
	}
	// The control: the same change of a link that owns a prefix does settle.
	links[sgA] = Link{Table: "main", Eligible: false}
	if settled, ops, _ := sync(); !settled || len(ops) != 1 || ops[0].Add {
		t.Fatalf("the owner of 192.0.2.0/24 went down: settled %v, ops %v", settled, ops)
	}
	// ... and one more unrelated change, with a prefix unavailable.
	links[member] = Link{Table: "main", Eligible: false}
	if settled, ops, _ := sync(); settled || len(ops) != 0 {
		t.Fatalf("an unrelated link beside an unavailable prefix: settled %v, ops %v", settled, ops)
	}
}

// A link named only as the scope of a link-local next hop owns no connected
// prefix, and its changes still reach the route. Which links are scopes
// follows the candidates, table by table.
func TestScopedLinkSettles(t *testing.T) {
	r := sgRIB(t)
	x, y := config.LogicalIf{Device: "x"}, config.LogicalIf{Device: "y"}
	links := Links{x: {Table: "main", Eligible: true}, y: {Table: "main", Eligible: true}}
	r.SyncInterfaces(nil, links)
	e := Entry{Table: "main", Source: "ebgp", Prefix: netip.MustParsePrefix("2001:db8::/48"), NextHop: netip.MustParseAddr("fe80::1"), NextHopIf: x}
	set := func(e Entry) {
		t.Helper()
		if _, err := r.Set(e); err != nil {
			t.Fatal(err)
		}
	}
	// flip changes one link's eligibility and reports the settles and the
	// route changes it cost: "+" an install, "-" a withdrawal. None of them
	// is a full one: a scope reaches the routes that name it.
	flip := func(lif config.LogicalIf) string {
		t.Helper()
		l := links[lif]
		l.Eligible = !l.Eligible
		links[lif] = l
		before, full := r.settles, r.Stats().Full
		ops, _ := r.SyncInterfaces(nil, links)
		if r.Stats().Full != full {
			t.Fatalf("%v flipped: a full settle", lif)
		}
		out := fmt.Sprint(r.settles - before)
		for _, op := range ops {
			out += map[bool]string{true: "+", false: "-"}[op.Add]
		}
		return out
	}
	want := func(got, want, what string) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: %q, want %q (settles, then route changes)", what, got, want)
		}
	}
	set(e)
	want(flip(x), "1-", "the scope goes down")
	want(flip(x), "1+", "the scope returns")
	want(flip(y), "0", "a link that scopes nothing goes down")
	want(flip(y), "0", "... and returns")

	e.NextHopIf = y // the scope moves
	set(e)
	want(flip(x), "0", "the former scope goes down")
	want(flip(x), "0", "... and returns")
	want(flip(y), "1-", "the new scope goes down")
	want(flip(y), "1+", "... and returns")

	r.Delete("main", e.Prefix, "ebgp") // nothing is scoped any more
	want(flip(y), "0", "the scope of a withdrawn route goes down")
	want(flip(y), "0", "... and returns")

	// The same scope named in a table the link is not in: the link is
	// unusable there whatever its eligibility, until it moves there.
	e.Table = "red"
	set(e)
	want(flip(y), "0", "a link scoped in another table goes down")
	want(flip(y), "0", "... and returns")
	links[y] = Link{Table: "red", Eligible: true}
	before := r.Stats()
	ops, _ := r.SyncInterfaces(nil, links)
	if after := r.Stats(); after.Scoped != before.Scoped+1 || after.Full != before.Full ||
		len(ops) != 1 || !ops[0].Add || ops[0].Table != "red" {
		t.Fatalf("the scope moved into the route's table: %d scoped and %d full settles, ops %v",
			after.Scoped-before.Scoped, after.Full-before.Full, ops)
	}
}

// A connected prefix with no usable owner is a boundary for the next hops
// inside it, as a connected candidate is, and it has no candidate: when its
// last mirror leaves, or its first arrives on a link that is down, no
// candidate changes. The next-hop index has to follow all the same, or the
// leaf path trusts a boundary that is gone and leaves a route unresolved.
func TestUnavailablePrefixInNextHopIndex(t *testing.T) {
	r := New()
	r.RegisterSource("ebgp", 20)
	gw, dst, cover := netip.MustParseAddr("192.0.2.2"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("192.0.0.0/16")
	links := Links{sgA: {Table: "main", Eligible: false}, sgB: {Table: "main", Eligible: true}}
	conn := func(want int16, what string) {
		t.Helper()
		if got := r.tables["main"].nh[gw].conn; got != want {
			t.Fatalf("%s: the index has next hop %s bounded at /%d, want /%d", what, gw, got, want)
		}
	}
	installed := func(want bool, what string) {
		t.Helper()
		if _, ok := r.tables["main"].installed[dst]; ok != want {
			t.Fatalf("%s: %s installed %v, want %v", what, dst, ok, want)
		}
	}
	r.SyncInterfaces(sgConn(true), links) // a's 192.0.2.0/24 is unavailable
	if _, err := r.Set(Entry{Table: "main", Source: "ebgp", Prefix: dst, NextHop: gw}); err != nil {
		t.Fatal(err)
	}
	conn(24, "unavailable")
	installed(false, "unavailable")

	r.SyncInterfaces(sgConn(false), links) // a's addresses are removed: absent
	conn(-1, "absent")
	installed(false, "absent, and nothing covers the next hop")
	// A route that now covers the next hop is not a leaf: the route through
	// that next hop resolves through it.
	if _, err := r.Set(Entry{Table: "main", Source: SourceStatic, Prefix: cover, NextHop: netip.MustParseAddr("10.2.0.2")}); err != nil {
		t.Fatal(err)
	}
	installed(true, "absent, under a covering route")
	if got := r.tables["main"].installed[dst].If; got != sgB {
		t.Fatalf("%s resolves through %v, want the covering route's interface %v", dst, got, sgB)
	}

	r.SyncInterfaces(sgConn(true), links) // the addresses return, the link is still down
	conn(24, "unavailable again")
	installed(false, "unavailable again")
}
