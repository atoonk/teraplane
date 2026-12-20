package rib

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A floating static route: next hops in groups by distance, and the RIB uses
// the first group with a next hop on a connected subnet. Every test runs with
// the leaf settle cross-checked against a full settle (SetVerify).

var (
	sgFloat = netip.MustParsePrefix("203.0.113.0/24")
	sgA     = config.LogicalIf{Device: "a"}
	sgB     = config.LogicalIf{Device: "b"}
)

func sgRIB(t *testing.T) *RIB {
	t.Helper()
	r := New()
	r.RegisterSource("ebgp", 20)
	r.RegisterSource("ibgp", 200)
	r.SetVerify(func(_ int, mismatch string) {
		if mismatch != "" {
			t.Errorf("leaf settle differs from a full one: %s", mismatch)
		}
	})
	return r
}

// sgConn is the connected and local entries of a's 192.0.2.1/24 (when withA)
// and b's 10.2.0.1/24.
func sgConn(withA bool) []Entry {
	m := func(p string, lif config.LogicalIf) []Entry {
		pfx := netip.MustParsePrefix(p)
		return []Entry{
			{Table: "main", Prefix: pfx.Masked(), Source: SourceConnected, If: lif},
			{Table: "main", Prefix: netip.PrefixFrom(pfx.Addr(), 32), Source: SourceLocal, If: lif},
		}
	}
	out := m("10.2.0.1/24", sgB)
	if withA {
		out = append(out, m("192.0.2.1/24", sgA)...)
	}
	return out
}

func sgEntry(primary, backup uint8) Entry {
	return Entry{Table: "main", Prefix: sgFloat, Source: SourceStatic, Static: &StaticGroups{Groups: []StaticGroup{
		{Distance: primary, NextHops: []netip.Addr{netip.MustParseAddr("192.0.2.2")}},
		{Distance: backup, NextHops: []netip.Addr{netip.MustParseAddr("10.2.0.2")}},
	}}}
}

// via is where the floating prefix is installed: its source and first path.
func sgVia(r *RIB) string {
	in, ok := r.tables["main"].installed[sgFloat]
	if !ok {
		return "none"
	}
	if in.Kind == KindDiscard {
		return in.Source + " discard"
	}
	if len(in.Paths) == 0 {
		return in.Source + " no path"
	}
	return in.Source + " " + in.Paths[0].NextHop.String() + " " + in.Paths[0].If.Device
}

func sgStatic(r *RIB) Entry {
	for _, e := range r.Candidates("main") {
		if e.Prefix == sgFloat && e.Source == SourceStatic {
			return e
		}
	}
	return Entry{}
}

func sgDist(r *RIB) uint8 { e := sgStatic(r); return e.EffectiveDistance() }

func sgWant(t *testing.T, r *RIB, when, want string) {
	t.Helper()
	if got := sgVia(r); got != want {
		t.Fatalf("%s: %s, want %s", when, got, want)
	}
	if err := checkIndex(r, true); err != nil {
		t.Fatalf("%s: %v", when, err)
	}
}

func sgSet(t *testing.T, r *RIB, e Entry) {
	t.Helper()
	if _, err := r.Set(e); err != nil {
		t.Fatal(err)
	}
}

// The primary's subnet goes and comes back: the route moves to the backup
// group and back, at the backup's distance meanwhile.
func TestStaticGroupsFailOverAndBack(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(sgConn(true))
	sgSet(t, r, sgEntry(1, 30))
	sgWant(t, r, "both groups usable", "static 192.0.2.2 a")
	if d := sgDist(r); d != 1 {
		t.Fatalf("effective distance %d, want 1", d)
	}
	r.SyncConnected(sgConn(false))
	sgWant(t, r, "primary subnet gone", "static 10.2.0.2 b")
	if d := sgDist(r); d != 30 {
		t.Fatalf("effective distance %d, want the backup's 30", d)
	}
	r.SyncConnected(sgConn(true))
	sgWant(t, r, "primary subnet back", "static 192.0.2.2 a")
}

// The backup group competes at its own distance: an eBGP route (20) wins over
// a backup at 30 but not over the primary at 1, and the backup is used again
// once the eBGP route goes.
func TestStaticGroupsCompeteAtTheirDistance(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(sgConn(true))
	sgSet(t, r, sgEntry(1, 30))
	sgSet(t, r, Entry{Table: "main", Prefix: sgFloat, Source: "ebgp", NextHop: netip.MustParseAddr("10.2.0.9")})
	sgWant(t, r, "primary usable, eBGP present", "static 192.0.2.2 a")
	r.SyncConnected(sgConn(false))
	sgWant(t, r, "primary gone, eBGP present", "ebgp 10.2.0.9 b")
	if e := sgStatic(r); e.Status != StatusShadowed || !strings.Contains(e.Reason, "20 < 30") {
		t.Fatalf("the static candidate: %s %q, want shadowed by eBGP 20 < 30", e.Status, e.Reason)
	}
	r.Delete("main", sgFloat, "ebgp")
	sgWant(t, r, "eBGP gone", "static 10.2.0.2 b")
	// A backup above iBGP's 200 loses to iBGP too.
	sgSet(t, r, sgEntry(1, 210))
	sgSet(t, r, Entry{Table: "main", Prefix: sgFloat, Source: "ibgp", NextHop: netip.MustParseAddr("10.2.0.8")})
	sgWant(t, r, "backup 210 against iBGP 200", "ibgp 10.2.0.8 b")
}

// A primary whose next hop only resolves through another route (here the
// default) is not used: the backup on its connected subnet is.
func TestStaticGroupsNotThroughAnotherRoute(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(sgConn(false))
	sgSet(t, r, Entry{Table: "main", Prefix: netip.MustParsePrefix("0.0.0.0/0"), Source: SourceStatic,
		NextHop: netip.MustParseAddr("10.2.0.99")})
	sgSet(t, r, sgEntry(1, 30))
	sgWant(t, r, "primary only via the default", "static 10.2.0.2 b")
}

// A more specific next-table route over the primary's next hop blocks it
// though its subnet is there: the backup is used, and the primary again when
// the leak goes.
func TestStaticGroupsBlockedByANextTableRoute(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(sgConn(true))
	sgSet(t, r, sgEntry(1, 30))
	leak := Entry{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.2/32"), Source: "ebgp",
		Kind: KindNextTable, NextTable: "red"}
	sgSet(t, r, leak)
	sgWant(t, r, "primary behind a next-table route", "static 10.2.0.2 b")
	r.Delete("main", leak.Prefix, "ebgp")
	sgWant(t, r, "leak gone", "static 192.0.2.2 a")
}

// With no group usable the route is unresolved and says why; a covering
// discard and a competing route take the prefix as they would without it.
func TestStaticGroupsNoneUsable(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(nil)
	sgSet(t, r, Entry{Table: "main", Prefix: netip.MustParsePrefix("203.0.0.0/16"), Source: SourceStatic, Kind: KindDiscard})
	sgSet(t, r, sgEntry(1, 30))
	sgWant(t, r, "no subnet at all", "none")
	e := sgStatic(r)
	if e.Status != StatusUnresolved || !strings.Contains(e.Reason, "next-hop groups") || e.EffectiveDistance() != 1 {
		t.Fatalf("the static candidate: %s %q distance %d", e.Status, e.Reason, e.EffectiveDistance())
	}
	if m, ok := r.Lookup("main", netip.MustParseAddr("203.0.113.9")); !ok || m.Prefix.Bits() != 16 {
		t.Fatalf("lookup: %+v %v, want the covering discard", m.Prefix, ok)
	}
	sgSet(t, r, Entry{Table: "main", Prefix: sgFloat, Source: "ibgp", NextHop: netip.MustParseAddr("198.51.100.7")})
	sgWant(t, r, "iBGP next hop unresolvable too", "none")
	r.SyncConnected(sgConn(false)) // b's subnet comes: the backup group is usable
	sgWant(t, r, "the backup's subnet appears", "static 10.2.0.2 b")
}

// The primary's gateway is reached through a more specific route whose own
// next hop lies inside the floating prefix: the selection settles, and the
// leaf settle agrees with the full one.
func TestStaticGroupsRecursiveDependency(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(sgConn(true))
	sgSet(t, r, sgEntry(1, 30))
	sgSet(t, r, Entry{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.2/32"), Source: "ebgp",
		NextHop: netip.MustParseAddr("203.0.113.5")})
	// The primary's gateway is still on a's subnet: the /32 does not take
	// that away, so the primary stays the route, and the /32 resolves through
	// it. Resolving the primary through the /32 made the two chase each other.
	sgWant(t, r, "primary's gateway behind a /32", "static 192.0.2.2 a")
	// The same with no backup subnet: nothing to fall back to, and still no
	// cycle (the full settle and the index agree, sgWant checks both).
	r.SyncConnected(sgConn(true)[2:]) // a only
	sgWant(t, r, "no backup subnet", "static 192.0.2.2 a")
	if src, ok := r.ActiveSource("main", sgFloat); !ok || src != SourceStatic {
		t.Fatalf("active source %q %v, want static", src, ok)
	}
	r.Delete("main", netip.MustParsePrefix("192.0.2.2/32"), "ebgp")
	sgWant(t, r, "the /32 gone", "static 192.0.2.2 a")
}

// A discard route over the primary's gateway blocks it: the backup is used.
func TestStaticGroupsBlockedByADiscard(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(sgConn(true))
	sgSet(t, r, sgEntry(1, 30))
	sgSet(t, r, Entry{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.2/32"), Source: "ebgp", Kind: KindDiscard})
	sgWant(t, r, "primary's gateway discarded", "static 10.2.0.2 b")
}

// The same groups set again change nothing; another backup distance is a
// change.
func TestStaticGroupsEquality(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(sgConn(true))
	sgSet(t, r, sgEntry(1, 30))
	if ops, _ := r.Set(sgEntry(1, 30)); len(ops) != 0 {
		t.Fatalf("the same groups again: %v", ops)
	}
	r.SyncConnected(sgConn(false))
	if ops, _ := r.Set(sgEntry(1, 40)); len(ops) != 0 {
		t.Fatalf("a new backup distance changes no path: %v", ops)
	}
	if d := sgDist(r); d != 40 {
		t.Fatalf("effective distance %d, want 40", d)
	}
	if _, err := r.Set(Entry{Table: "main", Prefix: sgFloat, Source: SourceStatic,
		NextHop: netip.MustParseAddr("10.2.0.2"), Static: sgEntry(1, 30).Static}); err == nil {
		t.Fatal("an entry with groups and a next hop of its own was accepted")
	}
}

// The selection of a floating route whose gateway is reached through a /32
// that resolves through the floating route depends on nothing but the
// candidates: built over and over in different orders, with a covering
// discard the /32 would fall into, and with a discard declared for the /32
// itself, it always comes out the same.
func TestStaticGroupsDeterministicWithDiscards(t *testing.T) {
	gw := netip.MustParsePrefix("192.0.2.2/32")
	for _, tc := range []struct {
		name     string
		declared bool // a discard candidate for the gateway's /32 itself
		want     string
	}{
		{"covering discard only", false, "static 192.0.2.2 a"},
		{"discard declared for the gateway", true, "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 50; i++ {
				r := sgRIB(t)
				steps := []func(){
					func() { r.SyncConnected(sgConn(true)[2:]) }, // a only: the backup is unavailable
					func() {
						sgSet(t, r, Entry{Table: "main", Prefix: netip.MustParsePrefix("203.0.0.0/16"), Source: SourceStatic, Kind: KindDiscard})
					},
					func() {
						sgSet(t, r, Entry{Table: "main", Prefix: gw, Source: "ebgp", NextHop: netip.MustParseAddr("203.0.113.5")})
					},
					func() { sgSet(t, r, sgEntry(1, 30)) },
				}
				if tc.declared {
					steps = append(steps, func() {
						sgSet(t, r, Entry{Table: "main", Prefix: gw, Source: "ibgp", Kind: KindDiscard})
					})
				}
				for j := range steps { // a different order every round
					k := (j + i) % len(steps)
					steps[k]()
				}
				// and an unrelated subnet coming and going
				r.SyncConnected(append(sgConn(true)[2:], Entry{Table: "main", Prefix: netip.MustParsePrefix("198.18.0.0/24"),
					Source: SourceConnected, If: config.LogicalIf{Device: "c"}}))
				r.SyncConnected(sgConn(true)[2:])
				if got := sgVia(r); got != tc.want {
					t.Fatalf("round %d: %s, want %s", i, got, tc.want)
				}
			}
		})
	}
}

// With one group left (BFD took the other) and that group's gateway blocked,
// the route is unresolved and the reason says no next hop can be used.
func TestStaticGroupsOneGroupUnresolvedReason(t *testing.T) {
	r := sgRIB(t)
	r.SyncConnected(sgConn(true))
	sgSet(t, r, Entry{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.2/32"), Source: "ebgp", Kind: KindDiscard})
	e := sgEntry(1, 30)
	e.Static.Groups = e.Static.Groups[:1] // BFD left the primary group only
	sgSet(t, r, e)
	got := sgStatic(r)
	if got.Status != StatusUnresolved || !strings.Contains(got.Reason, "no next hop that can be used") {
		t.Fatalf("one blocked group: %s %q", got.Status, got.Reason)
	}
}
