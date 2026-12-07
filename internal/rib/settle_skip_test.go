package rib

import (
	"math/rand"
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A settle costs the whole RIB. The engine re-syncs the connected set and the
// static routes on every commit, nearly always to what they already hold, and
// each of those calls used to pay it: a commit that touched no route cost two
// full settles under the engine lock.

// TestUnchangedRIBDoesNotSettle: every way of saying "the same again" is free,
// and every real change still settles.
func TestUnchangedRIBDoesNotSettle(t *testing.T) {
	r := applyRig()
	conn := []Entry{{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}}
	ents := make([]Entry, 1000)
	for i := range ents {
		ents[i] = Entry{Table: "main", Source: "static", NextHop: netip.MustParseAddr("192.0.2.1"),
			Prefix: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)}
	}
	if _, err := r.SyncSource("static", ents); err != nil {
		t.Fatal(err)
	}

	same := map[string]func() []Op{
		"Set of an identical entry":       func() []Op { o, _ := r.Set(ents[7]); return o },
		"SyncSource of the same set":      func() []Op { o, _ := r.SyncSource("static", ents); return o },
		"SyncSourceTable of the same set": func() []Op { o, _ := r.SyncSourceTable("static", "main", ents); return o },
		"SyncConnected of the same set":   func() []Op { return r.SyncConnected(conn) },
		"Delete of an absent candidate":   func() []Op { return r.Delete("main", netip.MustParsePrefix("172.16.0.0/12"), "static") },
		"FlushSource of an empty source":  func() []Op { return r.FlushSource("lcp") },
		"RegisterSource, same distance":   func() []Op { return r.RegisterSource("lcp", 20) },
		"an empty Apply":                  func() []Op { o, _ := r.Apply(nil); return o },
	}
	for name, fn := range same {
		before := r.settles
		if ops := fn(); len(ops) != 0 {
			t.Errorf("%s: produced %d ops", name, len(ops))
		}
		if r.settles != before {
			t.Errorf("%s: settled the whole RIB for nothing", name)
		}
	}

	// the changes: each one settles exactly once and reaches the FIB
	changed := ents[7]
	changed.NextHop = netip.MustParseAddr("192.0.2.2")
	real := []struct {
		name string
		fn   func() []Op
		adds bool
	}{
		{"Set with a new next hop", func() []Op { o, _ := r.Set(changed); return o }, true},
		{"Delete of a present candidate", func() []Op { return r.Delete("main", ents[8].Prefix, "static") }, false},
		{"SyncSource minus one route", func() []Op { o, _ := r.SyncSource("static", append([]Entry{changed}, ents[10:]...)); return o }, false},
	}
	for _, c := range real {
		before := r.settles
		ops := c.fn()
		if r.settles != before+1 {
			t.Errorf("%s: %d settles, want 1", c.name, r.settles-before)
		}
		if len(ops) == 0 || ops[0].Add != c.adds {
			t.Errorf("%s: ops %v", c.name, ops)
		}
	}

	// A distance change is a change with no candidate edited: the lcp twin of a
	// static route must take over when lcp becomes the better source.
	twin := ents[20]
	twin.Source, twin.NextHop = "lcp", netip.MustParseAddr("192.0.2.3")
	if _, err := r.Set(twin); err != nil {
		t.Fatal(err)
	}
	if got := r.tables["main"].installed[twin.Prefix].Source; got != "static" {
		t.Fatalf("before the distance change the route is %q, want static", got)
	}
	before := r.settles
	ops := r.RegisterSource("lcp", 0)
	if r.settles != before+1 || len(ops) != 1 || ops[0].Source != "lcp" {
		t.Fatalf("RegisterSource with a new distance: %d settles, ops %v", r.settles-before, ops)
	}
}

// TestSkippedSettleChangesNothing: the same random edits on a RIB that skips
// and on one made to settle every time leave the same installed set, and emit
// deltas that carry the same FIB, after every call.
func TestSkippedSettleChangesNothing(t *testing.T) {
	for seed := int64(1); seed <= 40; seed++ {
		rng := rand.New(rand.NewSource(seed))
		skip, always := applyRig(), applyRig()
		fibSkip, fibAlways := installedOf(skip), installedOf(always)
		apply := func(fib map[netip.Prefix]installed, ops []Op) {
			for _, o := range ops {
				if o.Add {
					fib[o.Prefix] = installed{NextHop: o.NextHop, If: o.If, Source: o.Source, Paths: o.Paths}
				} else {
					delete(fib, o.Prefix)
				}
			}
		}
		for step := 0; step < 300; step++ {
			c := randomChange(rng)
			var a, b []Op
			always.dirty = true // the old behaviour: settle whatever happened
			switch {
			case rng.Intn(10) == 0: // repeat the previous state wholesale
				cur := skip.Candidates("main")
				var lcp []Entry
				for _, e := range cur {
					if e.Source == "lcp" {
						lcp = append(lcp, Entry{Table: "main", Prefix: e.Prefix, Source: "lcp", NextHop: e.NextHop})
					}
				}
				a, _ = skip.SyncSource("lcp", lcp)
				b, _ = always.SyncSource("lcp", lcp)
			case c.Delete:
				a = skip.Delete(c.Entry.Table, c.Entry.Prefix, c.Entry.Source)
				b = always.Delete(c.Entry.Table, c.Entry.Prefix, c.Entry.Source)
			default:
				a, _ = skip.Set(c.Entry)
				b, _ = always.Set(c.Entry)
			}
			apply(fibSkip, a)
			apply(fibAlways, b)
			if err := sameInstalledSet(installedOf(skip), installedOf(always)); err != nil {
				t.Fatalf("seed %d step %d: installed sets differ: %v", seed, step, err)
			}
			if err := sameInstalledSet(fibSkip, installedOf(skip)); err != nil {
				t.Fatalf("seed %d step %d: the skipping RIB's ops do not carry its FIB: %v", seed, step, err)
			}
			if err := sameInstalledSet(fibAlways, fibSkip); err != nil {
				t.Fatalf("seed %d step %d: the two FIBs differ: %v", seed, step, err)
			}
		}
		if skip.settles >= always.settles {
			t.Fatalf("seed %d: the skipping RIB settled %d times, the other %d: nothing was skipped", seed, skip.settles, always.settles)
		}
	}
}
