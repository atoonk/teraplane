package rib

import (
	"fmt"
	"math/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// applyRig: one connected subnet and two sources, so batches can shadow,
// resolve recursively through each other, and fall back.
func applyRig() *RIB {
	r := New()
	r.RegisterSource(SourceConnected, DistanceConnected)
	r.RegisterSource("lcp", 20)
	r.RegisterSource("static", 1)
	r.SyncConnected([]Entry{{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		Source: SourceConnected, If: config.LogicalIf{Device: "eth0"}}})
	return r
}

// randomChange draws from a small prefix space so sets, replacements,
// deletes of absent entries, shadowing and recursion all happen often.
//
// Recursion is kept ACYCLIC: routes in 10.1-3/16 may resolve through an
// address in 10.0/16, and routes in 10.0/16 only resolve on-link. With
// routes that resolve through each other, settle's answer depends on map
// iteration order -- two identical sequences of Set calls can disagree --
// and equivalence with the sequential form would not be a property of Apply.
func randomChange(rng *rand.Rand) Change {
	src := "lcp"
	if rng.Intn(4) == 0 {
		src = "static"
	}
	layer := byte(rng.Intn(4))
	pfx := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, layer, byte(rng.Intn(8)), 0}), 16+rng.Intn(9)).Masked()
	if rng.Intn(3) == 0 {
		return Change{Delete: true, Entry: Entry{Table: "main", Prefix: pfx, Source: src}}
	}
	nh := netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + rng.Intn(4))})
	if layer > 0 && rng.Intn(2) == 0 { // recursive, through the layer below
		nh = netip.AddrFrom4([4]byte{10, 0, byte(rng.Intn(8)), 9})
	}
	return Change{Entry: Entry{Table: "main", Prefix: pfx, Source: src, NextHop: nh}}
}

func installedOf(r *RIB) map[netip.Prefix]installed {
	out := map[netip.Prefix]installed{}
	for p, v := range r.tables["main"].installed {
		out[p] = v
	}
	return out
}

func sameInstalledSet(a, b map[netip.Prefix]installed) error {
	if len(a) != len(b) {
		return fmt.Errorf("%d installed vs %d", len(a), len(b))
	}
	for p, x := range a {
		y, ok := b[p]
		if !ok || !sameInstalled(x, y) {
			return fmt.Errorf("%s: %+v vs %+v (present %v)", p, x, y, ok)
		}
	}
	return nil
}

// TestApplyMatchesSequential: a batch must settle to exactly what the same
// edits made one Set/Delete at a time settle to, and its delta must carry the
// FIB from the old installed set to the new one.
func TestApplyMatchesSequential(t *testing.T) {
	for seed := int64(1); seed <= 40; seed++ {
		rng := rand.New(rand.NewSource(seed))
		seq, bat := applyRig(), applyRig()
		for round := 0; round < 6; round++ {
			batch := make([]Change, 1+rng.Intn(40))
			for i := range batch {
				batch[i] = randomChange(rng)
			}
			for _, c := range batch {
				if c.Delete {
					seq.Delete(c.Entry.Table, c.Entry.Prefix, c.Entry.Source)
				} else if _, err := seq.Set(c.Entry); err != nil {
					t.Fatal(err)
				}
			}
			fib := installedOf(bat) // what the FIB holds before the batch
			ops, errs := bat.Apply(batch)
			for i, err := range errs {
				if err != nil {
					t.Fatalf("seed %d: change %d: %v", seed, i, err)
				}
			}
			if err := sameInstalledSet(installedOf(seq), installedOf(bat)); err != nil {
				t.Fatalf("seed %d round %d: Apply settled differently from Set/Delete: %v", seed, round, err)
			}
			for _, o := range ops {
				if o.Table != "main" {
					continue
				}
				if o.Add {
					fib[o.Prefix] = installed{NextHop: o.NextHop, If: o.If, Source: o.Source, Paths: o.Paths}
				} else {
					delete(fib, o.Prefix)
				}
			}
			if err := sameInstalledSet(fib, installedOf(bat)); err != nil {
				t.Fatalf("seed %d round %d: the batch's ops do not carry the FIB to the new state: %v", seed, round, err)
			}
		}
	}
}

// TestApplyReportsPerChangeErrors: one bad edit is reported against its own
// index and does not stop the rest.
func TestApplyReportsPerChangeErrors(t *testing.T) {
	r := applyRig()
	good := Entry{Table: "main", Prefix: netip.MustParsePrefix("10.0.0.0/16"), Source: "lcp", NextHop: netip.MustParseAddr("192.0.2.1")}
	bad := Entry{Table: "main", Prefix: netip.MustParsePrefix("10.1.0.0/16"), Source: "nobody", NextHop: netip.MustParseAddr("192.0.2.1")}
	_, errs := r.Apply([]Change{{Entry: bad}, {Entry: good}})
	if errs[0] == nil || errs[1] != nil {
		t.Fatalf("errs = %v, want only the first set", errs)
	}
	if _, ok := r.tables["main"].installed[good.Prefix]; !ok {
		t.Fatal("the good edit after a bad one was not applied")
	}
}

// TestApplyFullTableInBatches: a 200k transit table arriving through an
// incremental source (linux-cp importing zebra's routes) must load in the time
// the RIB takes to settle a few dozen times, not once per route. Netlink hands
// the importer bursts of up to 4096 updates.
//
// The bound is in settles, not seconds: one settle of the full table is timed
// on this machine, under this load, and the import may cost four of those per
// burst (it needs about half of one, the table being half full on average).
// A settle per route would need 100,000. The fixed 60 s this used to allow was
// crossed by a correct RIB under the race detector on a busy box.
func TestApplyFullTableInBatches(t *testing.T) {
	if testing.Short() {
		t.Skip("loads a 200k-route table")
	}
	const n, burst = 200000, 4096
	entry := func(i int) Entry {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{60 + byte(i>>16), byte(i >> 8), byte(i), 0}), 24)
		return Entry{Table: "main", Prefix: p, Source: "lcp", NextHop: netip.MustParseAddr("192.0.2.1")}
	}

	// the yardstick: the same table loaded by a declarative sync (one settle,
	// and not the code under test), then made to settle again with nothing
	// changed (which the RIB would otherwise skip)
	ref := applyRig()
	all := make([]Entry, n)
	for i := range all {
		all[i] = entry(i)
	}
	if _, err := ref.SyncSource("lcp", all); err != nil {
		t.Fatal(err)
	}
	one := time.Duration(1<<63 - 1)
	for i := 0; i < 3; i++ {
		ref.dirty = true
		t0 := time.Now()
		ref.settle(nil)
		if d := time.Since(t0); d < one {
			one = d
		}
	}
	ref, all = nil, nil
	bursts := (n + burst - 1) / burst
	budget := time.Duration(4*bursts) * one

	r := applyRig()
	start := time.Now()
	batch := make([]Change, 0, burst)
	for i := 0; i < n; i++ {
		batch = append(batch, Change{Entry: entry(i)})
		if len(batch) == burst || i == n-1 {
			if _, errs := r.Apply(batch); errs[0] != nil {
				t.Fatal(errs[0])
			}
			batch = batch[:0]
			if el := time.Since(start); el > budget {
				t.Fatalf("%d of %d routes took %v: over the budget of %d settles of the full table (%v each)",
					i+1, n, el, 4*bursts, one)
			}
		}
	}
	el := time.Since(start)
	t.Logf("imported %d routes in %d bursts in %v: %.1f settles of the full table (%v each), budget %d",
		n, bursts, el, float64(el)/float64(one), one, 4*bursts)
	if got := len(r.tables["main"].installed); got != n { // connected is a mirror, not installed
		t.Fatalf("%d routes installed, want %d", got, n)
	}
}

// TestSyncIsAllOrNothing: a sync with a bad entry anywhere in it is refused
// whole. It used to stop at the bad entry with the ones before it stored and
// unsettled: listed in show rib with no status, absent from the FIB until some
// later change happened to settle them, while the routes the sync was meant to
// withdraw stayed installed.
func TestSyncIsAllOrNothing(t *testing.T) {
	good := Entry{Table: "main", Prefix: pfx("203.0.113.0/24"), Source: "bgp", NextHop: ip("192.0.2.1")}
	bads := map[string]Entry{
		"another source":            {Table: "main", Prefix: pfx("203.0.114.0/24"), Source: "api", NextHop: ip("192.0.2.1")},
		"a discard with a next hop": {Table: "main", Prefix: pfx("203.0.114.0/24"), Source: "bgp", NextHop: ip("192.0.2.1"), Kind: KindDiscard},
	}
	for name, bad := range bads {
		for _, perTable := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/perTable=%v", name, perTable), func(t *testing.T) {
				r := leafRig(t)
				mustSet(t, r, "main", "198.51.100.0/24", "bgp", "192.0.2.9") // the sync would withdraw this
				before, inst, settles := renderCandidates(r), renderInstalled(r), r.settles
				for at := 0; at < 3; at++ {
					ents := []Entry{good, good, good}
					ents[1].Prefix, ents[2].Prefix = pfx("203.0.115.0/24"), pfx("203.0.116.0/24")
					ents[at] = bad
					var ops []Op
					var err error
					if perTable {
						ops, err = r.SyncSourceTable("bgp", "main", ents)
					} else {
						ops, err = r.SyncSource("bgp", ents)
					}
					if err == nil || len(ops) != 0 {
						t.Fatalf("bad entry at %d: ops %v, err %v", at, ops, err)
					}
					if got := renderCandidates(r); got != before {
						t.Fatalf("bad entry at %d: the candidates changed.\nbefore:\n%safter:\n%s", at, before, got)
					}
					if got := renderInstalled(r); got != inst {
						t.Fatalf("bad entry at %d: the installed set changed.\nbefore:\n%safter:\n%s", at, inst, got)
					}
					if r.settles != settles || r.dirty || r.ntouched != 0 {
						t.Fatalf("bad entry at %d: work left behind: settles %d->%d dirty %v touched %d", at, settles, r.settles, r.dirty, r.ntouched)
					}
					if err := checkIndex(r, true); err != nil {
						t.Fatal(err)
					}
				}
			})
		}
	}
	// the per-table form has one more way to be bad
	r := leafRig(t)
	before := renderCandidates(r)
	wrongTable := good
	wrongTable.Table = "red"
	if _, err := r.SyncSourceTable("bgp", "main", []Entry{good, wrongTable}); err == nil {
		t.Fatal("an entry for another table was taken")
	}
	if got := renderCandidates(r); got != before {
		t.Fatalf("an entry for another table: the candidates changed.\nbefore:\n%safter:\n%s", before, got)
	}
}
