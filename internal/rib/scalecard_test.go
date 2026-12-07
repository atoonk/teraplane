package rib

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// The RIB scale card: what one change costs at a given table size.
//
// It is a measurement, not a guard, so it only runs when asked:
//
//	TP_SCALE=10000,100000,1000000 go test ./internal/rib -run TestScaleCard -v
//
// Columns: bulk load (one SyncSource), then the cost of ONE more Set, ONE
// Delete and ONE no-op Set at that size, an Apply batch of 1000, a Lookup
// (show route lookup), Candidates (show rib), and heap per route.
func TestScaleCard(t *testing.T) {
	sizes := scaleSizes(t)
	if sizes == nil {
		t.Skip("set TP_SCALE=10000,100000,... to run")
	}
	fmt.Printf("%-9s %10s %10s %10s %10s %12s %10s %10s %9s\n",
		"routes", "bulk", "set1", "del1", "noop1", "apply1000", "lookup", "showrib", "B/route")
	for _, n := range sizes {
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)

		r := scaleRIB()
		ents := make([]Entry, n)
		for i := range ents {
			ents[i] = scaleEntry(i)
		}
		t0 := time.Now()
		if _, err := r.SyncSource(SourceStatic, ents); err != nil {
			t.Fatal(err)
		}
		bulk := time.Since(t0)
		ents = nil
		runtime.GC()
		runtime.ReadMemStats(&m1)
		perRoute := (int64(m1.HeapAlloc) - int64(m0.HeapAlloc)) / int64(n)

		extra := scaleEntry(n + 7)
		set1 := median(5, func() {
			if _, err := r.Set(extra); err != nil {
				t.Fatal(err)
			}
			extra.Metric++ // a real change each round, never the idempotent path
		})
		noop1 := median(5, func() {
			r.Set(Entry{Table: "main", Prefix: extra.Prefix, Source: SourceStatic, NextHop: extra.NextHop, Metric: extra.Metric - 1})
		})
		del1 := median(1, func() { r.Delete("main", extra.Prefix, SourceStatic) })

		batch := make([]Change, 1000)
		for i := range batch {
			batch[i] = Change{Entry: scaleEntry(n + 100 + i)}
		}
		apply := median(1, func() { r.Apply(batch) })

		lookup := median(5, func() { r.Lookup("main", netip.MustParseAddr("10.0.3.9")) })
		showrib := median(1, func() { r.Candidates("main") })

		fmt.Printf("%-9d %10s %10s %10s %10s %12s %10s %10s %9d\n",
			n, rd(bulk), rd(set1), rd(del1), rd(noop1), rd(apply), rd(lookup), rd(showrib), perRoute)
		runtime.KeepAlive(r)
	}
}

func scaleRIB() *RIB {
	r := New()
	r.RegisterSource(SourceConnected, DistanceConnected)
	r.RegisterSource(SourceStatic, DistanceStatic)
	r.SyncConnected([]Entry{{Table: "main", Prefix: netip.MustParsePrefix("192.168.49.0/24"),
		Source: SourceConnected, If: config.LogicalIf{Device: "eno2"}}})
	return r
}

func scaleEntry(i int) Entry {
	p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10 + byte(i>>24), byte(i >> 16), byte(i >> 8), byte(i)}), 32)
	return Entry{Table: "main", Prefix: p, Source: SourceStatic, NextHop: netip.MustParseAddr("192.168.49.4")}
}

func scaleSizes(t *testing.T) []int {
	v := os.Getenv("TP_SCALE")
	if v == "" {
		return nil
	}
	var out []int
	for _, f := range strings.Split(v, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n <= 0 {
			t.Fatalf("TP_SCALE: bad size %q", f)
		}
		out = append(out, n)
	}
	return out
}

func median(rounds int, fn func()) time.Duration {
	ds := make([]time.Duration, rounds)
	for i := range ds {
		t0 := time.Now()
		fn()
		ds[i] = time.Since(t0)
	}
	for i := range ds { // tiny n: insertion sort
		for j := i; j > 0 && ds[j] < ds[j-1]; j-- {
			ds[j], ds[j-1] = ds[j-1], ds[j]
		}
	}
	return ds[len(ds)/2]
}

func rd(d time.Duration) string {
	switch {
	case d >= time.Second:
		return d.Round(10 * time.Millisecond).String()
	case d >= time.Millisecond:
		return d.Round(10 * time.Microsecond).String()
	}
	return d.Round(100 * time.Nanosecond).String()
}
