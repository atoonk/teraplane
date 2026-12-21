package rib

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// NextHopsIn is the distinct next hops inside a prefix, whatever the sources
// and however many routes name each one, in order and at most max; a
// link-local one scoped to an interface is ScopedNextHops', and only that
// interface's.
func TestNextHopsIn(t *testing.T) {
	r := New()
	r.RegisterSource("bgp", 20)
	set := func(e Entry) {
		t.Helper()
		if _, err := r.Set(e); err != nil {
			t.Fatal(err)
		}
	}
	a, b := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"}
	for i := range 100 {
		set(Entry{Table: "main", Prefix: netip.MustParsePrefix(fmt.Sprintf("100.0.%d.0/24", i)), NextHop: netip.MustParseAddr("10.0.0.3"), Source: "bgp", Distance: 20})
	}
	set(Entry{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.0/24"), NextHops: []netip.Addr{netip.MustParseAddr("10.0.0.4"), netip.MustParseAddr("10.0.0.2")}, Source: SourceStatic, Distance: 1})
	set(Entry{Table: "main", Prefix: netip.MustParsePrefix("198.18.0.0/24"), NextHop: netip.MustParseAddr("10.0.1.2"), Source: SourceStatic, Distance: 1})
	set(Entry{Table: "other", Prefix: netip.MustParsePrefix("198.18.1.0/24"), NextHop: netip.MustParseAddr("10.0.0.9"), Source: SourceStatic, Distance: 1})
	set(Entry{Table: "main", Prefix: netip.MustParsePrefix("2001:db8:55::/48"), NextHop: netip.MustParseAddr("fe80::9"), NextHopIf: a, Source: SourceStatic, Distance: 1})
	set(Entry{Table: "main", Prefix: netip.MustParsePrefix("2001:db8:56::/48"), NextHop: netip.MustParseAddr("fe80::7"), NextHopIf: b, Source: SourceStatic, Distance: 1})

	got := r.NextHopsIn("main", netip.MustParsePrefix("10.0.0.1/24"), 10)
	if want := []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.3"), netip.MustParseAddr("10.0.0.4")}; !slices.Equal(got, want) {
		t.Errorf("in 10.0.0.0/24: %v, want %v", got, want)
	}
	if got := r.NextHopsIn("main", netip.MustParsePrefix("10.0.0.0/24"), 2); len(got) != 2 {
		t.Errorf("at most 2: %v", got)
	}
	if got := r.NextHopsIn("nowhere", netip.MustParsePrefix("10.0.0.0/24"), 2); got != nil {
		t.Errorf("a table with nothing: %v", got)
	}
	if got := r.ScopedNextHops("main", a, 10); !slices.Equal(got, []netip.Addr{netip.MustParseAddr("fe80::9")}) {
		t.Errorf("scoped to a: %v", got)
	}
}
