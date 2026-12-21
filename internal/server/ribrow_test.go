package server

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// ribRows builds a RIB with interfaces a (10.0.0.0/24) and b (10.0.1.0/24),
// a down when aDown, and the static entries given; it returns the API rows
// of main for prefix.
func ribRows(t *testing.T, aDown bool, prefix string, entries ...rib.Entry) api.RibEntry {
	t.Helper()
	r := rib.New()
	a, b := config.LogicalIf{Device: "a"}, config.LogicalIf{Device: "b"}
	mirrors := []rib.Entry{
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.0.0/24"), If: a, Source: rib.SourceConnected},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.0.1/32"), If: a, Source: rib.SourceLocal},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.1.0/24"), If: b, Source: rib.SourceConnected},
		{Table: "main", Prefix: netip.MustParsePrefix("10.0.1.1/32"), If: b, Source: rib.SourceLocal},
	}
	r.SyncInterfaces(mirrors, rib.Links{a: {Table: "main", Eligible: !aDown}, b: {Table: "main", Eligible: true}})
	if _, err := r.SyncSource(rib.SourceStatic, entries); err != nil {
		t.Fatal(err)
	}
	for _, e := range r.Candidates("main") {
		if e.Prefix.String() == prefix {
			return ribEntryAPI(e, "main")
		}
	}
	t.Fatalf("no %s", prefix)
	return api.RibEntry{}
}

// An ECMP row after one member's interface went down shows the member that
// carries the route, on its own interface, and nothing resolved through a
// subnet that does not hold it. With both up it shows the first.
func TestRibRowECMPAfterAMemberIsLost(t *testing.T) {
	h1, h2 := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.1.2")
	ecmp := rib.Entry{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Source: rib.SourceStatic,
		NextHop: h1, NextHops: []netip.Addr{h1, h2}}

	up := ribRows(t, false, "192.0.2.0/24", ecmp)
	if up.Status != "active" || up.NextHop != "10.0.0.2" || up.Interface != "a" || up.ImmediateNextHop != "" || up.ResolvedVia != "" {
		t.Fatalf("both up: %+v", up)
	}
	if !slices.Equal(up.NextHops, []string{"10.0.0.2", "10.0.1.2"}) ||
		!slices.Equal(up.Paths, []api.RibPath{{NextHop: "10.0.0.2", Interface: "a"}, {NextHop: "10.0.1.2", Interface: "b"}}) {
		t.Fatalf("both up: next hops %v, paths %v", up.NextHops, up.Paths)
	}

	down := ribRows(t, true, "192.0.2.0/24", ecmp)
	if down.Status != "active" || down.NextHop != "10.0.1.2" || down.Interface != "b" || down.ImmediateNextHop != "" || down.ResolvedVia != "" {
		t.Fatalf("a down: %+v, want 10.0.1.2 on b with no recursion", down)
	}
	if !slices.Equal(down.NextHops, []string{"10.0.0.2", "10.0.1.2"}) ||
		!slices.Equal(down.Paths, []api.RibPath{{NextHop: "10.0.1.2", Interface: "b"}}) {
		t.Fatalf("a down: next hops %v, paths %v", down.NextHops, down.Paths)
	}
}

// A recursive ECMP route whose first next hop is lost resolves its row
// through the route that holds the one it uses.
func TestRibRowRecursiveECMP(t *testing.T) {
	far1, far2 := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("203.0.113.1")
	es := []rib.Entry{
		{Table: "main", Prefix: netip.MustParsePrefix("198.51.100.0/24"), Source: rib.SourceStatic, NextHop: netip.MustParseAddr("10.0.0.2")},
		{Table: "main", Prefix: netip.MustParsePrefix("203.0.113.0/24"), Source: rib.SourceStatic, NextHop: netip.MustParseAddr("10.0.1.2")},
		{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Source: rib.SourceStatic, NextHop: far1, NextHops: []netip.Addr{far1, far2}},
	}
	row := ribRows(t, true, "192.0.2.0/24", es...)
	if row.NextHop != "203.0.113.1" || row.Interface != "b" || row.ImmediateNextHop != "10.0.1.2" || row.ResolvedVia != "203.0.113.0/24" {
		t.Fatalf("a down: %+v", row)
	}
	row = ribRows(t, false, "192.0.2.0/24", es...)
	if row.NextHop != "198.51.100.1" || row.Interface != "a" || row.ImmediateNextHop != "10.0.0.2" || row.ResolvedVia != "198.51.100.0/24" || len(row.Paths) != 2 {
		t.Fatalf("both up: %+v", row)
	}
}

// A single-path row is as it was.
func TestRibRowSinglePath(t *testing.T) {
	h := netip.MustParseAddr("10.0.1.2")
	row := ribRows(t, false, "192.0.2.0/24", rib.Entry{Table: "main", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Source: rib.SourceStatic, NextHop: h})
	if row.NextHop != "10.0.1.2" || row.Interface != "b" || row.NextHops != nil || len(row.Paths) != 1 || row.ImmediateNextHop != "" {
		t.Fatalf("%+v", row)
	}
}
