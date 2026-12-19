package runner

import (
	"net/netip"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// An add whose every path is on an interface the runner does not have takes
// the route out of the FIB: the slot does not keep the route's old paths,
// whose interface may be one a commit is removing (RemoveInterface frees its
// adjacencies on the understanding that no route holds them).
func TestAddWithNoMappedPathEmptiesTheSlot(t *testing.T) {
	g := newAyRig(t)
	far := rib.Entry{Table: "main", Prefix: ayP("203.0.113.0/24"),
		NextHop: netip.MustParseAddr("10.3.0.9"), Source: rib.SourceStatic}
	g.boot(ayStay(), []rib.Entry{far})
	g.want("boot", far.Prefix, "static")

	gone := config.LogicalIf{Device: "eth9"} // not an interface of the runner
	g.r.ApplyRoutes([]rib.Op{{Add: true, Table: "main", Prefix: far.Prefix, Source: rib.SourceStatic,
		NextHop: netip.MustParseAddr("10.9.0.9"), If: gone,
		Paths:   []rib.Path{{NextHop: netip.MustParseAddr("10.9.0.9"), If: gone}}}})
	g.want("all paths unmapped", far.Prefix, "")
}
