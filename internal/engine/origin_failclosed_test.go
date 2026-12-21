package engine

import (
	"errors"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/bgp"
)

// An origination the speaker took in part leaves it holding a route the
// engine's record of the last full origination lacks. The withdrawal before
// a relaxed export goes by what the speaker holds, so it takes that route too.
func TestExportWithdrawsWhatTheSpeakerHolds(t *testing.T) {
	x := newExportPeer(t, exportText(exportOpts{follow: true, narrow: true, cover: true}))
	x.settle(t, "before", false)
	x.g.e.mu.Lock()
	sp := x.g.e.bgpMgrs["main"]
	x.g.e.originateHook = func(_ string, rs []bgp.Route) error {
		var took []bgp.Route
		for _, r := range rs {
			if r.Prefix.String() != "198.18.8.0/24" {
				took = append(took, r)
			}
		}
		if len(took) == len(rs) {
			return sp.SetOriginated(rs)
		}
		if err := sp.SetOriginated(took); err != nil {
			return err
		}
		return errors.New("injected: one route of the set refused")
	}
	x.g.e.mu.Unlock()
	// The aggregate qualifies again (the covering address goes) beside a new
	// route the speaker refuses: it takes the aggregate, the record does not.
	if err := x.g.commit(strings.Replace(exportText(exportOpts{follow: true, narrow: true}), "table main {", "table main { route 198.18.8.0/24 { discard; }", 1)); err != nil {
		t.Fatal(err)
	}
	x.mark(t)
	x.g.e.mu.Lock()
	x.g.e.originateHook = nil
	x.g.e.mu.Unlock()
	if err := x.g.commit(exportText(exportOpts{cover: true})); err != nil {
		t.Fatal(err)
	}
	noAnnouncement(t, x.mark(t))
}
