package engine

import (
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
)

// What a real peer is told of 203.0.113.0/24 across one successful commit.
// The router's interface a is the owner of a virtual router that b follows;
// 203.0.113.0/24 is a discard route, 198.18.7.0/24 another that the export
// always permits.
const exportAgg = "203.0.113.0/24"

// exportOpts is one configuration of the export tests.
type exportOpts struct {
	follow bool // b follows a's virtual router
	cover  bool // an address on a covers the aggregate: its connected network wins the prefix
	narrow bool // the export permits 198.18.0.0/16 and longer only, not the aggregate
	bfd    bool // BFD to the peer
}

func exportText(o exportOpts) string {
	f, addr, permit, peer := "", "", "0.0.0.0/0 orlonger", "peer-as 65001;"
	if o.follow {
		f = vfFollow
	}
	if o.cover {
		addr = "address 203.0.113.1/24;"
	}
	if o.narrow {
		permit = "198.18.0.0/16 orlonger"
	}
	if o.bfd {
		peer += " bfd { interval 200; multiplier 5; }"
	}
	return `interfaces { a { driver afpacket; ` + vrOwn + ` ` + vrGroup + ` ` + addr + ` }
 b { driver afpacket; ` + f + ` } }
routing {
 table main { route 198.18.7.0/24 { discard; } route 203.0.113.0/24 { discard; } }
 bgp { local-as 64500; router-id 192.0.2.2; redistribute static; filter all { permit ` + permit + `; }
  neighbor 192.0.2.9 { ` + peer + ` export all; } }
}`
}

// exportPeer is the router booted on a configuration with a real peer,
// 192.0.2.9, on its own host stack. One watch on the peer records every
// announcement (false) and withdrawal (true) of the aggregate it receives,
// and the markers: the same callback, in the order the session delivered
// them, so a marker seen means everything sent before it is recorded.
type exportPeer struct {
	g     *acRig
	peer  *bgp.Manager
	mu    sync.Mutex
	told  []bool
	marks map[netip.Prefix]bool
	n     int // markers announced
}

func newExportPeer(t *testing.T, text string) *exportPeer {
	t.Helper()
	g := acBoot(t, text)
	vrWait(t, "follower", func() bool { return vfRIB(g, "198.51.100.0/24", rib.SourceConnected) })
	p, ip := netip.MustParsePrefix, netip.MustParseAddr
	g.e.mu.Lock()
	err := g.e.enableHostStackLocked([]netip.Prefix{p("192.0.2.2/24"), p("192.0.2.9/24")}, 1500, slog.Default(), false)
	stk := g.e.host
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.e.StartBGP(slog.Default()); err != nil {
		t.Fatal(err)
	}
	m, err := bgp.Start(&config.BGPConfig{LocalAS: 65001, RouterID: ip("192.0.2.9"),
		Filters:   map[string]*config.BGPFilter{"all": {Rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("0.0.0.0/0"), Match: "orlonger"}}}},
		Neighbors: map[netip.Addr]*config.BGPNeighbor{ip("192.0.2.2"): {PeerAS: 64500, Import: []string{"all"}}}},
		[]netip.Prefix{p("192.0.2.9/24")}, stk, slog.Default(), func([]bgp.Route) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Stop)
	x := &exportPeer{g: g, peer: m, marks: map[netip.Prefix]bool{}}
	if err := m.WatchReceived(func(pfx netip.Prefix, withdraw bool) {
		x.mu.Lock()
		defer x.mu.Unlock()
		switch {
		case pfx.String() == exportAgg:
			x.told = append(x.told, withdraw)
		case !withdraw:
			x.marks[pfx] = true
		}
	}); err != nil {
		t.Fatal(err)
	}
	return x
}

// has says whether the peer's table has the prefix s from the router now.
func (x *exportPeer) has(s string) bool {
	for _, r := range x.peer.AdjRIB("192.0.2.2", false) {
		if r.Prefix.String() == s {
			return true
		}
	}
	return false
}

// settle waits until the peer has 198.18.7.0/24 and has the aggregate or
// not, per agg, then forgets what it was told so far.
func (x *exportPeer) settle(t *testing.T, what string, agg bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !(x.has("198.18.7.0/24") && x.has(exportAgg) == agg); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: the peer has %v, want 198.18.7.0/24 and the aggregate %t", what, x.peer.AdjRIB("192.0.2.2", false), agg)
		}
	}
	x.mark(t) // what was in flight before
	x.mu.Lock()
	x.told = nil
	x.mu.Unlock()
}

// mark announces a new marker prefix through the router's speaker, waits
// until the peer's watch has delivered it, and returns what the peer was told
// of the aggregate until then. The session delivers in order, so that is
// everything the router sent before the marker; and a peer that is not
// listening cannot pass for one that was told nothing.
func (x *exportPeer) mark(t *testing.T) []bool {
	t.Helper()
	x.g.e.mu.Lock()
	sp := x.g.e.bgpMgrs["main"]
	x.g.e.mu.Unlock()
	x.n++
	pfx := netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, 99, byte(x.n)}), 32)
	if err := sp.Announce(pfx, netip.IPv4Unspecified()); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		x.mu.Lock()
		got := x.marks[pfx]
		told := slices.Clone(x.told)
		x.mu.Unlock()
		if got {
			return told
		}
		if time.Now().After(end) {
			t.Fatalf("the marker %s never reached the peer: %v", pfx, x.peer.AdjRIB("192.0.2.2", false))
		}
	}
}

// exportRig boots on text, waits until the peer has the aggregate or not
// (has), commits next, and returns what the peer was told of the aggregate
// from the commit to a marker after it.
func exportRig(t *testing.T, text string, has bool, next string) []bool {
	t.Helper()
	x := newExportPeer(t, text)
	x.settle(t, "before", has)
	if err := x.g.commit(next); err != nil {
		t.Fatal(err)
	}
	return x.mark(t)
}

// noAnnouncement fails if the peer was told of the aggregate.
func noAnnouncement(t *testing.T, told []bool) {
	t.Helper()
	for _, w := range told {
		if !w {
			t.Fatalf("the peer was told of %s, which neither configuration exports (received %v, true = withdrawal)", exportAgg, told)
		}
	}
}

// The export is relaxed to permit the aggregate in the commit that also
// takes its prefix (an address on a covers it, and the follower that
// re-read the virtual routers goes): the aggregate it originated, which the
// old export denied, is withdrawn from the speaker before the new export is
// installed, not announced under it and withdrawn after.
func TestExportRelaxedAfterObsoleteWithdrawn(t *testing.T) {
	told := exportRig(t, exportText(exportOpts{follow: true, narrow: true}), false, exportText(exportOpts{cover: true}))
	noAnnouncement(t, told)
}

// BFD to the peer configured in the commit that narrows the export and hands
// the aggregate its prefix back (the covering address goes): the BFD sync is
// not an origination under the old export, before the new one is installed.
func TestExportBFDChangeOriginatesUnderTheNewExport(t *testing.T) {
	told := exportRig(t, exportText(exportOpts{follow: true, cover: true}), false, exportText(exportOpts{narrow: true, bfd: true}))
	noAnnouncement(t, told)
}

// Controls. Narrowing the export while the aggregate loses nothing announces
// nothing; taking its prefix withdraws it once.
func TestExportNarrowedAnnouncesNothing(t *testing.T) {
	told := exportRig(t, exportText(exportOpts{follow: true, cover: true}), false, exportText(exportOpts{narrow: true}))
	noAnnouncement(t, told)
}

func TestExportObsoleteWithdrawnOnce(t *testing.T) {
	told := exportRig(t, exportText(exportOpts{follow: true}), true, exportText(exportOpts{cover: true}))
	noAnnouncement(t, told)
	if len(told) != 1 {
		t.Fatalf("the peer received %v for %s, want one withdrawal", told, exportAgg)
	}
}
