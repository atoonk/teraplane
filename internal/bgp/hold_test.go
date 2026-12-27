package bgp

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/hoststack"
)

// holdSpeaker is a speaker with two neighbors, kept and other, neither of
// which answers: what it holds, not what its sessions do, is what these
// check.
func holdSpeaker(t *testing.T, opts ...StartOption) (*Manager, *config.BGPConfig) {
	t.Helper()
	stk, err := hoststack.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stk.Close() })
	cfg := &config.BGPConfig{
		LocalAS: 65001, RouterID: netip.MustParseAddr("10.0.0.1"),
		Filters: map[string]*config.BGPFilter{"all": {Rules: permitAllRules}},
		Neighbors: map[netip.Addr]*config.BGPNeighbor{
			holdKept:  {PeerAS: 65002, Import: []string{"all"}},
			holdOther: {PeerAS: 65003},
		},
	}
	m, err := Start(cfg, []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, stk, slog.Default(), func([]Route) {}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Stop)
	return m, cfg
}

var (
	holdKept  = netip.MustParseAddr("10.0.0.2")
	holdOther = netip.MustParseAddr("10.0.0.3")
)

const holdWhy = "link down on eth1"

func holdListed(m *Manager, ip netip.Addr) NeighborState {
	for _, n := range m.Neighbors() {
		if n.Address == ip.String() {
			return n
		}
	}
	return NeighborState{}
}

// A held neighbor is absent from the speaker, which is in sync with its
// configuration all the same, and is still listed, IDLE, with why. No
// reconcile brings it back; its release does.
func TestHeldNeighborIsAbsentAndInSync(t *testing.T) {
	m, cfg := holdSpeaker(t)
	if err := m.SetHeld(map[netip.Addr]string{holdKept: holdWhy}); err != nil {
		t.Fatal(err)
	}
	check := func(when string, cfg *config.BGPConfig) {
		t.Helper()
		if got := m.configuredPeers(); got[holdKept] || !got[holdOther] {
			t.Fatalf("%s: the speaker holds %v", when, got)
		}
		if !m.PeersInSync(cfg) {
			t.Fatalf("%s: not in sync with a neighbor held", when)
		}
		n := holdListed(m, holdKept)
		if n.SessionState != "IDLE" || n.Held != holdWhy || n.HeldSince.IsZero() || n.PeerAS != 65002 ||
			len(n.Import) != 1 || n.ShutdownReason != "" {
			t.Fatalf("%s: listed as %+v", when, n)
		}
		for _, s := range m.Sessions() {
			if s.Address == holdKept.String() && (s.State != "IDLE" || s.Held != holdWhy) {
				t.Fatalf("%s: session listed as %+v", when, s)
			}
		}
	}
	check("held", cfg)
	since := holdListed(m, holdKept).HeldSince
	if err := m.SetHeld(map[netip.Addr]string{holdKept: holdWhy}); err != nil { // again: nothing to do
		t.Fatal(err)
	}
	if err := m.Reconcile(cfg, cfg); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	check("after a reconcile", cfg)
	// A commit that adds a neighbor and changes the other.
	next := *cfg
	next.Neighbors = map[netip.Addr]*config.BGPNeighbor{
		holdKept:                        cfg.Neighbors[holdKept],
		holdOther:                       {PeerAS: 65009},
		netip.MustParseAddr("10.0.0.4"): {PeerAS: 65004},
	}
	if err := m.Reconcile(cfg, &next); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	check("after a reconcile that changed its neighbors", &next)
	if got := holdListed(m, holdKept).HeldSince; !got.Equal(since) {
		t.Fatalf("held since %v, was %v", got, since)
	}
	if err := m.ResetPeer(holdKept, "BFD down"); err != nil {
		t.Fatalf("reset of a held neighbor: %v", err)
	}
	if _, err := m.ClearPeer(holdKept, true); err == nil {
		t.Fatal("a soft clear of a held neighbor reported nothing")
	}
	if _, err := m.ClearPeer(holdKept, false); err != nil || !strings.Contains(m.HeldNote(holdKept), holdWhy) {
		t.Fatalf("clear of a held neighbor: %v, note %q", err, m.HeldNote(holdKept))
	}
	check("after a clear", &next)
	if err := m.SetHeld(nil); err != nil {
		t.Fatal(err)
	}
	if got := m.configuredPeers(); !got[holdKept] || !m.PeersInSync(&next) {
		t.Fatalf("released: the speaker holds %v", got)
	}
	if n := holdListed(m, holdKept); n.Held != "" || m.HeldNote(holdKept) != "" {
		t.Fatalf("released: listed as %+v", n)
	}
}

// A speaker started with a neighbor held never adds it.
func TestStartWithNeighborHeld(t *testing.T) {
	m, cfg := holdSpeaker(t, WithHeld(map[netip.Addr]string{holdKept: holdWhy}))
	if got := m.configuredPeers(); got[holdKept] || !got[holdOther] || !m.PeersInSync(cfg) {
		t.Fatalf("the speaker holds %v", got)
	}
	if n := holdListed(m, holdKept); n.Held != holdWhy {
		t.Fatalf("listed as %+v", n)
	}
	if src, ok := m.AddedSource(holdKept); ok {
		t.Fatalf("a neighbor that was never added has a source it was added with: %v", src)
	}
	if src, ok := m.AddedSource(holdOther); !ok || src != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("the source the other was added with: %v %v", src, ok)
	}
}

// A held neighbor that is removed, or changed, by a commit: no delete of a
// peer the speaker does not have is attempted, and it comes back, released,
// as it is configured then.
func TestReconcileOfHeldNeighbor(t *testing.T) {
	m, cfg := holdSpeaker(t)
	held := map[netip.Addr]string{holdKept: holdWhy}
	if err := m.SetHeld(held); err != nil {
		t.Fatal(err)
	}
	changed := *cfg
	changed.Neighbors = map[netip.Addr]*config.BGPNeighbor{
		holdKept:  {PeerAS: 65099, Import: []string{"all"}, MaxPrefix: 7},
		holdOther: cfg.Neighbors[holdOther],
	}
	if err := m.Reconcile(cfg, &changed); err != nil {
		t.Fatalf("reconcile of a changed held neighbor: %v", err)
	}
	if m.configuredPeers()[holdKept] {
		t.Fatal("a held neighbor was added because it changed")
	}
	without := *cfg
	without.Neighbors = map[netip.Addr]*config.BGPNeighbor{holdOther: cfg.Neighbors[holdOther]}
	if err := m.Reconcile(&changed, &without); err != nil {
		t.Fatalf("reconcile that removes a held neighbor: %v", err)
	}
	if n := holdListed(m, holdKept); n.Address != "" {
		t.Fatalf("listed after it was removed: %+v", n)
	}
	if err := m.SetHeld(nil); err != nil { // the engine forgets it with the neighbor
		t.Fatal(err)
	}
	if m.configuredPeers()[holdKept] || !m.PeersInSync(&without) {
		t.Fatal("a removed neighbor is in the speaker")
	}
	if err := m.SetHeld(held); err != nil {
		t.Fatal(err)
	}
	if err := m.Reconcile(&without, &changed); err != nil {
		t.Fatalf("reconcile that adds a held neighbor: %v", err)
	}
	if m.configuredPeers()[holdKept] || !m.PeersInSync(&changed) {
		t.Fatal("a neighbor added while held is in the speaker")
	}
	if err := m.SetHeld(nil); err != nil {
		t.Fatal(err)
	}
	if n := holdListed(m, holdKept); n.PeerAS != 65099 || n.PrefixLimit == nil || n.PrefixLimit.Max != 7 || n.Held != "" {
		t.Fatalf("released: %+v", n)
	}
}

// An add the speaker cannot make (its filters do not cover the neighbor) is
// reported, and made by the next call once it can.
func TestHeldReleaseIsRetried(t *testing.T) {
	m, _ := holdSpeaker(t)
	held := map[netip.Addr]string{holdKept: holdWhy}
	if err := m.SetHeld(held); err != nil {
		t.Fatal(err)
	}
	gen := m.assigned
	m.assigned = nil
	if err := m.SetHeld(nil); err == nil || m.configuredPeers()[holdKept] {
		t.Fatalf("release into filters that do not cover the neighbor: %v", err)
	}
	// It waits for a commit, and is not listed as one that is retried.
	if n := holdListed(m, holdKept); n.NotStarted == "" || n.NotStartedRetried {
		t.Fatalf("a neighbor its filters do not cover is listed as %+v", n)
	}
	if owed, retried := m.AddOwed(holdKept); !owed || retried {
		t.Fatalf("a neighbor its filters do not cover: owed %v, retried %v", owed, retried)
	}
	m.assigned = gen
	if err := m.SetHeld(nil); err != nil || !m.configuredPeers()[holdKept] {
		t.Fatalf("the release was not made again: %v", err)
	}
}

// A release that a reconcile could not make (the add was refused) is owed:
// the call that follows it finds the neighbor missing and adds it, though the
// held set did not change in between.
func TestReleaseRefusedInReconcileIsOwed(t *testing.T) {
	refuse := 0
	var asked []netip.Addr
	m, cfg := holdSpeaker(t, WithTestAddPeer(func(ip netip.Addr) error {
		asked = append(asked, ip)
		if refuse > 0 {
			refuse--
			return errors.New("refused")
		}
		return nil
	}))
	if err := m.SetHeld(map[netip.Addr]string{holdKept: holdWhy}); err != nil {
		t.Fatal(err)
	}
	m.PlanHeld(nil) // released, as a commit decides before its reconcile
	if m.PeersInSync(cfg) {
		t.Fatal("in sync with a released neighbor missing")
	}
	refuse, asked = 2, nil
	if err := m.Reconcile(cfg, cfg); err == nil {
		t.Fatal("the reconcile did not report the add it could not make")
	}
	if err := m.SetHeld(nil); err == nil || m.configuredPeers()[holdKept] {
		t.Fatalf("an add refused again: %v", err)
	}
	if err := m.SetHeld(nil); err != nil || !m.configuredPeers()[holdKept] {
		t.Fatalf("the release still owed was not made: %v (asked %v)", err, asked)
	}
	if err := m.SetHeld(nil); err != nil || len(asked) != 3 {
		t.Fatalf("in line, and asked again: %v (asked %v)", err, asked)
	}
	// In line and nothing owed: the speaker is not asked what it holds.
	// (Stopped, it would answer that it holds nothing, and every neighbor
	// would be added again.)
	m.s.Stop()
	if err := m.SetHeld(nil); err != nil || len(asked) != 3 {
		t.Fatalf("a call with nothing changed and nothing owed reached the speaker: %v (asked %v)", err, asked)
	}
}

// A neighbor that is to be kept out and is still in the speaker (planned by
// a commit, not deleted yet) does not put the speaker out of sync: no
// reconcile is due for it, and the SetHeld that follows deletes it.
func TestPlannedHoldIsInSync(t *testing.T) {
	m, cfg := holdSpeaker(t)
	m.PlanHeld(map[netip.Addr]string{holdKept: holdWhy})
	if !m.configuredPeers()[holdKept] || !m.PeersInSync(cfg) {
		t.Fatalf("planned: in the speaker %v, in sync %v", m.configuredPeers()[holdKept], m.PeersInSync(cfg))
	}
	if err := m.SetHeld(map[netip.Addr]string{holdKept: holdWhy}); err != nil || m.configuredPeers()[holdKept] || !m.PeersInSync(cfg) {
		t.Fatalf("enforced: %v, in the speaker %v", err, m.configuredPeers()[holdKept])
	}
}

// A clear of a neighbor that is kept out reports what concerns that neighbor
// only: another neighbor's add that the speaker refuses is not its error,
// and stays owed.
func TestClearReportsItsOwnNeighborOnly(t *testing.T) {
	refused := netip.Addr{}
	m, _ := holdSpeaker(t, WithTestAddPeer(func(ip netip.Addr) error {
		if ip == refused {
			return errors.New("refused")
		}
		return nil
	}))
	if err := m.SetHeld(map[netip.Addr]string{holdKept: holdWhy, holdOther: holdWhy}); err != nil {
		t.Fatal(err)
	}
	refused = holdOther
	if err := m.SetHeld(map[netip.Addr]string{holdKept: holdWhy}); err == nil {
		t.Fatal("the other neighbor's refused add was not reported to the caller that released it")
	}
	if _, err := m.ClearPeer(holdKept, false); err != nil {
		t.Fatalf("a clear of the held neighbor reports the other's add: %v", err)
	}
	refused = netip.Addr{}
	if err := m.SetHeld(map[netip.Addr]string{holdKept: holdWhy}); err != nil || !m.configuredPeers()[holdOther] {
		t.Fatalf("the other's add was no longer owed: %v", err)
	}
}

// A neighbor that a commit changes and that is held as of the same commit
// (PlanHeld, before the speaker is in line): the reconcile deletes it to add it
// anew, and does not add it.
func TestReconcileOfNeighborHeldByTheSameCommit(t *testing.T) {
	m, cfg := holdSpeaker(t)
	changed := *cfg
	changed.Neighbors = map[netip.Addr]*config.BGPNeighbor{
		holdKept:  {PeerAS: 65099, Import: []string{"all"}},
		holdOther: cfg.Neighbors[holdOther],
	}
	m.PlanHeld(map[netip.Addr]string{holdKept: holdWhy})
	if !m.configuredPeers()[holdKept] {
		t.Fatal("PlanHeld alone took the neighbor out of the speaker")
	}
	if err := m.Reconcile(cfg, &changed); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if m.configuredPeers()[holdKept] {
		t.Fatal("a neighbor held by the commit that changed it was added again")
	}
	if n := holdListed(m, holdKept); n.Held != holdWhy || n.PeerAS != 65099 {
		t.Fatalf("listed as %+v", n)
	}
}

// A neighbor over a warn-only limit is not shut down by it, and a hold does
// not keep it out for it: released, it is back in the speaker.
func TestHoldOfNeighborOverWarnOnlyLimit(t *testing.T) {
	const limit = 3
	a, b, _, _ := twoSpeakersOpts(t, speakerOpts{maxPrefixA: limit, warnOnlyA: true})
	var routes []Route
	for i := 0; i < limit*2; i++ {
		routes = append(routes, Route{Prefix: netip.MustParsePrefix(fmt.Sprintf("10.82.%d.0/24", i)), NextHop: netip.IPv4Unspecified()})
	}
	b.SetOriginated(routes)
	peer := netip.MustParseAddr("10.0.0.2")
	for end := time.Now().Add(60 * time.Second); a.receivedFrom(peer.String()) <= limit; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the prefixes over the limit never arrived")
		}
	}
	if a.limitExceeded(peer) {
		t.Fatal("a warn-only limit reads as one that shuts the neighbor down")
	}
	if err := a.SetHeld(map[netip.Addr]string{peer: holdWhy}); err != nil {
		t.Fatal(err)
	}
	if err := a.SetHeld(nil); err != nil || !a.configuredPeers()[peer] {
		t.Fatalf("released: %v, in the speaker %v", err, a.configuredPeers()[peer])
	}
	if n := holdListed(a, peer); n.ShutdownReason != "" || n.PrefixLimit == nil || n.PrefixLimit.Tripped {
		t.Fatalf("released: %+v %+v", n, n.PrefixLimit)
	}
}

// A neighbor a reconcile could not add (no hold involved) is owed too: the
// next SetHeld, with the held neighbors unchanged, adds it.
func TestAddRefusedInReconcileIsOwed(t *testing.T) {
	refuse := false
	m, cfg := holdSpeaker(t, WithTestAddPeer(func(netip.Addr) error {
		if refuse {
			return errors.New("refused")
		}
		return nil
	}))
	added := netip.MustParseAddr("10.0.0.4")
	next := *cfg
	next.Neighbors = map[netip.Addr]*config.BGPNeighbor{holdKept: cfg.Neighbors[holdKept], holdOther: cfg.Neighbors[holdOther], added: {PeerAS: 65004}}
	refuse = true
	if err := m.Reconcile(cfg, &next); err == nil || m.configuredPeers()[added] {
		t.Fatalf("reconcile with its add refused: %v", err)
	}
	// Listed as not started from the reconcile on, not from the next SetHeld.
	if n := holdListed(m, added); n.SessionState != "IDLE" || n.NotStarted != "refused" || !n.NotStartedRetried {
		t.Fatalf("after the reconcile, the neighbor is listed as %+v", n)
	}
	if owed, retried := m.AddOwed(added); !owed || !retried {
		t.Fatalf("after the reconcile: owed %v, retried %v", owed, retried)
	}
	if owed, _ := m.AddOwed(holdKept); owed {
		t.Fatal("a neighbor that is in the speaker reads as owed")
	}
	// It has no session to reset, as it has none to clear.
	if err := m.ResetPeer(added, "BFD down"); err != nil {
		t.Fatalf("a reset of a neighbor whose add is owed: %v", err)
	}
	refuse = false
	if err := m.SetHeld(nil); err != nil || !m.configuredPeers()[added] {
		t.Fatalf("the add the reconcile could not make was not owed: %v", err)
	}
	if n := holdListed(m, added); n.NotStarted != "" {
		t.Fatalf("added, and still listed as not started: %+v", n)
	}
}

// A neighbor Start could not add is listed as not started at once, and added
// by the next SetHeld.
func TestAddRefusedAtStartIsListed(t *testing.T) {
	refuse := true
	m, _ := holdSpeaker(t, WithTestAddPeer(func(ip netip.Addr) error {
		if refuse && ip == holdOther {
			return errors.New("refused")
		}
		return nil
	}))
	if n := holdListed(m, holdOther); m.configuredPeers()[holdOther] || n.SessionState != "IDLE" || n.NotStarted != "refused" || !n.NotStartedRetried {
		t.Fatalf("after Start, the refused neighbor is listed as %+v", n)
	}
	if n := holdListed(m, holdKept); n.NotStarted != "" {
		t.Fatalf("the neighbor Start added is listed as %+v", n)
	}
	refuse = false
	if err := m.SetHeld(nil); err != nil || !m.configuredPeers()[holdOther] || holdListed(m, holdOther).NotStarted != "" {
		t.Fatalf("the add Start could not make: %v, listed as %+v", err, holdListed(m, holdOther))
	}
}

// A neighbor is added with the source it is given (SetSources), at a release
// as at any add, and not with the one the speaker would choose: here the
// first of its two listens on the neighbor's subnet.
func TestAddUsesTheSourceItIsGiven(t *testing.T) {
	p, ip := netip.MustParsePrefix, netip.MustParseAddr
	stk, err := hoststack.New([]netip.Prefix{p("10.0.0.1/24"), p("10.0.0.9/24")}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stk.Close() })
	cfg := &config.BGPConfig{LocalAS: 65001, RouterID: ip("10.0.0.1"),
		Filters:   map[string]*config.BGPFilter{"all": {Rules: permitAllRules}},
		Neighbors: map[netip.Addr]*config.BGPNeighbor{holdKept: {PeerAS: 65002, Import: []string{"all"}}}}
	m, err := Start(cfg, []netip.Prefix{p("10.0.0.1/24"), p("10.0.0.9/24")}, stk, slog.Default(), func([]Route) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Stop)
	source := func() netip.Addr {
		src, _ := m.AddedSource(holdKept)
		return src
	}
	if got := source(); got != ip("10.0.0.1") {
		t.Fatalf("with no source given: %v", got)
	}
	m.SetSources(map[netip.Addr]netip.Addr{holdKept: ip("10.0.0.9")})
	if got := source(); got != ip("10.0.0.1") {
		t.Fatalf("a neighbor in the speaker changed its source to %v", got)
	}
	for _, held := range []map[netip.Addr]string{{holdKept: holdWhy}, nil} {
		if err := m.SetHeld(held); err != nil {
			t.Fatal(err)
		}
	}
	if got := source(); got != ip("10.0.0.9") {
		t.Fatalf("released with 10.0.0.9 given: added with %v", got)
	}
}
