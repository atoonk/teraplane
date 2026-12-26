package engine

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// bgpSpeakersRig is an engine with real speakers: the router's own (StartBGP)
// on the host stack, and two peers, A on interface a's subnet and B on b's,
// speaking to it over the same stack. A announces 203.0.113.0/24, which the
// router passes on to B. The stack does not go through the links, so a link
// that routing may no longer use leaves every session able to come up: what
// keeps one down is the router holding its neighbor.
type bgpSpeakersRig struct {
	*acRig
	a, b *bgp.Manager
}

const bgpSpeakersLearned = "203.0.113.0/24"

// bgpSpeakersBoot starts the rig and waits for both sessions and A's prefix
// at B.
func bgpSpeakersBoot(t *testing.T, text string) *bgpSpeakersRig {
	t.Helper()
	r := bgpSpeakersStart(t, text, nil)
	r.waitUp(t)
	return r
}

// waitUp waits for both sessions and A's prefix at B.
func (r *bgpSpeakersRig) waitUp(t *testing.T) {
	t.Helper()
	r.wait(t, "the sessions up and A's prefix at B", 45*time.Second, func() bool {
		return r.established("10.0.0.2") && r.established("10.0.1.2") && r.atB()
	})
}

// bgpSpeakersStart starts the rig without waiting for any session, with the
// links as st gives them before the router's speaker starts (nil: all up).
func bgpSpeakersStart(t *testing.T, text string, st map[string]runner.OperLink) *bgpSpeakersRig {
	t.Helper()
	return bgpSpeakersStartAs(t, text, st, 65002, "10.0.0.1")
}

// bgpSpeakersStartAs is bgpSpeakersStart with A in AS asA (65001 makes it an
// iBGP neighbor of the router) and expecting the router at routerForA, and
// the router's speakers started with opts too.
func bgpSpeakersStartAs(t *testing.T, text string, st map[string]runner.OperLink, asA uint32, routerForA string, opts ...bgp.StartOption) *bgpSpeakersRig {
	t.Helper()
	g := acBoot(t, text)
	p, ip := netip.MustParsePrefix, netip.MustParseAddr
	g.e.mu.Lock()
	err := g.e.enableHostStackLocked([]netip.Prefix{p("10.0.0.1/24"), p("10.0.0.3/24"), p("10.0.0.5/24"), p("10.0.0.2/24"), p("10.0.1.1/24"), p("10.0.1.2/24")}, 1500, slog.Default(), false)
	stk := g.e.host
	g.e.bgpStartOpts = opts
	if st != nil {
		g.e.operLinksOf = bhView(st)
		g.e.operSyncLocked(g.e.active.Load().Effective)
	}
	g.e.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := g.e.StartBGP(slog.Default()); err != nil {
		t.Fatal(err)
	}
	peer := func(local, other string, asn uint32) *bgp.Manager {
		m, err := bgp.Start(&config.BGPConfig{LocalAS: asn, RouterID: ip(local),
			Filters:   map[string]*config.BGPFilter{"all": {Rules: []config.BGPFilterRule{{Action: "permit", Prefix: p("0.0.0.0/0"), Match: "orlonger"}}}},
			Neighbors: map[netip.Addr]*config.BGPNeighbor{ip(other): {PeerAS: 65001, Import: []string{"all"}, Export: []string{"all"}}}},
			[]netip.Prefix{p(local + "/24")}, stk, slog.Default(), func([]bgp.Route) {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(m.Stop)
		return m
	}
	r := &bgpSpeakersRig{acRig: g, a: peer("10.0.0.2", routerForA, asA), b: peer("10.0.1.2", "10.0.1.1", 65003)}
	r.announce(bgpSpeakersLearned)
	return r
}

// announce makes prefixes what A announces.
func (r *bgpSpeakersRig) announce(prefixes ...string) {
	var routes []bgp.Route
	for _, p := range prefixes {
		routes = append(routes, bgp.Route{Prefix: netip.MustParsePrefix(p), NextHop: netip.IPv4Unspecified()})
	}
	r.a.SetOriginated(routes)
}

// links gives the links as a reader of the runner does (bhView).
func (r *bgpSpeakersRig) links(st map[string]runner.OperLink) {
	r.e.mu.Lock()
	r.e.operLinksOf = bhView(st)
	r.e.operSyncLocked(r.e.active.Load().Effective)
	r.e.mu.Unlock()
	bhSettle(r.e) // the enforcement the sync rang, as the tests below read it
}

func (r *bgpSpeakersRig) aDown() { r.links(map[string]runner.OperLink{"a": bhCarrier}) }

// atB says whether B has A's prefix from the router.
func (r *bgpSpeakersRig) atB() bool {
	for _, rt := range r.b.AdjRIB("10.0.1.1", false) {
		if rt.Prefix.String() == bgpSpeakersLearned {
			return true
		}
	}
	return false
}

func (r *bgpSpeakersRig) neighbor(addr string) bgp.NeighborState {
	for _, n := range r.e.BGPNeighbors() {
		if n.Address == addr {
			return n
		}
	}
	return bgp.NeighborState{}
}

func (r *bgpSpeakersRig) established(addr string) bool {
	return r.neighbor(addr).SessionState == "ESTABLISHED"
}

// inRIB says whether the router's RIB has A's prefix.
func (r *bgpSpeakersRig) inRIB() bool {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	_, ok := r.e.rib.ActiveSource("main", netip.MustParsePrefix(bgpSpeakersLearned))
	return ok
}

// held says whether A is listed held for why and is absent from the router's
// speaker: a neighbor the speaker has is listed with its own state, which is
// never a hold.
func (r *bgpSpeakersRig) held(why string) bool {
	n := r.neighbor("10.0.0.2")
	return n.Held == why && n.SessionState == "IDLE" && n.MsgRcvd == 0
}

// gone is A held and its prefix gone from B and from the RIB.
func (r *bgpSpeakersRig) gone() bool {
	return r.held("link down on a") && !r.atB() && !r.inRIB()
}

// back is A's session up and its prefix at B again.
func (r *bgpSpeakersRig) back() bool {
	n := r.neighbor("10.0.0.2")
	return n.SessionState == "ESTABLISHED" && n.Held == "" && r.atB()
}

func (r *bgpSpeakersRig) wait(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("%s: not within %v (at B %v, neighbors %+v)", what, d, r.atB(), r.e.BGPNeighbors())
}

// never checks that f stays false for d.
func (r *bgpSpeakersRig) never(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if f() {
			t.Fatalf("%s (at B %v, neighbors %+v)", what, r.atB(), r.e.BGPNeighbors())
		}
	}
}

const bgpSpeakersText = `interfaces {
 a { driver afpacket; address 10.0.0.1/24; }
 b { driver afpacket; address 10.0.1.1/24; }
 }
 routing {
 table main { }
 bgp {
 local-as 65001; router-id 10.0.0.1;
 filter all { permit 0.0.0.0/0 orlonger; }
 neighbor 10.0.0.2 {peer-as 65002; import all; export all;}
 neighbor 10.0.1.2 {peer-as 65003; import all; export all;}
 }
 }`

// With real sessions and the default 90 s hold time: the link of the
// directly connected neighbor A lost takes A out of the speaker at once, and
// B has lost A's prefix within a tenth of a second. On main the session
// stayed ESTABLISHED and B kept the prefix (issue #40). The link back, the
// session returns and B has the prefix again.
func TestBGPHoldSpeakers(t *testing.T) {
	r := bgpSpeakersBoot(t, bgpSpeakersText)
	if n := r.neighbor("10.0.0.2"); n.HoldTime != 90 {
		t.Fatalf("A's hold time %d s, want the default 90", n.HoldTime)
	}
	bUp := r.neighbor("10.0.1.2").UptimeSecs
	start := time.Now()
	r.aDown()
	// Milliseconds on an idle machine (logged); the bound is for a loaded
	// one, and still far from any hold time.
	r.wait(t, "A's prefix gone from B", 2*time.Second, func() bool { return !r.atB() })
	t.Logf("link lost to withdrawn at B: %v", time.Since(start))
	r.wait(t, "A held and out of the RIB", 2*time.Second, r.gone)
	if n := r.neighbor("10.0.0.2"); n.HeldSince.Before(start) || n.ShutdownReason != "" || n.PeerAS != 65002 || !slices.Equal(n.Import, []string{"all"}) ||
		!slices.Equal(n.HeldIfs, []string{"a"}) {
		t.Errorf("A as listed while held: %+v", n)
	}
	for _, s := range r.e.BGPSessions() {
		if s.Address == "10.0.0.2" && (s.State != "IDLE" || s.Held != "link down on a" || s.PrefixLimitTripped) {
			t.Errorf("A's session as listed while held: %+v", s)
		}
	}
	start = time.Now()
	r.links(nil)
	r.wait(t, "A's session back", 30*time.Second, func() bool { return r.established("10.0.0.2") })
	t.Logf("link used again to Established: %v", time.Since(start))
	r.wait(t, "A's prefix at B again", 5*time.Second, r.back)
	t.Logf("link used again to A's prefix at B: %v", time.Since(start))
	if b := r.neighbor("10.0.1.2"); b.SessionState != "ESTABLISHED" || b.UptimeSecs < bUp || b.Held != "" {
		t.Errorf("B's session, on a link that never changed: %+v", b)
	}
	if got, want := bhSaid(r.e), []string{bhSaidA, bhFreedA}; !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
}

// A link down for ten seconds: no session comes up over it, though A keeps
// connecting (the rig's stack reaches the router whatever the link reads),
// its prefix never returns to B or the RIB, and there is one hold, with the
// time it began.
func TestBGPHoldSustainedOutage(t *testing.T) {
	if testing.Short() {
		t.Skip("ten seconds")
	}
	r := bgpSpeakersBoot(t, bgpSpeakersText)
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	since := r.neighbor("10.0.0.2").HeldSince
	r.never(t, "A is back while its link is down", 10*time.Second, func() bool {
		n := r.neighbor("10.0.0.2")
		return n.SessionState != "IDLE" || n.MsgRcvd != 0 || n.MsgSent != 0 || !n.HeldSince.Equal(since) || r.atB() || r.inRIB()
	})
	if got, want := bhSaid(r.e), []string{bhSaidA}; !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
	if !r.established("10.0.1.2") {
		t.Error("B's session did not stay up")
	}
}

// The link reads up again and is in its up hold, three seconds of it as a
// damped link has, then is lost again before the hold ends: no session and no
// route of A's before routing uses the link.
func TestBGPHoldUpHoldSpeakers(t *testing.T) {
	r := bgpSpeakersBoot(t, bgpSpeakersText)
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	back := func() bool { return r.neighbor("10.0.0.2").SessionState != "IDLE" || r.atB() || r.inRIB() }
	r.links(map[string]runner.OperLink{"a": bhHoldUp})
	r.never(t, "A is back in the up hold", 3*time.Second, back)
	if !r.held("a is up, in hold-up") {
		t.Fatalf("A in the up hold: %+v", r.neighbor("10.0.0.2"))
	}
	r.aDown()
	r.links(map[string]runner.OperLink{"a": bhHoldUp})
	r.aDown()
	r.never(t, "A is back after a loss in the up hold", time.Second, back)
	r.links(nil)
	r.wait(t, "back once the link is used", 30*time.Second, r.back)
	if got, want := bhSaid(r.e), []string{bhSaidA, bhFreedA}; !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
}

// A hold released at once: the neighbor deleted is added again and its
// session returns.
func TestBGPHoldRapidReversal(t *testing.T) {
	r := bgpSpeakersBoot(t, bgpSpeakersText)
	for range 3 {
		r.aDown()
		r.links(nil)
	}
	r.wait(t, "back after the reversals", 30*time.Second, r.back)
}

// Commits while A is held: one that touches nothing of it, one that is
// rejected, one that changes it and ones that remove and add it leave it out
// of the speaker, and the speaker in sync with its configuration (no commit
// reports a problem). Released, it comes back as it is configured then.
func TestBGPHoldCommitsSpeakers(t *testing.T) {
	r := bgpSpeakersBoot(t, bgpSpeakersText)
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	commit := func(text string) {
		t.Helper()
		if err := r.e.SetCandidate(text); err != nil {
			t.Fatal(err)
		}
		res, err := r.e.Commit(CommitOpts{Comment: "t"})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range res.Warnings {
			if strings.Contains(p, "bgp") {
				t.Fatalf("commit reported %q", p)
			}
		}
	}
	stays := func(when string) {
		t.Helper()
		r.never(t, "A is back "+when, 300*time.Millisecond, func() bool { return !r.gone() })
	}
	other := replaceOnce(t, bgpSpeakersText, "table main { }", "table main { route 198.51.100.0/24 { next-hop 10.0.1.9; } }")
	commit(other)
	stays("after an unrelated commit")
	if err := r.commit(acBadGeo + bgpSpeakersText); err == nil {
		t.Fatal("the commit that cannot apply was taken")
	}
	stays("after a rejected commit")
	limited := replaceOnce(t, other, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; max-prefix 5;")
	commit(limited)
	stays("after a commit that changed it")
	if n := r.neighbor("10.0.0.2"); n.PrefixLimit == nil || n.PrefixLimit.Max != 5 || n.PrefixLimit.Tripped {
		t.Fatalf("A's limit while held: %+v", n.PrefixLimit)
	}
	without := replaceOnce(t, limited, "neighbor 10.0.0.2 {peer-as 65002; max-prefix 5; import all; export all;}", "")
	commit(without)
	if n := r.neighbor("10.0.0.2"); n.Address != "" {
		t.Fatalf("A is listed after it was removed: %+v", n)
	}
	commit(limited)
	stays("after it was added again")
	// A second neighbor on the lost link, added while it is down: never
	// started.
	commit(replaceOnce(t, limited, "neighbor 10.0.1.2", "neighbor 10.0.0.7 {peer-as 65007; import all; export all;}\n neighbor 10.0.1.2"))
	if n := r.neighbor("10.0.0.7"); n.Held != "link down on a" {
		t.Fatalf("a neighbor added on the lost link: %+v", n)
	}
	commit(limited)
	r.links(nil)
	r.wait(t, "back once the link is used", 30*time.Second, r.back)
	if n := r.neighbor("10.0.0.2"); n.PrefixLimit == nil || n.PrefixLimit.Max != 5 {
		t.Fatalf("A came back without the limit it is configured with: %+v", n.PrefixLimit)
	}
}

// A is sourced from its link, or not; in main, or in another table: the hold
// follows where the session is each time, and a speaker that is restarted
// (another router-id) starts without the held neighbor.
func TestBGPHoldLifecycleSpeakers(t *testing.T) {
	r := bgpSpeakersBoot(t, bgpSpeakersText)
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	// The speaker restarted: A is not in the new one either.
	speaker := func() *bgp.Manager {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		return r.e.bgpMgrs["main"]
	}
	was := speaker()
	if err := r.commit(replaceOnce(t, bgpSpeakersText, "router-id 10.0.0.1", "router-id 10.0.0.99")); err != nil {
		t.Fatal(err)
	}
	if now := speaker(); now == nil || now == was {
		t.Fatalf("the speaker was not restarted for its new router-id: %p, was %p", now, was)
	}
	r.never(t, "A is back after the speaker restarted", time.Second, func() bool { return !r.held("link down on a") || r.atB() })
	// Sourced from b's address: not directly connected any more, released.
	sourced := replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; local-address 10.0.1.1;")
	if err := r.commit(sourced); err != nil {
		t.Fatal(err)
	}
	if n := r.neighbor("10.0.0.2"); n.Held != "" {
		t.Fatalf("A sourced from another link: %+v", n)
	}
	// And from its own link again: held, with the link still down.
	if err := r.commit(bgpSpeakersText); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "A held again", 2*time.Second, func() bool { return r.held("link down on a") })
	r.links(nil)
	r.wait(t, "back once the link is used", 45*time.Second, r.back)
	want := []string{bhSaidA, bhFreedA, bhSaidA, bhFreedA}
	if got := bhSaid(r.e); !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
}

// Interface a and neighbor A moved to another table while A is held: held
// there, in that table's speaker, which starts without it, and the main
// table's keeps B.
func TestBGPHoldTableMove(t *testing.T) {
	r := bgpSpeakersBoot(t, replaceOnce(t, bgpSpeakersText, "table main { }", "table main { } table blue { }"))
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	r.r.CreateTable("blue")
	moved := replaceOnce(t, bgpSpeakersText, "table main { }", "table main { } table blue { }")
	moved = replaceOnce(t, moved, "a { driver afpacket;", "a { driver afpacket; table blue;")
	moved = replaceOnce(t, moved, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; table blue;")
	if err := r.commit(moved); err != nil {
		t.Fatal(err)
	}
	r.never(t, "A is up in the table it moved to", time.Second, func() bool {
		n := r.neighbor("10.0.0.2")
		return n.Held != "link down on a" || n.Table != "blue" || n.SessionState != "IDLE"
	})
	if !r.established("10.0.1.2") {
		t.Fatal("B's session did not stay up")
	}
	r.links(nil)
	r.wait(t, "A's session up in blue", 45*time.Second, func() bool { return r.established("10.0.0.2") })
}

// A router that starts with A's link down starts without A: no session, and
// the neighbor listed held from the first moment. The link up, it starts.
func TestBGPHoldColdBoot(t *testing.T) {
	r := bgpSpeakersStart(t, bgpSpeakersText, map[string]runner.OperLink{"a": bhCarrier})
	if !r.held("link down on a") {
		t.Fatalf("A at boot: %+v", r.neighbor("10.0.0.2"))
	}
	r.wait(t, "B's session", 45*time.Second, func() bool { return r.established("10.0.1.2") })
	r.never(t, "A came up over the link that is down", 2*time.Second, func() bool { return !r.gone() })
	r.links(nil)
	r.wait(t, "A's session once the link is used", 45*time.Second, r.back)
}

// The prefix limit and the hold. A's limit shut it down before its link was
// lost: the hold's release does not start it, and a clear does. Cleared
// while it is held, it does not start either, and says why; the release
// then does. A hold never clears a limit.
func TestBGPHoldPrefixLimit(t *testing.T) {
	limited := replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; max-prefix 1;")
	const second = "203.0.114.0/24"
	tripped := func(r *bgpSpeakersRig) bool {
		n := r.neighbor("10.0.0.2")
		return n.PrefixLimit != nil && n.PrefixLimit.Tripped && n.SessionState != "ESTABLISHED" && strings.Contains(n.ShutdownReason, "prefix limit")
	}
	trip := func(t *testing.T) *bgpSpeakersRig {
		r := bgpSpeakersBoot(t, limited)
		r.announce(bgpSpeakersLearned, second)
		r.wait(t, "A shut down for its limit", 10*time.Second, func() bool { return tripped(r) })
		return r
	}
	latched := func(r *bgpSpeakersRig) bool {
		for _, s := range r.e.BGPSessions() {
			if s.Address == "10.0.0.2" {
				return s.PrefixLimitTripped
			}
		}
		return false
	}
	t.Run("shut down, lost, back, cleared", func(t *testing.T) {
		r := trip(t)
		r.aDown()
		r.wait(t, "A held", 2*time.Second, func() bool { return r.held("link down on a") })
		if !tripped(r) || !latched(r) {
			t.Fatalf("A held: the limit's shutdown is not shown: %+v", r.neighbor("10.0.0.2"))
		}
		r.links(nil)
		r.never(t, "the release started a session its limit had shut down", 3*time.Second, func() bool {
			return !tripped(r) || !latched(r) || r.neighbor("10.0.0.2").Held != ""
		})
		r.announce(bgpSpeakersLearned)
		if note, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil || !strings.Contains(note, "prefix-limit shutdown lifted") {
			t.Fatalf("clear: %q, %v", note, err)
		}
		r.wait(t, "back after the clear", 45*time.Second, r.back)
		if tripped(r) || latched(r) {
			t.Fatal("still shown shut down after the clear")
		}
	})
	t.Run("shut down, lost, cleared while held, back", func(t *testing.T) {
		r := trip(t)
		r.aDown()
		r.wait(t, "A held", 2*time.Second, func() bool { return r.held("link down on a") })
		r.announce(bgpSpeakersLearned)
		note, err := r.e.ClearBGPPeer("10.0.0.2", false)
		if err != nil || !strings.Contains(note, "link down on a") || !strings.Contains(note, "starts when the link is used again") {
			t.Fatalf("clear while held: %q, %v", note, err)
		}
		r.never(t, "the clear started a held session", 2*time.Second, func() bool {
			return !r.held("link down on a") || tripped(r)
		})
		// A soft clear has no session to work on, and says so: nothing was
		// refused, and nothing is tried again.
		if _, err := r.e.ClearBGPPeer("10.0.0.2", true); err == nil || strings.Contains(err.Error(), "tried again") {
			t.Fatalf("a soft clear of a held neighbor: %v", err)
		}
		r.links(nil)
		r.wait(t, "back once the link is used", 45*time.Second, r.back)
	})
	t.Run("shut down, lost, and the link no longer followed by a commit", func(t *testing.T) {
		r := trip(t)
		r.aDown()
		r.wait(t, "A held", 2*time.Second, func() bool { return r.held("link down on a") })
		r.announce(bgpSpeakersLearned)
		// The commit's own reconcile finds A released and missing from the
		// speaker: it is out for its limit, and no path adds it.
		if err := r.commit(replaceOnce(t, limited, "a { driver afpacket;", "a { driver afpacket; link-follow disable;")); err != nil {
			t.Fatal(err)
		}
		r.never(t, "a commit that released the hold started a session its limit had shut down", 3*time.Second, func() bool {
			return !tripped(r) || !latched(r) || r.neighbor("10.0.0.2").Held != ""
		})
		if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil {
			t.Fatal(err)
		}
		r.wait(t, "back after the clear", 45*time.Second, r.back)
	})
	t.Run("a limit raised before the hold is no longer in the way after it", func(t *testing.T) {
		r := trip(t)
		if err := r.commit(replaceOnce(t, limited, "max-prefix 1;", "max-prefix 10;")); err != nil {
			t.Fatal(err)
		}
		r.wait(t, "back under the raised limit", 45*time.Second, r.back)
		r.aDown()
		r.wait(t, "A held", 2*time.Second, func() bool { return r.held("link down on a") })
		if tripped(r) {
			t.Fatalf("held under its raised limit, and shown shut down for the old one: %+v", r.neighbor("10.0.0.2"))
		}
		r.links(nil)
		r.wait(t, "back once the link is used", 45*time.Second, r.back)
	})
	t.Run("shut down while held is not possible, and a raised limit lets it back", func(t *testing.T) {
		r := trip(t)
		r.aDown()
		r.wait(t, "A held", 2*time.Second, func() bool { return r.held("link down on a") })
		if err := r.commit(replaceOnce(t, limited, "max-prefix 1;", "max-prefix 10;")); err != nil {
			t.Fatal(err)
		}
		if tripped(r) || !r.held("link down on a") {
			t.Fatalf("after the limit was raised: %+v", r.neighbor("10.0.0.2"))
		}
		r.links(nil)
		r.wait(t, "back once the link is used", 45*time.Second, r.back)
	})
}

// A neighbor with bfd that is held: a BFD failure finds no session to reset,
// and nothing is reported failed.
func TestBGPHoldResetWhileHeld(t *testing.T) {
	r := bgpSpeakersBoot(t, bgpSpeakersText)
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	r.e.mu.Lock()
	err := r.e.bgpMgrs["main"].ResetPeer(netip.MustParseAddr("10.0.0.2"), "BFD down")
	r.e.mu.Unlock()
	if err != nil {
		t.Fatalf("reset of a held neighbor: %v", err)
	}
	if !r.gone() {
		t.Fatal("the reset started the held neighbor")
	}
}

// bgpAddRec records every neighbor the router's speakers are given
// (bgp.WithTestAddPeer), and refuses the next refuse adds of neighbor A.
type bgpAddRec struct {
	mu     sync.Mutex
	asked  []string
	refuse int
}

func (a *bgpAddRec) hook(ip netip.Addr) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, ip.String())
	if ip.String() == "10.0.0.2" && a.refuse > 0 {
		a.refuse--
		return errors.New("refused")
	}
	return nil
}

// take is the neighbors given since the last take.
func (a *bgpAddRec) take() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	got := a.asked
	a.asked = nil
	return got
}

// No speaker is ever given a held neighbor: not when it starts with the link
// down, not when it is restarted, not by a commit that changes the neighbor,
// adds it, or makes it directly connected over the link that is down (its
// local-address removed), and not by an unrelated commit. The first add of A
// is the one after its link is used.
func TestBGPHoldNeverAddsHeld(t *testing.T) {
	sourced := replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; local-address 10.0.1.1;")
	without := replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002; import all; export all;}", "")
	for _, c := range []struct {
		name, boot string
		commits    []string
	}{
		{"cold boot", bgpSpeakersText, nil},
		{"speaker restart", bgpSpeakersText, []string{replaceOnce(t, bgpSpeakersText, "router-id 10.0.0.1", "router-id 10.0.0.99")}},
		{"changed", bgpSpeakersText, []string{replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; max-prefix 5;")}},
		{"added", without, []string{bgpSpeakersText}},
		{"unrelated", bgpSpeakersText, []string{replaceOnce(t, bgpSpeakersText, "table main { }", "table main { route 198.51.100.0/24 { next-hop 10.0.1.9; } }")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &bgpAddRec{}
			r := bgpSpeakersStartAs(t, c.boot, map[string]runner.OperLink{"a": bhCarrier}, 65002, "10.0.0.1", bgp.WithTestAddPeer(rec.hook))
			for _, text := range c.commits {
				if err := r.commit(text); err != nil {
					t.Fatal(err)
				}
			}
			if !r.held("link down on a") {
				t.Fatalf("A: %+v", r.neighbor("10.0.0.2"))
			}
			if got := rec.take(); slices.Contains(got, "10.0.0.2") || !slices.Contains(got, "10.0.1.2") {
				t.Fatalf("the speakers were given %v: A is held", got)
			}
			r.links(nil)
			r.wait(t, "A's session once the link is used", 45*time.Second, r.back)
		})
	}
	// Sourced from b's address, A is not directly connected and is in the
	// speaker with a's link down. The commit that removes the local-address
	// deletes it, and does not add it.
	t.Run("made directly connected", func(t *testing.T) {
		rec := &bgpAddRec{}
		r := bgpSpeakersStartAs(t, sourced, map[string]runner.OperLink{"a": bhCarrier}, 65002, "10.0.0.1", bgp.WithTestAddPeer(rec.hook))
		if n, before := r.neighbor("10.0.0.2"), rec.take(); n.Held != "" || !slices.Contains(before, "10.0.0.2") {
			t.Fatalf("A sourced from b: %+v, the speakers were given %v", n, before)
		}
		if err := r.commit(bgpSpeakersText); err != nil {
			t.Fatal(err)
		}
		if got := rec.take(); len(got) != 0 || !r.held("link down on a") {
			t.Fatalf("the speakers were given %v; A: %+v", got, r.neighbor("10.0.0.2"))
		}
	})
}

// A release the speaker refuses during a commit is owed: the link is back
// and a commit is the first to read it, the reconcile's add of A is refused,
// and so is the next; A is added by the retry, with nothing else happening.
func TestBGPHoldReleaseRefusedInCommit(t *testing.T) {
	// Not in parallel with any other test: the retry's wait is the package's.
	defer func(min time.Duration) { bgpHoldRetryMin = min }(bgpHoldRetryMin)
	bgpHoldRetryMin = 50 * time.Millisecond
	rec := &bgpAddRec{}
	r := bgpSpeakersStartAs(t, bgpSpeakersText, nil, 65002, "10.0.0.1", bgp.WithTestAddPeer(rec.hook))
	r.waitUp(t)
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	rec.take()
	rec.mu.Lock()
	rec.refuse = 2
	rec.mu.Unlock()
	r.e.mu.Lock()
	r.e.operLinksOf = bhView(nil) // back: read first by the commit
	r.e.mu.Unlock()
	if err := r.commit(replaceOnce(t, bgpSpeakersText, "table main { }", "table main { route 198.51.100.0/24 { next-hop 10.0.1.9; } }")); err != nil {
		t.Fatal(err)
	}
	r.wait(t, "A added by the retry and its session back", 45*time.Second, r.back)
	if got := rec.take(); !slices.Equal(got, []string{"10.0.0.2", "10.0.0.2", "10.0.0.2"}) {
		t.Fatalf("adds %v, want A refused twice and then taken", got)
	}
}

// An interface and its neighbor moved to another table, many times over:
// the table's speaker starts every time, whichever speaker is reconciled
// first, because the address is released by the one before the other binds.
func TestBGPTableMoveStartsTheSpeaker(t *testing.T) {
	old := replaceOnce(t, bgpSpeakersText, "table main { }", "table main { } table blue { }")
	moved := replaceOnce(t, old, "a { driver afpacket;", "a { driver afpacket; table blue;")
	moved = replaceOnce(t, moved, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; table blue;")
	for i := range 12 {
		t.Run("move", func(t *testing.T) {
			r := bgpSpeakersStart(t, old, map[string]runner.OperLink{"a": bhCarrier})
			r.r.CreateTable("blue")
			if err := r.commit(moved); err != nil {
				t.Fatal(err)
			}
			if n := r.neighbor("10.0.0.2"); n.Table != "blue" || n.Held != "link down on a" {
				t.Fatalf("move %d: A after the move: %+v (neighbors %+v)", i, n, r.e.BGPNeighbors())
			}
			if err := r.commit(old); err != nil { // and back
				t.Fatal(err)
			}
			if n := r.neighbor("10.0.0.2"); n.Table != "" || n.Held != "link down on a" {
				t.Fatalf("move %d: A after the move back: %+v (neighbors %+v)", i, n, r.e.BGPNeighbors())
			}
		})
	}
}

// An address whose subnet alone changes (10.0.0.1/24 to /25) keeps its
// listener: the speaker's is not closed and opened again by the commit, and
// the session over it stays. An address that leaves is closed, once.
func TestBGPListenerKeptWhenOnlyItsSubnetChanges(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	bgp.SetTestListen(func(opened bool, at netip.AddrPort) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, fmt.Sprintf("%v %s", opened, at))
	})
	t.Cleanup(func() { bgp.SetTestListen(nil) })
	events := func() []string {
		mu.Lock()
		defer mu.Unlock()
		got := seen
		seen = nil
		return got
	}
	r := bgpSpeakersBoot(t, bgpSpeakersText)
	if got := events(); !slices.Contains(got, "true 10.0.0.1:179") || !slices.Contains(got, "true 10.0.1.1:179") {
		t.Fatalf("listeners at boot: %v", got)
	}
	up := r.neighbor("10.0.0.2").MsgRcvd
	if err := r.commit(replaceOnce(t, bgpSpeakersText, "address 10.0.0.1/24;", "address 10.0.0.1/25;")); err != nil {
		t.Fatal(err)
	}
	if got := events(); len(got) != 0 || !r.back() || r.neighbor("10.0.0.2").MsgRcvd < up {
		t.Fatalf("the subnet of a listen address changed: listeners %v, A back %v", got, r.back())
	}
	// A leaves the configuration, and its address the listens.
	if err := r.commit(replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002; import all; export all;}", "")); err != nil {
		t.Fatal(err)
	}
	if got := events(); !slices.Equal(got, []string{"false 10.0.0.1:179"}) {
		t.Fatalf("the listen address left: listeners %v", got)
	}
}

// Another route to A does not keep it from being held, and cannot make it
// flap. A is an iBGP neighbor with a static /32 to it over b, and announces
// that /32 itself; B announces the network a second static to A resolves
// through. A's link lost: A is held, once, and stays held for ten seconds,
// whatever those routes do.
func TestBGPHoldDespiteOtherRoutes(t *testing.T) {
	if testing.Short() {
		t.Skip("ten seconds each")
	}
	ibgp := replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65001;")
	for name, routes := range map[string]string{
		"a static /32 over the other port, and its own /32": "route 10.0.0.2/32 { next-hop 10.0.1.2 distance 240; }",
		"a static /32 resolving through a BGP route":        "route 10.0.0.2/32 { next-hop 192.0.2.2; }",
	} {
		t.Run(name, func(t *testing.T) {
			r := bgpSpeakersStartAs(t, replaceOnce(t, ibgp, "table main { }", "table main { "+routes+" }"), nil, 65001, "10.0.0.1")
			r.wait(t, "the sessions", 45*time.Second, func() bool { return r.established("10.0.0.2") && r.established("10.0.1.2") })
			r.a.SetOriginated([]bgp.Route{{Prefix: netip.MustParsePrefix("10.0.0.2/32"), NextHop: netip.MustParseAddr("10.0.1.2")}})
			r.b.SetOriginated([]bgp.Route{{Prefix: netip.MustParsePrefix("192.0.2.0/24"), NextHop: netip.IPv4Unspecified()}})
			r.wait(t, "the routes of A and B in the RIB", 10*time.Second, func() bool {
				r.e.mu.Lock()
				defer r.e.mu.Unlock()
				_, a := r.e.rib.Lookup("main", netip.MustParseAddr("10.0.0.2"))
				_, b := r.e.rib.ActiveSource("main", netip.MustParsePrefix("192.0.2.0/24"))
				return a && b
			})
			r.aDown()
			r.wait(t, "A held", 2*time.Second, func() bool { return r.held("link down on a") })
			r.never(t, "A did not stay held", 10*time.Second, func() bool { return !r.held("link down on a") })
			if got := bhSaid(r.e); !slices.Equal(got, []string{bhSaidA}) {
				t.Fatalf("events %q, want one hold", got)
			}
		})
	}
}

// A neighbor sourced from an address that is not on its link (a loopback's,
// in practice; here b's) is not directly connected: with the same static /32
// to it, the loss of a's link leaves it alone, and its session stays up.
func TestBGPHoldNotWhenSourcedOffTheLink(t *testing.T) {
	text := replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; local-address 10.0.1.1;")
	text = replaceOnce(t, text, "table main { }", "table main { route 10.0.0.2/32 { next-hop 10.0.1.2; } }")
	r := bgpSpeakersStartAs(t, text, nil, 65002, "10.0.1.1")
	r.wait(t, "the sessions up and A's prefix at B", 45*time.Second, r.back)
	up := r.neighbor("10.0.0.2").MsgRcvd
	r.aDown()
	r.never(t, "A, sourced off the link, did not stay up through its loss", 3*time.Second, func() bool {
		n := r.neighbor("10.0.0.2")
		return !r.back() || n.MsgRcvd < up
	})
	if got := bhSaid(r.e); len(got) != 0 {
		t.Fatalf("events %q", got)
	}
}

// Two interfaces carry A's subnet, a with 10.0.0.1 and b with 10.0.0.3, and
// A's source is the automatic one: a's. With a down and b up, A is held, and
// two hundred syncs of the links later it still is: never released, and never
// given to the speaker again, which would source it from a's address over
// the link that is down.
func TestBGPHoldTwoInterfacesOneSubnet(t *testing.T) {
	text := replaceOnce(t, bgpSpeakersText, "b { driver afpacket; address 10.0.1.1/24; }", "b { driver afpacket; address 10.0.1.1/24; address 10.0.0.3/24; }")
	rec := &bgpAddRec{}
	r := bgpSpeakersStartAs(t, text, nil, 65002, "10.0.0.1", bgp.WithTestAddPeer(rec.hook))
	r.waitUp(t)
	rec.take()
	for i := range 200 {
		r.aDown()
		if !r.held("link down on a") {
			t.Fatalf("sync %d: A with a down and b up: %+v", i, r.neighbor("10.0.0.2"))
		}
	}
	if got := rec.take(); len(got) != 0 {
		t.Fatalf("the speaker was given %v while A was held", got)
	}
	if got := bhSaid(r.e); !slices.Equal(got, []string{bhSaidA}) {
		t.Fatalf("events %q, want one hold", got)
	}
	r.links(nil)
	r.wait(t, "back once a is used", 45*time.Second, r.back)
}

// A clear of a neighbor that is out for its prefix limit, whose add the
// speaker refuses once: the neighbor stays listed, the retry adds it, and a
// second clear meanwhile is no error (there is no peer to enable; the add is
// what it asks for).
func TestBGPClearWithItsAddRefused(t *testing.T) {
	// Not in parallel with any other test: the retry's wait is the package's.
	defer func(min time.Duration) { bgpHoldRetryMin = min }(bgpHoldRetryMin)
	bgpHoldRetryMin = time.Hour // the second clear, not the retry, adds it
	text := replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; max-prefix 1;")
	rec := &bgpAddRec{}
	r := bgpSpeakersStartAs(t, text, nil, 65002, "10.0.0.1", bgp.WithTestAddPeer(rec.hook))
	r.waitUp(t)
	r.announce(bgpSpeakersLearned, "203.0.114.0/24")
	r.wait(t, "A shut down for its limit", 10*time.Second, func() bool { return r.neighbor("10.0.0.2").ShutdownReason != "" })
	r.aDown()
	r.announce(bgpSpeakersLearned)
	r.links(nil)
	rec.mu.Lock()
	rec.refuse = 1
	rec.mu.Unlock()
	if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err == nil || !strings.Contains(err.Error(), "tried again") {
		t.Fatalf("a clear whose add was refused: %v", err)
	}
	r.e.mu.Lock()
	retry := r.e.bgpHoldRetry
	r.e.mu.Unlock()
	if n := r.neighbor("10.0.0.2"); retry == nil || n.SessionState != "IDLE" || n.ShutdownReason != "" || n.Held != "" || n.NotStarted != "refused" || !n.NotStartedRetried {
		t.Fatalf("after the refused add: retry %v, listed as %+v", retry, n)
	}
	if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err != nil {
		t.Fatalf("a second clear: %v", err)
	}
	r.wait(t, "back after the second clear", 45*time.Second, r.back)
	r.e.mu.Lock()
	retry = r.e.bgpHoldRetry
	r.e.mu.Unlock()
	if retry == nil {
		return // ended by a sync since
	}
	// The retry that was set is ended by the next decision that finds the
	// speaker in line.
	r.links(nil)
	r.e.mu.Lock()
	retry = r.e.bgpHoldRetry
	r.e.mu.Unlock()
	if retry != nil {
		t.Fatal("the retry is still set with the speaker in line")
	}
}

// And with nothing else happening, the retry adds it.
func TestBGPClearWithItsAddRefusedIsRetried(t *testing.T) {
	// Not in parallel with any other test: the retry's wait is the package's.
	defer func(min time.Duration) { bgpHoldRetryMin = min }(bgpHoldRetryMin)
	bgpHoldRetryMin = 100 * time.Millisecond
	text := replaceOnce(t, bgpSpeakersText, "neighbor 10.0.0.2 {peer-as 65002;", "neighbor 10.0.0.2 {peer-as 65002; max-prefix 1;")
	rec := &bgpAddRec{}
	r := bgpSpeakersStartAs(t, text, nil, 65002, "10.0.0.1", bgp.WithTestAddPeer(rec.hook))
	r.waitUp(t)
	r.announce(bgpSpeakersLearned, "203.0.114.0/24")
	r.wait(t, "A shut down for its limit", 10*time.Second, func() bool { return r.neighbor("10.0.0.2").ShutdownReason != "" })
	r.aDown()
	r.announce(bgpSpeakersLearned)
	r.links(nil)
	rec.mu.Lock()
	rec.refuse = 2
	rec.mu.Unlock()
	if _, err := r.e.ClearBGPPeer("10.0.0.2", false); err == nil {
		t.Fatal("a clear whose add was refused reported nothing")
	}
	r.wait(t, "added by the retry", 45*time.Second, r.back)
}

// A clear of a neighbor that is still connecting (A expects the router at
// another address, so the session never comes up), whose add after the delete
// the speaker refuses: the clear says so, and the retry adds it.
func TestBGPClearWithItsReaddRefusedIsRetried(t *testing.T) {
	// Not in parallel with any other test: the retry's wait is the package's.
	defer func(min time.Duration) { bgpHoldRetryMin = min }(bgpHoldRetryMin)
	bgpHoldRetryMin = 100 * time.Millisecond
	rec := &bgpAddRec{}
	r := bgpSpeakersStartAs(t, bgpSpeakersText, nil, 65002, "10.0.0.5", bgp.WithTestAddPeer(rec.hook))
	rec.take()
	rec.mu.Lock()
	rec.refuse = 2
	rec.mu.Unlock()
	_, err := r.e.ClearBGPPeer("10.0.0.2", false)
	if err == nil || !strings.Contains(err.Error(), "was removed but could not be added again") || !strings.Contains(err.Error(), "tried again") {
		t.Fatalf("a clear whose add was refused: %v", err)
	}
	if n := r.neighbor("10.0.0.2"); n.NotStarted != "refused" || !n.NotStartedRetried {
		t.Fatalf("after the refused add, listed as %+v", n)
	}
	r.wait(t, "added by the retry", 10*time.Second, func() bool { return r.neighbor("10.0.0.2").NotStarted == "" })
	if got, want := rec.take(), []string{"10.0.0.2", "10.0.0.2", "10.0.0.2"}; !slices.Equal(got, want) {
		t.Fatalf("the speaker was given %v, want %v", got, want)
	}
}

// The automatic source of a session is the one it has always been: the first
// of the speaker's listens on the neighbor's subnet. Interface a has
// 10.0.0.5/24 and 10.0.0.3/24, in that order, and another neighbor is sourced
// from .3 by its local-address, so .3 is a listen, and the lower one: A,
// whose peer is configured for the router at .3, is sourced from .3 and its
// session establishes. Sourced from .5, the first configured address, it was
// refused by its peer. The hold follows the same interface: a lost, A is
// held, and comes back from .3.
func TestBGPAutomaticSourceIsTheFirstListen(t *testing.T) {
	text := replaceOnce(t, bgpSpeakersText, "a { driver afpacket; address 10.0.0.1/24; }", "a { driver afpacket; address 10.0.0.5/24; address 10.0.0.3/24; }")
	text = replaceOnce(t, text, "neighbor 10.0.1.2", "neighbor 10.0.0.7 {peer-as 65007; local-address 10.0.0.3; import all; export all;}\n neighbor 10.0.1.2")
	text = replaceOnce(t, text, "router-id 10.0.0.1", "router-id 10.0.0.5")
	r := bgpSpeakersStartAs(t, text, nil, 65002, "10.0.0.3")
	r.waitUp(t)
	source := func() netip.Addr {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		src, _ := r.e.bgpMgrs["main"].AddedSource(netip.MustParseAddr("10.0.0.2"))
		return src
	}
	if got := source(); got != netip.MustParseAddr("10.0.0.3") {
		t.Fatalf("A is sourced from %v", got)
	}
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	r.links(nil)
	r.wait(t, "back once the link is used", 45*time.Second, r.back)
	if got := source(); got != netip.MustParseAddr("10.0.0.3") {
		t.Fatalf("A came back sourced from %v", got)
	}
}

// The hold and what the router originates. A static route to the prefix A
// announces, redistributed and of a distance that loses to A's BGP route, is
// not the route while A is up: B has the prefix through A (AS 65002 in its
// path). A held, its route leaves the RIB, the static wins, and the router
// originates it: B has the prefix as the router's own. A released, B has it
// through A again.
func TestBGPHoldAndRedistributedStatic(t *testing.T) {
	text := replaceOnce(t, bgpSpeakersText, "table main { }", "table main { route "+bgpSpeakersLearned+" { next-hop 10.0.1.9 distance 240; } }")
	text = replaceOnce(t, text, "local-as 65001; router-id 10.0.0.1;", "local-as 65001; router-id 10.0.0.1; redistribute static;")
	r := bgpSpeakersBoot(t, text)
	pathAtB := func() string {
		for _, rt := range r.b.AdjRIB("10.0.1.1", false) {
			if rt.Prefix.String() == bgpSpeakersLearned {
				return rt.ASPath
			}
		}
		return "none"
	}
	source := func() string {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		src, _ := r.e.rib.ActiveSource("main", netip.MustParsePrefix(bgpSpeakersLearned))
		return src
	}
	state := func() string { return source() + ", at B by " + pathAtB() }
	const throughA, own = "bgp, at B by 65001 65002", "static, at B by 65001"
	wait := func(when, want string) {
		t.Helper()
		end := time.Now().Add(45 * time.Second)
		for state() != want {
			if time.Now().After(end) {
				t.Fatalf("%s: the prefix is %s, want %s", when, state(), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	wait("A up", throughA)
	r.aDown()
	wait("A held", own)
	if !r.held("link down on a") {
		t.Fatalf("A: %+v", r.neighbor("10.0.0.2"))
	}
	r.links(nil)
	wait("A released", throughA)
}

// A neighbor that is not in its speaker keeps the source its session had
// through a commit that does not touch it. Interface a has 10.0.0.5/24 and
// 10.0.0.3/24, A is sourced from .5 (its peer is configured for that), and a
// neighbor added later is sourced from .3, which leaves A where it is. With
// a lost, A is held; an unrelated commit then plans the speakers anew, and A,
// which is not in its speaker to say what it had, would be planned from .3,
// the lower listen. It returns from .5: also when the speaker refuses its
// release once and the retry adds it.
func TestBGPHoldKeepsItsSourceThroughAnUnrelatedCommit(t *testing.T) {
	// Not in parallel with any other test: the retry's wait is the package's.
	defer func(min time.Duration) { bgpHoldRetryMin = min }(bgpHoldRetryMin)
	bgpHoldRetryMin = 100 * time.Millisecond
	two := replaceOnce(t, bgpSpeakersText, "a { driver afpacket; address 10.0.0.1/24; }", "a { driver afpacket; address 10.0.0.5/24; address 10.0.0.3/24; }")
	two = replaceOnce(t, two, "router-id 10.0.0.1", "router-id 10.0.0.5")
	with := replaceOnce(t, two, "neighbor 10.0.1.2", "neighbor 10.0.0.7 {peer-as 65007; local-address 10.0.0.3; import all; export all;}\n neighbor 10.0.1.2")
	unrelated := replaceOnce(t, with, "table main { }", "table main { route 198.51.100.0/24 { discard; } }")
	for name, refuse := range map[string]int{"released at once": 0, "its release refused once": 1} {
		t.Run(name, func(t *testing.T) {
			rec := &bgpAddRec{}
			r := bgpSpeakersStartAs(t, two, nil, 65002, "10.0.0.5", bgp.WithTestAddPeer(rec.hook))
			r.waitUp(t)
			source := func() netip.Addr {
				r.e.mu.Lock()
				defer r.e.mu.Unlock()
				src, _ := r.e.bgpMgrs["main"].AddedSource(netip.MustParseAddr("10.0.0.2"))
				return src
			}
			if err := r.commit(with); err != nil {
				t.Fatal(err)
			}
			if got := source(); got != netip.MustParseAddr("10.0.0.5") || !r.back() {
				t.Fatalf("after another neighbor was sourced from .3: A from %v, up %v", got, r.back())
			}
			r.aDown()
			r.wait(t, "A held", 2*time.Second, r.gone)
			if err := r.commit(unrelated); err != nil {
				t.Fatal(err)
			}
			rec.mu.Lock()
			rec.refuse = refuse
			rec.mu.Unlock()
			r.links(nil)
			r.wait(t, "A back from the address its peer is configured for", 45*time.Second, r.back)
			if got := source(); got != netip.MustParseAddr("10.0.0.5") {
				t.Fatalf("A came back sourced from %v", got)
			}
		})
	}
}

// The same with two interfaces. A is sourced from a's 10.0.0.5; b gets
// 10.0.0.3/24 for another neighbor. With a down and b up, A is held, and an
// unrelated commit leaves it held: it is not released onto b's address, and
// the speaker is not given it.
func TestBGPHoldStaysThroughAnUnrelatedCommit(t *testing.T) {
	one := replaceOnce(t, bgpSpeakersText, "a { driver afpacket; address 10.0.0.1/24; }", "a { driver afpacket; address 10.0.0.5/24; }")
	one = replaceOnce(t, one, "router-id 10.0.0.1", "router-id 10.0.0.5")
	with := replaceOnce(t, one, "b { driver afpacket; address 10.0.1.1/24; }", "b { driver afpacket; address 10.0.1.1/24; address 10.0.0.3/24; }")
	with = replaceOnce(t, with, "neighbor 10.0.1.2", "neighbor 10.0.0.7 {peer-as 65007; local-address 10.0.0.3; import all; export all;}\n neighbor 10.0.1.2")
	unrelated := replaceOnce(t, with, "table main { }", "table main { route 198.51.100.0/24 { discard; } }")
	rec := &bgpAddRec{}
	r := bgpSpeakersStartAs(t, one, nil, 65002, "10.0.0.5", bgp.WithTestAddPeer(rec.hook))
	r.waitUp(t)
	if err := r.commit(with); err != nil {
		t.Fatal(err)
	}
	r.aDown()
	r.wait(t, "A held", 2*time.Second, r.gone)
	rec.take()
	if err := r.commit(unrelated); err != nil {
		t.Fatal(err)
	}
	r.aDown() // and a sync of the links after it
	if got := rec.take(); slices.Contains(got, "10.0.0.2") || !r.held("link down on a") {
		t.Fatalf("after an unrelated commit: the speaker was given %v, A: %+v", got, r.neighbor("10.0.0.2"))
	}
	if got := bhSaid(r.e); !slices.Equal(got, []string{bhSaidA}) {
		t.Fatalf("events %q, want one hold", got)
	}
	r.links(nil)
	r.wait(t, "back once a is used", 45*time.Second, r.back)
}

// Forwarding does not wait for the hold. A link lost has its own route
// changes in the workers' FIBs (here a floating static on its backup) before
// the neighbor is deleted from the speaker, however long that delete takes:
// with a full table it takes seconds. The delete is made slow here, and reads
// the FIB as it begins.
func TestBGPHoldDoesNotDelayFailover(t *testing.T) {
	const floating = 0xc6336400 // 198.51.100.0/24
	text := replaceOnce(t, bgpSpeakersText, "table main { }",
		"table main { route 198.51.100.0/24 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; } }")
	var r *bgpSpeakersRig
	var mu sync.Mutex
	var deleted int
	var hopAtDelete uint32
	via := func() uint32 {
		for _, rt := range r.r.Routes("main") {
			if !rt.V6 && rt.Prefix4 == floating && rt.Plen == 24 {
				return rt.NextHop4
			}
		}
		return 0
	}
	r = bgpSpeakersStartAs(t, text, nil, 65002, "10.0.0.1", bgp.WithTestDeletePeer(func(peer netip.Addr) {
		if peer.String() != "10.0.0.2" {
			return
		}
		hop := via()
		time.Sleep(300 * time.Millisecond) // a delete that drops a large table
		mu.Lock()
		deleted, hopAtDelete = deleted+1, hop
		mu.Unlock()
	}))
	r.waitUp(t)
	const primary, backup = 0x0a000002, 0x0a000102 // 10.0.0.2, 10.0.1.2
	if hop := via(); hop != primary {
		t.Fatalf("the floating route is on %#x before the loss, want its primary", hop)
	}
	r.aDown()
	mu.Lock()
	n, hop := deleted, hopAtDelete
	mu.Unlock()
	if n != 1 {
		t.Fatalf("A deleted from its speaker %d times for one loss", n)
	}
	if hop != backup {
		t.Fatalf("when the delete of A began the floating route was on %#x in the FIB, want its backup %#x: forwarding waited for the hold", hop, backup)
	}
	// And the hold is enforced right after: A out of the speaker, its
	// prefix withdrawn from B and gone from the RIB.
	r.wait(t, "A held and its prefix gone", 2*time.Second, r.gone)
}
