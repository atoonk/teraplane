package engine

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// These drive the link hold's decision (bgphold.go) on the acBoot rig, with
// the held neighbors taken by a recorder in place of the speakers
// (bgpHoldHook): which neighbors a state of the links holds.

type bhRig struct {
	*acRig
	mu    sync.Mutex
	held  []string // the neighbors last given: "main 10.0.0.2 link down on a"
	ever  int      // the most neighbors ever given at once
	calls int
	fail  int // calls to refuse; negative: every one
}

var (
	bhA = config.LogicalIf{Device: "a"}
	bhB = config.LogicalIf{Device: "b"}
)

// bhLost is a link read down for why (or up and in its hold, HoldUp), and
// bhUnknown one that is not eligible and whose reason says nothing of it.
func bhLost(why runner.OperReason) runner.OperLink { return runner.OperLink{Reason: why} }

var (
	bhCarrier = bhLost(runner.OperReasonCarrier)
	bhHoldUp  = runner.OperLink{Reason: runner.OperReasonHoldUp, PrimeRev: 7}
	bhUnknown = runner.OperLink{Reason: runner.OperReasonUnreadable}
)

// bhView is a view of the links with the devices of st as given, and every
// other eligible. A VLAN unit has its port's.
func bhView(st map[string]runner.OperLink) func() func(config.LogicalIf) runner.OperLink {
	return func() func(config.LogicalIf) runner.OperLink {
		return func(lif config.LogicalIf) runner.OperLink {
			if l, ok := st[lif.Device]; ok {
				return l
			}
			return runner.OperLink{Eligible: true}
		}
	}
}

func bhHook(g *acRig) *bhRig {
	r := &bhRig{acRig: g}
	g.e.mu.Lock()
	g.e.bgpHoldHook = func(held map[string]map[netip.Addr]string) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.calls++
		if r.fail != 0 {
			if r.fail > 0 {
				r.fail--
			}
			return errors.New("refused")
		}
		r.held = nil
		for t, peers := range held {
			for p, why := range peers {
				r.held = append(r.held, t+" "+p.String()+" "+why)
			}
		}
		slices.Sort(r.held)
		r.ever = max(r.ever, len(r.held))
		return nil
	}
	g.e.mu.Unlock()
	return r
}

func bhBoot(t *testing.T, text string) *bhRig {
	t.Helper()
	return bhHook(acBoot(t, text))
}

// set gives the links as a reader of the runner does: the devices of st as
// given, every other eligible.
func (r *bhRig) set(st map[string]runner.OperLink) {
	r.e.mu.Lock()
	r.e.operLinksOf = bhView(st)
	r.e.operSyncLocked(r.e.active.Load().Effective)
	r.e.mu.Unlock()
	bhSettle(r.e)
}

// bhSettle returns once the enforcement that a feed of the links rang
// (bgpHoldRing) has run: the speakers are then as the sync decided, as far
// as they took it. The request is taken up under the engine's lock, so one
// that is no longer pending has run when the lock is free again.
func bhSettle(e *Engine) {
	for e.bgpHoldPending.Load() {
		time.Sleep(time.Millisecond)
	}
	e.mu.Lock()
	e.mu.Unlock() // nothing to do under it: this waits for the enforcement that holds it
}

// want checks the neighbors the speakers were last told to hold.
func (r *bhRig) want(t *testing.T, when string, want ...string) {
	t.Helper()
	r.mu.Lock()
	got := slices.Clone(r.held)
	r.mu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("%s: held %q, want %q", when, got, want)
	}
}

// bhSaid is every hold and release the engine published, in order.
func bhSaid(e *Engine) []string {
	ch, cancel := e.Subscribe(0)
	defer cancel()
	var out []string
	for {
		select {
		case ev := <-ch:
			var b api.BGPNeighborEvent
			if ev.Type == api.EventBGPNeighbor && json.Unmarshal(ev.Data, &b) == nil && b.Reason != "" {
				out = append(out, b.Address+" "+b.Reason+" "+strings.Join(b.Interfaces, ","))
			}
		default:
			return out
		}
	}
}

func (r *bhRig) said(t *testing.T, when string, want ...string) {
	t.Helper()
	if got := bhSaid(r.e); !slices.Equal(got, want) {
		t.Fatalf("%s: events %q, want %q", when, got, want)
	}
}

func bhText(ifs, neighbors string) string {
	if ifs == "" {
		ifs = `a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
 b { driver afpacket; address 10.0.1.1/24; address 2001:db8:b::1/64; }`
	}
	return `interfaces { ` + ifs + ` }
routing { table main { } table blue { }
 bgp { local-as 65001; router-id 10.0.0.1; ` + neighbors + ` } }`
}

const (
	bhPeerA  = `neighbor 10.0.0.2 { peer-as 65002; }`
	bhHeldA  = "main 10.0.0.2 link down on a"
	bhHoldA  = "main 10.0.0.2 a is up, in hold-up"
	bhSaidA  = "10.0.0.2 held: link down on a a"
	bhFreedA = "10.0.0.2 hold released a"
)

// A directly connected neighbor is held while every link of it is lost, eBGP
// or iBGP, and released when routing uses one again; a multihop neighbor
// sourced from the lost link never is. One event per hold and per release.
func TestBGPHoldLossAndRecovery(t *testing.T) {
	r := bhBoot(t, bhText("", bhPeerA+`
 neighbor 10.0.1.2 { peer-as 65001; }
 neighbor 192.0.2.9 { peer-as 65009; local-address 10.0.0.1; }`))
	r.set(nil)
	r.want(t, "all up")
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	r.want(t, "a down", bhHeldA)
	r.set(map[string]runner.OperLink{"a": bhCarrier}) // still down
	r.want(t, "a still down", bhHeldA)
	r.said(t, "a down", bhSaidA)
	r.set(nil)
	r.want(t, "a back")
	r.set(map[string]runner.OperLink{"b": bhLost(runner.OperReasonAdminDown)})
	r.want(t, "b down", "main 10.0.1.2 link down on b")
	r.set(map[string]runner.OperLink{"a": bhLost(runner.OperReasonMinLinks), "b": bhLost(runner.OperReasonDisconnected)})
	// A bond with too few members is said as `show interfaces` says it.
	r.want(t, "both down", "main 10.0.0.2 a below min-links", "main 10.0.1.2 link down on b")
	r.set(nil)
	r.want(t, "both back")
	r.said(t, "the whole run", bhSaidA, bhFreedA, "10.0.1.2 held: link down on b b",
		"10.0.0.2 held: a below min-links a", bhFreedA, "10.0.1.2 hold released b")
}

// A link that reads up again is not used until its up hold ends, however
// long damping makes it: the neighbor stays held through the hold, and
// through another loss inside it, and nothing is said in between.
func TestBGPHoldThroughUpHold(t *testing.T) {
	r := bhBoot(t, bhText("", bhPeerA))
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	r.set(map[string]runner.OperLink{"a": bhHoldUp})
	r.want(t, "in the up hold", bhHoldA)
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	r.want(t, "down again in the hold", bhHeldA)
	r.set(map[string]runner.OperLink{"a": bhHoldUp})
	r.want(t, "in the hold again", bhHoldA)
	r.said(t, "down, up, down, up", bhSaidA)
	if r.ever != 1 {
		t.Fatalf("%d neighbors held at once", r.ever)
	}
	r.set(nil)
	r.want(t, "eligible")
	r.said(t, "eligible", bhSaidA, bhFreedA)
}

// A link that is not eligible for a reason that says nothing of it now (a
// read that failed, a restart's grace, a device that is absent or bound to
// another table for a moment) decides nothing: a neighbor that was not held
// is not, and one that was stays so until a link is eligible.
func TestBGPHoldUncertain(t *testing.T) {
	unknown := []runner.OperReason{runner.OperReasonUnreadable, runner.OperReasonUnverified, runner.OperReasonRestarting,
		runner.OperReasonStale, runner.OperReasonNotPresent, runner.OperReasonNotOpen, runner.OperReasonIdentityUncertain,
		runner.OperReasonHoldDown, runner.OperReasonUnsupported, runner.OperReasonNone}
	r := bhBoot(t, bhText("", bhPeerA))
	for _, why := range unknown {
		r.set(map[string]runner.OperLink{"a": bhLost(why)})
		r.want(t, "healthy, then "+why.String())
	}
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	for _, why := range unknown {
		r.set(map[string]runner.OperLink{"a": bhLost(why)})
		r.want(t, "held, then "+why.String(), bhHeldA)
	}
	r.set(map[string]runner.OperLink{"a": bhHoldUp}) // recovering
	r.set(map[string]runner.OperLink{"a": bhUnknown})
	r.want(t, "recovering, then unreadable", bhHoldA)
	// Absent, and bound to another table: what a commit's steps and a port
	// restart leave for a moment.
	eff := r.e.active.Load().Effective
	feed := func(when string, edit func(rib.Links)) {
		r.e.mu.Lock()
		links := rib.Links{}
		for lif, l := range r.e.operFed {
			links[lif] = l
		}
		edit(links)
		r.e.operFed = links
		r.e.bgpHoldSyncLocked(eff)
		r.e.mu.Unlock()
		r.want(t, when, bhHoldA)
	}
	feed("absent", func(l rib.Links) { delete(l, bhA) })
	feed("bound elsewhere", func(l rib.Links) { l[bhA] = rib.Link{Table: "blue", Eligible: true} })
	r.set(nil)
	r.want(t, "eligible")
	r.e.mu.Lock()
	links := rib.Links{bhB: r.e.operFed[bhB]}
	r.e.operFed = links
	r.e.bgpHoldSyncLocked(eff)
	r.e.mu.Unlock()
	r.want(t, "healthy, then absent")
	r.said(t, "one hold, one release", bhSaidA, bhFreedA)
}

// The rule, as the table at the top of bgphold.go has it: per attachment,
// what the links say, and whether the neighbor was held.
func TestDecideHold(t *testing.T) {
	u, in, lost, up := linkUnknown, linkInUse, linkLost, linkUpHold
	for _, c := range []struct {
		name         string
		was          bool
		links        []linkState
		held, upHold bool
	}{
		{"no link at all, not held before", false, nil, false, false},
		{"no link at all, held before", true, []linkState{}, false, false},
		{"a link of it is one routing uses", false, []linkState{in}, false, false},
		{"one in use among lost ones", true, []linkState{lost, in, up}, false, false},
		{"one in use, held before", true, []linkState{in}, false, false},
		{"every link read down", false, []linkState{lost, lost}, true, false},
		{"every link in its up hold", false, []linkState{up}, true, true},
		{"read down and in the up hold", false, []linkState{lost, up}, true, false},
		{"nothing known, not held before", false, []linkState{u}, false, false},
		{"nothing known, held before", true, []linkState{u}, true, false},
		{"one lost, one unknown, not held before", false, []linkState{lost, u}, false, false},
		{"one lost, one unknown, held before", true, []linkState{lost, u}, true, false},
		{"one in its up hold, one unknown, held before", true, []linkState{up, u}, true, false},
	} {
		if held, upHold := decideHold(c.was, c.links); held != c.held || upHold != c.upHold {
			t.Errorf("%s: held %v upHold %v, want %v %v", c.name, held, upHold, c.held, c.upHold)
		}
	}
}

// Which reasons say a link is lost.
func TestOperReasonLost(t *testing.T) {
	lost := map[runner.OperReason]bool{runner.OperReasonCarrier: true, runner.OperReasonAdminDown: true,
		runner.OperReasonDormant: true, runner.OperReasonTesting: true, runner.OperReasonLowerLayerDown: true,
		runner.OperReasonGone: true, runner.OperReasonDisconnected: true, runner.OperReasonLACP: true,
		runner.OperReasonMinLinks: true, runner.OperReasonHoldUp: true}
	for why := runner.OperReasonNone; why <= runner.OperReasonMinLinks; why++ {
		if why.Lost() != lost[why] {
			t.Errorf("%s: Lost %v", why, why.Lost())
		}
	}
}

// What a session depends on: the interfaces that own its source and carry
// its peer's subnet, in its table.
func TestBGPHoldScope(t *testing.T) {
	down := func(devs ...string) map[string]runner.OperLink {
		st := map[string]runner.OperLink{}
		for _, d := range devs {
			st[d] = bhCarrier
		}
		return st
	}
	t.Run("link-follow disable", func(t *testing.T) {
		r := bhBoot(t, bhText(`a { driver afpacket; address 10.0.0.1/24; link-follow disable; }
 b { driver afpacket; address 10.0.1.1/24; }`, bhPeerA))
		r.set(down("a"))
		r.want(t, "a down, not followed")
	})
	t.Run("sourced from another link", func(t *testing.T) {
		r := bhBoot(t, bhText("", `neighbor 10.0.0.2 { peer-as 65002; local-address 10.0.1.1; }`))
		r.set(down("a", "b"))
		r.want(t, "both down")
	})
	t.Run("one subnet on two links", func(t *testing.T) {
		r := bhBoot(t, bhText(`a { driver afpacket; address 10.0.0.1/24; }
 b { driver afpacket; address 10.0.0.3/24; }`, `neighbor 10.0.0.2 { peer-as 65002; local-address 10.0.0.3; }`))
		r.set(down("a")) // carries the subnet, does not own the source
		r.want(t, "a down")
		r.set(down("b"))
		r.want(t, "b down", "main 10.0.0.2 link down on b")
	})
	t.Run("two neighbors on one port, and a second table", func(t *testing.T) {
		r := bhBoot(t, bhText(`a { driver afpacket; address 10.0.0.1/24; }
 b { driver afpacket; table blue; address 10.0.1.1/24; }`, bhPeerA+`
 neighbor 10.0.0.3 { peer-as 65001; }
 neighbor 10.0.1.2 { peer-as 65003; table blue; }
 neighbor 10.0.1.5 { peer-as 65005; local-address 10.0.1.1; }`))
		r.set(down("a"))
		r.want(t, "a down", bhHeldA, "main 10.0.0.3 link down on a")
		r.set(down("b"))
		r.want(t, "b down", "blue 10.0.1.2 link down on b")
	})
	t.Run("a VLAN unit follows its port", func(t *testing.T) {
		text := func(vlan string) string {
			return bhText(`a { driver afpacket; address 10.0.0.1/24; `+vlan+` }
 b { driver afpacket; address 10.0.1.1/24; }`, `neighbor 10.0.2.2 { peer-as 65002; }`)
		}
		r := bhBoot(t, text(""))
		if err := r.commit(text("vlan 100 { address 10.0.2.1/24; }")); err != nil {
			t.Fatal(err)
		}
		r.set(down("b"))
		r.want(t, "b down")
		r.set(down("a"))
		r.want(t, "a down", "main 10.0.2.2 link down on a.100")
	})
	t.Run("an irb unit follows its members", func(t *testing.T) {
		bgp := `routing { bgp { local-as 65001; router-id 10.50.0.1; neighbor 10.50.0.2 { peer-as 65002; } }`
		r := bhHook(irbPairRigOf(t, func(bound bool) string {
			return replaceOnce(t, irbPairOf(bound), "routing {", bgp)
		}))
		r.set(down("a")) // irb.5's member
		r.want(t, "a down")
		r.set(map[string]runner.OperLink{"b": bhUnknown})
		r.want(t, "its member unreadable")
		r.set(down("b")) // irb.0's last member
		r.want(t, "b down", "main 10.50.0.2 link down on irb.0")
		r.set(map[string]runner.OperLink{"b": bhUnknown})
		r.want(t, "its member unreadable, held", "main 10.50.0.2 link down on irb.0")
		r.set(nil)
		r.want(t, "b back")
	})
	t.Run("an IPv6 link-local peer", func(t *testing.T) {
		eff, err := config.Parse("t", bhText(`a { driver afpacket; address 10.0.0.1/24; address fe80::1/64; }`, ""))
		if err != nil {
			t.Fatal(err)
		}
		ip := netip.MustParseAddr
		if ifs := bgpAttachments(addrOwnersOf(eff), "main", ip("fe80::2"), ip("fe80::1")); ifs != nil {
			t.Fatalf("followed on %v", ifs)
		}
		if ifs := bgpAttachments(addrOwnersOf(eff), "main", ip("10.0.0.2"), ip("10.0.0.1")); !slices.Equal(ifs, []config.LogicalIf{bhA}) {
			t.Fatalf("10.0.0.2: %v", ifs)
		}
	})
}

// bhFlip is a view that reads a down for its first n samples and up after:
// a loss that a commit's steps see and that is over when they are done.
func bhFlip(n int) func() func(config.LogicalIf) runner.OperLink {
	return func() func(config.LogicalIf) runner.OperLink {
		st := map[string]runner.OperLink{}
		if n > 0 {
			n--
			st["a"] = bhCarrier
		}
		return bhView(st)()
	}
}

// A commit decides nothing while it is applied, and once when it stands or
// has been undone, from what stands then.
func TestBGPHoldCommit(t *testing.T) {
	text := bhText("", bhPeerA)
	view := func(r *bhRig, v func() func(config.LogicalIf) runner.OperLink) {
		r.e.mu.Lock()
		r.e.operLinksOf = v
		r.e.mu.Unlock()
	}
	rejected := func(t *testing.T, r *bhRig, text string) {
		t.Helper()
		if err := r.commit(acBadGeo + text); err == nil || !strings.Contains(err.Error(), "geoip") {
			t.Fatalf("commit: %v", err)
		}
	}
	other := replaceOnce(t, text, "table main { }", "table main { route 198.51.100.0/24 { next-hop 10.0.1.9; } }")
	t.Run("a loss during a rejected commit, still down after", func(t *testing.T) {
		r := bhBoot(t, text)
		view(r, bhView(map[string]runner.OperLink{"a": bhCarrier})) // read first by the commit
		rejected(t, r, other)
		r.want(t, "after the rejected commit", bhHeldA)
		r.said(t, "after the rejected commit", bhSaidA)
	})
	t.Run("a loss during a rejected commit, back by its end", func(t *testing.T) {
		r := bhBoot(t, text)
		view(r, bhFlip(1))
		rejected(t, r, other)
		r.set(nil)
		r.want(t, "after the rejected commit")
		r.said(t, "after the rejected commit")
		if r.ever != 0 {
			t.Fatal("held while the commit was applied")
		}
	})
	t.Run("a loss during a commit that stands", func(t *testing.T) {
		r := bhBoot(t, text)
		view(r, bhView(map[string]runner.OperLink{"a": bhCarrier}))
		if err := r.commit(other); err != nil {
			t.Fatal(err)
		}
		r.want(t, "after the commit", bhHeldA)
	})
	t.Run("an unrelated commit while held", func(t *testing.T) {
		r := bhBoot(t, text)
		r.set(map[string]runner.OperLink{"a": bhCarrier})
		if err := r.commit(other); err != nil {
			t.Fatal(err)
		}
		rejected(t, r, text)
		r.want(t, "after the commits", bhHeldA)
		r.said(t, "after the commits", bhSaidA)
	})
	t.Run("the held neighbor removed, added and changed", func(t *testing.T) {
		r := bhBoot(t, text)
		r.set(map[string]runner.OperLink{"a": bhCarrier})
		for _, step := range []struct {
			text string
			want []string
		}{
			{bhText("", `neighbor 10.0.1.2 { peer-as 65003; }`), nil},
			{text, []string{bhHeldA}},
			{bhText("", `neighbor 10.0.0.2 { peer-as 65009; max-prefix 10; }`), []string{bhHeldA}},
			{bhText("", `neighbor 10.0.0.2 { peer-as 65009; local-address 10.0.1.1; }`), nil}, // no longer on a
		} {
			if err := r.commit(step.text); err != nil {
				t.Fatal(err)
			}
			r.want(t, "after "+step.text, step.want...)
		}
		// Removed is not released; added back is held anew; sourced
		// elsewhere is released.
		r.said(t, "the commits", bhSaidA, bhSaidA, bhFreedA)
	})
	t.Run("a rejected irb membership move", func(t *testing.T) {
		bgp := `routing { bgp { local-as 65001; router-id 10.50.0.1; neighbor 10.50.0.2 { peer-as 65002; } }`
		with := func(s string) string { return replaceOnce(t, s, "routing {", bgp) }
		r := bhHook(irbPairRigOf(t, func(bound bool) string { return with(irbPairOf(bound)) }))
		// b leaves bd1 (irb.0's only member) for bd2, in a commit that
		// cannot apply: irb.0 has no member for some of its steps.
		moved := replaceOnce(t, with(irbPairBound()), "b { driver afpacket; bridge-domain bd1; }", "b { driver afpacket; bridge-domain bd2; }")
		rejected(t, r, replaceOnce(t, moved, "10.60.0.1/24", "10.60.0.1/23"))
		r.want(t, "after the rejected move")
		if r.ever != 0 || len(bhSaid(r.e)) != 0 {
			t.Fatalf("held during the rejected move: %d, events %q", r.ever, bhSaid(r.e))
		}
		// The move itself: irb.0 has no member, which is decisive.
		if err := r.commit(moved); err != nil {
			t.Fatal(err)
		}
		r.want(t, "after the move", "main 10.50.0.2 link down on irb.0")
	})
}

// No other route to a neighbor keeps it from being held: a session cannot
// run from an address on an interface that is down. A static /32 or /128 to
// it over the other port, an agent's route, a default: held all the same,
// and their coming and going decides nothing.
func TestBGPHoldWhateverOtherRoutes(t *testing.T) {
	peers := bhPeerA + ` neighbor 2001:db8:a::2 { peer-as 65002; }`
	base := bhText("", peers)
	held6 := "main 2001:db8:a::2 link down on a"
	with := replaceOnce(t, base, "table main { }", `table main { route 10.0.0.2/32 { next-hop 10.0.1.2; }
 route 2001:db8:a::2/128 { next-hop 2001:db8:b::2; } route 0.0.0.0/0 { next-hop 10.0.1.2; } }`)
	r := bhBoot(t, with)
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	r.want(t, "a down, with static routes to both over b", bhHeldA, held6)
	if err := r.e.RegisterEphemeral("agent", 30, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.e.EphemeralApplyTable("agent", "main", []EphemeralRoute{{Prefix: netip.MustParsePrefix("10.0.0.2/32"), NextHop: netip.MustParseAddr("10.0.1.2")}}); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{base, with} {
		if err := r.commit(text); err != nil {
			t.Fatal(err)
		}
		r.want(t, "after a commit of the routes", bhHeldA, held6)
	}
	r.said(t, "one hold each", bhSaidA, "2001:db8:a::2 held: link down on a a")
	r.set(nil)
	r.want(t, "a back")
}

// A speaker that refuses is asked again by a timer, with nothing else to
// decide in between, until it is in line; and a hold reversed at once leaves
// nothing held.
func TestBGPHoldRetry(t *testing.T) {
	// Not in parallel with any other test: the retry's waits are the package's.
	defer func(min, max time.Duration) { bgpHoldRetryMin, bgpHoldRetryMax = min, max }(bgpHoldRetryMin, bgpHoldRetryMax)
	bgpHoldRetryMin, bgpHoldRetryMax = 20*time.Millisecond, 50*time.Millisecond
	r := bhBoot(t, bhText("", bhPeerA))
	r.mu.Lock()
	r.fail = 3
	r.mu.Unlock()
	start := time.Now()
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	r.want(t, "refused")
	vrWait(t, "the hold retried until taken", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return slices.Equal(r.held, []string{bhHeldA})
	})
	// 20 ms, 40 ms, 50 ms: the wait doubles to its ceiling.
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Fatalf("taken after %v: the retries did not back off", d)
	}
	timer := func() *time.Timer {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		return r.e.bgpHoldRetry
	}
	if timer() != nil {
		t.Fatal("a retry is still set with the speaker in line")
	}
	r.said(t, "one hold however often it was retried", bhSaidA)
	// The release refused, then the link lost again and back at once.
	r.mu.Lock()
	r.fail = 1
	r.mu.Unlock()
	r.set(nil)
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	r.set(nil)
	r.want(t, "reversed")
	if timer() != nil {
		t.Fatal("a retry is still set after a call that was taken")
	}
}

// An engine closed with a retry pending leaves no timer of the hold behind:
// the pending one is stopped, never fires, and asks its speakers nothing
// more.
func TestBGPHoldCloseWithRetryPending(t *testing.T) {
	// Not in parallel with any other test: the retry's waits are the package's.
	defer func(min, max time.Duration) { bgpHoldRetryMin, bgpHoldRetryMax = min, max }(bgpHoldRetryMin, bgpHoldRetryMax)
	bgpHoldRetryMin, bgpHoldRetryMax = 100*time.Millisecond, 100*time.Millisecond
	r := bhBoot(t, bhText("", bhPeerA))
	r.mu.Lock()
	r.fail = -1
	r.mu.Unlock()
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	r.e.mu.Lock()
	pending := r.e.bgpHoldRetry
	r.e.mu.Unlock()
	if pending == nil {
		t.Fatal("no retry set after a refusal")
	}
	r.e.Close()
	r.e.mu.Lock()
	left := r.e.bgpHoldRetry
	r.e.mu.Unlock()
	// Stopped by Close: Stop on a timer that was still running reports true.
	if running := pending.Stop(); left != nil || running {
		t.Fatalf("after Close: the engine's timer is %v (want none), and the pending one was still running: %v", left, running)
	}
	r.mu.Lock()
	calls := r.calls
	r.mu.Unlock()
	time.Sleep(250 * time.Millisecond)
	r.mu.Lock()
	after := r.calls
	r.mu.Unlock()
	if after != calls {
		t.Fatalf("after Close: %d more calls", after-calls)
	}
}

// A neighbor that a commit leaves in its speaker keeps the source it was
// added with, whatever the commit's plan would source it from now: a second
// address of its subnet on another interface, which another neighbor is
// sourced from and which sorts first, does not make that interface its
// link. With that interface down, nothing is held and nothing is said.
func TestBGPHoldSurvivorKeepsItsSource(t *testing.T) {
	text := func(b, more string) string {
		return bhText(`a { driver afpacket; address 10.0.0.5/24; }
 b { driver afpacket; address 10.0.1.1/24; `+b+` }`, bhPeerA+more)
	}
	r := bhBoot(t, text("", ""))
	// The first commit starts the speaker, with A sourced from a.
	if err := r.commit(text("", ` neighbor 10.0.1.2 { peer-as 65003; }`)); err != nil {
		t.Fatal(err)
	}
	r.e.mu.Lock()
	src, ok := r.e.bgpMgrs["main"].AddedSource(netip.MustParseAddr("10.0.0.2"))
	r.e.mu.Unlock()
	if !ok || src != netip.MustParseAddr("10.0.0.5") {
		t.Fatalf("A is sourced from %v (%v)", src, ok)
	}
	r.set(map[string]runner.OperLink{"b": bhCarrier})
	r.want(t, "b down", "main 10.0.1.2 link down on b")
	if err := r.commit(text("address 10.0.0.3/24;", ` neighbor 10.0.1.2 { peer-as 65003; } neighbor 10.0.0.7 { peer-as 65007; local-address 10.0.0.3; }`)); err != nil {
		t.Fatal(err)
	}
	r.want(t, "after the commit", "main 10.0.0.7 link down on b", "main 10.0.1.2 link down on b")
	r.said(t, "after the commit", "10.0.1.2 held: link down on b b", "10.0.0.7 held: link down on b b")
}

// bhLogs counts the engine's warnings of a speaker that is not in line.
type bhLogs struct {
	slog.Handler
	n atomic.Int32
}

func (h *bhLogs) Handle(ctx context.Context, r slog.Record) error {
	if strings.Contains(r.Message, "the speaker is not in line yet") {
		h.n.Add(1)
	}
	return nil
}

// A speaker that keeps refusing is logged once for each wait of the retry,
// however many syncs of the links meet the same refusal in between.
func TestBGPHoldRefusalLoggedOncePerWait(t *testing.T) {
	// Not in parallel with any other test: the retry's waits are the package's.
	defer func(min, max time.Duration) { bgpHoldRetryMin, bgpHoldRetryMax = min, max }(bgpHoldRetryMin, bgpHoldRetryMax)
	bgpHoldRetryMin, bgpHoldRetryMax = 300*time.Millisecond, 10*time.Second
	r := bhBoot(t, bhText("", bhPeerA))
	logs := &bhLogs{Handler: slog.Default().Handler()}
	r.e.mu.Lock()
	r.e.bgpLog = slog.New(logs)
	r.e.mu.Unlock()
	r.mu.Lock()
	r.fail = -1
	r.mu.Unlock()
	for range 5 {
		r.set(map[string]runner.OperLink{"a": bhCarrier})
	}
	if n := logs.n.Load(); n != 1 {
		t.Fatalf("%d warnings for one refusal met by five syncs", n)
	}
	vrWait(t, "the retry's own warning", func() bool { return logs.n.Load() == 2 })
	for range 5 {
		r.set(map[string]runner.OperLink{"a": bhCarrier})
	}
	if n := logs.n.Load(); n != 2 {
		t.Fatalf("%d warnings after the first retry and five more syncs", n)
	}
}

// A retry timer that has fired and waits for the engine's lock while the
// speaker takes a call (which ends it) and refuses the next (which sets
// another) does nothing when it gets the lock: the timer that is set stays
// set, and nothing is asked of the speaker on its behalf.
func TestBGPHoldRetryTimerClearsOnlyItself(t *testing.T) {
	// Not in parallel with any other test: the retry's waits are the package's.
	defer func(min, max time.Duration) { bgpHoldRetryMin, bgpHoldRetryMax = min, max }(bgpHoldRetryMin, bgpHoldRetryMax)
	bgpHoldRetryMin, bgpHoldRetryMax = 100*time.Millisecond, time.Hour
	r := bhBoot(t, bhText("", bhPeerA))
	r.mu.Lock()
	r.fail = -1
	r.mu.Unlock()
	// What the first timer does, as it does it: that it fired while the
	// lock was held here, and that it then found itself replaced.
	trace := make(chan string, 4)
	heard := func(want string) {
		t.Helper()
		select {
		case got := <-trace:
			if got != want {
				t.Fatalf("the timer said %q, want %q", got, want)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("the timer never said %q", want)
		}
	}
	r.e.mu.Lock()
	r.e.bgpHoldRetryTrace = func(what string) { trace <- what }
	r.e.bgpHoldRetryLocked("refused") // a call the speaker refused: the first timer
	first := r.e.bgpHoldRetry
	r.e.bgpHoldRetryTrace = nil // the first timer's alone
	heard("fired")              // and it waits for the lock
	r.e.bgpHoldRetryLocked("")  // a call the speaker took
	bgpHoldRetryMin = time.Hour
	r.e.bgpHoldRetryLocked("refused") // and one it refused
	second := r.e.bgpHoldRetry
	r.mu.Lock()
	calls := r.calls
	r.mu.Unlock()
	r.e.mu.Unlock()
	heard("replaced") // the first timer's turn, taken
	r.e.mu.Lock()
	now := r.e.bgpHoldRetry
	r.e.mu.Unlock()
	r.mu.Lock()
	after := r.calls
	r.mu.Unlock()
	if first == nil || second == nil || first == second {
		t.Fatalf("timers %p and %p", first, second)
	}
	if now != second || after != calls {
		t.Fatalf("the timer that fired first left %p set (want %p) and asked the speaker %d times", now, second, after-calls)
	}
}

// The bit that stands in when the links say nothing is that of the
// attachments it was decided over. A neighbor held over a, whose session a
// commit then makes depend on a and b, is decided from nothing: with neither
// link known, it is not held.
func TestBGPHoldOtherAttachmentsDecideAnew(t *testing.T) {
	text := func(b string) string {
		return bhText(`a { driver afpacket; address 10.0.0.1/24; }
 b { driver afpacket; address 10.0.1.1/24; `+b+` }`, bhPeerA)
	}
	r := bhBoot(t, text(""))
	r.set(map[string]runner.OperLink{"a": bhCarrier})
	r.set(map[string]runner.OperLink{"a": bhUnknown, "b": bhUnknown})
	r.want(t, "a lost, then unknown", bhHeldA)
	if err := r.commit(text("address 10.0.0.1/24;")); err != nil {
		t.Fatal(err)
	}
	r.want(t, "its session now over a and b, neither known")
	r.set(map[string]runner.OperLink{"a": bhCarrier, "b": bhHoldUp})
	r.want(t, "both lost", "main 10.0.0.2 link down on a, b")
}

// The automatic source of a neighbor on a subnet that two interfaces carry
// is the same at every plan: the first interface by name, a port before its
// VLAN units, those by id. Maps were walked in their own order, and gave the
// other interface now and then.
func TestBGPAutomaticSourceIsTheSameEveryTime(t *testing.T) {
	cfg, err := config.Parse("t", bhText(`b { driver afpacket; address 10.0.0.3/24; vlan 20 { address 10.0.5.9/24; } vlan 10 { address 10.0.5.1/24; } }
 a { driver afpacket; address 10.0.0.1/24; }
 c { driver afpacket; address 10.0.0.1/25; address 10.0.5.7/24; }`, bhPeerA+` neighbor 10.0.5.2 { peer-as 65005; }`))
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24"), netip.MustParsePrefix("10.0.5.1/24")}
	for i := range 200 {
		if src, ok := connectedSourceFor(cfg, ip("10.0.0.2"), "main"); !ok || src != ip("10.0.0.1") {
			t.Fatalf("plan %d: 10.0.0.2 sourced from %v", i, src)
		}
		// b before c, and b's unit 10 before its unit 20. And 10.0.0.1,
		// which a and c both have, is listened on as a's (/24).
		if src, ok := connectedSourceFor(cfg, ip("10.0.5.2"), "main"); !ok || src != ip("10.0.5.1") {
			t.Fatalf("plan %d: 10.0.5.2 sourced from %v", i, src)
		}
		if got := bgpPlan(cfg)["main"].listenNets; !slices.Equal(got, want) {
			t.Fatalf("plan %d: listens %v, want %v", i, got, want)
		}
	}
}

// A held neighbor is decided with the source it was held with, at every sync
// of the links: what would be planned for it now is not asked. A is sourced
// from a's address and stays so when a commit puts a lower address of its
// subnet on b for another neighbor; a lost, A is held, and stays held though
// the speaker, asked now, would source it from b's address, whose link is up.
func TestBGPHoldKeepsTheSourceItWasHeldWith(t *testing.T) {
	text := func(b, more string) string {
		return bhText(`a { driver afpacket; address 10.0.0.5/24; }
 b { driver afpacket; address 10.0.1.1/24; `+b+` }`, bhPeerA+more)
	}
	r := bhBoot(t, text("", ""))
	if err := r.commit(text("", ` neighbor 10.0.1.2 { peer-as 65003; }`)); err != nil { // starts the speaker
		t.Fatal(err)
	}
	if err := r.commit(text("address 10.0.0.3/24;", ` neighbor 10.0.1.2 { peer-as 65003; } neighbor 10.0.0.7 { peer-as 65007; local-address 10.0.0.3; }`)); err != nil {
		t.Fatal(err)
	}
	for range 50 {
		r.set(map[string]runner.OperLink{"a": bhCarrier})
		r.want(t, "a down", bhHeldA)
	}
	r.said(t, "one hold", bhSaidA)
	r.set(nil)
	r.want(t, "a back")
}

// A neighbor that is released is added with the source its hold was decided
// with. A is sourced from a's 10.0.0.5; a commit puts 10.0.0.3/25 on b for
// another neighbor, which the speaker, left to choose, would source A from
// too. Both links lost and only a back: A is released for a, and the speaker
// is given it with a's address, so it is not held again for b at the next
// sync.
func TestBGPHoldReleasesWithTheSourceItDecidedWith(t *testing.T) {
	text := func(b, more string) string {
		return bhText(`a { driver afpacket; address 10.0.0.5/24; }
 b { driver afpacket; address 10.0.1.1/24; `+b+` }`, bhPeerA+more)
	}
	r := bhBoot(t, text("", ""))
	if err := r.commit(text("", ` neighbor 10.0.1.2 { peer-as 65003; }`)); err != nil { // starts the speaker
		t.Fatal(err)
	}
	if err := r.commit(text("address 10.0.0.3/25;", ` neighbor 10.0.1.2 { peer-as 65003; } neighbor 10.0.0.7 { peer-as 65007; local-address 10.0.0.3; }`)); err != nil {
		t.Fatal(err)
	}
	source := func() (netip.Addr, bool) {
		r.e.mu.Lock()
		defer r.e.mu.Unlock()
		return r.e.bgpMgrs["main"].AddedSource(netip.MustParseAddr("10.0.0.2"))
	}
	onB := []string{"main 10.0.0.7 link down on b", "main 10.0.1.2 link down on b"}
	r.set(map[string]runner.OperLink{"a": bhCarrier, "b": bhCarrier})
	r.want(t, "both down", append([]string{bhHeldA}, onB...)...)
	if src, ok := source(); ok {
		t.Fatalf("A held, and in the speaker with %v", src)
	}
	for range 5 {
		r.set(map[string]runner.OperLink{"b": bhCarrier})
		r.want(t, "a back, b down", onB...)
	}
	if src, ok := source(); !ok || src != netip.MustParseAddr("10.0.0.5") {
		t.Fatalf("A released for a, and added with %v (%v)", src, ok)
	}
	r.said(t, "A held once and released once", bhSaidA, "10.0.0.7 held: link down on b b", "10.0.1.2 held: link down on b b", bhFreedA)
}

// The planned automatic source of a neighbor is the first of its table's
// listens (in address order) whose subnet has the neighbor in it, over the
// layouts where that is not the first address configured.
func TestBGPPlannedSource(t *testing.T) {
	auto := `neighbor 10.0.0.2 { peer-as 65002; }`
	other := ` neighbor 10.0.0.7 { peer-as 65007; local-address 10.0.0.3; }`
	for _, c := range []struct {
		name, ifs, neighbors, want string
		listens                    []string
	}{
		{"two addresses on one interface, another neighbor on the lower", `a { driver afpacket; address 10.0.0.5/24; address 10.0.0.3/24; }`, auto + other, "10.0.0.3", []string{"10.0.0.3/24", "10.0.0.5/24"}},
		{"the same, configured in the other order", `a { driver afpacket; address 10.0.0.3/24; address 10.0.0.5/24; }`, auto + other, "10.0.0.3", []string{"10.0.0.3/24"}},
		{"two addresses on one interface, alone: the first configured", `a { driver afpacket; address 10.0.0.5/24; address 10.0.0.3/24; }`, auto, "10.0.0.5", []string{"10.0.0.5/24"}},
		{"two interfaces on one subnet: the first by name", `b { driver afpacket; address 10.0.0.1/24; }
 a { driver afpacket; address 10.0.0.3/24; }`, auto, "10.0.0.3", []string{"10.0.0.3/24"}},
		{"a /25 inside a /24, another neighbor on it", `a { driver afpacket; address 10.0.0.5/24; }
 b { driver afpacket; address 10.0.0.3/25; }`, auto + other, "10.0.0.3", []string{"10.0.0.3/25", "10.0.0.5/24"}},
		{"a /25 the neighbor is not in", `a { driver afpacket; address 10.0.0.5/24; }
 b { driver afpacket; address 10.0.0.130/25; }`, auto + ` neighbor 10.0.0.200 { peer-as 65007; local-address 10.0.0.130; }`, "10.0.0.5", []string{"10.0.0.5/24", "10.0.0.130/25"}},
		{"its own local-address", `a { driver afpacket; address 10.0.0.5/24; address 10.0.0.3/24; }`, `neighbor 10.0.0.2 { peer-as 65002; local-address 10.0.0.5; }` + other, "10.0.0.5", []string{"10.0.0.3/24", "10.0.0.5/24"}},
		{"another neighbor's local-address on another subnet", `a { driver afpacket; address 10.0.0.5/24; }
 b { driver afpacket; address 10.0.1.1/24; }`, auto + ` neighbor 10.0.1.2 { peer-as 65007; local-address 10.0.1.1; }`, "10.0.0.5", []string{"10.0.0.5/24", "10.0.1.1/24"}},
	} {
		cfg, err := config.Parse("t", bhText(c.ifs, c.neighbors))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		inst := bgpPlan(cfg)["main"]
		var listens []string
		for _, l := range inst.listenNets {
			listens = append(listens, l.String())
		}
		peer := netip.MustParseAddr("10.0.0.2")
		// The speaker's own rule, asked of the same listens.
		var first netip.Addr
		for _, l := range inst.listenNets {
			if l.Contains(peer) {
				first = l.Addr()
				break
			}
		}
		if n := cfg.Routing.BGP.Neighbors[peer]; n.LocalAddress.IsValid() {
			first = n.LocalAddress
		}
		if got := inst.sources[peer]; got != netip.MustParseAddr(c.want) || got != first || !slices.Equal(listens, c.listens) {
			t.Errorf("%s: planned %v (the first listen is %v, listens %v), want %s and %v", c.name, got, first, listens, c.want, c.listens)
		}
	}
}
