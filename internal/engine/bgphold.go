package engine

// Link hold (issue #40): a BGP session to a directly connected neighbor does
// not stay up, or come up, over a link routing is not using. A neighbor whose
// links are all lost is held: it is absent from the running speaker
// (bgp.Manager.SetHeld), so its session and its routes are gone at once, and
// nothing connects or is accepted until routing uses a link of it again. It
// is IOS's `bgp fast-external-fallover`, on by default, for iBGP too when the
// session depends on the link, with the session kept down for as long as the
// link is.
//
// The decision is a function of what is so now, and one bit kept per
// neighbor (was it held), which only stands in when the links say nothing:
//
//	not directly connected                              never held
//	a link of it is one routing uses                    allow
//	(`link-follow disable` reads so)
//	every link was read down, or is in its up hold      hold
//	anything else (unreadable, absent, restarting)      as it was
//
// No other route to the neighbor changes that. As on a hardware router, a
// session cannot run from an address on an interface that is down, whatever
// way there is to its peer. A neighbor that is meant to survive the loss of
// one link is sourced from a loopback (`local-address`): it is then not
// directly connected, and never held. Or its interface has `link-follow
// disable`.
//
// It is decided again wherever one of its inputs may have changed: when the
// RIB is given the links (feedConnectedLocked), after a commit, and when the
// speakers are started or reconciled. A commit decides nothing while it is
// applied: once, when it stands or has been undone, from what stands then
// (bgpHoldWait).
//
// Deciding and enforcing are two steps. Deciding is cheap and asks nothing
// of a speaker. Enforcing deletes a neighbor from its speaker, which drops
// every path it sent and takes seconds with a full table. Forwarding does
// not wait for that: when the links are fed, the hold is decided and the
// speakers are told what is held (so that none adds such a neighbor), and
// the enforcement is rung (bgpHoldRing). It runs once the caller has handed
// the link's own route changes to the workers and released the engine's
// lock: the connected and static routes of a lost link leave the FIBs, and
// a floating route moves to its backup, before the neighbor is removed. For
// that moment the neighbor is still in its speaker, with a session that its
// link has already ended.
//
// Whether a neighbor is directly connected follows from the address its
// session is sourced from, and one function says what that is:
// bgpSourceAfter.
//
// The neighbors are keyed by table and address, as BFD sessions are.

import (
	"cmp"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// peerKey is a BGP neighbor by its table and address.
type peerKey = bfdKey

// bgpHold is what the last decision left of one directly connected neighbor.
type bgpHold struct {
	// ifs are its attachments (bgpAttachments). The bit is theirs: with
	// others, the neighbor is decided from nothing.
	ifs  []config.LogicalIf
	held bool
	// why is the reason a held neighbor is shown with: "link down on a",
	// "bond0 below min-links", "a is up, in hold-up".
	why string
}

// The wait before a delete or an add the speaker refused is tried again when
// nothing else decides in between: bgpHoldRetryMin, doubling to
// bgpHoldRetryMax.
var (
	bgpHoldRetryMin = 2 * time.Second
	bgpHoldRetryMax = 30 * time.Second
)

// bgpAttachments is the interfaces in table that a session from src to peer
// depends on: each owns src (an interface answers for its own addresses
// only) and carries a subnet with peer in it. Nil when there is none: the
// neighbor is not directly connected (multihop, or a loopback source), and
// for an IPv6 link-local peer.
func bgpAttachments(eff *config.Config, table string, peer, src netip.Addr) (ifs []config.LogicalIf) {
	if !src.IsValid() || !peer.IsValid() {
		return nil
	}
	peer, src = peer.Unmap(), src.Unmap()
	if peer.Is6() && peer.IsLinkLocalUnicast() {
		// fe80::/64 is every IPv6 link's: carrying it says nothing about
		// which link the peer is on. Not followed. (169.254/16 in IPv4 is
		// configured like any subnet, and is.)
		return nil
	}
	check := func(lif config.LogicalIf, t string, addrs []netip.Prefix) {
		if tableKey(t) != table {
			return
		}
		owns, carries := false, false
		for _, a := range addrs {
			if a.Addr() == src {
				owns = true
			}
			if a.Addr().Is4() == peer.Is4() && a.Contains(peer) {
				carries = true
			}
		}
		if owns && carries {
			ifs = append(ifs, lif)
		}
	}
	for dev, ifc := range eff.Interfaces {
		check(config.LogicalIf{Device: dev}, ifc.Table, ifc.Addrs)
		for vid, sub := range ifc.VLANs {
			check(config.LogicalIf{Device: dev, VLAN: vid}, sub.Table, sub.Addrs)
		}
	}
	slices.SortFunc(ifs, compareLif)
	return ifs
}

// bgpSourceAfter answers the one question the hold asks of a session: what
// address is it sourced from. It is the only place that does. The answer is
// for the speakers as they will be once they have gone from oldPlan to
// newPlan (applyBGPLocked asks before they have; every other caller passes
// one plan twice, the speakers being in line with it):
//
//   - a neighbor that stays configured as it was, for a speaker that stays,
//     keeps the source it has, whatever would be chosen now: the one it was
//     added with if it is in the speaker (bgp.Manager.AddedSource), and the
//     one it was last decided with if it is not (held, or its add owed), for
//     as long as the speaker still listens on that address;
//   - every other one (a new or restarted speaker, a new neighbor, one whose
//     source, AS or limit changed) gets the one it is planned with
//     (plannedSources): its local-address, or the first of the table's
//     listens on its subnet.
//
// What is decided with is what the speaker is told to add the neighbor with
// (bgpSourcesLocked, bgp.Manager.SetSources): the engine and the speaker mean
// the same interface, at a release as at a commit.
func (e *Engine) bgpSourceAfter(oldPlan, newPlan map[string]bgpInstance) func(string, netip.Addr, *config.BGPNeighbor) netip.Addr {
	return func(table string, peer netip.Addr, n *config.BGPNeighbor) netip.Addr {
		inst := newPlan[table]
		if m, was := e.bgpMgrs[table], oldPlan[table]; m != nil && was.cfg != nil && inst.cfg != nil && !bgp.NeedsRestart(was.cfg, inst.cfg) {
			if o := was.cfg.Neighbors[peer]; o != nil && !config.BGPNeighborResets(o, n) {
				if src, ok := m.AddedSource(peer); ok {
					return src
				}
				// Not in the speaker: held, or released and its add owed.
				// It is the neighbor it was, to the speaker it was in, so
				// its session is the one it had: the source it was last
				// decided with, for as long as the speaker listens on it.
				// Planned anew it could be another address, which its peer
				// is not configured for, or another interface's.
				last := e.bgpSrcs[peerKey{Table: table, Peer: peer}]
				if last.IsValid() && slices.ContainsFunc(inst.listenNets, func(l netip.Prefix) bool { return l.Addr() == last }) {
					return last
				}
			}
		}
		return inst.sources[peer]
	}
}

// linkState is what the links say of one attachment of a neighbor.
type linkState uint8

const (
	linkUnknown linkState = iota // nothing decisive: unreadable, absent, bound to another table, restarting
	linkInUse                    // routing uses it (`link-follow disable` reads so)
	linkLost                     // read down
	linkUpHold                   // read up again, and in its up hold
)

// bgpLinkStateLocked reads one attachment of a neighbor of table from the
// links the RIB was given last and the reasons sampled with them. Caller
// holds e.mu.
func (e *Engine) bgpLinkStateLocked(table string, lif config.LogicalIf) linkState {
	if e.operFed == nil {
		return linkInUse // no runner to follow: every interface is usable
	}
	l, ok := e.operFed[lif]
	switch why, lost := e.operLost[lif]; {
	case !ok || l.Table != table:
		return linkUnknown
	case l.Eligible:
		return linkInUse
	case lost && why == runner.OperReasonHoldUp:
		return linkUpHold
	case lost:
		return linkLost
	}
	return linkUnknown
}

// decideHold is the rule (the table at the top of this file) for a neighbor
// whose attachments read as links, one state each, and that was held or not
// (was; false for a neighbor not followed before, or over other
// attachments). upHold says a held neighbor has no attachment read down:
// each waits out its up hold. A neighbor with no attachment is not directly
// connected, and never held.
func decideHold(was bool, links []linkState) (held, upHold bool) {
	if len(links) == 0 {
		return false, false
	}
	lost, holding := 0, 0
	for _, l := range links {
		switch l {
		case linkInUse:
			return false, false
		case linkLost:
			lost++
		case linkUpHold:
			holding++
		}
	}
	if lost+holding == len(links) {
		return true, lost == 0
	}
	return was, false // the links say nothing: as it was
}

// bgpHoldDecideLocked decides, for every directly connected neighbor of eff,
// whether it is held (decideHold), and says so where that changed: a log
// line and a bgp-neighbor event, with the interfaces. A neighbor that is not
// configured or not directly connected any more is forgotten; if it was
// held, its release is said only when it is still configured (a neighbor
// that was removed has no session to speak of). source gives the address
// each session is sourced from (bgpSourceAfter). Caller holds e.mu.
func (e *Engine) bgpHoldDecideLocked(eff *config.Config, source func(table string, peer netip.Addr, n *config.BGPNeighbor) netip.Addr) {
	next, srcs := map[peerKey]*bgpHold{}, map[peerKey]netip.Addr{}
	var bg *config.BGPConfig
	if eff != nil {
		bg = eff.Routing.BGP
	}
	if bg != nil {
		for peer, n := range bg.Neighbors {
			table := tableKey(n.Table)
			k := peerKey{Table: table, Peer: peer}
			src := source(table, peer, n)
			srcs[k] = src
			ifs := bgpAttachments(eff, table, peer, src)
			if len(ifs) == 0 {
				continue // multihop, or a loopback source: never held
			}
			was := e.bgpHolds[k]
			same := was != nil && slices.Equal(was.ifs, ifs)
			links := make([]linkState, len(ifs))
			for i, lif := range ifs {
				links[i] = e.bgpLinkStateLocked(table, lif)
			}
			h := &bgpHold{ifs: ifs}
			var upHold bool
			h.held, upHold = decideHold(same && was.held, links)
			switch {
			case !h.held:
			case upHold:
				h.why = lifNames(ifs) + " is up, in hold-up"
				if len(ifs) > 1 {
					h.why = lifNames(ifs) + " are up, in hold-up"
				}
			case slices.Contains(links, linkLost):
				h.why = e.bgpLostWhyLocked(ifs)
			default:
				h.why = was.why // held, and the links say nothing: as it was said
			}
			next[k] = h
		}
	}
	was := e.bgpHolds
	e.bgpHolds, e.bgpSrcs = next, srcs
	keys := slices.Collect(maps.Keys(next))
	for k, w := range was {
		if w.held && next[k] == nil {
			keys = append(keys, k) // no longer followed
		}
	}
	slices.SortFunc(keys, func(a, b peerKey) int {
		return cmp.Or(cmp.Compare(a.Table, b.Table), a.Peer.Compare(b.Peer))
	})
	for _, k := range keys {
		w, h := was[k], next[k]
		wasHeld, held := w != nil && w.held, h != nil && h.held
		configured := bg != nil && bg.Neighbors[k.Peer] != nil && tableKey(bg.Neighbors[k.Peer].Table) == k.Table
		switch {
		case held && !wasHeld:
			e.bgpHoldSay(bg, k, "held: "+h.why, h.ifs)
		case !held && wasHeld && configured:
			e.bgpHoldSay(bg, k, "hold released", w.ifs)
		}
	}
}

// bgpLostWhyLocked is the reason of a neighbor held with a link read down, in
// the words `show interfaces` has for it: "link down on a", or, when each of
// its interfaces is a bond with too few members, "bond0 below min-links".
// Caller holds e.mu.
func (e *Engine) bgpLostWhyLocked(ifs []config.LogicalIf) string {
	for _, lif := range ifs {
		if e.operLost[lif] != runner.OperReasonMinLinks {
			return "link down on " + lifNames(ifs)
		}
	}
	return lifNames(ifs) + " below min-links"
}

// bgpHeldIfsLocked is the names of the interfaces a held neighbor waits for,
// nil for one that is not held. Caller holds e.mu.
func (e *Engine) bgpHeldIfsLocked(k peerKey) []string {
	h := e.bgpHolds[k]
	if h == nil || !h.held {
		return nil
	}
	out := make([]string, len(h.ifs))
	for i, lif := range h.ifs {
		out[i] = lifString(lif)
	}
	return out
}

// bgpHeldLocked is the neighbors of table held by the last decision, each
// with its reason, as the speaker takes them. Caller holds e.mu.
func (e *Engine) bgpHeldLocked(table string) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for k, h := range e.bgpHolds {
		if h.held && k.Table == table {
			out[k.Peer] = h.why
		}
	}
	return out
}

// bgpSourcesLocked is the source the last decision was made with for each
// neighbor of table, as the speaker takes them (bgp.Manager.SetSources).
// Caller holds e.mu.
func (e *Engine) bgpSourcesLocked(table string) map[netip.Addr]netip.Addr {
	out := map[netip.Addr]netip.Addr{}
	for k, src := range e.bgpSrcs {
		if k.Table == table && src.IsValid() {
			out[k.Peer] = src
		}
	}
	return out
}

// bgpHoldSyncLocked decides again against eff (bgpHoldDecideLocked) and
// enforces it at once (bgpHoldEnforceLocked): for the callers that are not
// on the way of a link's route changes to the workers (the end of a commit,
// which has applied its own; a speaker restarted; the retry). Nothing while a
// commit is applied: its end decides (bgpHoldWait). Caller holds e.mu.
func (e *Engine) bgpHoldSyncLocked(eff *config.Config) {
	if e.bgpHoldWait || e.vrrpClosed {
		return
	}
	plan := bgpPlan(eff)
	e.bgpHoldDecideLocked(eff, e.bgpSourceAfter(plan, plan))
	e.bgpHoldEnforceLocked()
}

// bgpHoldFeedLocked is the hold's part of a feed of the links
// (feedConnectedLocked): it decides again against eff, tells every speaker
// what is held and from where each neighbor is sourced, and rings for the
// enforcement, which the caller's route changes do not wait for. A speaker
// that was told adds no held neighbor from here on (bgp.Manager.PlanHeld:
// its admission refuses one), whoever asks it to before the enforcement
// runs. Nothing while a commit is applied. Caller holds e.mu.
func (e *Engine) bgpHoldFeedLocked(eff *config.Config) {
	if e.bgpHoldWait || e.vrrpClosed {
		return
	}
	plan := bgpPlan(eff)
	e.bgpHoldDecideLocked(eff, e.bgpSourceAfter(plan, plan))
	// Rung when a speaker has something to do, and when a retry is set,
	// which an enforcement that finds the speakers in line ends.
	ring := e.bgpHoldHook != nil || e.bgpHoldRetry != nil
	for t, m := range e.bgpMgrs {
		m.PlanHeld(e.bgpHeldLocked(t))
		m.SetSources(e.bgpSourcesLocked(t))
		ring = ring || m.Owed()
	}
	if ring {
		e.bgpHoldRing()
	}
}

// bgpHoldRing asks for the holds as last decided to be enforced, once: a
// request already waiting covers this one too. The enforcement takes the
// engine's lock, so it runs after whoever rang has released it. A closed
// engine enforces nothing, and a commit that is being applied enforces at
// its own end.
func (e *Engine) bgpHoldRing() {
	if !e.bgpHoldPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.bgpHoldPending.Store(false)
		if e.bgpHoldWait || e.vrrpClosed {
			return
		}
		e.bgpHoldEnforceLocked()
	}()
}

// bgpHoldEnforceLocked has every speaker run its neighbors less the ones
// held by the last decision. The speakers compare with what they hold, so a
// delete or an add one of them refused is made again here, and by a timer
// when nothing else comes (bgpHoldRetryLocked). Caller holds e.mu.
func (e *Engine) bgpHoldEnforceLocked() {
	var refused []string
	for _, t := range slices.Sorted(maps.Keys(e.bgpMgrs)) {
		e.bgpMgrs[t].SetSources(e.bgpSourcesLocked(t))
		if err := e.bgpMgrs[t].SetHeld(e.bgpHeldLocked(t)); err != nil {
			refused = append(refused, "table "+t+": "+err.Error())
		}
	}
	if e.bgpHoldHook != nil { // tests: told the held neighbors as well, after the speakers
		held := map[string]map[netip.Addr]string{}
		for k, h := range e.bgpHolds {
			if h.held {
				if held[k.Table] == nil {
					held[k.Table] = map[netip.Addr]string{}
				}
				held[k.Table][k.Peer] = h.why
			}
		}
		if err := e.bgpHoldHook(held); err != nil {
			refused = append(refused, err.Error())
		}
	}
	e.bgpHoldRetryLocked(strings.Join(refused, "; "))
}

// bgpHoldForgetSourcesLocked has the neighbors of table decided with the
// source their speaker would give them now, at the next decision: their
// speaker is a new one. Caller holds e.mu.
func (e *Engine) bgpHoldForgetSourcesLocked(table string) {
	for k := range e.bgpSrcs {
		if k.Table == table {
			delete(e.bgpSrcs, k)
		}
	}
}

// bgpHoldRetryLocked sets the timer that decides again after a speaker
// refused (refused says what, "" for nothing), or ends it. One timer: a
// refusal while it runs waits for it, and each time it fires into another
// the wait doubles. The same refusal is logged once per wait, however many
// syncs of the links meet it meanwhile. Caller holds e.mu.
func (e *Engine) bgpHoldRetryLocked(refused string) {
	if refused == "" {
		if e.bgpHoldRetry != nil {
			e.bgpHoldRetry.Stop()
			e.bgpHoldRetry = nil
		}
		e.bgpHoldRetryIn, e.bgpHoldRefused = 0, ""
		return
	}
	if refused != e.bgpHoldRefused {
		e.bgpHoldRefused = refused
		e.bgpHoldLog().Warn("bgp: link hold: the speaker is not in line yet, and is asked again", "err", refused)
	}
	if e.bgpHoldRetry != nil {
		return
	}
	e.bgpHoldRetryIn = min(max(2*e.bgpHoldRetryIn, bgpHoldRetryMin), bgpHoldRetryMax)
	var own *time.Timer
	trace := e.bgpHoldRetryTrace // tests
	own = time.AfterFunc(e.bgpHoldRetryIn, func() {
		if trace != nil {
			trace("fired")
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		// Only as the timer that is set: one that fired and was replaced
		// while it waited for the lock (stopped by a call the speaker took,
		// and set again by a refusal) leaves the new one alone.
		if e.bgpHoldRetry != own {
			if trace != nil {
				trace("replaced")
			}
			return
		}
		e.bgpHoldRetry, e.bgpHoldRefused = nil, "" // the next wait says it again
		if a := e.active.Load(); a != nil {
			e.bgpHoldSyncLocked(a.Effective)
		}
	})
	e.bgpHoldRetry = own
}

// bgpHoldCloseLocked ends the retry timer at shutdown. One that already
// fired finds the engine closed. Caller holds e.mu, with vrrpClosed set.
func (e *Engine) bgpHoldCloseLocked() {
	if e.bgpHoldRetry != nil {
		e.bgpHoldRetry.Stop()
		e.bgpHoldRetry = nil
	}
}

// bgpHoldSay logs and publishes a hold or its release: what is the
// bgp-neighbor event's reason, ifs the neighbor's interfaces.
func (e *Engine) bgpHoldSay(bg *config.BGPConfig, k peerKey, what string, ifs []config.LogicalIf) {
	e.bgpHoldLog().Info("bgp: neighbor "+what, "peer", k.Peer, "table", k.Table, "interfaces", lifNames(ifs))
	ev := api.BGPNeighborEvent{Address: k.Peer.String(), Table: k.Table, Reason: what, Interfaces: strings.Split(lifNames(ifs), ", ")}
	if bg != nil && bg.Neighbors[k.Peer] != nil {
		ev.PeerAS = bg.Neighbors[k.Peer].PeerAS
	}
	e.events.publish(api.EventBGPNeighbor, ev)
}

func (e *Engine) bgpHoldLog() *slog.Logger {
	if e.bgpLog != nil {
		return e.bgpLog
	}
	return slog.Default()
}

// lifNames is the names of ifs, as the CLI writes them.
func lifNames(ifs []config.LogicalIf) string {
	out := make([]string, len(ifs))
	for i, lif := range ifs {
		out[i] = lifString(lif)
	}
	return strings.Join(out, ", ")
}
