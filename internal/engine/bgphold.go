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
// Whether links hold a neighbor is a function of what is so now, and one bit
// kept per neighbor (was it held), which only stands in when they say nothing:
//
//	not directly connected                              never held
//	a link of it is one routing uses                    allow
//	(`link-follow disable` reads so)
//	every link was read down, or is in its up hold      hold
//	anything else (unreadable, absent, restarting)      as it was
//
// And whatever its links say, a neighbor is held while the address its session
// is sourced from cannot be used: the router does not have it (hostaddrs.go: a
// tailnet address not assigned yet, or taken back), or the BGP speaker of
// another table uses it (bgpOwnersLocked).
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
// bgpSourceAfterLocked.
//
// The neighbors are keyed by table and address, as BFD sessions are.

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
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
	// others, the neighbor is decided as if never held before. A neighbor held
	// for want of its source address has none: it waits for no link.
	ifs  []config.LogicalIf
	held bool
	// why is the reason a held neighbor is shown with: "link down on a",
	// "bond0 below min-links", "a is up, in hold-up", "source address
	// 100.64.0.1 is not available", "the BGP speaker of table red has
	// 10.0.0.1, ..."; and since, when it was held.
	why   string
	since time.Time
}

// The wait before a delete or an add the speaker refused is tried again when
// nothing else decides in between: bgpHoldRetryMin, doubling to
// bgpHoldRetryMax.
var (
	bgpHoldRetryMin = 2 * time.Second
	bgpHoldRetryMax = 30 * time.Second
)

// addrOwners is the interfaces that have an address, by the address: every
// neighbor is decided at every commit and every change of a link, and must
// not look through all interfaces for it.
type addrOwners map[netip.Addr][]addrOwner

type addrOwner struct {
	lif   config.LogicalIf
	table string
	addrs []netip.Prefix // all of the interface's
}

func addrOwnersOf(eff *config.Config) addrOwners {
	out := make(addrOwners, len(eff.Interfaces))
	add := func(lif config.LogicalIf, table string, addrs []netip.Prefix) {
		for i, a := range addrs {
			if !slices.ContainsFunc(addrs[:i], func(b netip.Prefix) bool { return b.Addr() == a.Addr() }) {
				out[a.Addr()] = append(out[a.Addr()], addrOwner{lif, tableKey(table), addrs})
			}
		}
	}
	for dev, ifc := range eff.Interfaces {
		add(config.LogicalIf{Device: dev}, ifc.Table, ifc.Addrs)
		for vid, sub := range ifc.VLANs {
			add(config.LogicalIf{Device: dev, VLAN: vid}, sub.Table, sub.Addrs)
		}
	}
	return out
}

// bgpAttachments is the interfaces in table that a session from src to peer
// depends on: each owns src (an interface answers for its own addresses
// only) and carries a subnet with peer in it. Nil when there is none: the
// neighbor is not directly connected (multihop, or a loopback source), and
// for an IPv6 link-local peer.
func bgpAttachments(owners addrOwners, table string, peer, src netip.Addr) (ifs []config.LogicalIf) {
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
	for _, o := range owners[src] {
		if o.table == table && slices.ContainsFunc(o.addrs, func(a netip.Prefix) bool { return a.Addr().Is4() == peer.Is4() && a.Contains(peer) }) {
			ifs = append(ifs, o.lif)
		}
	}
	slices.SortFunc(ifs, compareLif)
	return ifs
}

// The source of a session.
//
// A neighbor with a local-address is sourced from that, and only that. Of any
// other, two things are known: the address it has as its source now, and
// `worked`, the source of its last established session, which its peer is
// known to accept. Only a session that comes up sets worked. A third address is
// the planned one, which a start would choose (plannedSources).
//
// An address can be used when the router has it, an interface of the neighbor's
// table has both it and the neighbor's subnet, and it is that table's (bgpOwnersLocked
// below). It is ready when routing also uses a link of it, as the hold reads
// the links. The rules:
//
//  1. A neighbor keeps the source it has, up or down or held for its links,
//     whatever else is added, removed or cleared, for as long as it can be
//     used.
//  2. When that ends, or it has none (it is new or was changed by the commit,
//     or its speaker starts), it gets worked, or else the planned one:
//     whichever is ready, or with neither ready, whichever can be used.
//  3. When worked is ready again after it was not, and the session is not up,
//     it gets it, at once.
//  4. While the session is down, held or not, worked and the planned one take
//     turns of about a minute, when they are two and the other one is ready.
//
// Rule 4 also moves a neighbor that is held, and not the hold itself: a link
// that is down for less than a turn changes no source.
//
// So a session that is up is not reset for an address beside its own; one that
// was from an address taken away, or on a link that was lost, is back when that
// is, by whichever way; and one whose peer now accepts the other address finds
// it without help.
//
// What worked is known for as long as the daemon runs, of a neighbor that was
// removed as well: put back, it is tried from there first. A restart forgets it.
//
// A new candidate source, beside worked and the planned one, touches these
// places:
//
//	bgpSourceAfterLocked  the rules: when it is chosen, and whose turn is next
//	bgpOwnersLocked       which table has it, when two could
//	bgpListensLocked      the speaker listens on it before it is the source
//	bgpNextLocked         whether it is still next, for what is shown
//	bgpSourceWarningsLocked, BGPNeighbors and `show bgp neighbor`
//	                      what the operator is told
//	bgpsource_model_test.go
//
//	event                             session up          session down
//	an address added beside           as it is            as it is
//	its source gone                   planned             worked, or planned
//	the link of its source gone       as it is, held      as it is, held
//	worked is back                    as it is            worked
//	the neighbor or speaker is new    worked, or planned  worked, or planned
//	a clear, another neighbor's       as it is            as it is
//	change
//	a turn is over                    as it is            the other one, if ready
//
// (Where it says worked, or planned: worked if that is ready. The source of a
// session that is up is worked.)
//
// Links that say nothing (a port that restarts) change no source: they neither
// hold a neighbor nor make an address ready.
//
// Other routers do the same in part. FRR leaves the choice to the kernel at
// every attempt to connect, and accepts connections to any address. BIRD
// chooses when the neighbor's interface is there and keeps that while it
// stays, also when the session is down. This router must know the one source
// before a session is up, since the links it depends on follow from it (the
// hold), so it keeps one, as BIRD does, and tries the other in turn.

// bgpTurnDefault is how long a session that is down is tried from one source
// before the other's turn: gobgp waits 30 s after a session ended before it
// connects again, and then needs a few seconds. A turn is longer than that by
// up to half, differently each time (bgpTurnArmLocked): of two routers that
// both take turns, each accepts the other only from the source it has then, and
// two that were in step could miss each other for ever.
const bgpTurnDefault = time.Minute

// bgpSourceNotes is what a decision of the sources says beside the sources.
type bgpSourceNotes struct {
	// next is the source the next turn is for, where there is one (rule 4).
	next map[peerKey]netip.Addr
	// away is the worked one where it was not ready. The next decision reads
	// it: ready again then, the neighbor gets it back (rule 3).
	away map[peerKey]netip.Addr
	// worked is the worked one where it can be used, ready or not. It is
	// listened on, since a link that is back makes it the source with no commit.
	worked map[peerKey]netip.Addr
}

// bgpSourceAfterLocked is the rules above, and the only place that chooses a source.
// The answer is for the speakers as they will be once they have gone from
// oldPlan to newPlan (applyBGPLocked asks before they have; every other caller
// passes one plan twice, the speakers being in line with it). over is the
// neighbors whose turn is over. What else there is to know of the neighbors
// asked about is added to notes.
//
// What is chosen is what the speaker is told to add the neighbor with
// (bgpSourcesLocked, bgp.Manager.SetSources): the engine and the speaker mean
// the same interface, at a release as at a commit.
func (e *Engine) bgpSourceAfterLocked(oldPlan, newPlan map[string]bgpInstance, over map[peerKey]bool, notes bgpSourceNotes) func(addrOwners, string, netip.Addr, *config.BGPNeighbor) netip.Addr {
	return func(owners addrOwners, table string, peer netip.Addr, n *config.BGPNeighbor) netip.Addr {
		k, planned := peerKey{Table: table, Peer: peer}, newPlan[table].sources[peer]
		if n.LocalAddress.IsValid() {
			return planned
		}
		// look is what a is good for: it can be used, it is ready, and the
		// neighbor would be held with it.
		look := func(a netip.Addr) (use, ready, held bool) {
			if !a.IsValid() || !e.hostHasLocked(a) || e.bgpOwner[a] != table {
				return false, false, false
			}
			ifs := bgpAttachments(owners, table, peer, a)
			links, held, _ := e.bgpLinksLocked(k, ifs)
			return len(ifs) > 0, slices.Contains(links, linkInUse), held
		}
		worked := e.bgpWorkedFrom(k)
		workedUse, workedReady, workedHeld := look(worked)
		_, plannedReady, _ := look(planned)
		// Links that say nothing do not make worked away, and do not end it
		// either: a link that went down, and whose port then restarts, is still
		// one that comes back.
		wasAway := e.bgpNotes.away[k] == worked
		if worked.IsValid() && !workedReady && (!workedUse || workedHeld || wasAway) {
			notes.away[k] = worked
		}
		if workedUse {
			notes.worked[k] = worked
		}

		src := e.bgpSourceNow(k, oldPlan, newPlan, n)
		use, _, _ := look(src)
		back := workedReady && wasAway && src != worked && !e.bgpUpLocked(k)
		if !use || back { // rules 2 and 3
			switch {
			case workedReady:
				src = worked
			case plannedReady:
				src = planned
			case workedUse:
				src = worked
			default:
				src = planned
			}
		}
		next := func() (a netip.Addr) {
			switch {
			case workedReady && src != worked:
				return worked
			case plannedReady && src != planned:
				return planned
			}
			return a
		}
		if a := next(); over[k] && a.IsValid() { // rule 4
			src = a
		}
		if a := next(); a.IsValid() {
			notes.next[k] = a
		}
		return src
	}
}

// bgpUpLocked says whether the speaker has a session with k now: one that has
// just come up may not have been told yet (bgpWorked). Caller holds e.mu.
func (e *Engine) bgpUpLocked(k peerKey) bool {
	m := e.bgpMgrs[k.Table]
	return m != nil && m.SessionUp(k.Peer)
}

// bgpLinksLocked reads the links of neighbor k over ifs, and says whether it is
// held for them, and only for their up hold (decideHold). Caller holds e.mu.
func (e *Engine) bgpLinksLocked(k peerKey, ifs []config.LogicalIf) (links []linkState, held, upHold bool) {
	was := e.bgpHolds[k]
	links = make([]linkState, len(ifs))
	for i, lif := range ifs {
		links[i] = e.bgpLinkStateLocked(k.Table, lif)
	}
	held, upHold = decideHold(was != nil && was.held && slices.Equal(was.ifs, ifs), links)
	return links, held, upHold
}

// bgpSourceNow is the source neighbor k has and may keep: none when the speaker
// or the neighbor (n) starts anew as the speakers go from oldPlan to newPlan.
// Caller holds e.mu.
func (e *Engine) bgpSourceNow(k peerKey, oldPlan, newPlan map[string]bgpInstance, n *config.BGPNeighbor) netip.Addr {
	was, is := oldPlan[k.Table].cfg, newPlan[k.Table].cfg
	if e.bgpMgrs[k.Table] == nil || was == nil || is == nil || bgp.NeedsRestart(was, is) {
		return netip.Addr{}
	}
	if o := was.Neighbors[k.Peer]; o == nil || config.BGPNeighborResets(o, n) {
		return netip.Addr{}
	}
	return e.bgpSrcs[k]
}

// bgpWorkedFrom is the source of the last established session of k; not valid
// when it had none since the daemon started. A neighbor that is removed keeps
// it, for when it is put back.
func (e *Engine) bgpWorkedFrom(k peerKey) netip.Addr {
	a, _ := e.bgpWorked.Load(k)
	src, _ := a.(netip.Addr)
	return src
}

// bgpNoteWorked is what the speaker of table is to call with each session that
// is up (bgp.WithEstablished). Not under e.mu: the speaker's watch calls it.
func (e *Engine) bgpNoteWorked(table string) func(peer, src netip.Addr) {
	return func(peer, src netip.Addr) { e.bgpWorked.Store(peerKey{Table: table, Peer: peer}, src) }
}

// bgpOwnersLocked is the table each address is for BGP, as the speakers go from
// oldPlan to newPlan. The tables share one host stack, where an address has one
// listener, so only one table can use it. The rollback of a commit that was not
// confirmed gives it back to the table that had it before that commit
// (bgpOwnerBack), if that one is planned to listen on it again. Otherwise:
//
//  1. of the tables planned to listen on it, the one whose speaker does: a
//     speaker that runs is not stopped for a neighbor added in another table;
//  2. or else the first planned to: main, then by name (bgpTables). So it is
//     when they start together;
//  3. planned nowhere: a table with a session from it, and then one that had
//     one, for rules 2 to 4 above.
//
// The speakers listen on what is their table's (bgpListensLocked). A neighbor
// whose source is another table's is held, and says which. Caller holds e.mu.
func (e *Engine) bgpOwnersLocked(owners addrOwners, oldPlan, newPlan map[string]bgpInstance) map[netip.Addr]string {
	table := map[netip.Addr]string{}
	tables := bgpTables(newPlan)
	for a, t := range e.bgpOwnerBack {
		if slices.ContainsFunc(newPlan[t].listenNets, func(l netip.Prefix) bool { return l.Addr() == a }) {
			table[a] = t
		}
	}
	for _, listening := range []bool{true, false} {
		for _, t := range tables {
			m, was := e.bgpMgrs[t], oldPlan[t].cfg
			if listening && (m == nil || was == nil || bgp.NeedsRestart(was, newPlan[t].cfg)) {
				continue
			}
			for _, l := range newPlan[t].listenNets {
				a := l.Addr()
				if table[a] == "" && (!listening || slices.ContainsFunc(m.Listens(), func(o netip.Prefix) bool { return o.Addr() == a })) {
					table[a] = t
				}
			}
		}
	}
	for _, from := range []func(peerKey) netip.Addr{func(k peerKey) netip.Addr { return e.bgpSrcs[k] }, e.bgpWorkedFrom} {
		for _, t := range tables {
			for peer, n := range newPlan[t].cfg.Neighbors {
				a := from(peerKey{Table: t, Peer: peer})
				if !n.LocalAddress.IsValid() && a.IsValid() && table[a] == "" && len(bgpAttachments(owners, t, peer, a)) > 0 {
					table[a] = t
				}
			}
		}
	}
	return table
}

// bgpTakenLocked is the other table whose address a is (bgpOwnersLocked), or "".
// Caller holds e.mu.
func (e *Engine) bgpTakenLocked(table string, a netip.Addr) string {
	if t := e.bgpOwner[a]; t != table {
		return t
	}
	return ""
}

// bgpTakenWhy says that table owner has a.
func bgpTakenWhy(owner string, a netip.Addr) string {
	return fmt.Sprintf("the BGP speaker of table %s has %s, and only one table can use an address for BGP", owner, a)
}

// bgpDecideLocked decides the source and the hold of every neighbor of eff,
// for the speakers as they go from oldPlan to newPlan (over: the neighbors
// whose turn is over), and records where a start would choose another source
// (bgpPlanned) and what else was found (bgpNotes). Caller holds e.mu.
func (e *Engine) bgpDecideLocked(eff *config.Config, oldPlan, newPlan map[string]bgpInstance, over map[peerKey]bool) {
	was, planned := e.bgpSrcs, map[peerKey]netip.Addr{}
	notes := bgpSourceNotes{next: map[peerKey]netip.Addr{}, away: map[peerKey]netip.Addr{}, worked: map[peerKey]netip.Addr{}}
	var owners addrOwners
	if eff != nil {
		owners = addrOwnersOf(eff)
	}
	e.bgpOwner = e.bgpOwnersLocked(owners, oldPlan, newPlan)
	e.bgpHoldDecideLocked(eff, owners, e.bgpSourceAfterLocked(oldPlan, newPlan, over, notes))
	for k, src := range e.bgpSrcs {
		if start := newPlan[k.Table].sources[k.Peer]; start.IsValid() && src.IsValid() && src != start {
			planned[k] = start
		}
		if from := was[k]; from.IsValid() && src.IsValid() && from != src {
			level := slog.LevelInfo
			if over[k] {
				level = slog.LevelDebug // every minute while it is down
			}
			e.bgpHoldLog().Log(context.Background(), level, "bgp: a neighbor's source address changed, its session starts again",
				"peer", k.Peer, "table", k.Table, "from", from, "to", src)
		}
	}
	e.bgpPlanned, e.bgpNotes = planned, notes
	e.bgpTurnArmLocked()
}

// bgpNextLocked is the source the next turn of k is for, not valid when there
// is none: the one decided with (bgpNotes), unless a session has come up since
// and made it an address that neither worked last nor is the planned one.
// Caller holds e.mu.
func (e *Engine) bgpNextLocked(k peerKey) netip.Addr {
	next := e.bgpNotes.next[k]
	if next != e.bgpWorkedFrom(k) && next != e.bgpPlanned[k] {
		return netip.Addr{}
	}
	return next
}

// bgpTurnArmLocked has the neighbors with another source to try looked at after
// a while (bgpTurnsOverLocked), if there are any. The look asks for the next one
// only while such a neighbor has no session. So this is called wherever one may
// have been left without: after every decision, when a session ends
// (bgpLost) and when a neighbor is cleared. Caller holds e.mu.
func (e *Engine) bgpTurnArmLocked() {
	if len(e.bgpNotes.next) == 0 || e.vrrpClosed {
		if e.bgpTurnTimer != nil {
			e.bgpTurnTimer.Stop()
			e.bgpTurnTimer = nil
		}
		return
	}
	if e.bgpTurnTimer != nil {
		return
	}
	var own *time.Timer
	own = time.AfterFunc(bgpTurnLook(e.bgpTurnLocked()), func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.bgpTurnFiredLocked(own)
	})
	e.bgpTurnTimer = own
}

// bgpTurnLook is how long to wait before looking for turns that are over: a
// sixth to a half of a turn, at random. That is what makes one turn longer than
// another (bgpTurnDefault).
func bgpTurnLook(turn time.Duration) time.Duration {
	step := turn / 6
	return step + rand.N(2*step+1)
}

// bgpTurnFiredLocked is what the timer own does: nothing when it was stopped, or
// replaced by another, while it waited for the lock. Caller holds e.mu.
func (e *Engine) bgpTurnFiredLocked(own *time.Timer) {
	if e.bgpTurnTimer != own {
		return
	}
	e.bgpTurnTimer = nil
	if e.bgpTurnsOverLocked() {
		e.bgpTurnArmLocked()
	}
}

// bgpLost is what each speaker is to call when an established session ends
// (bgp.WithLost): its neighbor may have another source to try. Not under e.mu,
// and the speaker does not wait for it.
func (e *Engine) bgpLost() {
	go func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.bgpTurnArmLocked()
	}()
}

// bgpTurnLocked is how long a turn is. Caller holds e.mu.
func (e *Engine) bgpTurnLocked() time.Duration {
	if e.bgpTurn > 0 {
		return e.bgpTurn
	}
	return bgpTurnDefault
}

// bgpTurnsOverLocked gives each neighbor whose session has been down for a turn the
// other source, and says whether there may be more to look for: a neighbor with
// another source is without a session, or a commit is being applied. The
// speakers listen on both sources already (bgpListensLocked). Caller holds e.mu.
func (e *Engine) bgpTurnsOverLocked() (more bool) {
	a := e.active.Load()
	if a == nil || e.bgpHoldWait || e.vrrpClosed {
		return true
	}
	over, tried := map[peerKey]bool{}, map[string]map[netip.Addr]time.Duration{}
	for k := range e.bgpNotes.next {
		if e.bgpMgrs[k.Table] == nil {
			continue
		}
		if tried[k.Table] == nil {
			tried[k.Table] = e.bgpMgrs[k.Table].Trying() // once for the table
		}
		d, down := tried[k.Table][k.Peer]
		if h := e.bgpHolds[k]; h != nil && h.held {
			d, down = time.Since(h.since), true
		}
		more = more || down
		if d > 0 && d >= e.bgpTurnLocked() {
			over[k] = true
		}
	}
	if len(over) > 0 {
		eff := e.bgpEffLocked(a.Effective)
		plan := bgpPlan(eff)
		e.bgpDecideLocked(eff, plan, plan, over)
		e.bgpHoldEnforceLocked()
	}
	return more
}

// bgpSourceWarningsLocked is what a commit says about the sources it has just
// decided, compared with those before it (srcs, and planned, the bgpPlanned of
// then): the sessions that run from another address than a start of this
// configuration would choose, once, and those that were up and lose their
// address to another table. owners is the interfaces of this configuration, and
// up the neighbors with a session before the commit. Caller holds e.mu.
func (e *Engine) bgpSourceWarningsLocked(owners addrOwners, srcs, planned map[peerKey]netip.Addr, up map[peerKey]bool, oldPlan, newPlan map[string]bgpInstance) (out []string) {
	inOrder := func(m map[peerKey]netip.Addr) []peerKey {
		return slices.SortedFunc(maps.Keys(m), func(a, b peerKey) int {
			return cmp.Or(cmp.Compare(a.Table, b.Table), a.Peer.Compare(b.Peer))
		})
	}
	neighbor := func(plan map[string]bgpInstance, k peerKey) *config.BGPNeighbor {
		if plan[k.Table].cfg == nil {
			return nil
		}
		return plan[k.Table].cfg.Neighbors[k.Peer]
	}
	var said []string
	pin := false // whether to say how one is pinned: not to an operator who has just taken the pin away
	for _, k := range inOrder(e.bgpPlanned) {
		src, start := e.bgpSrcs[k], e.bgpPlanned[k]
		if planned[k] == start && srcs[k] == src {
			continue
		}
		how := "keeps source address %s"
		if srcs[k] != src { // only what worked is chosen before what a start would use
			how = "uses source address %s, the one its last session was from"
		}
		said = append(said, fmt.Sprintf("neighbor %s "+how+" (a restart would use %s)", k.Peer, src, start))
		if o := neighbor(oldPlan, k); o == nil || o.LocalAddress != src {
			pin = true
		}
	}
	if n := len(said); n > 0 {
		if n > 5 {
			said = append(said[:5], fmt.Sprintf("and %d more", n-5))
		}
		say := "bgp: " + strings.Join(said, ", ")
		if pin {
			say += "; local-address on a neighbor pins one, and setting it resets the session"
		}
		out = append(out, say)
	}
	for _, k := range inOrder(srcs) {
		was, now := srcs[k], e.bgpSrcs[k]
		if !up[k] || now == was || !e.hostHasLocked(was) {
			continue
		}
		o, n := neighbor(oldPlan, k), neighbor(newPlan, k)
		if o == nil || n == nil || config.BGPNeighborResets(o, n) {
			continue // the commit changed the neighbor itself
		}
		if len(bgpAttachments(owners, k.Table, k.Peer, was)) == 0 {
			continue // the commit took the address from the neighbor's interface
		}
		if t := e.bgpTakenLocked(k.Table, was); t != "" {
			out = append(out, fmt.Sprintf("bgp: the session with neighbor %s moves from source address %s to %s, because table %s needs %s; the neighbor must accept %s",
				k.Peer, was, now, t, was, now))
		}
	}
	return out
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

// bgpHoldDecideLocked decides, for every neighbor of eff, the address its
// session is sourced from, and whether it is held: for want of that address,
// or, when it is directly connected, for its links (decideHold). It says so
// where that changed: a log line and a bgp-neighbor event, with the
// interfaces. A neighbor that is not configured any more, or neither directly
// connected nor held for its source, is forgotten. If it was held, its release is said only when it is still configured (a neighbor
// that was removed has no session to speak of), and with its new source when
// that has a link of its own, for the one it was held for may still be down.
// source gives the address
// each session is sourced from (bgpSourceAfterLocked). Caller holds e.mu.
func (e *Engine) bgpHoldDecideLocked(eff *config.Config, owners addrOwners, source func(owners addrOwners, table string, peer netip.Addr, n *config.BGPNeighbor) netip.Addr) {
	next, srcs := map[peerKey]*bgpHold{}, map[peerKey]netip.Addr{}
	var bg *config.BGPConfig
	if eff != nil {
		bg = eff.Routing.BGP.Expanded()
	}
	if bg != nil {
		for peer, n := range bg.Neighbors {
			table := tableKey(n.Table)
			k := peerKey{Table: table, Peer: peer}
			src := source(owners, table, peer, n)
			srcs[k] = src
			if src.IsValid() && e.host != nil {
				if t := e.bgpTakenLocked(table, src); t != "" {
					next[k] = &bgpHold{held: true, why: bgpTakenWhy(t, src)}
					continue
				}
				if !e.hostHasLocked(src) {
					next[k] = &bgpHold{held: true, why: e.hostWhyNotLocked(src)}
					continue
				}
			}
			ifs := bgpAttachments(owners, table, peer, src)
			if len(ifs) == 0 {
				continue // multihop, or a loopback source: never held
			}
			links, held, upHold := e.bgpLinksLocked(k, ifs)
			h := &bgpHold{ifs: ifs, held: held}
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
				h.why = e.bgpHolds[k].why // held, and the links say nothing: as it was said
			}
			next[k] = h
		}
	}
	was, from := e.bgpHolds, e.bgpSrcs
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
		if held {
			if h.since = time.Now(); wasHeld {
				h.since = w.since
			}
		}
		configured := bg != nil && bg.Neighbors[k.Peer] != nil && tableKey(bg.Neighbors[k.Peer].Table) == k.Table
		switch {
		case held && !wasHeld:
			e.bgpHoldSay(bg, k, "held: "+h.why, h.ifs)
		case !held && wasHeld && configured && h != nil && from[k] != srcs[k]:
			// With the interfaces of the new source: the link it was held for
			// may be as it was.
			e.bgpHoldSay(bg, k, fmt.Sprintf("hold released: its session is sourced from %s now, and no longer from %s", srcs[k], from[k]), h.ifs)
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
	eff = e.bgpEffLocked(eff)
	plan := bgpPlan(eff)
	e.bgpDecideLocked(eff, plan, plan, nil)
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
	eff = e.bgpEffLocked(eff)
	plan := bgpPlan(eff)
	e.bgpDecideLocked(eff, plan, plan, nil)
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

// bgpHoldCloseLocked ends the retry timer and the turns' at shutdown. One that
// already fired finds the engine closed. Caller holds e.mu, with vrrpClosed set.
func (e *Engine) bgpHoldCloseLocked() {
	if e.bgpHoldRetry != nil {
		e.bgpHoldRetry.Stop()
		e.bgpHoldRetry = nil
	}
	e.bgpTurnArmLocked() // stops: the engine is closed
}

// bgpHoldSay logs and publishes a hold or its release: what is the
// bgp-neighbor event's reason, ifs the neighbor's interfaces.
func (e *Engine) bgpHoldSay(bg *config.BGPConfig, k peerKey, what string, ifs []config.LogicalIf) {
	e.bgpHoldLog().Info("bgp: neighbor "+what, "peer", k.Peer, "table", k.Table, "interfaces", lifNames(ifs))
	ev := api.BGPNeighborEvent{Address: k.Peer.String(), Table: k.Table, Reason: what}
	if len(ifs) > 0 {
		ev.Interfaces = strings.Split(lifNames(ifs), ", ")
	}
	if bg = bg.Expanded(); bg != nil && bg.Neighbors[k.Peer] != nil {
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
