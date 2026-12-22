package engine

import (
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
)

// operLinksLocked samples each logical interface once per sync, including
// unnumbered interfaces (a scoped link-local next hop needs no address).
// Present but down is different from absent: only the former still owns
// its connected subnets. The same snapshot goes to the RIB and the workers,
// with each interface's loss stamp (rib.Link.LossRev): a loss and the
// recovery after it that both happen while e.mu is held are one change of
// eligibility to nobody, and a greater stamp to the workers.
//
// One view of the runner is taken per sync and every interface is read from
// it: a change that arrives while the interfaces are walked is in the next
// sync for all of them, and never gives a port one answer and its VLAN unit
// another.
//
// An interface with `link-follow disable` (and its VLAN units) is eligible
// whatever its link reads: what the runner reads is still shown, and LACP and
// transmit still follow it, but routing does not.
//
// An irb unit has no link: it is derived from its bridge domain's members in
// the same view (deriveIRB), and has a loss stamp of its own.
//
// The table is the one eff binds the interface to, which is where its
// connected mirrors are too (mirrorsOf; dhcpMirrors leaves out the connected
// entry of a lease it keeps in a table the interface has left). The RIB takes
// an interface bound to another table for an owner that is down.
func (e *Engine) operLinksLocked(eff *config.Config) rib.Links {
	if e.operLinksOf == nil {
		return nil
	}
	var view func(config.LogicalIf) runner.OperLink
	var evpn evpnView
	if e.operDetached {
		// No runner to ask (restartRunner): every interface as the last
		// sync that followed one read its device (the runner keys its
		// readings by device: a VLAN unit added since reads its port), a
		// device it did not read usable; and EVPN as it had learned then,
		// whatever it learns until a runner is attached again.
		raw := e.operRaw
		view = func(lif config.LogicalIf) runner.OperLink {
			if l, ok := raw[lif.Device]; ok {
				return l
			}
			return runner.OperLink{Eligible: true}
		}
		evpn = e.operEVPN
	} else {
		read, raw := e.operLinksOf(), make(map[string]runner.OperLink)
		view = func(lif config.LogicalIf) runner.OperLink {
			l := read(lif)
			raw[lif.Device] = l
			// An irb's next stamp is past every stamp the workers were
			// given, a port's too: a unit whose dataplane interface reuses
			// a port's number is not behind what they applied there.
			e.irbSeq = max(e.irbSeq, l.LossRev)
			return l
		}
		defer func() { e.operRaw = raw }()
		if p := e.evpnLearned.Load(); p != nil {
			evpn = *p
		}
		e.operEVPN = evpn
	}
	run := e.run.Load()
	var idOf func(config.LogicalIf) (uint16, bool)
	if run != nil {
		idOf = run.IfID
	}
	links := make(rib.Links)
	primes := map[config.LogicalIf]uint64{}
	lost := map[config.LogicalIf]runner.OperReason{}
	add := func(lif config.LogicalIf, table string, follow bool, view func(config.LogicalIf) runner.OperLink) {
		if run != nil && !run.IfPresent(lif) {
			return
		}
		if table == "" {
			table = "main"
		}
		l := view(lif)
		if !follow {
			// `link-follow disable`: usable whatever the link reads, as
			// before routes followed it, and no loss to forget neighbors
			// for. A loss stamped while it was off is still the runner's
			// (or the irb's), and reaches the workers when it is on again.
			links[lif] = rib.Link{Table: table, Eligible: true}
			return
		}
		links[lif] = rib.Link{Table: table, Eligible: l.Eligible, LossRev: l.LossRev}
		if l.PrimeRev != 0 {
			primes[lif] = l.PrimeRev // its next hops are asked for (operprime.go)
		}
		if !l.Eligible && l.Reason.Lost() {
			lost[lif] = l.Reason // read down, or up and in its hold (bgphold.go)
		}
	}
	// Every interface but the irb units first: an irb unit's new stamp is
	// past every stamp read in this view, whichever order the map gives.
	for dev, ifc := range eff.Interfaces {
		if dev == config.IRBDevice {
			continue
		}
		follow := !ifc.LinkFollowDisable
		add(config.LogicalIf{Device: dev}, ifc.Table, follow, view)
		for vid, sub := range ifc.VLANs {
			add(config.LogicalIf{Device: dev, VLAN: vid}, sub.Table, follow, view)
		}
	}
	// An irb unit is derived from its bridge domain's members, read in the
	// same view (operirb.go). `link-follow disable` on the irb interface
	// makes every unit eligible, as on a port for its VLAN units. A unit
	// this sync does not derive (absent) has what was seen of it dropped:
	// it is new when it is back. Its stamp is kept.
	topo := irbTopology(eff, evpn)
	irbOper := make(map[config.LogicalIf]IRBOper, len(topo))
	if e.irbStamp == nil {
		e.irbStamp = make(map[config.LogicalIf]uint64)
	}
	derived := make(map[config.LogicalIf]bool, len(topo))
	irbLinks := make(map[config.LogicalIf]runner.OperLink, len(topo))
	now := time.Now()
	var due time.Time // the earliest member loss of a unit waiting for its stamp
	unitView := func(lif config.LogicalIf) runner.OperLink {
		prev, had := e.irbTrack[lif]
		s := deriveIRB(irbDerive{
			d: topo[lif], attach: irbAttachmentOf(lif, topo[lif], idOf),
			prev: prev, had: had, held: e.irbHold, owed: e.irbOwed[lif], stamp: e.irbStamp[lif], now: now,
		}, view, &e.irbSeq)
		if !s.due.IsZero() && (due.IsZero() || s.due.Before(due)) {
			due = s.due
		}
		derived[lif] = true
		e.irbTrack[lif], e.irbStamp[lif], irbOper[lif] = s.track, s.lossRev, s.IRBOper
		if s.owed {
			e.irbOwed[lif] = true
		} else {
			delete(e.irbOwed, lif)
		}
		l := runner.OperLink{Eligible: s.Eligible, LossRev: s.lossRev, PrimeRev: s.primeRev}
		irbLinks[lif] = l
		if !s.Eligible {
			l.Reason = irbReason(topo[lif], view)
		}
		return l
	}
	if e.irbTrack == nil {
		e.irbTrack = make(map[config.LogicalIf]irbTrack)
	}
	if e.irbOwed == nil {
		e.irbOwed = make(map[config.LogicalIf]bool)
	}
	if irb := eff.Interfaces[config.IRBDevice]; irb != nil {
		follow := !irb.LinkFollowDisable
		for vid, sub := range irb.VLANs {
			add(config.LogicalIf{Device: config.IRBDevice, VLAN: vid}, sub.Table, follow, unitView)
		}
	}
	for lif := range e.irbTrack {
		if !derived[lif] {
			delete(e.irbTrack, lif)
		}
	}
	for lif := range e.irbOwed {
		if !derived[lif] {
			delete(e.irbOwed, lif) // new when it is back, which is a stamp
		}
	}
	if !due.IsZero() {
		e.irbDueLocked(due)
	}
	e.operLinks = links
	e.operPrimes = primes
	e.operLost = lost
	e.irbOper.Store(&irbOper)
	e.irbLinks.Store(&irbLinks)
	return links
}

// irbDueLocked has the links synced again at at, when an irb unit's member
// loss that waits for its stamp is due (deriveIRB): nothing else may change
// by then. One timer, for the earliest; a later sync sets the next. Caller
// holds e.mu.
func (e *Engine) irbDueLocked(at time.Time) {
	if e.irbDue != nil && e.irbDueAt.After(time.Now()) && !at.Before(e.irbDueAt) {
		return // an earlier sync is already set
	}
	if e.irbDue != nil {
		e.irbDue.Stop()
	}
	e.irbDueAt = at
	e.irbDue = time.AfterFunc(time.Until(at), e.operBell)
}

// linkUsable is the RIB's rule for an interface that may own a connected
// subnet of table or carry a next hop there (rib.Links): present, bound to
// that table and eligible. With no links (nil) every interface is.
func linkUsable(links rib.Links, table string, lif config.LogicalIf) bool {
	if links == nil {
		return true
	}
	l, ok := links[lif]
	return ok && l.Table == table && l.Eligible
}

// syncConnectedLocked feeds every live mirror update through the same
// selection, including DHCP, VRRP, tailscale, boot, restart, live commit and
// undo. Reconcile the workers even if the RIB reports no delta: a fresh
// worker has no link snapshot, and connected slots are outside the ordinary
// FIB op stream. The caller applies the returned ops (or a full reinstall).
//
// Whichever of them is the first to read a change of a link, the BFD
// authorisation of the static routes is checked against the links it feeds
// before the RIB has them (bfdGuardLocked): a next hop whose session can no
// longer answer for it leaves its routes ahead of the connected network,
// which may move to another interface that carries it too. That withdrawal is
// applied before the RIB is given the links, and is not in the returned ops.
func (e *Engine) syncConnectedLocked(eff *config.Config) []rib.Op {
	return e.feedConnectedLocked(eff, e.operLinksLocked(eff))
}

// feedConnectedLocked is syncConnectedLocked with the links already sampled.
func (e *Engine) feedConnectedLocked(eff *config.Config, links rib.Links) []rib.Op {
	e.bfdGuardLocked(eff, links)
	mirrors := e.mirrorsLocked(eff)
	ops, slots := e.rib.SyncInterfaces(mirrors, links)
	e.operFed = links
	// The directly connected BGP neighbors follow the same links: one with
	// no link routing uses is held out of its speaker (bgphold.go). Decided
	// here; its removal from the speaker, which can take seconds, is rung
	// and runs after the caller has applied the ops returned below.
	e.bgpHoldFeedLocked(eff)
	// What the connected networks did, for the caller's route event
	// (publishConnectedEvent). A commit publishes none: the next sync
	// overwrites it.
	e.connChanged = connectedChanges(e.connSlots, slots)
	e.connSlots = slots
	e.connOwned = ownedOf(slots)
	if len(e.connChanged) > 0 {
		// A connected network that lost or found its owner changes what
		// `redistribute connected` announces, and may move no route at all
		// (origin.go): rung here, for every caller, not on the ops.
		e.requestOriginCheck()
	}
	// The asking that is over ends before the workers are given the links:
	// a question still on its way to them then finds its job ended, and
	// does not follow the loss cleanup or the change of subnets this makes
	// (runner.PrimeNeighbors).
	e.primeEndLocked(mirrors, links)
	if run := e.run.Load(); run != nil {
		run.ReconcileConnected(links, slots)
		if f := reconciledTestHook.Load(); f != nil {
			(*f)(e)
		}
	}
	return ops
}

// reconciledTestHook, when set, is called with the engine (and e.mu held)
// once the workers have a sync's links (tests).
var reconciledTestHook atomic.Pointer[func(*Engine)]

// operSyncLocked handles an eligibility change between commits. Caller
// holds e.mu and supplies the active effective configuration. Resolution
// re-scores the existing paths of every source, including static ECMP
// and floating groups, without altering their configured candidate sets.
//
// Before the RIB is given the links, a session whose interface routing may
// no longer use stops answering for its next hop (bfdGuardLocked, as for
// every caller of feedConnectedLocked), which leaves its routes before the
// connected network can move to another interface that carries it too: the
// route never forwards there on the word of a session elsewhere. After, the
// sessions are read again (bfdFollowLocked): one whose interface is back
// answers again, once the network is back on it.
//
// Redistribution follows: a connected network that lost its owner, and a
// static route that lost its prefix, are withdrawn from the BGP speakers and
// announced again when they are back (origin.go, rung by feedConnectedLocked
// and publishConnectedEvent).
//
// What a change of eligibility does NOT do yet, here or anywhere:
//   - DHCP: the default route of a lease is chosen among the leases without
//     regard to their links (dhcpEntries), and no client is told its link
//     came back;
//   - BFD: a session is not moved to another interface that carries its
//     peer's subnet.
func (e *Engine) operSyncLocked(eff *config.Config) {
	run := e.run.Load()
	if run == nil {
		return
	}
	was := e.operLinks
	links := e.operLinksLocked(eff)
	changed := eligibilityChanges(was, links)
	ops := e.feedConnectedLocked(eff, links)
	run.ApplyRoutes(ops)
	e.primeStartLocked(eff, links)
	names := make([]string, len(changed))
	for i, lif := range changed {
		names[i] = lifString(lif)
	}
	e.publishConnectedEvent("link", names, ops)
	e.bfdFollowLocked(eff)
	// Logged outside e.mu (operSync), where the runner is asked why.
	for _, lif := range changed {
		e.operLogDue = append(e.operLogDue, operLogItem{lif, links[lif].Eligible})
	}
}

// operLogItem is one change of eligibility to be logged (operLogger).
type operLogItem struct {
	lif      config.LogicalIf
	eligible bool
}

// operHooker is what operAttachLocked needs of a runner: where the doorbells
// are registered (runner.Runner.SetOperHook and SetPrimeHook).
type operHooker interface {
	SetOperHook(fn func())
	SetPrimeHook(fn func())
}

// operAttachLocked makes run the runner whose links the routes follow: at
// boot and after every port restart, before the routes are (re)installed, so
// that they are selected with the links as they are. The runner has taken its
// first reading of every port by the time it is handed here. A change it
// recorded before the hook was set rings no bell, which is why the caller
// syncs after this. Caller holds e.mu, and has stored run as the current
// runner.
func (e *Engine) operAttachLocked(run operHooker) {
	if e.operLinksOf == nil {
		// The current runner's view, whichever runner that is: a bell from
		// one that was replaced reads the one that replaced it.
		e.operLinksOf = func() func(config.LogicalIf) runner.OperLink {
			r := e.run.Load()
			if r == nil {
				return func(config.LogicalIf) runner.OperLink { return runner.OperLink{Eligible: true} }
			}
			return r.OperLinks() // one view for the whole sync: no later change moves it
		}
	}
	run.SetOperHook(e.operBell)
	run.SetPrimeHook(e.operBell) // an up hold began: its next hops are asked for (operprime.go)
	e.operDetached = false
}

// operDetachLocked ends the following of a runner that is not replaced: both
// attempts of a port restart failed, and the runner that was stopped for it
// stays the current one. The links stay as they were last sampled, and a bell
// that runner rang reads nothing (operSync), until operAttachLocked. Caller
// holds e.mu.
func (e *Engine) operDetachLocked() { e.operDetached = true }

// operBell is the runner's doorbell for a change of eligibility. It is rung
// from the link monitor, also while a port restart holds e.mu and waits for
// that monitor to stop, so it takes no lock and starts at most one reader.
func (e *Engine) operBell() {
	if e.operPending.CompareAndSwap(false, true) {
		go e.operSync()
	}
}

func (e *Engine) operSync() {
	e.mu.Lock()
	// Cleared before the read below: a ring from here on starts a new reader.
	e.operPending.Store(false)
	if e.vrrpClosed || e.operDetached || e.operLinksOf == nil {
		// operLinksOf nil: no runner was attached yet (an EVPN change
		// before boot attached one rings too, noteEVPNTunnels).
		e.mu.Unlock()
		return
	}
	e.operSyncLocked(e.active.Load().Effective)
	due := e.operLogDue
	e.operLogDue = nil
	e.mu.Unlock()
	e.operLogFlush(due)
}

// operLogFlush logs the changes of eligibility a sync found, outside e.mu.
func (e *Engine) operLogFlush(due []operLogItem) {
	if len(due) == 0 {
		return
	}
	e.operLogOnce.Do(func() {
		if e.operLog == nil {
			e.operLog = newOperLogger(e.operReasonOf)
		}
	})
	now := time.Now()
	for _, d := range due {
		e.operLog.changed(d.lif, d.eligible, now)
	}
}
