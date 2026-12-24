package runner

import (
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// A bond's member state has one writer: syncBond. It works out which members
// may receive and which may send (their links for a static bond, the LACP
// engine for an LACP bond, min-links for both) and writes that to every
// worker when it differs from what was written last. A member's link is the
// runner's own raw reading of the port (bondMemberLink): the link monitor's,
// not the member's machine, whose hold is no business of the bond's, and not
// sysfs.
//
// What it works out is also the bundle, a member to send on or none
// (bondUp), and that is given to the bond's own machine (bondFeed), as a
// reading of a port's link is given to the port's. Routing follows the bond
// by that machine, so a bond is damped once, at the bundle: a member that
// flaps while another carries the bond changes nothing for routing, the last
// member lost is believed at once, and a bundle that keeps coming and going
// is held out like a port that does.
//
// Four things call it, and bondMu puts them in one order:
//
//   - the monitor's link poll and LACP tick,
//   - the link monitor, when a reading of a port changes (bondKick wakes the
//     bond monitor: the link monitor only rings),
//   - a slow-protocol frame arriving on a member (lacp.go),
//   - SetBond, when a commit changes a bond,
//
// and the start, once, from the first reading of every port, before the
// runner says it has started (bondFirst).
//
// Lock order: bondMu, then mapMu (short reads), linkMu (the members'
// readings, the bond's machine: short, and nothing under it) or r.mu (the
// fan-out to the workers). Nothing takes bondMu with linkMu held: the link
// monitor wakes the bond monitor and goes on. The bond hooks and the
// operational hook are rung once bondMu is released (bondRing, operRing).
// Nothing that a worker can wait on takes bondMu.

const (
	bondLinkPoll = 250 * time.Millisecond // how often member link state is read
	lacpTick     = 100 * time.Millisecond // how often the LACP timers are run
)

// bondApplied records a bond's programmed state for the KindBond live reconcile
// and the monitor.
type bondApplied struct {
	ifID     uint16
	mac      [6]byte  // the bond's own MAC, and its LACP system ID
	members  []string // member interface names, in config order
	minLinks int      // bond down if fewer than this many members can send (0 = none)
	lacp     string   // config.LACPActive, config.LACPPassive, or "" for a static bond
	lacpRate string   // config.LACPFast / LACPSlow ("" = fast)
	lacpPrio int      // LACP system priority (0 = 32768)
}

func appliedOf(ifID uint16, mac [6]byte, bc *config.BondConfig) bondApplied {
	return bondApplied{
		ifID: ifID, mac: mac,
		members:  append([]string(nil), bc.Members...),
		minLinks: bc.MinLinks,
		lacp:     bc.LACP, lacpRate: bc.LACPRate, lacpPrio: bc.LACPSystemPriority,
	}
}

// sameSettings reports whether two bonds differ in nothing a commit can change live.
func (a bondApplied) sameSettings(b bondApplied) bool {
	return sameStrSlice(a.members, b.members) && a.minLinks == b.minLinks &&
		a.lacp == b.lacp && a.lacpRate == b.lacpRate && a.lacpPrio == b.lacpPrio
}

// startBondMonitor starts the one goroutine that keeps every bond's member
// state current. Start calls it once, after the workers are running; it does
// nothing on a router without bonds. Stop ends it before the workers, so its
// fan-out never races their teardown.
func (r *Runner) startBondMonitor() {
	r.mapMu.RLock()
	n := len(r.bonds)
	r.mapMu.RUnlock()
	if n == 0 || r.bondStop != nil {
		return
	}
	r.bondStop = make(chan struct{})
	r.bondWG.Add(1)
	go r.monitorBonds(r.bondStop)
}

func (r *Runner) monitorBonds(stop <-chan struct{}) {
	defer r.bondWG.Done()
	link := time.NewTicker(bondLinkPoll)
	defer link.Stop()
	tick := time.NewTicker(lacpTick)
	defer tick.Stop()
	var rx <-chan slowFrame
	if r.slow != nil {
		rx = r.slow.ch
	}
	wake := r.bondWake // nil, never ready, on a runner that follows no link
	r.bondStep(time.Now(), true, nil)
	for {
		select {
		case <-stop:
			return
		case <-wake:
			r.bondStep(time.Now(), true, nil)
		case f := <-rx:
			r.bondStep(time.Now(), false, r.slow.more(f))
		case <-tick.C:
			if r.slow != nil {
				r.slow.refill()
			}
			r.bondStep(time.Now(), false, nil)
		case <-link.C:
			r.bondStep(time.Now(), true, nil)
		}
	}
}

// bondStep is one turn of the monitor: hand the received slow-protocol frames
// to their bonds, read member link state when links is set, run the LACP
// timers, and write whatever changed to the workers.
func (r *Runner) bondStep(now time.Time, links bool, frames []slowFrame) {
	defer r.operRing() // after the unlock below: with no lock held
	defer r.bondRing()
	r.bondMu.Lock()
	defer r.bondMu.Unlock()
	if !r.lacpInit {
		r.lacpInit = true
		r.lacpEnsure(now)
	}
	for _, f := range frames {
		r.lacpReceive(f, now)
	}
	for _, name := range r.bondNames() {
		r.syncBond(name, now, links, false, nil)
	}
}

// bondFirst works every bond out from the first reading of every port, and
// gives each bond's machine its first answer: at start, after the first
// reads and before the runner says it has started (runWatches), so no answer
// published as started has a bond routed that is down. The bond monitor
// starts after it, and goes on from there.
func (r *Runner) bondFirst() {
	r.mapMu.RLock()
	n := len(r.bonds)
	r.mapMu.RUnlock()
	if n == 0 {
		return
	}
	now := time.Now()
	if r.clock != nil {
		now = r.clock()
	}
	r.bondStep(now, true, nil)
}

// bondKick wakes the bond monitor to work the bonds out again now: one wake
// for any number of kicks before it looks. It only rings: it is a link hook
// (OnLinkChange, set in runWatches), rung with no lock held.
func (r *Runner) bondKick() {
	select {
	case r.bondWake <- struct{}{}:
	default:
	}
}

// bondMemberLink is a member's link as the bond reads it: the runner's own
// raw reading of the port, the link monitor's (r.link), up when it is up
// whatever its machine's hold says. known is false when there is nothing to
// go by: the port is not followed, has not been read, its last read failed,
// or the monitor has stopped. Not knowing is not down: the bond keeps what
// it last knew of the member (syncBond), unless a loss was recorded since.
// downs counts the losses recorded of the port, for a loss and a recovery
// both between two looks of the bond, and for a loss followed by a read that
// failed.
func (r *Runner) bondMemberLink(ifname string) (up, known bool, downs uint64) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	l := r.bondMemberLinkLocked(ifname)
	return l.up, l.known, l.downs
}

// bondMemberLinkLocked is bondMemberLink with linkMu held. Caller holds
// linkMu.
func (r *Runner) bondMemberLinkLocked(ifname string) bondLook {
	if r.linkState != nil {
		return bondLook{up: r.linkState(ifname), known: true}
	}
	w := r.linkWatches[ifname]
	reading, seen := r.link[ifname]
	switch {
	case w == nil || r.linkStopped:
		return bondLook{}
	case w.gone:
		return bondLook{known: true, downs: w.downs}
	case w.unreadable || !seen:
		return bondLook{downs: w.downs}
	}
	return bondLook{up: reading.up, known: true, downs: w.downs}
}

// bondLook is a member's link as a bond last knew it (syncBond), or as it
// was read (bondMemberLinkLocked).
type bondLook struct {
	up    bool
	known bool
	downs uint64
}

func (r *Runner) bondNames() []string {
	r.mapMu.RLock()
	names := make([]string, 0, len(r.bonds))
	for name := range r.bonds {
		names = append(names, name)
	}
	r.mapMu.RUnlock()
	sort.Strings(names)
	return names
}

// bondPorts returns a bond's applied state and its members' dataplane ports,
// in member order.
func (r *Runner) bondPorts(name string) (bondApplied, []uint16, bool) {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	ap, ok := r.bonds[name]
	if !ok {
		return ap, nil, false
	}
	ports := make([]uint16, len(ap.members))
	for i, m := range ap.members {
		ports[i] = r.Ports[m]
	}
	return ap, ports, true
}

// syncBond brings one bond's member state on the workers in line with what
// its links and LACP say now. Caller holds bondMu.
//
// links: read the members' kernel link state (a static bond has nothing else
// to go on, so it is left alone when links is false). An LACP bond's pass
// without it reads them all the same when one was read otherwise since the
// last look (bondMembersMoved): no upward bundle is worked out from links
// that no longer stand, on any path.
//
// force: write the state even if it is what was written last (a commit
// changed the bond, so "last" no longer describes the workers).
//
// setMembers, when non-nil, is a new member list to program in the same
// fan-out as the member state, so no packet is hashed onto a member the list
// just gained before its state is known.
func (r *Runner) syncBond(name string, now time.Time, links, force bool, setMembers []uint16) {
	ap, ports, ok := r.bondPorts(name)
	if !ok {
		return
	}
	lb := r.lacp[name]
	if lb == nil && !links {
		return
	}
	if !links && r.bondMembersMoved(name) {
		// An LACP timer or a partner's LACPDU, with a member read otherwise
		// since the links were last looked at: what was last read of them
		// no longer stands, and a bundle worked out from it could end an up
		// hold on members that are gone. They are read again now, as on a
		// link pass.
		links = true
	}
	var collecting, active []uint16
	var out []dataplane.RawFrame
	if bye := r.lacpBye[name]; len(bye) > 0 {
		out = bye // a bundle that was given up: its goodbyes go first
		delete(r.lacpBye, name)
	}
	members := make(map[string]string, len(ap.members))
	below := false
	// The members' links, when read: a member that cannot be read is what
	// the bond last knew of it, unless a loss was recorded of it since the
	// last look: then it is down until a read says up again, and the loss
	// is taken in here, not consumed with the read that failed.
	//
	// kept counts the members read up now and at the last look with no
	// loss recorded between: up throughout, as far as anyone can tell.
	// back is the members read up now with a loss recorded since the last
	// look: lost and back between two looks. dropped is any member lost
	// since the last look, back or not.
	var (
		look    map[string]bondLook
		read    map[string]bondLook // as read now, for the machine (bondFeed)
		back    map[string]bool
		known   bool
		dropped bool
		kept    int
	)
	if !links {
		look = r.bondLooks[name] // an LACP tick: the links as last read
	} else {
		last := r.bondLooks[name]
		look = make(map[string]bondLook, len(ap.members))
		read = make(map[string]bondLook, len(ap.members))
		for _, m := range ap.members {
			up, ok, downs := r.bondMemberLink(m)
			read[m] = bondLook{up: up, known: ok, downs: downs}
			was := last[m]
			lost := was.known && downs != was.downs
			switch {
			case ok:
			case lost:
				up = false
			default:
				up = was.up
			}
			known = known || ok || was.known
			dropped = dropped || lost || (was.known && was.up && !up)
			if ok && up && was.known && was.up && !lost {
				kept++
			}
			if ok && up && lost {
				if back == nil {
					back = map[string]bool{}
				}
				back[m] = true
			}
			look[m] = bondLook{up: up, known: ok || was.known, downs: downs}
		}
		if r.bondLooks == nil {
			r.bondLooks = map[string]map[string]bondLook{}
		}
		r.bondLooks[name] = look
	}
	if lb == nil {
		for i, m := range ap.members {
			members[m] = bondMemberLinkDown
			if look[m].up {
				active = append(active, ports[i])
				members[m] = bondMemberActive
			}
		}
	} else {
		if links {
			for i, m := range ap.members {
				l := look[m]
				if !l.known {
					continue
				}
				if back[m] {
					// Lost and back since the last look: the aggregator is
					// told of the loss first, so the partner's agreement
					// from before it is not taken for a current one.
					lb.agg.SetLink(ports[i], false, now)
				}
				lb.agg.SetLink(ports[i], l.up, now)
			}
		}
		lb.agg.Advance(now)
		collecting = lb.agg.Collecting()
		active = lb.agg.Distributing()
		for _, f := range lb.agg.Drain() {
			out = append(out, dataplane.RawFrame{Port: f.Port, Data: f.Data})
		}
		below = lb.agg.BelowMinLinks()
		for _, ps := range lb.agg.Status() {
			members[lb.ports[ps.ID]] = LACPMemberState(ps, below)
		}
	}
	if ap.minLinks > 0 && len(active) < ap.minLinks {
		// Below min-links the bond sends nothing. An LACP bond has told its
		// partner by now (Aggregator.SetMinLinks holds every link out of
		// sync), unless it is the partner that has too few links in sync:
		// then this is what stops the sending. A static bond has nobody to
		// tell, and accepts what arrives.
		below = true
		active = nil
		if lb == nil {
			for m, st := range members {
				if st == bondMemberActive {
					members[m] = bondMemberHeld
				}
			}
		}
	}
	sig := fmt.Sprint(lb != nil, collecting, active)
	if force || r.bondSig[name] != sig {
		ifID, isLACP := ap.ifID, lb != nil
		r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
			if setMembers != nil {
				dp.SetBondMembers(ifID, setMembers)
			}
			dp.SetBondLACP(ifID, isLACP, collecting)
			dp.SetBondActive(ifID, active)
		})
		if r.bondSig == nil {
			r.bondSig = map[string]string{}
		}
		r.bondSig[name] = sig
	}
	// The workers first, the partner second: an LACPDU that says "I am
	// collecting" must not leave before the member accepts frames.
	r.txSlow(out)

	state := BondStateDown
	switch {
	case len(active) > 0:
		state = BondStateUp
	case below:
		state = BondStateBelowMin
	}
	r.bondReport(name, state, members)

	up := len(active) > 0
	wasUp := r.bondUp[name]
	if was, known := r.bondUp[name]; !known || was != up {
		if r.bondUp == nil {
			r.bondUp = map[string]bool{}
		}
		r.bondUp[name] = up
		switch {
		case !up:
		case r.annHold:
			// A commit is being applied: it may be undone, and the bond
			// with it. ReleaseBondAnnounce sends this when the commit ends.
			if r.annHeld == nil {
				r.annHeld = map[string]bool{}
			}
			r.annHeld[name] = true
		default:
			r.bondAnnounce(name)
		}
		r.bondBell.Store(true) // the hooks are rung once bondMu is released (bondRing)
		r.vrrpKick()           // a virtual router on the bond follows it now, not at its next poll
	}

	// The bond's machine: the bundle, a member to send on or none. An LACP
	// bond knows that from the protocol whatever its members' links read;
	// a static bond, from its members, and not at all when none of them
	// was ever read. Why it is down: no member with a link; else below
	// min-links; else, for an LACP bond, no member its partner agreed to.
	//
	// A bundle up at the last look and now may still have been without
	// enough members in between, unseen: when a member was lost since the
	// last look (back since or not: the one carrying it now may be another
	// that came up meanwhile), and fewer than the bundle needs (one, or
	// min-links) were up throughout. Its loss stamp moves, for the workers to
	// forget what they learned of their neighbors there. More often than not
	// that is one member handing over to another with no outage, and a stamp
	// too many costs a resolution, where one too few keeps a neighbor that
	// has moved.
	if !links && lb == nil {
		return
	}
	carrier := false
	for _, l := range look {
		carrier = carrier || l.up
	}
	reading := bondReading{up: up, known: up || lb != nil || known}
	switch {
	case up:
	case !carrier:
		reading.why = OperReasonCarrier
	case below:
		reading.why = OperReasonMinLinks
	case lb != nil:
		reading.why = OperReasonLACP
	default:
		reading.why = OperReasonCarrier
	}
	reading.missed = links && wasUp && up && dropped && kept < max(1, ap.minLinks)
	reading.read = read
	r.bondFeed(name, bondIdentity(name, ap), reading)
}

// bondReading is a bond's bundle as syncBond worked it out, for its machine.
type bondReading struct {
	up, known bool       // a member to send on; known false is no answer
	why       OperReason // why not, when it is known and down
	missed    bool       // up at the last look and now, possibly lost in between
	// read is the members' links as read for this reading (nil: not read,
	// an LACP tick), for the machine to tell whether the reading still
	// stands when it wants one (bondStaleLocked).
	read map[string]bondLook
}

// bondFeed gives a bond's machine its bundle, as the link monitor gives a
// port's machine a read: the decision, its loss stamp and its revision are
// published there (operNoteLocked), and the operational hook is rung by the
// caller once it holds no lock. The bundle is not a raw reading of a link
// (Link, LinkReading answer nothing for a bond, whose consumers read it by
// their own rule): it is kept with the bond's watch, for
// the machine to be given again whenever it wants a read (operService), and
// so is the bond's identity, which a commit can change live (SetBond).
// The monitor's goroutine owns the machines' deadlines, and is woken when
// this moved one earlier, as by a poll (linkPolled), or answered a read the
// machine was owed (bondStaleLocked). Caller holds bondMu.
//
// A bundle lost and back unseen (missed) is a loss: its stamp moves. One in
// its up hold is given the loss too, so the hold it was in ends and a new
// one begins, with a stamp of its own for the next hops to be asked anew; a
// bond routed throughout stays so, and only its loss stamp moves.
func (r *Runner) bondFeed(name string, id linkIdentity, b bondReading) {
	now := linkNow()
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	w := r.linkWatches[name]
	if w == nil || w.src != linkSrcBond || r.linkStopped {
		return
	}
	w.id = id
	w.bundleUp, w.bundleKnown, w.bundleWhy = b.up, b.known, b.why
	if b.read != nil {
		if r.bondRead == nil {
			r.bondRead = map[string]map[string]bondLook{}
		}
		r.bondRead[name] = b.read
	}
	owed := w.owed
	w.owed = false
	w.observedAt = now
	if b.known {
		w.read, w.lastGoodAt = true, now
	}
	m, now := r.operMachineLocked(name, now)
	if m == nil {
		return
	}
	beforeAt, beforeKind := m.nextDeadline()
	if b.missed {
		slog.Info("bond: the bundle may have been lost and back between two looks", "interface", name)
		if !m.status().Eligible {
			r.operNoteLocked(m, m.observe(now, OperDown, OperReasonCarrier))
		}
		r.operLostLocked(m)
	}
	r.bondObserveLocked(w, m, now)
	if at, kind := m.nextDeadline(); owed || kind != operDueNone && (beforeKind == operDueNone || at.Before(beforeAt)) {
		r.operKick()
	}
}

// bondStaleLocked reports whether a member of the bond w has been read
// otherwise since the bond last worked its bundle out (bondFeed): a reading
// changed, a read failed or worked again, a loss was recorded. The bundle
// kept with w no longer speaks for now, and a machine that wants a read is
// not given it (operService) but waits for the bond to look again. Caller
// holds linkMu.
func (r *Runner) bondStaleLocked(w *linkWatch) bool {
	for m, l := range r.bondRead[w.name] {
		if r.bondMemberLinkLocked(m) != l {
			return true
		}
	}
	return false
}

// bondMembersMoved is bondStaleLocked for the bond name, taking linkMu: a
// member of it was read otherwise since the bond last worked its bundle out.
// False for a bond the link monitor does not follow.
func (r *Runner) bondMembersMoved(name string) bool {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	w := r.linkWatches[name]
	return w != nil && w.src == linkSrcBond && !r.linkStopped && r.bondStaleLocked(w)
}

// bondObserveLocked gives a bond's machine the bundle as last worked out: up
// or down, with why, or no answer. Caller holds linkMu.
func (r *Runner) bondObserveLocked(w *linkWatch, m *operMachine, now time.Time) {
	if !w.bundleKnown {
		r.operNoteLocked(m, m.readFailed(now))
		return
	}
	state := OperUp
	if !w.bundleUp {
		state = OperDown
	}
	r.operNoteLocked(m, m.observe(now, state, w.bundleWhy))
}

// bondAnnounce sends a gratuitous ARP and an unsolicited neighbor
// advertisement for every address on a bond and on its VLANs. syncBond calls
// it when the bond gains its first member to send on: after a start (the
// bond's MAC may be a new one: `mac` changed, or the first member did), and
// after an outage, when the switch may have aged the address out. Without it
// a neighbor goes on sending to the old address until its own entry expires.
// Caller holds bondMu.
func (r *Runner) bondAnnounce(name string) {
	r.mapMu.RLock()
	var ids []uint16
	for lif, id := range r.IfIDs {
		if lif.Device == name {
			ids = append(ids, id)
		}
	}
	r.mapMu.RUnlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	r.bondAnnounced += len(ids)
	r.ExecOne(func(dp *dataplane.Dataplane) {
		for _, id := range ids {
			dp.SendGratuitousArp(id)
			dp.SendUnsolicitedNA(id)
		}
	})
}

// BondSends reports whether a bond has a member to send on now.
func (r *Runner) BondSends(name string) bool {
	r.bondMu.Lock()
	defer r.bondMu.Unlock()
	return r.bondUp[name]
}

// HoldBondAnnounce keeps back the announcement of a bond that comes up, until
// ReleaseBondAnnounce. The engine holds it while it applies a commit: a
// commit can bring a bond up (min-links lowered, a member added) and then
// fail at a later step, and the peers would have been told of addresses and
// of a bundle the router does not keep.
func (r *Runner) HoldBondAnnounce() {
	r.bondMu.Lock()
	r.annHold = true
	r.bondMu.Unlock()
}

// ReleaseBondAnnounce ends the hold: every bond that came up during it and is
// up now announces its addresses, as it would have then. It returns those
// bonds, so that the caller does not announce an address on one a second
// time.
func (r *Runner) ReleaseBondAnnounce() []string {
	r.bondMu.Lock()
	defer r.bondMu.Unlock()
	r.annHold = false
	var out []string
	for name := range r.annHeld {
		if r.bondUp[name] {
			out = append(out, name)
		}
	}
	r.annHeld = nil
	sort.Strings(out)
	for _, name := range out {
		r.bondAnnounce(name)
	}
	return out
}

// SetBond reconciles every bond with the configuration, live: its member
// list, min-links, and whether and how it runs LACP. A brand-new bond is a
// new port: its commit restarts the runner, which creates it at Start, so it
// is not handled here.
//
// A port that joins a bond carrying double-tagged units has its netdev raised
// for them first, here and not when the commit is checked (checking writes
// nothing to the kernel); the netdev's refusal fails the commit, which the
// engine then takes back, and the bond is left as it was.
func (r *Runner) SetBond(cfg *config.Config) error {
	defer r.operRing() // after the unlock below: with no lock held
	defer r.bondRing()
	r.bondMu.Lock()
	defer r.bondMu.Unlock()
	now := time.Now()
	if r.clock != nil {
		now = r.clock()
	}
	for _, name := range sortedIfNames(cfg) {
		bc := cfg.Interfaces[name].Bond
		if bc == nil {
			continue
		}
		old, _, ok := r.bondPorts(name)
		if !ok {
			continue
		}
		next := appliedOf(old.ifID, old.mac, bc)
		if old.sameSettings(next) {
			continue
		}
		moved := !sameStrSlice(old.members, next.members)
		if moved {
			// A port that joins carries the bond's double-tagged units from now
			// on, and its netdev was raised for none of them (or not at all).
			if err := r.raiseBondPairs(cfg, name); err != nil {
				return fmt.Errorf("a port joining bond %s cannot carry its double-tagged units: %w", name, err)
			}
			// A port that leaves keeps no claim on what was raised for the bond:
			// its own pairs, if it gets any, read the netdev again.
			for _, m := range old.members {
				if !slices.Contains(next.members, m) {
					r.mapMu.Lock()
					delete(r.netdevRaised, m)
					r.mapMu.Unlock()
				}
			}
		}
		r.mapMu.Lock()
		r.bonds[name] = next
		r.mapMu.Unlock()
		r.lacpInit = true
		r.lacpEnsure(now)
		// SetBondMembers moves the link-local with the membership: a port
		// that just joined loses its own (the bond answers for the bundle
		// now), one that left becomes a routed link again and gets it back.
		var members []uint16
		if moved {
			_, members, _ = r.bondPorts(name)
		}
		r.syncBond(name, now, true, true, members)
	}
	return nil
}

// BondActiveMembers returns the set of member ports a bond sends on, as
// programmed in the dataplane (for `show bond`). nil if not a bond.
func (r *Runner) BondActiveMembers(name string) map[uint16]bool {
	r.mapMu.RLock()
	ap, ok := r.bonds[name]
	r.mapMu.RUnlock()
	if !ok {
		return nil
	}
	var active []uint16
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if i == 0 {
			active = append([]uint16(nil), dp.BondActive(ap.ifID)...)
		}
	})
	set := map[uint16]bool{}
	for _, p := range active {
		set[p] = true
	}
	return set
}

// AddBondHook adds fn to the hooks rung when any bond gains its first member
// to send on or loses its last, and returns what removes it again. fn runs on
// the bond monitor's goroutine, or the commit's, or the one that starts the
// runner, with no runner lock held, after the change: it is a bell, and must
// not block. Changes that come faster than the hooks are rung are rung for
// once.
func (r *Runner) AddBondHook(fn func()) (remove func()) {
	h := &fn
	r.bondHookMu.Lock()
	r.bondHooks = append(r.bondHooks, h)
	r.bondHookMu.Unlock()
	return func() {
		r.bondHookMu.Lock()
		defer r.bondHookMu.Unlock()
		r.bondHooks = slices.DeleteFunc(r.bondHooks, func(x *func()) bool { return x == h })
	}
}

// bondRing rings every bond hook if a bond's bundle changed since they were
// last rung. The caller holds no runner lock.
func (r *Runner) bondRing() {
	if !r.bondBell.Swap(false) {
		return
	}
	r.bondHookMu.Lock()
	fns := make([]func(), 0, len(r.bondHooks))
	for _, h := range r.bondHooks {
		fns = append(fns, *h)
	}
	r.bondHookMu.Unlock()
	for _, fn := range fns {
		fn()
	}
}

// BondLACPUp reports, for a bond that runs LACP, whether it has a member to
// send on. lacp is false for a static bond (and for a name that is no bond):
// its state is its members' link state, which the caller can read itself.
//
// It goes by the bond's configuration, not by whether the protocol has run
// yet: an LACP bond is down from the moment it exists until its partner has
// agreed, including the instant before the monitor's first look.
func (r *Runner) BondLACPUp(name string) (up, lacp bool) {
	r.bondMu.Lock()
	defer r.bondMu.Unlock()
	if ap, _, ok := r.bondPorts(name); !ok || ap.lacp == "" {
		return false, false
	}
	return r.bondUp[name], true
}
