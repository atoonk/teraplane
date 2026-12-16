package runner

import (
	"fmt"
	"sort"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// A bond's member state has one writer: syncBond. It works out which members
// may receive and which may send (the kernel link state for a static bond,
// the LACP engine for an LACP bond, min-links for both) and writes that to
// every worker when it differs from what was written last.
//
// Three things call it, and bondMu puts them in one order:
//
//   - the monitor's link poll and LACP tick,
//   - a slow-protocol frame arriving on a member (lacp.go),
//   - SetBond, when a commit changes a bond.
//
// Lock order: bondMu, then mapMu (short reads) or r.mu (the fan-out to the
// workers). Nothing that a worker can wait on takes bondMu.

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
	r.bondStep(time.Now(), true, nil)
	for {
		select {
		case <-stop:
			return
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

// memberUp reports whether a member's link is up.
func (r *Runner) memberUp(ifname string) bool {
	if r.linkState != nil {
		return r.linkState(ifname)
	}
	return linkUp(ifname)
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
// to go on, so it is left alone when links is false).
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
	var collecting, active []uint16
	var out []dataplane.RawFrame
	if bye := r.lacpBye[name]; len(bye) > 0 {
		out = bye // a bundle that was given up: its goodbyes go first
		delete(r.lacpBye, name)
	}
	members := make(map[string]string, len(ap.members))
	below := false
	if lb == nil {
		for i, m := range ap.members {
			members[m] = bondMemberLinkDown
			if r.memberUp(m) {
				active = append(active, ports[i])
				members[m] = bondMemberActive
			}
		}
	} else {
		if links {
			for i, m := range ap.members {
				lb.agg.SetLink(ports[i], r.memberUp(m), now)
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
		if r.bondHook != nil {
			r.bondHook()
		}
		r.vrrpKick() // a virtual router on the bond follows it now, not at its next poll
	}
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
func (r *Runner) SetBond(cfg *config.Config) {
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
		r.mapMu.Lock()
		r.bonds[name] = next
		r.mapMu.Unlock()
		r.lacpInit = true
		r.lacpEnsure(now)
		// SetBondMembers moves the link-local with the membership: a port
		// that just joined loses its own (the bond answers for the bundle
		// now), one that left becomes a routed link again and gets it back.
		var members []uint16
		if !sameStrSlice(old.members, next.members) {
			_, members, _ = r.bondPorts(name)
		}
		r.syncBond(name, now, true, true, members)
	}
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

// SetBondHook registers fn to be called when any bond gains its first member
// to send on or loses its last. fn runs on the monitor goroutine (or the
// commit's) with the bond lock held: it must not block or call back in.
func (r *Runner) SetBondHook(fn func()) {
	r.bondMu.Lock()
	r.bondHook = fn
	r.bondMu.Unlock()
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
