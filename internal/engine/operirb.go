package engine

import (
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// An irb unit has no link of its own. Routing may use it while its bridge
// domain has a member that is up: a local member (a port, a VLAN unit of
// one, a bond, a memif or a vhost-user port) that routing may use, or a
// VXLAN tunnel member, which has no carrier and counts as up. A domain with
// no member at all is down; so is one whose only extension is EVPN until
// EVPN has learned a remote VTEP to build a tunnel to.
//
// The answer is derived in each sync from the same view of the runner the
// ports are read from, from each member's eligible answer: the members'
// holds and damping are the only ones, and an irb has no machine of its own.

// irbDomain is one irb unit's bridge domain as routing sees it.
type irbDomain struct {
	bridge  string      // "" when no bridge domain names the unit
	members []irbMember // its local members, in name order
	// static is a VXLAN member with a configured remote; evpn one EVPN has
	// learned a remote VTEP for, and evpnGone the domain's count of the
	// times its last learned VTEP went (evpnView.gone).
	static   bool
	evpn     bool
	evpnGone uint64
	// vxlan is the domain's vxlan block (nil for none): its VNI, local
	// address and configured remotes are part of what the unit is attached
	// by (irbAttachment).
	vxlan *config.VXLANConfig
}

// tunnel says the domain has a VXLAN member, which has no carrier and
// counts as up.
func (d irbDomain) tunnel() bool { return d.static || d.evpn }

// irbMember is one local member of a bridge domain.
type irbMember struct {
	lif config.LogicalIf
	// follow is false for a member whose port has `link-follow disable`:
	// routing uses that port whatever its link reads, and so the domain
	// counts it as up.
	follow bool
}

// evpnView is what EVPN has learned of the bridge domains
// (noteEVPNTunnels): learned is the domains with at least one remote VTEP,
// and gone counts, by domain, the times the last one went. A count only
// grows, and is kept for a domain that is no longer scanned.
type evpnView struct {
	learned map[string]bool
	gone    map[string]uint64
}

// irbTopology is every irb unit of eff with its bridge domain, from the
// effective bridge configuration (which has no inactive interface or unit):
// each member by its configured name, as the runner keys its links, whatever
// driver or device backs it. evpn counts only for a domain whose vxlan block
// has evpn.
func irbTopology(eff *config.Config, evpn evpnView) map[config.LogicalIf]irbDomain {
	irb := eff.Interfaces[config.IRBDevice]
	if irb == nil {
		return nil
	}
	out := make(map[config.LogicalIf]irbDomain, len(irb.VLANs))
	for unit := range irb.VLANs {
		out[config.LogicalIf{Device: config.IRBDevice, VLAN: unit}] = irbDomain{}
	}
	unitOf := map[string]config.LogicalIf{}
	for name, bd := range eff.Bridges {
		if bd == nil {
			continue
		}
		unit, ok := config.IRBUnit(bd.L3Interface)
		if !ok {
			continue
		}
		lif := config.LogicalIf{Device: config.IRBDevice, VLAN: unit}
		if _, ok := out[lif]; !ok {
			continue
		}
		d := irbDomain{bridge: name}
		if vx := bd.VXLAN; vx != nil {
			d.vxlan = vx
			d.static = len(vx.Remotes) > 0
			if vx.EVPN {
				d.evpn, d.evpnGone = evpn.learned[name], evpn.gone[name]
			}
		}
		out[lif] = d
		unitOf[name] = lif
	}
	member := func(bridge string, m irbMember) {
		lif, ok := unitOf[bridge]
		if !ok {
			return
		}
		d := out[lif]
		d.members = append(d.members, m)
		out[lif] = d
	}
	for _, name := range slices.Sorted(maps.Keys(eff.Interfaces)) {
		ifc := eff.Interfaces[name]
		if ifc == nil || name == config.IRBDevice {
			continue
		}
		follow := !ifc.LinkFollowDisable
		if ifc.Bridge != "" {
			member(ifc.Bridge, irbMember{config.LogicalIf{Device: name}, follow})
		}
		for _, vid := range slices.Sorted(maps.Keys(ifc.VLANs)) {
			if sub := ifc.VLANs[vid]; sub != nil && sub.Bridge != "" {
				member(sub.Bridge, irbMember{config.LogicalIf{Device: name, VLAN: vid}, follow})
			}
		}
	}
	return out
}

// irbAttachment is what an irb unit is attached to its domain by: the
// domain, the unit's own dataplane interface, each local member by name and
// interface, and the VXLAN tunnel's VNI, local address and configured
// remotes. An interface id is -1 where there is none.
type irbAttachment struct {
	bridge  string
	bvi     int
	members map[config.LogicalIf]int
	vni     uint32
	local   netip.Addr
	remotes map[netip.Addr]bool
}

// irbAttachmentOf is unit's attachment to d, with the interface ids idOf
// gives (nil: none known, every id -1).
func irbAttachmentOf(unit config.LogicalIf, d irbDomain, idOf func(config.LogicalIf) (uint16, bool)) irbAttachment {
	id := func(lif config.LogicalIf) int {
		if idOf != nil {
			if n, ok := idOf(lif); ok {
				return int(n)
			}
		}
		return -1
	}
	a := irbAttachment{bridge: d.bridge, bvi: id(unit), members: make(map[config.LogicalIf]int, len(d.members))}
	for _, m := range d.members {
		a.members[m.lif] = id(m.lif)
	}
	if vx := d.vxlan; vx != nil {
		a.vni, a.local = vx.VNI, vx.Local
		a.remotes = make(map[netip.Addr]bool, len(vx.Remotes))
		for _, r := range vx.Remotes {
			a.remotes[r] = true
		}
	}
	return a
}

// lostIn says that something a is attached by is not in b: another domain,
// another interface for the unit, a member gone or on another interface,
// another VNI or local address, a configured remote gone. What a neighbor
// was learned through may be among it. What b only adds (a member, a
// remote) takes nothing a neighbor was learned through.
func (a irbAttachment) lostIn(b irbAttachment) bool {
	if a.bridge != b.bridge || a.bvi != b.bvi || a.vni != b.vni || a.local != b.local {
		return true
	}
	for m, id := range a.members {
		if was, ok := b.members[m]; !ok || was != id {
			return true
		}
	}
	for r := range a.remotes {
		if !b.remotes[r] {
			return true
		}
	}
	return false
}

// irbTrack is what the last derivation of an irb unit saw, for the next:
// kept while the unit is present, and dropped when a sync finds it absent.
type irbTrack struct {
	attach    irbAttachment
	memberMax uint64 // the greatest loss stamp of any member, as the runner read it
	evpnGone  uint64 // the domain's count of last-VTEP withdrawals
	eligible  bool   // the unit's eligibility (IRBOper.Eligible)
	// memberAt is when a member's loss was last stamped while the unit
	// stayed eligible, and memberOwed says a later one is waiting for
	// irbMemberLossEvery to pass since (deriveIRB).
	memberAt   time.Time
	memberOwed bool
}

// irbMemberLossEvery is the least time between two stamps an irb unit takes
// for its members' losses while it stays eligible. A variable for the tests.
var irbMemberLossEvery = time.Second

// irbState is what one sync derived for an irb unit.
type irbState struct {
	IRBOper
	// lossRev is the unit's loss stamp (rib.Link.LossRev).
	lossRev uint64
	// track is what the next derivation compares with, and owed says the
	// unit's attachment changed while a commit is being applied: it is
	// stamped once the commit's steps are done (irbHold).
	track irbTrack
	owed  bool
	// primeRev is the up hold the unit waits out (runner.OperLink.PrimeRev:
	// its next hops are asked for, operprime.go), zero for none: a unit
	// that is not eligible, with a member in its up hold, comes back when
	// that member's hold ends, and is in the member's hold meanwhile.
	primeRev uint64
	// due is when a member's loss that was not stamped yet is (zero: none
	// waits). The engine syncs again then (irbDueLocked).
	due time.Time
}

// IRBOper is an irb unit's routing eligibility, as its bridge domain's
// members gave it in the last sync, before `link-follow disable` on the irb
// interface is applied.
type IRBOper struct {
	Bridge   string
	Eligible bool
	// Reason is why it is not eligible: "no-members" (no member at all, or
	// an EVPN domain that has learned no remote VTEP and has no other) or
	// "members-down" (no member routing may use). Empty when eligible.
	Reason string
}

// irbDerive is one derivation of an irb unit: its domain and attachment
// now, the last derivation's track (had: there was one since the unit was
// last absent), whether a commit's steps are being applied (held) or one
// left the unit a stamp to take (owed), its stamp so far, and the time of
// the sync (zero: a caller that does not model time, and every member's
// loss is stamped at once).
type irbDerive struct {
	d      irbDomain
	attach irbAttachment
	prev   irbTrack
	had    bool
	held   bool
	owed   bool
	stamp  uint64
	now    time.Time
}

// deriveIRB is an irb unit's state from one view of the runner.
//
// Eligibility: the unit is up while a member routing may use is (a member
// with `link-follow disable` counts as up, whatever its link reads), or the
// domain has a VXLAN tunnel.
//
// Up hold: a unit that is not eligible is in the up hold of any member that
// is in its own (primeRev, the latest member hold's stamp): the unit is
// eligible again the moment that hold ends, and its next hops are asked
// for meanwhile, as a port's are. It has no hold of its own: its members'
// are the only ones.
//
// The loss stamp is the irb's own. Like a port's it only grows, and a reader
// that last saw a smaller one forgets what it learned of the irb's
// neighbors (dataplane.ConnectedPlan.LossRev). It is conservative: the unit
// cannot tell which member a neighbor was learned through, so whatever may
// have taken a way in away forgets them all. A new stamp is taken when
//   - the unit is first seen, or seen again after a sync found it absent;
//   - a member's loss stamp grew, as the runner reads it: any member, up or
//     down, `link-follow disable` or not (that changes only eligibility).
//     While the unit stays eligible, at most one such stamp is taken per
//     irbMemberLossEvery: a loss inside the window is stamped at its end
//     (due), never dropped. Each stamp forgets every neighbor of the
//     domain, and one member that flaps inside its up hold would otherwise
//     do that on every flap while the others carry the traffic. A loss
//     that leaves the unit ineligible is stamped at once (below);
//   - the domain's last learned VTEP went (evpnGone grew);
//   - something it was attached by was lost (irbAttachment.lostIn). While
//     a commit's steps are being applied (held) the configuration is ahead
//     of the dataplane, and the change is owed instead: stamped by the first
//     derivation after the steps (owed), once the members have moved;
//   - the unit is no longer eligible.
//
// A new stamp is past seq, which is every stamp the engine gave any irb
// unit or read of any link, and every member's: a unit whose dataplane
// interface reuses another's number is never behind what the workers
// applied there.
func deriveIRB(in irbDerive, view func(config.LogicalIf) runner.OperLink, seq *uint64) irbState {
	d := in.d
	s := irbState{IRBOper: IRBOper{Bridge: d.bridge, Eligible: d.tunnel()}, lossRev: in.stamp}
	var newest, hold uint64
	for _, m := range d.members {
		l := view(m.lif)
		newest = max(newest, l.LossRev)
		s.Eligible = s.Eligible || l.Eligible || !m.follow
		hold = max(hold, l.PrimeRev) // a member in its hold is not eligible
	}
	if !s.Eligible {
		s.primeRev = hold
		s.Reason = "members-down"
		if len(d.members) == 0 && !d.tunnel() {
			s.Reason = "no-members"
		}
	}
	s.track = irbTrack{attach: in.attach, memberMax: newest, evpnGone: d.evpnGone, eligible: s.Eligible}
	lost := in.had && in.prev.attach.lostIn(in.attach)
	if in.held && (in.owed || lost || !in.had) {
		// The steps that move the members may come after this sync: what
		// is learned until they are done may be through a way in that
		// goes. Owed until they are, and compared with what the unit had
		// before the commit meanwhile.
		s.owed = true
		if lost {
			s.track.attach = in.prev.attach
		}
		lost = false
	}
	at := !in.had || (in.owed && !in.held) || lost ||
		d.evpnGone > in.prev.evpnGone ||
		(in.prev.eligible && !s.Eligible)
	member := newest > in.prev.memberMax || in.prev.memberOwed
	s.track.memberAt = in.prev.memberAt
	if member && !at && in.prev.eligible && s.Eligible && !in.now.IsZero() &&
		in.now.Sub(in.prev.memberAt) < irbMemberLossEvery {
		// The unit stays eligible and stamped a member's loss within the
		// window: this one waits for its end.
		s.track.memberOwed = true
		s.due = in.prev.memberAt.Add(irbMemberLossEvery)
		member = false
	}
	if at || member {
		*seq = max(*seq, newest, in.stamp) + 1
		s.lossRev = *seq
		if member || in.prev.memberOwed {
			s.track.memberAt = in.now
		}
	}
	return s
}

// irbOweChanged marks every irb unit that cfg attaches otherwise than old
// (irbAttachment, without interface ids: each configuration's members,
// domain and tunnel), either way, as owed a stamp (irbOwed): a commit from
// one to the other is being undone. Caller holds e.mu.
func (e *Engine) irbOweChanged(cfg, old *config.Config) {
	a, b := irbTopology(cfg, evpnView{}), irbTopology(old, evpnView{})
	for _, units := range []map[config.LogicalIf]irbDomain{a, b} {
		for lif := range units {
			x, y := irbAttachmentOf(lif, a[lif], nil), irbAttachmentOf(lif, b[lif], nil)
			if x.lostIn(y) || y.lostIn(x) {
				if e.irbOwed == nil {
					e.irbOwed = make(map[config.LogicalIf]bool)
				}
				e.irbOwed[lif] = true
			}
		}
	}
}

// IRBOper is every irb unit's eligibility as the last sync derived it,
// keyed by unit (config.LogicalIf{Device: "irb", VLAN: unit}); nil before the
// first sync that followed a runner. Safe from any goroutine.
func (e *Engine) IRBOper() map[config.LogicalIf]IRBOper {
	if p := e.irbOper.Load(); p != nil {
		return *p
	}
	return nil
}

// noteEVPNTunnels records which bridge domains EVPN has given at least one
// remote VTEP, and has the links synced again when that changed: the first
// remote VTEP of an EVPN-only domain brings its irb unit up, and the last one
// withdrawn takes it down, with no commit and no link event to do it. The
// last one withdrawn is also counted (evpnView.gone), so that the irb unit
// forgets its neighbors even when a new VTEP comes before the sync reads it.
// Called by lcpEVPNSync once the runner has the tunnels, under its lock,
// which keeps two calls apart.
func (e *Engine) noteEVPNTunnels(domains map[string]runner.LcpEVPNDomain) {
	now := make(map[string]bool, len(domains))
	for bd, d := range domains {
		if len(d.Tunnels) > 0 {
			now[bd] = true
		}
	}
	var was evpnView
	if p := e.evpnLearned.Load(); p != nil {
		was = *p
	}
	if maps.Equal(was.learned, now) {
		return
	}
	gone := maps.Clone(was.gone)
	for bd := range was.learned {
		if !now[bd] {
			if gone == nil {
				gone = map[string]uint64{}
			}
			gone[bd]++
		}
	}
	e.evpnLearned.Store(&evpnView{learned: now, gone: gone})
	e.operBell()
}

// irbReason is why an irb unit that is not eligible is not, in a port's
// terms: the layer below it is down when every member it follows was read
// down or is in its up hold (or it has none), and it is not known when a
// member only keeps a decision made before (unreadable, restarting).
func irbReason(d irbDomain, view func(config.LogicalIf) runner.OperLink) runner.OperReason {
	for _, m := range d.members {
		if l := view(m.lif); m.follow && !l.Eligible && !l.Reason.Lost() {
			return runner.OperReasonUnreadable
		}
	}
	return runner.OperReasonLowerLayerDown
}
