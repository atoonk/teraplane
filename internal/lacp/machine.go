package lacp

import "time"

// Protocol timers (IEEE 802.1AX-2014 6.4.4). They are part of the protocol,
// not tunables: both ends assume them.
const (
	FastPeriodic  = 1 * time.Second  // LACPDU interval asked for by an end with the short timeout
	SlowPeriodic  = 30 * time.Second // and by an end with the long timeout
	ShortTimeout  = 3 * time.Second  // a partner silent this long is expired (fast rate)
	LongTimeout   = 90 * time.Second // the same at the slow rate
	AggregateWait = 2 * time.Second  // a link waits this long before joining, so links that come up together join together
	RefuseWait    = 6 * time.Second  // a partner that holds a link out of sync this long, offered ours, has that link counted out of min-links

	maxTxPerSecond = 3 // LACPDUs per link in a one-second window (see allowed)
)

// Config is one bundle's own identity and behaviour.
type Config struct {
	System         [6]byte // system ID: unique per bundle peer; two ends with the same ID see a loop
	SystemPriority uint16
	Key            uint16 // the same on every member; a partner bundles only links with one key
	Passive        bool   // speak only when spoken to
	Fast           bool   // ask the partner to send every second and give up on it after 3 s, not 90 s
}

// Port is one member link.
type Port struct {
	ID       uint16  // the caller's handle: what Receive, SetLink and the result sets use
	Number   uint16  // the LACP port number: unique within the system, never 0
	Priority uint16  // LACP port priority
	MAC      [6]byte // source address of the link's LACPDUs: the link's own, not the bundle's
}

// Selected says whether a link has a place in the bundle.
type Selected uint8

const (
	Unselected Selected = iota // no partner, or the partner just changed
	IsSelected                 // in the bundle
	Standby                    // has a partner, but not the one the bundle is with
)

func (s Selected) String() string {
	switch s {
	case IsSelected:
		return "selected"
	case Standby:
		return "standby"
	}
	return "unselected"
}

// RxState is the receive machine's state.
type RxState uint8

const (
	RxPortDisabled RxState = iota // link down
	RxExpired                     // link up, partner silent; LACPDUs go out every second
	RxDefaulted                   // gave up waiting: no partner
	RxCurrent                     // partner heard within its timeout
)

func (s RxState) String() string {
	switch s {
	case RxExpired:
		return "expired"
	case RxDefaulted:
		return "defaulted"
	case RxCurrent:
		return "current"
	}
	return "port-disabled"
}

// MuxState is the mux machine's state. Collecting and distributing are
// separate steps (independent control): a link starts accepting frames when
// the partner is in sync, and starts sending only once the partner says it is
// collecting, so nothing is sent into a link the far end still discards from.
type MuxState uint8

const (
	MuxDetached MuxState = iota
	MuxWaiting
	MuxAttached
	MuxCollecting
	MuxDistributing
)

func (s MuxState) String() string {
	switch s {
	case MuxWaiting:
		return "waiting"
	case MuxAttached:
		return "attached"
	case MuxCollecting:
		return "collecting"
	case MuxDistributing:
		return "distributing"
	}
	return "detached"
}

// Frame is one frame to transmit on a member.
type Frame struct {
	Port uint16 // Port.ID
	Data []byte
}

// PortStatus is a member's state for display.
type PortStatus struct {
	ID       uint16
	LinkUp   bool
	Actor    Info
	Partner  Info // defaults (all zero but the state) while Actor.State has Defaulted
	Rx       RxState
	Mux      MuxState
	Selected Selected
	// HeldBack: the partner keeps this link out of sync and it is counted
	// out of min-links (RefuseWait).
	HeldBack bool

	RxPDUs   uint64 // LACPDUs accepted
	TxPDUs   uint64
	RxBad    uint64 // slow-protocol frames that did not parse
	RxLoop   uint64 // LACPDUs carrying our own system ID: the link is looped back to this bundle
	RxMarker uint64 // marker requests answered
	Expiries uint64 // times the partner went silent
}

type port struct {
	Port
	enabled  bool
	actor    Info
	partner  Info
	rx       RxState
	rxUntil  time.Time // CURRENT: partner timeout; EXPIRED: when to give up
	mux      MuxState
	waitDone time.Time
	selected Selected

	// refused: the partner keeps this link out of sync although it hears us
	// say we are in sync on it (see heldBack). refusal is whether its last
	// LACPDU said so, refusedSince when the wait for the verdict began (zero
	// while it is not running).
	refused      bool
	refusal      bool
	refusedSince time.Time

	periodicOn   bool
	periodicIvl  time.Duration
	periodicNext time.Time
	ntt          bool
	txWindow     time.Time
	txInWindow   int

	markerWindow   time.Time
	markerInWindow int

	stats struct{ rx, tx, bad, loop, marker, expiries uint64 }
}

// partnerDefault is what a link assumes about a partner it has not heard:
// nobody, not in sync, so the link carries nothing. The short timeout makes
// the link send every second while it looks for one.
var partnerDefault = Info{State: Timeout}

// lagID names the bundle a link can join: its partner's system and key. A
// partner port that will not aggregate is a bundle of one.
type lagID struct {
	sysPrio uint16
	system  [6]byte
	key     uint16
	solo    uint32 // 1 + our port number when the partner port is individual
}

// Aggregator runs LACP for one bundle.
type Aggregator struct {
	cfg    Config
	ports  []*port // in the order added: ties go to the earlier
	out    []Frame
	lag    lagID
	hasLAG bool
	left   bool // Leave was called: the bundle is given up and stays so
	// minLinks, when above zero, is how many links must hear the bundle's
	// partner before any of them joins the bundle (SetMinLinks). below is
	// whether the bundle is held back for want of them.
	minLinks int
	below    bool
}

// New returns an aggregator with no members.
func New(cfg Config) *Aggregator { return &Aggregator{cfg: cfg} }

// Config returns the aggregator's configuration.
func (a *Aggregator) Config() Config { return a.cfg }

func (a *Aggregator) find(id uint16) *port {
	for _, p := range a.ports {
		if p.ID == id {
			return p
		}
	}
	return nil
}

// AddPort adds a member, link down. It is a no-op for an ID already present.
func (a *Aggregator) AddPort(pc Port) {
	if a.find(pc.ID) != nil {
		return
	}
	p := &port{Port: pc}
	p.actor = Info{
		SystemPriority: a.cfg.SystemPriority,
		System:         a.cfg.System,
		Key:            a.cfg.Key,
		PortPriority:   pc.Priority,
		Port:           pc.Number,
		State:          Aggregation | Defaulted,
	}
	if !a.cfg.Passive {
		p.actor.State |= Activity
	}
	if a.cfg.Fast {
		p.actor.State |= Timeout
	}
	p.partner = partnerDefault
	a.ports = append(a.ports, p)
}

// RemovePort removes a member and says so to the partner: one LACPDU on the
// link, out of sync, as Leave sends for every link. A partner that is told
// nothing keeps sending on a link this bundle no longer reads until its
// timeout runs out, 3 seconds at the fast rate and 90 at the slow one. The
// LACPDU is in the next Drain. The remaining members are re-evaluated on the
// next call that carries the time.
func (a *Aggregator) RemovePort(id uint16) {
	for i, p := range a.ports {
		if p.ID == id {
			a.goodbye(p)
			a.ports = append(a.ports[:i], a.ports[i+1:]...)
			return
		}
	}
}

// goodbye takes a link out of the bundle and queues the one LACPDU that tells
// the partner, whatever the transmit limit has left. Nothing is said on a link
// that was saying nothing: one that is down, or one between two passive ends.
func (a *Aggregator) goodbye(p *port) {
	p.selected = Unselected
	a.enterDetached(p)
	p.ntt = false
	if !p.periodicOn || a.left {
		return
	}
	p.stats.tx++
	pdu := PDU{Actor: p.actor, Partner: p.partner}
	a.out = append(a.out, Frame{Port: p.ID, Data: pdu.AppendFrame(nil, p.MAC)})
}

// SetMinLinks sets how many links must be up and hearing the bundle's partner
// before any of them joins the bundle; 0 or 1 asks for nothing. With fewer,
// every link is held out of sync, so the partner stops sending on the ones
// that are left instead of sending to a bundle that forwards nothing.
//
// The count is of links that hear the partner, less the ones the partner
// holds back (heldBack). It is not simply the links the partner has in sync:
// two ends that each waited for the other's "in sync" would wait for ever.
func (a *Aggregator) SetMinLinks(n int, now time.Time) {
	if a.minLinks == n {
		return
	}
	a.minLinks = n
	a.run(now)
}

// BelowMinLinks reports whether the bundle is held back because fewer links
// than SetMinLinks asked for hear its partner.
func (a *Aggregator) BelowMinLinks() bool { return a.below }

// SetLink tells the aggregator a member's link went up or down.
func (a *Aggregator) SetLink(id uint16, up bool, now time.Time) {
	p := a.find(id)
	if p == nil || p.enabled == up {
		return
	}
	p.enabled = up
	if up {
		a.enterExpired(p, now)
	} else {
		// PORT_DISABLED. What the partner said is kept: if the link comes back
		// to the same partner it rejoins without the aggregate wait.
		p.rx = RxPortDisabled
		p.partner.State &^= Synchronization
		p.actor.State &^= Expired
		p.ntt = false
		p.periodicOn = false
	}
	a.run(now)
}

// Receive handles one slow-protocol frame (a whole untagged Ethernet frame)
// that arrived on a member.
func (a *Aggregator) Receive(id uint16, frame []byte, now time.Time) {
	p := a.find(id)
	if p == nil || a.left {
		return
	}
	st, ok := Subtype(frame)
	if !ok {
		p.stats.bad++
		return
	}
	if st == SubtypeMarker {
		// Answers have a budget of their own, the size of the one LACPDUs are
		// sent under: a link that floods markers gets three answers a second
		// and delays no LACPDU.
		if resp, ok := MarkerResponse(frame, p.MAC); ok && allowed(&p.markerWindow, &p.markerInWindow, now) {
			p.stats.marker++
			a.out = append(a.out, Frame{Port: p.ID, Data: resp})
		}
		return
	}
	pdu, err := Parse(frame)
	if err != nil {
		p.stats.bad++
		return
	}
	if !p.enabled {
		return // PORT_DISABLED ignores LACPDUs
	}
	if pdu.Actor.System == a.cfg.System {
		// Our own system ID coming back: the link is cabled to another member
		// of this bundle, or the far end is a copy of us. Either way it is not
		// a partner. Left unanswered, the link expires and carries nothing.
		p.stats.loop++
		return
	}
	p.stats.rx++
	a.recordPDU(p, pdu, now)
	a.run(now)
}

// SetMode changes, on a running bundle, whether it starts the negotiation
// and which timeout it asks the partner to keep. The members tell the partner
// and stay where they are: neither is part of what makes a bundle.
func (a *Aggregator) SetMode(passive, fast bool, now time.Time) {
	if a.cfg.Passive == passive && a.cfg.Fast == fast {
		return
	}
	a.cfg.Passive, a.cfg.Fast = passive, fast
	for _, p := range a.ports {
		p.actor.State &^= Activity | Timeout
		if !passive {
			p.actor.State |= Activity
		}
		if fast {
			p.actor.State |= Timeout
		} else if p.rx == RxCurrent {
			// The partner slows to one LACPDU in 30 s as soon as it hears
			// this, and its next one may be that far away. The 3 s it had
			// left under the short timeout would expire a healthy link.
			p.rxUntil = now.Add(LongTimeout)
		}
		p.ntt = true
	}
	a.run(now)
}

// Advance moves the timers to now. Call it a few times a second.
func (a *Aggregator) Advance(now time.Time) { a.run(now) }

// Leave takes every member out of the bundle and says so to the partner: one
// LACPDU per link, out of sync, whatever the transmit limit has left. It is
// for a router that is stopping. A partner that reads it stops sending on the
// link at once; one that is told nothing keeps sending to a router that is no
// longer there until its timeout runs out, which is 3 seconds at the fast
// rate and 90 at the slow one.
//
// Nothing is said on a link that was saying nothing: one that is down, or one
// between two passive ends. After Leave the aggregator stays as it is: frames
// and the clock no longer move it.
func (a *Aggregator) Leave(now time.Time) {
	if a.left {
		return
	}
	a.hasLAG = false
	a.below = false
	for _, p := range a.ports {
		a.goodbye(p)
	}
	a.left = true
}

// Drain returns the frames to transmit since the last call.
func (a *Aggregator) Drain() []Frame {
	out := a.out
	a.out = nil
	return out
}

// Collecting returns the IDs of the members frames may be accepted from, in
// the order the members were added.
func (a *Aggregator) Collecting() []uint16 { return a.withState(Collecting) }

// Distributing returns the IDs of the members frames may be sent on.
func (a *Aggregator) Distributing() []uint16 { return a.withState(Distributing) }

func (a *Aggregator) withState(bit State) []uint16 {
	var ids []uint16
	for _, p := range a.ports {
		if p.actor.State&bit != 0 {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

// Status returns every member's state, in the order the members were added.
func (a *Aggregator) Status() []PortStatus {
	out := make([]PortStatus, len(a.ports))
	for i, p := range a.ports {
		out[i] = PortStatus{
			ID: p.ID, LinkUp: p.enabled, Actor: p.actor, Partner: p.partner,
			Rx: p.rx, Mux: p.mux, Selected: p.selected, HeldBack: p.refused,
			RxPDUs: p.stats.rx, TxPDUs: p.stats.tx, RxBad: p.stats.bad,
			RxLoop: p.stats.loop, RxMarker: p.stats.marker, Expiries: p.stats.expiries,
		}
	}
	return out
}

// ---- receive machine ----

func (a *Aggregator) enterExpired(p *port, now time.Time) {
	p.rx = RxExpired
	p.partner.State &^= Synchronization
	p.partner.State |= Timeout // send every second while waiting
	p.rxUntil = now.Add(ShortTimeout)
	p.actor.State |= Expired
	p.ntt = true
}

func (a *Aggregator) rxTimers(p *port, now time.Time) {
	if !p.enabled || now.Before(p.rxUntil) {
		return
	}
	switch p.rx {
	case RxCurrent:
		p.stats.expiries++
		a.enterExpired(p, now)
	case RxExpired:
		// DEFAULTED: the partner is gone. The link leaves the bundle.
		p.rx = RxDefaulted
		p.selected = Unselected
		p.partner = partnerDefault
		p.actor.State |= Defaulted
		p.actor.State &^= Expired
		p.ntt = true
	}
}

func (a *Aggregator) recordPDU(p *port, pdu PDU, now time.Time) {
	// update_Selected: a different partner (or a first one) means the link
	// must leave whatever it was attached to before it joins anything.
	if p.actor.State&Defaulted != 0 || !pdu.Actor.sameLink(p.partner) {
		p.selected = Unselected
		p.refused, p.refusal, p.refusedSince = false, false, time.Time{}
	}
	// update_NTT: the partner's picture of us is stale, so tell it.
	const told = Activity | Timeout | Synchronization | Aggregation
	if !pdu.Partner.sameLink(p.actor) || (pdu.Partner.State^p.actor.State)&told != 0 {
		p.ntt = true
	}
	// recordPDU. The partner is in sync with us only if it says so, it has us
	// right (or its port stands alone), and one of the two ends will keep the
	// conversation going.
	maintained := pdu.Actor.State&Activity != 0 ||
		(p.actor.State&Activity != 0 && pdu.Partner.State&Activity != 0)
	inSync := pdu.Actor.State&Synchronization != 0 && maintained &&
		(pdu.Partner.sameLink(p.actor) || pdu.Actor.State&Aggregation == 0)
	// "Out of sync" is a refusal unless the partner has this link right and
	// only has not seen us say "in sync" yet: that LACPDU may predate ours,
	// the partner may have joined since, and its word of that may be what
	// was lost. A partner that has heard us say it, that hears nothing, or
	// that names any other port as its partner here (strands crossed within
	// the bundle or with another one: what it sends arrives on this link,
	// what we send here reaches someone else) refuses the link.
	stale := pdu.Partner.sameLink(p.actor) && pdu.Partner.State&Synchronization == 0 &&
		pdu.Actor.State&(Defaulted|Expired) == 0
	p.refusal = !inSync && p.actor.State&Synchronization != 0 && !stale
	p.partner = pdu.Actor
	if inSync {
		p.partner.State |= Synchronization
	} else {
		p.partner.State &^= Synchronization
	}
	p.actor.State &^= Defaulted | Expired
	p.rx = RxCurrent
	if p.actor.State&Timeout != 0 {
		p.rxUntil = now.Add(ShortTimeout)
	} else {
		p.rxUntil = now.Add(LongTimeout)
	}
}

// ---- selection ----

func (p *port) hasPartner() bool { return p.actor.State&Defaulted == 0 }

func (p *port) lag() lagID {
	id := lagID{sysPrio: p.partner.SystemPriority, system: p.partner.System, key: p.partner.Key}
	if p.partner.State&Aggregation == 0 {
		id.solo = uint32(p.Number) + 1
	}
	return id
}

// selection picks the partner the bundle is with and gives every link its
// place. One bundle talks to one partner (system and key): the one with the
// most links that are up and have a partner. On a tie the bundle stays where
// it is; otherwise the earlier member's partner wins. Links to any other
// partner are standby: they keep talking LACP and carry nothing, and they take
// over when they become the larger group.
func (a *Aggregator) selection() {
	type cand struct {
		id lagID
		n  int
	}
	var cands []cand
	for _, p := range a.ports {
		if !p.enabled || !p.hasPartner() {
			continue
		}
		id := p.lag()
		found := false
		for i := range cands {
			if cands[i].id == id {
				cands[i].n++
				found = true
				break
			}
		}
		if !found {
			cands = append(cands, cand{id, 1})
		}
	}
	best := -1
	for i, c := range cands {
		if best < 0 || c.n > cands[best].n || (c.n == cands[best].n && a.hasLAG && c.id == a.lag) {
			best = i
		}
	}
	// With no candidate the last choice stands, so a bundle whose links all
	// went down comes back to the same partner without re-forming.
	if best >= 0 {
		a.lag, a.hasLAG = cands[best].id, true
	}
	// min-links: the links that are up and hear the bundle's partner now,
	// and that the partner does not hold back.
	heard := 0
	for _, p := range a.ports {
		if p.enabled && p.rx == RxCurrent && a.hasLAG && p.lag() == a.lag && !p.refused {
			heard++
		}
	}
	a.below = a.minLinks > 1 && heard < a.minLinks
	for _, p := range a.ports {
		switch {
		case !p.hasPartner():
			p.selected = Unselected
		case a.hasLAG && p.lag() == a.lag && !a.below:
			p.selected = IsSelected
		default:
			// Another partner's link, or the bundle's own while it is below
			// min-links: it keeps talking LACP and carries nothing.
			p.selected = Standby
		}
	}
}

// heldBack keeps each link's verdict on its partner for min-links. A partner
// may keep a link current and out of sync for good while it carries on with
// the others (a switch that has put the link in standby, or one that no
// longer hears us on it). Such a link will never carry anything, and a bundle
// that counted it would tell the partner "in sync" on its other links and
// then send nothing there, having too few that distribute.
//
// The verdict needs three things for RefuseWait, which is longer than any
// renegotiation takes: this end says "in sync" on the link, the partner's
// last LACPDU there is a refusal (recordPDU), and the partner is in sync on
// another link of the bundle. The last is what tells a link held back from
// a partner that is out of sync everywhere, as one below its own min-links
// is: two such ends counting each other out would never come back. For the
// same reason the verdict falls as soon as the partner is in sync nowhere
// else. Otherwise it stands until the partner says "in sync" on the link, or
// the link loses that partner.
func (a *Aggregator) heldBack(p *port, elsewhere bool, now time.Time) {
	switch {
	case !p.enabled || p.rx != RxCurrent || p.partner.State&Synchronization != 0:
		p.refused, p.refusal, p.refusedSince = false, false, time.Time{}
	case p.refused:
		if !elsewhere {
			p.refused, p.refusal, p.refusedSince = false, false, time.Time{}
		}
	case p.actor.State&Synchronization == 0:
		// What the partner said to our "out of sync" is no refusal.
		p.refusal, p.refusedSince = false, time.Time{}
	case !p.refusal || !elsewhere:
		p.refusedSince = time.Time{}
	case p.refusedSince.IsZero():
		p.refusedSince = now
	case now.Sub(p.refusedSince) >= RefuseWait:
		p.refused = true
	}
}

// inSyncElsewhere reports whether p's partner is in sync on another link
// that is up and hears it.
func (a *Aggregator) inSyncElsewhere(p *port) bool {
	if !p.hasPartner() {
		return false
	}
	for _, q := range a.ports {
		if q != p && q.enabled && q.rx == RxCurrent && q.hasPartner() &&
			q.partner.State&Synchronization != 0 && q.lag() == p.lag() {
			return true
		}
	}
	return false
}

// ---- mux machine ----

func (a *Aggregator) enterDetached(p *port) {
	p.mux = MuxDetached
	p.actor.State &^= Synchronization | Collecting | Distributing
	p.ntt = true
}

// ready is true when every selected link still waiting has waited long
// enough, so links that came up together attach together.
func (a *Aggregator) ready(now time.Time) bool {
	for _, p := range a.ports {
		if p.mux == MuxWaiting && p.selected == IsSelected && now.Before(p.waitDone) {
			return false
		}
	}
	return true
}

func (a *Aggregator) muxStep(p *port, now time.Time) bool {
	psync := p.partner.State&Synchronization != 0
	switch p.mux {
	case MuxDetached:
		if p.selected != Unselected {
			p.mux = MuxWaiting
			p.waitDone = now.Add(AggregateWait)
			return true
		}
	case MuxWaiting:
		if p.selected == Unselected {
			a.enterDetached(p)
			return true
		}
		if p.selected == IsSelected && a.ready(now) {
			p.mux = MuxAttached
			p.actor.State |= Synchronization
			p.ntt = true
			return true
		}
	case MuxAttached:
		if p.selected != IsSelected {
			a.enterDetached(p)
			return true
		}
		if psync {
			p.mux = MuxCollecting
			p.actor.State |= Collecting
			p.ntt = true
			return true
		}
	case MuxCollecting:
		if p.selected != IsSelected || !psync {
			p.mux = MuxAttached
			p.actor.State &^= Collecting
			p.ntt = true
			return true
		}
		if p.partner.State&Collecting != 0 {
			p.mux = MuxDistributing
			p.actor.State |= Distributing
			p.ntt = true
			return true
		}
	case MuxDistributing:
		if p.selected != IsSelected || !psync || p.partner.State&Collecting == 0 {
			p.mux = MuxCollecting
			p.actor.State &^= Distributing
			p.ntt = true
			return true
		}
	}
	return false
}

// ---- periodic and transmit machines ----

func (a *Aggregator) periodic(p *port, now time.Time) {
	// NO_PERIODIC: link down, or both ends passive.
	if !p.enabled || (p.actor.State|p.partner.State)&Activity == 0 {
		p.periodicOn = false
		return
	}
	ivl := SlowPeriodic
	if p.partner.State&Timeout != 0 {
		ivl = FastPeriodic
	}
	switch {
	case !p.periodicOn:
		p.periodicOn = true
		p.periodicIvl = ivl
		p.periodicNext = now.Add(ivl)
	case ivl != p.periodicIvl:
		if ivl < p.periodicIvl {
			p.ntt = true // the partner now wants them every second: start at once
		}
		p.periodicIvl = ivl
		p.periodicNext = now.Add(ivl)
	case !now.Before(p.periodicNext):
		p.ntt = true
		p.periodicNext = now.Add(ivl)
	}
}

func (a *Aggregator) transmit(p *port, now time.Time) {
	if !p.ntt {
		return
	}
	if !p.periodicOn {
		p.ntt = false // nothing is sent on a down link or between two passive ends
		return
	}
	if !allowed(&p.txWindow, &p.txInWindow, now) {
		return // ntt stays set: it goes out when the second is over
	}
	p.ntt = false
	p.stats.tx++
	pdu := PDU{Actor: p.actor, Partner: p.partner}
	a.out = append(a.out, Frame{Port: p.ID, Data: pdu.AppendFrame(nil, p.MAC)})
}

// allowed charges one frame to a transmit budget: maxTxPerSecond frames in a
// one-second window that starts with a frame. Two windows can meet, so up to
// twice that many can leave within a second that spans the boundary.
func allowed(window *time.Time, n *int, now time.Time) bool {
	if now.Sub(*window) >= time.Second {
		*window = now
		*n = 0
	}
	if *n >= maxTxPerSecond {
		return false
	}
	*n++
	return true
}

func (a *Aggregator) run(now time.Time) {
	if a.left {
		return
	}
	for _, p := range a.ports {
		a.rxTimers(p, now)
	}
	// A link whose partner changed leaves the bundle before selection gives
	// it a new place, so the partner sees it out of sync in between.
	for _, p := range a.ports {
		if p.selected == Unselected && p.mux != MuxDetached {
			a.enterDetached(p)
		}
	}
	// Each link's verdict from the same picture, taken before any changes.
	elsewhere := make([]bool, len(a.ports))
	for i, p := range a.ports {
		elsewhere[i] = a.inSyncElsewhere(p)
	}
	for i, p := range a.ports {
		a.heldBack(p, elsewhere[i], now)
	}
	a.selection()
	for moved := true; moved; {
		moved = false
		for _, p := range a.ports {
			if a.muxStep(p, now) {
				moved = true
			}
		}
	}
	for _, p := range a.ports {
		a.periodic(p, now)
		a.transmit(p, now)
	}
}
