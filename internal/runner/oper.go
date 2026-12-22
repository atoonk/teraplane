package runner

import (
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// The operational state of one attachment (a port a runner opened), as three
// separate facts:
//
//	Observed  what the driver last read of the link;
//	TxReady   may a frame be put on it now: raw, it follows every reading,
//	          and needs the backend open and the device known to be the one
//	          that was opened;
//	Eligible  may routing use it: damped by the hold times and carried across
//	          whatever is not knowledge (a failed read, a restart of the port).
//
// TxReady changes more often than Eligible, and the two are for different
// readers. Eligible is what the engine routes by (Runner.OperEligible).
// TxReady is worked out and kept in OperStatus, and nothing reads it yet: the
// transmit gate of the next phase is its reader. Two rules keep Eligible
// honest. Not knowing never changes a decision: a link known down stays out
// of routing through an EMFILE, and a link known up stays in. And time alone
// never changes one either: a deadline that passes is a reason to read the
// link, and the decision is made from that read. A recovery is believed on a
// read of the link up at or after the end of the up hold (longer the more
// often the link was lost lately: operDampHold), a loss on a read of
// it down at or after the end of the down hold and, when it began as a port
// restart did, of that restart's grace.
//
// operMachine is that state for one attachment and nothing else: no clock, no
// timer, no goroutine and no lock. Every input carries the time it happened
// at, and nextDeadline says when the caller has something to do and what
// (tick, or read the link), so the scheduler, the locking and the
// notifications are the caller's (operlink.go). Three of its inputs have no
// caller there yet (setHold, opened, identityUncertain): operlink.go says what
// each waits for.

// OperState is what was read of an attachment's link.
type OperState uint8

const (
	// OperUnknown is a link not read: nothing was read yet, or the last
	// attempt gave no answer: it failed, or the kernel said something that
	// is neither up nor down (OperStatus.Reason and ReadErrors say which).
	OperUnknown OperState = iota
	OperUp
	OperDown
)

func (s OperState) String() string {
	switch s {
	case OperUp:
		return "up"
	case OperDown:
		return "down"
	}
	return "unknown"
}

// OperReason is why an attachment's status is what it is: what the link was
// read as when that decides it, and otherwise what is keeping the decision.
type OperReason uint8

const (
	OperReasonNone              OperReason = iota
	OperReasonCarrier                      // read: no carrier
	OperReasonAdminDown                    // read: the netdev is not IFF_UP
	OperReasonDormant                      // read: waiting on something (802.1X)
	OperReasonTesting                      // read: under test
	OperReasonLowerLayerDown               // read: the device below it is down
	OperReasonNotPresent                   // read: the kernel says it is not there, which is not yet verified
	OperReasonGone                         // the device was deleted, and that is verified
	OperReasonNotOpen                      // the backend is not open, or is opening
	OperReasonUnreadable                   // the last read gave no answer; the decision is the one before it
	OperReasonUnverified                   // nothing was read on this attachment yet
	OperReasonUnsupported                  // the driver has no link signal by design
	OperReasonRestarting                   // inside a restart grace; the decision is carried
	OperReasonHoldUp                       // up, waiting out the up hold time
	OperReasonHoldDown                     // down, waiting out the down hold time
	OperReasonStale                        // no good read for operStaleAfter; the decision is kept
	OperReasonIdentityUncertain            // the device may not be the one opened; the decision is kept
	OperReasonDisconnected                 // read: a memif or vhost-user port with no peer ready
	OperReasonLACP                         // read: a bond with a member link up and none its LACP partner agreed to
	OperReasonMinLinks                     // read: a bond with fewer usable members than its min-links
)

var operReasonNames = [...]string{
	OperReasonNone:              "none",
	OperReasonCarrier:           "carrier",
	OperReasonAdminDown:         "admin-down",
	OperReasonDormant:           "dormant",
	OperReasonTesting:           "testing",
	OperReasonLowerLayerDown:    "lower-layer-down",
	OperReasonNotPresent:        "not-present",
	OperReasonGone:              "gone",
	OperReasonNotOpen:           "not-open",
	OperReasonUnreadable:        "unreadable",
	OperReasonUnverified:        "unverified",
	OperReasonUnsupported:       "unsupported",
	OperReasonRestarting:        "restarting",
	OperReasonHoldUp:            "hold-up",
	OperReasonHoldDown:          "hold-down",
	OperReasonStale:             "stale",
	OperReasonIdentityUncertain: "identity-uncertain",
	OperReasonDisconnected:      "disconnected",
	OperReasonLACP:              "lacp",
	OperReasonMinLinks:          "min-links",
}

func (r OperReason) String() string {
	if int(r) < len(operReasonNames) {
		return operReasonNames[r]
	}
	return "invalid"
}

// OperStatus is an attachment's operational state at one moment.
type OperStatus struct {
	Observed OperState  // the last attempt to read the link, on this attachment
	TxReady  bool       // a frame may be sent on it now
	Eligible bool       // routing may use it
	Reason   OperReason // why, when it is not simply "read as up"

	Since      time.Time // when Eligible last changed
	ObservedAt time.Time // the last attempt to read on this attachment, good or not
	LastGoodAt time.Time // the last read of this attachment that said up or down; zero until one does
	HoldUntil  time.Time // when a pending decision falls due (hold time, restart grace), or zero; past when it waits on a read

	Attachment uint64 // which opening of the port this is
	Flaps      uint64 // effective transitions: changes of Eligible after the first decision
	ReadErrors uint64 // attempts on this attachment that gave no answer
	Stale      bool   // no good read of the device for operStaleAfter: Eligible is old news

	// Flap damping (operDampHold): DampLevel is the losses counted and not
	// decayed yet, UpHold the up hold of the recovery that is running, or of
	// one that began now.
	DampLevel uint8
	UpHold    time.Duration
}

// operHold is the hold times of an attachment: how long a link has to stay up
// (down) before routing believes it.
type operHold struct {
	up, down time.Duration
}

// defaultOperHold is the hold time of an interface that configures none: a
// loss is believed at once, a recovery after a second, which is what keeps a
// flapping link from being a flapping route.
var defaultOperHold = operHold{up: time.Second}

const (
	// operStaleAfter is how long a decision is kept without a read that
	// worked before it is called stale. It is still kept then: the operator
	// is told, nothing is flipped. The clock is the device's, not the
	// attachment's: a port restart does not wind it back.
	operStaleAfter = 15 * time.Second

	// The restart graces by what an opening does to the link (operGraceFor).
	// A grace keeps routing state across a port restart; it does not keep
	// the port forwarding, and a route it keeps on a dark link blackholes
	// what it carries. So the defaults lean to failover: a grace only where
	// the dark is short and certain, or where the link comes back by itself
	// once a peer reconnects. Each runs from the physical restart, not from
	// when the link is read again.
	//
	// operGracePMD: a dpdk PMD, physical or virtual. packetio's Open already
	// waits up to 9 s for a carrier, so a port that opened with its link up
	// has had its dark; one whose link is still down is believed.
	operGracePMD = 0
	// operGraceAFXDP: AF_XDP on a NIC, whose bind may reset it. Long enough
	// for a bind whose reset is quick; a longer one, such as ixgbe's (4-6 s),
	// outlasts it and is a loss, which is failover, not a blackhole.
	operGraceAFXDP = 2 * time.Second
	// operGracePeer: memif and vhost-user, whose peer reconnects to the
	// socket listened on again. It ends early at the first read of the peer
	// ready (peerReady).
	operGracePeer = 8 * time.Second
	// operGraceLACP: an LACP bond at least, down from its opening until the
	// partner agrees again.
	operGraceLACP = 8 * time.Second

	// operBindOnset is how long after a port restart began a loss can still
	// be the restart's own doing: a bind that darkens the link does so as it
	// binds, or shortly after a first read that still said up. A loss that
	// begins inside it is given the grace; one that begins later is the
	// link's own, and is believed like any other. Every bind has its onset,
	// a second restart inside a grace too.
	//
	// It is not the grace's length and does not follow it: the onset runs
	// from the monitor's start (the bind done), the grace from the physical
	// restart (before the bind), and a loss in the onset is given only what
	// is left of the grace, never more. With the 2 s AF_XDP grace the onset
	// mostly outlives it, and that is harmless: once the grace has ended
	// there is nothing for the onset to give (bindDark).
	operBindOnset = 2 * time.Second

	// operRereadAfter is how soon the link is to be read again when a
	// decision waits on a read and the last attempt did not give one.
	operRereadAfter = 500 * time.Millisecond

	// operDampMax is the longest up hold flap damping makes (operDampHold),
	// and operDampDecay how long a link must go without being read dark for
	// one level of the damping to go (the up hold to halve).
	operDampMax   = 20 * time.Second
	operDampDecay = 10 * time.Second
)

// operDampHold is the up hold of a recovery from a link at damping level
// level, whose configured up hold is up. Every loss believed of a link raises
// the level by one (operMachine.decide says which count), and each
// operDampDecay with no read of it dark lowers it by one. The first loss is
// level 1, and its recovery waits the configured hold, as without damping: a
// link that flaps once is not damped. From the second on, the hold doubles
// from max(up, 1 s), up to operDampMax: 1, 2, 4, 8, 16, 20 s by default. A
// configured hold longer than that is never shortened. The decay runs while
// a recovery waits its hold out, so a link that fails as soon as it is
// believed settles where its hold is a decay long: at 16 s by default.
//
// A link that flaps faster than its hold so stops changing routing after a
// few flaps: each change of eligibility of a link with routes is a settle of
// the RIB, and a link that is up 1.3 s and down 0.2 s would otherwise make
// one every cycle.
func operDampHold(up time.Duration, level uint8) time.Duration {
	if level <= 1 {
		return up
	}
	d := max(up, time.Second) << min(level-1, 8)
	return max(up, min(d, operDampMax))
}

// operChange is what an input changed. The runner acts on eligible alone: it
// publishes the decision and rings the engine (operNoteLocked). txReady and
// status are reported and not yet used: the first is for the transmit gate of
// the next phase, the second for whatever is to announce a change of what is
// shown. status is any such change that is not a clock or a counter of
// reads: TxReady, Eligible, Observed, Reason, Stale or HoldUntil. It is set
// whenever one of the other two is.
type operChange struct {
	txReady, eligible, status bool
}

// operDue is what the caller is to do at the time nextDeadline names.
type operDue uint8

const (
	operDueNone   operDue = iota // nothing is pending
	operDueStatus                // tick: something is to be marked by the time alone (stale, the end of a grace)
	operDueRead                  // read the link and give the result to observe or readFailed: a decision waits on it
)

// operEvidence is everything an attachment knows of its DEVICE, and the only
// thing that crosses a port restart: carry returns it whole and
// resumeOperMachine installs it whole, so there is no list of fields to keep
// in step. What belongs to one opening of the port is operMachine's other
// fields, and never crosses.
type operEvidence struct {
	// The last read that said up or down, and how old it is.
	phys       OperState  // OperUnknown: none yet
	physReason OperReason // why, when down
	absent     bool       // the kernel said not-present, and nothing said up or down since
	freshUntil time.Time  // that read, or the first opening of the device, plus operStaleAfter
	stale      bool       // freshUntil passed with no read that said up or down

	// The decision. decide writes these, and nothing else does.
	eligible bool
	decided  bool // made from a reading or by policy: not the cold default
	since    time.Time
	flaps    uint64

	// A loss not believed yet, and the restart grace. A zero time is none.
	downFrom       time.Time // eligible: the first read of the loss
	lossGraceUntil time.Time // the grace that loss was given (it began in the onset of a restart), or zero: never extended
	graceFrom      time.Time // when the restart of the running grace began: the first restart of it
	graceUntil     time.Time // when that grace ends: set with graceFrom, and ended with it
	bindFrom       time.Time // when the latest restart in that grace began, whose bind's onset runs now: set and ended with it

	// Flap damping (operDampHold): the level, and when the link was last
	// read dark or the level last changed, which is when it next decays from.
	dampLevel uint8
	dampFrom  time.Time
}

// operMachine is one attachment's operational state. The zero value is not
// usable: newOperMachine or resumeOperMachine.
type operMachine struct {
	hold       operHold
	attachment uint64

	ev operEvidence // the device: carried

	// This opening of the port: never carried.
	unsupported bool      // no link signal by design: eligible for good, readings ignored
	gone        bool      // the device was deleted: final
	notOpen     bool      // the backend cannot send
	uncertain   bool      // the device may not be the one opened: latched
	latest      OperState // the last attempt: OperUnknown is none yet, or one with no answer
	observedAt  time.Time
	lastGoodAt  time.Time
	readErrors  uint64
	upRunFrom   time.Time // not eligible: the first of an unbroken run of fresh reads up, on this port while it could send
	upLevel     uint8     // the damping level when that run began: its hold is fixed then, and a decay does not shorten it
	retryAt     time.Time // a read that was owed was tried and is owed still: not asked for again before this
	lossRev     uint64    // the stamp of the last loss believed (operNoteLocked), zero for none
	lossAt      time.Time // when lossRev was issued (operStampLocked)
	lossOwed    bool      // a loss came within operLossCoalesce of lossAt: its stamp is issued at the window's end
	rungLost    bool      // not eligible for a reason that says the link is lost, as last published (operStoreLocked)
}

// newOperMachine is the state of an attachment nothing is known of: a cold
// start. Routing may use it until a read says otherwise (unverified), which
// is what every interface was before its link was followed. The first read
// that says up or down decides at once, either way: there is no decision yet
// for a hold time to protect.
func newOperMachine(hold operHold, attachment uint64, now time.Time) *operMachine {
	return &operMachine{hold: hold.clamped(), attachment: attachment,
		ev: operEvidence{eligible: true, since: now, freshUntil: now.Add(operStaleAfter)}}
}

// resumeOperMachine is the state of an attachment that replaces another at a
// port restart, with everything the one it replaces knew of the device: the
// decision, a loss not believed yet with the time it began (a restart gives
// it no new deadline), the last word on the wire and its age, the grace. A
// recovery not believed yet does not cross: its up hold was this port's.
// sameDevice is the caller's word that it is the same device underneath.
// Without it nothing is carried: a decision must not follow a port's name to
// another device. Time that passed since marks what it would
// have marked; it decides nothing here either.
func resumeOperMachine(hold operHold, attachment uint64, now time.Time, c operEvidence, sameDevice bool) *operMachine {
	m := newOperMachine(hold, attachment, now)
	if sameDevice {
		m.ev = c
		m.expire(now, false)
	}
	return m
}

// carry is what to hand the attachment that replaces this one.
func (m *operMachine) carry() operEvidence { return m.ev }

func (h operHold) clamped() operHold {
	return operHold{up: max(h.up, 0), down: max(h.down, 0)}
}

// txReady is raw: no hold time and no grace, and a function of what is known
// and of nothing else. It has three prerequisites, each its own: the device
// is there and is the one opened, the backend is open, and the wire is not
// known dark. The last is the last read that said up or down, on this
// attachment or the one before: an attempt with no answer is not knowledge
// and does not replace it, and a not-present not yet resolved counts as dark.
// A driver with no link signal has only the first two.
func (m *operMachine) txReady() bool {
	if m.gone || m.notOpen || m.uncertain {
		return false
	}
	return m.unsupported || (m.ev.phys != OperDown && !m.ev.absent)
}

// operWord is a word that can change the decision: a read that said up or
// down, or what is itself the word.
type operWord uint8

const (
	wordUp          operWord = iota // read up
	wordDown                        // read down
	wordAdminDown                   // read: somebody took it down
	wordDeleted                     // verified deleted
	wordUnsupported                 // no link signal by design: eligible by policy, with no read
)

// decide is the only writer of the decision, and it is reached only with a
// word: from observe, deleted and unsupportedDriver, never from the time
// alone. The rules are here and nowhere else:
//
//	up     believed when there is no loss to recover from, else only at or
//	       after the end of the up hold, measured from the first of an
//	       unbroken run of fresh reads up on a port that could send;
//	down   believed at or after lossDue, which the caller's first read of the
//	       loss fixed;
//	admin-down, deleted, unsupported: at once.
//
// The first decision made is not a flap: there was nothing to flap from.
func (m *operMachine) decide(now time.Time, word operWord) {
	e := &m.ev
	to := false
	switch word {
	case wordUp:
		if !e.eligible && (m.upRunFrom.IsZero() || now.Before(m.upDue())) {
			return
		}
		to = true
		if !e.eligible || (!e.lossGraceUntil.IsZero() && e.lossGraceUntil.Equal(e.graceUntil)) {
			// A recovery verified, or dark and back inside the grace that is
			// running: that was the restart, and it is over. A loss after
			// this is a loss. A loss that began before this grace, in no
			// grace or in one that has ended since, was not this restart's
			// doing, and its recovery leaves the grace to the restart it
			// belongs to. A grace is known by its deadline, as reason knows
			// it: one that begins after another ended ends later.
			e.endGrace()
		}
	case wordDown:
		if !e.eligible || e.downFrom.IsZero() || now.Before(m.lossDue()) {
			return
		}
	default:
		// Neither a disturbance of the restart nor a flap to wait out.
		to = word == wordUnsupported
		e.endGrace()
	}
	if e.eligible != to {
		e.eligible, e.since = to, now
		if e.decided {
			e.flaps++
		}
		if word == wordDown && e.decided && !m.notOpen && !m.uncertain {
			m.damp(now)
		}
	}
	e.decided = true
	m.upRunFrom, e.downFrom, e.lossGraceUntil = time.Time{}, time.Time{}, time.Time{}
}

// damp counts a loss for flap damping. decide is its only caller, and counts
// a loss that the link's carrier gave: a read down, believed, of a link that
// was eligible by a decision. Not the first decision (nothing flapped), not
// admin-down, a deletion or a driver with no link signal (no flap of the
// link), and not a loss believed while the port could not send or while the
// device is in doubt. A running restart grace is no reason not to count: the
// dark a bind may have made (a loss that began in its onset) is never
// believed inside the grace it was given, and a loss believed while a grace
// runs is the link's own (it began past the onset, before the restart, or
// in the onset of an earlier restart whose grace is over). A loss believed at
// the end of its grace is counted too: the grace is over, and the link is
// still dark.
//
// The level stops rising once its hold is the longest (operDampMax), so that
// a link quiet for operDampDecay times the levels to it is undamped again.
func (m *operMachine) damp(now time.Time) {
	e := &m.ev
	if operDampHold(m.hold.up, e.dampLevel) < operDampMax {
		e.dampLevel++
	}
	e.dampFrom = now
}

// upHold is the up hold of the recovery that is running, at the damping
// level of when it began; or of one that began now.
func (m *operMachine) upHold() time.Duration {
	if m.upRunFrom.IsZero() {
		return operDampHold(m.hold.up, m.ev.dampLevel)
	}
	return operDampHold(m.hold.up, m.upLevel)
}

// upDue is when a pending recovery may be believed, by a read at or after it.
func (m *operMachine) upDue() time.Time { return m.upRunFrom.Add(m.upHold()) }

// dampDue is when the damping level next decays, or zero for none.
func (e *operEvidence) dampDue() time.Time {
	if e.dampLevel == 0 {
		return time.Time{}
	}
	return e.dampFrom.Add(operDampDecay)
}

// lossDue is when a pending loss may be believed, by a read at or after it:
// after the down hold, and after the grace the loss was given when it began
// (bindDark: a loss from before a restart has none, nor has one that began
// after the restart's onset). The down hold is for a decision that was made:
// a first reading has none to protect.
func (m *operMachine) lossDue() time.Time {
	due := m.ev.downFrom
	if m.ev.decided {
		due = due.Add(m.hold.down)
	}
	if m.ev.lossGraceUntil.After(due) {
		return m.ev.lossGraceUntil
	}
	return due
}

// endGrace ends the restart grace: there is no restart any more for a loss to
// be the doing of.
func (e *operEvidence) endGrace() {
	e.graceFrom, e.graceUntil, e.bindFrom = time.Time{}, time.Time{}, time.Time{}
}

// bindDark is whether a loss that begins now is taken for the doing of the
// restart whose grace is running: only one that begins in the onset
// (operBindOnset) of the latest bind in that grace, the first restart's or a
// later one's. Later the bind is done with the link, and a link that goes
// dark then has lost its carrier.
func (e *operEvidence) bindDark(now time.Time) bool {
	return !e.graceUntil.IsZero() && !now.Before(e.bindFrom) && !now.After(e.bindFrom.Add(operBindOnset))
}

// expire is what the time alone does, and runs first in every input, before
// anything the input brings is recorded: old news is marked stale and ends an
// up run (so a read that comes late cannot complete a hold whose evidence
// had expired), and a grace ends. It never decides. reading is a read that
// said up or down: at the very moment the evidence expires, it wins.
func (m *operMachine) expire(now time.Time, reading bool) {
	e := &m.ev
	if m.gone || m.unsupported {
		return
	}
	if !e.stale && (now.After(e.freshUntil) || (!reading && now.Equal(e.freshUntil))) {
		e.stale, m.upRunFrom = true, time.Time{}
	}
	if !e.graceUntil.IsZero() && !now.Before(e.graceUntil) {
		// Over: what is read now is the link's own. A loss that began inside
		// it keeps the deadline it was given.
		e.endGrace()
	}
	// The damping decays, one level per operDampDecay with no read dark. A
	// recovery running keeps the hold it began with.
	for d := e.dampDue(); !d.IsZero() && !now.Before(d); d = e.dampDue() {
		e.dampLevel, e.dampFrom = e.dampLevel-1, d
	}
}

// readDue is when the read that a pending decision waits on is to be made:
// the end of its hold. An up hold that outlasts its evidence needs a read
// before that expires too (with time for it to complete), or it could never
// end in anything but its own expiry.
func (m *operMachine) readDue() (time.Time, bool) {
	switch {
	case !m.upRunFrom.IsZero():
		if keep := m.ev.freshUntil.Add(-operRereadAfter); keep.Before(m.upDue()) {
			return keep, true
		}
		return m.upDue(), true
	case !m.ev.downFrom.IsZero():
		return m.lossDue(), true
	}
	return time.Time{}, false
}

// owed runs last in every input and keeps retryAt, by one rule: a read that
// is owed stays owed until it is tried, and only trying it puts the next one
// off. attempt is an attempt to read the link (observe, readFailed), whatever
// it said. One made when the read was due, which did not settle the decision,
// asks for the next operRereadAfter later, unless one is asked for already.
// Every other input (the time alone, a hold time changed, the backend closing
// or opening, a restart) leaves it as it is: the read that was due before it
// is due after it, at the same time, however many of them come.
func (m *operMachine) owed(now time.Time, attempt bool) {
	due, ok := m.readDue()
	switch {
	case !ok:
		m.retryAt = time.Time{} // nothing waits on a read
	case !attempt:
	case now.Before(due):
		m.retryAt = time.Time{} // read early: asked for when it is due
	case !m.retryAt.After(now):
		m.retryAt = now.Add(operRereadAfter)
	}
}

// input runs one input and reports what it changed. link says the input is
// about the link or its timers, which a driver with no link signal ignores;
// the others (the backend closing and opening, a doubt about the device) it
// takes like any driver. attempt is an attempt to read the link (owed), and
// reading one that said up or down (expire). f is what the input brings: nil
// for the time alone.
func (m *operMachine) input(now time.Time, link, attempt, reading bool, f func()) operChange {
	before := m.status()
	if !m.gone && !(link && m.unsupported) {
		m.expire(now, reading)
		if f != nil {
			f()
		}
		m.owed(now, attempt)
	}
	after := m.status()
	c := operChange{txReady: before.TxReady != after.TxReady, eligible: before.Eligible != after.Eligible}
	c.status = c.txReady || c.eligible || before.Observed != after.Observed || before.Reason != after.Reason ||
		before.Stale != after.Stale || !before.HoldUntil.Equal(after.HoldUntil)
	return c
}

// observe is a read of the link: up, down for a reason, or OperUnknown for a
// read that gave no answer (classifyLink: an operstate nobody knows, or
// not-present, which is not a verified absence), which decides nothing. A
// read that says up or down is recorded, begins what it begins, and is given
// to decide.
func (m *operMachine) observe(now time.Time, state OperState, reason OperReason) operChange {
	if state == OperUnknown {
		return m.noAnswer(now, reason == OperReasonNotPresent)
	}
	return m.input(now, true, true, true, func() {
		e := &m.ev
		if state == OperDown && e.phys != OperDown {
			// The link went dark (whether or not that is believed): the
			// damping decays from here, so a link that keeps flapping keeps
			// its level. A link that stays dark is not going dark again.
			e.dampFrom = now
		}
		m.latest, m.observedAt, m.lastGoodAt = state, now, now
		e.phys, e.physReason, e.absent = state, reason, false
		e.stale, e.freshUntil = false, now.Add(operStaleAfter)
		switch {
		case state == OperUp:
			e.physReason = OperReasonNone
			if e.eligible || m.notOpen || m.uncertain {
				// Nothing to recover, or up where nothing can be sent or on
				// a device not known: no hold begins or goes on.
				m.upRunFrom = time.Time{}
			} else if m.upRunFrom.IsZero() {
				m.upRunFrom, m.upLevel = now, e.dampLevel // later reads up do not restart it
			}
			m.decide(now, wordUp)
		case reason == OperReasonAdminDown:
			m.decide(now, wordAdminDown)
		default:
			m.upRunFrom = time.Time{}
			if e.eligible && e.downFrom.IsZero() {
				// A loss begins. In the onset of a restart it is given that
				// restart's grace; anywhere else it has none.
				e.downFrom, e.lossGraceUntil = now, time.Time{}
				if e.bindDark(now) {
					e.lossGraceUntil = e.graceUntil
				}
			}
			m.decide(now, wordDown)
		}
	})
}

// readFailed is an attempt to read that did not work. It says nothing of the
// link, so it decides nothing; what it does end is an up hold, which needs
// the link seen up for all of it. A loss that waits on a read still does.
func (m *operMachine) readFailed(now time.Time) operChange {
	return m.noAnswer(now, false)
}

// noAnswer is an attempt with no answer. The decision and the last word on
// the wire stand. absent is the kernel saying not-present: until that is
// verified (deleted) it is not a loss, but nothing is sent meanwhile.
func (m *operMachine) noAnswer(now time.Time, absent bool) operChange {
	return m.input(now, true, true, false, func() {
		m.latest, m.observedAt = OperUnknown, now
		m.readErrors++
		m.ev.absent = m.ev.absent || absent
		m.upRunFrom = time.Time{}
	})
}

// deleted is the device verified deleted. Nothing is read of it again: the
// port is down until it is opened again, which is another attachment.
func (m *operMachine) deleted(now time.Time) operChange {
	return m.input(now, true, false, false, func() {
		e := &m.ev
		m.gone = true
		m.latest, m.observedAt, m.lastGoodAt = OperDown, now, now
		e.phys, e.physReason, e.absent = OperDown, OperReasonGone, false
		e.stale, e.freshUntil = false, now.Add(operStaleAfter)
		m.decide(now, wordDeleted)
	})
}

// identityUncertain is the device under the port possibly not the one that
// was opened (the name and index match, the backend says it is dead). Nothing
// is sent: the backend that was opened may be dead. The decision is kept and
// no recovery is believed until the port is opened again, which is another
// attachment; a loss still is, since believing one costs a route and not a
// black hole.
func (m *operMachine) identityUncertain(now time.Time) operChange {
	return m.input(now, false, false, false, func() {
		m.uncertain = true
		m.upRunFrom = time.Time{}
	})
}

// closed is the backend not open, or opening (an AF_XDP or DPDK bind in
// progress): nothing can be sent, whatever is read of the netdev. It says
// nothing of the link, so routing keeps its decision, except that a recovery
// is not believed meanwhile: no up hold begins or ends while closed.
func (m *operMachine) closed(now time.Time) operChange {
	return m.input(now, false, false, false, func() {
		m.notOpen = true
		m.upRunFrom = time.Time{}
	})
}

// opened is the backend open again. Only this ends closed: a read is of the
// netdev, which is there whether or not a socket is bound to it. An up hold
// begins at the next read of the link up.
func (m *operMachine) opened(now time.Time) operChange {
	return m.input(now, false, false, false, func() { m.notOpen = false })
}

// restart is a port restart, on a driver whose opening darkens the link for
// up to grace (none: 0), that physically began at from (at or before now):
// the grace ends at from+grace, however long the opening took, and an
// opening that took all of it has none left. The onset is separate from that
// end: it is from now, when the port is open and its link is read again, and
// a loss that begins within operBindOnset of it is taken for the restart's
// doing and is believed only by a read down at or after the end of what is
// left of the grace. from is data, not an input time: nothing is recorded as
// having happened then.
//
// A loss read before the restart has the deadline it had, and one that
// begins after the onset is believed like any other: the grace hides the
// bind, not a carrier lost later inside it. A restart inside a grace binds
// again, and its bind has an onset of its own from now; but it keeps the
// first one's beginning and end, so a commit every few seconds cannot hide a
// real failure for ever, and a loss read before it keeps the deadline it had.
func (m *operMachine) restart(now, from time.Time, grace time.Duration) operChange {
	return m.input(now, true, false, false, func() {
		m.upRunFrom = time.Time{}
		until := from.Add(grace)
		if grace <= 0 || !until.After(now) {
			return
		}
		if m.ev.graceUntil.IsZero() {
			m.ev.graceFrom, m.ev.graceUntil = from, until
		}
		m.ev.bindFrom = now
	})
}

// reconnected is a new connection under a memif or vhost-user port (its
// generation moved), given before the read that saw it. A recovery that was
// waiting out its up hold was the connection before's: the new peer begins
// its own at its first read up. A loss stamp the reconnect earns is the
// caller's (operLostLocked), and the decision stands.
func (m *operMachine) reconnected(now time.Time) operChange {
	return m.input(now, true, false, false, func() { m.upRunFrom = time.Time{} })
}

// peerReady is a memif or vhost-user peer read ready on this attachment, after
// the read itself was given to observe. The dark such a restart makes is the
// peer's reconnect, and a peer read ready has reconnected: the restart is
// over, and its grace ends. A peer that goes away after this is gone, and is
// believed like any other loss, inside the bind's onset too. A NIC's bind is
// not like that (it may darken the link after a first read that still said
// up), and is never told this. A port that cannot send, or whose device is in
// doubt, has confirmed nothing.
func (m *operMachine) peerReady(now time.Time) operChange {
	return m.input(now, true, false, false, func() {
		if m.latest == OperUp && !m.notOpen && !m.uncertain {
			m.ev.endGrace()
		}
	})
}

// unsupportedDriver is a driver with no link signal by design (a tunnel, a
// loopback): eligible, for good, by policy and with no read. Sending still
// needs its backend open and the device known.
//
// It is what the attachment is, said once, when it is set up, by whoever knows
// the driver. It is never what to fall back on when a read fails or says
// something unwelcome: it puts aside everything read before it (a link read
// admin-down or not-present is eligible and can send after it), and nothing
// read after it is heard. A driver that has a link signal and cannot be read
// is unreadable (readFailed), and keeps the decision it had.
func (m *operMachine) unsupportedDriver(now time.Time) operChange {
	return m.input(now, true, false, false, func() {
		m.unsupported, m.ev.stale = true, false
		m.decide(now, wordUnsupported)
	})
}

// setHold changes the hold times. A hold that is running is measured against
// the new time from when it began; one that the new time has already ended
// still needs its read, which is due at once: like tick, this cannot decide.
// A read that was owed before the change and is owed after it is not put off
// by it.
func (m *operMachine) setHold(now time.Time, hold operHold) operChange {
	return m.input(now, true, false, false, func() { m.hold = hold.clamped() })
}

// tick is the time alone: expire. There is no way from here to decide, so a
// deadline that passes changes no decision; and it is no read, so a read that
// is due stays due.
func (m *operMachine) tick(now time.Time) operChange {
	return m.input(now, true, false, false, nil)
}

// nextDeadline is when the caller next has something to do, and what: tick
// (operDueStatus), or read the link and give the result to observe or
// readFailed (operDueRead). Every pending hold ends in a read, at its end: a
// reading from before cannot speak for then.
//
// A tick deadline is later than the last input, always. A read deadline is
// the end of the hold, and stays there until the read is tried: a time that
// is not after the last input is a read owed now, and the caller reads now.
// Only an attempt (observe, readFailed) moves it, to operRereadAfter after
// that attempt when it settled nothing, so a read that fails is tried again at
// that pace and no faster. Nothing else moves it (owed): not a tick, not a
// hold time changed, not the backend closing or opening. So operDueRead is
// answered with a read, and a caller that cannot read says so with
// readFailed; one that answers it with anything else is asked again at once.
func (m *operMachine) nextDeadline() (at time.Time, kind operDue) {
	if m.gone || m.unsupported {
		return time.Time{}, operDueNone
	}
	if !m.ev.stale {
		at, kind = m.ev.freshUntil, operDueStatus
	}
	if g := m.ev.graceUntil; !g.IsZero() && (kind == operDueNone || g.Before(at)) {
		at, kind = g, operDueStatus
	}
	if d := m.ev.dampDue(); !d.IsZero() && (kind == operDueNone || d.Before(at)) {
		at, kind = d, operDueStatus // shown: the level and the up hold
	}
	if r, ok := m.readDue(); ok {
		if m.retryAt.After(r) {
			r = m.retryAt // tried since it fell due, and not asked for again before this
		}
		if kind == operDueNone || !r.After(at) {
			at, kind = r, operDueRead
		}
	}
	return at, kind
}

// status is the attachment's state now.
func (m *operMachine) status() OperStatus {
	e := &m.ev
	s := OperStatus{
		Observed:   m.latest,
		TxReady:    m.txReady(),
		Eligible:   e.eligible,
		Reason:     m.reason(),
		Since:      e.since,
		ObservedAt: m.observedAt,
		LastGoodAt: m.lastGoodAt,
		Attachment: m.attachment,
		Flaps:      e.flaps,
		ReadErrors: m.readErrors,
		Stale:      e.stale,
		DampLevel:  e.dampLevel,
		UpHold:     m.upHold(),
	}
	switch {
	case m.gone || m.unsupported:
	case !m.upRunFrom.IsZero():
		s.HoldUntil = m.upDue()
	case !e.downFrom.IsZero():
		s.HoldUntil = m.lossDue()
	default:
		s.HoldUntil = e.graceUntil
	}
	return s
}

// reason is the one thing to say of the status: what makes the attachment
// unusable when something does, else what is keeping a decision that the
// last reading alone would not give.
func (m *operMachine) reason() OperReason {
	e := &m.ev
	grace := !e.graceUntil.IsZero()
	switch {
	case m.gone:
		return OperReasonGone
	case m.notOpen && grace:
		return OperReasonRestarting
	case m.notOpen:
		return OperReasonNotOpen
	case m.uncertain:
		return OperReasonIdentityUncertain
	case m.unsupported:
		return OperReasonUnsupported
	case e.stale:
		return OperReasonStale
	case e.absent:
		return OperReasonNotPresent
	case e.phys == OperDown && !e.eligible:
		return e.physReason
	case e.phys == OperDown && grace && e.lossGraceUntil.Equal(e.graceUntil):
		return OperReasonRestarting // the grace this loss began in is still running
	case e.phys == OperDown:
		return OperReasonHoldDown
	case m.latest == OperUp && !m.upRunFrom.IsZero():
		return OperReasonHoldUp
	case m.latest == OperUp:
		return OperReasonNone
	case grace:
		return OperReasonRestarting
	case m.lastGoodAt.IsZero():
		return OperReasonUnverified
	}
	return OperReasonUnreadable
}

// classifyLink reads a kernel netdev's flags (IFF_*) and operstate as a link.
// A netdev that is not IFF_UP is down whatever its operstate says; one that
// is, is what classifyOper says.
func classifyLink(flags uint32, oper netlink.LinkOperState) (OperState, OperReason) {
	if flags&unix.IFF_UP == 0 {
		return OperDown, OperReasonAdminDown
	}
	return classifyOper(oper)
}

// classifyOper reads the operstate of a netdev that is administratively up.
// The kernel's "unknown" is a driver that does not report carrier, and is up.
// Two answers are no answer (OperUnknown, to be given to observe as they
// are): not-present, which is a loss only once the absence is verified, and
// an operstate this does not know, which is not to be guessed up.
func classifyOper(oper netlink.LinkOperState) (OperState, OperReason) {
	switch oper {
	case netlink.OperUp, netlink.OperUnknown:
		return OperUp, OperReasonNone
	case netlink.OperDown:
		return OperDown, OperReasonCarrier
	case netlink.OperLowerLayerDown:
		return OperDown, OperReasonLowerLayerDown
	case netlink.OperDormant:
		return OperDown, OperReasonDormant
	case netlink.OperTesting:
		return OperDown, OperReasonTesting
	case netlink.OperNotPresent:
		return OperUnknown, OperReasonNotPresent
	}
	return OperUnknown, OperReasonUnreadable
}
