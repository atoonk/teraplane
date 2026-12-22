package runner

import (
	"maps"
	"slices"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
)

// Whether routing may use a port, for every port the link monitor follows
// (link.go): the runner's side of the operational state, whose rules are the
// machine's (oper.go). One operMachine per followed port, made when the
// monitor starts, and three things around it:
//
//   - the input: every read the monitor completes is given to the port's
//     machine as it is recorded (operSeenLocked, operUnreadableLocked,
//     operDeletedLocked), the ones that changed nothing too. Never Link() or
//     a LinkChange note, which keep the last state and not every read;
//   - the scheduler: the machine says when it wants the link read or the time
//     marked (nextDeadline), and the monitor's own goroutine does it, between
//     its other reads (operWait, operService). One goroutine reads, so two
//     reads of a port never overlap, and no lock is held across one;
//   - the publication: what the machines decided, as a map that is replaced
//     and never written (OperEligible reads it with no lock), a revision that
//     counts the changes, and a hook rung after them (SetOperHook).
//
// What is not here yet, and the machine input that is kept for it:
//
//   - the hold times are fixed (defaultOperHold) and cannot be configured;
//     setHold is how a commit will change them;
//   - the device under a port is known by its identity (linkIdentity) and,
//     for a netdev, the deletion latch (linkWatch); identityUncertain is for
//     a backend that can tell it lost its device, and none reports that;
//   - a machine is made with its backend open and is told closed once, when
//     its port is closed for a port restart (operRestarting); opened is for a
//     backend that closes and opens again under one machine, and an ordinary
//     Stop tells the machines nothing (stopLinkMonitor says where that goes).

// operAttachments numbers the openings of the ports: one for every monitor
// that starts, in whatever runner, so a runner that replaces another and one
// restored after a restart that failed each have their own.
var operAttachments atomic.Uint64

// operCarried is what a port's machine hands the runner that replaces it
// (operHandOver), filed under the port's name: the evidence, and the device
// it was open on and how. ID and Gone are the whole of the identity the
// evidence needs, and are its own: nothing of the link readings handed over
// beside it (linkCarried), which have a reading or have not. Opened is how
// the port was opened (operOpening), whose close may still be darkening the
// link. It is how, not a length: the runner that takes it over works out the
// grace by its own policy (operAttachLocked), and a length the policy no
// longer gives is not kept alive by having been handed over.
type operCarried struct {
	Evidence operEvidence
	ID       linkIdentity // the device the port was open on
	Gone     bool         // that device was deleted while the port had it open
	Opened   operOpening  // how the opening that had it opened it
}

// sameDevice is whether the port opened on the device id is on the device c
// was handed over from: the same identity (linkIdentity), and not a device
// deleted since (what opens at its index next is another). A runner looks up
// what it opened and nothing else, so one that opens the port on another
// device goes on from nothing, and so does a later one back on the first
// device: what it finds is the runner's in between, on another device.
func (c operCarried) sameDevice(id linkIdentity) bool { return c.ID.same(id) && !c.Gone }

// operAttachLocked makes the machine of every followed port, as the monitor
// starts and before its first read. A port the runner this one replaced had
// open on the same device goes on from what that one knew of it; any other
// starts cold, and routing may use it until a read says otherwise.
//
// The same device is the same port on the same ifindex, not deleted while the
// runner before had it (operCarried.sameDevice). Whether that runner ever
// read it is not asked: one whose every read failed knew little, and hands
// that on.
//
// A machine that goes on is told here that a port restart began (restart),
// with the longer of the graces of the opening that had the port and of the
// one that opens it now (operGraceFor): it is this runner's bind that darkens
// the link, but the one that closed it may have left the link dark too (an
// AF_XDP close resets the NIC as its bind does). The grace runs from the
// physical restart, when this runner began to open the port (linkOpenAt,
// which dpdk and AF_XDP record port by port, so that the time spent opening
// the ports before it does not use up its grace; linkStartAt for a port with
// no time of its own): an open that took the whole grace used it up, and the
// first read of the link down is believed. The onset of the dark is from now, the bind being
// done: a loss first read in it is given what is left of the grace. A machine
// that starts cold is told nothing: it has no decision for a grace to keep. A
// grace still running from a restart before keeps its beginning and its end
// (the machine's rule).
//
// A port whose source has no link signal (a dpdk virtual device with no
// netdev under it) is told so (unsupportedDriver): eligible by policy.
//
// The backend is open already, which is how a machine begins: there is no
// opened to tell it. Caller holds linkMu.
func (r *Runner) operAttachLocked(now time.Time) {
	gen := operAttachments.Add(1)
	r.operMachines = make(map[string]*operMachine, len(r.linkWatches))
	for name, w := range r.linkWatches {
		c, ok := r.operCarry[w.name]
		same := ok && c.sameDevice(w.id)
		m := resumeOperMachine(defaultOperHold, gen, now, c.Evidence, same)
		if same {
			from := r.linkStartAt
			if at, ok := r.linkOpenAt[name]; ok {
				from = at
			}
			if from.IsZero() || from.After(now) {
				from = now
			}
			m.restart(now, from, max(c.Opened.grace(), operGraceFor(w)))
		}
		if w.src == linkSrcUnsupported {
			m.unsupportedDriver(now)
		}
		r.operMachines[name] = m
	}
	r.operLast = now
	r.operStoreLocked()
}

// operStarted is the monitor past its first reads, one of every port: what
// OperEligible says from here was decided from a read wherever one could be
// made. A revision of its own, so that whoever waits for a change has the
// first answer as one.
func (r *Runner) operStarted() {
	r.operRev.Add(1)
	r.operBell.Store(true)
	r.operRing()
}

// operMachineLocked is the machine of the port name and the time to give it,
// or nil: the port is not followed, or the monitor has stopped, after which
// no machine is told anything (what it knew then is what is handed over).
// The time is now, or the time of the last input when that is later: a read
// is timed before the lock is taken, and the machines are given their inputs
// in the order of their times. Caller holds linkMu.
func (r *Runner) operMachineLocked(name string, now time.Time) (*operMachine, time.Time) {
	m := r.operMachines[name]
	if m == nil || r.linkStopped {
		return nil, now
	}
	if now.Before(r.operLast) {
		now = r.operLast
	}
	r.operLast = now
	return m, now
}

// operSeenLocked gives a read that worked to the port's machine: what the
// kernel said, classified by the machine's own rule and not by Link's (a
// not-present or an operstate nobody knows is down there and no answer
// here). Caller holds linkMu.
func (r *Runner) operSeenLocked(name string, raw linkRaw, now time.Time) {
	if m, now := r.operMachineLocked(name, now); m != nil {
		state, reason := classifyLink(raw.flags, raw.oper)
		r.operNoteLocked(m, m.observe(now, state, reason))
	}
}

// operUnreadableLocked gives a read that failed to the port's machine. Caller
// holds linkMu.
func (r *Runner) operUnreadableLocked(name string, now time.Time) {
	if m, now := r.operMachineLocked(name, now); m != nil {
		r.operNoteLocked(m, m.readFailed(now))
	}
}

// operDeletedLocked gives a verified deletion to the port's machine: the
// kernel has no such device, or announced its deletion (the ones the monitor
// was told of and had not read when it stopped too: linkGoneUnread). Caller
// holds linkMu.
func (r *Runner) operDeletedLocked(name string, now time.Time) {
	if m, now := r.operMachineLocked(name, now); m != nil {
		r.operNoteLocked(m, m.deleted(now))
	}
}

// operLossRevs stamps the losses believed, of every port of every runner of
// the process: a later loss always has a greater stamp than any before it.
var operLossRevs atomic.Uint64

// operNoteLocked publishes what an input to m changed. Only a change of the
// decision is published: the revision is recorded here, under the lock, and
// the hook is rung by whoever gave the input once it holds no lock
// (operRing). txReady has no reader yet, and is told from here to the
// dataplane when it has.
//
// A loss believed takes a new stamp (OperLink.LossRev), published with the
// decision: whoever reads the port up again later still sees that it was
// lost since the last time it looked. A stamp that was owed and is due is
// issued first (operStampDueLocked).
//
// With the decision unchanged, one more change is published and rung for:
// the reason of a link that is not eligible starting or ceasing to say the
// link is lost (OperReason.Lost: not-present read as no carrier next, or the
// reverse). Its readers decide from that (OperLink.Reason), and nothing else
// would tell them. No other change of the reason is. Caller holds linkMu.
func (r *Runner) operNoteLocked(m *operMachine, c operChange) {
	r.operStampDueLocked(m) // may publish, which is what was is read from
	was := m.rungLost
	r.operPrimeLocked(m)
	st := m.status()
	if !c.eligible && (!st.Eligible && st.Reason.Lost()) == was {
		return
	}
	if c.eligible && !st.Eligible {
		r.operStampLocked(m)
	}
	r.operStoreLocked()
	r.operRev.Add(1)
	r.operBell.Store(true)
}

// operLostLocked stamps a loss of m's link that routing never saw: a memif or
// vhost-user peer that went away and came back between two reads
// (linkPolled). Eligible does not change; the stamp does, and is published
// with a revision and a ring like a change of it, for the workers to forget
// what they learned of their neighbors there. Caller holds linkMu.
func (r *Runner) operLostLocked(m *operMachine) {
	if r.operStampLocked(m) {
		r.operPublishStampLocked()
	}
}

// operLossCoalesce is how close together the loss stamps of one port may be.
// Every stamp has every worker walk its neighbor table for what it learned
// on the port, and a link that flaps faster than it can be routed (a loss
// that ends each up hold) would otherwise cost one walk a flap. The first
// loss is stamped at once; those that follow within this of the last stamp
// are one stamp, issued at the end of the window (operStampDueLocked). So a
// flapping port costs at most ten walks a second. Only the stamp waits: the
// decision is published at once, and routing stops using a port as soon as
// a loss is believed.
const operLossCoalesce = 100 * time.Millisecond

// operStampLocked stamps a loss of m now (the time of the latest input,
// operLast), or, within operLossCoalesce of m's last stamp, owes it for the
// end of that window. It reports whether it stamped; the caller publishes
// what it did. Caller holds linkMu.
//
// A stamp newly owed wakes the monitor (operKick), which waits for the end
// of the window (operWait). The input that owed it may have moved no
// deadline of the machine, and whoever gave it wakes the monitor only for
// those: a polled peer's reconnect, a bond's member. Without the wake the
// stamp waited for whatever woke the monitor next, a second's read away.
func (r *Runner) operStampLocked(m *operMachine) bool {
	now := r.operLast
	if !m.lossAt.IsZero() && now.Before(m.lossAt.Add(operLossCoalesce)) {
		if !m.lossOwed {
			m.lossOwed = true
			r.operKick()
		}
		return false
	}
	m.lossRev, m.lossAt, m.lossOwed = operLossRevs.Add(1), now, false
	return true
}

// operStampDue is when m's owed loss stamp is to be issued, if one is owed.
func (m *operMachine) operStampDue() (time.Time, bool) {
	return m.lossAt.Add(operLossCoalesce), m.lossOwed
}

// operStampDueLocked issues m's owed loss stamp if its window has ended by
// now (operLast), and publishes it. The monitor's goroutine waits for the
// end of the window (operWait) and issues it there (operService); any input
// to the machine past it issues it too. Caller holds linkMu.
func (r *Runner) operStampDueLocked(m *operMachine) {
	if at, owed := m.operStampDue(); owed && !r.operLast.Before(at) {
		r.operStampLocked(m)
		r.operPublishStampLocked()
	}
}

// operPublishStampLocked publishes a loss stamp that came with no change of
// a decision: a new view, a revision and a ring, as for a change. Caller
// holds linkMu.
func (r *Runner) operPublishStampLocked() {
	r.operStoreLocked()
	r.operRev.Add(1)
	r.operBell.Store(true)
}

// operStoreLocked publishes the decisions as they are: a new map, which is
// not written again. Caller holds linkMu.
func (r *Runner) operStoreLocked() {
	v := make(map[string]OperLink, len(r.operMachines))
	for name, m := range r.operMachines {
		st := m.status()
		m.rungLost = !st.Eligible && st.Reason.Lost()
		v[name] = OperLink{Eligible: st.Eligible, LossRev: m.lossRev, PrimeRev: r.operPrime[m].rev, Reason: st.Reason}
	}
	r.operView.Store(&v)
}

// OperLink is what routing reads of one interface in a view of the links
// (OperLinks).
type OperLink struct {
	// Eligible is OperEligible's answer.
	Eligible bool
	// LossRev is the stamp of the last loss believed of the port, zero for
	// none since this runner opened it. It only grows, and a later Eligible
	// does not reset it: a reader that last saw a smaller one knows the port
	// was lost in between, even when the loss and the recovery both happened
	// while it was not looking. What a worker learned of its neighbors there
	// before that loss is forgotten (dataplane.ConnectedPlan.LossRev).
	//
	// Stamps are not carried across a port restart: the workers of the
	// runner that opens the port again begin with nothing learned, and with
	// nothing applied, which is what zero is.
	LossRev uint64
	// PrimeRev is the stamp of the up hold the port is in, zero when it is in
	// none: its link reads up and routing may not use it yet. A new one for
	// every hold, and gone when the hold ends either way (operprime.go).
	PrimeRev uint64
	// Reason is why Eligible is what it is, as the view was published: at
	// every change of Eligible and at the start and end of every up hold.
	// It tells a link read down (carrier, admin-down, ...) or up and in its
	// hold from one that is merely not known (unreadable, restarting, ...);
	// a reader that needs the reason of this moment asks PortStateOf.
	Reason OperReason
}

// Lost says whether r is a reading that routing may not use the link: it was
// read down (or is gone, or its bundle is short), or it reads up again and
// waits out its up hold. Every other reason of a link that is not eligible
// keeps a decision made before and says nothing of the link now.
func (r OperReason) Lost() bool {
	switch r {
	case OperReasonCarrier, OperReasonAdminDown, OperReasonDormant, OperReasonTesting,
		OperReasonLowerLayerDown, OperReasonGone, OperReasonDisconnected,
		OperReasonLACP, OperReasonMinLinks, OperReasonHoldUp:
		return true
	}
	return false
}

// operRing rings the hook if a revision was recorded since it last rang. The
// caller holds no runner lock. While the runner's first reads are made
// (operQuiet, runWatches) it rings for nothing: the revisions wait for the
// ring that says the start is done (operStarted).
func (r *Runner) operRing() {
	r.linkRing() // the raw readings' hooks (linkview.go), rung from the same places
	r.primeRing()
	if r.operQuiet.Load() || !r.operBell.Swap(false) {
		return
	}
	if fn := r.operHook.Load(); fn != nil {
		(*fn)()
	}
}

// operAt is the wait for a machine's deadline: a channel that is ready once
// the clock the reads are timed by (linkNow) reaches at, at once when it
// already has. A variable for the tests, whose clock does not run by itself.
var operAt = func(at time.Time) <-chan time.Time { return time.After(at.Sub(linkNow())) }

// operWait is the monitor's wait for the next thing a machine wants done
// (nextDeadline, the earliest of all): ready when it is due, and never (nil)
// when no machine wants anything. The monitor asks again after everything it
// does, so a deadline an input moved is waited for where it is now, and the
// wait for where it was is dropped.
func (r *Runner) operWait() <-chan time.Time {
	var (
		at   time.Time
		some bool
	)
	r.linkMu.Lock()
	for name, m := range r.operMachines {
		if t, owed := m.operStampDue(); owed && (!some || t.Before(at)) {
			at, some = t, true // a loss stamp owed, whoever has the read
		}
		if r.linkWatches[name].owed {
			continue // the poller has it, and wakes the monitor when it answers
		}
		if t, kind := m.nextDeadline(); kind != operDueNone && (!some || t.Before(at)) {
			at, some = t, true
		}
	}
	r.linkMu.Unlock()
	if !some {
		return nil
	}
	return operAt(at)
}

// operService does what the machines have due now. A loss stamp owed
// (operLossCoalesce) is issued once its window has ended, whoever has the
// machine's read. A machine that wants the time marked is ticked. One that wants its link read has it read, once, by
// the monitor's own read (linkRead), which gives it the result like any
// other: an answer, a failure or a deletion, so the machine is always told,
// and a read that settled nothing is asked for again operRereadAfter later,
// not at once. A read the monitor made for its own reasons at or after the
// time one was due has answered it already, and is not made again here.
//
// A machine that wants a read is not ticked first: every input marks the time
// by itself, and a reading made at the very moment the evidence expires
// counts as fresh, which a tick before it would undo. No reading is ever
// waiting to be given to a machine when a tick is due: the reads are made on
// this goroutine, and each is given to its machine before the next thing is
// done.
//
// The reads are made with no lock held, one after the other, and none once
// stop is closed. It reports whether a read failed, for the monitor to read
// again as it does after any failed read. A bond's read is the bundle as the
// bond monitor last worked it out (bondObserveLocked), given at once, unless
// a member has been read otherwise since (bondStaleLocked): then the bond
// monitor is woken to look again, and the machine is owed its read until it
// has (bondFeed), as a polled port's is until the poller answers.
//
// A port read by the poller has its read handed to it (owed, pollKick)
// instead, and is not looked at again until the poller has answered: the
// read is the poller's, and two of them never overlap. A netdev several
// ports are on is read once for all of them.
func (r *Runner) operService(stop <-chan struct{}) (failed bool) {
	now := linkNow()
	var reads []int
	kick, bondKick := false, false
	r.linkMu.Lock()
	for _, name := range slices.Sorted(maps.Keys(r.operMachines)) {
		w := r.linkWatches[name]
		if at, owed := r.operMachines[name].operStampDue(); owed && !at.After(now) {
			if m, _ := r.operMachineLocked(name, now); m != nil {
				r.operStampDueLocked(m)
			}
		}
		if w.owed {
			continue
		}
		m, now := r.operMachineLocked(name, now)
		if m == nil {
			continue
		}
		at, kind := m.nextDeadline()
		if kind == operDueStatus && !at.After(now) {
			r.operNoteLocked(m, m.tick(now))
			at, kind = m.nextDeadline()
		}
		if kind != operDueRead || at.After(now) {
			continue
		}
		switch {
		case w.src == linkSrcBond && r.bondStaleLocked(w):
			w.owed, bondKick = true, true
		case w.src == linkSrcBond:
			r.bondObserveLocked(w, m, now) // the bundle as last worked out, which still stands
		case w.poll != nil:
			w.owed, kick = true, true
		case w.src == linkSrcNetdev && !slices.Contains(reads, w.index):
			reads = append(reads, w.index)
		}
	}
	r.linkMu.Unlock()
	if kick {
		r.pollKick()
	}
	if bondKick {
		r.bondKick()
	}
	slices.Sort(reads)
	for _, i := range reads {
		if linkStopping(stop) {
			break
		}
		failed = r.linkRead(i, false) || failed
	}
	r.operRing()
	return failed
}

// operRestarting tells every machine that its port is being closed for a port
// restart, while the monitor still runs (DHCPHandOver): nothing can be sent
// on it, and a recovery that was waiting out its up hold is over, since the
// hold was this opening's. The decision stands, so there is nothing to ring
// the hook for. The restart's grace is not begun here: the dark is from the
// bind of the runner that opens the port next, and that runner tells the
// machine it resumes, with the grace of its driver or of this one's, the
// longer (operAttachLocked).
func (r *Runner) operRestarting() {
	now := linkNow()
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	for name := range r.operMachines {
		if m, now := r.operMachineLocked(name, now); m != nil {
			r.operNoteLocked(m, m.closed(now))
		}
	}
}

// operHandOver is what this runner's machines know of their devices, for the
// runner that replaces it on a port restart (DHCPCarry carries it). After the
// monitor has stopped (linkHandOver), so it is the last of it.
//
// An entry is a machine's evidence whole, filed under the port, with the
// device this runner had it open on and the driver (operCarried): the next
// runner goes on from it only for that same device. Every machine has one,
// whether or not a read of its device ever worked; that of a device that was
// deleted says so, and nothing goes on from it, since what opens under its
// name or at its index next is another device.
func (r *Runner) operHandOver() map[string]operCarried {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	out := make(map[string]operCarried, len(r.operMachines))
	for name, m := range r.operMachines {
		w := r.linkWatches[name]
		out[name] = operCarried{Evidence: m.carry(), ID: w.id, Gone: m.gone, Opened: openingOf(w)}
	}
	return out
}

// takeOperCarry is StartCarrying's part of that hand-over, before the monitor
// starts. The carry is read, never written: a Start that fails leaves it
// whole, and the runner restored after it resumes from the same evidence,
// with the grace deadline the restart first gave it.
func (r *Runner) takeOperCarry(c map[string]operCarried) {
	r.linkMu.Lock()
	r.operCarry = c
	r.linkMu.Unlock()
}

// OperEligible reports whether routing may use a logical interface: install
// its connected routes, resolve next hops over it.
//
// It follows the link of a port the link monitor follows (every opened port:
// afpacket, afpacketmmap, afxdp and mlx5 on their netdev, dpdk on the netdev
// under it or its PMD, memif and vhost-user on their peer: linksource.go),
// and the bundle of a bond (a member to send on: bondFeed), damped: a loss is
// believed at once, a recovery once the link has read up for a second (more
// for a link that keeps flapping: operDampHold), and neither a read that
// failed nor a port restart changes the answer. A VLAN unit has its port's,
// or its bond's. Everything else is true: an interface with no link to
// follow (an irb, a tunnel, a loopback, a dpdk virtual device with no netdev
// under it), a name the runner does not know, and a followed port that
// was not read yet and has nothing carried from the runner before (the
// monitor reads every port once before Start returns, so that is a port that
// could not be read).
//
// It takes no lock and reads one map: cheap enough to ask for every
// interface, under the caller's own lock. Each call reads the answers as
// they are then: a caller that asks about several interfaces and needs them
// to be of one moment (a port and its VLAN units, every interface of one
// routing pass) takes OperLinks.
func (r *Runner) OperEligible(lif config.LogicalIf) bool {
	return operEligibleIn(r.operView.Load(), lif)
}

// OperLinks is OperEligible as of now, with each interface's loss and prime
// stamps beside its answer (OperLink), for as many questions as the caller
// has: the answers are those of the moment it was taken at, and a link that
// changes afterwards changes none. So a port and its VLAN units agree in one
// view, which they need not in two calls of OperEligible with a change of the
// link between them. A VLAN unit has its port's.
//
// It takes no lock, and what it returns takes none: it holds the one map that
// was published when it was taken, which is never written.
func (r *Runner) OperLinks() func(config.LogicalIf) OperLink {
	v := r.operView.Load()
	return func(lif config.LogicalIf) OperLink { return operLinkIn(v, lif) }
}

// operEligibleIn is OperEligible's answer in one published view (nil: the
// runner follows no port).
func operEligibleIn(v *map[string]OperLink, lif config.LogicalIf) bool {
	return operLinkIn(v, lif).Eligible
}

// operLinkIn is one interface of a published view: one not followed is
// eligible and was never lost.
func operLinkIn(v *map[string]OperLink, lif config.LogicalIf) OperLink {
	if v == nil {
		return OperLink{Eligible: true}
	}
	l, followed := (*v)[lif.Device]
	if !followed {
		return OperLink{Eligible: true}
	}
	return l
}

// SetOperHook registers fn to be called after operRev has grown; nil
// removes it. One slot: the engine's. A revision recorded before the hook was
// set is not rung for, so whoever sets it reads the state once afterwards.
//
// fn runs with no runner lock held, so it may call back into the runner, on
// one of two goroutines. Nearly always the link monitor's, after the read
// that changed the answer (the last time as it stops, for a deletion it was
// told of and did not read). And the one that starts the runner, for the
// first read of every port, which Start makes itself: that reaches only a
// hook set before the monitor starts, which the engine's is not (it is set
// on the runner Start returned). fn must not block: the monitor reads no
// link while it runs, and Stop and DHCPHandOver wait for the monitor, so fn
// must not wait for anything their caller holds. A wake-up (a send that does
// not block) is what it is for.
func (r *Runner) SetOperHook(fn func()) {
	if fn == nil {
		r.operHook.Store(nil)
		return
	}
	r.operHook.Store(&fn)
}

// PortState is a port's link (Link) and operational state of one moment.
// LinkOK and OperOK are their ok. SpeedMbps is the link speed of the same
// reading while it is up, as LinkReading gives it: 0 for none.
type PortState struct {
	Link      LinkStatus
	LinkOK    bool
	SpeedMbps uint32
	Oper      OperStatus
	OperOK    bool
}

// PortStateOf is Link and the operational state of a configured interface,
// both of one moment: under one hold of the lock every read is recorded
// under, so they are of the same reads, and a link shown up is never shown
// out of routing for no carrier.
func (r *Runner) PortStateOf(name string) PortState {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	var p PortState
	p.Link, p.LinkOK = r.linkLocked(name)
	if p.LinkOK && p.Link.State == LinkStateUp {
		p.SpeedMbps = r.linkWatches[name].speed
	}
	p.Oper, p.OperOK = r.operStatusLocked(name)
	return p
}

// operStatusLocked is the operational state of a configured interface that
// the link monitor follows, as its machine has it; ok is false for any other.
// Caller holds linkMu.
func (r *Runner) operStatusLocked(name string) (s OperStatus, ok bool) {
	if m := r.operMachines[name]; m != nil {
		return m.status(), true
	}
	return OperStatus{}, false
}
