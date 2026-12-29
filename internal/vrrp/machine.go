package vrrp

import (
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"
	"time"
)

// State is where a virtual router instance is in RFC 9568 section 6.4.
type State uint8

const (
	// Init: not running (not started, shut down, or its interface is down).
	Init State = iota
	// Backup: another router answers for the addresses; this one listens.
	Backup
	// Active: this router answers for the addresses and forwards for the
	// virtual router MAC. (Version 2 calls it Master.)
	Active
)

func (s State) String() string {
	switch s {
	case Backup:
		return "backup"
	case Active:
		return "active"
	}
	return "init"
}

// Defaults (RFC 9568 section 6.1).
const (
	DefaultPriority = 100
	DefaultInterval = time.Second
	OwnerPriority   = 255
)

// Config is one virtual router on one interface, in one address family.
type Config struct {
	VRID    uint8
	Version uint8 // 3, or 2 (IPv4 only); 0 is 3
	// Priority is 255 for the router that owns the addresses (they are
	// configured on its interface) and 1 to 254 for every other. 0 is 100.
	Priority uint8
	Interval time.Duration // between advertisements; 0 is one second
	// NoPreempt keeps a router Backup while any router advertises, also one
	// with a lower priority. The default is to take over from it.
	NoPreempt bool
	// Source is the address advertisements are sent from: the interface's
	// primary IPv4 address, or its link-local address. Its family is the
	// virtual router's.
	Source netip.Addr
	// Addrs are the virtual router's addresses. For IPv6 the first is
	// link-local.
	Addrs []netip.Addr
	// Pseudo is the checksum form a version 3 IPv4 router sends until its
	// peers show that they use the other (see Instance.followForm and
	// Advert.Pseudo). With FixedForm it is the form, whatever is heard.
	Pseudo    bool
	FixedForm bool
}

// ActionKind says what an Action asks of the caller.
type ActionKind uint8

const (
	// SendAdvert: send Action.Advert to the VRRP group.
	SendAdvert ActionKind = iota + 1
	// Announce: this router just became Active; send a gratuitous ARP or an
	// unsolicited neighbor advertisement for every address.
	Announce
)

// Action is something to send. Drain returns them in the order to send.
type Action struct {
	Kind   ActionKind
	Advert Advert
}

// Counters count what an instance saw and did.
type Counters struct {
	AdvertsRx        uint64 // advertisements taken into account
	AdvertsTx        uint64
	BecameActive     uint64
	PriorityZeroRx   uint64 // the Active router said it was stopping
	PriorityZeroTx   uint64
	VersionMismatch  uint64 // dropped: the other VRRP version
	IntervalMismatch uint64 // another interval (version 2: dropped)
	AddressMismatch  uint64 // another address list (counted only)
	OwnerDiscards    uint64 // dropped: this router owns the addresses
	OwnSource        uint64 // dropped: sent from this router's own address
}

// Status is a snapshot of an instance.
type Status struct {
	State    State
	V6       bool
	Version  uint8
	Priority uint8
	Interval time.Duration
	Preempt  bool
	// ActiveAddr, ActivePriority and ActiveInterval describe the Active
	// router: this one when State is Active, the last one heard when Backup
	// (ActiveAddr is the zero Addr until one is heard).
	ActiveAddr     netip.Addr
	ActivePriority uint8
	ActiveInterval time.Duration
	// DownInterval is how long a Backup waits without an advertisement
	// before it takes over.
	DownInterval time.Duration
	Since        time.Time // of the last state change
	Pseudo       bool      // the IPv4 checksum form being sent (version 3)
	Counters
}

// Instance is the state machine of one virtual router.
type Instance struct {
	cfg   Config
	state State

	activeInterval time.Duration // the Active router's, which times a Backup out
	adverAt        time.Time     // Active: when the next advertisement is due
	downAt         time.Time     // Backup: when the Active router is given up
	lastTx         time.Time

	activeAddr netip.Addr
	activePrio uint8
	since      time.Time
	pseudo     bool
	// A lesser router that claimed to be Active in the other checksum form,
	// and when: see lesserForm.
	formFrom netip.Addr
	formAt   time.Time
	out      []Action
	c        Counters
}

// New returns an instance in Init. Start runs it.
func New(cfg Config) *Instance {
	if cfg.Version == 0 {
		cfg.Version = 3
	}
	if cfg.Priority == 0 {
		cfg.Priority = DefaultPriority
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	cfg.Addrs = append([]netip.Addr(nil), cfg.Addrs...)
	return &Instance{cfg: cfg, pseudo: cfg.Pseudo, activeInterval: cfg.Interval}
}

// Config returns the configuration, defaults filled in.
func (i *Instance) Config() Config { return i.cfg }

// State returns the current state.
func (i *Instance) State() State { return i.state }

// skew spreads the Backups out by priority, so the best one times out first.
// Version 3 scales it by the Active router's interval; in version 2 it is a
// fraction of a second whatever the interval (RFC 3768 section 6.1).
func (i *Instance) skew() time.Duration {
	unit := i.activeInterval
	if i.cfg.Version == 2 {
		unit = time.Second
	}
	return time.Duration(256-int(i.cfg.Priority)) * unit / 256
}

// downInterval is three missed advertisements and the skew.
func (i *Instance) downInterval() time.Duration {
	return 3*i.activeInterval + i.skew()
}

func (i *Instance) advert(prio uint8, now time.Time) {
	i.out = append(i.out, Action{Kind: SendAdvert, Advert: Advert{
		Version: i.cfg.Version, VRID: i.cfg.VRID, Priority: prio,
		Interval: i.cfg.Interval, Addrs: i.cfg.Addrs, Pseudo: i.pseudo,
	}})
	i.lastTx = now
	i.c.AdvertsTx++
	if prio == 0 {
		i.c.PriorityZeroTx++
	}
}

func (i *Instance) setState(s State, now time.Time) {
	if i.state != s {
		i.state, i.since = s, now
	}
}

func (i *Instance) becomeActive(now time.Time) {
	i.advert(i.cfg.Priority, now)
	i.out = append(i.out, Action{Kind: Announce})
	i.adverAt = now.Add(i.cfg.Interval)
	i.activeAddr, i.activePrio, i.activeInterval = i.cfg.Source, i.cfg.Priority, i.cfg.Interval
	i.setState(Active, now)
	i.c.BecameActive++
}

func (i *Instance) becomeBackup(now time.Time) {
	// Nothing this router queued as the Active Router leaves after it has
	// stopped being one: an answer to a lesser router, sent after yielding
	// to a greater one heard in the same turn, would carry the virtual MAC
	// as its source and move the switches back to a router that now drops
	// frames for that MAC.
	for _, a := range i.out {
		if a.Kind == SendAdvert {
			i.c.AdvertsTx--
		}
	}
	i.out = nil
	i.downAt = now.Add(i.downInterval())
	i.setState(Backup, now)
}

// Start is the Startup event: the interface is up and the instance may run.
// The address owner becomes Active at once; any other router listens for the
// Active router first. It does nothing to an instance that is running.
func (i *Instance) Start(now time.Time) {
	if i.state != Init {
		return
	}
	if i.cfg.Priority == OwnerPriority {
		i.becomeActive(now)
		return
	}
	i.activeInterval = i.cfg.Interval
	i.activeAddr, i.activePrio = netip.Addr{}, 0
	i.becomeBackup(now)
}

// Shutdown is the Shutdown event. An Active router says it is stopping (an
// advertisement with priority 0), so the best Backup takes over after its
// skew time and does not wait three intervals.
func (i *Instance) Shutdown(now time.Time) {
	if i.state == Active {
		i.advert(0, now)
	}
	i.setState(Init, now)
}

// Deadline is when Advance next has something to do. ok is false in Init.
func (i *Instance) Deadline() (at time.Time, ok bool) {
	switch i.state {
	case Active:
		return i.adverAt, true
	case Backup:
		return i.downAt, true
	}
	return time.Time{}, false
}

// Advance runs the timers up to now.
func (i *Instance) Advance(now time.Time) {
	switch i.state {
	case Backup:
		if !now.Before(i.downAt) {
			i.becomeActive(now)
		}
	case Active:
		if !now.Before(i.adverAt) {
			i.advert(i.cfg.Priority, now)
			// The next one is due an interval after this one was, so a late
			// tick does not stretch the period. A caller that was away for
			// several intervals gets one advertisement, not a burst.
			i.adverAt = i.adverAt.Add(i.cfg.Interval)
			if !now.Before(i.adverAt) {
				i.adverAt = now.Add(i.cfg.Interval)
			}
		}
	}
}

// sameAddrs reports whether an advertisement lists this router's addresses.
func (i *Instance) sameAddrs(got []netip.Addr) bool {
	if len(got) != len(i.cfg.Addrs) {
		return false
	}
next:
	for _, a := range got {
		for _, b := range i.cfg.Addrs {
			if a == b {
				continue next
			}
		}
		return false
	}
	return true
}

// Receive handles an advertisement for this virtual router that came from
// src and passed ParsePacket.
func (i *Instance) Receive(a Advert, src netip.Addr, now time.Time) {
	if i.state == Init || a.VRID != i.cfg.VRID || src.Is6() != i.cfg.Source.Is6() {
		return
	}
	switch {
	case a.Version != i.cfg.Version:
		i.c.VersionMismatch++
		return
	case src == i.cfg.Source:
		// This router's own advertisement come back (a loop, a reflecting
		// port) or another router with its address. Answering it would be
		// answering ourselves.
		i.c.OwnSource++
		return
	case i.cfg.Priority == OwnerPriority:
		// The owner of the addresses is Active whatever anyone says, and
		// what an advertisement asks of it is dropped. Two things it still
		// takes from one. The checksum form (lesserForm): a router that
		// accepts only the form with the pseudo-header never hears an owner
		// that sends the other, becomes Active beside it and stays so. And
		// that the sender believes it is Active, or was until now: it and
		// the routers that followed it are told at once who is, as any
		// Active Router tells a lesser one, and no more often. Another
		// router at 255 is a second owner; answering that one would be two
		// routers answering each other for good.
		i.c.OwnerDiscards++
		if a.Priority != OwnerPriority {
			if a.Priority != 0 {
				i.lesserForm(a, src, now)
			}
			i.answer(now)
		}
		return
	}
	theirs := a.Interval
	if theirs != i.cfg.Interval {
		i.c.IntervalMismatch++
		if a.Version == 2 {
			// Version 2 has no way to follow another router's interval.
			return
		}
		if theirs <= 0 {
			theirs = i.cfg.Interval
		}
	}
	if !i.sameAddrs(a.Addrs) {
		i.c.AddressMismatch++
	}
	i.c.AdvertsRx++

	switch i.state {
	case Backup:
		switch {
		case a.Priority == 0:
			// The Active router is stopping.
			i.c.PriorityZeroRx++
			i.downAt = now.Add(i.skew())
		case i.cfg.NoPreempt || a.Priority >= i.cfg.Priority:
			i.activeInterval = theirs
			i.activeAddr, i.activePrio = src, a.Priority
			i.downAt = now.Add(i.downInterval())
			i.followForm(a, src)
		default:
			// A lesser router is Active and this one preempts: its
			// advertisements are not heard, and the timer runs out.
			i.lesserForm(a, src, now)
		}
	case Active:
		switch {
		case a.Priority == 0:
			// A router that was Active for someone is stopping. Say at once
			// who is; as often as a lesser router is told, and no more,
			// whoever sends them and however many.
			i.c.PriorityZeroRx++
			if i.answer(now) {
				i.adverAt = now.Add(i.cfg.Interval)
			}
		case a.Priority > i.cfg.Priority || a.Priority == i.cfg.Priority && src.Compare(i.cfg.Source) > 0:
			i.activeInterval = theirs
			i.activeAddr, i.activePrio = src, a.Priority
			i.followForm(a, src)
			i.becomeBackup(now)
		default:
			// A lesser router believes it is Active. Tell it, and the
			// switches, at once.
			i.lesserForm(a, src, now)
			i.answer(now)
		}
	}
}

// answer sends an advertisement now, out of turn, and reports whether it
// did: never more often than ten times an interval, whatever is heard.
func (i *Instance) answer(now time.Time) bool {
	if now.Sub(i.lastTx) < i.cfg.Interval/10 {
		return false
	}
	i.advert(i.cfg.Priority, now)
	return true
}

// The IPv4 checksum of version 3 has two forms in the field (Advert.Pseudo),
// and a router that accepts only one never hears a router that sends the
// other. This router accepts both and, unless the form is configured, sends
// the one its peers need. Which that is, it learns in two ways.

// followForm takes the form of a router this one defers to: the Active
// Router it is Backup to, or the greater one it yields to. The routers that
// hear that one hear this one when it takes over.
func (i *Instance) followForm(a Advert, src netip.Addr) {
	if i.cfg.FixedForm || a.Version != 3 || !src.Is4() {
		return
	}
	i.pseudo = a.Pseudo
	i.formFrom = netip.Addr{}
}

// lesserForm is for an advertisement, in the other form, of a lesser router
// that believes it is Active: one that may not be hearing this router.
//
// The form with the pseudo-header is taken from the first such
// advertisement. The implementations that send it (keepalived, FRR) accept
// nothing else, and keepalived, measured at 2.2.8, sends one advertisement
// as Master and is then silent for as long as it receives advertisements it
// cannot read, still holding the virtual MAC: there is no second claim to
// wait for. A forged one costs little: every router that sends the
// pseudo-header reads it, and this router reads both.
//
// The RFC's form is taken back from a lesser router only on its second
// claim. One advertisement in it proves nothing (any host can send one, and
// the peers that need the pseudo-header would stop hearing this router). A
// router that heard the answer to its first goes quiet; one that claims
// again, an interval later, did not hear it.
func (i *Instance) lesserForm(a Advert, src netip.Addr, now time.Time) {
	if i.cfg.FixedForm || a.Version != 3 || !src.Is4() {
		return
	}
	if a.Pseudo == i.pseudo {
		if src == i.formFrom {
			i.formFrom = netip.Addr{}
		}
		return
	}
	if a.Pseudo {
		i.pseudo = true
		i.formFrom = netip.Addr{}
		return
	}
	every := a.Interval
	if every <= 0 {
		every = i.cfg.Interval
	}
	if src == i.formFrom {
		switch gap := now.Sub(i.formAt); {
		case gap < every/2:
			return // a burst is one claim
		case gap <= 3*every:
			i.pseudo = a.Pseudo
			i.formFrom = netip.Addr{}
			return
		}
	}
	i.formFrom, i.formAt = src, now
}

// SetForm sets the checksum form in place: fixed to one, or (fixed false)
// started from one and following the peers from there.
func (i *Instance) SetForm(pseudo, fixed bool) {
	if i.cfg.Pseudo == pseudo && i.cfg.FixedForm == fixed {
		return
	}
	i.cfg.Pseudo, i.cfg.FixedForm = pseudo, fixed
	i.formFrom = netip.Addr{}
	if fixed {
		i.pseudo = pseudo
	}
}

// SetPriority changes the priority of a running instance in place (interface
// tracking lowers and raises it). A change to or from 255 is another kind of
// router: make a new instance for that.
func (i *Instance) SetPriority(p uint8) {
	if p == 0 {
		p = DefaultPriority
	}
	i.cfg.Priority = p
	if i.state == Active {
		i.activePrio = p
	}
}

// SetPreempt changes the preempt mode in place.
func (i *Instance) SetPreempt(on bool) { i.cfg.NoPreempt = !on }

// SetInterval changes the advertisement interval in place. An Active router
// uses it from its next advertisement on.
func (i *Instance) SetInterval(d time.Duration) {
	if d <= 0 {
		d = DefaultInterval
	}
	i.cfg.Interval = d
}

// Drain returns what there is to send, in order, and forgets it.
func (i *Instance) Drain() []Action {
	out := i.out
	i.out = nil
	return out
}

// Frames drains the instance into Ethernet frames for an interface with the
// given 802.1Q tag (0 for none).
func (i *Instance) Frames(vlan wire.VLAN) [][]byte {
	var frames [][]byte
	for _, act := range i.Drain() {
		switch act.Kind {
		case SendAdvert:
			frames = append(frames, act.Advert.Frame(i.cfg.Source, vlan))
		case Announce:
			for _, a := range i.cfg.Addrs {
				frames = append(frames, AnnounceFrame(i.cfg.VRID, a, vlan))
			}
		}
	}
	return frames
}

// Status returns a snapshot.
func (i *Instance) Status() Status {
	return Status{
		State: i.state, V6: i.cfg.Source.Is6(), Version: i.cfg.Version,
		Priority: i.cfg.Priority, Interval: i.cfg.Interval, Preempt: !i.cfg.NoPreempt,
		ActiveAddr: i.activeAddr, ActivePriority: i.activePrio, ActiveInterval: i.activeInterval,
		DownInterval: i.downInterval(), Since: i.since, Pseudo: i.pseudo,
		Counters: i.c,
	}
}
