package bmp

// The provenance lifecycle: turning a BMP feed into per-destination forwarding
// eligibility (docs/DESIGN-IBF.md, F2), with one invariant above all others.
//
//	A PARTIALLY REBUILT TABLE IS NEVER PUBLISHED.
//
// BMP has no resync. A monitoring station that reconnects is sent the covered
// peers' routes again from the beginning, and there is no marker in RFC 7854
// that says "that is all of them". So a feed that drops halfway through leaves a
// receiver holding some unknowable fraction of the truth — and publishing that
// fraction would take members out of service for destinations they can carry
// perfectly well, or worse, look complete and quietly stay wrong.
//
// So a rebuild accumulates entirely to the side. The table in force is replaced
// only when the new one is judged COMPLETE, and if the feed dies first the
// partial work is discarded and the old table stays. The old table is honest
// about its age (STALE) rather than pretending to be current, and if it gets too
// old to trust it is dropped in favour of the group's configured fallback
// (EXPIRED) rather than being enforced for ever.
//
// This file is deliberately free of sockets and wire formats: the lifecycle is
// where the correctness is, and it is tested by driving it directly.

import (
	"net/netip"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
)

const (
	// DefaultSettle is how long the feed must be quiet before a rebuild counts
	// as complete. BMP's base specification has no end-of-dump marker, so
	// silence is the only signal available: the station has been sent
	// everything the sender had.
	DefaultSettle = 2 * time.Second
	// DefaultExpiry is how long a table stays in force after its feed goes
	// away. Long enough to ride out a restart or a flap, short enough that a
	// router is not still forwarding on last week's view of the internet.
	DefaultExpiry = 5 * time.Minute
)

// store is the accumulated per-prefix target mask: which bound targets hold an
// accepted path to each prefix. Maintained incrementally, because a BMP feed is
// incremental — a route monitoring message adds one path or withdraws one.
type store struct {
	masks map[netip.Prefix]uint32
}

func newStore(hint int) *store { return &store{masks: make(map[netip.Prefix]uint32, hint)} }

// add records that a target holds a path to a prefix.
func (s *store) add(p netip.Prefix, bit uint32) {
	if bit == 0 || !p.IsValid() {
		return
	}
	s.masks[p.Masked()] |= bit
}

// withdraw records that it no longer does. A prefix nobody holds is removed
// rather than left as an explicit zero: a zero entry and an absent one mean the
// same thing to the table, and keeping them would grow the store without bound
// as prefixes come and go.
func (s *store) withdraw(p netip.Prefix, bit uint32) {
	if bit == 0 || !p.IsValid() {
		return
	}
	k := p.Masked()
	if m, ok := s.masks[k]; ok {
		if m &^= bit; m == 0 {
			delete(s.masks, k)
		} else {
			s.masks[k] = m
		}
	}
}

// peerDown clears one target everywhere at once, which is what a BMP Peer Down
// means: every path that peer contributed is gone, and no per-prefix withdrawal
// is coming for any of them.
func (s *store) peerDown(bit uint32) {
	if bit == 0 {
		return
	}
	for k, m := range s.masks {
		if m&bit == 0 {
			continue
		}
		if m &^= bit; m == 0 {
			delete(s.masks, k)
		} else {
			s.masks[k] = m
		}
	}
}

func (s *store) len() int { return len(s.masks) }

// compile turns the accumulated masks into a table the datapath can use.
func (s *store) compile() *dataplane.EligTable {
	b := dataplane.NewEligBuilder(len(s.masks))
	for p, m := range s.masks {
		b.Add(p, m)
	}
	return b.Build()
}

// Tracker owns one routing table's provenance lifecycle. Not safe for
// concurrent use; the session that feeds it owns it.
type Tracker struct {
	settle, expiry time.Duration

	// building is the rebuild in progress, entirely to the side. Non-nil only
	// between a feed connecting and that rebuild being judged complete or
	// abandoned. NOTHING reads it but this file.
	building *store
	// lastMsg is when the rebuild last saw a route, for the settle timer.
	lastMsg time.Time
	// sawPeerUp gates completion: silence before any peer has come up is a feed
	// that has said nothing yet, not a feed that has said everything.
	sawPeerUp bool

	// live is the last COMPLETE table and the store it was compiled from. The
	// store is kept so an incremental update on a healthy feed does not need a
	// full rebuild.
	live      *store
	published *dataplane.EligTable
	state     dataplane.EligState
	// completedAt is when `live` was last known current. Expiry is measured
	// from it, so a feed that reconnects and dies repeatedly without ever
	// completing does not keep resetting the clock.
	completedAt time.Time

	// dirty marks a published table that no longer matches `live` because an
	// incremental update changed it.
	dirty bool
}

// NewTracker returns a tracker in the PENDING state: nothing has been learned,
// so no bound member is eligible and groups apply their configured fallback.
func NewTracker(settle, expiry time.Duration) *Tracker {
	if settle <= 0 {
		settle = DefaultSettle
	}
	if expiry <= 0 {
		expiry = DefaultExpiry
	}
	return &Tracker{settle: settle, expiry: expiry, state: dataplane.EligPending}
}

// Adopt takes over a table published by a PREVIOUS receiver for the same table,
// together with the age it already had.
//
// Restarting the receiver -- which any edit to the `bmp` block does -- does not
// un-install the table it published; the dataplane is still enforcing it. A
// fresh tracker would start at PENDING with nothing published, and since expiry
// only ever fires from STALE, that table would be enforced for ever with no
// feed behind it and no clock running. Adopting it instead means the config
// edit costs the table its FRESH label and nothing else: it keeps forwarding,
// it keeps ageing, and it still expires on time if nobody reconnects.
func (t *Tracker) Adopt(tab *dataplane.EligTable, completedAt time.Time) {
	if tab == nil {
		return
	}
	t.published = tab
	t.state = dataplane.EligStale
	t.completedAt = completedAt
	// Deliberately NOT adopting `live`: the store behind that table belonged to
	// a feed we no longer have. The next feed rebuilds from scratch, which is
	// the same thing any reconnect does.
}

// Snapshot is what a restarting receiver hands to its replacement.
type Snapshot struct {
	Table       *dataplane.EligTable
	CompletedAt time.Time
}

// Snapshot returns the table in force and its age, for Adopt.
func (t *Tracker) Snapshot() Snapshot {
	return Snapshot{Table: t.published, CompletedAt: t.completedAt}
}

// State returns the current freshness.
func (t *Tracker) State() dataplane.EligState { return t.state }

// Table returns the table in force, or nil when there is none. Never a
// partially rebuilt one.
func (t *Tracker) Table() *dataplane.EligTable { return t.published }

// Connected starts a rebuild. Whatever was in force stays in force, and stays
// enforced, while the replacement is assembled to the side.
func (t *Tracker) Connected(now time.Time) {
	t.building = newStore(t.hint())
	t.sawPeerUp = false
	t.lastMsg = now
}

// hint sizes a new rebuild from the last complete one, since a feed usually
// carries about what it carried before.
func (t *Tracker) hint() int {
	if t.live != nil {
		return t.live.len()
	}
	return 1024
}

// Disconnected abandons any rebuild in progress.
//
// This is the invariant's teeth: the partial store is dropped on the floor. The
// table in force is untouched, and only its LABEL changes — a table whose feed
// is gone is stale, and saying so is the difference between an operator seeing
// a problem and an operator seeing nothing.
func (t *Tracker) Disconnected(now time.Time) {
	t.building = nil
	t.sawPeerUp = false
	// Any incremental change that arrived on the feed just before it died dies
	// with it. Leaving it pending would let Tick recompile and republish the
	// live table AFTER the feed was gone, which resets completedAt and returns
	// the source to FRESH -- a dead feed reporting itself current, enforced for
	// ever because expiry only ever fires from STALE.
	t.dirty = false
	if t.published != nil && t.state != dataplane.EligExpired {
		t.state = dataplane.EligStale
	}
}

// PeerUp notes that a monitored session came up. Completion needs one: a feed
// that has gone quiet without any peer coming up has not finished sending, it
// has not started.
func (t *Tracker) PeerUp(now time.Time) {
	t.sawPeerUp = true
	t.lastMsg = now
}

// Activity records that the feed is alive and sending without asserting
// anything about routes: an end-of-RIB marker, or a message about a peer no
// forwarding member is bound to. It moves the settle timer, because a feed that
// is still talking has not finished, and nothing else.
func (t *Tracker) Activity(now time.Time) { t.lastMsg = now }

// PeerDown removes everything a peer contributed, from whichever view is
// current — the rebuild if one is running, the live table otherwise. A peer
// going down on a healthy feed is an ordinary incremental change.
func (t *Tracker) PeerDown(bit uint32, now time.Time) {
	t.lastMsg = now
	if t.building != nil {
		t.building.peerDown(bit)
		return
	}
	if t.live != nil {
		t.live.peerDown(bit)
		t.dirty = true
	}
}

// Retarget applies a change in which addresses hold which target bits.
//
// Bits that are no longer assigned to the address they were assigned to are
// cleared everywhere, in the rebuild and in the live table alike. This is not
// tidiness: the runner reuses a freed bit for a different target eventually, and
// a stale entry would then make a completely unrelated member eligible for
// somebody else's prefixes. Clearing at the moment of removal means a reused bit
// can never alias.
//
// Newly assigned bits are NOT invented here — no route has been seen for them.
// The feed has already sent the routes that would set them, and BMP does not
// repeat itself, so the caller forces a reconnect and a fresh dump.
func (t *Tracker) Retarget(removed uint32, now time.Time) {
	if removed == 0 {
		return
	}
	if t.building != nil {
		t.building.peerDown(removed)
	}
	if t.live != nil {
		t.live.peerDown(removed)
		t.dirty = true
		t.lastMsg = now
	}
}

// Route applies one route monitoring message: a target gained or lost a path to
// a prefix.
func (t *Tracker) Route(p netip.Prefix, bit uint32, withdraw bool, now time.Time) {
	t.lastMsg = now
	target := t.building
	incremental := false
	if target == nil {
		target, incremental = t.live, true
	}
	if target == nil {
		return // nothing learned yet and no rebuild running: drop it
	}
	if withdraw {
		target.withdraw(p, bit)
	} else {
		target.add(p, bit)
	}
	if incremental {
		t.dirty = true
	}
}

// Tick advances the timers and returns whether the published table changed.
//
// Three things can happen here, and only here:
//   - a rebuild goes quiet long enough to be judged COMPLETE, and is published;
//   - an incremental change on a healthy feed is recompiled and published;
//   - a table with no feed behind it gets too old to trust, and is dropped in
//     favour of the group's fallback.
func (t *Tracker) Tick(now time.Time) bool {
	// A rebuild that has gone quiet, after at least one peer came up, is as
	// complete as BMP will ever tell us it is.
	if t.building != nil && t.sawPeerUp && now.Sub(t.lastMsg) >= t.settle {
		t.live = t.building
		t.building = nil
		t.publish(now)
		return true
	}
	// An incremental change on a feed that is STILL LIVE. The state gate is
	// not redundant with Disconnected clearing `dirty`: it is what makes the
	// rule structural rather than a matter of one assignment staying in place.
	// Only a COMPLETE view -- the branch above -- may move a source out of
	// STALE, because only a complete view is evidence that the feed is back.
	if t.building == nil && t.dirty && t.live != nil && t.state == dataplane.EligFresh &&
		now.Sub(t.lastMsg) >= t.settle {
		t.publish(now)
		return true
	}
	// A table whose feed has been gone too long. Enforcing it for ever would
	// mean forwarding on a view nobody is maintaining; failing OPEN instead
	// would put back the blackhole this feature exists to remove. So the table
	// is emptied, every bound member becomes ineligible, and the group applies
	// the fallback its operator configured.
	if t.state == dataplane.EligStale && now.Sub(t.completedAt) >= t.expiry {
		t.state = dataplane.EligExpired
		t.published = dataplane.NewEligBuilder(0).Build()
		t.live = nil
		return true
	}
	return false
}

// publish compiles the live store and makes it the table in force.
func (t *Tracker) publish(now time.Time) {
	t.published = t.live.compile()
	t.state = dataplane.EligFresh
	t.completedAt = now
	t.dirty = false
}
