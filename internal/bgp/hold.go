package bgp

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	api "github.com/osrg/gobgp/v3/api"

	"github.com/atoonk/teraplane/internal/config"
)

// Hold: a neighbor the engine holds (SetHeld: its link is one routing does
// not use, or its source is an address the router does not have, or one that
// the speaker of another table uses) is absent
// from the running speaker. It has no FSM, so it neither connects nor
// accepts, and its paths left the table when it was deleted, at once and
// whatever its session was doing. Released, it is added again as any
// neighbor is: with the source the engine hands over then (SetSources), and
// with the filters and the limit of that moment.
//
// The speaker therefore runs the configured neighbors less the held ones, and
// everything that compares the two knows it (Reconcile, PeersInSync). A held
// neighbor is still a neighbor to an operator: Neighbors and Sessions list it,
// IDLE, with why and since when.
//
// A neighbor whose prefix limit had shut it down when it was held stays out
// when the hold is released (limitOut), until it is cleared or its limit is
// changed: gobgp keeps that latch in the peer, and deleting the peer would
// otherwise be a way around it.

// Hold is why a neighbor is held out of the speaker, and since when.
type Hold struct {
	Reason string
	Since  time.Time
}

// StartOption is an option of Start.
type StartOption func(*Manager)

// WithHeld starts the speaker with these neighbors held (SetHeld): they are
// never added, so none of them opens a session first.
func WithHeld(held map[netip.Addr]string) StartOption {
	return func(m *Manager) { m.setHeld(held) }
}

// WithSources starts the speaker with these sources (SetSources).
func WithSources(src map[netip.Addr]netip.Addr) StartOption {
	return func(m *Manager) { m.sources = src }
}

// SetSources gives the address each neighbor in src is added with from here
// on, in place of the one the speaker would choose (its local-address, or
// the listen on its subnet): the engine decides whether a neighbor's link is
// down from the interface that owns its source, and the session must be
// sourced from that one. A neighbor that is in the speaker with another
// source is taken out and added again by the next SetHeld. Serialized with
// every add by the engine's lock.
func (m *Manager) SetSources(src map[netip.Addr]netip.Addr) {
	m.sources = src
	for ip := range src {
		if m.sourceMoved(ip) {
			m.owed = true
		}
	}
}

// sourceMoved says whether the speaker has ip with another source than the
// one it is to have now. The source of a neighbor cannot be changed in place.
func (m *Manager) sourceMoved(ip netip.Addr) bool {
	has, in := m.AddedSource(ip)
	want := m.sources[ip]
	return in && want.IsValid() && has != want
}

// WithEstablished has fn told of every session that comes up, with the source
// it came up from: an address its peer is known to accept. A commit is told of
// those that are up as well (NoteRunning). fn must not call the Manager.
func WithEstablished(fn func(peer, src netip.Addr)) StartOption {
	return func(m *Manager) { m.onEstablished = fn }
}

// WithLost has fn told of every established session that ends, other than by
// the neighbor being deleted. fn must not call the Manager.
func WithLost(fn func()) StartOption {
	return func(m *Manager) { m.onLost = fn }
}

// noteUp reports that ip has an established session, from src: the address of
// its connection, or, where that is not known (not valid), the source ip was
// added with.
func (m *Manager) noteUp(ip, src netip.Addr) {
	if !src.IsValid() || src.IsUnspecified() {
		src, _ = m.AddedSource(ip)
	}
	if src.IsValid() && m.onEstablished != nil {
		m.onEstablished(ip, src)
	}
}

// noteDown records that ip's session ended now.
func (m *Manager) noteDown(ip netip.Addr) {
	m.mu.Lock()
	if _, in := m.downSince[ip]; in {
		m.downSince[ip] = time.Now()
	}
	m.mu.Unlock()
	if m.onLost != nil {
		m.onLost()
	}
}

// tried is since when a neighbor has been without a session on source src.
type tried struct {
	src   netip.Addr
	since time.Time
}

// keepClock has the next add of ip go on with the time it has been trying,
// was, when it is added with the same source: a clear is no new start of that
// (Trying). A delete for any other reason forgets it.
func (m *Manager) keepClock(ip netip.Addr, was tried) {
	if was.since.IsZero() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.clearedFrom[ip] = was
}

// clock is since when ip has been trying, and from where.
func (m *Manager) clock(ip netip.Addr) tried {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return tried{src: m.peerSource[ip], since: m.downSince[ip]}
}

// startClockLocked begins ip's time of trying from src, or goes on with the one
// a clear kept (keepClock). Caller holds m.mu.
func (m *Manager) startClockLocked(ip, src netip.Addr) {
	m.downSince[ip] = time.Now()
	if was, ok := m.clearedFrom[ip]; ok && was.src == src {
		m.downSince[ip] = was.since
	}
	delete(m.clearedFrom, ip)
}

// NoteRunning reports every session that is established now (WithEstablished),
// and returns those neighbors. The watch reports them too, a moment after a
// session comes up: a commit in that moment must not miss it. Serialized with
// every add and delete by the engine's lock.
func (m *Manager) NoteRunning() map[netip.Addr]bool {
	up := m.establishedPeers()
	for ip := range m.neighbors {
		if m.upTest != nil && m.upTest(ip) {
			up[ip] = true
		}
	}
	for ip := range up {
		m.noteUp(ip, netip.Addr{})
	}
	return up
}

// Trying is the neighbors that are without a session and trying to get one, and
// for how long from the source they have: since their last session ended, or
// since they were added, a clear not counted as either. One that is about to
// have a session is in it with 0. Not one that does not try: held, shut down or
// not in the speaker. One question to the speaker for all.
func (m *Manager) Trying() map[netip.Addr]time.Duration {
	out := map[netip.Addr]time.Duration{}
	_ = m.s.ListPeer(m.ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
		if p.Conf == nil || p.State == nil || p.State.AdminState != api.PeerState_UP {
			return
		}
		if p.State.SessionState == api.PeerState_ESTABLISHED {
			return
		}
		ip, err := netip.ParseAddr(p.Conf.NeighborAddress)
		if err != nil || m.out(ip) || m.upTest != nil && m.upTest(ip) {
			return
		}
		m.mu.RLock()
		defer m.mu.RUnlock()
		if since, in := m.downSince[ip]; in {
			switch p.State.SessionState {
			case api.PeerState_OPENSENT, api.PeerState_OPENCONFIRM:
				out[ip] = 0
			default:
				out[ip] = time.Since(since)
			}
		}
	})
	return out
}

// SessionUp says whether ip has an established session.
func (m *Manager) SessionUp(ip netip.Addr) bool {
	if m.upTest != nil && m.upTest(ip) {
		return true
	}
	st, err := m.speakerState(ip)
	return err == nil && st != nil && st.SessionState == api.PeerState_ESTABLISHED
}

// WithTestAddPeer has fn called with every neighbor this speaker is about to
// be given; an error from it is the add's. Tests only.
func WithTestAddPeer(fn func(netip.Addr) error) StartOption {
	return func(m *Manager) { m.addPeerTest = fn }
}

// WithTestDeletePeer has fn called with every neighbor this speaker is about
// to delete, before it does. Tests only.
func WithTestDeletePeer(fn func(netip.Addr)) StartOption {
	return func(m *Manager) { m.delPeerTest = fn }
}

// WithTestUp has the sessions fn names count as established where a source
// is decided (NoteRunning, SessionUp, Trying), with no peer there. Tests only.
func WithTestUp(fn func(netip.Addr) bool) StartOption {
	return func(m *Manager) { m.upTest = fn }
}

// PlanHeld makes want the held neighbors without touching the speaker: what
// a Reconcile that follows goes by, and every other add (admit), so that
// none of them is added from here on. The SetHeld after it brings the
// speaker in line: until then a neighbor that is newly held is still in it.
func (m *Manager) PlanHeld(want map[netip.Addr]string) {
	if m.setHeld(want) {
		m.owed = true
	}
}

// setHeld makes want the held neighbors, each with its reason, and reports
// whether they are other neighbors than before. One held before keeps its
// time.
func (m *Manager) setHeld(want map[netip.Addr]string) (changed bool) {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	changed = len(want) != len(m.held)
	held := make(map[netip.Addr]Hold, len(want))
	for ip, why := range want {
		h, was := m.held[ip]
		if !was {
			h.Since, changed = now, true
		}
		h.Reason = why
		held[ip] = h
	}
	m.held = held
	return changed
}

// SetHeld makes want (neighbor to reason) the neighbors held out of the
// speaker, and brings the speaker in line: a held neighbor it has is deleted,
// with its paths (deletePeer), a configured one it lacks that is not held is
// added, and one whose source is another now (SetSources) is deleted and
// added. The error says what is still owed.
//
// The speaker is asked what it holds only when it may differ from what it
// should: the held neighbors changed, or something is owed (a source changed,
// or an add or a delete failed, here, at Start or in a Reconcile). Then it
// goes by what the speaker holds and never by what changed, so whatever
// failed is made again:
// the add of a configured neighbor, and the removal of a held one. A peer
// the speaker still has of a neighbor that is no longer configured (its
// delete failed in a Reconcile) is not removed here: the next Reconcile does
// that.
// With nothing changed and nothing owed, which is nearly every call (one per
// sync of the links), it costs no call to the speaker. Serialized with Start
// and Reconcile by the engine's lock.
func (m *Manager) SetHeld(want map[netip.Addr]string) error {
	if !m.setHeld(want) && !m.owed {
		return nil
	}
	errs := m.level()
	var all []error
	for _, ip := range sortedNeighborIPs(m.neighbors) {
		if errs[ip] != nil {
			all = append(all, errs[ip])
		}
	}
	return errors.Join(all...)
}

// level brings the speaker's neighbors in line with the configured ones less
// those kept out, and returns what it could not do, by neighbor. Anything
// left undone is owed (SetHeld). It walks the configured neighbors only: a
// peer of one that is no longer configured is left to Reconcile.
//
// A neighbor that is deleted for a hold, or for a new source, with its prefix
// limit exceeded stays out after it (limitOut), on what there is to read of it
// before the delete: the speaker has it shut down for the limit, or it has received
// more than an enforced limit allows (the comparison the speaker makes; for
// a session whose writer is blocked, as on a link that is down, where the
// speaker marks the shutdown only when its notification is sent).
//
// What that does not carry over: a limit the speaker enforces in the instant
// between these readings and the delete, or has detected and not yet acted
// on with the count back under the limit. That neighbor returns with its
// link, and the limit applies again to what it then sends.
func (m *Manager) level() map[netip.Addr]error {
	actual := m.configuredPeers()
	errs := map[netip.Addr]error{}
	for _, ip := range sortedNeighborIPs(m.neighbors) {
		switch out := m.out(ip); {
		case out && actual[ip]:
			if err := m.deleteForNow(ip); err != nil {
				errs[ip] = fmt.Errorf("hold %s: %w", ip, err)
			}
		case !out && actual[ip] && m.sourceMoved(ip):
			if err := m.deleteForNow(ip); err != nil {
				errs[ip] = fmt.Errorf("change the source of %s: %w", ip, err)
			} else if err := m.admit(ip, m.neighbors[ip]); err != nil {
				errs[ip] = err
			}
		case !out && !actual[ip]:
			if err := m.admit(ip, m.neighbors[ip]); err != nil {
				errs[ip] = err
			}
		}
	}
	m.mu.Lock()
	m.owed, m.notDone = len(errs) > 0, errs
	m.mu.Unlock()
	return errs
}

// deleteForNow deletes a neighbor that is to come back, keeping what the
// speaker would forget with it: that its prefix limit shut it down.
func (m *Manager) deleteForNow(ip netip.Addr) error {
	if m.limitTripped(ip) || m.limitExceeded(ip) {
		m.mu.Lock()
		if m.limitOut == nil {
			m.limitOut = map[netip.Addr]bool{}
		}
		m.limitOut[ip] = true
		m.mu.Unlock()
	}
	return m.deletePeer(ip)
}

// Owed says whether the speaker may not hold the neighbors it should: the
// next SetHeld brings it in line, and whoever is told so sees to it that one
// comes.
func (m *Manager) Owed() bool { return m.owed }

// out says whether ip is kept out of the speaker: held, or shut down for its
// prefix limit while it was.
func (m *Manager) out(ip netip.Addr) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, held := m.held[ip]
	return held || m.limitOut[ip]
}

// heldFor is ip's hold, if it is held.
func (m *Manager) heldFor(ip netip.Addr) (Hold, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	h, ok := m.held[ip]
	return h, ok
}

// needsCommitError is the refusal of an add that no retry cures: the
// neighbor waits for the commit that installs its filters.
type needsCommitError struct{ error }

// AddOwed says whether ip is a neighbor the speaker refused to add (owed),
// and whether trying again by itself can add it (retried): not when it waits
// for a commit.
func (m *Manager) AddOwed(ip netip.Addr) (owed, retried bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, held := m.held[ip]
	err := m.notDone[ip]
	if err == nil || held || m.limitOut[ip] {
		return false, false
	}
	return true, !errors.As(err, new(needsCommitError))
}

// admit gives the speaker neighbor ip, if it may have it: the one way a
// neighbor is added to a speaker that runs (SetHeld's level, Reconcile, and
// through level a clear and every retry). It is not added, and that is no
// error, while it is kept out: held, or shut down for its prefix limit when
// it was held. Nor when its filters are not there (refusal), which is an
// error.
func (m *Manager) admit(ip netip.Addr, n *config.BGPNeighbor) error {
	if m.out(ip) {
		return nil
	}
	if err := m.refusal(ip); err != nil {
		return fmt.Errorf("add %s: not added -- %w", ip, err)
	}
	if err := m.addPeer(ip, n); err != nil {
		return fmt.Errorf("add %s: %w", ip, err)
	}
	return nil
}

// refusal is why the speaker may not be given neighbor ip now, or nil: it
// filters nothing, or its filters do not cover the neighbor. An unfiltered
// session is worse than none, and the add waits for the commit that installs
// the filters.
func (m *Manager) refusal(ip netip.Addr) error {
	switch {
	case m.PolicyHealth().State == PolicyUnfiltered:
		return needsCommitError{errors.New("this speaker is UNFILTERED")}
	case m.assigned == nil || m.assigned.covered[ip] == "":
		return needsCommitError{errors.New("the running filters do " +
			"not cover this neighbor, and an unfiltered session is worse than none")}
	}
	return nil
}

// limitTripped says whether the speaker has ip shut down for its prefix limit.
func (m *Manager) limitTripped(ip netip.Addr) bool {
	tripped := false
	_ = m.s.ListPeer(m.ctx, &api.ListPeerRequest{Address: ip.String()}, func(p *api.Peer) {
		tripped = p.State != nil && p.State.AdminState == api.PeerState_PFX_CT
	})
	return tripped
}

// limitExceeded says whether ip has sent more prefixes than a limit that is
// enforced allows (a warn-only limit shuts nothing down). A neighbor has one
// address family, its address's, so the count is that family's. The speaker
// is asked for the count only for a neighbor that has such a limit.
func (m *Manager) limitExceeded(ip netip.Addr) bool {
	m.mu.RLock()
	l, ok := m.prefixLimits[ip]
	m.mu.RUnlock()
	return ok && !l.warnOnly && l.max > 0 && m.receivedFrom(ip.String()) > uint64(l.max)
}

// reconcileOut is Reconcile's part for the neighbors kept out of the speaker,
// with the configuration going from old to new: one that is no longer
// configured, or whose limit (or anything else that re-adds a neighbor)
// changed, is no longer shut down for its limit, as a neighbor in the speaker
// would not be. A hold is the engine's and stays: it decides again after
// every commit.
func (m *Manager) reconcileOut(old, new *config.BGPConfig) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for ip, o := range old.Neighbors {
		if n, still := new.Neighbors[ip]; !still || config.BGPNeighborResets(o, n) {
			delete(m.limitOut, ip)
		}
	}
}

// outStates is every configured neighbor as Neighbors lists one the speaker
// does not have (its callers leave out those it has): IDLE, with the hold or
// the prefix limit that keeps it out, or with neither for one whose add is
// owed.
func (m *Manager) outStates() []NeighborState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []NeighborState
	for _, ip := range sortedNeighborIPs(m.neighbors) {
		h := m.held[ip]
		ns := NeighborState{Address: ip.String(), PeerAS: m.neighbors[ip].PeerAS, SessionState: "IDLE",
			Table: m.neighborTable[ip], Import: m.neighborImport[ip], Export: m.neighborExport[ip],
			Held: h.Reason, HeldSince: h.Since}
		if l, ok := m.prefixLimits[ip]; ok {
			ns.PrefixLimit = &PrefixLimitState{Max: l.max, Threshold: l.threshold, WarnOnly: l.warnOnly,
				Tripped: m.limitOut[ip]}
		}
		if m.limitOut[ip] {
			ns.ShutdownReason = shutdownPrefixLimit
		}
		if err := m.notDone[ip]; err != nil && ns.Held == "" && !m.limitOut[ip] {
			ns.NotStarted = strings.TrimPrefix(err.Error(), "add "+ip.String()+": ")
			ns.NotStartedRetried = !errors.As(err, new(needsCommitError))
		}
		out = append(out, ns)
	}
	return out
}

// HeldNote is what an operator who cleared ip is told when that did not start
// its session: it is held, and starts when the hold ends. Empty otherwise.
func (m *Manager) HeldNote(ip netip.Addr) string {
	if h, ok := m.heldFor(ip); ok {
		return HeldNote(h.Reason)
	}
	return ""
}

// HeldNote is what is said of a session held for why.
func HeldNote(why string) string {
	return fmt.Sprintf("the session is held (%s) and starts by itself when that is over", why)
}
