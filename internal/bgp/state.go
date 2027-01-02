package bgp

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	api "github.com/osrg/gobgp/v3/api"

	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"github.com/osrg/gobgp/v3/pkg/server"
)

// Operational state: what `show bgp` and its per-neighbor views report.
//
// Read-only views of the running speaker. The route counters are deliberately
// derived from the Loc-RIB rather than from gobgp's own adj-in numbers; see
// acceptedByPeer for why.

// AdjRoute is one entry of a peer's adj-rib-in (received) or adj-rib-out
// (advertised): the prefix and the attributes that matter for a route view.
type AdjRoute struct {
	Prefix    netip.Prefix
	NextHop   netip.Addr
	ASPath    string
	LocalPref uint32
}

// AdjRIB returns a peer's routes: its adj-rib-in (advertised=false, what the peer
// sent us, pre-import-policy) or adj-rib-out (advertised=true, what we advertise to
// it, post-export-policy), across IPv4 + IPv6 unicast.
func (m *Manager) AdjRIB(peer string, advertised bool) []AdjRoute {
	tt := api.TableType_ADJ_IN
	if advertised {
		tt = api.TableType_ADJ_OUT
	}
	var out []AdjRoute
	collect := func(d *api.Destination) {
		pfx, err := netip.ParsePrefix(d.Prefix)
		if err != nil {
			return
		}
		for _, p := range d.Paths {
			r := AdjRoute{Prefix: pfx}
			r.NextHop, r.ASPath, r.LocalPref = pathAttrs(p)
			out = append(out, r)
			break // one row per prefix
		}
	}
	for _, fam := range bgpFamilies {
		_ = m.s.ListPath(m.ctx, &api.ListPathRequest{TableType: tt, Family: fam, Name: peer}, collect)
	}
	return out
}

// pathAttrs pulls the next-hop, AS-path (space-separated), and local-pref out of a
// path's attributes (for the received/advertised route views).
func pathAttrs(p *api.Path) (nh netip.Addr, aspath string, localpref uint32) {
	attrs, err := apiutil.GetNativePathAttributes(p)
	if err != nil {
		return
	}
	for _, a := range attrs {
		switch v := a.(type) {
		case *bgp.PathAttributeNextHop:
			if addr, ok := netip.AddrFromSlice(v.Value); ok {
				nh = addr.Unmap()
			}
		case *bgp.PathAttributeMpReachNLRI:
			if len(v.Nexthop) > 0 {
				if addr, ok := netip.AddrFromSlice(v.Nexthop); ok {
					nh = addr.Unmap()
				}
			}
		case *bgp.PathAttributeAsPath:
			var asns []string
			for _, seg := range v.Value {
				for _, as := range seg.GetAS() {
					asns = append(asns, fmt.Sprintf("%d", as))
				}
			}
			aspath = strings.Join(asns, " ")
		case *bgp.PathAttributeLocalPref:
			localpref = v.Value
		}
	}
	return
}

// Neighbors returns the peers and their operational detail, for `show bgp`:
// session state, configured table (VRF), routes received/accepted (adj-rib-in),
// session uptime, and message counters.
func (m *Manager) Neighbors() []NeighborState {
	var out []NeighborState
	accepted := m.acceptedByPeer()
	_ = m.s.ListPeer(m.ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
		ns := NeighborState{}
		if p.Conf != nil {
			ns.Address = p.Conf.NeighborAddress
			ns.PeerAS = p.Conf.PeerAsn
		}
		if p.State != nil {
			ns.SessionState = p.State.SessionState.String()
			if msg := p.State.Messages; msg != nil {
				if msg.Received != nil {
					ns.MsgRcvd = msg.Received.Total
				}
				if msg.Sent != nil {
					ns.MsgSent = msg.Sent.Total
				}
			}
		}
		if p.Timers != nil {
			if c := p.Timers.Config; c != nil {
				ns.HoldTime, ns.Keepalive = c.HoldTime, c.KeepaliveInterval
			}
			// Uptime + negotiated hold only make sense for an up session.
			if st := p.Timers.State; st != nil {
				ns.NegotiatedHold = st.NegotiatedHoldTime
				if ns.SessionState == "ESTABLISHED" && st.Uptime != nil {
					if up := st.Uptime.AsTime(); up.Unix() > 0 {
						ns.UptimeSecs = int64(time.Since(up).Seconds())
					}
				}
			}
		}
		ns.Received = m.receivedFrom(ns.Address)
		ns.Accepted = accepted[ns.Address]
		if ip, err := netip.ParseAddr(ns.Address); err == nil {
			ns.Table = m.tableForNeighbor(ip)
			ns.Import, ns.Export = m.filtersFor(ip)
			// After Received is filled in: whether the peer is over its limit is
			// a comparison against that count.
			ns.PrefixLimit = m.prefixLimitFor(ip, ns.Received)
			if ns.SessionState != "ESTABLISHED" {
				// Why an IDLE peer is idle. A peer the speaker shut down for its
				// prefix limit reads exactly like one that never came up.
				ns.ShutdownReason = m.ShutdownReason(ip)
			}
			if ns.PrefixLimit != nil && p.State != nil && p.State.AdminState == api.PeerState_PFX_CT {
				// The teardown withdraws everything the peer sent, so the
				// count is back under the limit and Over is false. The limit
				// is still why the session is down. Read from the admin state
				// and not from the session state: the speaker latches the
				// first a moment before the session leaves ESTABLISHED.
				ns.PrefixLimit.Tripped = true
			}
		}
		out = append(out, ns)
	})
	// And the neighbors kept out of the speaker, which it does not list.
	listed := make(map[string]bool, len(out))
	for _, ns := range out {
		listed[ns.Address] = true
	}
	for _, ns := range m.outStates() {
		if !listed[ns.Address] {
			out = append(out, ns)
		}
	}
	return out
}

// receivedFrom returns how many prefixes the peer sent (adj-rib-in, pre-policy),
// summed across IPv4 + IPv6 unicast.
func (m *Manager) receivedFrom(peer string) uint64 {
	var n uint64
	for _, fam := range bgpFamilies {
		if resp, err := m.s.GetTable(m.ctx, &api.GetTableRequest{
			TableType: api.TableType_ADJ_IN, Family: fam, Name: peer,
		}); err == nil && resp != nil {
			n += resp.NumDestination
		}
	}
	return n
}

// acceptedByPeer counts, for every peer at once, its paths that survived the
// import policy and are in the global RIB (post-policy), across IPv4 + IPv6
// unicast. GoBGP's adj-in NumAccepted is pre-policy, so we count Loc-RIB paths
// tagged with each peer instead — that is the honest "accepted" figure, and
// received-accepted is what the import filter dropped.
//
// It is one walk of the RIB per family whatever the number of peers. It used
// to be one walk per peer, which with a transit table and eight neighbors was
// seconds per call: the once-a-second sampler then held the engine lock nearly
// continuously. The walk reads the speaker's own table: an API message per
// path, only to count them, was gigabytes of garbage per call with full feeds.
func (m *Manager) acceptedByPeer() map[string]uint64 {
	byAddr := map[netip.Addr]uint64{}
	count := func(_ bgp.AddrPrefixInterface, paths []server.PathView) { countByPeer(byAddr, paths) }
	for _, fam := range bestFamilies {
		_ = m.s.WalkGlobalRib(m.ctx, fam, count)
	}
	n := make(map[string]uint64, len(byAddr))
	for a, c := range byAddr {
		n[a.String()] = c
	}
	return n
}

// countByPeer counts one destination's paths into byAddr, once per peer.
func countByPeer(byAddr map[netip.Addr]uint64, paths []server.PathView) {
	var seen [8]netip.Addr // a prefix counts once per peer; few paths per prefix
	k := 0
paths:
	for i := range paths {
		from, ok := netip.AddrFromSlice(paths[i].Neighbor)
		if !ok {
			continue // a path this router originated: no peer to count it for
		}
		// One peer, one key: an IPv4 address held in 16 bytes is the
		// same peer as in 4, as the API's string made them.
		from = from.Unmap()
		for _, s := range seen[:k] {
			if s == from {
				continue paths
			}
		}
		byAddr[from]++
		if k < len(seen) {
			seen[k] = from
			k++
		}
	}
}

// Session is a peer's address and session state, without the route counts:
// what an edge detector needs, at the cost of one ListPeer.
type Session struct {
	Address string
	State   string // as NeighborState.SessionState
	// PrefixLimitTripped: the speaker shut the session down for its prefix
	// limit and holds it there until `clear bgp neighbor` or a commit that
	// raises the limit. Read from the admin state, as Neighbors does.
	PrefixLimitTripped bool
	// Down is when the session last left ESTABLISHED (zero if never known).
	// For a neighbor held out of the speaker it is when the hold began,
	// which is when its session ended. For one that is out only for its
	// prefix limit, or whose add is owed, it is the zero time: when its
	// session ended is not kept.
	Down time.Time
	// Held is why the neighbor is held out of the speaker ("" if it is not).
	Held string
}

// Sessions returns every peer's session state. Unlike Neighbors it does not
// walk the RIB, so it is cheap at any table size.
func (m *Manager) Sessions() []Session {
	var out []Session
	_ = m.s.ListPeer(m.ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
		var s Session
		if p.Conf != nil {
			s.Address = p.Conf.NeighborAddress
		}
		if p.State != nil {
			s.State = p.State.SessionState.String()
			s.PrefixLimitTripped = p.State.AdminState == api.PeerState_PFX_CT
		}
		if p.Timers != nil && p.Timers.State != nil && p.Timers.State.Downtime != nil {
			if d := p.Timers.State.Downtime.AsTime(); d.Unix() > 0 {
				s.Down = d
			}
		}
		out = append(out, s)
	})
	listed := make(map[string]bool, len(out))
	for _, s := range out {
		listed[s.Address] = true
	}
	for _, ns := range m.outStates() {
		if !listed[ns.Address] {
			out = append(out, Session{Address: ns.Address, State: ns.SessionState, Held: ns.Held,
				PrefixLimitTripped: ns.ShutdownReason != "", Down: ns.HeldSince})
		}
	}
	return out
}

// NeighborState is one peer's operational state.
type NeighborState struct {
	Address        string
	PeerAS         uint32
	Table          string   // configured routing table ("" = main)
	Import, Export []string // the filter names attached to this neighbor
	// PrefixLimit is the configured ceiling on prefixes from this peer, nil when
	// there is none.
	PrefixLimit *PrefixLimitState
	// ShutdownReason is why the session is administratively down ("" if it is
	// not). A peer that tripped its prefix limit reads IDLE like any other, and
	// this is the difference between that and one that simply never came up.
	ShutdownReason string
	// Held is why the neighbor is held out of the speaker (its link is one
	// routing does not use: "link down on eth1"; or its source address cannot
	// be used: "source address 10.0.0.1 is not available", "the BGP speaker of
	// table blue has 10.0.0.1, ..."), and HeldSince
	// since when; "" when it is not. It reads IDLE, and is no administrative
	// shutdown.
	Held      string
	HeldSince time.Time
	// NotStarted is why a configured neighbor that is neither held nor shut
	// down is not in the speaker: the add the speaker refused, which is
	// tried again. "" for every other neighbor. NotStartedRetried says the
	// add is tried again by itself; false for one that waits for the commit
	// that installs its filters. HeldIfs is the interfaces a held neighbor
	// waits for, by name; the engine, which decides the hold, fills it in.
	NotStarted        string
	NotStartedRetried bool
	HeldIfs           []string
	// Source is the address the session is sourced from, or will be, and
	// PlannedSource the one a restart of the router would choose when that is
	// another. NextSource is the one it is tried from when this one's turn is
	// over, while the session is down and there are two to try. LastSource is
	// the one its last established session was from. Not valid when there is
	// none to say. The engine fills them in.
	Source, PlannedSource, NextSource, LastSource netip.Addr

	SessionState   string
	Received       uint64 // prefixes in adj-rib-in
	Accepted       uint64 // prefixes accepted
	UptimeSecs     int64  // session uptime in seconds (0 unless ESTABLISHED)
	MsgRcvd        uint64 // total BGP messages received
	MsgSent        uint64 // total BGP messages sent
	HoldTime       uint64 // configured hold time (seconds)
	Keepalive      uint64 // configured keepalive interval (seconds)
	NegotiatedHold uint64 // negotiated hold time (seconds, 0 unless ESTABLISHED)
}

// checkPrefixLimits reports peers that have crossed a WARN-ONLY prefix limit.
//
// Warn-only peers only. gobgp polices an enforcing limit itself -- it counts the
// same adj-rib-in, warns at the same threshold, and tears the session down --
// so running this for them would duplicate that work and, worse, contradict it:
// once gobgp drops the session the adj-rib-in is emptied, and a count of zero
// read afterwards looks exactly like a peer that recovered.
//
// It rides the best-path push rather than a timer of its own, and runs AFTER the
// RIB has been handed the routes: it is advisory logging, and the count is not
// free (gobgp's adj-in count is a walk of every destination, taken on the same
// goroutine that processes UPDATEs), so it must not sit in front of forwarding.
//
// Each crossing is reported once, and the re-arm is hysteretic. Without that a
// peer sitting exactly on a boundary -- announcing and withdrawing one prefix --
// produces a warning and an all-clear per push, at push rate, forever.
func (m *Manager) checkPrefixLimits() {
	m.mu.RLock()
	var warn map[netip.Addr]prefixLimit
	for ip, l := range m.prefixLimits {
		if !l.warnOnly || l.max == 0 {
			continue
		}
		if warn == nil {
			warn = make(map[netip.Addr]prefixLimit, len(m.prefixLimits))
		}
		warn[ip] = l
	}
	m.mu.RUnlock()
	if warn == nil {
		return
	}
	up := m.establishedPeers()

	for ip, l := range warn {
		if !up[ip] {
			// A peer whose session is down has an empty adj-rib-in, which is not
			// the same fact as a peer that stopped sending too much. Say nothing.
			continue
		}
		got := m.receivedFrom(ip.String())

		m.mu.Lock()
		was := m.prefixLimitWarned[ip]
		now := limitLevelFor(got, l, was)
		changed := now != was
		if changed {
			m.prefixLimitWarned[ip] = now
		}
		m.mu.Unlock()
		if !changed {
			continue
		}
		switch now {
		case limitOver:
			m.log.Error("bgp: neighbor is OVER its prefix limit and warn-only is set, "+
				"so the session is being left up",
				"peer", ip, "prefixes", got, "limit", l.max)
		case limitNear:
			m.log.Warn("bgp: neighbor is approaching its prefix limit",
				"peer", ip, "prefixes", got, "limit", l.max, "threshold-pct", l.threshold)
		case limitNormal:
			m.log.Info("bgp: neighbor is back under its prefix limit",
				"peer", ip, "prefixes", got, "limit", l.max)
		}
	}
}

// limitLevelFor is where a prefix count sits against a limit, given where it sat
// before. Pure, so the transition can be tested without two live speakers.
//
// The thresholds are asymmetric on purpose: a level is entered the moment the
// count passes its boundary, and left only once the count has fallen a tenth
// below it. A peer parked on a boundary would otherwise toggle on every push.
func limitLevelFor(got uint64, l prefixLimit, was limitLevel) limitLevel {
	max := uint64(l.max)
	near := max // no threshold configured: only the limit itself is a boundary
	if l.threshold > 0 {
		near = max * uint64(l.threshold) / 100
	}
	hyst := func(v uint64) uint64 { return v - v/10 } // 10% below, to re-arm

	switch was {
	case limitOver:
		if got > hyst(max) {
			return limitOver
		}
	case limitNear:
		if got > max {
			return limitOver
		}
		if l.threshold > 0 && got > hyst(near) {
			return limitNear
		}
	}
	switch {
	case got > max:
		return limitOver
	case l.threshold > 0 && got > near:
		return limitNear
	}
	return limitNormal
}

// establishedPeers is the set of peers whose session is up, in one call.
func (m *Manager) establishedPeers() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	_ = m.s.ListPeer(m.ctx, &api.ListPeerRequest{}, func(p *api.Peer) {
		if p.Conf == nil || p.State == nil || p.State.SessionState != api.PeerState_ESTABLISHED {
			return
		}
		if ip, err := netip.ParseAddr(p.Conf.NeighborAddress); err == nil {
			out[ip] = true
		}
	})
	return out
}

// prefixLimitFor reports a peer's configured limit and whether it is over.
func (m *Manager) prefixLimitFor(ip netip.Addr, received uint64) *PrefixLimitState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	l, ok := m.prefixLimits[ip]
	if !ok {
		return nil
	}
	return &PrefixLimitState{Max: l.max, Threshold: l.threshold, WarnOnly: l.warnOnly,
		Over: received > uint64(l.max)}
}

// PrefixLimitState is what `show bgp neighbor <ip>` reports about the limit.
type PrefixLimitState struct {
	Max       uint32 `json:"max"`
	Threshold uint8  `json:"threshold,omitempty"`
	WarnOnly  bool   `json:"warnOnly,omitempty"`
	Over      bool   `json:"over,omitempty"`
	// Tripped: the speaker shut the session down for this limit and holds it
	// down until it is cleared. Over is false by then (a torn-down peer has
	// sent nothing), which is why the two are separate.
	Tripped bool `json:"tripped,omitempty"`
}

// What a clear says it asked for. None waits for the session: a neighbor
// that is offline, or still sends too much, is cleared all the same.
const (
	noteReset      = "session reset requested; it reconnects about 30 seconds after the reset, or at once with a second clear"
	noteStarted    = "connection attempt started"
	noteRestarted  = "connection attempt restarted"
	noteLimitLift  = "prefix-limit shutdown lifted, the limit still applies; reconnect enabled"
	noteAdminStart = "administrative shutdown lifted; reconnect enabled"
)

// ClearPeer ends the session or the connection attempt a neighbor has now, and
// lets it start afresh. note says what was asked for.
//
//   - An established session is reset: the neighbor gets an Administrative
//     Reset, its routes are withdrawn, and gobgp reconnects after the 30 s it
//     waits after a reset. All of that waits for what is already queued to the
//     neighbor: one that does not read, or is still being sent a full table,
//     is reset late, by up to about its hold time when it reads nothing.
//   - A session that is not established has nothing gobgp's reset reaches: in
//     OPENSENT it waits for the neighbor's OPEN for minutes, and between two
//     connection attempts too. The neighbor is deleted and added again, and
//     connects within seconds. It has no routes to withdraw. One that could
//     not be added again (refusal) is left as it is, with an error.
//   - A neighbor that is shut down is enabled. gobgp LATCHES the shutdown of a
//     neighbor that exceeded its prefix limit (adminStatePfxCt) and refuses
//     every connection from it, however little it sends by then, so a clear is
//     the way back. The limit still applies to the new session.
//   - A neighbor the speaker does not have is added.
//   - A held neighbor (hold.go) is never started. A shutdown for its prefix
//     limit is lifted, so its release finds no limit in its way.
//
// The speaker's state machine is not stopped meanwhile: a session that ends or
// comes up just as it is cleared may be handled as what it was.
//
// Soft=true re-runs policy on what was already exchanged instead, on the
// session as it is. A neighbor without a session has nothing to re-run it on,
// and that is an error.
func (m *Manager) ClearPeer(peer netip.Addr, soft bool) (note string, err error) {
	if m.neighbors[peer] == nil {
		return "", fmt.Errorf("no bgp neighbor %s", peer)
	}
	if m.neighbors[peer].Shutdown {
		// Enabling it here would run a session the configuration forbids.
		return "", fmt.Errorf("neighbor %s is shut down in the configuration; "+
			"`delete routing bgp neighbor %s shutdown` and commit starts it", peer, peer)
	}
	st, err := m.speakerState(peer)
	if err != nil {
		return "", err
	}
	if soft {
		if st == nil || st.SessionState != api.PeerState_ESTABLISHED {
			return "", fmt.Errorf("neighbor %s has no session to re-run policy on", peer)
		}
		return "", m.s.ResetPeer(m.ctx, &api.ResetPeerRequest{
			Address: peer.String(), Soft: true, Direction: api.ResetPeerRequest_BOTH})
	}
	if _, held := m.heldFor(peer); held {
		// It may still be in the speaker (its delete failed). level deletes
		// it, and saves its limit's shutdown, which is lifted after.
		err := m.level()[peer]
		m.liftLimit(peer)
		return m.HeldNote(peer), err
	}
	lifted := m.liftLimit(peer)
	// The admin state first: a session its limit is shutting down may still
	// read as established.
	switch {
	case st == nil:
		if note = noteStarted; lifted {
			note = noteLimitLift
		}
		// Its own add only: what another neighbor is owed is not this
		// clear's to report, and stays owed.
		return note, m.level()[peer]
	case st.AdminState != api.PeerState_UP:
		if note = noteAdminStart; st.AdminState == api.PeerState_PFX_CT {
			note = noteLimitLift
		}
		return note, m.s.EnablePeer(m.ctx, &api.EnablePeerRequest{Address: peer.String()})
	case st.SessionState == api.PeerState_ESTABLISHED:
		return noteReset, m.s.ResetPeer(m.ctx, &api.ResetPeerRequest{
			Address: peer.String(), Communication: "cleared by the operator"})
	}
	if err := m.refusal(peer); err != nil {
		return "", fmt.Errorf("neighbor %s was not cleared: it could not be added again until a commit installs its filters: %w", peer, err)
	}
	clock := m.clock(peer)
	if err := m.deletePeer(peer); err != nil {
		return "", err
	}
	m.keepClock(peer, clock)
	if err := m.level()[peer]; err != nil {
		return "", fmt.Errorf("neighbor %s was removed but could not be added again: %w", peer, err)
	}
	return noteRestarted, nil
}

// speakerState is the speaker's state of peer, or nil when it does not have it.
func (m *Manager) speakerState(peer netip.Addr) (st *api.PeerState, err error) {
	err = m.s.ListPeer(m.ctx, &api.ListPeerRequest{Address: peer.String()}, func(p *api.Peer) { st = p.State })
	return st, err
}

// liftLimit lets a neighbor its prefix limit keeps out of the speaker back in
// (limitOut), and says whether it was kept out.
func (m *Manager) liftLimit(peer netip.Addr) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	was := m.limitOut[peer]
	delete(m.limitOut, peer)
	return was
}

// ResetPeer hard-resets a peer's session: it drops at once, the routes the peer
// sent are withdrawn, and the session reconnects the normal way. reason is sent
// to the peer in the Cease notification.
//
// A neighbor kept out of the speaker (hold.go) has no session: nothing to do.
func (m *Manager) ResetPeer(peer netip.Addr, reason string) error {
	m.mu.RLock()
	_, configured := m.neighbors[peer]
	m.mu.RUnlock()
	if configured && !m.configuredPeers()[peer] {
		return nil // kept out, or its add owed: as ClearPeer reads it
	}
	return m.s.ResetPeer(m.ctx, &api.ResetPeerRequest{Address: peer.String(), Soft: false, Communication: reason})
}

// ShutdownReason is why a peer's session is administratively down, or "" when it
// is not. gobgp knows this and it is the answer to the only question an operator
// asks about an IDLE peer.
func (m *Manager) ShutdownReason(peer netip.Addr) string {
	var reason string
	_ = m.s.ListPeer(m.ctx, &api.ListPeerRequest{Address: peer.String()},
		func(p *api.Peer) {
			if p.State == nil {
				return
			}
			switch p.State.AdminState {
			case api.PeerState_PFX_CT:
				reason = shutdownPrefixLimit
			case api.PeerState_DOWN:
				reason = "administratively down"
				m.mu.RLock()
				if n := m.neighbors[peer]; n != nil && n.Shutdown {
					reason = "shut down in the configuration"
				}
				m.mu.RUnlock()
			}
		})
	return reason
}

// shutdownPrefixLimit is the ShutdownReason of a neighbor its prefix limit
// shut down.
const shutdownPrefixLimit = "shut down: it exceeded its prefix limit"
