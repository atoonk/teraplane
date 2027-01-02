package bgp

import (
	"maps"
	"net/netip"
	"time"

	api "github.com/osrg/gobgp/v3/api"

	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
	"github.com/osrg/gobgp/v3/pkg/server"
)

// Best-path collection: reading gobgp's table and turning it into the routes the
// engine installs.
//
// The push is LEVEL-TRIGGERED -- each batch is the complete desired set and the
// consumer syncs declaratively -- which is what makes withdrawals need no
// representation of their own, and also what makes a partial read destructive
// rather than merely incomplete.

// Route is one BGP-learned best path (IPv4 or IPv6 unicast). Table is the routing table
// the route belongs in, derived from the learned-from neighbor's configured
// table ("" = main).
type Route struct {
	Prefix netip.Prefix
	// NextHop on a LEARNED route is what the peer advertised. On a route this
	// router ORIGINATES it should be the unspecified address (0.0.0.0 / ::),
	// which is what makes the speaker advertise each session's own local
	// address; see originate.
	NextHop netip.Addr
	Table   string
	IsIBGP  bool // learned from an iBGP peer (peer-as == local-as); higher admin distance
	// NextHops carries the EQUAL-BEST path set when multipath is enabled, best
	// first (NextHop is NextHops[0]). Empty for a single-path route, so every
	// consumer that only reads NextHop keeps working.
	NextHops []netip.Addr
	// EligMask is the set of forwarding-eligibility targets holding an ACCEPTED
	// path to this prefix in this table (docs/DESIGN-IBF.md, F2) — one bit per
	// target, per SetEligTargets. 0 when the feature is not configured.
	//
	// It is deliberately computed over every accepted path, not over the best
	// one and not over the multipath set: a path that loses best-path selection
	// is still a path, and overriding that selection is the entire point of
	// Intent-Based Forwarding. Reading it off the FIB instead would ask a
	// best-path question and get a best-path answer.
	EligMask uint32
}

// watch subscribes to best-path changes; each one marks the table dirty and the
// coalescer re-reads the full best-path table and pushes it (declarative sync —
// which is what makes withdrawals need no representation of their own).
//
// The event payload is deliberately unread: gobgp tells us THAT something
// changed, and the push answers by reading everything. Signalling rather than
// pushing inline is what keeps a peer converging a full table from turning a
// million UPDATEs into a million full-table walks (coalesce.go).
//
// Peer state rides the same watch. A session leaving ESTABLISHED asks for an
// urgent push: gobgp drops the peer's paths from the table before it reports
// the state change, so the push that answers reads the table without them.
func (m *Manager) watch() error {
	return m.s.WatchEvent(m.ctx, &api.WatchEventRequest{
		Table: &api.WatchEventRequest_Table{
			Filters: []*api.WatchEventRequest_Table_Filter{
				{Type: api.WatchEventRequest_Table_Filter_BEST, Init: true},
			},
		},
		Peer: &api.WatchEventRequest_Peer{},
	}, m.onWatchEvent)
}

// onWatchEvent is the watch callback. Events arrive one at a time, in order,
// on the watch's own goroutine.
//
// A best-path event marks the table dirty. A peer event updates what the
// Manager knows of that session, and a session that leaves ESTABLISHED asks
// for an urgent push. When the watch begins, gobgp reports every existing
// peer's state (INIT), so a session that was up before the watch is known to
// be up; a peer added later reports IDLE first, which is not a loss.
func (m *Manager) onWatchEvent(r *api.WatchEventResponse) {
	pe := r.GetPeer()
	if pe == nil {
		m.pushes.signal()
		return
	}
	if pe.Type != api.WatchEventResponse_PeerEvent_STATE && pe.Type != api.WatchEventResponse_PeerEvent_INIT {
		return
	}
	if pe.Peer == nil || pe.Peer.State == nil {
		return
	}
	established := pe.Peer.State.SessionState == api.PeerState_ESTABLISHED
	peer := peerKey(pe.Peer.State.NeighborAddress)
	m.peerMu.Lock()
	if tomb, gone := m.peerGone[peer]; gone {
		// A removed peer: what is still queued is from its old session. Its
		// next life starts at the IDLE gobgp reports when it is added again,
		// so only an IDLE ends the tombstone: an old session's OPENCONFIRM
		// must not. (An old IDLE still queued behind the re-add can; that
		// costs at most one extra urgent push, never a missed withdrawal.)
		if tomb == tombReadded && pe.Peer.State.SessionState == api.PeerState_IDLE && pe.Type == api.WatchEventResponse_PeerEvent_STATE {
			delete(m.peerGone, peer)
			m.peerUp[peer] = false
		}
		m.peerMu.Unlock()
		return
	}
	was := m.peerUp[peer]
	m.peerUp[peer] = established
	if ip, err := netip.ParseAddr(peer); err == nil && established != was {
		// Under peerMu: a delete takes it (forgetPeer) before the source of
		// this session is forgotten, or replaced by the next one's.
		if established {
			src, _ := netip.ParseAddr(pe.Peer.GetTransport().GetLocalAddress())
			m.noteUp(ip, src.Unmap())
		} else {
			m.noteDown(ip)
		}
	}
	m.peerMu.Unlock()
	if was && !established && pe.Type == api.WatchEventResponse_PeerEvent_STATE {
		m.pushes.urgent()
	}
}

// forgetPeer drops what the Manager knows of a removed peer's session. Its
// removal asks for its own urgent push (deletePeer): gobgp reports no state
// change for it, and a peer added again later starts from IDLE.
//
// It runs on the config goroutine while the watch may still hold the old
// session's events, so the peer is not merely deleted: a queued ESTABLISHED
// would bring it back, and the IDLE of a later re-add would then read as a
// lost session. It is tombstoned instead (peerGone).
func (m *Manager) forgetPeer(addr string) {
	k := peerKey(addr)
	m.peerMu.Lock()
	delete(m.peerUp, k)
	if m.peerGone != nil {
		m.peerGone[k] = tombGone
	}
	m.peerMu.Unlock()
}

// peerTomb is the state of a removed peer's tombstone.
type peerTomb uint8

const (
	tombGone    peerTomb = iota + 1 // removed: ignore its events
	tombReadded                     // added again: its first IDLE starts it afresh
)

// readdPeer marks a removed peer as added again, so the IDLE gobgp reports
// for the new peer ends its tombstone. A peer never removed is untouched.
func (m *Manager) readdPeer(addr string) {
	k := peerKey(addr)
	m.peerMu.Lock()
	if m.peerGone[k] == tombGone {
		m.peerGone[k] = tombReadded
	}
	m.peerMu.Unlock()
}

// peerKey is a peer's address in one spelling, so an IPv4 peer is one key
// however it is written.
func peerKey(addr string) string {
	if a, err := netip.ParseAddr(addr); err == nil {
		return a.Unmap().String()
	}
	return addr
}

// pathIn is one path of a destination as collectPaths reads it: who sent it,
// its next hop, and (with multipath on) the attributes that decide a tie.
type pathIn struct {
	from    netip.Addr
	hasPeer bool // false on a path this router originated
	nh      netip.Addr
	nhOK    bool
	cmp     pathCompare // without the ibgp bit, which collectPaths fills in
}

// collectPaths turns one destination's paths, in gobgp's decision order, into
// routes, one per routing table, and accumulates the forwarding-eligibility
// mask over ALL of them. look is the neighbor configuration of this push.
func (m *Manager) collectPaths(pfx netip.Prefix, paths []pathIn, multipath bool, routes []Route, look neighborSnap) []Route {
	// The RIB is per-table (VRF), so we select the best path PER TABLE, not
	// just gobgp's single global best. gobgp returns a destination's paths in
	// best-first preference order (Destination.sort runs the full decision
	// process), so for each table the FIRST path from a neighbor bound to it is
	// that table's best. Taking only p.Best would drop a prefix from every VRF
	// except the one that happens to own the global winner -- so the same prefix
	// advertised into two VRFs would vanish from one of them.
	// Where each table's route landed in `routes`. Presence is also what "this
	// table already has its best path" means, since the first path a table
	// accepts is by definition its best (gobgp hands them over in decision
	// order) -- so a later path for the same table ORs its eligibility into the
	// route already there rather than making a new one.
	idxByTable := map[string]int{}
	// The comparable attributes of each table's best path, so a tying sibling
	// can be appended to it under multipath.
	bestAttr := map[string]pathCompare{}
	for _, p := range paths {
		// LEARNED paths only. A path this router originated itself has no
		// peer. Those are OUR routes coming back around: every redistributed
		// prefix is one, and it carries the UNSPECIFIED next-hop that makes
		// gobgp apply per-session next-hop-self (engine.redistributeRoutes).
		// Importing them back into the learned-route RIB source is wrong twice
		// over: the prefix is already in the RIB from its real source, and
		// 0.0.0.0 is not a gateway — so the RIB rejects it, and because a
		// table's batch is applied all-or-nothing, ONE self-originated path
		// stopped every genuinely learned route in the same push from
		// installing. A router with `redistribute connected` learned nothing
		// at all.
		from := p.from
		if !p.hasPeer {
			continue
		}
		nh, ok := p.nh, p.nhOK
		if !ok || !nh.IsValid() || nh.IsUnspecified() || nh.Is4() != pfx.Addr().Is4() {
			// A next-hop that is missing, unspecified, or of the other family
			// cannot be forwarded through, and the RIB refuses it (ephEntry).
			// Dropping the path HERE is what keeps one unusable announcement
			// from taking the whole table's push down with it — a peer, not
			// just our own config, can send one. Logged rather than silent:
			// the peer thinks it advertised us this prefix.
			m.log.Debug("bgp: ignoring a path with an unusable next-hop",
				"prefix", pfx, "peer", from, "next-hop", nh)
			continue
		}
		// The peer's configured table is where the route belongs, and whether
		// it is iBGP sets the admin distance.
		table := look.tableForNeighbor(from)
		ibgp := look.isIBGP(from)
		// Forwarding eligibility, accumulated over EVERY accepted path for
		// this prefix in this table — including the ones that lose best-path
		// selection below, because a path that loses is still a path.
		elig := m.eligBitsFor(nh, from)
		if best, taken := idxByTable[table]; taken {
			// A second path for a table we already took. It still counts for
			// ELIGIBILITY — the member it belongs to is a valid path to this
			// prefix whether or not it wins. For forwarding, with multipath
			// off it loses; with multipath on it joins the best path if it
			// ties on the attributes the decision process compares.
			routes[best].EligMask |= elig
			if !multipath {
				continue
			}
			cmp := p.cmp
			cmp.ibgp = ibgp
			if pathTies(bestAttr[table], cmp) {
				r := &routes[best]
				dup := false
				for _, have := range r.NextHops {
					if have == nh {
						dup = true // gobgp can list one next-hop twice across VRF views
						break
					}
				}
				if !dup && (look.maxPaths == 0 || len(r.NextHops) < look.maxPaths) {
					r.NextHops = append(r.NextHops, nh)
				}
			}
			continue // NOT return: the paths behind this one may belong to
			// other VRFs, and abandoning the destination here would drop
			// their best path entirely, which is the exact failure the
			// per-table selection above exists to prevent.
		}
		idxByTable[table] = len(routes)
		if multipath {
			best := p.cmp
			best.ibgp = ibgp
			bestAttr[table] = best
		}
		route := Route{Prefix: pfx, NextHop: nh, Table: table, IsIBGP: ibgp, EligMask: elig}
		if multipath {
			route.NextHops = []netip.Addr{nh}
		}
		routes = append(routes, route)
	}
	return routes
}

// bestFamilies are the families the speaker's table is read for.
var bestFamilies = []bgp.RouteFamily{bgp.RF_IPv4_UC, bgp.RF_IPv6_UC}

// pushBest re-reads the whole best-path table and hands it to onBest as the
// COMPLETE set: the consumer syncs declaratively, so whatever is missing from a
// push is withdrawn from the RIB. That makes a partial read destructive rather
// than merely incomplete, and both ways of getting one are refused here.
//
// It returns the time spent reading and collecting the table, the work the
// coalescer rests in proportion to; not the time onBest waits for the engine.
func (m *Manager) pushBest() time.Duration {
	start := time.Now()
	var routes []Route
	multipath := m.multipath
	// The per-neighbor answers come from one snapshot, so a neighbor change
	// during the walk cannot split a push between two configurations.
	look := m.neighborSnapshot()
	var paths []pathIn
	collect := func(nlri bgp.AddrPrefixInterface, views []server.PathView) {
		pfx, ok := nlriPrefix(nlri)
		if !ok {
			return
		}
		paths = paths[:0]
		for i := range views {
			paths = append(paths, pathFromView(&views[i], multipath))
		}
		routes = m.collectPaths(pfx, paths, multipath, routes, look)
	}
	for _, fam := range bestFamilies {
		if err := m.s.WalkGlobalRib(m.ctx, fam, collect); err != nil {
			// Publishing what we did read would withdraw every route we did
			// not -- an entire address family, on one failed read. The table
			// stays as it was until the next change re-pushes it, which is the
			// only safe answer to "I could not see the table". A speaker
			// that is stopping ends its walk this way too: nothing to report.
			if m.ctx.Err() == nil {
				m.log.Warn("bgp: could not read the best-path table; not pushing a partial one",
					"family", fam.String(), "err", err)
			}
			return time.Since(start)
		}
	}
	work := time.Since(start)
	if m.ctx.Err() != nil {
		// A speaker that is going away must not withdraw its own routes on
		// the way out, even if its last walk happened to complete.
		return work
	}
	m.onBest(routes)
	// AFTER the RIB has the routes: this is advisory logging, so it must not
	// delay forwarding.
	m.checkPrefixLimits()
	return work
}

// pathCompare is the slice of a path's attributes that decides whether two
// paths from DIFFERENT neighbours are equally good.
//
// gobgp's own Best flag cannot answer this for us: it marks a second path Best only
// when Path.Equal says so, and Path.Equal requires the same source peer, so two
// upstreams announcing the same prefix are never both flagged. The paths in a
// destination ARE already sorted by gobgp's full decision process, so the first
// one is the best; this only has to decide which of the ones behind it TIE with
// it. The comparison is AS-path LENGTH rather than content, which is what every
// implementation calls multipath-relax and what a multi-homed operator means.
type pathCompare struct {
	localPref uint32
	asPathLen int
	origin    uint8
	// med is 0 for a path without the attribute, as in best-path selection
	// (RFC 4271, 9.1.2.2). Some speakers send MED 0 by default and others
	// send none, and the two mean the same.
	med uint32
	// ibgp separates the two peer types. Combining an eBGP path with an iBGP
	// one installs a route at eBGP distance whose next-hop is a remote
	// loopback needing recursive resolution, which is why every implementation
	// forbids it.
	ibgp bool
}

func pathTies(a, b pathCompare) bool {
	return a.ibgp == b.ibgp && a.localPref == b.localPref && a.asPathLen == b.asPathLen &&
		a.origin == b.origin && a.med == b.med
}

// neighborSnap is the per-neighbor state a push reads, copied once per push.
type neighborSnap struct {
	table map[netip.Addr]string
	ibgp  map[netip.Addr]bool
	// maxPaths is the most next hops a route gets; 0 = no limit.
	maxPaths int
}

func (n neighborSnap) tableForNeighbor(ip netip.Addr) string { return n.table[ip] }
func (n neighborSnap) isIBGP(ip netip.Addr) bool             { return n.ibgp[ip] }

func (m *Manager) neighborSnapshot() neighborSnap {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return neighborSnap{table: maps.Clone(m.neighborTable), ibgp: maps.Clone(m.neighborIBGP), maxPaths: m.maxPaths}
}

// nlriPrefix is the prefix of a unicast NLRI, equal to parsing its String().
func nlriPrefix(nlri bgp.AddrPrefixInterface) (netip.Prefix, bool) {
	switch v := nlri.(type) {
	case *bgp.IPAddrPrefix:
		if ip4 := v.Prefix.To4(); ip4 != nil && v.Length <= 32 {
			return netip.PrefixFrom(netip.AddrFrom4([4]byte(ip4)), int(v.Length)), true
		}
	case *bgp.IPv6AddrPrefix:
		if len(v.Prefix) == 16 && v.Prefix.To4() == nil && v.Length <= 128 {
			return netip.PrefixFrom(netip.AddrFrom16([16]byte(v.Prefix)), int(v.Length)), true
		}
	}
	pfx, err := netip.ParsePrefix(nlri.String())
	return pfx, err == nil
}

// pathFromView reads a path off the speaker's own table. An IPv4 peer or
// next hop held in 16 bytes is unmapped, so it compares equal to the same
// address held in 4.
func pathFromView(v *server.PathView, multipath bool) pathIn {
	in := pathIn{}
	if from, ok := netip.AddrFromSlice(v.Neighbor); ok {
		in.from, in.hasPeer = from.Unmap(), true
	}
	if nh, ok := netip.AddrFromSlice(v.NextHop); ok {
		in.nh, in.nhOK = nh.Unmap(), true
	}
	if multipath {
		in.cmp = pathCompare{localPref: v.LocalPref, origin: v.Origin, med: v.MED}
		if v.ASPath != nil {
			in.cmp.asPathLen = asPathLen(v.ASPath)
		}
	}
	return in
}

// asPathLen counts the hops of an AS path as the tie rule does.
func asPathLen(v *bgp.PathAttributeAsPath) int {
	n := 0
	for _, seg := range v.Value {
		switch seg.GetType() {
		case bgp.BGP_ASPATH_ATTR_TYPE_SET:
			n++ // an AS_SET counts as one hop, per RFC 4271
		default:
			n += len(seg.GetAS())
		}
	}
	return n
}
