package bgp

import (
	"errors"
	"maps"
	"net/netip"

	api "github.com/osrg/gobgp/v3/api"

	"github.com/osrg/gobgp/v3/pkg/apiutil"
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

// Route is one BGP-learned best path (IPv4 unicast). Table is the routing table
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
	}, m.onWatchEvent(m.pushes))
}

// onWatchEvent is the watch callback. Events arrive one at a time, in order,
// so the session states it keeps need no lock.
func (m *Manager) onWatchEvent(c *coalescer) func(*api.WatchEventResponse) {
	up := map[string]bool{} // peer -> last reported state was ESTABLISHED
	return func(r *api.WatchEventResponse) {
		pe := r.GetPeer()
		if pe == nil {
			c.signal()
			return
		}
		if pe.Type != api.WatchEventResponse_PeerEvent_STATE || pe.Peer == nil || pe.Peer.State == nil {
			return
		}
		peer := pe.Peer.State.NeighborAddress
		if peer == "" && pe.Peer.Conf != nil {
			peer = pe.Peer.Conf.NeighborAddress
		}
		established := pe.Peer.State.SessionState == api.PeerState_ESTABLISHED
		was, known := up[peer]
		up[peer] = established
		// A peer first seen in a state other than ESTABLISHED may have been
		// up before the watch began: once per peer, it counts as a loss.
		if !established && (was || !known) {
			c.urgent()
		}
	}
}

// collectDest turns one destination's paths into routes, one per routing table,
// and accumulates the forwarding-eligibility mask over ALL of them.
//
// Extracted from pushBest so it can be tested against fixtures: the per-table
// selection and the multipath tie handling are the subtlest code in this package
// and had no unit coverage at all, only a lab.
func (m *Manager) collectDest(d *api.Destination, multipath bool, routes []Route) []Route {
	pfx, err := netip.ParsePrefix(d.Prefix)
	if err != nil {
		return routes
	}
	paths := make([]pathIn, 0, len(d.Paths))
	for _, p := range d.Paths {
		paths = append(paths, pathFromAPI(p, multipath))
	}
	return m.collectPaths(pfx, paths, multipath, routes, m)
}

// pathFromAPI reads a path off its API message.
func pathFromAPI(p *api.Path, multipath bool) pathIn {
	in := pathIn{}
	in.from, in.fromErr = netip.ParseAddr(p.NeighborIp)
	in.nh, in.nhOK = nextHop(p)
	if multipath {
		in.cmp = attrsOf(p)
	}
	return in
}

// pathIn is one path of a destination as collectPaths reads it: who sent it,
// its next hop, and (with multipath on) the attributes that decide a tie.
type pathIn struct {
	from    netip.Addr
	fromErr error // set on a path this router originated: it has no peer
	nh      netip.Addr
	nhOK    bool
	cmp     pathCompare // without the ibgp bit, which collectPaths fills in
}

// neighborLookup answers the two per-neighbor questions collectPaths asks. The
// Manager answers them under its lock; a push answers them from a snapshot
// taken once, so the whole push sees one neighbor configuration.
type neighborLookup interface {
	tableForNeighbor(netip.Addr) string
	isIBGP(netip.Addr) bool
}

// collectPaths is collectDest after the paths are read off their encoding.
func (m *Manager) collectPaths(pfx netip.Prefix, paths []pathIn, multipath bool, routes []Route, look neighborLookup) []Route {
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
		// LEARNED paths only. NeighborIp is the peer that sent the path; on a
		// path this router originated itself there is no peer, and gobgp
		// renders the absent address as "" or "<nil>" — neither of which
		// parses. Those are OUR routes coming back around: every redistributed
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
		if p.fromErr != nil {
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
				if !dup {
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

// pushBest re-reads the whole best-path table and hands it to onBest as the
// COMPLETE set: the consumer syncs declaratively, so whatever is missing from a
// push is withdrawn from the RIB. That makes a partial read destructive rather
// than merely incomplete, and both ways of getting one are refused here.
func (m *Manager) pushBest() {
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
	for _, fam := range []bgp.RouteFamily{bgp.RF_IPv4_UC, bgp.RF_IPv6_UC} {
		if err := m.s.WalkGlobalRib(m.ctx, fam, collect); err != nil {
			// Publishing what we did read would withdraw every route we did
			// not -- an entire address family, on one failed read. The table
			// stays as it was until the next change re-pushes it, which is the
			// only safe answer to "I could not see the table".
			m.log.Warn("bgp: could not read the best-path table; not pushing a partial one",
				"family", fam.String(), "err", err)
			return
		}
	}
	if m.ctx.Err() != nil {
		// The other way to get a partial read, and the quiet one: gobgp stops
		// calling the callback as soon as the context is done and returns NIL,
		// so a cancelled read is indistinguishable from a table that shrank.
		// This speaker is going away; it must not withdraw its own routes on
		// the way out.
		return
	}
	m.onBest(routes)
	// AFTER the RIB has the routes: this is advisory logging and the count it
	// reads is a walk of the peer's adj-rib-in, so it must not delay forwarding.
	m.checkPrefixLimits()
}

// pathCompare is the slice of a path's attributes that decides whether two
// paths from DIFFERENT neighbours are equally good.
//
// gobgp's ListPath cannot answer this for us: it marks a second path Best only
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
	med       uint32
	hasMED    bool
	// ibgp separates the two peer types. Combining an eBGP path with an iBGP
	// one installs a route at eBGP distance whose next-hop is a remote
	// loopback needing recursive resolution, which is why every implementation
	// forbids it.
	ibgp bool
}

func pathTies(a, b pathCompare) bool {
	return a.ibgp == b.ibgp && a.localPref == b.localPref && a.asPathLen == b.asPathLen &&
		a.origin == b.origin && a.hasMED == b.hasMED && (!a.hasMED || a.med == b.med)
}

// neighborSnap is the per-neighbor state a push reads, copied once per push.
type neighborSnap struct {
	table map[netip.Addr]string
	ibgp  map[netip.Addr]bool
}

func (n neighborSnap) tableForNeighbor(ip netip.Addr) string { return n.table[ip] }
func (n neighborSnap) isIBGP(ip netip.Addr) bool             { return n.ibgp[ip] }

func (m *Manager) neighborSnapshot() neighborSnap {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return neighborSnap{table: maps.Clone(m.neighborTable), ibgp: maps.Clone(m.neighborIBGP)}
}

// nlriPrefix is the prefix of a unicast NLRI, equal to parsing its String().
func nlriPrefix(nlri bgp.AddrPrefixInterface) (netip.Prefix, bool) {
	switch v := nlri.(type) {
	case *bgp.IPAddrPrefix:
		if ip4 := v.Prefix.To4(); ip4 != nil && v.Length <= 32 {
			return netip.PrefixFrom(netip.AddrFrom4([4]byte(ip4)), int(v.Length)), true
		}
	case *bgp.IPv6AddrPrefix:
		if len(v.Prefix) == 16 && v.Prefix.To4() == nil {
			return netip.PrefixFrom(netip.AddrFrom16([16]byte(v.Prefix)), int(v.Length)), true
		}
	}
	pfx, err := netip.ParsePrefix(nlri.String())
	return pfx, err == nil
}

// pathFromView reads a path off the speaker's own table (no API message), to
// the same answers collectDest reads off an API path.
func pathFromView(v *server.PathView, multipath bool) pathIn {
	in := pathIn{}
	// The API renders the peer address with net.IP.String and collectDest
	// parses that back: an IPv4 peer is an IPv4 address either way.
	if from, ok := netip.AddrFromSlice(v.Neighbor); ok {
		in.from = from.Unmap()
	} else {
		in.fromErr = errNoPeer
	}
	if nh, ok := netip.AddrFromSlice(v.NextHop); ok {
		in.nh, in.nhOK = nh.Unmap(), true
	}
	if multipath {
		in.cmp = pathCompare{localPref: v.LocalPref, origin: v.Origin, med: v.MED, hasMED: v.HasMED}
		if v.ASPath != nil {
			in.cmp.asPathLen = asPathLen(v.ASPath)
		}
	}
	return in
}

var errNoPeer = errors.New("path has no peer")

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

// attrsOf reads the comparable attributes off a path.
func attrsOf(p *api.Path) pathCompare {
	out := pathCompare{localPref: 100} // the default when the attribute is absent
	if p == nil {
		return out
	}
	attrs, err := apiutil.GetNativePathAttributes(p)
	if err != nil {
		return out
	}
	for _, a := range attrs {
		switch v := a.(type) {
		case *bgp.PathAttributeLocalPref:
			out.localPref = v.Value
		case *bgp.PathAttributeAsPath:
			out.asPathLen = asPathLen(v)
		case *bgp.PathAttributeOrigin:
			out.origin = v.Value
		case *bgp.PathAttributeMultiExitDisc:
			out.med, out.hasMED = v.Value, true
		}
	}
	return out
}

// nextHop extracts the IPv4 next-hop from a path's attributes.
func nextHop(p *api.Path) (netip.Addr, bool) {
	attrs, err := apiutil.GetNativePathAttributes(p)
	if err != nil {
		return netip.Addr{}, false
	}
	for _, a := range attrs {
		switch v := a.(type) {
		case *bgp.PathAttributeNextHop:
			if addr, ok := netip.AddrFromSlice(v.Value); ok {
				return addr.Unmap(), true
			}
		case *bgp.PathAttributeMpReachNLRI:
			if len(v.Nexthop) > 0 {
				if addr, ok := netip.AddrFromSlice(v.Nexthop); ok {
					return addr.Unmap(), true
				}
			}
		}
	}
	return netip.Addr{}, false
}
