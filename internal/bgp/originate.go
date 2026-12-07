package bgp

import (
	"errors"
	"net/netip"

	api "github.com/osrg/gobgp/v3/api"

	"google.golang.org/protobuf/types/known/anypb"
)

// Locally-originated routes: what this router announces of its own, which is
// `redistribute static|connected` plus anything an embedder announces directly.
//
// These paths carry the UNSPECIFIED next-hop so each session applies its own
// next-hop-self, and they are never re-imported as learned routes.

// Announce originates a route into BGP, IPv4 or IPv6 (a one-shot; also the test
// hook for the best-path pipeline).
func (m *Manager) Announce(prefix netip.Prefix, nextHop netip.Addr) error {
	_, err := m.originate(prefix, nextHop)
	return err
}

// originate adds one route into BGP, IPv4 or IPv6, and returns its path uuid
// (for later withdrawal).
//
// The next-hop the caller passes is advertised VERBATIM on every session: a
// locally originated path keeps its next-hop attribute, so the speaker only
// resolves next-hop-self when that attribute is UNSPECIFIED (0.0.0.0 / ::).
// Pinning one address here therefore sends the same next-hop to every peer,
// which is wrong the moment a router peers with the same neighbour over two
// links. Redistributed routes pass the unspecified address for that reason.
func (m *Manager) originate(prefix netip.Prefix, nextHop netip.Addr) ([]byte, error) {
	path, err := localPath(prefix, nextHop)
	if err != nil {
		return nil, err
	}
	resp, err := m.s.AddPath(m.ctx, &api.AddPathRequest{Path: path})
	if err != nil {
		return nil, err
	}
	return resp.Uuid, nil
}

// localPath builds the path this speaker injects for one originated prefix. Both
// originate and withdraw go through it: a withdrawal by NLRI has to present the
// SAME path, attributes included, or gobgp cannot key it ("nexthop not found").
func localPath(prefix netip.Prefix, nextHop netip.Addr) (*api.Path, error) {
	fam := familyOf(prefix.Addr())
	nlri, err := anypb.New(&api.IPAddressPrefix{PrefixLen: uint32(prefix.Bits()), Prefix: prefix.Addr().String()})
	if err != nil {
		return nil, err
	}
	origin, _ := anypb.New(&api.OriginAttribute{Origin: 0})
	pattrs := []*anypb.Any{origin}
	// IPv4 carries the next-hop in NEXT_HOP; IPv6 uses MP_REACH_NLRI (MP-BGP).
	if prefix.Addr().Is4() {
		nh, _ := anypb.New(&api.NextHopAttribute{NextHop: nextHop.String()})
		pattrs = append(pattrs, nh)
	} else {
		mp, _ := anypb.New(&api.MpReachNLRIAttribute{
			Family: fam, NextHops: []string{nextHop.String()}, Nlris: []*anypb.Any{nlri}})
		pattrs = append(pattrs, mp)
	}
	return &api.Path{Nlri: nlri, Pattrs: pattrs, Family: fam}, nil
}

// originatedPath is one path this speaker injected: the uuid gobgp returned (the
// normal way to withdraw it) and the next-hop it was originated with (needed to
// rebuild the path when the uuid no longer resolves, and to notice a next-hop
// that changed).
type originatedPath struct {
	uuid    []byte
	nextHop netip.Addr
}

// SetOriginated declaratively syncs the set of locally-originated (redistributed)
// routes: newly-present prefixes are added to BGP, prefixes no longer in the set
// are withdrawn. Both families. Serialized by the engine commit lock.
func (m *Manager) SetOriginated(routes []Route) {
	if m.originated == nil {
		m.originated = map[netip.Prefix]originatedPath{}
	}
	// Ordered by the caller's slice, not by map iteration: these become AddPath
	// calls on the wire, and a caller that announces a marker prefix last is
	// entitled to have it originated last.
	want := make(map[netip.Prefix]netip.Addr, len(routes))
	order := make([]netip.Prefix, 0, len(routes))
	for _, r := range routes {
		if _, dup := want[r.Prefix]; !dup {
			order = append(order, r.Prefix)
		}
		want[r.Prefix] = r.NextHop // IPv4 and IPv6
	}
	for _, pfx := range order {
		nh := want[pfx]
		if have, ok := m.originated[pfx]; ok {
			if have.nextHop == nh {
				continue
			}
			// Same prefix, different next-hop. The path already in the speaker
			// is the OLD one and adding another would just sit beside it, so
			// the old one goes first; skipping the change instead would
			// advertise a next-hop the config no longer says.
			if err := m.withdraw(pfx, have); err != nil {
				m.log.Warn("bgp: could not withdraw the old path for a changed next-hop",
					"prefix", pfx, "err", err)
				continue
			}
			delete(m.originated, pfx)
		}
		if uuid, err := m.originate(pfx, nh); err != nil {
			m.log.Warn("bgp: originate route", "prefix", pfx, "err", err)
		} else {
			m.originated[pfx] = originatedPath{uuid: uuid, nextHop: nh}
		}
	}
	for pfx, o := range m.originated {
		if _, keep := want[pfx]; keep {
			continue
		}
		if err := m.withdraw(pfx, o); err != nil {
			// STILL TRACKED. Forgetting a prefix whose withdrawal failed leaves
			// it advertised to every peer with nothing left that will ever
			// withdraw it -- a ghost route to a subnet this router no longer
			// has. Keeping it means the next SetOriginated (every commit)
			// retries, and if it re-enters the wanted set meanwhile the state
			// is already correct: the path is still in the speaker.
			m.log.Warn("bgp: could not withdraw a redistributed route; will retry",
				"prefix", pfx, "err", err)
			continue
		}
		delete(m.originated, pfx)
	}
}

// withdraw removes one locally-originated path: by its uuid, and -- because a
// uuid gobgp no longer knows is an error ("can't find a specified path") while
// the path itself is still in the table, still being advertised -- by rebuilding
// the path as the fallback. Only when both fail is the route still out there.
func (m *Manager) withdraw(prefix netip.Prefix, o originatedPath) error {
	uerr := m.s.DeletePath(m.ctx, &api.DeletePathRequest{
		Uuid: o.uuid, Family: familyOf(prefix.Addr())})
	if uerr == nil {
		return nil
	}
	path, err := localPath(prefix, o.nextHop)
	if err != nil {
		return errors.Join(uerr, err)
	}
	if err := m.s.DeletePath(m.ctx, &api.DeletePathRequest{Path: path}); err != nil {
		return errors.Join(uerr, err)
	}
	return nil
}
