package bgp

import (
	"errors"
	"fmt"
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
//
// It goes through the whole set whatever fails, and returns one error that
// counts the failures and carries the first: a nil error is the speaker
// holding exactly routes. A caller that got one has to call again; a
// withdrawal that failed stays tracked for that. Each failure is logged at
// debug only: a speaker that refuses refuses every route on every attempt,
// and the caller logs the refusal once per retry.
func (m *Manager) SetOriginated(routes []Route) error {
	var errs []error
	changes := 0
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
				m.log.Debug("bgp: could not withdraw the old path for a changed next-hop",
					"prefix", pfx, "err", err)
				changes++
				errs = append(errs, fmt.Errorf("withdraw %s: %w", pfx, err))
				continue
			}
			delete(m.originated, pfx)
		}
		changes++
		if uuid, err := m.originate(pfx, nh); err != nil {
			m.log.Debug("bgp: originate route", "prefix", pfx, "err", err)
			errs = append(errs, fmt.Errorf("originate %s: %w", pfx, err))
		} else {
			m.originated[pfx] = originatedPath{uuid: uuid, nextHop: nh}
		}
	}
	for pfx, o := range m.originated {
		if _, keep := want[pfx]; keep {
			continue
		}
		changes++
		if err := m.withdraw(pfx, o); err != nil {
			// STILL TRACKED. Forgetting a prefix whose withdrawal failed leaves
			// it advertised to every peer with nothing left that will ever
			// withdraw it -- a ghost route to a subnet this router no longer
			// has. Keeping it means the next SetOriginated (every commit)
			// retries, and if it re-enters the wanted set meanwhile the state
			// is already correct: the path is still in the speaker.
			m.log.Debug("bgp: could not withdraw a redistributed route; will retry",
				"prefix", pfx, "err", err)
			errs = append(errs, fmt.Errorf("withdraw %s: %w", pfx, err))
			continue
		}
		delete(m.originated, pfx)
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d changes refused, the first: %w", len(errs), changes, errs[0])
}

// Originated is the routes this speaker holds as originated by SetOriginated
// now, in no particular order: what it added and has not withdrawn, a
// withdrawal that failed included. After a SetOriginated that failed in part
// this, not the set it was handed, is what the peers may be told. ok is false
// for a Manager that never started (tests, nil too), which holds nothing to
// report.
func (m *Manager) Originated() (routes []Route, ok bool) {
	if m == nil || m.s == nil {
		return nil, false
	}
	routes = make([]Route, 0, len(m.originated))
	for pfx, o := range m.originated {
		routes = append(routes, Route{Prefix: pfx, NextHop: o.nextHop})
	}
	return routes, true
}

// withdraw removes one locally-originated path: by the path itself, rebuilt
// as it was originated (localPath), and by its uuid only if that fails. A
// deletion by path withdraws this speaker's own path for the prefix and no
// learned one, at a cost that does not depend on the table. The fork's
// deletion by uuid walks the whole global table for each path, which with a
// full feed held the engine for most of a second per hundred withdrawals.
func (m *Manager) withdraw(prefix netip.Prefix, o originatedPath) error {
	path, perr := localPath(prefix, o.nextHop)
	if perr == nil {
		if perr = m.s.DeletePath(m.ctx, &api.DeletePathRequest{Path: path}); perr == nil {
			return nil
		}
	}
	if err := m.s.DeletePath(m.ctx, &api.DeletePathRequest{
		Uuid: o.uuid, Family: familyOf(prefix.Addr())}); err != nil {
		return errors.Join(perr, err)
	}
	return nil
}
