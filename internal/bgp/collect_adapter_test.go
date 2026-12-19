package bgp

import (
	"net/netip"

	api "github.com/osrg/gobgp/v3/api"

	"github.com/osrg/gobgp/v3/pkg/apiutil"
	"github.com/osrg/gobgp/v3/pkg/packet/bgp"
)

// The collect tests write their fixtures as gobgp API destinations, which is
// how the best-path table used to be read. This adapter turns one into the
// pathIn values production reads off the speaker's table (pathFromView), so
// the tests exercise collectPaths itself; TestPathFromViewMatchesAPI pins that
// both readings give the same answers.

// collectDest runs collectPaths over an API destination, with this Manager's
// neighbor configuration as one push would snapshot it.
func (m *Manager) collectDest(d *api.Destination, multipath bool, routes []Route) []Route {
	pfx, err := netip.ParsePrefix(d.Prefix)
	if err != nil {
		return routes
	}
	paths := make([]pathIn, 0, len(d.Paths))
	for _, p := range d.Paths {
		paths = append(paths, pathFromAPI(p, multipath))
	}
	return m.collectPaths(pfx, paths, multipath, routes, m.neighborSnapshot())
}

// pathFromAPI reads a path off its API message.
func pathFromAPI(p *api.Path, multipath bool) pathIn {
	in := pathIn{}
	// gobgp renders a path without a peer (one this router originated) as ""
	// or "<nil>": neither parses.
	if from, err := netip.ParseAddr(p.NeighborIp); err == nil {
		in.from, in.hasPeer = from, true
	}
	in.nh, in.nhOK = nextHop(p)
	if multipath {
		in.cmp = attrsOf(p)
	}
	return in
}

// attrsOf reads the comparable attributes off an API path.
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

// nextHop reads the next hop off an API path: NEXT_HOP, else MP_REACH's.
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
