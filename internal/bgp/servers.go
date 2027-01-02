package bgp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	"google.golang.org/protobuf/proto"

	"github.com/atoonk/teraplane/internal/config"
)

// The servers a speaker talks to besides its peers: RPKI caches (RTR, RFC 8210)
// and BMP stations (RFC 7854). gobgp connects to both through the kernel, so
// they are reached over the management network, not through the dataplane.

// roaPollInterval is how often the caches are looked at for new data. A
// variable for the tests, which set it before a speaker starts.
var roaPollInterval = 10 * time.Second

// syncServers brings the speaker's caches and stations in line with new. old is
// what it has (nil: none). Peers are not touched.
func (m *Manager) syncServers(old, new *config.BGPConfig) error {
	if old == nil {
		old = &config.BGPConfig{}
	}
	var errs []error
	for _, a := range old.RPKICaches {
		if !slices.Contains(new.RPKICaches, a) {
			// By host:port, which is how the speaker files them.
			if err := m.s.DeleteRpki(m.ctx, &api.DeleteRpkiRequest{Address: a.String()}); err != nil {
				errs = append(errs, fmt.Errorf("rpki-cache %s: %w", a, err))
			}
		}
	}
	for _, a := range new.RPKICaches {
		if !slices.Contains(old.RPKICaches, a) {
			if err := m.s.AddRpki(m.ctx, &api.AddRpkiRequest{Address: a.Addr().String(), Port: uint32(a.Port())}); err != nil {
				errs = append(errs, fmt.Errorf("rpki-cache %s: %w", a, err))
			}
		}
	}
	// A station that changed is deleted and added: it starts over, with a new
	// connection and the whole table.
	for _, s := range old.Stations {
		if !slices.Contains(new.Stations, s) {
			if err := m.s.DeleteBmp(m.ctx, &api.DeleteBmpRequest{Address: s.Addr.Addr().String(), Port: uint32(s.Addr.Port())}); err != nil {
				errs = append(errs, fmt.Errorf("bmp-station %s: %w", s.Addr, err))
			}
		}
	}
	for _, s := range new.Stations {
		if !slices.Contains(old.Stations, s) {
			if err := m.s.AddBmp(m.ctx, &api.AddBmpRequest{
				Address: s.Addr.Addr().String(), Port: uint32(s.Addr.Port()),
				Policy: stationPolicy(s.Policy), StatisticsTimeout: int32(s.Statistics),
				SysName: "teraplane", SysDescr: "teraplane router-id " + new.RouterID.String(),
			}); err != nil {
				errs = append(errs, fmt.Errorf("bmp-station %s: %w", s.Addr, err))
			}
		}
	}
	return errors.Join(errs...)
}

func stationPolicy(p string) api.AddBmpRequest_MonitoringPolicy {
	switch p {
	case "post-policy":
		return api.AddBmpRequest_POST
	case "local-rib":
		return api.AddBmpRequest_LOCAL
	case "all":
		return api.AddBmpRequest_ALL
	}
	return api.AddBmpRequest_PRE
}

// watchROAs has the import filters applied again when a cache's data changed:
// gobgp validates a route when it evaluates the filter, and a route that was
// accepted as valid would stay accepted after its ROA is gone.
func (m *Manager) watchROAs(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	last := ""
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
		}
		peers := m.rpkiPeers()
		if len(peers) == 0 {
			last = ""
			continue
		}
		now := m.roaFingerprint()
		if now == last {
			continue
		}
		last = now
		for _, ip := range peers {
			// An error is a session that is not up: nothing to apply it to.
			_ = m.s.ResetPeer(m.ctx, &api.ResetPeerRequest{
				Address: ip.String(), Soft: true, Direction: api.ResetPeerRequest_IN})
		}
	}
}

// rpkiPeers is the neighbors whose import filters ask for the rpki state.
func (m *Manager) rpkiPeers() []netip.Addr {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.neighborRPKI
}

// rpkiPeersOf builds that list for a configuration.
func rpkiPeersOf(cfg *config.BGPConfig) []netip.Addr {
	var out []netip.Addr
	for _, ip := range sortedNeighborIPs(cfg.Neighbors) {
		if slices.ContainsFunc(filterRules(cfg, cfg.Neighbors[ip].Import), func(r config.BGPFilterRule) bool { return r.RPKI != "" }) {
			out = append(out, ip)
		}
	}
	return out
}

// roaFingerprint changes when the validated data does: the serial and the
// number of finished transfers move with every update of a cache, and the
// records go when a lost cache's lifetime is over.
func (m *Manager) roaFingerprint() string {
	var out []string
	for _, c := range m.Caches() {
		out = append(out, fmt.Sprintf("%s %d %d %d %d", c.Address, c.Serial, c.Transfers, c.RecordsV4, c.RecordsV6))
	}
	slices.Sort(out)
	return fmt.Sprint(out)
}

// CacheState is an RPKI cache as the speaker sees it.
type CacheState struct {
	Address              string // <ip>:<port>
	Up                   bool
	Serial               uint32
	Transfers            int64 // finished transfers on this connection
	RecordsV4, RecordsV6 uint32
}

// Caches lists the speaker's RPKI caches.
func (m *Manager) Caches() []CacheState {
	var out []CacheState
	_ = m.s.ListRpki(m.ctx, &api.ListRpkiRequest{}, func(r *api.Rpki) {
		c := CacheState{Address: hostPort(r.GetConf().GetAddress(), r.GetConf().GetRemotePort())}
		if s := r.State; s != nil {
			c.Up, c.Serial, c.Transfers = s.Up, s.Serial, s.EndOfData
			c.RecordsV4, c.RecordsV6 = s.RecordIpv4, s.RecordIpv6
		}
		out = append(out, c)
	})
	slices.SortFunc(out, func(a, b CacheState) int { return compare(a.Address, b.Address) })
	return out
}

// StationState is a BMP station as the speaker sees it.
type StationState struct {
	Address string // <ip>:<port>
	Up      bool
}

// Stations lists the speaker's BMP stations.
func (m *Manager) Stations() []StationState {
	var out []StationState
	_ = m.s.ListBmp(context.Background(), &api.ListBmpRequest{}, func(s *api.ListBmpResponse_BmpStation) {
		up, down := s.GetState().GetUptime().GetSeconds(), s.GetState().GetDowntime().GetSeconds()
		out = append(out, StationState{Address: hostPort(s.GetConf().GetAddress(), s.GetConf().GetPort()),
			Up: up > 0 && up >= down})
	})
	slices.SortFunc(out, func(a, b StationState) int { return compare(a.Address, b.Address) })
	return out
}

func hostPort(addr string, port uint32) string {
	if a, err := netip.ParseAddr(addr); err == nil {
		return netip.AddrPortFrom(a, uint16(port)).String()
	}
	return addr
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// stopServers ends the connections, which outlive gobgp's own stop.
func (m *Manager) stopServers() {
	ctx := context.Background()
	for _, c := range m.Caches() {
		_ = m.s.DeleteRpki(ctx, &api.DeleteRpkiRequest{Address: c.Address})
	}
	for _, s := range m.Stations() {
		if a, err := netip.ParseAddrPort(s.Address); err == nil {
			_ = m.s.DeleteBmp(ctx, &api.DeleteBmpRequest{Address: a.Addr().String(), Port: uint32(a.Port())})
		}
	}
}

// rpkiResult is a rule's rpki condition as gobgp numbers it, 0 for none.
func rpkiResult(state string) int32 {
	return map[string]int32{"not-found": 1, "valid": 2, "invalid": 3}[state]
}

// otherFamilyStatement is the statement that goes in front of export statement
// st for a neighbor that is also sent the family its session is not of. gobgp
// writes the session's own address into every route that needs a new next hop,
// and that address cannot be the next hop of the other family. This one matches
// those routes and sets the right one, or refuses them when the router has
// none: a route the peer cannot use must not be sent.
//
// nil when st needs none: it denies, it says which next hop, or its prefix is
// of the session's family.
func otherFamilyStatement(st *api.Statement, r config.BGPFilterRule, ip netip.Addr, n *config.BGPNeighbor, ibgp bool) *api.Statement {
	if r.Action == "deny" || !n.OtherFamily(ip) || (r.NextHop != "" && r.NextHop != config.BGPNextHopSelf) {
		return nil
	}
	other := netip.IPv6Unspecified()
	if ip.Is6() {
		other = netip.IPv4Unspecified()
	}
	if r.Prefix.IsValid() && r.Prefix.Addr().Is4() != other.Is4() {
		return nil
	}
	out := proto.Clone(st).(*api.Statement)
	out.Name += "-nh"
	out.Conditions.AfiSafiIn = []*api.Family{familyOf(other)}
	if ibgp && r.NextHop == "" {
		// To an iBGP peer a learned route keeps its next hop.
		out.Conditions.RouteType = api.Conditions_ROUTE_TYPE_LOCAL
	}
	if n.OtherNextHop.IsValid() {
		out.Actions.Nexthop = &api.NexthopAction{Address: n.OtherNextHop.String()}
	} else {
		out.Actions = &api.Actions{RouteAction: api.RouteAction_REJECT}
	}
	return out
}
