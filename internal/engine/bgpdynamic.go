package engine

import (
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/hoststack"
)

// Dynamic neighbors: a peer that connects from a group's `listen-range` becomes
// a neighbor of the group, and stops being one when its session is gone.
//
// GoBGP has dynamic neighbors of its own, which are not used: they come up under
// no filter of ours, since every statement names the neighbors it is for. Here
// the neighbor is added as if a commit had configured it, filters first, and
// the connection that asked for it waits until that is done. The active
// configuration is not touched; what the speakers are run from is it and these
// (bgpWithDynamic). They are of table main, where the answer to an address that
// is nobody's yet is routed.

// bgpDynamicGrace is how long a dynamic neighbor stays without a session; a
// variable for the tests.
var bgpDynamicGrace = time.Minute

// bgpAdmitWait is how long a connection waits for its neighbor to be there.
const bgpAdmitWait = 5 * time.Second

type bgpDynamic struct {
	group string
	local netip.Addr // the address it connected to
	seen  time.Time  // when it was added, or last had a session
}

// bgpWithDynamic is eff with dyn as neighbors, or eff itself when there are
// none. eff is not written.
func bgpWithDynamic(eff *config.Config, dyn map[netip.Addr]bgpDynamic) *config.Config {
	if eff == nil || eff.Routing.BGP == nil || len(dyn) == 0 {
		return eff
	}
	out, bg := *eff, *eff.Routing.BGP
	bg.Neighbors = maps.Clone(bg.Neighbors)
	if bg.Neighbors == nil {
		bg.Neighbors = map[netip.Addr]*config.BGPNeighbor{}
	}
	for ip, d := range dyn {
		if bg.Neighbors[ip] == nil && bg.Groups[d.group] != nil {
			bg.Neighbors[ip] = config.DynamicNeighbor(d.group, d.local)
		}
	}
	out.Routing.BGP = &bg
	return &out
}

// bgpEffLocked is eff with the dynamic neighbors there are. Caller holds e.mu.
func (e *Engine) bgpEffLocked(eff *config.Config) *config.Config {
	return bgpWithDynamic(eff, e.bgpDyn)
}

// BGPConfig is the bgp block in force, groups applied and dynamic neighbors
// included; nil without one.
func (e *Engine) BGPConfig() *config.BGPConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bgpEffLocked(e.active.Load().Effective).Routing.BGP.Expanded()
}

// bgpDynamicKeepLocked drops the dynamic neighbors eff leaves no place for: the
// range they came from is gone or another group's, or they are configured now.
// Caller holds e.mu.
func (e *Engine) bgpDynamicKeepLocked(eff *config.Config) {
	bg := eff.Routing.BGP
	maps.DeleteFunc(e.bgpDyn, func(ip netip.Addr, d bgpDynamic) bool {
		return bg == nil || bg.Neighbors[ip] != nil || bg.RangeOf(ip) != d.group
	})
}

// rangeListens is the addresses of table main that peers from g's ranges connect
// to: its local-address, or the router's addresses on the ranges' subnets.
func rangeListens(units []unitAddrs, g *config.BGPNeighbor) (out []netip.Addr) {
	if len(g.ListenRanges) == 0 {
		return nil
	}
	if g.LocalAddress.IsValid() {
		return []netip.Addr{g.LocalAddress}
	}
	for _, u := range units {
		if u.table != tableKey("") {
			continue
		}
		for _, a := range u.addrs {
			if slices.ContainsFunc(g.ListenRanges, a.Overlaps) {
				out = append(out, a.Addr())
			}
		}
	}
	return out
}

// bgpUnknownPeer is asked by the speakers' listeners about every connection: nil
// when it is not one to wait for a neighbor for, and else what waits, and says
// whether the speaker is to have it.
func (e *Engine) bgpUnknownPeer(local, remote netip.Addr) func() bool {
	if a := e.active.Load(); a == nil || a.Effective.Routing.BGP.RangeOf(remote) == "" {
		return nil // the speaker's to refuse, if it is nobody
	}
	if pt := e.peerTable.Load(); pt != nil {
		if _, known := (*pt)[remote]; known {
			return nil
		}
	}
	return func() bool {
		m := e.bgpAdmit(local, remote)
		return m != nil && m.WaitListening(remote, bgpAdmitWait)
	}
}

// bgpAdmit makes remote a neighbor if a range has it and has room, and returns
// its speaker.
func (e *Engine) bgpAdmit(local, remote netip.Addr) *bgp.Manager {
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.bgpMgrs[tableKey("")]
	if m == nil || e.bgpHoldWait || e.vrrpClosed {
		return nil // the peer tries again
	}
	if _, there := e.bgpDyn[remote]; there {
		return m
	}
	eff := e.active.Load().Effective
	bg := eff.Routing.BGP
	name := bg.RangeOf(remote)
	if name == "" || bg.Neighbors[remote] != nil {
		return nil
	}
	if !slices.Contains(rangeListens(sortedUnits(eff), bg.Groups[name]), local) {
		return nil
	}
	if n, most := e.bgpDynamicCountLocked(name), rangeLimit(bg.Groups[name]); n >= most {
		if e.bgpRefused == nil {
			e.bgpRefused = map[string]uint64{}
		}
		if e.bgpRefused[name]++; e.bgpRefused[name] == 1 {
			e.bgpHoldLog().Warn("bgp: a peer is refused: its group has as many dynamic neighbors as it may",
				"peer", remote, "group", name, "limit", most)
		}
		return nil
	}
	if e.bgpDyn == nil {
		e.bgpDyn = map[netip.Addr]bgpDynamic{}
	}
	e.bgpDyn[remote] = bgpDynamic{group: name, local: local, seen: time.Now()}
	e.bgpHoldLog().Info("bgp: dynamic neighbor added", "peer", remote, "group", name)
	for _, p := range e.applyBGPLocked(eff, eff) {
		e.bgpHoldLog().Warn("bgp: adding a dynamic neighbor", "peer", remote, "err", p)
	}
	e.bgpDynamicWatchLocked()
	return e.bgpMgrs[tableKey("")]
}

func rangeLimit(g *config.BGPNeighbor) int {
	if g.ListenLimit > 0 {
		return int(g.ListenLimit)
	}
	return config.BGPDefaultListenLimit
}

func (e *Engine) bgpDynamicCountLocked(group string) (n int) {
	for _, d := range e.bgpDyn {
		if d.group == group {
			n++
		}
	}
	return n
}

// bgpDynamicWatchLocked looks for dynamic neighbors without a session, for as
// long as there are any. One timer. Caller holds e.mu.
func (e *Engine) bgpDynamicWatchLocked() {
	if e.bgpDynWatch || len(e.bgpDyn) == 0 || e.vrrpClosed {
		return
	}
	e.bgpDynWatch = true
	time.AfterFunc(bgpDynamicGrace/6, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.bgpDynWatch = false
		if e.vrrpClosed {
			return
		}
		if !e.bgpHoldWait {
			e.bgpDynamicExpireLocked()
		}
		e.bgpDynamicWatchLocked()
	})
}

func (e *Engine) bgpDynamicExpireLocked() {
	if m := e.bgpMgrs[tableKey("")]; m != nil {
		for _, s := range m.Sessions() {
			ip, err := netip.ParseAddr(s.Address)
			if d, ok := e.bgpDyn[ip]; err == nil && ok && s.State == "ESTABLISHED" {
				d.seen = time.Now()
				e.bgpDyn[ip] = d
			}
		}
	}
	gone := false
	for ip, d := range e.bgpDyn {
		if time.Since(d.seen) >= bgpDynamicGrace {
			delete(e.bgpDyn, ip)
			gone = true
			e.bgpHoldLog().Info("bgp: dynamic neighbor removed: it has no session", "peer", ip, "group", d.group)
		}
	}
	if gone {
		eff := e.active.Load().Effective
		for _, p := range e.applyBGPLocked(eff, eff) {
			e.bgpHoldLog().Warn("bgp: removing dynamic neighbors", "err", p)
		}
	}
}

// BGPRange is a group's listen ranges and the neighbors they have made.
type BGPRange struct {
	Group     string
	Ranges    []netip.Prefix
	Limit     int
	Neighbors int
	Refused   uint64 // connections, for want of room
}

// BGPRanges lists the groups with a listen-range, for `show bgp`.
func (e *Engine) BGPRanges() (out []BGPRange) {
	e.mu.Lock()
	defer e.mu.Unlock()
	bg := e.active.Load().Effective.Routing.BGP
	if bg == nil {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(bg.Groups)) {
		if g := bg.Groups[name]; len(g.ListenRanges) > 0 {
			out = append(out, BGPRange{name, g.ListenRanges, rangeLimit(g), e.bgpDynamicCountLocked(name), e.bgpRefused[name]})
		}
	}
	return out
}

// BGPPeerDrops is the segments of a neighbor that were dropped for their TTL or
// their signature.
func (e *Engine) BGPPeerDrops(peer netip.Addr) hoststack.PeerDrops {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.host == nil {
		return hoststack.PeerDrops{}
	}
	return e.host.PeerDrops(peer)
}

// bgpSecureLocked hands the host stack what protects each neighbor's segments,
// and those of the peers a range may make neighbors. Caller holds e.mu.
func (e *Engine) bgpSecureLocked(bg *config.BGPConfig) {
	ranges := map[netip.Prefix]hoststack.PeerSecurity{}
	peers := map[netip.Addr]hoststack.PeerSecurity{}
	of := func(n *config.BGPNeighbor) (s hoststack.PeerSecurity) {
		if s.MD5Key = n.MD5Key; n.TTLSecurity > 0 {
			s.MinTTL = uint8(256 - int(n.TTLSecurity))
		}
		return s
	}
	if bg = bg.Expanded(); bg != nil {
		for ip, n := range bg.Neighbors {
			peers[ip] = of(n)
		}
		for _, g := range bg.Groups {
			for _, p := range g.ListenRanges {
				ranges[p] = of(g)
			}
		}
	}
	if e.host != nil {
		e.host.SetPeerSecurity(peers, ranges)
	}
}
