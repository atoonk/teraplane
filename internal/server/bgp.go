package server

import (
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/bgp"
	"github.com/atoonk/teraplane/internal/config"
)

// gatherBGP returns the embedded speaker's state, or Enabled=false if BGP is off.
// Shared by GET /v1/state/bgp and the Prometheus exporter.
func (s *Server) gatherBGP() api.BGPState {
	out := api.BGPState{}
	if !s.engine.BGPEnabled() {
		return out
	}
	out.Enabled = true
	if cfg := s.engine.ActiveConfig().Effective.Routing.BGP; cfg != nil {
		out.LocalAS = cfg.LocalAS
		out.RouterID = cfg.RouterID.String()
		sources := s.engine.BGPListens() // effective source addresses (explicit local-address + auto-derived)
		ss := make([]string, len(sources))
		for i, l := range sources {
			ss[i] = l.String()
		}
		out.Sources = strings.Join(ss, ", ")
	}
	health := s.engine.BGPPolicyHealth()
	for _, t := range slices.Sorted(maps.Keys(health)) {
		h := health[t]
		fh := api.BGPFilterHealth{Table: t, State: api.BGPFilterState(h.State), Error: h.Err}
		if !h.When.IsZero() {
			fh.Since = h.When.Format(time.RFC3339)
		}
		out.Filters = append(out.Filters, fh)
	}
	servers := s.engine.BGPServers()
	for _, t := range slices.Sorted(maps.Keys(servers)) {
		for _, c := range servers[t].Caches {
			out.RPKICaches = append(out.RPKICaches, api.BGPCache{Table: t, Address: c.Address, Up: c.Up,
				Serial: c.Serial, RecordsV4: c.RecordsV4, RecordsV6: c.RecordsV6})
		}
		for _, st := range servers[t].Stations {
			out.Stations = append(out.Stations, api.BGPStation{Table: t, Address: st.Address, Up: st.Up})
		}
	}
	for _, r := range s.engine.BGPRanges() {
		ar := api.BGPRange{Group: r.Group, Limit: r.Limit, Neighbors: r.Neighbors, Refused: r.Refused}
		for _, p := range r.Ranges {
			ar.Prefixes = append(ar.Prefixes, p.String())
		}
		out.Ranges = append(out.Ranges, ar)
	}
	bg := s.engine.BGPConfig()
	for _, n := range s.engine.BGPNeighbors() {
		var heldSince string
		var heldSecs int64
		if !n.HeldSince.IsZero() {
			heldSince = n.HeldSince.UTC().Format(time.RFC3339)
			heldSecs = int64(time.Since(n.HeldSince) / time.Second)
		}
		var conf config.BGPNeighbor
		if a, err := netip.ParseAddr(n.Address); err == nil && bg != nil && bg.Neighbors[a] != nil {
			conf = *bg.Neighbors[a]
		}
		info := api.BGPNeighborInfo{
			Description:        conf.Description,
			Held:               n.Held,
			HeldInterfaces:     n.HeldIfs,
			HeldSince:          heldSince,
			HeldSecs:           heldSecs,
			NotStarted:         n.NotStarted,
			NotStartedRetrying: n.NotStartedRetried,

			Address:        n.Address,
			PeerAS:         n.PeerAS,
			Table:          n.Table,
			Source:         addrOrNone(n.Source),
			PlannedSource:  addrOrNone(n.PlannedSource),
			NextSource:     addrOrNone(n.NextSource),
			LastSource:     addrOrNone(n.LastSource),
			Import:         n.Import,
			Export:         n.Export,
			PrefixLimit:    prefixLimit(n.PrefixLimit),
			ShutdownReason: n.ShutdownReason,
			SessionState:   n.SessionState,
			Received:       n.Received,
			Accepted:       n.Accepted,
			UptimeSecs:     n.UptimeSecs,
			MsgRcvd:        n.MsgRcvd,
			MsgSent:        n.MsgSent,
			HoldTime:       n.HoldTime,
			Keepalive:      n.Keepalive,
			NegotiatedHold: n.NegotiatedHold,
		}
		if bg != nil && conf.PeerAS != 0 {
			info.LocalAS, info.IBGP = bg.EffectiveLocalAS(&conf), bg.IsIBGP(&conf)
			info.Group, info.Dynamic = conf.Group, conf.Dynamic
			info.TTLSecurity, info.MD5 = conf.TTLSecurity, conf.MD5Key != ""
			if a, err := netip.ParseAddr(n.Address); err == nil {
				d := s.engine.BGPPeerDrops(a)
				info.TTLDrops, info.MD5Drops = d.TTL, d.MD5
				v4, v6 := conf.Families(a)
				if v4 {
					info.Families = append(info.Families, "ipv4")
				}
				if v6 {
					info.Families = append(info.Families, "ipv6")
				}
			}
		}
		out.Neighbors = append(out.Neighbors, info)
	}
	return out
}

// gatherBGPSessions is gatherBGP reduced to what the once-a-second sampler
// reads: each neighbor's address and session state. gatherBGP counts every
// peer's accepted routes by walking the RIB, which with a full table is far
// too slow to run every second, and runs under the engine lock.
func (s *Server) gatherBGPSessions() api.BGPState {
	out := api.BGPState{}
	if !s.engine.BGPEnabled() {
		return out
	}
	out.Enabled = true
	for _, n := range s.engine.BGPSessions() {
		out.Neighbors = append(out.Neighbors, api.BGPNeighborInfo{Address: n.Address, SessionState: n.State})
	}
	return out
}

// addrOrNone is a as the API has it: nothing for no address.
func addrOrNone(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// prefixLimit converts a speaker's limit state for the API.
func prefixLimit(l *bgp.PrefixLimitState) *api.BGPPrefixLimit {
	if l == nil {
		return nil
	}
	return &api.BGPPrefixLimit{Max: l.Max, Threshold: l.Threshold,
		WarnOnly: l.WarnOnly, Over: l.Over, Tripped: l.Tripped}
}

// GET /v1/state/bgp — the embedded BGP speaker's config and per-peer session state.
func (s *Server) stateBGP(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherBGP())
}

// GET /v1/state/bgp/neighbors/{ip}/routes?direction=received|advertised — a peer's
// adj-rib-in (received from it) or adj-rib-out (advertised to it).
func (s *Server) stateBGPNeighborRoutes(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	dir := r.URL.Query().Get("direction")
	advertised := dir == "advertised" || dir == "out"
	routes, err := s.engine.BGPPeerRoutes(ip, advertised)
	if err != nil {
		fail(w, 404, api.KindValidation, err.Error(), nil)
		return
	}
	out := api.BGPPeerRoutes{Neighbor: ip, Direction: "received"}
	if advertised {
		out.Direction = "advertised"
	}
	for _, rt := range routes {
		br := api.BGPRoute{Prefix: rt.Prefix.String(), ASPath: rt.ASPath, LocalPref: rt.LocalPref}
		if rt.NextHop.IsValid() {
			br.NextHop = rt.NextHop.String()
		}
		out.Routes = append(out.Routes, br)
	}
	respond(w, 200, out)
}

// GET /v1/state/bgp/neighbors/{ip}/filters — the filter chain the speaker is
// RUNNING for this peer, read back out of the speaker, alongside the filter
// names the configuration attaches. `show config` answers what was asked for;
// this answers what is enforcing, and the two can disagree.
func (s *Server) stateBGPNeighborFilters(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	installed, err := s.engine.BGPPeerFilters(ip)
	if err != nil {
		fail(w, 404, api.KindValidation, err.Error(), nil)
		return
	}
	out := api.BGPNeighborFilters{Neighbor: ip}
	if addr, perr := netip.ParseAddr(ip); perr == nil {
		if cfg := s.engine.BGPConfig(); cfg != nil {
			if n := cfg.Neighbors[addr]; n != nil {
				out.Configured = api.BGPConfiguredFilters{Import: n.Import, Export: n.Export}
			}
		}
	}
	for _, p := range installed {
		pol := api.BGPInstalledPolicy{Direction: p.Direction, Assigned: p.Assigned,
			DefaultAction: p.DefaultAction}
		for _, rl := range p.Rules {
			pol.Rules = append(pol.Rules, api.BGPInstalledRule{
				Statement: rl.Statement, Action: rl.Action,
				Match: rl.Match, SetAction: rl.SetAction})
		}
		out.Installed = append(out.Installed, pol)
	}
	respond(w, 200, out)
}

// POST /v1/bgp/clear {"neighbor": "10.0.0.2", "soft": false}: reset a
// neighbor's session, or (soft) re-run policy on what has already been exchanged
// with it and leave the session up.
//
// An established session is torn down and reconnects, one that is still
// connecting starts over, and a shutdown for the prefix limit is lifted: the
// speaker latches that one, so the neighbor does not return on its own. The
// answer says which in "note", and does not wait for the session.
func (s *Server) bgpClear(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Neighbor string `json:"neighbor"`
		Soft     bool   `json:"soft"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	if req.Neighbor == "" {
		fail(w, 400, api.KindValidation, "neighbor is required", nil)
		return
	}
	note, err := s.engine.ClearBGPPeer(req.Neighbor, req.Soft)
	if err != nil {
		fail(w, 404, api.KindValidation, err.Error(), nil)
		return
	}
	out := map[string]string{"status": "cleared"}
	if note != "" {
		out["note"] = note // what was asked for, or why a held neighbor is not started
	}
	respond(w, 200, out)
}
