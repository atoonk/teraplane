package server

import (
	"net/http"
	"net/netip"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
)

// gatherBMP returns the provenance receiver's state, or Configured=false when no
// routing { bmp { } } block is in force.
//
// The two freshness facts stay apart here as deliberately as they do everywhere
// else: State is how current the eligibility table is, and each peer's Up is how
// the SESSION was last reported. A stale feed does not mean the sessions
// dropped, and a dropped session does not make the feed stale.
func (s *Server) gatherBMP() api.BMPState {
	st := s.engine.BMPStatus()
	if !st.Configured {
		return api.BMPState{}
	}
	if st.Error != "" {
		// Configured but not listening: there is no server behind it, so the
		// counters below would all read zero and imply a healthy quiet feed.
		return api.BMPState{Configured: true, Listen: st.Listen, Table: st.Table,
			Error: st.Error, Allow: st.Allow}
	}
	out := api.BMPState{
		Configured: true, Listen: st.Listen, Table: st.Table,
		Connected: st.Stats.Connected, State: st.State.String(),
		Connects: st.Stats.Connects, Disconnects: st.Stats.Disconnects,
		Messages: st.Stats.Messages, Routes: st.Stats.Routes,
		PeerUps: st.Stats.PeerUps, PeerDowns: st.Stats.PeerDowns,
		PrePolicy: st.Stats.PrePolicy, PrePolicyEmpty: st.Stats.PrePolicyEmpty,
		Unbound:     st.Stats.Unbound,
		ParseErrors: st.Stats.ParseErrors, LastError: st.Stats.LastError,
		Rejected: st.Stats.Rejected, IdleDrops: st.Stats.IdleDrops,
		PeersDropped: st.Stats.PeersDropped, Allow: st.Allow,
	}
	bound := map[netip.Addr]bool{}
	for _, a := range st.Targets {
		bound[a] = true
	}
	cfg := s.engine.ActiveConfig().Effective
	for _, p := range st.Peers {
		out.Peers = append(out.Peers, api.BMPPeerInfo{
			Addr:  p.Addr.String(),
			Peer:  peerLabel(config.BGPNeighborName(cfg, p.Addr), p.Addr.String()),
			Up:    p.Up,
			Since: p.Since.Format(time.RFC3339),
			Stale: p.Stale,
			Bound: bound[p.Addr],
		})
	}
	return out
}

// GET /v1/state/bmp — the BMP provenance receiver.
func (s *Server) stateBMP(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherBMP())
}
