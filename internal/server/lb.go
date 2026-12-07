package server

// Load-balancer backend-sync API (docs/DESIGN-LB.md, P2). An external
// health-check agent registers a named agent with a TTL lease, then
// declaratively syncs the live backend set for a VIP; if it stops heart-beating
// the lease withdraws everything it pushed. VIP definitions live in committed
// config; their backends are dynamic and memory-only.

import (
	"errors"
	"io"
	"net/http"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/engine"
)

// PUT /v1/lb/agents/{name} — register or refresh an agent's lease.
func (s *Server) lbAgentPut(w http.ResponseWriter, r *http.Request) {
	var req api.LBAgentRequest
	// Optional body, decided by reading it: a streamed request reports
	// Content-Length -1, which skipped the body entirely and silently applied
	// defaults for the agent's lease TTL (see configCommit).
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		failDecode(w, err)
		return
	}
	if err := s.engine.RegisterLBAgent(r.PathValue("name"), req.TTLSeconds); err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "agent registered"})
}

// DELETE /v1/lb/agents/{name} — withdraw everything an agent pushed.
func (s *Server) lbAgentDelete(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.UnregisterLBAgent(r.PathValue("name")); err != nil {
		fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "agent withdrawn"})
}

// POST /v1/lb/agents/{name}/vips/{vip}/backends:sync — declarative live backend
// set for one VIP (empty = withdraw the agent's backends for that VIP).
func (s *Server) lbBackendsSync(w http.ResponseWriter, r *http.Request) {
	var req api.LBBackendSync
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	err := s.engine.LBAgentSync(r.PathValue("name"), r.PathValue("vip"), req.Backends)
	if err != nil {
		var nf *engine.LBVIPNotFoundError
		if errors.As(err, &nf) {
			fail(w, http.StatusNotFound, api.KindNotFound, err.Error(), nil)
			return
		}
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]int{"backends": len(req.Backends)})
}

// GET /v1/state/lb/agents — registered health agents.
func (s *Server) stateLBAgents(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.engine.LBAgents())
}

// GET /v1/state/lb — configured VIPs with per-backend counters.
func (s *Server) stateLB(w http.ResponseWriter, r *http.Request) {
	out := api.LBState{}
	for _, v := range s.engine.Runner().LBStats() {
		out.Enabled = true
		vip := api.LBVIPInfo{
			Name: v.Name, Address: v.Addr, Protocol: protoName(v.Proto),
			Port: v.Port, Mode: lbModeName(v.Mode),
		}
		for _, b := range v.Backends {
			vip.Backends = append(vip.Backends, api.LBBackendInfo{
				Address: b.Addr, Weight: b.Weight, Drained: b.Weight == 0,
				Packets: b.Pkts, Bytes: b.Bytes,
			})
		}
		out.VIPs = append(out.VIPs, vip)
	}
	respond(w, 200, out)
}

func lbModeName(m uint8) string {
	switch m {
	case dataplane.LBModeDSREncap:
		return "dsr-encap"
	case dataplane.LBModeDNAT:
		return "dnat"
	default:
		return "dsr-l2"
	}
}
