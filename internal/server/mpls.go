package server

import (
	"net/http"

	"github.com/atoonk/teraplane/api"
)

// gatherMPLS returns the MPLS state (enablement, label routes with per-label
// counters, aggregate counters), or Enabled=false when the block is absent.
// Shared by GET /v1/state/mpls and the Prometheus exporter.
func (s *Server) gatherMPLS() api.MPLSState {
	out := api.MPLSState{}
	cfg := s.engine.ActiveConfig().Effective
	run := s.engine.Runner()
	st := run.MplsSummary(cfg)
	// Enabled when the block is configured OR the Linux Control Plane has
	// mirrored kernel label routes in (an FRR/LDP-driven router may carry no
	// static mpls labels at all).
	if cfg.MPLS == nil && len(st.Labels) == 0 {
		return out
	}
	out.Enabled = true
	out.Interfaces = st.Interfaces
	for _, l := range st.Labels {
		out.Labels = append(out.Labels, api.MPLSLabelInfo{
			Label: l.Label, Op: l.Op, Out: l.Out, Payload: l.Payload,
			Table: l.Table, Source: l.Source, Shadowed: l.Shadowed,
			Pkts: l.Pkts, Bytes: l.Bytes,
		})
	}
	agg := run.MplsStats()
	out.Switched, out.SwitchedBytes = agg.Switched, agg.SwitchedBytes
	out.Imposed, out.ImposedBytes = agg.Imposed, agg.ImposedBytes
	out.Disposed, out.DisposedBytes = agg.Disposed4+agg.Disposed6, agg.DisposedBytes
	return out
}

// GET /v1/state/mpls — enablement, label routes, and counters.
func (s *Server) stateMPLS(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherMPLS())
}
