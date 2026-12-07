package server

import (
	"net/http"

	"github.com/atoonk/teraplane/api"
)

// gatherLinuxCP returns the Linux Control Plane's mirror state, or Enabled=false
// when it is off. Shared by GET /v1/state/linux-cp and the Prometheus exporter.
func (s *Server) gatherLinuxCP() api.LinuxCPState {
	out := api.LinuxCPState{}
	if !s.engine.LinuxCPEnabled() {
		return out
	}
	out.Enabled = true
	for _, p := range s.engine.LinuxCPPairs() {
		out.Pairs = append(out.Pairs, api.LinuxCPPairInfo{
			Interface: p.Interface, HostIf: p.HostIf, Table: p.Table, Ifindex: p.Ifindex,
			Up: p.Up, Routes: p.Routes, Neighbors: p.Neighbors,
		})
	}
	return out
}

// GET /v1/state/linux-cp — the interface <-> TAP mirrors and their imported counts.
func (s *Server) stateLinuxCP(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherLinuxCP())
}
