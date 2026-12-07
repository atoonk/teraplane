package server

import (
	"net/http"

	"github.com/atoonk/teraplane/api"
)

// GET /v1/state/k8s — the Kubernetes pod-identity subsystem's state.
func (s *Server) stateK8s(w http.ResponseWriter, r *http.Request) {
	st := s.engine.KubernetesState()
	out := api.K8sState{
		Enabled: st.Enabled, Connected: st.Connected, Node: st.Node,
		Pods: st.Pods, LastSyncSecs: st.LastSyncSecs,
	}
	for _, id := range st.Identities {
		out.Pods_ = append(out.Pods_, api.PodIdentity{
			IP: id.IP, Namespace: id.Namespace, Name: id.Name,
			ServiceAccount: id.ServiceAccount, Labels: id.Labels,
		})
	}
	respond(w, 200, out)
}
