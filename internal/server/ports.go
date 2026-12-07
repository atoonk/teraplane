package server

// Ephemeral (hot-plugged) port endpoints — docs/DESIGN-K8S-CNI.md M0. A CNI
// shim (or any agent) attaches an existing interface in the daemon's netns as
// a live dataplane port without a config commit or restart.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// POST /v1/ports/{name} — attach. Body optional: {"address":"10.0.0.1/30","natInside":true}
func (s *Server) portAttach(w http.ResponseWriter, r *http.Request) {
	var req api.PortAttachRequest
	// Optional body, decided by reading it: a streamed request reports
	// Content-Length -1, which skipped the body entirely and silently applied
	// defaults for the address and NAT role (see configCommit).
	if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		failDecode(w, err)
		return
	}
	spec := engine.EphemeralPortSpec{Name: r.PathValue("name"), NATInside: req.NATInside}
	if req.PodIP != "" {
		ip, err := netip.ParseAddr(req.PodIP)
		if err != nil {
			fail(w, 400, api.KindValidation, "podIP: "+err.Error(), nil)
			return
		}
		spec.EndpointIP = ip
		if req.Gateway != "" {
			gw, err := netip.ParseAddr(req.Gateway)
			if err != nil {
				fail(w, 400, api.KindValidation, "gateway: "+err.Error(), nil)
				return
			}
			spec.Gateway = gw
		}
	} else if req.Address != "" {
		p, err := netip.ParsePrefix(req.Address)
		if err != nil {
			fail(w, 400, api.KindValidation, "address: "+err.Error(), nil)
			return
		}
		spec.Addr = p
	}
	info, err := s.engine.AttachEphemeralPort(spec)
	if err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, api.PortInfo{Name: info.Name, Port: info.Port, IfID: info.IfID,
		Address: req.Address, NATInside: info.NATInside, Offloads: info.Offloads,
		NoUDPSegmentation: info.NoUDPSegmentation})
}

// DELETE /v1/ports/{name} — detach.
func (s *Server) portDetach(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.DetachEphemeralPort(r.PathValue("name")); err != nil {
		fail(w, 404, api.KindNotFound, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "detached"})
}

// PUT /v1/ports/{name}/policy — install a pod's NetworkPolicy programs
// (docs/DESIGN-K8S-NETPOL.md; the P1 seam, the P3 compiler's transport).
func (s *Server) portPolicySet(w http.ResponseWriter, r *http.Request) {
	var req api.PortPolicyRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return
	}
	spec := runner.EndpointPolicySpec{HasIngress: req.HasIngress, HasEgress: req.HasEgress}
	var err error
	if spec.Ingress, err = policyRules(req.Ingress); err != nil {
		fail(w, 400, api.KindValidation, "ingress: "+err.Error(), nil)
		return
	}
	if spec.Egress, err = policyRules(req.Egress); err != nil {
		fail(w, 400, api.KindValidation, "egress: "+err.Error(), nil)
		return
	}
	if req.HostGateway != "" {
		p, err := netip.ParsePrefix(req.HostGateway)
		if err != nil {
			fail(w, 400, api.KindValidation, "hostGateway: "+err.Error(), nil)
			return
		}
		spec.HostGW = p
	}
	if err := s.engine.SetEndpointPolicy(r.PathValue("name"), spec); err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "policy set"})
}

// DELETE /v1/ports/{name}/policy — remove a pod's programs (default-allow).
func (s *Server) portPolicyClear(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.ClearEndpointPolicy(r.PathValue("name")); err != nil {
		fail(w, 404, api.KindNotFound, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "policy cleared"})
}

func policyRules(in []api.PortPolicyRule) ([]runner.EndpointPolicyRule, error) {
	out := make([]runner.EndpointPolicyRule, len(in))
	for i, ru := range in {
		out[i] = runner.EndpointPolicyRule{PeerSet: ru.PeerSet, Proto: ru.Proto, PortLo: ru.PortLo, PortHi: ru.PortHi}
		if ru.PeerSet != 0 {
			continue // set-referenced peer
		}
		p, err := netip.ParsePrefix(ru.Peer)
		if err != nil {
			return nil, fmt.Errorf("rule %d peer: %w", i, err)
		}
		out[i].Peer = p
	}
	return out, nil
}

// PUT /v1/prefix-sets/{id} — replace a set's membership; PATCH — apply a
// delta (the endpoint churn path); DELETE; GET /v1/prefix-sets — list.
func (s *Server) prefixSetPut(w http.ResponseWriter, r *http.Request) {
	id, req, ok := s.prefixSetReq(w, r)
	if !ok {
		return
	}
	pfx, err := parsePrefixes(req.Prefixes)
	if err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	if err := s.engine.SetPrefixSet(id, pfx); err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "set"})
}

func (s *Server) prefixSetPatch(w http.ResponseWriter, r *http.Request) {
	id, req, ok := s.prefixSetReq(w, r)
	if !ok {
		return
	}
	add, err := parsePrefixes(req.Add)
	if err != nil {
		fail(w, 400, api.KindValidation, "add: "+err.Error(), nil)
		return
	}
	rm, err := parsePrefixes(req.Remove)
	if err != nil {
		fail(w, 400, api.KindValidation, "remove: "+err.Error(), nil)
		return
	}
	if err := s.engine.UpdatePrefixSet(id, add, rm); err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "updated"})
}

func (s *Server) prefixSetDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := prefixSetID(w, r)
	if !ok {
		return
	}
	if err := s.engine.DeletePrefixSet(id); err != nil {
		fail(w, 400, api.KindValidation, err.Error(), nil)
		return
	}
	respond(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) prefixSetList(w http.ResponseWriter, r *http.Request) {
	var out []api.PrefixSetInfo
	for _, i := range s.engine.PrefixSets() {
		out = append(out, api.PrefixSetInfo{ID: i.ID, Hosts: i.Hosts, Prefixes: i.Prefixes})
	}
	respond(w, 200, out)
}

func (s *Server) prefixSetReq(w http.ResponseWriter, r *http.Request) (uint32, api.PrefixSetRequest, bool) {
	id, ok := prefixSetID(w, r)
	if !ok {
		return 0, api.PrefixSetRequest{}, false
	}
	var req api.PrefixSetRequest
	if err := decodeJSON(w, r, &req); err != nil {
		failDecode(w, err)
		return 0, req, false
	}
	return id, req, true
}

func prefixSetID(w http.ResponseWriter, r *http.Request) (uint32, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil || id == 0 {
		fail(w, 400, api.KindValidation, "prefix-set id must be a positive integer", nil)
		return 0, false
	}
	return uint32(id), true
}

func parsePrefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, len(in))
	for i, s := range in {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("prefix %d: %w", i, err)
		}
		out[i] = p
	}
	return out, nil
}

// GET /v1/ports — list attached ephemeral ports.
func (s *Server) portList(w http.ResponseWriter, r *http.Request) {
	var out []api.PortInfo
	for _, p := range s.engine.EphemeralPorts() {
		info := api.PortInfo{Name: p.Name, Port: p.Port, IfID: p.IfID, NATInside: p.NATInside,
			Offloads: p.Offloads, NoUDPSegmentation: p.NoUDPSegmentation}
		switch {
		case p.EndpointIP.IsValid():
			info.Address = p.EndpointIP.String() + "/32"
		case p.Addr.IsValid():
			info.Address = p.Addr.String()
		}
		out = append(out, info)
	}
	respond(w, 200, out)
}
