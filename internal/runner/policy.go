package runner

// Kubernetes NetworkPolicy runner seam (docs/DESIGN-K8S-NETPOL.md): the
// endpoint-policy feature node registration and the per-endpoint program push. The
// engine's policy compiler (P3) is the intended caller; until then the REST
// dev seam drives it. Policy state is runtime-only, like the ephemeral ports
// it attaches to — never config, never in the rollback ring.

import (
	"fmt"
	"net/netip"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// polFeature returns the endpoint-policy pre-lookup node in workloads mode.
// It runs LAST (after lb4) so it evaluates post-DNAT addresses — workload
// policy is defined on real endpoint IPs, never service VIPs.
func polFeature(cfg *config.Config) []dataplane.Feature {
	if !cfg.Workloads {
		return nil
	}
	return []dataplane.Feature{dataplane.PolicyFeature()}
}

// EndpointPolicyRule is one allow rule (compiler output shape). Proto 0 =
// any; PortLo=PortHi=0 = any port. Ports are the packet's destination port.
// The peer is either a shared prefix set (PeerSet != 0, the churn-friendly
// form) or an inline Peer prefix.
type EndpointPolicyRule struct {
	PeerSet uint32 // shared prefix-set ID; 0 = use Peer
	Peer    netip.Prefix
	Proto   uint8
	PortLo  uint16
	PortHi  uint16
}

// EndpointPolicySpec is one endpoint's policy. HasIngress/HasEgress
// distinguish "no policy selects this endpoint" (direction default-allow)
// from "selected with no rules" (deny-all). HostGW, when valid, is sugar for
// an infrastructure allowance: it compiles to a LEADING ingress allow rule
// (any proto, any port) — the dataplane has no special case for it; a
// permitted probe creates a session like any other flow, so the endpoint's
// reply passes its own egress policy via established.
type EndpointPolicySpec struct {
	HasIngress bool
	Ingress    []EndpointPolicyRule
	HasEgress  bool
	Egress     []EndpointPolicyRule
	HostGW     netip.Prefix
}

// SetEndpointPolicy compiles and pushes one endpoint's programs onto its
// ephemeral port. The policy conntrack is created on first use and shared by
// all workers (the NAT-store pattern).
func (r *Runner) SetEndpointPolicy(name string, spec EndpointPolicySpec) error {
	r.mapMu.Lock()
	ep := r.ephPorts[name]
	r.mapMu.Unlock()
	if ep == nil {
		return fmt.Errorf("no ephemeral port %q", name)
	}
	if !ep.podIP.Is4() {
		return fmt.Errorf("port %q is not an endpoint port", name)
	}
	ingress := spec.Ingress
	if spec.HostGW.IsValid() {
		if !spec.HostGW.Addr().Is4() {
			return fmt.Errorf("host gateway %v is not IPv4", spec.HostGW)
		}
		// infra allowance = an ordinary leading allow rule, nothing more
		ingress = append([]EndpointPolicyRule{{Peer: spec.HostGW}}, ingress...)
	}
	in, err := compilePolRules(ingress)
	if err != nil {
		return fmt.Errorf("ingress: %w", err)
	}
	eg, err := compilePolRules(spec.Egress)
	if err != nil {
		return fmt.Errorf("egress: %w", err)
	}
	ct := r.policyConntrack()
	ifID, addr := ep.ifID, be32(ep.podIP)
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.InitPolicy(ct)
		dp.SetEndpointPolicy(ifID, addr, spec.HasIngress, in, spec.HasEgress, eg)
	})
	return nil
}

// policyConntrack returns the policy session table, created on first use.
// Port attach (a held port) and the policy push both reach it, from
// different goroutines.
func (r *Runner) policyConntrack() *dataplane.PolConntrack {
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	if r.polCT == nil {
		ct := dataplane.NewPolConntrack(0, 0)
		ct.SetLimit(r.sessLimits.EndpointPolicyLimit()) // before a worker can reach it
		r.polCT = ct
	}
	return r.polCT
}

// ClearEndpointPolicy removes an endpoint's programs (also on DetachPort).
func (r *Runner) ClearEndpointPolicy(name string) error {
	r.mapMu.Lock()
	ep := r.ephPorts[name]
	r.mapMu.Unlock()
	if ep == nil {
		return fmt.Errorf("no ephemeral port %q", name)
	}
	ifID, addr := ep.ifID, be32(ep.podIP)
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.ClearEndpointPolicy(ifID, addr)
	})
	return nil
}

func compilePolRules(rules []EndpointPolicyRule) ([]dataplane.PolRuleSpec, error) {
	out := make([]dataplane.PolRuleSpec, len(rules))
	for i, ru := range rules {
		if ru.PortHi < ru.PortLo {
			return nil, fmt.Errorf("rule %d: port range %d-%d inverted", i, ru.PortLo, ru.PortHi)
		}
		out[i] = dataplane.PolRuleSpec{SetID: ru.PeerSet,
			Proto: uint16(ru.Proto), PortLo: ru.PortLo, PortHi: ru.PortHi}
		if ru.PeerSet != 0 {
			continue // set-referenced peer; inline prefix unused
		}
		if !ru.Peer.IsValid() || !ru.Peer.Addr().Is4() {
			return nil, fmt.Errorf("rule %d: peer %v is not an IPv4 prefix", i, ru.Peer)
		}
		mask := maskOf(ru.Peer.Bits())
		out[i].Net, out[i].Mask = be32(ru.Peer.Addr())&mask, mask
	}
	return out, nil
}

// SetPrefixSet replaces a shared prefix set's whole membership.
func (r *Runner) SetPrefixSet(id uint32, prefixes []netip.Prefix) error {
	if id == 0 {
		return fmt.Errorf("prefix-set id 0 is reserved")
	}
	entries, err := pfxEntries(prefixes)
	if err != nil {
		return err
	}
	r.Exec(func(dp *dataplane.Dataplane) { dp.SetPrefixSet(id, entries) })
	return nil
}

// UpdatePrefixSet applies a membership delta (the endpoint-churn path: one
// mailbox round-trip, no program recompiles anywhere).
func (r *Runner) UpdatePrefixSet(id uint32, add, remove []netip.Prefix) error {
	if id == 0 {
		return fmt.Errorf("prefix-set id 0 is reserved")
	}
	ae, err := pfxEntries(add)
	if err != nil {
		return err
	}
	re, err := pfxEntries(remove)
	if err != nil {
		return err
	}
	r.Exec(func(dp *dataplane.Dataplane) { dp.UpdatePrefixSet(id, ae, re) })
	return nil
}

// DeletePrefixSet removes a set from the table.
func (r *Runner) DeletePrefixSet(id uint32) {
	r.Exec(func(dp *dataplane.Dataplane) { dp.DeletePrefixSet(id) })
}

// PrefixSets snapshots the set table (worker 0's view; all workers are
// programmed identically).
func (r *Runner) PrefixSets() []dataplane.PrefixSetInfo {
	var out []dataplane.PrefixSetInfo
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if i == 0 {
			out = dp.PrefixSets()
		}
	})
	return out
}

func pfxEntries(prefixes []netip.Prefix) ([]dataplane.PrefixSetEntry, error) {
	out := make([]dataplane.PrefixSetEntry, len(prefixes))
	for i, p := range prefixes {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, fmt.Errorf("prefix %d: %v is not IPv4", i, p)
		}
		mask := maskOf(p.Bits())
		out[i] = dataplane.PrefixSetEntry{Net: be32(p.Addr()) & mask, Mask: mask}
	}
	return out, nil
}

// maskOf turns a v4 prefix length into a host-order mask (0 bits = 0).
func maskOf(bits int) uint32 {
	if bits <= 0 {
		return 0
	}
	if bits >= 32 {
		return ^uint32(0)
	}
	return ^uint32(0) << (32 - bits)
}
