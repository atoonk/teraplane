package engine

// Load-balancer health-agent backends (docs/DESIGN-LB.md, P2). The seat mirrors
// the ephemeral route sources: an external health-check agent registers a named
// agent (with a TTL lease), declaratively syncs the live backend set for a VIP,
// and if it stops heart-beating within the TTL everything it pushed is
// withdrawn. Backends are memory-only — VIP definitions live in committed config,
// their backends are dynamic. On any change the engine merges all agents' sets
// per VIP and pushes them to the runner, which combines them with the config
// seeds and re-programs the workers.

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/runner"
)

type lbAgent struct {
	ttl      time.Duration
	deadline time.Time                          // zero when no lease
	backends map[string][]runner.LBBackendEntry // vip name -> its live backends
}

// LBVIPNotFoundError is returned when an agent syncs backends for a VIP that is
// not defined in committed config. The server maps it to 404.
type LBVIPNotFoundError struct{ VIP string }

func (e *LBVIPNotFoundError) Error() string { return fmt.Sprintf("no vip %q in config", e.VIP) }

// RegisterLBAgent creates or refreshes a health agent's lease.
func (e *Engine) RegisterLBAgent(name string, ttlSeconds int) error {
	if name == "" {
		return fmt.Errorf("agent name is required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lbAgents == nil {
		e.lbAgents = map[string]*lbAgent{}
	}
	a := e.lbAgents[name]
	if a == nil {
		a = &lbAgent{backends: map[string][]runner.LBBackendEntry{}}
		e.lbAgents[name] = a
	}
	a.ttl = time.Duration(ttlSeconds) * time.Second
	e.lbTouchLocked(a)
	e.ensureLeaseLoopLocked()
	return nil
}

// UnregisterLBAgent withdraws everything an agent pushed.
func (e *Engine) UnregisterLBAgent(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lbAgents[name] == nil {
		return fmt.Errorf("no lb agent %q", name)
	}
	delete(e.lbAgents, name)
	e.lbRecomputeLocked()
	return nil
}

// LBAgentSync declaratively replaces an agent's backend set for one VIP
// (level-triggered: an empty set withdraws the agent's backends for that VIP).
// The VIP must be defined in committed config. Any write refreshes the lease.
func (e *Engine) LBAgentSync(name, vip string, backends []api.LBBackend) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	a := e.lbAgents[name]
	if a == nil {
		return fmt.Errorf("no lb agent %q (register it first)", name)
	}
	v, ok := e.active.Load().Effective.LoadBalancer.VIPs[vip]
	if !ok {
		return &LBVIPNotFoundError{VIP: vip}
	}
	// A backend is of its VIP's family, as in config (validateLoadBalancer).
	// The runner builds one program per family and would skip a backend of
	// the other one without a word, so the mismatch is refused here.
	entries := make([]runner.LBBackendEntry, 0, len(backends))
	for _, b := range backends {
		addr, err := netip.ParseAddr(b.Address)
		if err != nil {
			return fmt.Errorf("backend %q is not an IP address", b.Address)
		}
		if addr.Zone() != "" {
			return fmt.Errorf("backend %q must not carry a zone", b.Address)
		}
		addr = addr.Unmap() // ::ffff:a.b.c.d names an IPv4 backend
		if addr.Is4() != v.Address.Is4() {
			return fmt.Errorf("backend %q is %s and vip %q is %s", b.Address, lbFamily(addr), vip, lbFamily(v.Address))
		}
		entries = append(entries, runner.LBBackendEntry{Address: addr, Weight: b.Weight})
	}
	if len(entries) == 0 {
		delete(a.backends, vip)
	} else {
		a.backends[vip] = entries
	}
	e.lbTouchLocked(a)
	e.lbRecomputeLocked()
	return nil
}

func lbFamily(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// LBAgents snapshots the registry for the API.
func (e *Engine) LBAgents() []api.LBAgentInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]api.LBAgentInfo, 0, len(e.lbAgents))
	for name, a := range e.lbAgents {
		info := api.LBAgentInfo{Name: name, TTLSeconds: int(a.ttl.Seconds())}
		if !a.deadline.IsZero() {
			info.ExpiresAt = a.deadline.Format(time.RFC3339)
		}
		for _, bes := range a.backends {
			info.Backends += len(bes)
		}
		out = append(out, info)
	}
	return out
}

// lbRecomputeLocked merges every agent's backends per VIP and pushes them to the
// runner, which combines them with the config seeds and re-programs the workers.
func (e *Engine) lbRecomputeLocked() {
	merged := map[string][]runner.LBBackendEntry{}
	for _, a := range e.lbAgents {
		for vip, bes := range a.backends {
			merged[vip] = append(merged[vip], bes...)
		}
	}
	// Agents are merged by map iteration, so the same set of agents pushing the
	// same backends produces a differently ORDERED slice every time. The runner
	// skips a re-program when the effective set is unchanged, and the runner
	// dedupes a backend advertised by two agents by first-seen — both need a
	// stable order, or a health agent's once-a-second re-sync looks like a
	// change and re-programs the workers. Ordering is not a merge policy: it
	// only makes an ambiguous duplicate resolve the same way every time.
	for _, bes := range merged {
		sort.Slice(bes, func(i, j int) bool {
			if bes[i].Address != bes[j].Address {
				return bes[i].Address.Less(bes[j].Address)
			}
			return bes[i].Weight < bes[j].Weight
		})
	}
	e.run.Load().SetLBBackends(merged)
}

func (e *Engine) lbTouchLocked(a *lbAgent) {
	if a.ttl > 0 {
		a.deadline = time.Now().Add(a.ttl)
	} else {
		a.deadline = time.Time{}
	}
}

// expireLBAgentsLocked withdraws agents whose lease has lapsed. Called from the
// shared lease tick (expireLeases). Returns whether anything changed.
func (e *Engine) expireLBAgentsLocked(now time.Time) bool {
	changed := false
	for name, a := range e.lbAgents {
		if !a.deadline.IsZero() && now.After(a.deadline) {
			delete(e.lbAgents, name)
			changed = true
		}
	}
	return changed
}
