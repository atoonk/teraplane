package engine

// Ephemeral-port registry (docs/DESIGN-K8S-CNI.md M0). Hot-plugged ports are
// runtime state, like ephemeral RIB routes: they never enter the operator's
// config, the diff plan, or the rollback ring. The engine remembers each
// attached port's spec so a config-driven runner restart (which rebuilds only
// config ports) can re-attach every ephemeral port onto the fresh runner. The
// registry is also saved to the state directory, so a daemon restart brings
// the ports back (ephemeral_persist.go).

import (
	"fmt"
	"net/netip"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// EphemeralPortSpec is what the engine replays after a runner restart.
type EphemeralPortSpec struct {
	Name       string
	Gateway    netip.Addr   // pod-mode: shared link-local gateway (ARP)
	EndpointIP netip.Addr   // endpoint mode: /32 routed to this port
	Addr       netip.Prefix // address-mode: interface address + connected route
	NATInside  bool
}

func (s EphemeralPortSpec) toRunner() runner.PortSpec {
	return runner.PortSpec{Gateway: s.Gateway, EndpointIP: s.EndpointIP, Addr: s.Addr, NATInside: s.NATInside}
}

// EphemeralPortInfo is the observable state of one attached port.
type EphemeralPortInfo struct {
	EphemeralPortSpec
	Port uint16
	IfID uint16
	// Offloads: see runner.PortOffloads. The CNI plugin reads it from the
	// attach reply to decide what to do with the veth's offloads.
	Offloads bool
	// NoUDPSegmentation: the port carries offloads, but this kernel cannot
	// hand it a UDP segmentation super-frame (afxdp.PacketSocketUDPGSO).
	NoUDPSegmentation bool
}

// AttachEphemeralPort hot-plugs an existing interface (veth/tap end in the
// daemon's netns) as a dataplane port, and registers it for replay.
func (e *Engine) AttachEphemeralPort(spec EphemeralPortSpec) (EphemeralPortInfo, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	run := e.run.Load()
	if run == nil {
		return EphemeralPortInfo{}, fmt.Errorf("no running dataplane")
	}
	if e.ephPorts == nil {
		e.ephPorts = map[string]EphemeralPortSpec{}
	}
	if have, dup := e.ephPorts[spec.Name]; dup {
		if have != spec {
			return EphemeralPortInfo{}, fmt.Errorf("ephemeral port %q already attached", spec.Name)
		}
		// The same request again: an agent re-attaching a port the daemon
		// restored after a restart, or a retry. Already done.
		ids := run.EphemeralPorts()[spec.Name]
		info := EphemeralPortInfo{EphemeralPortSpec: spec, Port: ids.Port, IfID: ids.IfID}
		info.setOffloads(run)
		return info, nil
	}
	// A record of this name waiting to be restored is superseded: its owner
	// is attaching the port itself.
	delete(e.ephPending, spec.Name)
	// With the policy reconciler running, a pod's port starts held (deny-all)
	// and the reconciler opens it: a pod that a NetworkPolicy selects never
	// forwards unfiltered between the attach and the policy push.
	np := e.netpolForHoldLocked()
	rs := spec.toRunner()
	rs.Hold = np != nil && spec.EndpointIP.Is4()
	port, ifID, ifIndex, err := attachPort(run, spec.Name, rs)
	if err != nil {
		e.savePortsLocked()
		return EphemeralPortInfo{}, err
	}
	e.ephPorts[spec.Name] = spec
	if e.ephIfIndex == nil {
		e.ephIfIndex = map[string]int{}
	}
	e.ephIfIndex[spec.Name] = ifIndex
	e.savePortsLocked()
	// a pod's port may appear AFTER its policy was compiled (pod event raced
	// the CNI ADD): let the policy reconciler retry the join
	if rs.Hold {
		np.Hold([]string{spec.Name})
	} else {
		e.kickNetpolLocked()
	}
	info := EphemeralPortInfo{EphemeralPortSpec: spec, Port: port, IfID: ifID}
	info.setOffloads(run)
	return info, nil
}

// setOffloads fills in what the port carries, for whoever made the interface
// to act on.
func (i *EphemeralPortInfo) setOffloads(run *runner.Runner) {
	i.Offloads = portOffloads(run, i.Name)
	i.NoUDPSegmentation = i.Offloads && !packetUDPGSO()
}

// DetachEphemeralPort removes a hot-plugged port and its registry entry.
func (e *Engine) DetachEphemeralPort(name string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	run := e.run.Load()
	if run == nil {
		return fmt.Errorf("no running dataplane")
	}
	if _, ok := e.ephPorts[name]; !ok {
		if _, waiting := e.ephPending[name]; waiting {
			// Detached before the restore got to it: it must not come back.
			delete(e.ephPending, name)
			e.savePortsLocked()
			return nil
		}
		return fmt.Errorf("no ephemeral port %q", name)
	}
	if err := detachPort(run, name); err != nil {
		return err
	}
	delete(e.ephPorts, name)
	delete(e.ephIfIndex, name)
	e.savePortsLocked()
	e.kickNetpolLocked() // let the reconciler drop its pushed view of the port
	return nil
}

// SetEndpointPolicy pushes one endpoint's policy programs onto its ephemeral
// port (docs/DESIGN-K8S-NETPOL.md). Driven by the policy compiler (and the
// REST seam); generic — the Kubernetes compiler is one caller.
func (e *Engine) SetEndpointPolicy(name string, spec runner.EndpointPolicySpec) error {
	e.mu.Lock()
	run := e.run.Load()
	e.mu.Unlock()
	if run == nil {
		return fmt.Errorf("no running dataplane")
	}
	return run.SetEndpointPolicy(name, spec)
}

// ClearEndpointPolicy removes an endpoint's policy programs.
func (e *Engine) ClearEndpointPolicy(name string) error {
	e.mu.Lock()
	run := e.run.Load()
	e.mu.Unlock()
	if run == nil {
		return fmt.Errorf("no running dataplane")
	}
	return run.ClearEndpointPolicy(name)
}

// SetPrefixSet replaces a shared prefix set's membership.
func (e *Engine) SetPrefixSet(id uint32, prefixes []netip.Prefix) error {
	run := e.run.Load()
	if run == nil {
		return fmt.Errorf("no running dataplane")
	}
	return run.SetPrefixSet(id, prefixes)
}

// UpdatePrefixSet applies a membership delta to a shared prefix set.
func (e *Engine) UpdatePrefixSet(id uint32, add, remove []netip.Prefix) error {
	run := e.run.Load()
	if run == nil {
		return fmt.Errorf("no running dataplane")
	}
	return run.UpdatePrefixSet(id, add, remove)
}

// DeletePrefixSet removes a shared prefix set.
func (e *Engine) DeletePrefixSet(id uint32) error {
	run := e.run.Load()
	if run == nil {
		return fmt.Errorf("no running dataplane")
	}
	run.DeletePrefixSet(id)
	return nil
}

// PrefixSets lists the shared prefix sets.
func (e *Engine) PrefixSets() []dataplane.PrefixSetInfo {
	run := e.run.Load()
	if run == nil {
		return nil
	}
	return run.PrefixSets()
}

// SetKubernetesServices pushes the k8s service overlay to the runner (called
// by the k8s subsystem on Services/EndpointSlices changes). Level-triggered:
// the full desired set each time.
func (e *Engine) SetKubernetesServices(svcs []runner.ServiceVIP) {
	e.mu.Lock()
	run := e.run.Load()
	e.k8sSvcs = svcs // remembered for replay after a config-driven runner restart
	e.mu.Unlock()
	if run != nil {
		run.SetLBServices(svcs)
	}
}

// EphemeralPorts lists attached ports with their live ids.
func (e *Engine) EphemeralPorts() []EphemeralPortInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	run := e.run.Load()
	var out []EphemeralPortInfo
	if run == nil {
		return out
	}
	live := run.EphemeralPorts()
	for name, spec := range e.ephPorts {
		info := EphemeralPortInfo{EphemeralPortSpec: spec}
		if ids, ok := live[name]; ok {
			info.Port, info.IfID = ids.Port, ids.IfID
		}
		info.setOffloads(run)
		out = append(out, info)
	}
	return out
}

// replayEphemeralPorts re-attaches every registered port onto a fresh runner
// (called from restartRunner, under e.mu). A port whose interface vanished
// while the runner restarted (e.g. a pod deleted mid-commit) is dropped from
// the registry — the owning agent reconciles on its next pass.
//
// The fresh runner knows no NetworkPolicy. With the policy reconciler
// running, endpoint ports come back held (deny-all) and are handed to it, so
// a pod does not forward unfiltered between this replay and the reconciler's
// next pass.
func (e *Engine) replayEphemeralPorts(run *runner.Runner) {
	np := e.netpolForHoldLocked()
	var held []string
	dropped := false
	for name, spec := range e.ephPorts {
		rs := spec.toRunner()
		rs.Hold = np != nil && spec.EndpointIP.Is4()
		if _, _, _, err := attachPort(run, spec.Name, rs); err != nil {
			delete(e.ephPorts, name)
			delete(e.ephIfIndex, name)
			dropped = true
			continue
		}
		warnOffloadsStranded(run, name)
		if rs.Hold {
			held = append(held, name)
		}
	}
	if dropped {
		e.savePortsLocked()
	}
	if np != nil {
		np.Hold(held)
	}
}

// netpolForHoldLocked returns the NetworkPolicy reconciler when it is running
// and will therefore open a port attached under the deny-all hold; nil when
// nothing would (no Kubernetes, or its first sync has not finished). Caller
// holds e.mu.
func (e *Engine) netpolForHoldLocked() *netpolRecon {
	if np := e.netpolLocked(); np != nil && np.started.Load() {
		return np
	}
	return nil
}

// netpolLocked returns the NetworkPolicy reconciler, nil without Kubernetes.
// Caller holds e.mu.
func (e *Engine) netpolLocked() *netpolRecon {
	if e.k8s == nil {
		return nil
	}
	return e.k8s.netpol.Load()
}
