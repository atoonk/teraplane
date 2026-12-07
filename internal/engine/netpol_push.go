package engine

// NetworkPolicy diff-pusher (docs/DESIGN-K8S-NETPOL.md P3): the stateful half
// of the watch-side. It owns what the pure compiler deliberately does not:
// selector-key -> prefix-set-ID allocation (stable for a selector's lifetime)
// and the diff between desired and pushed state. Reconciliation is
// LEVEL-TRIGGERED: informer events only kick a recompute of the full desired
// state; the pusher then emits the MINIMAL generic mutations:
//
//   - set membership changed        -> UpdatePrefixSet (delta; no program touched)
//   - program structure changed     -> SetEndpointPolicy (that pod only)
//   - pod no longer policy-selected -> ClearEndpointPolicy
//   - selector no longer referenced -> DeletePrefixSet (after programs updated)
//
// Object ownership: the compiler owns "what should exist" (from Kubernetes),
// the pusher owns "what was pushed" (IDs + last-applied state), the dataplane
// owns nothing Kubernetes. A pod's PORT is owned by the CNI lifecycle; the
// pusher only decorates existing ports, keyed by pod IP -> port name, and a
// pod whose port has not been attached yet is simply retried on the next
// reconcile (the port-attach path kicks one).
//
// Fail-static: a push error leaves the pushed-state entry unrecorded so the
// next reconcile retries; nothing is ever cleared on failure. After a runner
// restart, invalidate() forgets all pushed state so the next reconcile
// re-pushes everything onto the fresh workers (ports themselves are replayed
// by the ephemeral-port registry first).

import (
	"log/slog"
	"net/netip"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"

	"github.com/atoonk/teraplane/internal/runner"
)

// polTarget is the generic dataplane surface the pusher drives (the Engine
// in production; a recorder in tests).
type polTarget interface {
	SetEndpointPolicy(name string, spec runner.EndpointPolicySpec) error
	ClearEndpointPolicy(name string) error
	SetPrefixSet(id uint32, prefixes []netip.Prefix) error
	UpdatePrefixSet(id uint32, add, remove []netip.Prefix) error
	DeletePrefixSet(id uint32) error
}

type netpolPusher struct {
	target  polTarget
	portsOf func() map[netip.Addr]string // pod IP -> ephemeral port name (CNI-owned)
	hostGW  netip.Prefix                 // node-source allowance, rides every program

	ids    map[selKey]uint32
	nextID uint32

	pushedSets  map[selKey]map[netip.Prefix]struct{}
	pushedProgs map[string]runner.EndpointPolicySpec // by port name
}

func newNetpolPusher(target polTarget, portsOf func() map[netip.Addr]string, hostGW netip.Prefix) *netpolPusher {
	return &netpolPusher{target: target, portsOf: portsOf, hostGW: hostGW,
		ids: map[selKey]uint32{}, nextID: 1,
		pushedSets: map[selKey]map[netip.Prefix]struct{}{}, pushedProgs: map[string]runner.EndpointPolicySpec{}}
}

// invalidate forgets pushed state (runner restarted: fresh workers know
// nothing). IDs are kept so programs and sets re-pair identically.
func (p *netpolPusher) invalidate() {
	p.pushedSets = map[selKey]map[netip.Prefix]struct{}{}
	p.pushedProgs = map[string]runner.EndpointPolicySpec{}
}

// hold records ports that were attached under the deny-all hold
// (runner.PortSpec.Hold) as carrying exactly that, so the next apply replaces
// it with the pod's programs or, for a pod no policy selects, clears it.
func (p *netpolPusher) hold(names []string) {
	for _, n := range names {
		p.pushedProgs[n] = heldPolicy
	}
}

// apply reconciles desired state onto the dataplane; returns the number of
// mutations pushed (observability + tests).
func (p *netpolPusher) apply(d *npDesired) int {
	muts := 0

	// 1. sets first (auto-vivify makes order safe, but sets-before-programs
	// means a new program never briefly matches an empty set)
	for key, members := range d.sets {
		id := p.ids[key]
		if id == 0 {
			id = p.nextID
			p.nextID++
			p.ids[key] = id
		}
		want := map[netip.Prefix]struct{}{}
		for _, m := range members {
			want[m] = struct{}{}
		}
		have, existed := p.pushedSets[key]
		if !existed {
			if err := p.target.SetPrefixSet(id, members); err != nil {
				continue // fail-static: retry next reconcile
			}
			p.pushedSets[key] = want
			muts++
			continue
		}
		var add, rm []netip.Prefix
		for m := range want {
			if _, ok := have[m]; !ok {
				add = append(add, m)
			}
		}
		for m := range have {
			if _, ok := want[m]; !ok {
				rm = append(rm, m)
			}
		}
		if len(add) == 0 && len(rm) == 0 {
			continue
		}
		sortPrefixes(add)
		sortPrefixes(rm)
		if err := p.target.UpdatePrefixSet(p.ids[key], add, rm); err != nil {
			continue
		}
		p.pushedSets[key] = want
		muts++
	}

	// 2. programs: minimal per-pod swaps
	ports := p.portsOf()
	desiredPorts := map[string]bool{}
	for ip, progs := range d.progs {
		port, ok := ports[ip]
		if !ok {
			continue // port not attached yet; the attach path kicks a reconcile
		}
		desiredPorts[port] = true
		spec := p.buildSpec(progs)
		if have, ok := p.pushedProgs[port]; ok && reflect.DeepEqual(have, spec) {
			continue
		}
		if err := p.target.SetEndpointPolicy(port, spec); err != nil {
			continue // port raced away or transient; retry next reconcile
		}
		p.pushedProgs[port] = spec
		muts++
	}

	// 3. pods no longer selected by any policy: back to default-allow
	live := map[string]bool{}
	for _, name := range ports {
		live[name] = true
	}
	for port := range p.pushedProgs {
		if desiredPorts[port] {
			continue
		}
		if live[port] {
			if err := p.target.ClearEndpointPolicy(port); err == nil {
				muts++
			}
		}
		// port gone entirely: DetachPort already cleared the dataplane
		delete(p.pushedProgs, port)
	}

	// 4. selectors nothing references anymore
	for key := range p.pushedSets {
		if _, ok := d.sets[key]; ok {
			continue
		}
		if err := p.target.DeletePrefixSet(p.ids[key]); err == nil {
			muts++
		}
		delete(p.pushedSets, key)
		delete(p.ids, key)
	}
	return muts
}

// buildSpec renders one pod's desired programs as the runner's generic spec,
// resolving selector keys to allocated set IDs. Rule order is already
// deterministic (compiler sorts policies), so DeepEqual is a stable diff.
func (p *netpolPusher) buildSpec(progs *npPodProgs) runner.EndpointPolicySpec {
	spec := runner.EndpointPolicySpec{HostGW: p.hostGW,
		HasIngress: progs.ingress.selected, HasEgress: progs.egress.selected}
	spec.Ingress = p.buildRules(progs.ingress.rules)
	spec.Egress = p.buildRules(progs.egress.rules)
	return spec
}

func (p *netpolPusher) buildRules(rules []npRule) []runner.EndpointPolicyRule {
	if len(rules) == 0 {
		return nil
	}
	out := make([]runner.EndpointPolicyRule, len(rules))
	for i, r := range rules {
		out[i] = runner.EndpointPolicyRule{Proto: r.proto, PortLo: r.portLo, PortHi: r.portHi}
		if r.peerKey != "" {
			out[i].PeerSet = p.ids[r.peerKey]
		} else {
			out[i].Peer = r.peerInline
		}
	}
	return out
}

// sortedSetIDs is a small observability helper (show kubernetes policy).
func (p *netpolPusher) sortedSetIDs() []uint32 {
	out := make([]uint32, 0, len(p.ids))
	for _, id := range p.ids {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// netpolRecon is the reconcile loop: informer events (and port attach/detach,
// and runner restarts) KICK it; it recomputes the full desired state from the
// listers and lets the pusher emit the minimal diff. The pusher is touched
// ONLY by this goroutine — invalidation from the engine (which may hold its
// own mutex mid-commit) is an atomic flag, never a cross-goroutine lock.
type netpolRecon struct {
	kick     chan struct{}
	stop     chan struct{}
	invalid  atomic.Bool
	started  atomic.Bool // run() is going: a held port will be picked up
	holdMu   sync.Mutex
	held     []string // ports attached under the deny-all hold since the last pass
	log      *slog.Logger
	nodeName string

	pols   npLister
	pusher *netpolPusher

	// reconciles counts completed passes (observability + tests-on-live).
	reconciles atomic.Uint64
}

// npLister abstracts the three listers (fake-able in tests).
type npLister interface {
	Policies() []*netv1.NetworkPolicy
	Pods() []*corev1.Pod
	Namespaces() []*corev1.Namespace
}

func newNetpolRecon(l npLister, pusher *netpolPusher, nodeName string, log *slog.Logger) *netpolRecon {
	return &netpolRecon{kick: make(chan struct{}, 1), stop: make(chan struct{}),
		log: log, nodeName: nodeName, pols: l, pusher: pusher}
}

// Kick schedules a reconcile (level-triggered; events are only signals).
func (r *netpolRecon) Kick() {
	select {
	case r.kick <- struct{}{}:
	default:
	}
}

// Invalidate forgets pushed state (runner restarted) and kicks. Lock-free by
// design: safe to call while the engine holds its commit mutex.
func (r *netpolRecon) Invalidate() {
	r.invalid.Store(true)
	r.Kick()
}

// Hold hands over ports that were attached under the deny-all hold, and
// kicks. Like Invalidate it never touches the pusher from the caller's
// goroutine, so it is safe under the engine's commit mutex.
func (r *netpolRecon) Hold(names []string) {
	if len(names) > 0 {
		r.holdMu.Lock()
		r.held = append(r.held, names...)
		r.holdMu.Unlock()
	}
	r.Kick()
}

func (r *netpolRecon) takeHeld() []string {
	r.holdMu.Lock()
	defer r.holdMu.Unlock()
	h := r.held
	r.held = nil
	return h
}

func (r *netpolRecon) run() {
	r.started.Store(true)
	for {
		select {
		case <-r.stop:
			return
		case <-r.kick:
		}
		// coalesce event storms (resyncs, deployment scale) into one pass
		time.Sleep(50 * time.Millisecond)
		select {
		case <-r.kick:
		default:
		}
		if r.invalid.Swap(false) {
			r.pusher.invalidate()
		}
		// after the invalidate: a runner restart both forgets what was pushed
		// and re-attaches its ports held
		r.pusher.hold(r.takeHeld())
		d := compileNetpol(r.pols.Policies(), r.pols.Pods(), r.pols.Namespaces(), r.nodeName)
		n := r.pusher.apply(d)
		r.reconciles.Add(1)
		if n > 0 && r.log != nil {
			r.log.Info("netpol: reconciled", "mutations", n,
				"sets", len(d.sets), "policied_pods", len(d.progs))
		}
	}
}
