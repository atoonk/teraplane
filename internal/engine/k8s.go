package engine

// Kubernetes subsystem (docs/DESIGN-K8S-CNI.md M1a): an engine-owned watcher
// (the bgp.go/lcp.go shape) that maintains the pod IDENTITY store - the
// substrate policy (M3) and observability (M4) build on. It watches Pods on
// THIS node and maps pod IP -> {namespace, name, labels, serviceAccount}.
//
// Design rules honored here:
//   - Fail-static: an apiserver outage changes nothing; the store keeps its
//     last-known contents (informers cache; no leases withdraw pod state on a
//     control-plane blip). Reconnect re-lists (level-triggered).
//   - Never block the datapath: this runs on its own goroutine; the dataplane
//     is untouched. A panic here is recovered and the watch restarts.
//   - The subsystem reaches the apiserver over the daemon's ordinary kernel
//     socket (the kubeconfig), never the dataplane service VIP (bootstrap).

import (
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	netv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	corev1listers "k8s.io/client-go/listers/core/v1"
	discoveryv1listers "k8s.io/client-go/listers/discovery/v1"
	netv1listers "k8s.io/client-go/listers/networking/v1"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/atoonk/teraplane/internal/runner"
)

// L4 protocol numbers (the dataplane's proto encoding).
const (
	protoTCP uint8 = 6
	protoUDP uint8 = 17
)

// PodIdentity is one pod's identity metadata.
type PodIdentity struct {
	IP             string
	Namespace      string
	Name           string
	Node           string
	ServiceAccount string
	Labels         map[string]string
}

type k8sManager struct {
	e        *Engine
	log      *slog.Logger
	nodeName string
	stop     chan struct{}

	// netpol is the NetworkPolicy reconciler (netpol.go / netpol_push.go);
	// nil until the watch is synced. Port attach/detach and runner restarts
	// kick it through the engine.
	// netpol is written by run (again after a panic restarts it) and read
	// under the engine's mutex by the attach and commit paths.
	netpol atomic.Pointer[netpolRecon]

	mu         sync.RWMutex
	byIP       map[string]PodIdentity
	connected  bool
	lastSync   time.Time
	syncedOnce bool
}

// StartKubernetes launches the pod-identity watcher against the given
// kubeconfig, filtered to nodeName. No-op wiring beyond the identity store in
// M1a (the CNI shim does the port attach). Safe to call once at boot.
func (e *Engine) StartKubernetes(kubeconfig, nodeName string, log *slog.Logger) error {
	cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	m := &k8sManager{
		e: e, log: log, nodeName: nodeName,
		stop: make(chan struct{}), byIP: map[string]PodIdentity{},
	}
	e.mu.Lock()
	e.k8s = m
	e.mu.Unlock()
	go m.run(cs)
	return nil
}

func (m *k8sManager) run(cs kubernetes.Interface) {
	defer func() {
		if r := recover(); r != nil {
			if m.log != nil {
				m.log.Error("k8s: watcher panicked, restarting", "panic", r)
			}
			time.Sleep(2 * time.Second)
			go m.run(cs) // fail-static: the store keeps its contents; retry the watch
		}
	}()

	// One cluster-wide factory. Pods must be cluster-wide since P3: policy
	// peer selectors match pods on OTHER nodes (their IPs populate the shared
	// prefix sets); Services/ClusterIPs were always cluster-wide.
	factory := informers.NewSharedInformerFactory(cs, 30*time.Second)
	svcLister := factory.Core().V1().Services().Lister()
	epLister := factory.Discovery().V1().EndpointSlices().Lister()
	podLister := factory.Core().V1().Pods().Lister()
	nsLister := factory.Core().V1().Namespaces().Lister()
	npLister := factory.Networking().V1().NetworkPolicies().Lister()
	svcInf := factory.Core().V1().Services().Informer()
	epInf := factory.Discovery().V1().EndpointSlices().Informer()
	podInf := factory.Core().V1().Pods().Informer()
	nsInf := factory.Core().V1().Namespaces().Informer()
	npInf := factory.Networking().V1().NetworkPolicies().Informer()

	// NetworkPolicy reconciler: events are SIGNALS to recompute desired state
	// (level-triggered), never imperative commands.
	np := newNetpolRecon(&cacheListers{pols: npLister, pods: podLister, nss: nsLister},
		newNetpolPusher(m.e, m.e.podPortMap, m.e.podHostGateway()), m.nodeName, m.log)
	m.netpol.Store(np)
	npKick := func(any) { np.Kick() }

	podInf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(o any) { m.upsert(o); npKick(o) },
		UpdateFunc: func(_, o any) { m.upsert(o); npKick(o) },
		DeleteFunc: func(o any) { m.delete(o); npKick(o) },
	})
	reconcile := func(any) { m.reconcileServices(svcLister, epLister) }
	h := cache.ResourceEventHandlerFuncs{
		AddFunc: func(o any) { reconcile(o) }, UpdateFunc: func(_, o any) { reconcile(o) },
		DeleteFunc: func(o any) { reconcile(o) },
	}
	svcInf.AddEventHandler(h)
	epInf.AddEventHandler(h)
	nph := cache.ResourceEventHandlerFuncs{
		AddFunc: npKick, UpdateFunc: func(_, o any) { npKick(o) }, DeleteFunc: npKick,
	}
	nsInf.AddEventHandler(nph)
	npInf.AddEventHandler(nph)

	factory.Start(m.stop)
	if cache.WaitForCacheSync(m.stop, podInf.HasSynced, svcInf.HasSynced, epInf.HasSynced,
		nsInf.HasSynced, npInf.HasSynced) {
		m.mu.Lock()
		m.connected, m.syncedOnce, m.lastSync = true, true, time.Now()
		m.mu.Unlock()
		m.reconcileServices(svcLister, epLister) // program the initial service set
		// Pods that were running when the daemon went down get their ports
		// back now: the Services they talk to are programmed, and the policy
		// pass that follows finds them held, not open.
		m.e.RestoreEphemeralPorts(np.Hold, m.log)
		go np.run()
		np.Kick() // initial policy reconcile
		if m.log != nil {
			m.log.Info("k8s: pod + service + policy watch synced", "node", m.nodeName)
		}
	}
	<-m.stop
}

// cacheListers adapts the informer listers to the reconciler's interface.
type cacheListers struct {
	pols netv1listers.NetworkPolicyLister
	pods corev1listers.PodLister
	nss  corev1listers.NamespaceLister
}

func (c *cacheListers) Policies() []*netv1.NetworkPolicy {
	out, _ := c.pols.List(labels.Everything())
	return out
}
func (c *cacheListers) Pods() []*corev1.Pod {
	out, _ := c.pods.List(labels.Everything())
	return out
}
func (c *cacheListers) Namespaces() []*corev1.Namespace {
	out, _ := c.nss.List(labels.Everything())
	return out
}

// reconcileServices rebuilds the full ServiceVIP set from Services +
// EndpointSlices and pushes it (level-triggered). ClusterIP services only in
// M1b (headless/ExternalName/LoadBalancer skipped). Each (service port,
// protocol) becomes one DNAT VIP; ready endpoints supply backends with the
// per-endpoint targetPort.
func (m *k8sManager) reconcileServices(svcLister corev1listers.ServiceLister, epLister discoveryv1listers.EndpointSliceLister) {
	svcs, err := svcLister.List(labels.Everything())
	if err != nil {
		return
	}
	var out []runner.ServiceVIP
	for _, svc := range svcs {
		clusterIP := svc.Spec.ClusterIP
		if clusterIP == "" || clusterIP == "None" || svc.Spec.Type == corev1.ServiceTypeExternalName {
			continue
		}
		vipAddr, err := netip.ParseAddr(clusterIP)
		if err != nil || !vipAddr.Is4() { // M1b: IPv4 ClusterIPs
			continue
		}
		// endpoint slices for this service (label kubernetes.io/service-name)
		sel := labels.SelectorFromSet(labels.Set{discoveryv1.LabelServiceName: svc.Name})
		slices, _ := epLister.EndpointSlices(svc.Namespace).List(sel)
		for _, sp := range svc.Spec.Ports {
			proto := protoOf(sp.Protocol)
			if proto == 0 || sp.Port <= 0 {
				continue
			}
			vip := runner.ServiceVIP{Addr: vipAddr, Port: uint16(sp.Port), Proto: proto}
			for _, sl := range slices {
				tp := endpointTargetPort(sl, sp) // resolve named/numeric targetPort
				if tp == 0 {
					continue
				}
				for _, ep := range sl.Endpoints {
					if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
						continue
					}
					for _, a := range ep.Addresses {
						ip, err := netip.ParseAddr(a)
						if err != nil || !ip.Is4() {
							continue
						}
						vip.Backends = append(vip.Backends, runner.ServiceBackend{Addr: ip, TargetPort: tp, Weight: 1})
					}
				}
			}
			out = append(out, vip)
		}
	}
	m.e.SetKubernetesServices(out)
	m.mu.Lock()
	m.lastSync = time.Now()
	m.mu.Unlock()
}

// endpointTargetPort resolves a service port to the concrete backend port in
// an EndpointSlice: match by the service port's name (named ports), or fall
// back to the service port's own number (or the sole slice port).
func endpointTargetPort(sl *discoveryv1.EndpointSlice, sp corev1.ServicePort) uint16 {
	for _, p := range sl.Ports {
		if p.Port == nil {
			continue
		}
		if sp.Name == "" || (p.Name != nil && *p.Name == sp.Name) {
			return uint16(*p.Port)
		}
	}
	// no named match: the service's targetPort as an int, else the port itself
	if sp.TargetPort.IntValue() > 0 {
		return uint16(sp.TargetPort.IntValue())
	}
	return uint16(sp.Port)
}

func protoOf(p corev1.Protocol) uint8 {
	switch p {
	case corev1.ProtocolTCP:
		return protoTCP
	case corev1.ProtocolUDP:
		return protoUDP
	}
	return 0
}

func podOf(o any) *corev1.Pod {
	if p, ok := o.(*corev1.Pod); ok {
		return p
	}
	if t, ok := o.(cache.DeletedFinalStateUnknown); ok {
		if p, ok := t.Obj.(*corev1.Pod); ok {
			return p
		}
	}
	return nil
}

func (m *k8sManager) upsert(o any) {
	p := podOf(o)
	if p == nil || p.Status.PodIP == "" || p.Spec.HostNetwork {
		return
	}
	if podFinished(p) {
		m.delete(p) // its IP is released and may already be another pod's
		return
	}
	id := PodIdentity{
		IP: p.Status.PodIP, Namespace: p.Namespace, Name: p.Name,
		Node: p.Spec.NodeName, ServiceAccount: p.Spec.ServiceAccountName, Labels: p.Labels,
	}
	m.mu.Lock()
	m.byIP[id.IP] = id
	m.lastSync = time.Now()
	m.mu.Unlock()
}

func (m *k8sManager) delete(o any) {
	p := podOf(o)
	if p == nil || p.Status.PodIP == "" {
		return
	}
	m.mu.Lock()
	// Only if the entry is still this pod's: a finished pod's deletion can
	// arrive after its IP was reassigned, and must not erase the new owner.
	if cur, ok := m.byIP[p.Status.PodIP]; ok && cur.Namespace == p.Namespace && cur.Name == p.Name {
		delete(m.byIP, p.Status.PodIP)
	}
	m.mu.Unlock()
}

// K8sState is the observable subsystem state (GET /v1/state/k8s).
type K8sState struct {
	Enabled      bool
	Connected    bool
	Node         string
	Pods         int
	LastSyncSecs int64
	Identities   []PodIdentity
}

// KubernetesState snapshots the identity store.
func (e *Engine) KubernetesState() K8sState {
	e.mu.Lock()
	m := e.k8s
	e.mu.Unlock()
	if m == nil {
		return K8sState{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := K8sState{Enabled: true, Connected: m.connected, Node: m.nodeName, Pods: len(m.byIP)}
	if !m.lastSync.IsZero() {
		st.LastSyncSecs = int64(time.Since(m.lastSync).Seconds())
	}
	for _, id := range m.byIP {
		st.Identities = append(st.Identities, id)
	}
	return st
}

// PodByIP resolves a pod IP to its identity (observability enrichment).
func (e *Engine) PodByIP(ip string) (PodIdentity, bool) {
	e.mu.Lock()
	m := e.k8s
	e.mu.Unlock()
	if m == nil {
		return PodIdentity{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.byIP[ip]
	return id, ok
}

// StopKubernetes stops the watcher (Engine.Close).
func (e *Engine) StopKubernetes() {
	if e.k8s != nil {
		if np := e.k8s.netpol.Load(); np != nil {
			close(np.stop)
		}
		close(e.k8s.stop)
	}
}

// kickNetpolLocked signals the policy reconciler (caller holds e.mu; the
// kick is non-blocking so this is deadlock-free by construction).
func (e *Engine) kickNetpolLocked() {
	if np := e.netpolLocked(); np != nil {
		np.Kick()
	}
}

// podPortMap maps pod IPs to their ephemeral port names (the compiler's join
// between a Kubernetes Pod and its CNI-attached dataplane port).
func (e *Engine) podPortMap() map[netip.Addr]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[netip.Addr]string, len(e.ephPorts))
	for name, spec := range e.ephPorts {
		if spec.EndpointIP.IsValid() {
			out[spec.EndpointIP] = name
		}
	}
	return out
}

// podHostGateway derives the node-source allowance subnet (kubelet probes):
// the connected subnet of the interface that carries the main-table default
// route (the host-gateway veth, 10.255.0.0/30 in the standard node shape).
func (e *Engine) podHostGateway() netip.Prefix {
	cfg := e.ActiveConfig().Effective
	var nh netip.Addr
	if t := cfg.Routing.Tables["main"]; t != nil {
		for pfx, r := range t.Routes {
			if pfx.Bits() == 0 && r.NextHop.IsValid() {
				nh = r.NextHop
				break
			}
		}
	}
	if !nh.IsValid() {
		return netip.Prefix{}
	}
	for _, ifc := range cfg.Interfaces {
		for _, a := range ifc.Addrs {
			if a.Contains(nh) {
				return a.Masked()
			}
		}
	}
	return netip.Prefix{}
}
