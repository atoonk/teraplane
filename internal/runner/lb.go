package runner

// Load-balancer plumbing: build the `lb4` feature from config, resolve the VIP
// program into the dataplane identifier space (each backend -> its egress
// interface), and push it to workers at boot (program) and live (SetLB / the
// API-driven SetLBBackends via the mailbox). The effective backend set of a VIP
// is its static config seeds plus the live backends the external health agent
// pushes over the API (docs/DESIGN-LB.md, P2).

import (
	"bytes"
	"fmt"
	"net/netip"
	"sort"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// LBBackendEntry is one API-driven backend (address + weight). The engine's
// health-agent store merges all agents' entries per VIP and hands them here.
type LBBackendEntry struct {
	Address netip.Addr
	Weight  uint16
}

// ServiceVIP is a fully-specified Kubernetes service (ClusterIP/NodePort)
// pushed live by the k8s subsystem: a DNAT VIP with per-backend targetPorts
// (docs/DESIGN-K8S-CNI.md M1b). These merge into the LBConfig alongside any
// config VIPs, runtime-managed (no config commit / port restart).
type ServiceVIP struct {
	Addr     netip.Addr
	Port     uint16
	Proto    uint8 // protoTCP / protoUDP
	Backends []ServiceBackend
}

// ServiceBackend is one endpoint of a service.
type ServiceBackend struct {
	Addr       netip.Addr
	TargetPort uint16
	Weight     uint16
}

// lbFeature returns the lb4 pre-lookup feature when a load balancer is
// configured, so the node is present only when needed.
func lbFeature(cfg *config.Config) []dataplane.Feature {
	if v4, _ := cfg.LBNodes(); !v4 {
		return nil
	}
	return []dataplane.Feature{dataplane.LBFeature()}
}

// lbRevFeature returns the lb4-rev node (DNAT reverse) whenever lb4 is
// present; it is appended AFTER endpoint-policy in the chain.
func lbRevFeature(cfg *config.Config) []dataplane.Feature {
	if v4, _ := cfg.LBNodes(); !v4 {
		return nil
	}
	return []dataplane.Feature{dataplane.LBRevFeature()}
}

// lbFeature6 returns the lb6 pre-lookup feature when a v6 VIP is configured.
func lbFeature6(cfg *config.Config) []dataplane.Feature {
	if _, v6 := cfg.LBNodes(); v6 {
		return []dataplane.Feature{dataplane.LBFeature6()}
	}
	return nil
}

// buildLBConfig resolves the cached config VIPs + API backend overlay into the
// dataplane's LBConfig: each VIP's backends are its static seeds plus the
// agent-pushed set, each resolved to its egress interface.
func (r *Runner) buildLBConfig() dataplane.LBConfig {
	r.mapMu.RLock()
	cfg, api, svcs := r.lbCfg, r.lbAPI, r.lbSvcs
	r.mapMu.RUnlock()
	if r.lbAfterSnapshot != nil {
		r.lbAfterSnapshot()
	}
	nCfgVIPs := 0
	if cfg != nil {
		nCfgVIPs = len(cfg.LoadBalancer.VIPs)
	}
	if nCfgVIPs == 0 && len(svcs) == 0 {
		return dataplane.LBConfig{}
	}
	var lc dataplane.LBConfig
	names := make([]string, 0, nCfgVIPs)
	if cfg != nil {
		for n := range cfg.LoadBalancer.VIPs {
			names = append(names, n)
		}
	}
	sort.Strings(names)

	for _, name := range names {
		v := cfg.LoadBalancer.VIPs[name]
		if !v.Address.Is4() {
			continue // IPv6 VIPs are handled by buildLBConfig6
		}
		mode := dataplane.LBModeDSRL2
		var encapSrc uint32
		switch v.Mode {
		case "dsr-encap":
			mode = dataplane.LBModeDSREncap
			if v.EncapSource.IsValid() {
				encapSrc = be32(v.EncapSource)
			}
		case "dnat":
			mode = dataplane.LBModeDNAT
		}
		vc := dataplane.LBVIPConfig{
			Addr: be32(v.Address), Proto: protoNum(v.Protocol), Port: v.Port,
			Mode: mode, EncapSrc: encapSrc,
		}
		seen := map[uint32]bool{}
		add := func(addr netip.Addr, weight uint16) {
			if !addr.Is4() || seen[be32(addr)] {
				return
			}
			var ifID uint16
			if mode == dataplane.LBModeDSRL2 {
				// DSR-L2 needs the backend on a connected subnet (MAC rewrite on that
				// segment). DSR-encap and DNAT reach the backend by routing (the outer
				// packet / the rewritten dst), so no on-link requirement.
				id, ok := r.lbBackendIf(cfg, addr)
				if !ok {
					return
				}
				ifID = id
			}
			seen[be32(addr)] = true
			vc.Backends = append(vc.Backends, dataplane.LBBackendConfig{Addr: be32(addr), Weight: weight, IfID: ifID})
		}
		// The API overlay OVERRIDES the static seeds when an agent has synced
		// this VIP, so you can bootstrap from config then hand authoritative
		// control to the health agent (which can then remove a seeded backend
		// that has gone unhealthy). With no agent for this VIP, the static
		// config seeds stand on their own (static-only / bootstrap).
		if bes := api[name]; len(bes) > 0 {
			for _, b := range bes {
				add(b.Address, b.Weight)
			}
		} else {
			for _, b := range v.Backends {
				add(b.Address, b.Weight)
			}
		}
		sortLBBackends(vc.Backends)
		lc.VIPs = append(lc.VIPs, vc)
	}
	// Kubernetes services: DNAT VIPs with per-backend targetPorts, pushed live.
	for _, s := range svcs {
		if !s.Addr.Is4() {
			continue
		}
		vc := dataplane.LBVIPConfig{
			Addr: be32(s.Addr), Proto: s.Proto, Port: s.Port, Mode: dataplane.LBModeDNAT,
		}
		seen := map[uint32]bool{}
		for _, b := range s.Backends {
			if !b.Addr.Is4() || seen[be32(b.Addr)] {
				continue
			}
			w := b.Weight
			if w == 0 {
				w = 1
			}
			seen[be32(b.Addr)] = true
			vc.Backends = append(vc.Backends, dataplane.LBBackendConfig{
				Addr: be32(b.Addr), Port: b.TargetPort, Weight: w})
		}
		sortLBBackends(vc.Backends)
		lc.VIPs = append(lc.VIPs, vc)
	}
	return lc
}

// buildLBConfig6 is the IPv6 twin of buildLBConfig: it resolves the v6 VIPs
// (DSR-L2 only for now) and their backend overlay into an LBConfig6.
func (r *Runner) buildLBConfig6() dataplane.LBConfig6 {
	r.mapMu.RLock()
	cfg, api := r.lbCfg, r.lbAPI
	r.mapMu.RUnlock()
	if cfg == nil || len(cfg.LoadBalancer.VIPs) == 0 {
		return dataplane.LBConfig6{}
	}
	names := make([]string, 0, len(cfg.LoadBalancer.VIPs))
	for n := range cfg.LoadBalancer.VIPs {
		names = append(names, n)
	}
	sort.Strings(names)

	var lc dataplane.LBConfig6
	for _, name := range names {
		v := cfg.LoadBalancer.VIPs[name]
		if !v.Address.Is6() || v.Address.Is4() {
			continue // IPv4 VIPs are handled by buildLBConfig
		}
		vc := dataplane.LBVIPConfig6{
			Addr: dataplane.IP6(v.Address.As16()), Proto: protoNum(v.Protocol),
			Port: v.Port, Mode: dataplane.LBModeDSRL2,
		}
		seen := map[netip.Addr]bool{}
		add := func(addr netip.Addr, weight uint16) {
			if !addr.Is6() || addr.Is4() || seen[addr] {
				return
			}
			ifID, ok := r.lbBackendIf(cfg, addr) // DSR-L2 needs the backend on-link
			if !ok {
				return
			}
			seen[addr] = true
			vc.Backends = append(vc.Backends, dataplane.LBBackendConfig6{
				Addr: dataplane.IP6(addr.As16()), Weight: weight, IfID: ifID})
		}
		// API overlay overrides static seeds when present (see buildLBConfig).
		if bes := api[name]; len(bes) > 0 {
			for _, b := range bes {
				add(b.Address, b.Weight)
			}
		} else {
			for _, b := range v.Backends {
				add(b.Address, b.Weight)
			}
		}
		sortLBBackends6(vc.Backends)
		lc.VIPs = append(lc.VIPs, vc)
	}
	return lc
}

// sortLBBackends puts a VIP's backends in a canonical (address) order. The
// resolved program is compared against the last one pushed to decide whether a
// re-program is needed at all, and the Maglev table's slot assignment depends
// on backend ORDER — so an unordered source (the engine merges every health
// agent's set by map iteration) would otherwise reshuffle the table on every
// sync and defeat the comparison. Selection itself is keyed on the backend
// address, so ordering changes nothing an operator can observe.
func sortLBBackends(bes []dataplane.LBBackendConfig) {
	sort.Slice(bes, func(i, j int) bool { return bes[i].Addr < bes[j].Addr })
}

// sortLBBackends6 is the IPv6 twin of sortLBBackends.
func sortLBBackends6(bes []dataplane.LBBackendConfig6) {
	sort.Slice(bes, func(i, j int) bool { return bytes.Compare(bes[i].Addr[:], bes[j].Addr[:]) < 0 })
}

// attachLBStore gives a resolved program the shared DNAT reverse-session
// store when the program has a DNAT VIP, making the store if there is none.
//
// The question is asked of the program that is about to be pushed, and of
// nothing else. The runner's desired state can give another answer than the
// program was built from: a Service that a backend refresh has resolved
// into the program can be gone from the desired state a moment later. A
// program that goes out with DNAT VIPs and no store makes each worker use a
// private one: not shared between workers, not bound by the configured
// limit, and never expired.
//
// A Kubernetes Service is a DNAT VIP like any other: on a node whose VIPs
// all come from Kubernetes the store exists for those.
func (r *Runner) attachLBStore(lc *dataplane.LBConfig) {
	if !lc.HasDNAT() {
		return
	}
	r.mapMu.Lock()
	if r.lbDNATStore == nil {
		r.lbDNATStore = r.newDNATStore()
	}
	lc.DNATStore = r.lbDNATStore
	r.mapMu.Unlock()
}

// retireLBStore lets go of the shared store once the program every worker
// runs no longer uses it: lc is that program, and the fan-out that installed
// it has completed, so no worker can add to the store's counters any more.
// A store that a later DNAT VIP needs is made anew, empty: a VIP configured
// later does not start on the sessions of one that was removed.
func (r *Runner) retireLBStore(lc *dataplane.LBConfig) {
	if lc.DNATStore != nil {
		return
	}
	// Most pushes without DNAT have no store to retire, and need not wait
	// for the expiry timer. Whether there is one cannot change under this
	// look: the store is made and let go of only by a push, and pushes do
	// not run at the same time.
	r.mapMu.Lock()
	none := r.lbDNATStore == nil
	r.mapMu.Unlock()
	if none {
		return
	}
	// An expiry tick that took the store before this point finishes first:
	// what it removes is in the snapshot. A tick after it finds no store.
	r.sessExpMu.Lock()
	defer r.sessExpMu.Unlock()
	r.mapMu.Lock()
	defer r.mapMu.Unlock()
	if r.lbDNATStore != nil {
		r.retireDNATStore(r.lbDNATStore)
		r.lbDNATStore = nil
	}
}

// lbBackendIf finds the interface (main or VLAN subinterface) on whose connected
// subnet a backend address sits, so a DSR-L2 adjacency can egress it.
func (r *Runner) lbBackendIf(cfg *config.Config, backend netip.Addr) (uint16, bool) {
	for name, ifc := range cfg.Interfaces {
		for _, p := range ifc.Addrs {
			if p.Contains(backend) {
				return r.IfID(config.LogicalIf{Device: name})
			}
		}
		for vid, sub := range ifc.VLANs {
			for _, p := range sub.Addrs {
				if p.Contains(backend) {
					return r.IfID(config.LogicalIf{Device: name, VLAN: vid})
				}
			}
		}
	}
	return 0, false
}

// RestartCost says what a port restart takes with it on this runner, for the
// plan line of a change that needs one: "all ports, 1200 flows, 40 NAT
// sessions". Every port goes dark because the whole runner is rebuilt; the
// counts are the state the new workers will not have. A table that is not
// configured is left out rather than reported as zero.
func (r *Runner) RestartCost() string {
	flows, sessions := int64(-1), int64(-1)
	if f := r.flows.Load(); f != nil {
		flows = int64(f.Stats().Active)
	}
	if st := r.natCGStore; st != nil {
		sessions = int64(st.Stats().Active)
	}
	return restartCost(flows, sessions)
}

// restartCost renders RestartCost. A negative count is a table that is not
// configured. One of something is singular: the line is read by a person
// deciding whether to commit, and "1 flows" reads as a bug in the count.
func restartCost(flows, sessions int64) string {
	s := "all ports"
	if flows >= 0 {
		s += ", " + countOf(flows, "flow")
	}
	if sessions >= 0 {
		s += ", " + countOf(sessions, "NAT session")
	}
	return s
}

func countOf(n int64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// SetLB caches the config and re-pushes the merged LB program (live path: config
// commit, revert). The boot path calls dp.SetLB(buildLBConfig()) directly.
//
// It also switches the balancer nodes to match the config: the first VIP of a
// family puts lb4 with lb4-rev, or lb6, on the input arc and the last one
// takes them off, in the same worker command as the program. Only this entry
// point does: the backend and service overlays (SetLBBackends, SetLBServices)
// re-push from the cached config and leave the nodes where the last commit
// put them.
func (r *Runner) SetLB(cfg *config.Config) {
	r.mapMu.Lock()
	r.lbCfg = cfg
	r.mapMu.Unlock()
	v4, v6 := cfg.LBNodes()
	r.pushLB(func(dp *dataplane.Dataplane) { switchLBFeatures(dp, v4, v6) })
}

// switchLBFeatures puts the balancer nodes on their arcs or takes them off.
// The rule is config.LBNodes, the one Start builds the arcs from (lbFeature,
// lbRevFeature, lbFeature6).
func switchLBFeatures(dp *dataplane.Dataplane, v4, v6 bool) {
	dp.SetFeature("lb4", v4)
	dp.SetFeature("lb4-rev", v4)
	dp.SetFeature("lb6", v6)
}

// pushLB rebuilds both the v4 and v6 LB programs from the cached config + API
// overlay and fans them out to every worker — unless the resolved program is
// field-for-field what the workers are already running, in which case there is
// nothing to do. An external health agent re-syncs its backend set on every
// probe interval (once a second is normal), and each of those syncs used to
// rebuild every worker's Maglev table (65537 slots per VIP) and churn the
// backend adjacency refcounts for no change at all.
//
// lbPushMu serialises build-compare-push as one unit: two callers racing here
// (a health agent sync against a k8s service update) could otherwise push in
// the opposite order to the one they built in and leave the cache describing a
// program the workers are not running.
//
// with, when not nil, runs on each worker in the same command as the program
// (SetLB's node switch). A push that carries one is a config commit and always
// goes out; the short cut is for the overlays, which pass nil.
func (r *Runner) pushLB(with Command) {
	r.lbPushMu.Lock()
	defer r.lbPushMu.Unlock()
	lc := r.buildLBConfig()
	r.attachLBStore(&lc)
	lc6 := r.buildLBConfig6()
	if with == nil && r.lbPushed != nil && lbConfigEqual(*r.lbPushed, lc) &&
		r.lbPushed6 != nil && lbConfig6Equal(*r.lbPushed6, lc6) {
		return // identical program: the workers already run it
	}
	// The Maglev tables are built here, once, and shared: the workers only
	// swap pointers. Built inside dp.SetLB they cost every worker a forwarding
	// stall of 0.4 ms per VIP on any change to any VIP.
	r.lbTables.Fill(&lc, &lc6)
	if r.lbBeforeFanout != nil {
		r.lbBeforeFanout()
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.SetLB(lc)
		dp.SetLB6(lc6)
		if with != nil {
			with(dp)
		}
	})
	r.lbTables.Sweep()
	r.lbPushed, r.lbPushed6 = &lc, &lc6
	// Only now, with every worker on the new program, is a store the
	// program does not use out of use.
	r.retireLBStore(&lc)
}

// lbConfigEqual reports whether two resolved v4 LB programs are identical.
// Field-by-field rather than reflect.DeepEqual: DNATStore is a live shared
// object (mutex and session map) and must be compared by identity — the same
// store means the same generation, not the same contents.
func lbConfigEqual(a, b dataplane.LBConfig) bool {
	if a.DNATStore != b.DNATStore || len(a.VIPs) != len(b.VIPs) {
		return false
	}
	for i := range a.VIPs {
		x, y := a.VIPs[i], b.VIPs[i]
		if x.Addr != y.Addr || x.Proto != y.Proto || x.Port != y.Port ||
			x.Mode != y.Mode || x.EncapSrc != y.EncapSrc || len(x.Backends) != len(y.Backends) {
			return false
		}
		for j := range x.Backends {
			if x.Backends[j] != y.Backends[j] { // comparable struct: addr, port, weight, ifID
				return false
			}
		}
	}
	return true
}

// lbConfig6Equal is the IPv6 twin of lbConfigEqual.
func lbConfig6Equal(a, b dataplane.LBConfig6) bool {
	if len(a.VIPs) != len(b.VIPs) {
		return false
	}
	for i := range a.VIPs {
		x, y := a.VIPs[i], b.VIPs[i]
		if x.Addr != y.Addr || x.Proto != y.Proto || x.Port != y.Port ||
			x.Mode != y.Mode || len(x.Backends) != len(y.Backends) {
			return false
		}
		for j := range x.Backends {
			if x.Backends[j] != y.Backends[j] {
				return false
			}
		}
	}
	return true
}

// SetLBBackends replaces the API backend overlay (all agents merged, keyed by
// VIP name) and re-pushes. Called by the engine when a health agent syncs,
// unregisters, or a lease expires, and once after a port restart.
func (r *Runner) SetLBBackends(api map[string][]LBBackendEntry) {
	r.mapMu.Lock()
	r.lbAPI = api
	r.mapMu.Unlock()
	r.pushLB(nil)
}

// SetLBServices replaces the Kubernetes service overlay and re-pushes. Called
// by the k8s subsystem on every Services/EndpointSlices change (level-
// triggered: the full desired set each time). A Maglev table rebuild per VIP
// runs on the worker; fine at service scale.
func (r *Runner) SetLBServices(svcs []ServiceVIP) {
	r.mapMu.Lock()
	r.lbSvcs = svcs
	r.mapMu.Unlock()
	r.pushLB(nil)
}

// LBVIPSnap / LBBackendSnap are one VIP's observability snapshot (per-backend
// forward counters summed across workers), for `show loadbalancer`.
type LBVIPSnap struct {
	Name     string
	Addr     string
	Proto    uint8
	Port     uint16
	Mode     uint8
	Family   uint8
	Backends []LBBackendSnap
}

type LBBackendSnap struct {
	Addr   string
	Weight uint16
	Pkts   uint64
	Bytes  uint64
}

// LBStats fans the per-worker LB counters out across workers and sums them by
// (vip, backend), then resolves each VIP's config name. Mirrors NATRules.
func (r *Runner) LBStats() []LBVIPSnap {
	per := make([][]dataplane.LBVIPStat, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.LBStats() })

	type vkey struct {
		addr  string
		proto uint8
		port  uint16
	}
	sum := map[vkey]*LBVIPSnap{}
	var order []vkey
	for _, list := range per {
		for _, v := range list {
			vk := vkey{v.Addr, v.Proto, v.Port}
			s := sum[vk]
			if s == nil {
				s = &LBVIPSnap{Addr: v.Addr, Proto: v.Proto, Port: v.Port, Mode: v.Mode, Family: v.Family}
				sum[vk] = s
				order = append(order, vk)
			}
			for _, b := range v.Backends {
				found := false
				for i := range s.Backends {
					if s.Backends[i].Addr == b.Addr {
						s.Backends[i].Pkts += b.Pkts
						s.Backends[i].Bytes += b.Bytes
						found = true
						break
					}
				}
				if !found {
					s.Backends = append(s.Backends, LBBackendSnap{
						Addr: b.Addr, Weight: b.Weight, Pkts: b.Pkts, Bytes: b.Bytes})
				}
			}
		}
	}

	r.mapMu.RLock()
	cfg := r.lbCfg
	r.mapMu.RUnlock()
	names := map[vkey]string{}
	if cfg != nil {
		for name, vp := range cfg.LoadBalancer.VIPs {
			names[vkey{vp.Address.String(), protoNum(vp.Protocol), vp.Port}] = name
		}
	}

	out := make([]LBVIPSnap, 0, len(order))
	for _, vk := range order {
		s := sum[vk]
		s.Name = names[vk]
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr != out[j].Addr {
			return out[i].Addr < out[j].Addr
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// LBConfig returns the configuration the load-balancer program was last built
// from: what boot or the latest SetLB handed over. Nil before either.
func (r *Runner) LBConfig() *config.Config {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	return r.lbCfg
}

// LBEffectiveBackends returns the current API backend overlay (VIP name -> the
// live backends the health agents have pushed). For the state API and tests.
func (r *Runner) LBEffectiveBackends() map[string][]LBBackendEntry {
	r.mapMu.RLock()
	defer r.mapMu.RUnlock()
	out := make(map[string][]LBBackendEntry, len(r.lbAPI))
	for vip, bes := range r.lbAPI {
		out[vip] = append([]LBBackendEntry(nil), bes...)
	}
	return out
}
