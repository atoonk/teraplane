package dataplane

// L4 load balancer (docs/DESIGN-LB.md). A Maglev-style consistent-hash selector
// that maps each flow's 5-tuple to a backend deterministically, with (almost) no
// per-flow state. It is a PRE-LOOKUP feature node `lb4` (sibling of nat44), not a
// FIB forwarding object, because a VIP is (address, protocol, port) and a FIB leaf
// keys on the destination address only — it cannot demux L4, run a flow-affinity
// cache before selection, DNAT, or punt non-service traffic to the local stack.
//
// P0: DSR-L2 (rewrite the destination MAC to the chosen backend; the destination
// IP stays the VIP, so the backend, which carries the VIP on a loopback, replies
// directly to the client and the balancer never sees the return). Stateless,
// static backends, no flow cache. Later phases add the flow cache (P1), the
// backend-sync API + external health agent (P2/P3), DSR-encap (P4), DNAT (P5),
// and IPv6 (P6).

import (
	"encoding/binary"
	"sync"
)

// maglevM is the Maglev lookup-table size. A prime so that for every skip in
// [1, maglevM-1], gcd(skip, maglevM) == 1 and each backend's (offset, skip)
// sequence is a full permutation of [0, maglevM) — the core Maglev requirement.
const maglevM = 65537

// Forwarding modes for a VIP.
const (
	LBModeDSRL2    uint8 = iota // dst MAC -> backend, dst IP stays the VIP (direct server return, L2)
	LBModeDSREncap              // IP-in-IP encapsulate to the backend (DSR across subnets)
	LBModeDNAT                  // rewrite dst to the backend; un-DNAT the return (stateful, unmodified backends)
)

// maglev hash salts: two independent hashes of a backend's identity give the
// permutation's offset and skip.
const (
	maglevSaltOffset = 0xdeadbeef
	maglevSaltSkip   = 0x12345678
)

// lbBackend is one resolved backend of a VIP.
type lbBackend struct {
	addr   uint32 // backend IP — the STABLE identity (Maglev permutation, future flow cache + health)
	port   uint16 // targetPort: DNAT rewrites the dst port to this when non-zero (0 = keep the VIP port)
	weight uint16 // 0 = drained (excluded from the table; existing flows stay pinned via the future cache)
	adj    uint32 // forwarding adjacency: DSR-L2 = a nexthop adjacency (backend MAC); dst IP is left unchanged
	pkts   uint64 // forward packets steered to this backend (per worker; observability only)
	bytes  uint64 // forward L3 bytes steered to this backend
}

// lbVIP is one compiled VIP service, matched on (addr, proto, port).
type lbVIP struct {
	addr     uint32
	proto    uint8
	port     uint16
	mode     uint8
	backends []lbBackend
	table    []uint16       // Maglev table: slot -> index into backends; len == maglevM, or nil if no live backends
	byAddr   map[uint32]int // backend address -> index into backends; the liveness oracle for cache pins
}

// lbVIPKey identifies a service.
type lbVIPKey struct {
	addr  uint32
	proto uint8
	port  uint16
}

// lbTable is the compiled, per-worker LB program. nil = no VIPs.
type lbTable struct {
	byKey  map[lbVIPKey]*lbVIP // exact (addr,proto,port) service match
	byAddr map[uint32][]*lbVIP // all services on a VIP address (fast per-packet reject + punt)
	// DNAT (P5): the shared reverse-session store and the set of all DNAT backend
	// addresses (the cheap per-packet gate for the return path). Both nil when no
	// VIP uses dnat mode.
	dnat         *LBDNATStore
	dnatBackends map[uint32]bool
}

// --- configuration (compiled by SetLB, called via the worker mailbox) --------

// HasDNAT reports whether the program has a DNAT VIP, and so needs a
// reverse-session store.
func (c *LBConfig) HasDNAT() bool {
	for i := range c.VIPs {
		if c.VIPs[i].Mode == LBModeDNAT {
			return true
		}
	}
	return false
}

// LBConfig is the resolved LB program the runner hands to a worker: names and
// addresses already resolved into the dataplane's identifier space.
type LBConfig struct {
	VIPs []LBVIPConfig
	// DNATStore is the shared reverse-session table (created by the runner, one
	// per generation, the same pointer for every worker). nil when no VIP uses
	// dnat mode; SetLB then makes a private one so a standalone dataplane works.
	DNATStore *LBDNATStore
}

// LBVIPConfig is one VIP and its backends.
type LBVIPConfig struct {
	Addr     uint32
	Proto    uint8 // protoTCP | protoUDP
	Port     uint16
	Mode     uint8  // LBModeDSRL2 | LBModeDSREncap
	EncapSrc uint32 // outer source address for LBModeDSREncap
	Backends []LBBackendConfig
	// Table is the Maglev table for exactly these backends in this order,
	// built once by the caller and shared read-only by every worker (see
	// MaglevCache). nil: SetLB builds a private one.
	Table []uint16
}

// LBBackendConfig is one backend with its resolved egress interface.
type LBBackendConfig struct {
	Addr   uint32
	Port   uint16 // targetPort (DNAT mode); 0 = same as the VIP port
	Weight uint16
	IfID   uint16 // egress interface the backend is reachable on (for the DSR-L2 adjacency)
}

// Empty reports whether the config programs any VIP.
func (c LBConfig) Empty() bool { return len(c.VIPs) == 0 }

// lbStatKey identifies one backend's counters across rebuilds: the service plus
// the backend ADDRESS (the stable identity, like the Maglev permutation).
type lbStatKey struct {
	vip  lbVIPKey
	addr uint32
}

// lbCounters is one backend's forward-direction counters.
type lbCounters struct {
	pkts  uint64
	bytes uint64
}

// SetLB compiles an LB program into per-worker state. Runs on the worker
// goroutine (mailbox), so it just replaces the table between batches. Backend
// adjacencies are retained so a concurrent FIB churn can't free one out from
// under the Maglev table; the previous program's references are released.
//
// Per-backend counters are CUMULATIVE across rebuilds: they live on the
// lbBackend objects inside the table, so without carrying them over, every
// re-program (a health agent re-syncing its backend set, a backend joining or
// draining) reset `show loadbalancer` to zero — a VIP forwarding 50 kpps read
// as idle. They are carried by (service, backend address), so a backend that
// leaves takes its counters with it and one that joins starts at zero.
func (dp *Dataplane) SetLB(c LBConfig) {
	var carried map[lbStatKey]lbCounters
	if dp.lb4 != nil {
		carried = make(map[lbStatKey]lbCounters)
		for k, v := range dp.lb4.byKey {
			for i := range v.backends {
				b := &v.backends[i]
				carried[lbStatKey{k, b.addr}] = lbCounters{b.pkts, b.bytes}
				dp.adjRelease(b.adj)
			}
		}
	}
	if c.Empty() {
		dp.lb4 = nil
		dp.lbFlow = nil // no VIPs: drop the flow cache too
		return
	}
	// The flow-affinity cache PERSISTS across SetLB (allocated once), so pins
	// survive a backend-set change; only the table below is rebuilt.
	if dp.lbFlow == nil {
		dp.lbFlow = newFlowCache(lbFlowCacheSize)
	}
	t := &lbTable{byKey: map[lbVIPKey]*lbVIP{}, byAddr: map[uint32][]*lbVIP{},
		dnatBackends: map[uint32]bool{}}
	for _, vc := range c.VIPs {
		k := lbVIPKey{vc.Addr, vc.Proto, vc.Port}
		v := &lbVIP{addr: vc.Addr, proto: vc.Proto, port: vc.Port, mode: vc.Mode,
			byAddr: map[uint32]int{}}
		for _, bc := range vc.Backends {
			// The Maglev slot points at a mode-specific adjacency:
			//   DSR-L2:    a nexthop adjacency (backend MAC; dst IP unchanged).
			//   DSR-encap: an IP-in-IP midchain adjacency (encap + re-lookup).
			//   DNAT:      no adjacency — the dst is rewritten and routed normally.
			var adj uint32
			switch vc.Mode {
			case LBModeDSREncap:
				adj = dp.allocAdj(ipipAdj(vc.EncapSrc, bc.Addr))
			case LBModeDNAT:
				t.dnatBackends[bc.Addr] = true // the return-path gate (see Lb4Fn)
			default:
				adj = dp.adjacencyForNexthop(bc.Addr, bc.IfID)
			}
			dp.adjRetain(adj)                    // adjRetain(0) is a no-op for DNAT
			st := carried[lbStatKey{k, bc.Addr}] // zero for a backend that just joined
			v.byAddr[bc.Addr] = len(v.backends)
			v.backends = append(v.backends, lbBackend{addr: bc.Addr, port: bc.Port,
				weight: bc.Weight, adj: adj, pkts: st.pkts, bytes: st.bytes})
		}
		if len(vc.Table) == maglevM {
			v.table = vc.Table // shared and read-only: never written after it is built
		} else {
			v.table = buildMaglev(v.backends)
		}
		t.byKey[k] = v
		t.byAddr[vc.Addr] = append(t.byAddr[vc.Addr], v)
	}
	if len(t.dnatBackends) > 0 { // some VIP uses dnat: attach the shared reverse-session store
		t.dnat = c.DNATStore
		if t.dnat == nil {
			// A dataplane on its own, in a test or a tool: a store private
			// to this worker. A runner never gets here: it gives every
			// program with a DNAT VIP the one shared store (attachLBStore),
			// and a private one would be unknown to the configured limit,
			// to the other workers and to the expiry timer.
			t.dnat = NewLBDNATStore()
		}
	}
	dp.lb4 = t
}

// buildMaglev builds the Maglev lookup table: maglevM slots, each holding the
// index (into backends) of the backend that serves it. Backends with weight 0
// are excluded (drained). Returns nil when no backend is eligible. The
// permutation is keyed on the stable backend ADDRESS (never the volatile
// adjacency index), so every worker builds a byte-identical table from the same
// backend set with no cross-worker coordination.
func buildMaglev(backends []lbBackend) []uint16 {
	ids := make([]uint32, len(backends))
	weights := make([]uint16, len(backends))
	for i := range backends {
		ids[i], weights[i] = backends[i].addr, backends[i].weight
	}
	return buildMaglevTable(ids, weights)
}

// buildMaglevTable is the family-agnostic core: ids[i] is a stable per-backend
// identity hash (the IPv4 address for v4, a hash of the IPv6 address for v6),
// weights[i] its weight (0 = drained/excluded). Slot values are indices into the
// caller's backend slice. Shared by the v4 and v6 balancers.
func buildMaglevTable(ids []uint32, weights []uint16) []uint16 {
	type perm struct {
		idx    int
		offset uint32
		skip   uint32
		next   uint32
		claims uint16 // weighted round-robin: slots to claim per round
	}
	var ps []perm
	g := uint16(0)
	for i := range weights {
		if weights[i] == 0 {
			continue
		}
		g = gcd16(g, weights[i])
	}
	if g == 0 {
		return nil // no eligible backend
	}
	for i := range ids {
		if weights[i] == 0 {
			continue
		}
		id := ids[i]
		ps = append(ps, perm{
			idx:    i,
			offset: mixFlow(id, maglevSaltOffset) % maglevM,
			skip:   mixFlow(id, maglevSaltSkip)%(maglevM-1) + 1,
			claims: weights[i] / g, // reduced weight keeps the round short
		})
	}
	table := make([]int32, maglevM)
	for i := range table {
		table[i] = -1
	}
	filled := 0
	for filled < maglevM {
		for j := range ps {
			for c := uint16(0); c < ps[j].claims && filled < maglevM; c++ {
				for { // claim this backend's next still-free preferred slot
					slot := (ps[j].offset + ps[j].next*ps[j].skip) % maglevM
					ps[j].next++
					if table[slot] < 0 {
						table[slot] = int32(ps[j].idx)
						filled++
						break
					}
				}
			}
		}
	}
	out := make([]uint16, maglevM)
	for i := range table {
		out[i] = uint16(table[i])
	}
	return out
}

// MaglevCache builds each distinct Maglev table once and hands the same
// read-only slice to every VIP, worker and generation that needs it.
//
// A table is 65537 slots and takes a few hundred microseconds to fill. Built
// inside SetLB it was built on the worker thread, by every worker, for every
// VIP, on every change to any VIP: one backend going unhealthy among 1000 VIPs
// stopped every worker forwarding for 0.4 s, and each worker kept its own copy
// of tables that are byte-identical by construction. The table depends only on
// the ordered (identity, weight) list, so the control plane builds it here,
// off the worker threads, and a VIP whose backends did not change gets the
// table it already has.
//
// The zero value is ready to use. Safe for concurrent use.
type MaglevCache struct {
	mu     sync.Mutex
	tables map[string]*maglevCached
	builds uint64
}

type maglevCached struct {
	table []uint16
	used  bool // asked for since the last Sweep
}

// table returns the Maglev table of one backend list, building it if no VIP
// has asked for that list since the last Sweep. nil when no backend is live.
func (c *MaglevCache) table(ids []uint32, weights []uint16) []uint16 {
	// The table holds INDICES into the list, so the key is the whole list in
	// order, drained backends included.
	kb := make([]byte, 0, 6*len(ids))
	for i := range ids {
		kb = binary.LittleEndian.AppendUint32(kb, ids[i])
		kb = binary.LittleEndian.AppendUint16(kb, weights[i])
	}
	key := string(kb)
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.tables[key]; e != nil {
		e.used = true
		return e.table
	}
	t := buildMaglevTable(ids, weights)
	c.builds++
	if c.tables == nil {
		c.tables = map[string]*maglevCached{}
	}
	c.tables[key] = &maglevCached{table: t, used: true}
	return t
}

// Fill gives every VIP of the two programs its table.
func (c *MaglevCache) Fill(lc *LBConfig, lc6 *LBConfig6) {
	var ids []uint32
	var weights []uint16
	for i := range lc.VIPs {
		v := &lc.VIPs[i]
		ids, weights = ids[:0], weights[:0]
		for _, b := range v.Backends {
			ids, weights = append(ids, b.Addr), append(weights, b.Weight)
		}
		v.Table = c.table(ids, weights)
	}
	for i := range lc6.VIPs {
		v := &lc6.VIPs[i]
		ids, weights = ids[:0], weights[:0]
		for _, b := range v.Backends {
			ids, weights = append(ids, maglevID6(b.Addr)), append(weights, b.Weight)
		}
		v.Table = c.table(ids, weights)
	}
}

// Sweep forgets every table no program has asked for since the previous Sweep.
// Forgetting is all it does: a table still held by a running program stays
// valid, and is simply rebuilt if a later program wants the same list again.
func (c *MaglevCache) Sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.tables {
		if !e.used {
			delete(c.tables, k)
			continue
		}
		e.used = false
	}
}

// Builds is the number of tables built so far (a test counts them through it).
func (c *MaglevCache) Builds() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.builds
}

func gcd16(a, b uint16) uint16 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

// --- the feature node -------------------------------------------------------

// LBFeature returns the lb4 pre-lookup feature node, including its extra
// lbNextRewrite -> ip4-rewrite arc. The runner includes it in IPv4Features only
// when a load balancer is configured (like nat44), so the non-LB graph pays
// nothing.
func LBFeature() Feature {
	return Feature{Name: "lb4", Fn: Lb4Fn, ExtraArcs: []ArcDef{Arc(lbNextRewrite, "ip4-rewrite")}}
}

// LBRevFeature returns the lb4-rev node (the DNAT reverse path). It must sit
// AFTER endpoint-policy in the chain — see Lb4RevFn.
func LBRevFeature() Feature {
	return Feature{Name: "lb4-rev", Fn: Lb4RevFn}
}

// Lb4Fn is the `lb4` feature NodeFn (pre-lookup, between ip4-input and
// ip4-lookup). For a packet whose (dst, proto, dst-port) matches a VIP service,
// it selects a backend via the Maglev table and sends the packet straight to
// ip4-rewrite with m.NextHop set to the backend adjacency (DSR-L2: the dst IP is
// left as the VIP; ip4-rewrite only decrements TTL and rewrites L2). Everything
// else — non-VIP destinations, ICMP or a non-service port to the VIP — returns
// NextForward and routes normally; a VIP address installed as a local /32 then
// punts that traffic to the local stack (health probes, traceroute).
func Lb4Fn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	t := dp.lb4
	var now int64
	if t != nil && t.dnat != nil { // DNAT needs the session clock for session aging: one reading per frame
		now = dp.sessionNow()
	}
	for i := 0; i < in.N; i++ {
		nexts[i] = NextForward
		id := in.Buffers[i]
		m := &p.meta[id]
		if t == nil {
			continue
		}
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		if len(data) < l3+20 {
			continue
		}
		dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
		src := binary.BigEndian.Uint32(data[l3+12 : l3+16])
		svcs := t.byAddr[dst] // forward: dst is a VIP?
		if svcs == nil {
			continue // not load-balancer traffic (reverse runs in lb4-rev, post-policy)
		}
		proto := data[l3+9]
		if (proto != protoTCP && proto != protoUDP) || !ipv4FirstFragment(data, l3) {
			continue // only TCP/UDP with an L4 header
		}
		ihl := int(data[l3]&0x0f) * 4
		if len(data) < l3+ihl+4 {
			continue
		}
		sport := binary.BigEndian.Uint16(data[l3+ihl:])
		dport := binary.BigEndian.Uint16(data[l3+ihl+2:])

		// --- forward: client -> VIP ---
		v := lbMatch(svcs, proto, dport)
		if v == nil {
			continue // non-service port to the VIP -> punt / normal routing
		}
		fh := flowHash4(data, l3)
		fk := lbFlowKey{srcA: src, dstA: dst, srcP: sport, dstP: dport, proto: proto}
		be, pin := -1, false
		if dp.lbFlow != nil { // pinned by an earlier packet of this flow?
			if backAddr, ok := dp.lbFlow.lookup(fk, fh); ok {
				if idx, live := v.byAddr[backAddr]; live { // check-on-use
					be = idx
				}
			}
		}
		if be < 0 { // miss / pinned backend gone -> pick via the Maglev table
			if len(v.table) == 0 {
				continue // no live backends -> punt
			}
			be = int(v.table[fh%maglevM])
			pin = dp.lbFlow != nil
		}
		if v.mode == LBModeDNAT {
			// rewrite dst VIP:port -> backend:targetPort, record the reverse
			// mapping (incl. the VIP port to restore), route normally.
			bePort, vipPort := dport, uint16(0)
			if v.backends[be].port != 0 { // targetPort remap
				bePort = v.backends[be].port // the backend replies from this port
				vipPort = dport              // restore this on the return path
			}
			rk := natSessKey{proto: proto, srcA: v.backends[be].addr, dstA: src, srcP: bePort, dstP: sport}
			// The reverse mapping is reserved first, and everything else
			// follows from it: a packet whose mapping is refused is not
			// translated, pins no flow to the backend and is not counted
			// against it.
			switch t.dnat.forward(rk, v.addr, vipPort, tcpFlagsAt(data, l3+ihl, proto), now) {
			case lbDNATFull:
				m.Error = ErrLBDNATFull
				nexts[i] = NextDrop
				continue
			case lbDNATConflict:
				m.Error = ErrLBDNATConflict
				nexts[i] = NextDrop
				continue
			}
			dp.natRewrite(data, l3, ihl, proto, true,
				natTarget{addr: v.backends[be].addr, port: v.backends[be].port, hasPort: v.backends[be].port != 0},
				m.GSOType != 0)
			// nexts[i] stays NextForward: ip4-lookup routes to the backend.
		} else {
			m.NextHop = v.backends[be].adj
			nexts[i] = lbNextRewrite // DSR: straight to ip4-rewrite, dst IP stays the VIP
		}
		// The backend's counters say what the balancer sent its way. For a
		// DNAT VIP that is every packet with a reverse mapping, whether or
		// not a later node (an endpoint policy, a filter) lets it through.
		if pin {
			dp.lbFlow.insert(fk, fh, v.backends[be].addr)
		}
		v.backends[be].pkts++
		v.backends[be].bytes += uint64(len(data) - l3)
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// Lb4RevFn is the `lb4-rev` feature node: the DNAT REVERSE path — a backend's
// reply gets the VIP restored as its source. It runs AFTER endpoint-policy
// (chain: lb4 -> endpoint-policy -> lb4-rev) so that policy always evaluates
// the REAL endpoint tuple in both directions: the forward packet post-DNAT,
// the reply pre-un-DNAT. When the un-DNAT ran inside lb4 (pre-policy), a
// same-node service flow with a policied backend presented the VIP tuple to
// the policy node on the reply — the established lookup missed and the reply
// was evaluated (and dropped) as a fresh flow. Found by the NetworkPolicy
// conformance suite; the principle is generic: VIP rewriting happens entirely
// OUTSIDE the policy window.
func Lb4RevFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	t := dp.lb4
	var now int64
	if t != nil && t.dnat != nil {
		now = dp.sessionNow()
	}
	for i := 0; i < in.N; i++ {
		nexts[i] = NextForward
		id := in.Buffers[i]
		m := &p.meta[id]
		if t == nil || t.dnat == nil {
			continue
		}
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		if len(data) < l3+20 {
			continue
		}
		src := binary.BigEndian.Uint32(data[l3+12 : l3+16])
		if !t.dnatBackends[src] {
			continue // not a DNAT backend's reply
		}
		proto := data[l3+9]
		if (proto != protoTCP && proto != protoUDP) || !ipv4FirstFragment(data, l3) {
			continue
		}
		ihl := int(data[l3]&0x0f) * 4
		if len(data) < l3+ihl+4 {
			continue
		}
		sport := binary.BigEndian.Uint16(data[l3+ihl:])
		dport := binary.BigEndian.Uint16(data[l3+ihl+2:])
		dst := binary.BigEndian.Uint32(data[l3+16 : l3+20])
		rk := natSessKey{proto: proto, srcA: src, dstA: dst, srcP: sport, dstP: dport}
		if vip, vipPort, ok := t.dnat.reverse(rk, tcpFlagsAt(data, l3+ihl, proto), now); ok {
			dp.natRewrite(data, l3, ihl, proto, false, natTarget{addr: vip, port: vipPort, hasPort: vipPort != 0}, m.GSOType != 0)
			// nexts[i] stays NextForward: ip4-lookup routes on to the client.
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// tcpFlagsAt returns the flags byte of the TCP header at l4, and 0 for any
// other protocol or a header cut short of it.
func tcpFlagsAt(data []byte, l4 int, proto uint8) uint8 {
	if proto != protoTCP || len(data) < l4+14 {
		return 0
	}
	return data[l4+13]
}

// lbMatch returns the service on a VIP address whose protocol and port match.
func lbMatch(svcs []*lbVIP, proto uint8, dport uint16) *lbVIP {
	for _, v := range svcs {
		if v.proto == proto && v.port == dport {
			return v
		}
	}
	return nil
}
