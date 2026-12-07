package dataplane

// IPv6 twin of the L4 load balancer (docs/DESIGN-LB.md, P6). Same design as the
// IPv4 `lb4` node: a pre-lookup feature `lb6` matches a VIP by (address, proto,
// port), selects a backend via a Maglev table + per-worker flow cache, and DSR-L2
// forwards it (rewrite the destination MAC to the backend; the destination IPv6
// address stays the VIP, which the backend carries on a loopback and answers
// directly). The Maglev table build (buildMaglevTable) and the concepts are
// shared with v4; the address type (IP6) and header parsing differ. DSR-encap and
// DNAT for v6 are follow-ups (they need a v6 encap adjacency / a v6 session key).

import "encoding/binary"

// lbBackend6 is one resolved IPv6 backend of a VIP.
type lbBackend6 struct {
	addr   IP6
	weight uint16
	adj    uint32
	pkts   uint64 // forward packets steered to this backend (per worker; observability only)
	bytes  uint64 // forward L3 bytes steered to this backend
}

type lbVIP6 struct {
	addr     IP6
	proto    uint8
	port     uint16
	mode     uint8
	backends []lbBackend6
	table    []uint16
	byAddr   map[IP6]int
}

type lbVIPKey6 struct {
	addr  IP6
	proto uint8
	port  uint16
}

type lbTable6 struct {
	byKey  map[lbVIPKey6]*lbVIP6
	byAddr map[IP6][]*lbVIP6
}

// LBConfig6 / LBVIPConfig6 / LBBackendConfig6 mirror the v4 resolved config.
type LBConfig6 struct {
	VIPs []LBVIPConfig6
}

type LBVIPConfig6 struct {
	Addr     IP6
	Proto    uint8
	Port     uint16
	Mode     uint8 // LBModeDSRL2 (P6); dsr-encap / dnat are v6 follow-ups
	Backends []LBBackendConfig6
	Table    []uint16 // the shared prebuilt Maglev table; see LBVIPConfig.Table
}

type LBBackendConfig6 struct {
	Addr   IP6
	Weight uint16
	IfID   uint16
}

// Empty reports whether the config programs any v6 VIP.
func (c LBConfig6) Empty() bool { return len(c.VIPs) == 0 }

// maglevID6 hashes an IPv6 address to a stable 32-bit identity for the Maglev
// permutation (the table stores backend indices, so a rare collision only skews
// the spread slightly).
func maglevID6(a IP6) uint32 {
	return mixFlow(
		binary.BigEndian.Uint32(a[0:4]), binary.BigEndian.Uint32(a[4:8]),
		binary.BigEndian.Uint32(a[8:12]), binary.BigEndian.Uint32(a[12:16]))
}

// lbStatKey6 identifies one v6 backend's counters across rebuilds (see
// lbStatKey).
type lbStatKey6 struct {
	vip  lbVIPKey6
	addr IP6
}

// SetLB6 compiles the IPv6 LB program (mirror of SetLB; DSR-L2 backends are v6
// nexthop adjacencies). Per-backend counters are carried across the rebuild by
// (service, backend address), exactly as in SetLB.
func (dp *Dataplane) SetLB6(c LBConfig6) {
	var carried map[lbStatKey6]lbCounters
	if dp.lb6 != nil {
		carried = make(map[lbStatKey6]lbCounters)
		for k, v := range dp.lb6.byKey {
			for i := range v.backends {
				b := &v.backends[i]
				carried[lbStatKey6{k, b.addr}] = lbCounters{b.pkts, b.bytes}
				dp.adjRelease(b.adj)
			}
		}
	}
	if c.Empty() {
		dp.lb6 = nil
		dp.lbFlow6 = nil
		return
	}
	if dp.lbFlow6 == nil {
		dp.lbFlow6 = newFlowCache6(lbFlowCacheSize)
	}
	t := &lbTable6{byKey: map[lbVIPKey6]*lbVIP6{}, byAddr: map[IP6][]*lbVIP6{}}
	for _, vc := range c.VIPs {
		k := lbVIPKey6{vc.Addr, vc.Proto, vc.Port}
		v := &lbVIP6{addr: vc.Addr, proto: vc.Proto, port: vc.Port, mode: vc.Mode, byAddr: map[IP6]int{}}
		ids := make([]uint32, 0, len(vc.Backends))
		weights := make([]uint16, 0, len(vc.Backends))
		for _, bc := range vc.Backends {
			adj := dp.adjacency6ForNexthop(bc.Addr, bc.IfID) // DSR-L2: v6 nexthop adjacency
			dp.adjRetain(adj)
			st := carried[lbStatKey6{k, bc.Addr}] // zero for a backend that just joined
			v.byAddr[bc.Addr] = len(v.backends)
			v.backends = append(v.backends, lbBackend6{addr: bc.Addr, weight: bc.Weight,
				adj: adj, pkts: st.pkts, bytes: st.bytes})
			ids = append(ids, maglevID6(bc.Addr))
			weights = append(weights, bc.Weight)
		}
		if len(vc.Table) == maglevM {
			v.table = vc.Table
		} else {
			v.table = buildMaglevTable(ids, weights)
		}
		t.byKey[k] = v
		t.byAddr[vc.Addr] = append(t.byAddr[vc.Addr], v)
	}
	dp.lb6 = t
}

// LBFeature6 returns the lb6 pre-lookup feature node (added to IPv6Features when
// a v6 VIP is configured), with its extra arc into ip6-rewrite.
func LBFeature6() Feature {
	return Feature{Name: "lb6", Fn: Lb6Fn, ExtraArcs: []ArcDef{Arc(lbNextRewrite, "ip6-rewrite")}}
}

// Lb6Fn is the IPv6 pre-lookup balancer node (mirror of Lb4Fn, DSR-L2).
func Lb6Fn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	t := dp.lb6
	for i := 0; i < in.N; i++ {
		nexts[i] = NextForward
		id := in.Buffers[i]
		m := &p.meta[id]
		if t == nil {
			continue
		}
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		if len(data) < l3+40 {
			continue
		}
		dst := IP6(data[l3+24 : l3+40])
		svcs := t.byAddr[dst]
		if svcs == nil {
			continue // not a VIP address
		}
		nh := data[l3+6] // base next-header (no extension-header walk)
		if nh != protoTCP && nh != protoUDP {
			continue // only base TCP/UDP; ICMPv6 etc. to the VIP punts locally
		}
		if len(data) < l3+44 {
			continue
		}
		sport := binary.BigEndian.Uint16(data[l3+40:])
		dport := binary.BigEndian.Uint16(data[l3+42:])
		v := lbMatch6(svcs, nh, dport)
		if v == nil {
			continue
		}
		src := IP6(data[l3+8 : l3+24])
		fh := flowHash6(data, l3)
		fk := lbFlowKey6{srcA: src, dstA: dst, srcP: sport, dstP: dport, proto: nh}

		be := -1
		if dp.lbFlow6 != nil {
			if backAddr, ok := dp.lbFlow6.lookup(fk, fh); ok {
				if idx, live := v.byAddr[backAddr]; live {
					be = idx
				}
			}
		}
		if be < 0 {
			if len(v.table) == 0 {
				continue
			}
			be = int(v.table[fh%maglevM])
			if dp.lbFlow6 != nil {
				dp.lbFlow6.insert(fk, fh, v.backends[be].addr)
			}
		}
		v.backends[be].pkts++
		v.backends[be].bytes += uint64(len(data) - l3)
		m.NextHop = v.backends[be].adj
		nexts[i] = lbNextRewrite // straight to ip6-rewrite; DSR-L2 keeps dst = VIP
	}
	dp.EnqueueByNext(n, in, &nexts)
}

func lbMatch6(svcs []*lbVIP6, proto uint8, dport uint16) *lbVIP6 {
	for _, v := range svcs {
		if v.proto == proto && v.port == dport {
			return v
		}
	}
	return nil
}
