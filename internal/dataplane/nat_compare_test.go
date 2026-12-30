package dataplane

// Two routers get the same random packets at the same time (synctest). After each vector
// these have to be the same: the packets that NAT hands on, with their metadata, and
// those that are sent; the sessions; the flow records; the counters of NAT, its rules,
// its store, the filters and the drops. A packet that is dropped shows only in the
// counters, and of a super-frame that is not sent only the first buffer and the length
// are compared. The first router sends every packet the long path through NAT, the
// second one uses the short path too (nat_ahead.go).
// TestNATCompareFinds plants differences and asks that each is seen.

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/atoonk/teraplane/internal/envknob"
)

// natCmpConf is one configuration of the two routers. Interface 0 is inside, 1
// outside, 2 outside too where vrf is set, and in another table.
type natCmpConf struct {
	name  string
	nat   NATConfig
	vrf   bool
	vlan  bool // the inside is VLAN 100 of port 0
	own   bool // the inside is in table 8
	adf   bool // address-dependent filtering
	acl   map[uint16]ACLAttach
	prep  func(r *natCmpRig)
	every func(r *natCmpRig, vector int) // the operator, before each vector
	// between runs in the middle of each vector, after the input filter and
	// before NAT.
	between func(r *natCmpRig, vector int)
	twin    bool // two workers on one store, which get the vectors in turn
	stride  int  // from one buffer to the next; 0: end to end
}

const natCmpVLAN = 100

// nat44Long is nat44 without the short path.
func nat44Long(dp *Dataplane, n *Node, in *Frame) { dp.nat44(n, in, false) }

func natCmpConfs() []natCmpConf {
	roles := map[uint16]uint8{0: natInside, 1: natOutside}
	one := NATMasqRule{Name: "one", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}
	pool := NATMasqRule{Name: "pool", Prefix: 0x0a000000, Mask: 0xffffff00, Pool: []NATExtRange{{Lo: natExt, Hi: natExt + 1}}}
	masq := NATConfig{Roles: roles, Masquerade: []NATMasqRule{one}}
	steered := NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside, 2: natOutside},
		Masquerade: []NATMasqRule{{Name: "up", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt, OutIf: 2, HasOutIf: true}}}
	static := NATConfig{Roles: roles, Masquerade: []NATMasqRule{{Name: "b", Prefix: 0x0a000002, Mask: 0xfffffffe, ExtAddr: natExt + 1}, one},
		Static: []NATStaticRule{{Name: "pin", Internal: 0x0a000004, External: natExt + 9}},
		PortForward: []NATPortForwardRule{{Name: "pf", Proto: protoUDP, ExtAddr: natExt, ExtPort: 53, IntAddr: 0x0a000003, IntPort: 3003},
			// ports that sessions may hold already
			{Name: "pu", Proto: protoUDP, ExtAddr: natExt, ExtPort: 1026, IntAddr: 0x0a000003, IntPort: 3002},
			{Name: "pt", Proto: protoTCP, ExtAddr: natExt, ExtPort: 1027, IntAddr: 0x0a000003, IntPort: 3001},
			// on an address that is no masquerade external
			{Name: "pe", Proto: protoUDP, ExtAddr: natExt + 8, ExtPort: 80, IntAddr: 0x0a000003, IntPort: 3004}}}
	rules := func(c NATConfig) func(*natCmpRig) {
		return func(r *natCmpRig) { c.SetCGStore(r.h); r.dp.SetNAT(c) }
	}
	half := NATConfig{Roles: roles, Masquerade: []NATMasqRule{{Name: "half", Prefix: 0x0a000000, Mask: 0xfffffffc, ExtAddr: natExt}}}
	moved := NATConfig{Roles: roles, Masquerade: []NATMasqRule{{Name: "moved", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt + 1}}}
	changes := []func(*natCmpRig){rules(static), rules(masq), rules(half), rules(masq), rules(moved), rules(masq),
		(*natCmpRig).takeFar, (*natCmpRig).giveFarBack}
	// The sessions of one host end while a vector is on its way.
	ends := func(r *natCmpRig, v int) {
		if v%10 == 9 {
			r.h.Clear(natCmpInIP+uint32(v/10%6), nil)
		}
	}
	return []natCmpConf{
		{name: "masquerade", nat: masq},
		{name: "rules change", nat: masq, every: func(r *natCmpRig, v int) {
			if v%25 == 24 {
				changes[v/25%len(changes)](r)
			}
		}},
		// The second worker always has the rules that the first one had before.
		{name: "rules of different age", twin: true, nat: masq, every: func(r *natCmpRig, v int) {
			if v%25 == 24 {
				n := v / 25
				changes[n%len(changes)](r)
				if n > 0 {
					changes[(n-1)%len(changes)](r.twin)
				}
			}
		}},
		{name: "static rules", nat: static},
		{name: "steered", vrf: true, adf: true, nat: steered},
		{name: "VLAN", vlan: true, nat: masq},
		{name: "inside in its own table", own: true, nat: NATConfig{Roles: roles, Masquerade: []NATMasqRule{
			{Name: "main", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt + 1, Scoped: true}, {Name: "own", Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt, Scoped: true, Table: 8}}}},
		{name: "address-dependent filtering", nat: NATConfig{Roles: roles, Masquerade: []NATMasqRule{pool}}, every: func(r *natCmpRig, v int) {
			if v%50 == 25 {
				r.h.SetFiltering(v%100 == 25)
			}
		}},
		{name: "deterministic", nat: NATConfig{Roles: roles, Masquerade: []NATMasqRule{pool}}, prep: func(r *natCmpRig) {
			if err := r.h.SetDeterministic(DetSpec{From: []NATExtRange{{Lo: 0x0a000000, Hi: 0x0a000007}}, Addrs: []uint32{natExt, natExt + 1},
				PortLo: 1024, PortHi: 65535, BlocksPerAddr: 4, PortsPerSub: 9}); err != nil {
				panic(err)
			}
		}},
		{name: "port blocks", nat: NATConfig{Roles: roles, Masquerade: []NATMasqRule{pool}}, prep: func(r *natCmpRig) { r.h.SetPortBlocks(64, 60, 128, nil) }},
		{name: "PCP leases", nat: masq, prep: (*natCmpRig).lease, every: func(r *natCmpRig, v int) {
			if v%100 == 99 {
				r.lease()
			}
		}},
		// Stateful filters (admitFilters), through the real nodes. A packet the
		// input permits waits for its admission until it has left, or until NAT
		// has made of it what the input foresaw. It only waits if nothing has
		// admitted its conversation before: where the inside has an input filter
		// the first packet from there has. So some setups ask only outside.
		{name: "filters, the outside only answers", nat: masq, between: ends, acl: map[uint16]ACLAttach{
			0: {Ingress: []string{"open-in"}, Egress: []string{"est-out"}}, 1: {Ingress: []string{"est"}, Egress: []string{"open"}}}},
		{name: "filters, only the outside input", nat: masq, between: ends, acl: map[uint16]ACLAttach{1: aclIn("resume-in")}},
		{name: "filters, the inside output refuses", nat: masq, between: ends, acl: map[uint16]ACLAttach{0: aclOut("est"), 1: aclIn("resume-in")}},
		{name: "filters, steered, only the outside input", vrf: true, nat: steered, between: ends, acl: map[uint16]ACLAttach{1: aclIn("open-new"), 2: aclIn("resume-in")}},
		{name: "filters, steered, on the way out", vrf: true, nat: steered, between: ends, acl: map[uint16]ACLAttach{
			0: {Ingress: []string{"open-in"}, Egress: []string{"all"}}, 1: aclIn("resume-in"), 2: {Ingress: []string{"resume"}, Egress: []string{"open"}}}},
	}
}

const (
	natCmpFar  = uint32(0xcb007109) // remote hosts: this and the next one
	natCmpInIP = uint32(0x0a000001) // inside hosts: six from here
)

var natCmpFarMAC = [6]byte{2, 2, 2, 2, 2, 9}

type natCmpRig struct {
	dp     *Dataplane
	h      *CGStoreHandle
	flows  *FlowHandle
	inside uint16 // the inside interface
	out    []string
	sec    int64 // the store's clock, see tick
	pins   []CGPinResult
	vector int                            // the one that is on its way
	twin   *natCmpRig                     // the second worker
	spoil  func(dp *Dataplane, in *Frame) // runs right after NAT
	super  int                            // super-frames that came through NAT
	badSum []string                       // super-frames that were sent with a wrong checksum
	// The router had the address of a remote host for a while, and the packets
	// from inside that were translated on their way to that host since.
	gaveBack bool
	toFar    int
	steered  int // see countSteered
	// packets that waited for an admission, before and after NAT
	arrived, waits int
}

func newNATCmpRig(c natCmpConf, nat44 func(*Dataplane, *Node, *Frame)) *natCmpRig {
	r := &natCmpRig{h: NewCGStore(1<<12, wholeRange(natExt, natExt+1), nil), sec: 1000}
	r.tick(0)
	features := []Feature{{Name: "nat44", Fn: r.countSteered(nat44)}, {Name: "spy", Fn: r.spy}}
	if c.acl != nil {
		between := func(dp *Dataplane, n *Node, in *Frame) {
			for _, id := range in.Buffers[:in.N] {
				if dp.Pool.waiting(id) {
					r.arrived++
				}
			}
			if c.between != nil {
				c.between(r, r.vector)
			}
			var nexts [MaxFrame]uint8
			dp.EnqueueByNext(n, in, &nexts)
		}
		features = append([]Feature{{Name: "acl-input", Fn: AclInputFn}, {Name: "between", Fn: between}}, features...)
	}
	dp := NewForwarder(Config{Routes: -1, Outputs: 3, PoolSize: 1024, IPv4Features: features,
		IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn}}})
	if c.stride != 0 {
		dp.Pool = newOwnPool(dp.Pool.Cap(), dp.Pool.Capacity(), c.stride)
		if envknob.Get("POOL_GAP") == "64" {
			dp.Pool.EnableDebug() // as the pool that this one replaces
		}
	}
	r.dp = dp
	for i := range uint16(3) {
		dp.SetPortMAC(i, [6]byte{2, 0, 0, 0, 0, byte(i + 1)})
		dp.SetPortGSOTypes(i, GSOCapAll)
	}
	roles := c.nat.Roles
	if c.vlan {
		r.inside = dp.AddInterface(0, natCmpVLAN)
		roles = map[uint16]uint8{r.inside: natInside, 1: natOutside}
	}
	c.nat.Roles = roles
	dp.AddNeighborStatic(r.inside, lanHost, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(1, natCmpFar, natCmpFarMAC)
	dp.AddRouteV4(0x0a000000, 24, lanHost, r.inside)
	dp.AddRouteV4(0xcb007100, 24, natCmpFar, 1)
	dp.SetInterfaceAddr(1, routerIP)
	if c.vrf {
		dp.AddNeighborStatic(2, 0xcb007209, [6]byte{2, 2, 2, 2, 2, 7})
		dp.BindInterfaceV4Fib(2, 7)
		dp.AddRouteV4MultiLabelsIn(7, 0xcb007100, 24, []uint32{0xcb007209}, []uint16{2}, make([][]uint32, 1), []uint16{1})
	}
	if c.own {
		dp.BindInterfaceV4Fib(0, 8)
		dp.AddRouteV4MultiLabelsIn(8, 0xcb007100, 24, []uint32{natCmpFar}, []uint16{1}, make([][]uint32, 1), []uint16{1})
		dp.AddRouteV4MultiLabelsIn(8, 0x0a000000, 24, []uint32{lanHost}, []uint16{0}, make([][]uint32, 1), []uint16{1})
	}
	r.h.st.eif.Store(!c.adf)
	if c.prep != nil {
		c.prep(r)
	}
	c.nat.SetCGStore(r.h)
	dp.SetNAT(c.nat)
	if c.acl == nil {
		dp.SetFeature("acl-output", false)
	} else {
		dp.SetACL(ACLConfig{MaxIf: 2, HasIn: true, HasOut: true, Filters: admitFilters, Attach: c.acl})
		dp.SetFeature("acl-output", dp.hasOutFilter)
		// This is about NAT: no flow expires, and none has to make room.
		r.flows = NewFlowTable(1<<15, time.Now().Unix())
		const never = 1 << 20
		r.flows.ft.setTimeouts(flowTimeouts{tcpEstablished: never, tcpTransitory: never, tcpClosed: never, udp: never, icmp: never, other: never})
		dp.InitFlowsFromHandle(r.flows)
	}
	dp.TxHook = func(id BufferID, m *PacketBuffer, b []byte) {
		if m.GSOType != 0 { // b is only its first buffer
			b = make([]byte, dp.Pool.Total(id))
			b = b[:dp.Pool.ChainInto(id, b)]
		}
		r.out = append(r.out, fmt.Sprintf("sent %d>%d gso %d %x", m.InputIf, m.OutputIf, m.GSOType, b))
		if err := natCmpSuperSums(m.GSOType, b); err != nil {
			r.badSum = append(r.badSum, fmt.Sprintf("vector %d: %v", r.vector, err))
		}
	}
	if c.twin {
		c.twin = false
		r.twin = newNATCmpRig(c, nat44)
		r.twin.share(r, c.nat)
	}
	return r
}

// share puts r on the store of o, as another worker with these rules.
func (r *natCmpRig) share(o *natCmpRig, rules NATConfig) {
	r.h, r.sec = o.h, o.sec
	rules.SetCGStore(o.h)
	r.dp.SetNAT(rules)
}

// countSteered counts, vector by vector, the packets from inside that the short path has
// steered to the table of the rule's outside interface. If some packets of a vector tried
// in vain though the look ahead had seen their session, it takes them all for steered
// ones and subtracts them, so it never counts too many.
func (r *natCmpRig) countSteered(nat44 func(*Dataplane, *Node, *Frame)) func(*Dataplane, *Node, *Frame) {
	return func(dp *Dataplane, n *Node, in *Frame) {
		v := dp.natVec
		ids, short, missed := in.Buffers, v.short, v.missed // natAhead.at is a place in this frame
		nat44(dp, n, in)
		short, missed = v.short-short, v.missed-missed
		steered, inVain := 0, int(missed)
		for _, x := range v.pkts[:short+missed] {
			if x.sess == cgNil {
				inVain--
			} else if x.rev == 0 && dp.Pool.steered[ids[x.at]] != 0 {
				steered++
			}
		}
		r.steered += max(0, steered-inVain)
	}
}

// spy writes down each packet as NAT leaves it.
func (r *natCmpRig) spy(dp *Dataplane, n *Node, in *Frame) {
	if r.spoil != nil {
		r.spoil(dp, in)
	}
	var nexts [MaxFrame]uint8
	p := dp.Pool
	for i, id := range in.Buffers[:in.N] {
		nexts[i] = NextForward
		m := &p.meta[id]
		if m.GSOType != 0 {
			r.super++
		}
		if h := p.Bytes(id, m)[m.L3Off:]; r.gaveBack && m.InputIf == r.inside && len(h) >= 20 &&
			binary.BigEndian.Uint32(h[16:]) == natCmpFar && binary.BigEndian.Uint32(h[12:])>>8 == natExt>>8 {
			r.toFar++
		}
		waits := "no"
		if p.waiting(id) {
			r.waits++
			waits = fmt.Sprintf("%d %v", p.waits[id], p.arriveKey[id])
		}
		r.out = append(r.out, fmt.Sprintf("NAT %+v from %d waits %s len %d %x", *m, p.steered[id], waits, p.LiveLen(id, m), p.Bytes(id, m)))
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// tick sets the store's clock d seconds on. In a synctest bubble it stands still until
// the next tick. Outside of one it goes on, and the next second begins after 0.7 s.
func (r *natCmpRig) tick(d int64) {
	r.sec += d
	if r.twin != nil {
		r.twin.sec = r.sec
	}
	r.h.st.epoch = time.Now().UnixNano() - r.sec*1e9 - 3e8
}

// takeFar gives the router the address of a remote host that live sessions talk to.
func (r *natCmpRig) takeFar() {
	r.farIsLocal(false)
	r.dp.SetInterfaceAddr(1, natCmpFar)
	r.farIsLocal(true)
	r.gaveBack = false
}

// giveFarBack undoes that: the host is a neighbor again.
func (r *natCmpRig) giveFarBack() {
	r.farIsLocal(true)
	r.dp.RemoveInterfaceAddr(1, natCmpFar, 32)
	r.dp.AddNeighborStatic(1, natCmpFar, natCmpFarMAC)
	r.farIsLocal(false)
	r.gaveBack = true
}

func (r *natCmpRig) farIsLocal(want bool) {
	if r.dp.dstIsLocalV4(r.dp.v4FibForIf(r.inside), natCmpFar) != want {
		panic(fmt.Sprint("setup: the remote host is an address of the router: ", !want))
	}
}

// lease gives back the PCP leases and takes new ones.
func (r *natCmpRig) lease() {
	for _, p := range r.pins {
		r.h.UnpinMapping(p.MapIdx, p.SubIdx)
	}
	r.pins = nil
	for i := range uint32(6) {
		for _, pr := range []uint8{protoUDP, protoTCP} {
			if p, st := r.h.PinMapping(CGPinReq{Proto: pr, InAddr: natCmpInIP + i, InPort: uint16(3000 + i%5), ExtAddr: natExt}); st == CGPinOK {
				r.pins = append(r.pins, p)
			}
		}
	}
}

// natCmpPkt is a packet on its way into both routers.
type natCmpPkt struct {
	outside uint16 // the outside interface it arrives on; 0: from inside
	b       []byte
	gso     bool
	atEnd   bool // its last byte is the last one of the buffer
}

func (r *natCmpRig) run(v []natCmpPkt) {
	if r.twin != nil && r.vector%2 == 1 {
		r.twin.run(v)
		r.out = r.twin.out
		return
	}
	r.tick(0)
	r.out = r.out[:0]
	r.runFrame(v)
}

// runFrame sends a vector and leaves the clock alone.
func (r *natCmpRig) runFrame(v []natCmpPkt) {
	f := r.dp.GetFrame()
	p := r.dp.Pool
	for _, q := range v {
		b := q.b
		if q.outside == 0 && r.inside != 0 && !q.gso {
			b = slices.Concat(b[:12], []byte{0x81, 0, 0, natCmpVLAN}, b[12:])
		}
		var id BufferID
		if q.gso {
			typ, hdr, csum := uint8(gsoTypeTCPv4), 54, 16
			if b[EthHeaderLen+9] == protoUDP {
				typ, hdr, csum = gsoTypeUDPL4, 42, 6
			}
			// Of its checksum only the part of the addresses is there. The rest is
			// for whoever cuts the frame into packets.
			b = slices.Clone(b)
			binary.BigEndian.PutUint16(b[34+csum:], natCmpSeed(b[EthHeaderLen:]))
			id, _ = p.AllocChainFrom(b)
			m := p.Meta(id)
			m.InputIf, m.GSOType = q.outside, typ
			p.SetGSO(id, 0, 1000, hdr, 34, csum)
		} else {
			id, _ = p.Alloc()
			at := Headroom
			if q.atEnd {
				at = p.capacity - len(b)
			}
			copy(p.Data(id)[at:], b)
			p.Meta(id).Reset(uint16(at), uint16(len(b)), q.outside)
		}
		f.Buffers[f.N] = id
		f.N++
	}
	r.dp.SendFrame(r.dp.EthernetInput, f)
	r.dp.RunPending()
}

// sessions lists the NAT sessions.
func (r *natCmpRig) sessions() []string {
	st := r.h.st
	var s []string
	for _, i := range liveIndices(st) {
		e := st.sessions.at(i)
		s = append(s, fmt.Sprintf("session %x:%d > %x:%d as %x:%d table %d back to %d state %x packets %d bytes %d at %d, all of it %x", e.inAddr, e.inPort,
			e.remAddr, e.remPort, e.extAddr, e.extPort, e.vrf, e.retIf, e.state.Load(), e.pkts.Load(), e.bytes.Load(), e.lastSeen.Load(),
			*(*[unsafe.Sizeof(*e)]byte)(unsafe.Pointer(e)))) // also a field that is added some day
	}
	sort.Strings(s)
	return s
}

// state is everything that is left behind by the vectors so far.
func (r *natCmpRig) state() []string {
	st, dp := r.h.st, r.dp
	s := append([]string{
		fmt.Sprintf("NAT counters %+v", dp.Nat),
		fmt.Sprintf("rule counters %+v, last rules %d %d", dp.nat.rules, dp.natRuleS, dp.natRuleD),
		fmt.Sprintf("drops %v, later fragments %d", dp.Drops, dp.FragNoL4),
		fmt.Sprintf("store: created %d expired %d expedited %d full %d no port %d hairpins %d by mapping %d", st.created.Load(), st.expired.Load(), st.expedited.Load(),
			st.full.Load(), st.noPort.Load(), st.hairpin.Load(), st.eifAccept.Load()),
		fmt.Sprintf("table: %v", r.h.verifyAtRest()),
		fmt.Sprintf("free buffers %d", len(dp.Pool.free)),
	}, r.sessions()...)
	if r.twin != nil {
		s = append(s, r.twin.state()...)
	}
	if r.flows != nil {
		all, _ := r.flows.Snapshot(FlowFilter{}, time.Now().Unix())
		var fl []string
		for _, f := range all {
			fl = append(fl, fmt.Sprintf("flow %d %s:%d > %s:%d table %d %s %s packets %d bytes %d answered %v age %d idle %d", f.Proto, f.Src, f.SrcPort, f.Dst, f.DstPort,
				f.Scope, f.State, f.Admission, f.Packets, f.Bytes, f.SeenReply, f.AgeSec, f.IdleSec))
		}
		sort.Strings(fl)
		s = append(s, fl...)
		hits, denied := dp.ACLStats()
		sort.Slice(hits, func(i, j int) bool { return hits[i].Filter+"/"+hits[i].Term < hits[j].Filter+"/"+hits[j].Term })
		s = append(s, fmt.Sprintf("filters %+v, denied %d", hits, denied))
	}
	return s
}

// natCmpGen makes the vectors.
type natCmpGen struct {
	cfg  natCmpConf
	rng  *rand.Rand
	st   *cgStore
	back []natCmpLive // live sessions
	kind map[string]int
}

// natCmpLive has a packet for each direction of a session. A hairpin has no packet
// from outside.
type natCmpLive struct{ out, in natCmpPkt }

var natCmpFlags = []uint8{0x10, 0x10, 0x10, 0x10, 0x10, 0x18, 0x18, 0x18, 0x50, 0xd0, 0x30, 2, 2, 0x12, 0x11, 0x14, 4}

// refresh takes the live sessions of a router as the ones to talk on.
func (g *natCmpGen) refresh(st *cgStore) {
	g.st, g.back = st, g.back[:0]
	for _, i := range liveIndices(st) {
		e := st.sessions.at(i)
		pr := cgProtoOf(e.state.Load())
		if pr != protoUDP && pr != protoTCP {
			continue
		}
		l := natCmpLive{out: natCmpPkt{b: natCmpBytes(e.inAddr, e.remAddr, pr, e.inPort, e.remPort, 9, 16, false, 0, true)}}
		if e.remAddr>>8 != 0x0a0000 {
			l.in = natCmpPkt{outside: 1, b: natCmpBytes(e.remAddr, e.extAddr, pr, e.remPort, e.extPort, 9, 16, false, 0, true)}
			if g.cfg.vrf && g.rng.Intn(4) > 0 {
				l.in.outside = 2
			}
		}
		g.back = append(g.back, l)
	}
	g.rng.Shuffle(len(g.back), func(i, j int) { g.back[i], g.back[j] = g.back[j], g.back[i] })
	g.back = g.back[:min(60, len(g.back))]
}

// one is a packet of one of these sessions, more often from outside.
func (g *natCmpGen) one() natCmpPkt {
	l := g.back[g.rng.Intn(len(g.back))]
	if l.in.b == nil || g.rng.Intn(3) == 0 {
		return l.out
	}
	return l.in
}

// inStore asks the store whether both packets still belong to one session.
func (g *natCmpGen) inStore(l natCmpLive) bool {
	key := func(b []byte, table uint32) cgKey {
		h := b[EthHeaderLen:]
		return cgMakeKey(h[9], binary.BigEndian.Uint32(h[12:]), binary.BigEndian.Uint32(h[16:]), binary.BigEndian.Uint16(h[20:]), binary.BigEndian.Uint16(h[22:]), table)
	}
	table := uint32(0)
	if g.cfg.own {
		table = 8
	}
	i, ok := g.st.lookup(key(l.out.b, table), cgFwd)
	k, ok2 := g.st.lookup(key(l.in.b, 0), cgRev)
	return ok && ok2 && i == k
}

// live is a packet of a session that was there a moment ago.
func (g *natCmpGen) live() natCmpPkt {
	if len(g.back) == 0 {
		return g.other()
	}
	return g.again(g.one(), natCmpFlags[g.rng.Intn(11)])
}

// again is another packet of o's conversation and direction.
func (g *natCmpGen) again(o natCmpPkt, flags uint8) natCmpPkt {
	h := o.b[EthHeaderLen:]
	n := g.rng.Intn(70)
	if o.gso = g.rng.Intn(12) == 0 && !g.cfg.vrf && !g.cfg.vlan; o.gso {
		n = 5000
		g.kind[map[bool]string{true: "UDP super-frame", false: "TCP super-frame"}[h[9] == protoUDP]]++
	}
	o.b = natCmpBytes(binary.BigEndian.Uint32(h[12:]), binary.BigEndian.Uint32(h[16:]), h[9], binary.BigEndian.Uint16(h[20:]),
		binary.BigEndian.Uint16(h[22:]), n, flags, false, 0, g.rng.Intn(4) > 0)
	if o.atEnd = !o.gso && g.rng.Intn(8) == 0; o.atEnd {
		g.kind["at the end of the buffer"]++
	}
	return o
}

// other is a packet of any kind: new flows, odd headers, other protocols, and
// addresses that mean something to the router.
func (g *natCmpGen) other() natCmpPkt {
	rng := g.rng
	src, dst := natCmpInIP+uint32(rng.Intn(6)), natCmpFar+uint32(rng.Intn(2))
	sp, dp := uint16(3000+rng.Intn(5)), uint16(80)
	if rng.Intn(60) == 0 {
		src = 0x0b000001 // no rule covers it
	}
	if rng.Intn(10) == 0 {
		sp, dp = 0x101, 0x100 // what three no-operation options look like
	}
	switch rng.Intn(24) {
	case 0:
		dst, dp = natExt+uint32(rng.Intn(2)), uint16(1024+rng.Intn(30))
	case 1:
		dst, dp = natExt, 53
	case 2:
		dst = natExt + 9
	case 3:
		dst = routerIP
	case 4:
		dst = natCmpInIP + uint32(rng.Intn(6))
	case 5:
		dst = natExt + 8
	}
	flags, pay, l4 := natCmpFlags[rng.Intn(len(natCmpFlags))], rng.Intn(70), []uint8{protoUDP, protoTCP}[rng.Intn(2)]
	switch k := rng.Intn(26); {
	case k < 6:
		return natCmpPkt{b: natCmpBytes(src, dst, protoUDP, sp, dp, pay, 0, false, 0, rng.Intn(4) > 0)}
	case k < 13:
		return natCmpPkt{b: natCmpBytes(src, dst, protoTCP, sp, dp, pay, flags, false, 0, true)}
	case k < 15:
		g.kind["ICMP"]++
		return natCmpPkt{b: natCmpBytes(src, dst, protoICMP, sp, 0, pay, 0, false, 0, true)}
	case k == 15:
		g.kind["IP options"]++
		return natCmpPkt{b: natCmpBytes(src, dst, l4, sp, dp, pay, 16, true, 0, true)}
	case k == 16:
		g.kind["fragment"]++
		return natCmpPkt{b: natCmpBytes(src, dst, protoUDP, sp, dp, 16, 0, false, 0x2000, true)}
	case k == 17:
		return natCmpPkt{b: natCmpBytes(src, dst, protoUDP, sp, dp, 16, 0, false, 3, true)}
	case k == 18:
		return natCmpPkt{b: natCmpBytes(src, dst, 47, 0, 0, pay, 0, false, 0, true)}
	case k == 19 && len(g.back) > 0: // a stranger, to a port that is in use
		g.kind["stranger"]++
		o := g.one().b[EthHeaderLen:]
		return natCmpPkt{outside: 1, b: natCmpBytes(0xcb00710b, binary.BigEndian.Uint32(o[16:]), o[9], 99, binary.BigEndian.Uint16(o[22:]), pay, flags, false, 0, true)}
	case k < 21:
		return natCmpPkt{outside: 1, b: natCmpBytes(dst, natExt, l4, dp, uint16(1024+rng.Intn(40)), pay, flags, false, 0, true)}
	default: // its header is cut off, or bytes follow that are not part of it
		q := g.live0(natCmpBytes(src, dst, l4, sp, dp, 4, flags, false, 0, true))
		if rng.Intn(3) == 0 {
			g.kind["trailing bytes"]++
			q.b = append(q.b, make([]byte, 1+rng.Intn(12))...)
			return q
		}
		g.kind["cut off"]++
		n := IPv4HeaderLen + rng.Intn(24)
		q.b = q.b[:EthHeaderLen+min(n, len(q.b)-EthHeaderLen)]
		h := q.b[EthHeaderLen:]
		binary.BigEndian.PutUint16(h[2:], uint16(len(h)))
		h[10], h[11] = 0, 0
		binary.BigEndian.PutUint16(h[10:], ChecksumIPv4(h[:IPv4HeaderLen]))
		q.atEnd = rng.Intn(2) == 0
		return q
	}
}

// live0 is a small packet of a live session, or b if there is none.
func (g *natCmpGen) live0(b []byte) natCmpPkt {
	if len(g.back) == 0 || g.rng.Intn(4) == 0 {
		return natCmpPkt{b: b}
	}
	o := g.one()
	o.b = slices.Clone(o.b)
	return o
}

// talk is a few packets of one TCP conversation in a row, both directions, in
// which one packet changes what the next one meets.
func (g *natCmpGen) talk() []natCmpPkt {
	sp := uint16(3000 + g.rng.Intn(5))
	out := natCmpPkt{b: natCmpBytes(natCmpInIP+uint32(g.rng.Intn(6)), natCmpFar, protoTCP, sp, 80, 9, 16, false, 0, true)}
	in, both := out, false
	// The answer needs the external port, so the session has to be there.
	for _, i := range g.rng.Perm(len(g.back)) {
		if l := g.back[i]; l.in.b != nil && l.in.b[EthHeaderLen+9] == protoTCP && g.inStore(l) {
			out, in, both = l.out, l.in, true
			break
		}
	}
	name := []string{"SYN, data", "reset, data", "both FINs, data", "SYN-ACK, ACK"}[g.rng.Intn(4)]
	if both {
		g.kind[name]++
	}
	switch name {
	case "SYN, data":
		return []natCmpPkt{g.again(out, 2), g.again(out, 0x10), g.again(in, 0x18)}
	case "reset, data":
		return []natCmpPkt{g.again(in, 0x10), g.again(in, 4), g.again(in, 0x10), g.again(out, 0x10)}
	case "both FINs, data":
		return []natCmpPkt{g.again(out, 0x11), g.again(in, 0x11), g.again(out, 0x10), g.again(in, 0x10)}
	}
	return []natCmpPkt{g.again(in, 0x12), g.again(out, 0x10), g.again(in, 0x10)}
}

// vector is a mix of everything, or one of the shapes in which packets of live
// sessions and others can follow each other.
func (g *natCmpGen) vector() []natCmpPkt {
	rng := g.rng
	n := 1 + rng.Intn(64)
	shape := []string{"mixed", "mixed", "mixed", "mixed", "all live", "none live", "the last one live", "every second one live"}[rng.Intn(8)]
	g.kind[shape]++
	var v []natCmpPkt
	for i := 0; i < n; i++ {
		live := false
		switch shape {
		case "mixed":
			if rng.Intn(30) == 0 && n-i >= 4 {
				t := g.talk()
				v = append(v, t...)
				i += len(t) - 1
				continue
			}
			live = rng.Intn(48) > 25
		case "all live":
			live = true
		case "the last one live":
			live = i == n-1
		case "every second one live":
			live = i%2 == 0
		}
		if live {
			v = append(v, g.live())
		} else {
			v = append(v, g.other())
		}
	}
	return v
}

// natCmpBytes is an IPv4 packet with real checksums.
func natCmpBytes(src, dst uint32, proto uint8, sp, dp uint16, payload int, flags uint8, options bool, frag uint16, udpSum bool) []byte {
	ihl, l4 := 20, 8
	if options {
		ihl = 24
	}
	if proto == protoTCP {
		l4 = 20
	}
	p := make([]byte, EthHeaderLen+ihl+l4+payload)
	copy(p, []byte{2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 9, 8, 0})
	h := p[EthHeaderLen:]
	h[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(h[2:], uint16(len(h)))
	binary.BigEndian.PutUint16(h[4:], uint16(src^uint32(sp)))
	binary.BigEndian.PutUint16(h[6:], frag)
	h[8], h[9] = 64, proto
	binary.BigEndian.PutUint32(h[12:], src)
	binary.BigEndian.PutUint32(h[16:], dst)
	if options {
		copy(h[20:], []byte{1, 1, 1, 0})
	}
	binary.BigEndian.PutUint16(h[10:], ChecksumIPv4(h[:ihl]))
	b := h[ihl:]
	for i := range b {
		b[i] = byte(i*7) ^ byte(src) ^ byte(sp)
	}
	switch proto {
	case protoUDP:
		binary.BigEndian.PutUint16(b[0:], sp)
		binary.BigEndian.PutUint16(b[2:], dp)
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
		b[6], b[7] = 0, 0
		if udpSum {
			binary.BigEndian.PutUint16(b[6:], natCmpL4Sum(h, ihl))
		}
	case protoTCP:
		binary.BigEndian.PutUint16(b[0:], sp)
		binary.BigEndian.PutUint16(b[2:], dp)
		b[12], b[13], b[16], b[17] = 0x50, flags, 0, 0
		binary.BigEndian.PutUint16(b[16:], natCmpL4Sum(h, ihl))
	case protoICMP:
		b[0], b[1], b[2], b[3] = 8, 0, 0, 0
		binary.BigEndian.PutUint16(b[4:], sp)
		binary.BigEndian.PutUint16(b[2:], ^onesComplementSum(b))
	}
	return p
}

// natCmpPseudo is what the addresses of the packet in h add to its UDP or TCP checksum.
func natCmpPseudo(h []byte) []byte {
	ps := make([]byte, 12, len(h))
	copy(ps, h[12:20])
	ps[9] = h[9]
	binary.BigEndian.PutUint16(ps[10:], uint16(len(h)-int(h[0]&15)*4))
	return ps
}

// natCmpL4Sum is the checksum of the UDP or TCP packet in h whose own field is 0.
func natCmpL4Sum(h []byte, ihl int) uint16 {
	c := ^onesComplementSum(append(natCmpPseudo(h), h[ihl:]...))
	if c == 0 && h[9] == protoUDP {
		c = 0xffff
	}
	return c
}

// natCmpSeed is what the checksum field of the super-frame in h holds.
func natCmpSeed(h []byte) uint16 { return onesComplementSum(natCmpPseudo(h)) }

// natCmpSuperSums checks a super-frame that was sent: the part of the checksum it
// carries, and the checksums of the packets that it is cut into.
func natCmpSuperSums(typ uint8, b []byte) error {
	if typ == 0 {
		return nil
	}
	hdr, at := 54, 50
	if typ == gsoTypeUDPL4 {
		hdr, at = 42, 40
	}
	// To a receiver zero and ffff are the same sum, but a UDP packet with zero has none.
	if got, want := binary.BigEndian.Uint16(b[at:]), natCmpSeed(b[EthHeaderLen:]); got%0xffff != want%0xffff {
		return fmt.Errorf("a super-frame carries %04x, its addresses make %04x", got, want)
	}
	plan, ok := PlanGSO(typ, 1000, hdr, 34, b, len(b), 1514)
	if !ok || plan.Count < 2 {
		return fmt.Errorf("a super-frame makes %d packets, %v", plan.Count, ok)
	}
	for i := range plan.Count {
		seg := make([]byte, 1514)
		seg = seg[:BuildGSOSeg(b, &plan, i, seg)]
		sum := binary.BigEndian.Uint16(seg[at:])
		seg[at], seg[at+1] = 0, 0
		if want := natCmpL4Sum(seg[EthHeaderLen:], 20); sum%0xffff != want%0xffff || sum == 0 && typ == gsoTypeUDPL4 || !ChecksumValid(seg[EthHeaderLen:34]) || string(seg[26:38]) != string(b[26:38]) {
			return fmt.Errorf("packet %d of a super-frame has the checksum %04x, want %04x", i, sum, want)
		}
	}
	return nil
}

// natCompare runs vectors through router a and router b until something
// differs. It returns the vector in which that was, and what. It has to run in a
// synctest bubble.
func natCompare(cfg natCmpConf, a, b *natCmpRig, g *natCmpGen, vectors int, before func(v int)) (int, error) {
	both := func(f func(r *natCmpRig)) { f(a); f(b) }
	differ := func(what string, x, y []string) error {
		if slices.Equal(x, y) {
			return nil
		}
		for i := range max(len(x), len(y)) {
			var p, q string
			if i < len(x) {
				p = x[i]
			}
			if i < len(y) {
				q = y[i]
			}
			if p != q {
				return fmt.Errorf("%s %d:\nfirst  %s\nsecond %s", what, i, p, q)
			}
		}
		return nil
	}
	for v := range vectors {
		// A slow time, in which connections live, and a fast one, in which all expire.
		d := int64(0)
		if v%300 > 250 {
			d = int64(g.rng.Intn(20))
		} else if g.rng.Intn(20) == 0 {
			d = 1
		}
		time.Sleep(time.Duration(d) * time.Second) // the bubble's clock, by which fragments are forgotten too
		both(func(r *natCmpRig) {
			if r.tick(d); d > 0 { // the clock jumps: eight seconds' worth of the sweep's ticks, which catch up
				for range 8 {
					r.h.sweepASecond()
				}
			}
			if cfg.every != nil {
				cfg.every(r, v)
			}
			if v%200 == 199 {
				r.tick(0)
				r.h.Clear(natCmpInIP+1, nil)
				r.h.SweepBlocks()
			}
		})
		if v%7 == 3 {
			g.refresh(a.h.st)
		}
		if before != nil {
			before(v)
		}
		vec := g.vector()
		both(func(r *natCmpRig) { r.vector = v; r.run(vec) })
		if err := differ("packet", a.out, b.out); err != nil {
			return v, err
		}
		if err := differ("state", a.state(), b.state()); err != nil {
			return v, err
		}
	}
	return vectors, nil
}

// inBubble gives a test a clock that only time.Sleep moves.
func inBubble(f func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) { synctest.Test(t, f) }
}

func TestNATCompare(t *testing.T) {
	vectors, part := 700, 1
	if raceEnabled {
		vectors, part = 280, 4
	}
	for i, cfg := range natCmpConfs() {
		t.Run(cfg.name, inBubble(func(t *testing.T) {
			a := newNATCmpRig(cfg, nat44Long)
			cfg.stride = 4160 // as in a card's memory; nothing of it shows
			b := newNATCmpRig(cfg, Nat44Fn)
			g := &natCmpGen{cfg: cfg, rng: rand.New(rand.NewSource(int64(i))), kind: map[string]int{}}
			if v, err := natCompare(cfg, a, b, g, vectors, nil); err != nil {
				t.Fatalf("vector %d, %v", v, err)
			}
			if bad := b.h.verifyAtRest(); len(bad) != 0 {
				t.Fatal(bad)
			}
			// The comparison says nothing about what never came.
			st := b.h.st
			t.Logf("created %d, expired %d, expedited %d, super-frames %d, waited %d and %d, to the remote again %d, steered %d, %v", st.created.Load(), st.expired.Load(), st.expedited.Load(), b.super, b.arrived, b.waits, b.toFar, b.steered, g.kind)
			if st.created.Load() < uint64(500/part) || st.expired.Load() < uint64(100/part) || st.expedited.Load() < uint64(20/part) {
				t.Error("hardly a session came and went")
			}
			tried := b.dp.natVec.short + b.dp.natVec.missed
			t.Logf("%d of %d packets took the short path", b.dp.natVec.short, tried)
			if b.dp.natVec.short < uint64(1000/part) || b.dp.natVec.missed < uint64(100/part) || b.dp.natVec.missed > tried*2/3 {
				t.Error("too few packets took the short path, or too few tried in vain")
			}
			if a.dp.natVec.short+a.dp.natVec.missed != 0 {
				t.Error("setup: the first router took the short path")
			}
			if !cfg.vrf && !cfg.vlan && (b.super == 0 || g.kind["UDP super-frame"] < 8/part || g.kind["TCP super-frame"] < 8/part) {
				t.Error("too few super-frames")
			}
			if cfg.acl != nil && b.arrived < 300/part {
				t.Error("hardly a packet waited for its admission before NAT", b.arrived)
			}
			for _, k := range []string{"mixed", "all live", "none live", "the last one live", "every second one live", "ICMP", "IP options", "fragment", "stranger",
				"trailing bytes", "cut off", "at the end of the buffer", "SYN, data", "reset, data", "both FINs, data", "SYN-ACK, ACK"} {
				if g.kind[k] < 8/part {
					t.Errorf("%q came %d times", k, g.kind[k])
				}
			}
			if cfg.nat.Masquerade[0].HasOutIf && b.steered < 1000/part {
				t.Error("hardly a packet from inside was steered on the short path", b.steered)
			}
			bad := append(a.badSum, b.badSum...)
			if cfg.twin {
				bad = append(append(bad, a.twin.badSum...), b.twin.badSum...)
			}
			if len(bad) != 0 {
				t.Errorf("%d bad super-frames, %s", len(bad), bad[0])
			}
			if strings.HasPrefix(cfg.name, "rules ") && b.toFar < 200/part {
				t.Error("hardly a packet to the remote host after the router gave its address back", b.toFar)
			}
		}))
	}
}

// The count of steered packets takes neither one from outside for them, nor one that
// comes after a dropped packet for another one.
func TestNATCompareCountsSteered(t *testing.T) {
	confs := natCmpConfs()
	g := natAheadRigsFor(t, confs[slices.IndexFunc(confs, func(c natCmpConf) bool { return c.name == "steered" })])
	one := natAheadFlow{natCmpInIP, 3000, 80, natCmpFar, protoUDP}
	g.open(one)
	// A host may have one session, so a second one is refused.
	g.a.h.st.limits.maxSessions.Store(1)
	g.b.h.st.limits.maxSessions.Store(1)
	dropped := natAheadFlow{natCmpInIP, 3001, 80, natCmpFar, protoUDP}.out(0)
	for _, tc := range []struct {
		kinds string // dropped, inside, or an answer from outside
		want  int
	}{{"i", 1}, {"a", 0}, {"di", 1}, {"dia", 1}, {"daiaddi", 2}, {"iiad", 2}} {
		before := g.b.steered
		short, _ := g.run(nil, func(r *natCmpRig) (v []natCmpPkt) {
			for _, k := range tc.kinds {
				v = append(v, map[rune]natCmpPkt{'d': dropped, 'i': one.out(0), 'a': one.answer(t, r, 0)}[k])
			}
			return v
		})
		d := strings.Count(tc.kinds, "d")
		if len(g.b.out) != 2*(len(tc.kinds)-d) || int(short) != len(tc.kinds)-d {
			t.Fatalf("setup: %s: %d took the short path, %v", tc.kinds, short, g.b.out)
		}
		if n := g.b.steered - before; n != tc.want {
			t.Errorf("%s: counted %d steered packets, want %d", tc.kinds, n, tc.want)
		}
	}
}

// A session fills one cache line, which is what the look ahead fetches.
func TestNATCompareSessionSize(t *testing.T) {
	if n := unsafe.Sizeof(cgSession{}); n != 64 {
		t.Errorf("a session has %d bytes, want 64", n)
	}
}

// Every checksum a small packet can have, UDP and TCP, both directions. A UDP
// checksum that comes out as zero has to be sent as ffff, for zero says that
// there is none.
func TestNATCompareChecksums(t *testing.T) {
	cfg := natCmpConfs()[0]
	for _, pr := range []uint8{protoUDP, protoTCP} {
		for _, ext := range []uint16{3000, 4001} { // the external port: the inside one, and another
			a, b := newNATCmpRig(cfg, nat44Long), newNATCmpRig(cfg, Nat44Fn)
			both := func(v ...natCmpPkt) {
				a.run(v)
				b.run(v)
				if !slices.Equal(a.out, b.out) || len(a.out) != 2*len(v) {
					t.Fatalf("protocol %d: %d packets\n%v\n%v", pr, len(v), a.out, b.out)
				}
			}
			out := natCmpBytes(natCmpInIP, natCmpFar, pr, 3000, 80, 20, 2, false, 0, true)
			for _, r := range []*natCmpRig{a, b} {
				if p, st := r.h.PinMapping(CGPinReq{Proto: pr, InAddr: natCmpInIP, InPort: 3000, ExtAddr: natExt, PreferPort: ext}); st != CGPinOK || p.ExtPort != ext {
					t.Fatal("setup: pin", st, p.ExtPort)
				}
			}
			both(natCmpPkt{b: out})
			in := natCmpBytes(natCmpFar, natExt, pr, 80, ext, 20, 0x12, false, 0, true)
			both(natCmpPkt{outside: 1, b: in})
			out[EthHeaderLen+33], in[EthHeaderLen+33] = 0x10, 0x10
			both(natCmpPkt{b: out}) // the ACK that completes the handshake
			b.dp.natVec.vain = false
			at := map[uint8]int{protoUDP: EthHeaderLen + 26, protoTCP: EthHeaderLen + 36}[pr]
			for dir, p := range [][]byte{out, in} {
				none := 0
				for x := 0; x < 65536; x += 64 {
					v := make([]natCmpPkt, 64)
					for i := range v {
						q := slices.Clone(p)
						binary.BigEndian.PutUint16(q[EthHeaderLen+42:], uint16(x+i))
						q[at], q[at+1] = 0, 0
						binary.BigEndian.PutUint16(q[at:], natCmpL4Sum(q[EthHeaderLen:], 20))
						v[i] = natCmpPkt{outside: uint16(dir), b: q}
					}
					short := b.dp.natVec.short
					both(v...)
					if n := b.dp.natVec.short - short; n != 64 {
						t.Fatalf("protocol %d, direction %d: %d of 64 packets took the short path", pr, dir, n)
					}
					for _, line := range b.out[64:] {
						q, err := hex.DecodeString(line[strings.LastIndexByte(line, ' ')+1:])
						if err != nil {
							t.Fatal(err)
						}
						sum := binary.BigEndian.Uint16(q[at:])
						q[at], q[at+1] = 0, 0
						if want := natCmpL4Sum(q[EthHeaderLen:], 20); sum != want || !ChecksumValid(q[EthHeaderLen:EthHeaderLen+20]) {
							t.Fatalf("protocol %d, direction %d: checksum %04x, want %04x", pr, dir, sum, want)
						}
						if sum == 0 || sum == 0xffff {
							none++
						}
					}
				}
				if none == 0 {
					t.Fatal("no checksum came out as zero")
				}
			}
		}
	}
}

// One small thing is done to the second router in one vector, right after NAT,
// and the comparison has to stop in that vector.
func TestNATCompareFinds(t *testing.T) {
	const at = 40
	session := func(change func(se *cgSession)) func(*Dataplane, *Frame) bool {
		return func(dp *Dataplane, _ *Frame) bool {
			live := liveIndices(dp.nat.cg)
			if len(live) == 0 {
				return false
			}
			change(dp.nat.cg.sessions.at(live[len(live)/2]))
			return true
		}
	}
	first := func(f func(p *BufferPool, id BufferID, m *PacketBuffer)) func(*Dataplane, *Frame) bool {
		return func(dp *Dataplane, in *Frame) bool {
			id := in.Buffers[0]
			f(dp.Pool, id, dp.Pool.Meta(id))
			return true
		}
	}
	waiting := func(f func(dp *Dataplane, id BufferID)) func(*Dataplane, *Frame) bool {
		return func(dp *Dataplane, in *Frame) bool {
			for _, id := range in.Buffers[:in.N] {
				if dp.Pool.waiting(id) {
					f(dp, id)
					return true
				}
			}
			return false
		}
	}
	for _, tc := range []struct {
		name string
		conf string
		do   func(dp *Dataplane, in *Frame) bool // false: nothing to do it to, try the next vector
	}{
		{"a bit of a packet", "masquerade", first(func(p *BufferPool, id BufferID, m *PacketBuffer) { p.Bytes(id, m)[m.L3Off+11] ^= 1 })},
		{"the last byte of a packet", "masquerade", first(func(p *BufferPool, id BufferID, m *PacketBuffer) { p.Bytes(id, m)[m.Length-1] ^= 1 })},
		{"a packet's length", "masquerade", first(func(_ *BufferPool, _ BufferID, m *PacketBuffer) { m.Length-- })},
		{"the table of the route lookup", "steered", first(func(p *BufferPool, _ BufferID, m *PacketBuffer) { p.steerLookup(m, 2-m.InputIf&2) })},
		{"two packets change places", "masquerade", func(dp *Dataplane, in *Frame) bool {
			if in.N < 2 {
				return false
			}
			in.Buffers[0], in.Buffers[1] = in.Buffers[1], in.Buffers[0]
			return true
		}},
		{"a packet too few", "masquerade", func(dp *Dataplane, in *Frame) bool {
			in.N--
			dp.Pool.Free(in.Buffers[in.N])
			return true
		}},
		{"a NAT counter", "masquerade", func(dp *Dataplane, _ *Frame) bool { dp.Nat.StaleReturn++; return true }},
		{"the counter of later fragments", "masquerade", func(dp *Dataplane, _ *Frame) bool { dp.FragNoL4++; return true }},
		{"the counter of a full store", "masquerade", func(dp *Dataplane, _ *Frame) bool { dp.nat.cg.full.Add(1); return true }},
		{"a rule's packets", "masquerade", func(dp *Dataplane, _ *Frame) bool { dp.nat.rules[0].Hits++; return true }},
		{"a rule's bytes", "masquerade", func(dp *Dataplane, _ *Frame) bool { dp.nat.rules[0].Bytes++; return true }},
		{"the last rule, for later fragments", "masquerade", func(dp *Dataplane, _ *Frame) bool { dp.natRuleD ^= 1; return true }},
		{"a session's packets", "masquerade", session(func(se *cgSession) { se.pkts.Add(1) })},
		{"a session's bytes", "masquerade", session(func(se *cgSession) { se.bytes.Add(1) })},
		{"a session's time", "masquerade", session(func(se *cgSession) { se.lastSeen.Add(^uint32(0)) })},
		{"a session's state", "masquerade", session(func(se *cgSession) { se.state.Store(se.state.Load() ^ cgStateFinRev) })},
		{"a session's hairpin mark", "masquerade", session(func(se *cgSession) { se.state.Store(se.state.Load() ^ cgStateHairpin) })},
		{"a packet no longer waits", "filters, the outside only answers", waiting(func(dp *Dataplane, id BufferID) { dp.Pool.unwait(id) })},
		{"a packet waits for another flow", "filters, the outside only answers", waiting(func(dp *Dataplane, id BufferID) { dp.Pool.arriveKey[id] = dp.Pool.arriveKey[id].reversed() })},
		{"a flow's time", "filters, the inside output refuses", func(dp *Dataplane, _ *Frame) bool {
			for i := range uint32(200) {
				if f := dp.flows.at(i); f.state.Load() != 0 {
					f.lastSeen.Add(^uint32(0))
					return true
				}
			}
			return false
		}},
		{"a flow is admitted", "filters, the inside output refuses", func(dp *Dataplane, _ *Frame) bool {
			for i := range uint32(200) {
				if f := dp.flows.at(i); f.state.Load() != 0 && f.state.Load()&flowStAdmitted == 0 {
					f.state.Or(flowStAdmitted)
					return true
				}
			}
			return false
		}},
	} {
		t.Run(tc.name, inBubble(func(t *testing.T) {
			confs := natCmpConfs()
			cfg := confs[slices.IndexFunc(confs, func(c natCmpConf) bool { return c.name == tc.conf })]
			a, b := newNATCmpRig(cfg, nat44Long), newNATCmpRig(cfg, Nat44Fn)
			g := &natCmpGen{cfg: cfg, rng: rand.New(rand.NewSource(1)), kind: map[string]int{}}
			now, done := 0, -1
			b.spoil = func(dp *Dataplane, in *Frame) {
				if now >= at && done < 0 && tc.do(dp, in) {
					done = now
				}
			}
			v, err := natCompare(cfg, a, b, g, at+100, func(v int) { now = v })
			if done < 0 {
				t.Fatal("setup: nothing was changed")
			}
			if err == nil || v != done {
				t.Fatalf("changed in vector %d, the comparison stopped in %d: %v", done, v, err)
			}
			t.Log(strings.SplitN(err.Error(), "\n", 2)[0])
		}))
	}
}
