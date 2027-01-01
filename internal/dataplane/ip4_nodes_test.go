package dataplane

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// nodesRig is a router with one of everything a packet can be routed to, and
// every feature the IPv4 nodes know about there to be switched on.
type nodesRig struct {
	dp  *Dataplane
	ifs []uint16 // those whose MTU changes
	log []string // what left, by tx or by drop, in that order
}

var (
	nodesHost = [6]byte{2, 9, 9, 9, 9, 1}
	nodesBond = [6]byte{2, 0, 0, 0, 0, 0xb0}
	nodesVRRP = [6]byte{0, 0, 0x5e, 0, 1, 7}
)

type nodesPunt struct{ r *nodesRig }

func (p nodesPunt) PuntFrame(ifID uint16, f []byte) {
	p.r.log = append(p.r.log, fmt.Sprintf("punt %d %x", ifID, f))
}

// nodesSink notes what is sent, and frees it.
type nodesSink struct{ r *nodesRig }

func (s nodesSink) Close() error { return nil }

func (s nodesSink) Write(dp *Dataplane, f *Frame) {
	for _, id := range f.Buffers[:f.N] {
		m := dp.Pool.Meta(id)
		s.r.log = append(s.r.log, fmt.Sprintf("tx %d %+v %x", id, *m, dp.Pool.Bytes(id, m)))
	}
	dp.Pool.FreeChainN(f.Buffers[:f.N])
}

// preselectFn stands in for an ingress policy: it chooses a member for some
// packets, as acl-input does.
func preselectFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	for _, id := range in.Buffers[:in.N] {
		if h := dp.Pool.ip4Header(id, dp.Pool.Meta(id)); h[19]&3 == 0 {
			dp.Pool.Meta(id).NextHop = fwdMake(fwdMemberSel, uint32(fwdMemberBase)+uint32(h[19]>>2&1))
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

func newNodesRig(clock *time.Time) *nodesRig {
	dp := NewForwarder(Config{Routes: -1, Outputs: 7, PoolSize: 1500, IPv4Features: []Feature{
		{Name: "acl-input", Fn: AclInputFn, Off: true},
		{Name: "preselect", Fn: preselectFn, Off: true},
		{Name: "nat44", Fn: Nat44Fn, Off: true}},
		IPv4OutputFeatures: []Feature{{Name: "acl-output", Fn: AclOutputFn, Off: true}}})
	r := &nodesRig{dp: dp}
	dp.Clock = func() time.Time { return *clock }
	dp.SetPuntSink(nodesPunt{r})
	for i := uint16(0); i < 6; i++ {
		dp.SetPortMAC(i, [6]byte{2, 0, 0, 0, 0, byte(i)})
		dp.SetInterfaceAddr(i, 0x0a000001|uint32(i)<<16)
		dp.SetPortGSOCapable(i, i != 2)
	}
	v10, v20, l2 := dp.AddInterface(0, 10), dp.AddInterface(1, 20), dp.AddInterface(2, 30)
	dp.SetInterfaceL2Bridge(l2, 7)
	dp.SetInterfaceAddr(v10, 0x0a0a0001)
	dp.SetInterfaceAddr(v20, 0x0a140001)
	r.ifs = []uint16{0, 1, 2, 3, v10, v20}
	for _, n := range []struct {
		ifID uint16
		ip   uint32
	}{{1, 0x0a010009}, {2, 0x0a020009}, {v10, 0x0a0a0009}, {v20, 0x0a140009}} {
		dp.AddNeighborStatic(n.ifID, n.ip, nodesHost)
	}
	dp.AddRouteV4(0x14000000, 16, 0x0a010009, 1)
	dp.AddRouteV4(0x14010000, 24, 0x0a020009, 2)
	dp.AddRouteV4(0x14020000, 28, 0x0a0a0009, v10)
	dp.AddRouteV4(0x14030000, 16, 0x0a140009, v20)
	dp.AddRouteV4(0x14040000, 16, 0x0a030009, 3) // its neighbor is learned from ARP, and moves
	dp.AddRouteV4Discard(0, 0x14050000, 16)
	dp.AddRouteV4Multi(0x14060000, 16, []uint32{0x0a010009, 0x0a020009}, []uint16{1, 2})
	dp.AddRouteV4(0x0a010009, 32, 0x0a010009, 1) // or what the tunnel sends has no route
	gre := dp.AddGRETunnel(0x0a010001, 0x0a010009, GREOptions{})
	dp.AddRouteViaGRE4(0, 0x14070000, 17, gre)
	dp.AddRouteV4NextTable(0, 5, 0x14078000, 17)
	dp.AddRouteV4NextTable(5, 0, 0, 0)
	bvi := dp.AddBVI(7, [6]byte{2, 0, 0, 0, 0, 0x77})
	dp.SetInterfaceAddr(bvi, 0x0a4d0001)
	dp.AddNeighborStatic(bvi, 0x0a4d0009, nodesHost)
	dp.AddRouteV4(0x14020080, 25, 0x0a4d0009, bvi)
	a, z := dp.AddLoopbackPair([6]byte{2, 0, 0, 0, 1, 1}, [6]byte{2, 0, 0, 0, 1, 2})
	dp.SetInterfaceAddr(a, 0x0a580001)
	dp.SetInterfaceAddr(z, 0x0a580002)
	dp.AddNeighborStatic(a, 0x0a580002, [6]byte{2, 0, 0, 0, 1, 2})
	dp.AddRouteV4(0x14010080, 25, 0x0a580002, a)
	dp.BindInterfaceV4Fib(z, 6)
	dp.AddRouteV4MultiLabelsIn(6, 0, 0, []uint32{0x0a010009}, []uint16{1}, make([][]uint32, 1), nil)
	dp.SetInterfaceMpls(1, true)
	dp.AddRouteV4MultiLabels(0x14080000, 16, []uint32{0x0a010009}, []uint16{1}, [][]uint32{{100}}, nil)
	dp.SetForwarding(FwdConfig{MaxIf: 6, Policies: []FwdPolicySpec{{Name: "p"}}, Attach: map[uint16]string{6: "p"}, Groups: []FwdGroupSpec{{Name: "g", Members: []FwdMemberSpec{
		{ID: fwdMemberBase, Weight: 1, Live: true, Eligible: true, NextHop: 0x0a010009, IfID: 1},
		{ID: fwdMemberBase + 1, Weight: 1, Live: true, Eligible: true, NextHop: 0x0a020009, IfID: 2}}}}})

	short := ACLAttach{Ingress: []string{"f"}, Egress: []string{"f"}}
	dp.SetACL(ACLConfig{MaxIf: 8, HasIn: true, HasOut: true, // at work once its nodes are switched on
		Filters: []ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true, Rules: []ACLRuleSpec{
			{Name: "short", Proto: aclAnyProto, MatchLen: true, LenLo: 20, LenHi: 70, Disp: ACLDeny}}}},
		Attach: map[uint16]ACLAttach{0: short, 1: short, 2: short}})

	dp.Sink = nodesSink{r} // not TxHook, which tx asks about
	dp.Nodes[dp.dropNode].Fn = func(dp *Dataplane, n *Node, in *Frame) {
		for _, id := range in.Buffers[:in.N] {
			r.log = append(r.log, fmt.Sprintf("drop %d %+v", id, *dp.Pool.Meta(id)))
		}
		dropFn(dp, n, in)
	}
	return r
}

// nodesSwitches are the features, one by one. Each is something that a node
// asks about, or that puts a node or a kind of interface in the packet's way.
// TestNodesMatchReference switches each on by itself, and then several at a
// time. When one of the nodes learns to ask about something new, add it here:
// without that, the comparison never sees it switched on.
var nodesSwitches = []struct {
	name string
	on   func(r *nodesRig)
}{
	{"acl", func(r *nodesRig) { r.dp.SetFeature("acl-input", true) }},
	{"acl output", func(r *nodesRig) { r.dp.SetFeature("acl-output", true) }},
	{"policy", func(r *nodesRig) { r.dp.SetFeature("preselect", true) }},
	{"nat", func(r *nodesRig) {
		r.dp.SetNAT(NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside},
			Static: []NATStaticRule{{Name: "s", Internal: 0x14000001, External: 0xc6336405}}})
		r.dp.SetFeature("nat44", true)
	}},
	{"tcp-mss", func(r *nodesRig) { r.dp.SetInterfaceTCPMSS(1, 1000) }},
	{"bond", func(r *nodesRig) {
		b := r.dp.AddBond(nodesBond, []uint16{4, 5})
		s := r.dp.AddBondSubif(b, 40)
		r.dp.SetInterfaceAddr(b, 0x0a600001)
		r.dp.SetInterfaceAddr(s, 0x0a610001)
		r.dp.AddNeighborStatic(b, 0x0a600009, nodesHost)
		r.dp.AddNeighborStatic(s, 0x0a610009, nodesHost)
		r.dp.AddRouteV4(0x14090000, 17, 0x0a600009, b)
		r.dp.AddRouteV4(0x14098000, 17, 0x0a610009, s)
	}},
	{"bond down", func(r *nodesRig) {
		b := r.dp.AddBond(nodesBond, []uint16{4, 5})
		r.dp.AddNeighborStatic(b, 0x0a600009, nodesHost)
		r.dp.AddRouteV4(0x14090000, 16, 0x0a600009, b)
		r.dp.SetBondActive(b, nil)
	}},
	{"vrrp", func(r *nodesRig) {
		r.dp.SetVRRP(0, []VRRPGroup{{VRID: 7, Active: true, Addrs4: []uint32{0x0a0000fe}}})
	}},
	{"dhcp", func(r *nodesRig) { r.dp.SetDHCP(0, true, [6]byte{2, 0, 0, 0, 0, 0}) }},
	{"linux-cp", func(r *nodesRig) { r.dp.SetInterfaceLCP(0, true) }},
	{"capture", func(r *nodesRig) {
		r.dp.ArmCapture(CaptureTargets{Ports: []uint16{0, 1}}, CaptureFilter{}, 1<<20)
	}},
	{"trace", func(r *nodesRig) { r.dp.ArmTrace(50) }},
	{"profile", func(r *nodesRig) { r.dp.profiling = true }},
	{"vrf", func(r *nodesRig) { r.dp.BindInterfaceV4Fib(r.ifs[4], 6) }},
	{"hook", func(r *nodesRig) {
		r.dp.TxHook = func(id BufferID, _ *PacketBuffer, _ []byte) {
			r.log = append(r.log, fmt.Sprint("hook ", id, r.dp.TxPerIf, r.dp.TxBytesPerIf))
		}
	}},
	{"no ingress counters", func(r *nodesRig) { r.dp.RxPerIf = r.dp.RxPerIf[:1]; r.dp.RxBytesPerIf = r.dp.RxBytesPerIf[:1] }},
	{"no egress counters", func(r *nodesRig) {
		r.dp.TxPerIfLog = r.dp.TxPerIfLog[:2]
		r.dp.TxBytesPerIfLog = r.dp.TxBytesPerIfLog[:2]
	}},
}

// nodesFrame is a frame for the rig: usually one that is forwarded, and one
// time in odd with something that makes it anything else. super asks for a
// super-frame made of it.
func nodesFrame(r *rand.Rand, odd int, port uint16) (b []byte, super bool) {
	n := 60 + r.Intn(100)
	b = make([]byte, n)
	copy(b, []byte{2, 0, 0, 0, 0, byte(port), 2, 5, 5, 5, 5, 5})
	if port >= 4 && r.Intn(2) == 0 {
		copy(b, nodesBond[:])
	}
	l3 := 14
	if r.Intn(3) == 0 {
		l3 = 18
		vid := []uint16{10, 20, 30, 40, 40, 40}[port]
		if r.Intn(20) == 0 {
			vid = []uint16{0, 10, 20, 30, 40, 99}[r.Intn(6)]
		}
		binary.BigEndian.PutUint16(b[12:], EtherTypeVlan)
		binary.BigEndian.PutUint16(b[14:], vid|uint16(r.Intn(16))<<12)
	}
	binary.BigEndian.PutUint16(b[l3-2:], EtherTypeIPv4)
	h := b[l3:]
	r.Read(h)
	h[0], h[8] = 0x45, byte(2+r.Intn(254))
	binary.BigEndian.PutUint16(h[2:], uint16(n-l3-r.Intn(3)))
	copy(h[12:], []byte{20, 0, 0, byte(r.Intn(3))})
	if r.Intn(4) == 0 && len(h) >= 44 { // a TCP SYN with an MSS
		h[6], h[7], h[9] = 0x40, 0, 6
		h[32], h[33] = 0x60, 2
		copy(h[40:], []byte{2, 4, 5, 0xb4})
	}
	copy(h[16:], []byte{20, byte(r.Intn(10)), byte(r.Intn(2)) << 7, byte(r.Intn(2))<<7 | byte(r.Intn(20))})
	bad := r.Intn(odd * 18)
	switch bad {
	case 0:
		h[8] = byte(r.Intn(2))
	case 1:
		h[0] = byte(r.Intn(256))
	case 2:
		binary.BigEndian.PutUint16(h[2:], uint16(r.Intn([]int{21, 300}[r.Intn(2)])))
	case 3:
		h[12+4*r.Intn(2)] = []byte{0, 1, 126, 127, 128, 223, 224, 240, 255}[r.Intn(9)]
	case 4:
		binary.BigEndian.PutUint32(h[16:], []uint32{0x0a000001, 0x0a0000fe, 0x0a0a0001, 0xe0000005, 0xffffffff, 0x0a020033}[r.Intn(6)])
	case 16: // a VRRP advertisement
		h[8], h[9], h[21] = 255, protoVRRP, 7
		copy(h[16:], []byte{224, 0, 0, 18})
	case 17: // a reply for the DHCP client of port 0
		h[6], h[7], h[9] = 0, 0, protoUDP
		if len(h) >= 62 {
			copy(h[20:], []byte{0, 67, 0, 68})
			h[28] = 2
			copy(h[56:], []byte{2, 0, 0, 0, 0, 0})
		}
	case 5:
		h[0] = 0x46
		copy(h[20:24], []byte{1, 1, 1, 0})
	}
	hl := max(20, int(h[0]&15)*4)
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:], ChecksumIPv4(h[:min(hl, len(h)&^3)]))
	if bad > 17 && r.Intn(20) == 0 {
		// An identification that gives a checksum at or next to the values
		// where taking one from the TTL carries.
		want := []uint32{0xfffe, 0xfeff, 0xfefe, 0xfffd}[r.Intn(4)]
		id := uint32(binary.BigEndian.Uint16(h[4:])) + uint32(binary.BigEndian.Uint16(h[10:])) + 0xffff - want
		for id > 0xffff {
			id = id&0xffff + id>>16
		}
		binary.BigEndian.PutUint16(h[4:], uint16(id))
		h[10], h[11] = 0, 0
		binary.BigEndian.PutUint16(h[10:], ChecksumIPv4(h[:20]))
	}
	switch bad {
	case 6:
		h[10+r.Intn(2)] ^= 1 << r.Intn(8)
	case 7:
		b[r.Intn(6)] ^= 1 << r.Intn(8) // somebody else's MAC
	case 8:
		binary.BigEndian.PutUint16(b[l3-2:], []uint16{EtherTypeIPv6, 0x8847, 0x8809, 100, EtherTypeVlan}[r.Intn(5)])
	case 9:
		b = b[:r.Intn(n)]
	case 10:
		copy(b, nodesVRRP[:])
	case 11, 12:
		copy(b, broadcastMAC[:])
	case 13, 14: // the neighbor of 10.3.0.9 announces itself, now and then with another MAC
		b = mkArp(0, arpOpReply, [6]byte{2, 3, 3, 3, 3, byte(r.Intn(3))}, 0x0a030009, 0x0a030001, [6]byte{2, 0, 0, 0, 0, 3})
	case 15:
		return b, l3 == 14 && b[0] == 2
	}
	return b, false
}

// super makes frame b, untagged, the head of a TCP super-frame: 2400
// bytes of payload to be cut into segments of 1000.
func (r *nodesRig) super(b []byte) (BufferID, bool) {
	f := append(append([]byte(nil), b[:34]...), make([]byte, 20+2400)...)
	h := f[14:]
	h[9], h[32] = 6, 0x50
	binary.BigEndian.PutUint16(h[2:], uint16(len(h)))
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:], ChecksumIPv4(h[:20]))
	id, ok := r.dp.Pool.AllocChainFrom(f)
	if ok {
		r.dp.Pool.Meta(id).GSOType = gsoTypeTCPv4
		r.dp.Pool.SetGSO(id, 1, 1000, 14+40, 14+20, 16)
	}
	return id, ok
}

// change is something the control plane does between two vectors.
func (r *nodesRig) change(kind, ifIdx, v int) {
	dp, id := r.dp, r.ifs[ifIdx]
	switch kind {
	case 0:
		mtu := uint16(68 + v)
		if v%4 == 0 {
			mtu = 9000 // more than a super-frame has
		}
		dp.SetInterfaceMTU(id, mtu)
	case 1, 2:
		dp.SetInterfaceMTU(id, 0)
	case 3:
		dp.SetPortMAC(uint16(v&1), [6]byte{2, 0, 0, 0, 0, byte(v & 1)}) // forgets the MACs seen
	case 4:
		dp.AddRouteV4(0x14000000|uint32(v&7)<<16, 24, 0x0a020009, 2)
	case 5:
		dp.AddNeighborStatic(1, 0x0a010009, [6]byte{2, 9, 9, 9, 9, byte(v)})
	case 6: // a packet of the router's own, in the graph with the next vector
		dp.InjectLocal(mkVlanPacket(0, 0x14000001)[14:])
	}
}

// diff names the first thing in which two rigs differ.
func (r *nodesRig) diff(ref *nodesRig) string {
	for i := 0; i < len(r.log) || i < len(ref.log); i++ {
		a, b := "nothing", "nothing"
		if i < len(r.log) {
			a = r.log[i]
		}
		if i < len(ref.log) {
			b = ref.log[i]
		}
		if a != b {
			return fmt.Sprintf("packet %d to leave:\n%s\nwant\n%s", i, a, b)
		}
	}
	a, b := r.dp, ref.dp
	for i := range a.Nodes {
		if x, y := &a.Nodes[i], &b.Nodes[i]; x.Calls != y.Calls || x.Vectors != y.Vectors {
			return fmt.Sprintf("node %s: %d calls, %d packets, want %d and %d", x.Name, x.Calls, x.Vectors, y.Calls, y.Vectors)
		}
	}
	for _, c := range []struct {
		name string
		a, b any
	}{
		{"drops", a.Drops, b.Drops},
		{"rx", [][]uint64{a.RxPerIf, a.RxBytesPerIf, a.RxPerPort, a.RxBytesPerPort, {a.RxBytes}}, [][]uint64{b.RxPerIf, b.RxBytesPerIf, b.RxPerPort, b.RxBytesPerPort, {b.RxBytes}}},
		{"tx", [][]uint64{a.TxPerIf, a.TxBytesPerIf, a.TxPerIfLog, a.TxBytesPerIfLog, {a.TxPackets, a.TxBytes}}, [][]uint64{b.TxPerIf, b.TxBytesPerIf, b.TxPerIfLog, b.TxBytesPerIfLog, {b.TxPackets, b.TxBytes}}},
		{"errors sent", []uint64{a.TimeExceeded, a.PacketTooBig}, []uint64{b.TimeExceeded, b.PacketTooBig}},
		{"arp", a.Arp, b.Arp},
		{"gso", a.GSO, b.GSO},
		{"adjacencies", a.Adj, b.Adj},
		{"captured", captured(a), captured(b)},
		{"traces", a.Traces, b.Traces},
		{"learned MACs", a.ifs.rxMACs, b.ifs.rxMACs},
		{"neighbors", a.neighbors, b.neighbors},
		{"metadata", a.Pool.meta, b.Pool.meta},
		{"super-frames", a.Pool.chain, b.Pool.chain},
		{"packets of the router's own", a.Pool.local, b.Pool.local},
		{"steered packets", a.Pool.steered, b.Pool.steered},
		{"free buffers", a.Pool.free, b.Pool.free},
	} {
		if !reflect.DeepEqual(c.a, c.b) {
			return fmt.Sprintf("%s: %v\nwant %v", c.name, c.a, c.b)
		}
	}
	for id := range BufferID(a.Pool.Cap()) {
		if !bytes.Equal(a.Pool.Data(id), b.Pool.Data(id)) {
			return fmt.Sprintf("the contents of buffer %d", id)
		}
	}
	return ""
}

// captured is the captured frames without their times, which are the wall
// clock's.
func captured(dp *Dataplane) (frames [][]byte) {
	for _, c := range dp.capBuf {
		frames = append(frames, c.Data)
	}
	return frames
}

// nodesCompare sends the same random traffic through two routers, one with the
// reference nodes, changes their configuration in between, and compares them
// completely after every vector. The buffers of the first may lie further apart than
// those of the other: nothing of that shows.
func nodesCompare(t *testing.T, seed int64, vectors int, switches ...int) (sent uint64) {
	rnd := rand.New(rand.NewSource(seed))
	clock := time.Unix(1000, 0)
	rigs := []*nodesRig{newNodesRig(&clock), newNodesRig(&clock)}
	pool := rigs[0].dp.Pool
	rigs[0].dp.Pool = newOwnPool(pool.Cap(), pool.Capacity(), pool.Capacity()+[]int{0, 64, 2112}[seed%3])
	if pool.dbg != nil {
		rigs[0].dp.Pool.EnableDebug() // as the other one
	}
	name := ""
	for _, r := range rigs {
		name = ""
		for _, s := range switches {
			nodesSwitches[s].on(r)
			name += nodesSwitches[s].name + " "
		}
	}
	rigs[1].dp.useReferenceNodes()
	for v := 0; v < vectors; v++ {
		if rnd.Intn(4) == 0 {
			kind, ifIdx, val := rnd.Intn(7), rnd.Intn(len(rigs[0].ifs)), rnd.Intn(200)
			for _, r := range rigs {
				r.change(kind, ifIdx, val)
			}
		}
		odd := []int{1, 10, 1000}[rnd.Intn(3)]
		port, ports := uint16(rnd.Intn(6)), rnd.Intn(3) == 0
		in := []*Frame{rigs[0].dp.GetFrame(), rigs[1].dp.GetFrame()}
		for n := 1 + rnd.Intn(MaxFrame); in[0].N < n; {
			if ports && rnd.Intn(4) == 0 {
				port = uint16(rnd.Intn(6))
			}
			b, super := nodesFrame(rnd, odd, port)
			p := port
			if len(b) > 13 && b[12] == 8 && b[13] == 6 {
				p = 3
			}
			for i, r := range rigs {
				id, ok := BufferID(0), false
				if super {
					id, ok = r.super(b)
				} else if id, ok = r.dp.Pool.Alloc(); ok {
					copy(r.dp.Pool.Data(id)[Headroom:], b)
					r.dp.Pool.Meta(id).Reset(Headroom, uint16(len(b)), p)
				}
				if !ok {
					t.Fatal("no buffer")
				}
				r.dp.Pool.Meta(id).InputIf = p
				in[i].Buffers[in[i].N] = id
				in[i].N++
			}
		}
		for i, r := range rigs {
			r.log = r.log[:0]
			if r.dp.tracing {
				r.dp.traceArm(in[i])
			}
			r.dp.SendFrame(r.dp.EthernetInput, in[i])
			r.dp.RunPending()
		}
		if d := rigs[0].diff(rigs[1]); d != "" {
			t.Fatalf("seed %d, with %s, vector %d: %s", seed, name, v, d)
		}
		clock = clock.Add(time.Duration(rnd.Intn(1500)) * time.Millisecond)
	}
	return rigs[0].dp.TxPackets
}

// TestNodesMatchReference: the IPv4 nodes do exactly what the reference does,
// without a feature, with each one alone, and with several at once.
func TestNodesMatchReference(t *testing.T) {
	defer func(v, s bool) { AcceptAnyMAC, lookupForceStaged = v, s }(AcceptAnyMAC, lookupForceStaged)
	AcceptAnyMAC, lookupForceStaged = false, false
	vectors, rounds := 40, 12
	if testing.Short() {
		vectors, rounds = 15, 4
	}
	run := func(name string, seed int64, switches ...int) {
		t.Run(name, func(t *testing.T) {
			if nodesCompare(t, seed, vectors, switches...) == 0 {
				t.Fatal("nothing was sent")
			}
		})
	}
	run("none", 1)
	for i, s := range nodesSwitches {
		run(s.name, int64(100+i), i)
	}
	AcceptAnyMAC = true
	run("any MAC", 2)
	AcceptAnyMAC, lookupForceStaged = false, true
	run("staged lookup", 3)
	lookupForceStaged = false
	r := rand.New(rand.NewSource(4))
	for i := 0; i < rounds; i++ {
		var on []int
		bond := false
		for s := range nodesSwitches {
			isBond := nodesSwitches[s].name == "bond" || nodesSwitches[s].name == "bond down"
			if r.Intn(4) == 0 && !(isBond && bond) {
				on, bond = append(on, s), bond || isBond
			}
		}
		run(fmt.Sprintf("mix %d", i), int64(200+i), on...)
	}
}

// TestOrdinaryArcIsZero: the loops over ordinary packets do not write the arc
// of a packet. They rely on nexts being zero from the start, and on zero being
// the arc to the next stage: to ip4-input from ethernet-input, and NextForward
// from ip4-input and ip4-lookup.
func TestOrdinaryArcIsZero(t *testing.T) {
	if EthNextIP4 != 0 || NextForward != 0 {
		t.Fatalf("EthNextIP4 = %d, NextForward = %d: the nodes' loops leave zero for an ordinary packet", EthNextIP4, NextForward)
	}
}

// TestPlainIsValid: ip4-input and validateIPv4 let a plain header with a good
// checksum through and ask nothing else. So judgeIPv4, which knows every reason
// to refuse a header, must have none for it. If this fails after a check was
// added to judgeIPv4, ipv4Plain has to be false for what the check refuses.
func TestPlainIsValid(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	plain := 0
	for i := 0; i < 400000; i++ {
		b := make([]byte, 60)
		r.Read(b)
		b[0] = 0x45
		if r.Intn(8) == 0 {
			b[0] = byte(r.Intn(256))
		}
		binary.BigEndian.PutUint16(b[2:], uint16(r.Intn(70)))
		b[8] = byte(r.Intn(4))
		edge := []byte{0, 1, 10, 126, 127, 128, 223, 224, 239, 240, 255}
		b[12], b[16] = edge[r.Intn(len(edge))], edge[r.Intn(len(edge))]
		b[10], b[11] = 0, 0
		binary.BigEndian.PutUint16(b[10:], ChecksumIPv4(b[:20]))
		if r.Intn(4) == 0 {
			b[r.Intn(20)] ^= 1 << r.Intn(8)
		}
		h := (*[IPv4HeaderLen]byte)(b)
		if r.Intn(8) == 0 { // the first 16 bytes add up to all ones, so the rest carries
			for i := range h[:8] {
				h[8+i] = ^h[i]
			}
			binary.LittleEndian.PutUint32(h[16:], uint32(1+r.Intn(0xffff))*0xffff-uint32(r.Intn(2)))
		}
		if got, want := checksumValid20(h), ChecksumValid(b[:20]); got != want {
			t.Fatalf("checksumValid20 = %t, want %t: %x", got, want, h)
		}
		ok := ipv4Plain(h, len(b)) && checksumValid20(h)
		if m := (&PacketBuffer{}); ok && !judgeIPv4(m, b) {
			t.Fatalf("plain, but judgeIPv4 says %s: %x", ErrorNames[m.Error], h)
		}
		if ok {
			plain++
		}
	}
	if plain < 20000 {
		t.Fatalf("only %d plain headers: this tests little", plain)
	}

	// Random bytes seldom make the headers that a new check would be about, so
	// here are all pairs of special addresses, equal ones among them, each
	// with special values in the other fields.
	addrs := []uint32{0, 1, 0x0a000001, 0x0a0000ff, 0x0affffff, 0x64400001, 0x7effffff, 0x7f000001, 0x7fffffff,
		0x80000000, 0xa9fe0001, 0xac100001, 0xc0000001, 0xc0000201, 0xc0586301, 0xc0a80001, 0xc6120001, 0xc6336401,
		0xcb007101, 0xdfffffff, 0xe0000001, 0xe0000005, 0xefffffff, 0xf0000001, 0xfffffffe, 0xffffffff}
	fields := []func(b []byte){
		func(b []byte) {},
		func(b []byte) { b[1] = 0xff },                                    // TOS
		func(b []byte) { b[3] = 20 },                                      // no payload
		func(b []byte) { b[3] = 59 },                                      // shorter than the frame
		func(b []byte) { b[4], b[5] = 0, 0 },                              // identification
		func(b []byte) { b[6] = 0x80 },                                    // the reserved flag
		func(b []byte) { b[6] = 0x40 },                                    // DF
		func(b []byte) { b[6] = 0x60 },                                    // DF and MF
		func(b []byte) { b[6] = 0x20 },                                    // a first fragment
		func(b []byte) { b[7] = 1 },                                       // a fragment that would overwrite the L4 header
		func(b []byte) { b[6], b[7] = 0x1f, 0xff },                        // one past the end of a datagram
		func(b []byte) { b[8] = 1 },                                       // TTL
		func(b []byte) { b[8] = 255 },                                     //
		func(b []byte) { b[9] = 0 },                                       // protocol
		func(b []byte) { b[9] = 1 },                                       //
		func(b []byte) { b[9] = 4 },                                       //
		func(b []byte) { b[9] = 6 },                                       //
		func(b []byte) { b[9] = 255 },                                     //
		func(b []byte) { b[9] = 17; clear(b[20:]) },                       // ports 0
		func(b []byte) { b[9] = 6; b[33] = 0xff; copy(b[20:], b[22:24]) }, // equal ports, all TCP flags
	}
	for _, src := range addrs {
		for _, dst := range addrs {
			for i, f := range fields {
				b := make([]byte, 60)
				r.Read(b[20:])
				copy(b, []byte{0x45, 0, 0, 60, 1, 2, 0, 0, 64, 17})
				binary.BigEndian.PutUint32(b[12:], src)
				binary.BigEndian.PutUint32(b[16:], dst)
				f(b)
				b[10], b[11] = 0, 0
				binary.BigEndian.PutUint16(b[10:], ChecksumIPv4(b[:20]))
				h := (*[IPv4HeaderLen]byte)(b)
				if m := (&PacketBuffer{}); ipv4Plain(h, len(b)) && checksumValid20(h) && !judgeIPv4(m, b) {
					t.Fatalf("plain, but judgeIPv4 says %s (field case %d): %x", ErrorNames[m.Error], i, h)
				}
			}
		}
	}
}

// TestShortLoopsMakeNoCalls looks at the machine code of the loops that go over
// the ordinary packets. They are fast because what they work with stays in
// registers, which ends with the first call in the loop, however rarely it is
// made. A helper stops being inlined when it grows a little too large (a few
// compares more in ipv4Plain or V4Fib.Lookup are enough), and then each packet
// costs some 20 cycles more while every other test still passes.
//
// If it fails, make the named helper smaller, or do the rare part of its work
// outside the loop. go build -gcflags=-m=2 tells the size of each function; the
// limit is 80.
func TestShortLoopsMakeNoCalls(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("reads the machine code of amd64 and arm64")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("needs the go command")
	}
	goTool := func(args ...string) string {
		out, err := exec.Command("go", args...).Output()
		if err != nil {
			t.Fatalf("go %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	// The package as an ordinary build has it, whatever this test was built with.
	pkg := goTool("list", "-export", "-f", "{{.Export}}", ".")
	for _, loop := range []string{"ethAlike", "ip4SkipPlain", "ip4LookupRun", "ip4RewritePlain", "ip4RewriteRun"} {
		code := goTool("tool", "objdump", "-s", `\)\.`+loop+"$", pkg)
		if !strings.Contains(code, "RET") {
			t.Errorf("no machine code of %s: was it renamed?", loop)
		}
		for _, line := range strings.Split(code, "\n") {
			if _, to, call := strings.Cut(line, "CALL"); call && !strings.Contains(to, "runtime.panic") &&
				!strings.Contains(to, "runtime.gopanic") && !strings.Contains(to, "runtime.morestack") {
				t.Errorf("%s makes a call: %s", loop, strings.Join(strings.Fields(line), " "))
			}
		}
	}
}

// TestEnqueueByNextRuns: every packet takes its arc, in order, with runs of
// lengths around eight, of which EnqueueByNext compares that many at a time.
func TestEnqueueByNextRuns(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	pool := newOwnPool(MaxFrame, MinBufSize, MinBufSize) // only the numbers of its buffers are used
	for round := 0; round < 3000; round++ {
		var got [2][3][]BufferID
		var calls [2][3]int
		var nexts [MaxFrame]uint8
		n := r.Intn(MaxFrame + 1)
		for i := 0; i < MaxFrame; { // past n too, where old values may stand
			arc := uint8(r.Intn(3))
			for k := 1 + r.Intn(26); k > 0 && i < MaxFrame; k-- {
				nexts[i] = arc
				i++
			}
		}
		for v := range got {
			dp := NewForwarder(Config{Routes: -1, Outputs: 1, Pool: pool})
			var arcs []ArcDef
			for a := range got[v] {
				name := fmt.Sprint("to", a)
				dp.AddNode(name, func(_ *Dataplane, _ *Node, in *Frame) {
					got[v][a] = append(got[v][a], in.Buffers[:in.N]...)
					calls[v][a]++
				})
				arcs = append(arcs, Arc(uint8(a), name))
			}
			from := dp.AddNode("from", nil, arcs...)
			dp.Build()
			in := dp.GetFrame()
			for i := 0; i < n; i++ {
				in.Buffers[i] = BufferID(i)
			}
			in.N = n
			if v == 0 {
				dp.EnqueueByNext(&dp.Nodes[from], in, &nexts)
			} else {
				dp.refEnqueueByNext(&dp.Nodes[from], in, &nexts)
			}
			dp.RunPending()
		}
		if !reflect.DeepEqual(got[0], got[1]) || calls[0] != calls[1] {
			t.Fatalf("%d packets with arcs %v:\n%v\nwant\n%v", n, nexts[:n], got[0], got[1])
		}
	}
}

// TestRewritePlainLeavesTheRest: the loop for the plain case stops before a packet
// that is longer than its egress allows, with the interface's MTU unset or set, and
// has not touched it then. One that just fits is rewritten.
func TestRewritePlainLeavesTheRest(t *testing.T) {
	for _, c := range []struct {
		mtu, length uint16
		plain       bool
	}{{0, DefaultMTU, true}, {0, DefaultMTU + 1, false}, {576, 576, true}, {576, 577, false}, {9000, 1501, true}} {
		dp := NewForwarder(Config{Routes: 64})
		ids := benchSetup(t, dp, 2)
		in := &Frame{N: 2}
		copy(in.Buffers[:], ids)
		m := &dp.Pool.meta[ids[1]]
		m.NextHop, dp.Pool.meta[ids[0]].NextHop = 1, 1
		dp.SetInterfaceMTU(dp.Adj[1].IfID, c.mtu)
		h := dp.Pool.Bytes(ids[1], m)[EthHeaderLen:]
		binary.BigEndian.PutUint16(h[2:4], c.length)
		h[10], h[11] = 0, 0
		binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h[:IPv4HeaderLen]))
		was := append([]byte(nil), dp.Pool.Bytes(ids[1], m)...)
		sent := dp.TxPerIfLog[dp.Adj[1].IfID]
		// A packet of the router's own keeps its TTL, which only ip4RewriteRun knows.
		dp.Pool.MarkLocal(ids[0])
		if done := dp.ip4RewritePlain(in, 0); done != 0 {
			t.Fatalf("with a packet of the router's own, %d were rewritten", done)
		}
		dp.Pool.unmarkLocal(ids[0])
		done := dp.ip4RewritePlain(in, 0)
		if want := map[bool]int{true: 2, false: 1}[c.plain]; done != want {
			t.Fatalf("mtu %d, %d bytes: stopped at %d, want %d", c.mtu, c.length, done, want)
		}
		if got := dp.TxPerIfLog[dp.Adj[1].IfID] - sent; got != uint64(done) {
			t.Errorf("mtu %d, %d bytes: %d counted, %d rewritten", c.mtu, c.length, got, done)
		}
		if now := dp.Pool.Bytes(ids[1], m); !c.plain && !bytes.Equal(now, was) {
			t.Errorf("mtu %d, %d bytes: the packet was changed", c.mtu, c.length)
		} else if c.plain && (now[EthHeaderLen+8] != was[EthHeaderLen+8]-1 || ChecksumIPv4(now[EthHeaderLen:EthHeaderLen+IPv4HeaderLen]) != 0) {
			t.Errorf("mtu %d, %d bytes: TTL %d from %d, or a wrong checksum", c.mtu, c.length, now[EthHeaderLen+8], was[EthHeaderLen+8])
		}
	}
}

// TestRewritePlainNeedsRoom: a packet that starts where its buffer starts has no
// room for a VLAN tag in front. The loop for the plain case leaves it as it is,
// for ip4RewriteRun to refuse, and does not write into the buffer before it.
func TestRewritePlainNeedsRoom(t *testing.T) {
	dp := NewForwarder(Config{Routes: 64})
	ids := benchSetup(t, dp, 2)
	in := &Frame{N: 2}
	copy(in.Buffers[:], ids)
	for _, id := range ids {
		dp.Pool.meta[id].NextHop = 1
	}
	dp.Adj[1].L2Len = EthHeaderLen + VlanTagLen
	was := [2][]byte{append([]byte(nil), dp.Pool.Data(ids[0])...), append([]byte(nil), dp.Pool.Data(ids[1])...)}
	if done := dp.ip4RewritePlain(in, 0); done != 0 {
		t.Fatalf("%d packets rewritten without room for the tag", done)
	}
	for i, id := range ids {
		if !bytes.Equal(dp.Pool.Data(id), was[i]) {
			t.Errorf("buffer %d was written to", i)
		}
	}
	// With room it is rewritten, and starts four bytes earlier.
	for _, id := range ids {
		m := &dp.Pool.meta[id]
		copy(dp.Pool.Data(id)[Headroom:], dp.Pool.Data(id)[:m.Length])
		m.DataOff = Headroom
	}
	if done := dp.ip4RewritePlain(in, 0); done != 2 {
		t.Fatalf("with room: stopped at %d", done)
	}
	m := &dp.Pool.meta[ids[0]]
	if b := dp.Pool.Bytes(ids[0], m); m.DataOff != Headroom-VlanTagLen || m.L3Off != EthHeaderLen+VlanTagLen || m.Length != 64+VlanTagLen ||
		!bytes.Equal(b[:EthHeaderLen+VlanTagLen], dp.Adj[1].L2[:]) || b[EthHeaderLen+VlanTagLen] != 0x45 {
		t.Errorf("with room: starts at %d, L3 at %d, %d bytes, header % x", m.DataOff, m.L3Off, m.Length, b[:EthHeaderLen+VlanTagLen+1])
	}
}
