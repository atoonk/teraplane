package dataplane

import (
	"bytes"
	"encoding/binary"
	"runtime"
	"testing"

	"github.com/atoonk/teraplane/internal/wire"
)

// tpidTag is one tag in a hand-built frame: the TPID and the whole TCI.
type tpidTag struct{ tpid, tci uint16 }

func tag8100(vid uint16) tpidTag { return tpidTag{0x8100, vid} }
func tag88a8(vid uint16) tpidTag { return tpidTag{0x88a8, vid} }

// tagged builds a frame by hand: MACs, the tags in order, the EtherType, and a
// payload (a valid IPv4 header towards a routed destination when nil).
func tagged(et uint16, payload []byte, tags ...tpidTag) []byte {
	f := append([]byte(nil), 0x02, 0x0d, 0x57, 0xff, 0xff, 0x01, 0x02, 0xf1, 0, 0, 0, 9)
	for _, tg := range tags {
		f = binary.BigEndian.AppendUint16(f, tg.tpid)
		f = binary.BigEndian.AppendUint16(f, tg.tci)
	}
	f = binary.BigEndian.AppendUint16(f, et)
	if payload == nil {
		payload = mkVlanPacket(0, RouteDst(0, 1))[EthHeaderLen:]
	}
	return append(f, payload...)
}

// qinqPort is port 0 with one single-tag unit, three pairs behind an 802.1ad
// service tag and two behind an 802.1Q one, none bridged.
type qinqPort struct {
	dp                               *Dataplane
	plain, p100x20, p100x30, p200x20 uint16
	q300x10, q301x10                 uint16
}

// q marks a pair as the dataplane is given one under protocol 802.1q.
func q(s, c uint16) wire.VLAN { return wire.Stacked(s, c).WithOuter8021Q() }

func newQinqPort() *qinqPort {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	return &qinqPort{
		dp:      dp,
		plain:   dp.AddInterface(0, 100),
		p100x20: dp.AddInterface(0, wire.Stacked(100, 20)),
		p100x30: dp.AddInterface(0, wire.Stacked(100, 30)),
		p200x20: dp.AddInterface(0, wire.Stacked(200, 20)),
		q300x10: dp.AddInterface(0, q(300, 10)),
		q301x10: dp.AddInterface(0, q(301, 10)),
	}
}

// classify runs the Ethernet classifier on port 0, as both receive paths do.
func classifyPort0(dp *Dataplane, frame []byte) (arc uint8, m PacketBuffer) {
	m.InputIf = 0
	return dp.classifyEthSlow(&m, frame), m
}

func TestQinQIngressDemux(t *testing.T) {
	p := newQinqPort()
	ip := func(et uint16, tags ...tpidTag) []byte { return tagged(et, nil, tags...) }
	arp := make([]byte, 28)

	for _, c := range []struct {
		name  string
		frame []byte
		arc   uint8
		ifID  uint16 // checked for the arcs that classify
		l3    uint16
		err   ErrorCode
	}{
		{"pair 100.20 ipv4", ip(0x0800, tag88a8(100), tag8100(20)), EthNextIP4, p.p100x20, 22, 0},
		{"pair 100.30", ip(0x0800, tag88a8(100), tag8100(30)), EthNextIP4, p.p100x30, 22, 0},
		{"pair 200.20", ip(0x0800, tag88a8(200), tag8100(20)), EthNextIP4, p.p200x20, 22, 0},
		{"priority and DEI are ignored", ip(0x0800, tag88a8(0xe000|100), tag8100(0xe000|20)), EthNextIP4, p.p100x20, 22, 0},
		{"pair ipv6", tagged(0x86dd, make([]byte, 40), tag88a8(100), tag8100(20)), EthNextIP6, p.p100x20, 22, 0},
		{"802.1q pair 300.10", ip(0x0800, tag8100(300), tag8100(10)), EthNextIP4, p.q300x10, 22, 0},
		{"802.1q pair 301.10", ip(0x0800, tag8100(301), tag8100(10)), EthNextIP4, p.q301x10, 22, 0},
		{"802.1q pair ipv6", tagged(0x86dd, make([]byte, 40), tag8100(300), tag8100(10)), EthNextIP6, p.q300x10, 22, 0},
		{"802.1q pair arp", tagged(0x0806, arp, tag8100(300), tag8100(10)), EthNextArp, p.q300x10, 22, 0},
		{"802.1q pair, priority and DEI ignored", ip(0x0800, tag8100(0xe000|300), tag8100(0xe000|10)), EthNextIP4, p.q300x10, 22, 0},
		{"802.1q, unknown customer tag", ip(0x0800, tag8100(300), tag8100(99)), EthNextDrop, 0, 0, ErrNoInterface},
		{"802.1q, customer tag 0", ip(0x0800, tag8100(300), tag8100(0)), EthNextDrop, 0, 0, ErrNoInterface},
		{"802.1q, one tag only", ip(0x0800, tag8100(300)), EthNextDrop, 0, 0, ErrNoInterface},
		{"802.1q, inner tag is 0x88a8", ip(0x0800, tag8100(300), tag88a8(10)), EthNextDrop, 0, 0, ErrNoInterface},
		{"802.1q, a service tag with no unit", ip(0x0800, tag8100(302), tag8100(10)), EthNextDrop, 0, 0, ErrNoInterface},
		{"802.1q, a unit of the other service tag", ip(0x0800, tag8100(301), tag8100(20)), EthNextDrop, 0, 0, ErrNoInterface},
		{"802.1q, third tag", ip(0x0800, tag8100(300), tag8100(10), tag8100(5)), EthNextDrop, 0, 0, ErrNotIPv4},
		{"802.1ad outer under an 802.1q service tag", ip(0x0800, tag88a8(300), tag8100(10)), EthNextDrop, 0, 0, ErrNotIPv4},
		{"802.1q outer under an 802.1ad service tag with no vlan", ip(0x0800, tag8100(200), tag8100(20)), EthNextDrop, 0, 0, ErrNoInterface},
		{"pair arp", tagged(0x0806, arp, tag88a8(100), tag8100(20)), EthNextArp, p.p100x20, 22, 0},
		{"single tag keeps its unit", ip(0x0800, tag8100(100)), EthNextIP4, p.plain, 18, 0},
		{"stacked 0x8100 stays unsupported", ip(0x0800, tag8100(100), tag8100(20)), EthNextDrop, 0, 0, ErrNotIPv4},
		{"unknown customer tag", ip(0x0800, tag88a8(100), tag8100(99)), EthNextDrop, 0, 0, ErrNoInterface},
		{"customer tag 0", ip(0x0800, tag88a8(100), tag8100(0)), EthNextDrop, 0, 0, ErrNoInterface},
		{"service tag 0", ip(0x0800, tag88a8(0), tag8100(20)), EthNextDrop, 0, 0, ErrNotIPv4},
		{"service tag without units", ip(0x0800, tag88a8(300), tag8100(20)), EthNextDrop, 0, 0, ErrNotIPv4},
		{"no inner tag", ip(0x0800, tag88a8(100)), EthNextDrop, 0, 0, ErrNoInterface},
		{"inner tag is 0x88a8", ip(0x0800, tag88a8(100), tag88a8(20)), EthNextDrop, 0, 0, ErrNoInterface},
		{"inner tag is 0x9100", ip(0x0800, tag88a8(100), tpidTag{0x9100, 20}), EthNextDrop, 0, 0, ErrNoInterface},
		{"third tag", ip(0x0800, tag88a8(100), tag8100(20), tag8100(5)), EthNextDrop, 0, 0, ErrNotIPv4},
		{"outer tag 0x9100", ip(0x0800, tpidTag{0x9100, 100}, tag8100(20)), EthNextDrop, 0, 0, ErrNotIPv4},
	} {
		t.Run(c.name, func(t *testing.T) {
			arc, m := classifyPort0(p.dp, c.frame)
			if arc != c.arc || m.Error != c.err {
				t.Fatalf("arc %d error %q, want arc %d error %q", arc, ErrorNames[m.Error], c.arc, ErrorNames[c.err])
			}
			if c.err == 0 && (m.InputIf != c.ifID || m.L3Off != c.l3) {
				t.Fatalf("InputIf %d L3Off %d, want %d and %d", m.InputIf, m.L3Off, c.ifID, c.l3)
			}
		})
	}

	// A frame cut inside the tags is never read past its end: on a port with
	// units under the service tag it is a bad length, at every cut.
	whole := ip(0x0800, tag88a8(100), tag8100(20))
	for _, n := range []int{12, 13, 14, 15, 16, 17, 18, 19, 20, 21} {
		if arc, m := classifyPort0(p.dp, whole[:n]); arc != EthNextDrop || m.Error != ErrBadLength {
			t.Errorf("cut at %d: arc %d error %q, want a bad-length drop", n, arc, ErrorNames[m.Error])
		}
	}
	// the same for an 802.1Q service tag: both tags have to be there
	whole = ip(0x0800, tag8100(300), tag8100(10))
	for _, n := range []int{14, 15, 16, 17, 18, 19, 20, 21} {
		if arc, m := classifyPort0(p.dp, whole[:n]); arc != EthNextDrop || m.Error != ErrBadLength {
			t.Errorf("802.1q cut at %d: arc %d error %q, want a bad-length drop", n, arc, ErrorNames[m.Error])
		}
	}
	// ... and under a service tag with no units, where the frame is not ours
	// to read: what it has always been.
	other := ip(0x0800, tag88a8(300), tag8100(20))
	for _, n := range []int{17, 21} {
		if arc, m := classifyPort0(p.dp, other[:n]); arc != EthNextDrop || m.Error != ErrNotIPv4 {
			t.Errorf("cut at %d under an empty service tag: arc %d error %q, want not-ipv4", n, arc, ErrorNames[m.Error])
		}
	}
}

// The whole graph, both receive paths: a pair's frame is routed, not only
// classified, with the IP header found behind the two tags.
func TestQinQIngressRouted(t *testing.T) {
	for _, path := range []struct {
		name string
		send func(*testing.T, *Dataplane, []byte) (uint16, bool)
	}{
		{"vector", func(t *testing.T, dp *Dataplane, pkt []byte) (uint16, bool) {
			_, meta := inject(t, dp, 0, pkt)
			return meta.InputIf, dp.TxPackets == 1
		}},
		{"scalar", func(t *testing.T, dp *Dataplane, pkt []byte) (in uint16, ok bool) {
			id, _ := dp.Pool.Alloc()
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
			dp.TxHook = func(_ BufferID, m *PacketBuffer, _ []byte) { in = m.InputIf }
			dp.forwardOne(id, nil)
			dp.RunPending()
			dp.TxHook = nil
			return in, dp.TxPackets == 1
		}},
	} {
		t.Run(path.name, func(t *testing.T) {
			p := newQinqPort()
			in, ok := path.send(t, p.dp, tagged(0x0800, nil, tag88a8(100), tag8100(30)))
			if !ok || in != p.p100x30 {
				t.Fatalf("routed=%v from interface %d, want 100.30 (%d); drops %v", ok, in, p.p100x30, dropNames(p.dp))
			}
			p = newQinqPort()
			in, ok = path.send(t, p.dp, tagged(0x0800, nil, tag8100(300), tag8100(10)))
			if !ok || in != p.q300x10 {
				t.Fatalf("802.1q: routed=%v from interface %d, want 300.10 (%d); drops %v", ok, in, p.q300x10, dropNames(p.dp))
			}
		})
	}
}

// With no unit under a service tag the port treats 0x88a8 as it always did;
// a bridged port keeps bridging it, unless units sit under that tag.
func TestQinQWithoutPairsIsUnchanged(t *testing.T) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	if arc, m := classifyPort0(dp, tagged(0x0800, nil, tag88a8(100), tag8100(20))); arc != EthNextDrop || m.Error != ErrNotIPv4 {
		t.Fatalf("routed port, no units: arc %d error %q, want not-ipv4", arc, ErrorNames[m.Error])
	}

	dp = NewForwarder(Config{Routes: 4, Outputs: 2})
	dp.SetInterfaceL2Bridge(0, 1) // port 0's own interface is a bridge member
	f100 := tagged(0x0800, nil, tag88a8(100), tag8100(20))
	f200 := tagged(0x0800, nil, tag88a8(200), tag8100(20))
	if arc, _ := classifyPort0(dp, f100); arc != EthNextL2 {
		t.Fatalf("bridged port: arc %d, want the bridge", arc)
	}
	pair := dp.AddInterface(0, wire.Stacked(100, 20))
	if arc, m := classifyPort0(dp, f100); arc != EthNextIP4 || m.InputIf != pair {
		t.Fatalf("with a unit under tag 100: arc %d if %d, want the unit %d", arc, m.InputIf, pair)
	}
	if arc, _ := classifyPort0(dp, f200); arc != EthNextL2 {
		t.Fatalf("tag 200 has no unit: arc %d, want the bridge as before", arc)
	}
	dp.RemoveInterface(pair)
	if arc, _ := classifyPort0(dp, f100); arc != EthNextL2 {
		t.Fatalf("after the last unit under tag 100 went: arc %d, want the bridge again", arc)
	}
}

// A port with 802.1Q service tags and no pair, or pairs of the other protocol
// only, answers a double-tagged frame as it always did.
func TestQinQProtocolsDoNotLeak(t *testing.T) {
	f := tagged(0x0800, nil, tag8100(300), tag8100(10))
	g := tagged(0x0800, nil, tag88a8(300), tag8100(10))
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	if arc, m := classifyPort0(dp, f); arc != EthNextDrop || m.Error != ErrNoInterface {
		t.Fatalf("no unit at all: arc %d error %q, want no-interface", arc, ErrorNames[m.Error])
	}
	dp.AddInterface(0, 301) // a plain vlan: the 0x8100 branch has a table now
	if arc, m := classifyPort0(dp, f); arc != EthNextDrop || m.Error != ErrNoInterface {
		t.Fatalf("a vlan table, no pair: arc %d error %q, want no-interface", arc, ErrorNames[m.Error])
	}
	ad := dp.AddInterface(0, wire.Stacked(300, 10))
	if arc, m := classifyPort0(dp, f); arc != EthNextDrop || m.Error != ErrNoInterface {
		t.Fatalf("an 802.1ad pair under 300 does not take a 0x8100 frame: arc %d error %q", arc, ErrorNames[m.Error])
	}
	if arc, m := classifyPort0(dp, g); arc != EthNextIP4 || m.InputIf != ad {
		t.Fatalf("and takes its own: arc %d if %d", arc, m.InputIf)
	}
	dp = NewForwarder(Config{Routes: 4, Outputs: 2})
	qi := dp.AddInterface(0, q(300, 10))
	if arc, m := classifyPort0(dp, g); arc != EthNextDrop || m.Error != ErrNotIPv4 {
		t.Fatalf("an 802.1q pair under 300 does not take a 0x88a8 frame: arc %d error %q", arc, ErrorNames[m.Error])
	}
	if arc, m := classifyPort0(dp, f); arc != EthNextIP4 || m.InputIf != qi {
		t.Fatalf("and takes its own: arc %d if %d", arc, m.InputIf)
	}
	// the unit of the same number on the port's own table wins, and keeps the
	// frame it always had (a validated config never has both)
	dp.AddInterface(0, 300)
	if arc, m := classifyPort0(dp, f); arc != EthNextDrop || m.Error != ErrNotIPv4 {
		t.Fatalf("vlan 300 and its second 0x8100 tag: arc %d error %q, want not-ipv4 as on main", arc, ErrorNames[m.Error])
	}
}

// Removing one unit leaves nothing of it and does not touch its neighbours,
// whichever of the tag pair goes first; a re-created one starts from zero.
func TestRemovePairLeavesNothing(t *testing.T) {
	p := newQinqPort()
	dp := p.dp
	dp.SetInterfaceAddr(p.p100x20, 0xc0000201)
	dp.AddNeighborStatic(p.p100x20, 0xc0000209, [6]byte{2, 0, 0, 0, 0, 9})
	f20 := tagged(0x0800, nil, tag88a8(100), tag8100(20))
	f30 := tagged(0x0800, nil, tag88a8(100), tag8100(30))

	dp.RemoveInterface(p.p100x20)
	if _, ok := dp.neighbors[neighborKey{p.p100x20, 0xc0000209}]; ok {
		t.Fatal("the removed unit still has a neighbour")
	}
	if arc, m := classifyPort0(dp, f20); arc != EthNextDrop || m.Error != ErrNoInterface {
		t.Fatalf("removed unit: arc %d error %q, want no-interface", arc, ErrorNames[m.Error])
	}
	if arc, m := classifyPort0(dp, f30); arc != EthNextIP4 || m.InputIf != p.p100x30 {
		t.Fatalf("its neighbour under the same tag: arc %d if %d", arc, m.InputIf)
	}
	if id, ok := dp.VLANInterface(0, wire.Stacked(100, 20)); ok {
		t.Fatalf("VLANInterface still answers %d", id)
	}

	again := dp.AddInterface(0, wire.Stacked(100, 20))
	if arc, m := classifyPort0(dp, f20); arc != EthNextIP4 || m.InputIf != again {
		t.Fatalf("re-created unit: arc %d if %d, want %d", arc, m.InputIf, again)
	}
	if dp.RxPerIf[again] != 0 || len(dp.ifs.entries[again].addrs) != 0 {
		t.Fatal("the re-created unit inherited state from the old one")
	}

	// An 802.1Q pair the same way, and its last one frees the port's index.
	qa, qb := dp.AddInterface(0, q(400, 1)), dp.AddInterface(0, q(400, 2))
	f400 := tagged(0x0800, nil, tag8100(400), tag8100(1))
	if arc, m := classifyPort0(dp, f400); arc != EthNextIP4 || m.InputIf != qa {
		t.Fatalf("802.1q unit: arc %d if %d", arc, m.InputIf)
	}
	dp.RemoveInterface(qa)
	if arc, m := classifyPort0(dp, f400); arc != EthNextDrop || m.Error != ErrNoInterface {
		t.Fatalf("removed 802.1q unit: arc %d error %q", arc, ErrorNames[m.Error])
	}
	if _, ok := dp.VLANInterface(0, q(400, 2)); !ok || dp.ifs.svcQ[0] == nil {
		t.Fatal("its neighbour under the same tag is gone")
	}
	dp.RemoveInterface(qb)
	if dp.ifs.svcQ[0].at(400) != nil {
		t.Fatal("the last 802.1q pair under a tag left its table behind")
	}
	if _, ok := dp.VLANInterface(0, q(400, 2)); ok {
		t.Fatal("VLANInterface still answers for the 802.1q pair")
	}

	// The single-tag unit under the same S goes while its pairs stay.
	dp.RemoveInterface(p.plain)
	if arc, m := classifyPort0(dp, f30); arc != EthNextIP4 || m.InputIf != p.p100x30 {
		t.Fatalf("pair after its outer unit was removed: arc %d if %d", arc, m.InputIf)
	}
}

// stackTags puts 802.1ad 100 then 802.1Q 20 behind the MACs of an untagged
// frame.
func stackTags(f []byte) []byte {
	out := append([]byte(nil), f[:12]...)
	out = append(out, 0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14)
	return append(out, f[12:]...)
}

// What the router says back on a pair carries the pair's two tags: ARP, ND and
// ICMP echo replies take their header from the interface they came in on.
func TestQinQReplies(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	pair := dp.AddInterface(0, wire.Stacked(100, 20))
	dp.SetInterfaceAddr(pair, 0x0a020001)
	dp.SetInterfaceAddr6(pair, ourV6)
	tags := []byte{0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14}

	for _, c := range []struct {
		name string
		req  []byte
		et   uint16
	}{
		{"arp", mkArp(0, arpOpRequest, peerMACTest, peerIPTest, 0x0a020001, broadcastMAC), etherTypeARP},
		{"nd", mkNS(0, peerV6, ourV6, peer6MAC), EtherTypeIPv6},
		{"echo", mkEcho4(0x0a020001, 0x1234, 7), EtherTypeIPv4},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, meta := inject(t, dp, 0, stackTags(c.req))
			if out == nil {
				t.Fatalf("no reply: drops %v", dropNames(dp))
			}
			if !bytes.Equal(out[12:20], tags) || binary.BigEndian.Uint16(out[20:22]) != c.et {
				t.Fatalf("reply header % x, want the pair's tags then %#x", out[12:22], c.et)
			}
			if meta.OutputIf != 0 {
				t.Fatalf("reply left on port %d", meta.OutputIf)
			}
			checkNoLeak(t, dp)
		})
	}
}

func TestBondQinQ(t *testing.T) {
	t.Run("802.1ad", func(t *testing.T) {
		bondQinQ(t, wire.Stacked(100, 20), tagged(0x0800, nil, tag88a8(100), tag8100(20)))
	})
	t.Run("802.1q", func(t *testing.T) {
		bondQinQ(t, wire.Stacked(300, 20).WithOuter8021Q(), tagged(0x0800, nil, tag8100(300), tag8100(20)))
	})
}

func bondQinQ(t *testing.T, v wire.VLAN, f []byte) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 3})
	bond := dp.AddBond([6]byte{2, 0, 0, 0, 0, 9}, []uint16{0, 1})
	pair := dp.AddBondSubif(bond, v)
	on := func(port uint16) (uint16, bool) {
		var m PacketBuffer
		m.InputIf = port
		return m.InputIf, dp.classifyEthSlow(&m, f) == EthNextIP4 && m.InputIf == pair
	}
	for _, port := range []uint16{0, 1} {
		if _, ok := on(port); !ok {
			t.Fatalf("member %d does not classify the pair as the bond's unit", port)
		}
	}
	if _, ok := on(2); ok {
		t.Fatal("a port outside the bond classifies the pair")
	}
	// Membership changes carry the pair along and take it away again.
	dp.SetBondMembers(bond, []uint16{1, 2})
	for port, want := range map[uint16]bool{0: false, 1: true, 2: true} {
		if _, ok := on(port); ok != want {
			t.Fatalf("after the change, port %d classifies the pair = %v, want %v", port, ok, want)
		}
	}
	dp.RemoveInterface(pair)
	dp.SetBondMembers(bond, []uint16{0, 1})
	for _, port := range []uint16{0, 1, 2} {
		if _, ok := on(port); ok {
			t.Fatalf("port %d still classifies the removed pair after a membership change", port)
		}
	}
}

// The hash that picks a bond member for a raw frame sees through both tags:
// the same flow takes the same member whatever the tagging.
func TestRawFlowHashThroughTags(t *testing.T) {
	ipPkt := mkVlanPacket(0, 0x0a000002)[EthHeaderLen:]
	h0 := rawFlowHash(tagged(0x0800, ipPkt))
	h1 := rawFlowHash(tagged(0x0800, ipPkt, tag8100(100)))
	h2 := rawFlowHash(tagged(0x0800, ipPkt, tag88a8(100), tag8100(20)))
	if h0 != h1 || h0 != h2 {
		t.Fatalf("hash differs with the tagging: %x %x %x", h0, h1, h2)
	}
}

// FuzzClassifyEthernet feeds arbitrary bytes to the classifier of a port with
// pairs: it must not read out of bounds, and a frame it takes for a pair has
// the 22 bytes of header it claims.
func FuzzClassifyEthernet(f *testing.F) {
	f.Add(tagged(0x0800, nil, tag88a8(100), tag8100(20)))
	f.Add(tagged(0x0800, nil, tag88a8(100), tag8100(20), tag8100(5)))
	f.Add(tagged(0x86dd, make([]byte, 40), tag88a8(200), tag8100(20)))
	f.Add(tagged(0x0800, nil, tag8100(100)))
	f.Add(tagged(0x0800, nil, tag8100(300), tag8100(10)))
	f.Add(tagged(0x0800, nil, tag8100(300)))
	f.Add([]byte{0x81, 0x00})
	f.Add([]byte{0x88, 0xa8})
	p := newQinqPort()
	f.Fuzz(func(t *testing.T, frame []byte) {
		for _, port := range []uint16{0, 1} {
			var m PacketBuffer
			m.InputIf = port
			arc := p.dp.classifyEthSlow(&m, frame)
			if arc != EthNextDrop && arc != EthNextL2 && int(m.L3Off) > len(frame) {
				t.Fatalf("L3Off %d beyond a %d-byte frame (arc %d)", m.L3Off, len(frame), arc)
			}
		}
	})
}

// tcp-mss on a pair clamps the SYNs that leave by it and those that enter by
// it: the TCP header is found 22 bytes in, not 14 or 18.
func TestQinQTCPMSS(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(0, 0x0a000001)
	pair := dp.AddInterface(1, wire.Stacked(100, 20))
	dp.AddNeighborStatic(pair, 0xcb000002, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRouteV4(0xcb000000, 8, 0xcb000002, pair)
	ttlRig4Back(dp)
	dp.SetInterfaceTCPMSS(pair, 1452)

	// out through the pair: the frame leaves with both tags, the MSS lowered
	out, _ := inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if out == nil {
		t.Fatalf("SYN not forwarded: drops %v", dropNames(dp))
	}
	if !bytes.Equal(out[12:20], []byte{0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0x14}) {
		t.Fatalf("tags % x", out[12:20])
	}
	flat := append(append([]byte(nil), out[:12]...), out[20:]...)
	if got := synMSS(t, flat, false); got != 1452 {
		t.Fatalf("out through the pair: mss %d, want 1452", got)
	}

	// in through the pair
	in := stackTags(mkSYNFrame4(mac1, wan4, 0x0a000005, 1460))
	out, _ = inject(t, dp, 1, in)
	if got := synMSS(t, out, false); got != 1452 {
		t.Fatalf("in through the pair: mss %d, want 1452", got)
	}
}

// The memory of the service tables is the one the commit message states: 32 KB
// of index for a protocol a port uses, 8 KB for each service tag that has a
// pair; none for a port that has no pair.
func TestServiceTablesMemory(t *testing.T) {
	heap := func(f func(it *interfaces)) int64 {
		it := &interfaces{}
		it.ensurePort(0)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		f(it)
		runtime.ReadMemStats(&after)
		runtime.KeepAlive(it)
		return int64(after.TotalAlloc - before.TotalAlloc)
	}
	for _, c := range []struct {
		svcs     int
		q        bool
		wantKB   int64
		pairsPer int
	}{
		{1, false, 40, 1}, {10, false, 112, 1}, {100, false, 832, 1},
		{100, false, 832, 50}, // more pairs under a tag cost nothing: 8 KB a tag
		{1, true, 40, 1}, {100, true, 832, 1},
	} {
		got := heap(func(it *interfaces) {
			for s := 1; s <= c.svcs; s++ {
				for cc := 1; cc <= c.pairsPer; cc++ {
					v := wire.Stacked(uint16(s), uint16(cc))
					if c.q {
						v = v.WithOuter8021Q()
					}
					it.setVLAN(0, v, uint16(s*100+cc))
				}
			}
		}) >> 10
		if got < c.wantKB*9/10 || got > c.wantKB*11/10 {
			t.Errorf("%d service tags (802.1q %v), %d pairs each: %d KB, want %d KB within 10%%", c.svcs, c.q, c.pairsPer, got, c.wantKB)
		}
	}
	if got := heap(func(it *interfaces) { it.setVLAN(0, 100, 1) }) >> 10; got > 12 {
		t.Errorf("a single-tag unit on a port: %d KB, want its 8 KB table", got)
	}
}

// The tables follow the units both ways: a service tag's table goes with its
// last pair, the port's index with the last service tag, and an entry is only
// cleared by its own owner.
func TestServiceTablesFollowTheUnits(t *testing.T) {
	for _, mark := range []bool{false, true} {
		it := &interfaces{}
		set := func() []*serviceTables {
			if mark {
				return it.svcQ
			}
			return it.svcAD
		}
		v := func(s, c uint16) wire.VLAN {
			if mark {
				return q(s, c)
			}
			return wire.Stacked(s, c)
		}
		it.setVLAN(2, v(100, 20), 7)
		it.setVLAN(2, v(100, 30), 8)
		it.setVLAN(2, v(200, 20), 9)
		other := it.svcAD
		if !mark {
			other = it.svcQ
		}
		if set()[2] == nil || set()[2].at(200) == nil || set()[2].at(100)[20] != 8 || other[2] != nil {
			t.Fatalf("mark=%v: index %+v, the other protocol's %v", mark, set()[2], other[2])
		}
		it.clearVLAN(2, v(100, 20), 99) // not its owner
		if set()[2].at(100)[20] != 8 {
			t.Fatal("an entry was cleared by a unit that does not own it")
		}
		it.clearVLAN(2, v(100, 20), 7)
		it.clearVLAN(2, v(100, 30), 8)
		if set()[2].at(100) != nil || set()[2].at(200) == nil {
			t.Fatalf("mark=%v: the last pair under tag 100 leaves its table", mark)
		}
		it.clearVLAN(2, v(200, 20), 9)
		if set()[2] != nil {
			t.Fatalf("mark=%v: the last pair of the port leaves its index", mark)
		}
		it.clearVLAN(2, v(200, 20), 9) // twice, and on a port that never had any
		it.clearVLAN(5, v(1, 1), 1)
	}
}

// Frames of one vector are classified together: ethernet-input goes over the
// ones behind an IPv4 frame that look like it (ethAlike) and gives them its
// answer. What looks alike is a port, a MAC, and the first tag, so a frame
// behind two tags must never be taken for the one before it unless it has the
// same two tags: only the first of a run may be classified.
func TestQinQFramesOfOneVectorKeepTheirUnits(t *testing.T) {
	p := newQinqPort()
	frames := []struct {
		pkt  []byte
		want uint16
	}{
		{tagged(0x0800, nil, tag88a8(100), tag8100(20)), p.p100x20},
		{tagged(0x0800, nil, tag88a8(100), tag8100(20)), p.p100x20},
		{tagged(0x0800, nil, tag88a8(100), tag8100(30)), p.p100x30}, // same outer tag, another inner one
		{tagged(0x0800, nil, tag88a8(200), tag8100(20)), p.p200x20}, // another outer tag
		{tagged(0x0800, nil, tag8100(300), tag8100(10)), p.q300x10},
		{tagged(0x0800, nil, tag8100(300), tag8100(10)), p.q300x10},
		{tagged(0x0800, nil, tag8100(301), tag8100(10)), p.q301x10}, // 802.1q: the outer tag differs
		{tagged(0x0800, nil, tag8100(100)), p.plain},
	}
	var got []uint16
	p.dp.TxHook = func(_ BufferID, m *PacketBuffer, _ []byte) { got = append(got, m.InputIf) }
	f := p.dp.GetFrame()
	for i, fr := range frames {
		id, ok := p.dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		copy(p.dp.Pool.Data(id)[Headroom:], fr.pkt)
		p.dp.Pool.Meta(id).Reset(Headroom, uint16(len(fr.pkt)), 0)
		f.Buffers[i] = id
	}
	f.N = len(frames)
	p.dp.SendFrame(p.dp.EthernetInput, f)
	p.dp.RunPending()
	p.dp.TxHook = nil
	if len(got) != len(frames) {
		t.Fatalf("%d of %d frames forwarded; drops %v", len(got), len(frames), dropNames(p.dp))
	}
	for i, fr := range frames {
		if got[i] != fr.want {
			t.Errorf("frame %d came in on interface %d, want %d", i, got[i], fr.want)
		}
	}
	for _, c := range []struct {
		ifID uint16
		pkts uint64
	}{{p.p100x20, 2}, {p.p100x30, 1}, {p.p200x20, 1}, {p.q300x10, 2}, {p.q301x10, 1}, {p.plain, 1}} {
		if p.dp.RxPerIf[c.ifID] != c.pkts {
			t.Errorf("interface %d counted %d packets, want %d", c.ifID, p.dp.RxPerIf[c.ifID], c.pkts)
		}
	}
}
