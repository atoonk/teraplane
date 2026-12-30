package dataplane

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

// borderCase is one thing that the graph does to a packet: port is where the packet comes
// in, and frame makes it with that many bytes of payload.
type borderCase struct {
	name  string
	rig   func(t *testing.T) *Dataplane
	port  uint16
	frame func(payload int) []byte
	need  int // the headroom without which nothing can be sent
	// panics is what the node says when it finds less than that. It is empty for the nodes
	// that drop the packet.
	panics string
}

// borderFrom6 is a host behind a tunnel or another router.
var borderFrom6 = mkIP6(0x2001, 0x0db8, 9)

// borderIP4 and borderIP6 are bare packets from far away to dst.
func borderIP4(dst uint32, payload int) []byte {
	ip := innerV4(dst, 64, payload)[EthHeaderLen:]
	binary.BigEndian.PutUint32(ip[12:16], 0x08080808)
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	return ip
}

func borderIP6(dst IP6, payload int) []byte {
	ip := innerV6(dst, 64, payload)[EthHeaderLen:]
	copy(ip[8:24], borderFrom6[:])
	return ip
}

// borderEth puts an Ethernet header in front of a bare packet, with a tag if vlan is set.
func borderEth(dst [6]byte, vlan, etherType uint16, ip []byte) []byte {
	f := append(append([]byte{}, dst[:]...), 2, 0xee, 0, 0, 0, 7)
	if vlan != 0 {
		f = binary.BigEndian.AppendUint16(f, EtherTypeVlan)
		f = binary.BigEndian.AppendUint16(f, vlan)
	}
	return append(binary.BigEndian.AppendUint16(f, etherType), ip...)
}

// borderRouted has a host with an IPv4 and an IPv6 address behind port 0, untagged, one
// behind port 1 with tag 100, and one behind port 1 with tag 200.
func borderRouted(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(0, greIf0MAC)
	dp.SetPortMAC(1, greUnderlayMAC)
	for i, ifID := range []uint16{0, dp.AddInterface(1, 100), dp.AddInterface(1, 200)} {
		host, host6 := borderHost(i)
		dp.SetInterfaceAddr(ifID, host-4)
		dp.AddNeighborStatic(ifID, host, greHostMAC)
		dp.AddRouteV4(host, 32, host, ifID)
		addr6 := host6
		addr6[15] = 1
		dp.SetInterfaceAddr6(ifID, addr6)
		dp.AddNeighbor6Static(ifID, host6, greHostMAC)
		dp.AddRoute6(host6, 128, host6, ifID)
	}
	return dp
}

func borderHost(i int) (uint32, IP6) {
	h := mkIP6(0x2001, 0x0db8, uint16(1+i))
	h[15] = 5
	return 0xc0a80105 + uint32(i)<<8, h
}

// borderBridge has port 0 without a tag, and tags 100 and 200 on port 1, in one domain.
func borderBridge(from, to uint16) func(t *testing.T) *Dataplane {
	return func(t *testing.T) *Dataplane {
		dp := NewForwarder(Config{Routes: -1, Outputs: 4})
		for _, tag := range []uint16{from, to} {
			port := uint16(0)
			if tag != 0 {
				port = 1
			}
			dp.SetInterfaceL2Bridge(dp.AddInterface(port, tag), 1)
		}
		return dp
	}
}

// borderMpls is mplsRig with a route or a label added.
func borderMpls(add func(dp *Dataplane)) func(t *testing.T) *Dataplane {
	return func(t *testing.T) *Dataplane {
		dp := mplsRig(t)
		nh6 := mkIP6(0x2001, 0x0db8, 0x51)
		nh6[15] = 2
		dp.SetInterfaceAddr6(2, mkIP6(0x2001, 0x0db8, 0x51))
		dp.AddNeighbor6Static(2, nh6, mCoreBMAC)
		add(dp)
		return dp
	}
}

func borderCases() (cases []borderCase) {
	add := func(name string, rig func(t *testing.T) *Dataplane, port uint16, frame func(payload int) []byte, need int) {
		cases = append(cases, borderCase{name: name, rig: rig, port: port, frame: frame, need: need})
	}
	// Routed, from no tag or a tag to no tag, or a tag.
	macs := [][6]byte{greIf0MAC, greUnderlayMAC, greUnderlayMAC}
	for _, c := range []struct {
		name    string
		in, out int
		need    int
	}{{"tag added", 0, 1, 4}, {"tag changed", 1, 2, 0}, {"tag removed", 1, 0, 0}} {
		in := min(c.in, 1)
		host, host6 := borderHost(c.out)
		add("routed, IPv4, "+c.name, borderRouted, uint16(in), func(n int) []byte {
			return borderEth(macs[c.in], uint16(100*c.in), EtherTypeIPv4, borderIP4(host, n))
		}, c.need)
		add("routed, IPv6, "+c.name, borderRouted, uint16(in), func(n int) []byte {
			return borderEth(macs[c.in], uint16(100*c.in), EtherTypeIPv6, borderIP6(host6, n))
		}, c.need)
		add("bridged, "+c.name, borderBridge(uint16(100*c.in), uint16(100*c.out)), uint16(in), func(n int) []byte {
			return borderEth([6]byte{2, 0xbb, 0, 0, 0, 1}, uint16(100*c.in), EtherTypeIPv4, borderIP4(host, n))
		}, c.need)
	}
	// The rewrite nodes count on the headroom that every port leaves, and stop at a packet
	// that has none.
	cases[0].panics = "dataplane: no headroom for the L2 header"
	cases[1].panics = "slice bounds out of range [-"
	// Tunnels. They want room for a tag too, whether there will be one or not, and so do
	// labels.
	host, host6 := borderHost(0)
	far6 := mkIP6(0x2001, 0x0db8, 2)
	far6[15] = 5
	gre := func(t *testing.T) *Dataplane { dp, _ := greRig(t); return dp }
	gre6 := func(t *testing.T) *Dataplane { dp, _ := gre6Rig(t); return dp }
	vxlan := func(t *testing.T) *Dataplane { dp, _ := vxlanRig(t); return dp }
	add("GRE, IPv4 in", gre, 0, func(n int) []byte { return innerV4(0xc0a80205, 64, n) }, 28)
	add("GRE, IPv6 in", gre, 0, func(n int) []byte { return innerV6(far6, 64, n) }, 28)
	add("GRE, IPv4 out", gre, 1, func(n int) []byte { return greArrival(borderIP4(host, n), greProtoIPv4) }, 0)
	add("GRE, IPv6 out", gre, 1, func(n int) []byte { return greArrival(borderIP6(host6, n), greProtoIPv6) }, 0)
	add("GRE over IPv6, IPv4 in", gre6, 0, func(n int) []byte { return innerV4(0xc0a80205, 64, n) }, 48)
	add("GRE over IPv6, IPv6 in", gre6, 0, func(n int) []byte { return innerV6(far6, 64, n) }, 48)
	add("GRE over IPv6, IPv4 out", gre6, 1, func(n int) []byte { return gre6Arrival(borderIP4(host, n), greProtoIPv4) }, 0)
	add("GRE over IPv6, IPv6 out", gre6, 1, func(n int) []byte { return gre6Arrival(borderIP6(host6, n), greProtoIPv6) }, 0)
	l2 := func(n int) []byte {
		return borderEth([6]byte{2, 0xbb, 0, 0, 0, 2}, 0, EtherTypeIPv4, borderIP4(host, n))
	}
	add("VXLAN, in", vxlan, 0, l2, 54)
	add("VXLAN, out", vxlan, 1, func(n int) []byte { return vxlanArrival(vtepRemote, vtepLocal, testVNI, l2(n)) }, 0)
	// Labels.
	nh6 := mkIP6(0x2001, 0x0db8, 0x51)
	nh6[15] = 2
	label := func(words ...uint32) func(n int) []byte {
		return func(n int) []byte { return mkMplsFrame(mIf1MAC, words, borderIP4(mHostIP, n)) }
	}
	label6 := func(words ...uint32) func(n int) []byte {
		return func(n int) []byte { return mkMplsFrame(mIf1MAC, words, borderIP6(host6, n)) }
	}
	one, two := mplsWord(16001, 0, true, 60), mplsWord(16001, 0, false, 60)
	for _, depth := range []int{1, 2} {
		out, need := []uint32{17000, 17001}[:depth], 4*depth+4
		add(fmt.Sprintf("MPLS, IPv4, %d pushed", depth), borderMpls(func(dp *Dataplane) { dp.AddRouteV4Labels(0x08080000, 16, mCoreBNH, 2, out) }), 0,
			func(n int) []byte { return borderEth(mIf0MAC, 0, EtherTypeIPv4, borderIP4(0x08080101, n)) }, need)
		add(fmt.Sprintf("MPLS, IPv6, %d pushed", depth), borderMpls(func(dp *Dataplane) { dp.AddRoute6Labels(far6, 128, nh6, 2, out) }), 0,
			func(n int) []byte { return borderEth(mIf0MAC, 0, EtherTypeIPv6, borderIP6(far6, n)) }, need)
	}
	add("MPLS, swapped", borderMpls(func(dp *Dataplane) {
		dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	}), 1, label(one), 4)
	add("MPLS, swapped and pushed", borderMpls(func(dp *Dataplane) {
		dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{17000, 16002}}})
	}), 1, label(one), 8)
	php := borderMpls(func(dp *Dataplane) { dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2}}) })
	add("MPLS, last label removed", php, 1, label(one), 0)
	add("MPLS, one label removed", php, 1, label(two, mplsWord(26000, 0, true, 64)), 0)
	add("MPLS, IPv4 at its end", borderMpls(func(dp *Dataplane) { dp.AddMplsPop(16001, MplsPayloadV4, 0, true) }), 1, label(one), 0)
	add("MPLS, IPv6 at its end", borderMpls(func(dp *Dataplane) { dp.AddMplsPop(16001, MplsPayloadV6, 0, true) }), 1, label6(one), 0)
	// Answers. All but time exceeded are made in the buffer of what they answer.
	answer := func(name string, frame func(n int) []byte, need int) {
		add("answered, "+name, borderRouted, 0, frame, need)
	}
	us, us6 := host-4, host6
	us6[15] = 1
	padded := func(f []byte) func(n int) []byte {
		return func(n int) []byte { return append(f[:len(f):len(f)], make([]byte, n)...) }
	}
	answer("ARP", padded(mkArp(0, 1, greHostMAC, host, us, [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})), 0)
	answer("neighbor solicitation", padded(mkNS(0, host6, us6, greHostMAC)), 0)
	answer("echo, IPv4", func(n int) []byte {
		b := borderEth(greIf0MAC, 0, EtherTypeIPv4, borderIP4(us, n))
		ip := b[EthHeaderLen:]
		binary.BigEndian.PutUint32(ip[12:16], host)
		ip[9], ip[10], ip[11] = protoICMP, 0, 0
		binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
		msg := ip[IPv4HeaderLen:]
		clear(msg)
		msg[0] = icmp4EchoReq
		binary.BigEndian.PutUint16(msg[2:4], ChecksumFold(ChecksumSum(msg)))
		return b
	}, 0)
	answer("echo, IPv6", func(n int) []byte {
		msg := make([]byte, 8+n)
		msg[0] = 128 // echo request
		b := mkV6(0, host6, us6, protoICMPv6, msg, 64)
		copy(b, greIf0MAC[:])
		return b
	}, 0)
	answer("time exceeded, IPv4", func(n int) []byte { return innerV4(0xc0a80205, 1, n) }, 0)
	answer("time exceeded, IPv6", func(n int) []byte { return innerV6(far6, 1, n) }, 0)
	return cases
}

// borderRun sends one packet through a new rig whose buffers lie stride apart. The packet
// starts off bytes into its buffer and fills it up to the last one.
// It returns what was sent, and what was dropped.
func borderRun(t *testing.T, c borderCase, capacity, stride, off int) (out []byte, drops string) {
	t.Helper()
	dp := c.rig(t)
	dp.Pool = newOwnPool(16, capacity, stride)
	dp.Pool.EnableDebug() // looks between the buffers when they are freed
	for i := range uint16(8) {
		dp.SetInterfaceMTU(i, 9900)
	}
	pkt := c.frame(capacity - off - len(c.frame(0)))
	dp.Pool.AllocN(make([]BufferID, 3)) // one in the middle
	id, _ := dp.Pool.Alloc()
	if copy(dp.Pool.Data(id)[off:], pkt) != len(pkt) {
		t.Fatal("setup: the packet does not fit")
	}
	dp.Pool.Meta(id).Reset(uint16(off), uint16(len(pkt)), c.port)
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		out = append(out, byte(m.OutputIf))
		out = append(out, b...)
	}
	defer func() {
		for id := range BufferID(dp.Pool.Cap()) {
			if stride > capacity {
				dp.Pool.checkGuard(id)
			}
		}
	}()
	defer func() {
		r := recover()
		if off >= c.need || c.panics == "" {
			if r != nil {
				panic(r)
			}
			return
		}
		if !strings.Contains(fmt.Sprint(r), c.panics) {
			t.Errorf("%d bytes of headroom: stopped with %v, want %q", off, r, c.panics)
		}
		// The packet is where it was, and nothing else is.
		if free := dp.Pool.NumFree(); free != dp.Pool.Cap()-4 || !dp.Pool.dbg.held(id) {
			t.Errorf("%d of %d buffers are free after the panic", free, dp.Pool.Cap()-4)
		}
		out, drops = nil, "a panic"
	}()
	f := dp.GetFrame()
	f.Buffers[0], f.N = id, 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	if free := dp.Pool.NumFree(); free != dp.Pool.Cap()-3 {
		t.Errorf("%d of %d buffers came back", free, dp.Pool.Cap()-3)
	}
	return out, fmt.Sprint(dp.Drops)
}

// TestBordersOfABuffer: packets that fill their buffer to the last byte, behind every
// headroom from the usual one down to none. A header that grows uses the headroom that is
// there to the last byte. What does not fit is dropped, or stops the rewrite node before it
// writes in front of the buffer (borderCase.panics). All of it is the same however far
// apart the buffers lie, and nothing touches what is between them.
func TestBordersOfABuffer(t *testing.T) {
	for _, c := range borderCases() {
		t.Run(c.name, func(t *testing.T) {
			for _, capacity := range poolTiers {
				least := -1
				for off := range Headroom + 1 {
					if capacity != poolTiers[0] && off != 0 && off != c.need-1 && off != c.need && off != Headroom {
						continue // the larger buffers only around the borders
					}
					want, drops := borderRun(t, c, capacity, capacity, off)
					if want != nil && least < 0 {
						least = off
					}
					if want == nil && least >= 0 {
						t.Fatalf("%d bytes a buffer, headroom %d: %s, and fewer were enough", capacity, off, drops)
					}
					for _, stride := range []int{capacity + 64, 2*capacity + 64} {
						if got, d := borderRun(t, c, capacity, stride, off); !bytes.Equal(got, want) || d != drops {
							t.Fatalf("%d bytes a buffer, headroom %d: another result with buffers %d apart: %d bytes and %s, not %d and %s",
								capacity, off, stride, len(got), d, len(want), drops)
						}
					}
				}
				if least != c.need { // -1: nothing came out at all
					t.Errorf("%d bytes a buffer: the least headroom is %d, want %d", capacity, least, c.need)
				}
			}
		})
	}
}

// TestLeastBufferOfAGraph: no graph gets buffers in which its own packets do not fit.
func TestLeastBufferOfAGraph(t *testing.T) {
	for asked, want := range map[int]int{0: 2048, 128: 2048, 2047: 2048, 2048: 2048, 2049: 2049, 9344: 9344} {
		if got := NewForwarder(Config{Routes: -1, Outputs: 1, PoolSize: 4, BufSize: asked}).Pool.Capacity(); got != want {
			t.Errorf("asked for %d: %d, want %d", asked, got, want)
		}
	}
	NewForwarder(Config{Routes: -1, Outputs: 1, Pool: newOwnPool(4, MinBufSize, MinBufSize)})
	mustPanic(t, "a graph on a pool with small buffers", func() {
		NewForwarder(Config{Routes: -1, Outputs: 1, Pool: newOwnPool(4, MinBufSize-1, MinBufSize)})
	})
	// The longest of them, an IPv6 error with a tag, that then goes into VXLAN with a tag.
	if n := Headroom + 2*(EthHeaderLen+4) + IPv6HeaderLen + 8 + 8 + 1280; n > MinBufSize {
		t.Errorf("an error may need %d bytes", n)
	}
}
