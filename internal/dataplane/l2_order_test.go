package dataplane

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// TestBridgeLearnKeepsOrder: packets of one flow leave a bridge in the order they
// came in, each of them once by the right port, also when the bridge learns their
// destination from a packet between them: until then it floods, which takes them
// through one more node.
func TestBridgeLearnKeepsOrder(t *testing.T) {
	hosts := [][6]byte{hostA, hostB, hostC} // on the port of the same number
	for seed := range uint64(300) {
		for _, bvi := range []bool{false, true} { // the packets come from the domain, or are routed into it
			t.Run(fmt.Sprintf("bvi=%v/%d", bvi, seed), func(t *testing.T) {
				var dp *Dataplane
				if bvi {
					var id uint16
					dp, id = irbHome(t, 0)
					for i := range uint32(2) {
						dp.AddNeighborStatic(id, hostIP+i, [6]byte{2, 0xaa, 0, 0, 0, byte(i + 1)})
					}
				} else {
					dp = threePortBridge(t)
				}
				rng := rand.New(rand.NewPCG(seed, 1))
				type out struct {
					port uint16
					flow [12]byte // the destination and source address
				}
				last, arrived := map[out]uint16{}, map[uint16]int{}
				to := map[uint16]uint16{} // the port that a packet is for
				dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
					k, n := out{m.OutputIf, [12]byte(b)}, binary.BigEndian.Uint16(b[40:])
					if n <= last[k] {
						t.Errorf("port %d, %x: packet %d after %d", m.OutputIf, b[:12], n, last[k])
					}
					last[k] = n
					if to[n] == m.OutputIf {
						arrived[n]++
					}
				}
				var n uint16
				for range 1 + rng.IntN(3) { // frames that the graph runs at once
					f := dp.GetFrame()
					for range 100 {
						var p []byte
						var port uint16
						n++
						if bvi {
							host := rng.IntN(2)
							if rng.IntN(4) == 0 { // a host says something, and is learned
								port = uint16(host)
								p = mkEthFrame(hostC, [6]byte{2, 0xaa, 0, 0, 0, byte(host + 1)}, 0, EtherTypeIPv4, make([]byte, 46))
								to[n] = 1 - port // it floods to the other member
							} else {
								port = 2
								p = mkL4(wanDst, uint32(hostIP)+uint32(host), 17, 1, 2)
								copy(p, wanMAC[:])
								to[n] = uint16(host)
							}
						} else {
							from := rng.IntN(3)
							port = uint16(from)
							to[n] = uint16((from + 1 + rng.IntN(2)) % 3)
							p = mkEthFrame(hosts[to[n]], hosts[from], 0, EtherTypeIPv4, make([]byte, 46))
						}
						binary.BigEndian.PutUint16(p[40:], n) // in the UDP checksum, if it is one
						id, ok := dp.Pool.Alloc()
						if !ok {
							t.Fatal("no buffer")
						}
						copy(dp.Pool.Data(id)[Headroom:], p)
						dp.Pool.Meta(id).Reset(Headroom, uint16(len(p)), port)
						f.Buffers[f.N] = id
						f.N++
					}
					dp.SendFrame(dp.EthernetInput, f)
				}
				dp.RunPending()
				for k := range to {
					if arrived[k] != 1 {
						t.Errorf("packet %d arrived %d times, drops %v", k, arrived[k], dp.Drops)
					}
				}
				if missing := dp.Pool.Cap() - dp.Pool.NumFree(); missing != 0 {
					t.Errorf("%d buffers are missing", missing)
				}
			})
		}
	}
}

// TestBridgeLearnSuperFrame: a super-frame, which a flood cannot copy, is sent in
// order and whole to a destination that was learned just before it.
func TestBridgeLearnSuperFrame(t *testing.T) {
	const mss = 1000
	dp := threePortBridge(t)
	var got []uint32
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		if [6]byte(b) != hostC {
			return
		}
		if m.OutputIf == 2 {
			got = append(got, binary.BigEndian.Uint32(b[38:]))
		} else if binary.BigEndian.Uint32(b[38:]) != 0 {
			t.Error("the super-frame was flooded")
		}
	}
	first, _, _ := gsoBuildTCP4(mss, 0, 0)
	super, hdrLen, csumStart := gsoBuildTCP4(3*mss+500, mss, 0)
	for _, p := range [][]byte{first, super} {
		copy(p, hostC[:])
		copy(p[6:], hostA[:])
	}
	f := dp.GetFrame()
	for i, p := range [][]byte{first, mkEthFrame(hostA, hostC, 0, EtherTypeIPv4, make([]byte, 46)), super} {
		id, ok := dp.Pool.AllocChainFrom(p)
		if !ok {
			t.Fatal("no buffer")
		}
		m := dp.Pool.Meta(id)
		m.InputIf = []uint16{0, 2, 0}[i]
		if i == 2 {
			m.GSOType = gsoTypeTCPv4
			dp.Pool.SetGSO(id, 0, mss, hdrLen, csumStart, 16)
		}
		f.Buffers[f.N] = id
		f.N++
	}
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	if want := []uint32{0, mss, 2 * mss, 3 * mss, 4 * mss}; !slices.Equal(got, want) || dp.L2.CloneFail != 0 {
		t.Errorf("sent %v, want %v; %d could not be copied", got, want, dp.L2.CloneFail)
	}
}

// TestBridgeLearnBetweenRouted: the same for packets that are routed into the
// domain, when the bridge learns their destination between two of them.
func TestBridgeLearnBetweenRouted(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	l2Input, _ := dp.NodeByName("l2-input")
	var got []uint16
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		if [6]byte(b) == hostA && m.OutputIf == 0 {
			got = append(got, binary.BigEndian.Uint16(b[40:]))
		}
	}
	send := func(to NodeID, in, out uint16, p []byte) {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("no buffer")
		}
		copy(dp.Pool.Data(id)[Headroom:], p)
		m := dp.Pool.Meta(id)
		m.Reset(Headroom, uint16(len(p)), in)
		m.OutputIf, m.L3Off = out, EthHeaderLen
		dp.injectTo(to, id)
	}
	for n := range uint16(4) {
		p := mkEthFrame(hostA, bviMAC, 0, EtherTypeIPv4, make([]byte, 46))
		binary.BigEndian.PutUint16(p[40:], n)
		send(dp.bviLocalNode, 2, bvi, p)
		if n == 1 {
			send(l2Input, dp.bds[0].members[0], 0, mkEthFrame(hostC, hostA, 0, EtherTypeIPv4, make([]byte, 46)))
		}
	}
	dp.RunPending()
	if want := []uint16{0, 1, 2, 3}; !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}

// TestBridgeLearnedForNextFrame: a destination that was learned in a frame is
// known to the next one, also to one that is routed into the domain.
func TestBridgeLearnedForNextFrame(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	dp.AddNeighborStatic(bvi, hostIP, hostA)
	toHost := mkL4(wanDst, hostIP, 17, 1, 2)
	copy(toHost, wanMAC[:])
	if outs, _ := injectAll(t, dp, 2, toHost); len(outs) != 2 {
		t.Fatalf("rig: %d copies to an unknown host, want 2", len(outs))
	}
	injectAll(t, dp, 0, mkEthFrame(hostC, hostA, 0, EtherTypeIPv4, make([]byte, 46)))
	if dp.l2Missed != 0 {
		t.Error("the next run still takes the longer way")
	}
	for name, in := range map[string]struct {
		port uint16
		pkt  []byte
	}{"routed": {2, toHost}, "bridged": {1, mkEthFrame(hostA, hostC, 0, EtherTypeIPv4, make([]byte, 46))}} {
		if outs, metas := injectAll(t, dp, in.port, in.pkt); len(outs) != 1 || metas[0].OutputIf != 0 {
			t.Errorf("%s: %d copies, want one, to port 0", name, len(outs))
		}
	}
}

// TestBridgeFloodsAfterAWay: what is left in a packet of its way through the
// underlay, or of its route into the domain, does not say where l2-flood is to
// send it.
func TestBridgeFloodsAfterAWay(t *testing.T) {
	for _, to := range [][6]byte{{2, 0xaa, 0, 0, 0, 1}, broadcastMAC} {
		dp, _ := vxlanRig(t)
		outs, metas := injectAll(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, testVNI, innerFrame(to, [6]byte{2, 0xbb, 0, 0, 0, 2}, 1)))
		if len(outs) != 1 || metas[0].OutputIf != 0 || [6]byte(outs[0]) != to {
			t.Errorf("VXLAN to %x: %d copies left, want one, by port 0 (%v, drops %v)", to, len(outs), metas, dp.Drops)
		}

		dp, bvi := irbHome(t, 0)
		p := mkEthFrame(to, bviMAC, 0, EtherTypeIPv4, make([]byte, 46))
		m := PacketBuffer{OutputIf: bvi, NextHop: 2}
		arc := dp.bviBridge(&m, bvi, 0, p, p)
		if arc != L2NextFlood || m.NextHop != 0 || m.InputIf != bvi {
			t.Errorf("routed to %x: arc %d, %+v, want a flood", to, arc, m)
		}
	}
}
