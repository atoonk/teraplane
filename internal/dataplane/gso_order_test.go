package dataplane

import (
	"encoding/binary"
	"slices"
	"testing"
)

// TestGSOSegmentsKeepTheOrder: what a super-frame is cut into leaves where the
// super-frame was, behind the packets of the flow before it and in front of
// those after it, through every node that cuts.
func TestGSOSegmentsKeepTheOrder(t *testing.T) {
	const mss = 1000
	v4 := func(src, dst uint32) func(int, uint32) ([]byte, int, int) {
		return func(size int, seq uint32) ([]byte, int, int) {
			f, h, c := gsoBuildTCP4(size, seq, 0)
			if dst != 0 {
				patchV4Addrs(f, src, dst)
			}
			return f, h, c
		}
	}
	for _, c := range []struct {
		name  string
		inner int // where the TCP packet's Ethernet or IP header begins in what is sent, less than it came with
		rig   func(t *testing.T) (*Dataplane, func(size int, seq uint32) ([]byte, int, int))
	}{
		{"routed", 0, func(t *testing.T) (*Dataplane, func(int, uint32) ([]byte, int, int)) {
			return ttlRig4(t), v4(0x0a000005, wan4)
		}},
		{"routed IPv6", 0, func(t *testing.T) (*Dataplane, func(int, uint32) ([]byte, int, int)) {
			return ttlRig6(t), func(size int, seq uint32) ([]byte, int, int) {
				f, h, c := gsoBuildTCP6(size, seq, 0)
				dst := mkIP6(0x2001, 0x0db8, 2)
				dst[15] = 0x07
				copy(f[22:38], lanGw6[:])
				copy(f[38:54], dst[:])
				return f, h, c
			}
		}},
		{"GRE", greOverIP, func(t *testing.T) (*Dataplane, func(int, uint32) ([]byte, int, int)) {
			dp, _ := greRig(t)
			return dp, v4(0xc0a80105, 0xc0a80205)
		}},
		{"bridged", 0, func(t *testing.T) (*Dataplane, func(int, uint32) ([]byte, int, int)) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2})
			dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
			dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
			dp.SetInterfaceL2Bridge(0, 1)
			dp.SetInterfaceL2Bridge(1, 1)
			host := [6]byte{2, 0xaa, 0, 0, 0, 7}
			learn, _, _ := gsoBuildTCP4(10, 0, 0)
			copy(learn[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
			copy(learn[6:12], host[:])
			inject(t, dp, 1, learn)
			return dp, func(size int, seq uint32) ([]byte, int, int) {
				f, h, c := gsoBuildTCP4(size, seq, 0)
				copy(f[0:6], host[:])
				return f, h, c
			}
		}},
		{"VXLAN", 50, func(t *testing.T) (*Dataplane, func(int, uint32) ([]byte, int, int)) {
			dp, _ := vxlanRig(t)
			local, remote := [6]byte{2, 0xaa, 0, 0, 0, 1}, [6]byte{2, 0xbb, 0, 0, 0, 2}
			inject(t, dp, 1, vxlanArrival(vtepRemote, vtepLocal, testVNI, innerFrame(local, remote, 1)))
			return dp, func(size int, seq uint32) ([]byte, int, int) {
				f, h, c := gsoBuildTCP4(size, seq, 0)
				copy(f[0:6], remote[:])
				copy(f[6:12], local[:])
				return f, h, c
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dp, build := c.rig(t)
			free, sent := dp.Pool.NumFree(), dp.TxPackets
			var got []uint32
			dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
				tcp := c.inner + EthHeaderLen + IPv4HeaderLen
				if c.name == "routed IPv6" {
					tcp = EthHeaderLen + IPv6HeaderLen
				}
				got = append(got, binary.BigEndian.Uint32(b[tcp+4:]))
			}
			f := dp.GetFrame()
			seq := uint32(1000)
			var want []uint32
			// Two super-frames together, one at the end, and small packets before, between and after them.
			sizes := []int{100, 3500, 200, 200, 4000, 2500, 300, 1500}
			for range 20 { // more than a frame when they are cut
				sizes = append(sizes, 20000, 10)
			}
			for _, size := range sizes {
				frame, hdr, csum := build(size, seq)
				if size <= mss {
					l4 := frame[csum:]
					l4[16], l4[17] = 0, 0 // not looked at on the way
				}
				id, ok := dp.Pool.AllocChainFrom(frame)
				if !ok {
					t.Fatal("no buffers")
				}
				if size > mss {
					dp.Pool.Meta(id).GSOType = gsoTypeTCPv4
					if c.name == "routed IPv6" {
						dp.Pool.Meta(id).GSOType = gsoTypeTCPv6
					}
					dp.Pool.SetGSO(id, 0, mss, hdr, csum, 16)
				}
				f.Buffers[f.N] = id
				f.N++
				for at := 0; at < size; at += mss {
					want = append(want, seq+uint32(at))
				}
				seq += uint32(size)
			}
			calls := dp.Nodes[dp.txNode].Calls
			dp.SendFrame(dp.EthernetInput, f)
			dp.RunPending()
			if n := dp.Nodes[dp.txNode].Calls - calls; n != 2 { // 437 packets: a send for each super-frame would cost
				t.Errorf("%d packets went to tx in %d frames, want 2", len(want), n)
			}
			if !slices.Equal(got, want) {
				t.Errorf("sent %d\nwant %d\ndrops %v", got, want, dp.Drops)
			}
			if n := dp.TxPackets - sent; n != uint64(len(want)) {
				t.Errorf("%d counted, want %d", n, len(want))
			}
			if n := dp.Pool.NumFree(); n != free {
				t.Errorf("%d buffers are free, %d were", n, free)
			}
			if len(dp.splits) != 0 || len(dp.pending) != 0 {
				t.Errorf("%d splits and %d frames are left", len(dp.splits), len(dp.pending))
			}
		})
	}
}

// TestGSOSequencedGRE: the sequence numbers of a GRE tunnel rise on the wire also when a super-frame is cut up among
// other packets.
func TestGSOSequencedGRE(t *testing.T) {
	dp, _ := greRig(t)
	tun := dp.AddGRETunnel(greLocal, greRemote, GREOptions{Key: 7, HasKey: true, Seq: new(uint32)})
	dp.AddRouteViaGRE4(0, 0xc0a80300, 24, tun)
	var got []uint32
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		got = append(got, binary.BigEndian.Uint32(b[EthHeaderLen+IPv4HeaderLen+8:])) // flags, protocol, key, number
	}
	f := dp.GetFrame()
	seq := uint32(1000)
	for _, size := range []int{100, 3500, 100, 2500, 100} {
		frame, hdr, csum := gsoBuildTCP4(size, seq, 0)
		patchV4Addrs(frame, 0xc0a80105, 0xc0a80305)
		id, ok := dp.Pool.AllocChainFrom(frame)
		if !ok {
			t.Fatal("no buffers")
		}
		if size > 1000 {
			dp.Pool.Meta(id).GSOType = gsoTypeTCPv4
			dp.Pool.SetGSO(id, 0, 1000, hdr, csum, 16)
		}
		f.Buffers[f.N] = id
		f.N++
		seq += uint32(size)
	}
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	if want := []uint32{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}; !slices.Equal(got, want) {
		t.Errorf("sequence numbers %d, want %d", got, want)
	}
}

// TestResetAfterPanicOpenFrames: what a node had begun when it panicked does not
// come out later. Its buffers are free, and may be other packets by then.
func TestResetAfterPanicOpenFrames(t *testing.T) {
	dp := NewForwarder(Config{Routes: 1})
	n := &dp.Nodes[dp.ip4RewriteNode]
	id, _ := dp.Pool.Alloc()
	n.open[RewriteNextDrop] = &Frame{N: 1}
	n.open[RewriteNextDrop].Buffers[0] = id
	n.usedArcs = append(n.usedArcs, RewriteNextDrop)
	dp.splits = append(dp.splits, gsoSplit{head: id, to: dp.ip4RewriteNode, segs: &Frame{N: 1}})
	dp.inNode, dp.inSegments = true, true
	dp.ResetAfterPanic()
	if n.open[RewriteNextDrop] != nil || len(n.usedArcs) != 0 || len(dp.splits) != 0 || dp.inNode || dp.inSegments {
		t.Errorf("left: %v, %d arcs, %d splits, %v, %v", n.open[RewriteNextDrop], len(n.usedArcs), len(dp.splits), dp.inNode, dp.inSegments)
	}
}

// TestGSOSegmentsDoNotAllocate: a batch with super-frames takes no memory of its own.
func TestGSOSegmentsDoNotAllocate(t *testing.T) {
	const mss = 1000
	dp := ttlRig4(t)
	frame, hdr, csum := gsoBuildTCP4(3500, 1, 0)
	patchV4Addrs(frame, 0x0a000005, wan4)
	batch := func() {
		f := dp.GetFrame()
		for range 24 {
			id, ok := dp.Pool.AllocChainFrom(frame)
			if !ok {
				t.Fatal("no buffers")
			}
			dp.Pool.Meta(id).GSOType = gsoTypeTCPv4
			dp.Pool.SetGSO(id, 0, mss, hdr, csum, 16)
			f.Buffers[f.N] = id
			f.N++
		}
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	sent := dp.TxPackets
	batch()
	if n := dp.TxPackets - sent; n != 96 {
		t.Fatalf("%d segments left, want 96", n)
	}
	if n := testing.AllocsPerRun(50, batch); n != 0 {
		t.Errorf("%v allocations for a batch", n)
	}
}
