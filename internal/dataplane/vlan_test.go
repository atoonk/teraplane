package dataplane

import (
	"encoding/binary"
	"testing"
)

// mkVlanPacket builds an Ethernet+IPv4 packet, optionally 802.1Q-tagged.
func mkVlanPacket(vlan uint16, dst uint32) []byte {
	l2 := EthHeaderLen
	if vlan != 0 {
		l2 += VlanTagLen
	}
	p := make([]byte, l2+IPv4HeaderLen+10)
	copy(p[0:6], []byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	copy(p[6:12], []byte{0x02, 0xf1, 0, 0, 0, 9})
	n := 12
	if vlan != 0 {
		p[n], p[n+1] = 0x81, 0x00
		binary.BigEndian.PutUint16(p[n+2:n+4], vlan)
		n += 4
	}
	binary.BigEndian.PutUint16(p[n:n+2], EtherTypeIPv4)
	h := p[l2 : l2+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+10))
	h[8] = 64
	h[9] = 17
	binary.BigEndian.PutUint32(h[12:16], 0x0a000001)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	return p
}

// inject sends one packet through the vector graph as if port `port`
// received it, and returns what tx saw (nil if dropped).
func inject(t *testing.T, dp *Dataplane, port uint16, pkt []byte) (out []byte, meta PacketBuffer) {
	t.Helper()
	id, ok := dp.Pool.Alloc()
	if !ok {
		t.Fatal("pool exhausted")
	}
	if copy(dp.Pool.Data(id)[Headroom:], pkt) != len(pkt) {
		t.Fatalf("a packet of %d bytes does not fit into a buffer of %d", len(pkt), dp.Pool.Capacity())
	}
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), port)
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		out = append([]byte(nil), b...)
		meta = *m
	}
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	dp.TxHook = nil
	return out, meta
}

// TestVlanIngressDemux: tagged frames map to the (port, VID) subinterface;
// unknown VIDs and tagged frames on VLAN-less ports drop as no-interface.
func TestVlanIngressDemux(t *testing.T) {
	dp := NewForwarder(Config{Routes: 4, Outputs: 2})
	subIf := dp.AddInterface(0, 100) // port 0, VLAN 100

	// tagged, known VID -> forwarded; input if must be the subinterface
	var gotIf uint16
	id, _ := dp.Pool.Alloc()
	pkt := mkVlanPacket(100, RouteDst(0, 1))
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
	dp.TxHook = func(_ BufferID, m *PacketBuffer, _ []byte) { gotIf = m.InputIf }
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	if dp.TxPackets != 1 {
		t.Fatalf("tagged frame not forwarded: drops %v", dp.Drops)
	}
	if gotIf != subIf {
		t.Fatalf("InputIf = %d, want subinterface %d", gotIf, subIf)
	}

	// unknown VID -> no-interface drop
	out, _ := inject(t, dp, 0, mkVlanPacket(200, RouteDst(0, 1)))
	if out != nil || dp.Drops[ErrNoInterface] != 1 {
		t.Fatalf("unknown VID: out=%v drops=%v", out != nil, dp.Drops[ErrNoInterface])
	}

	// tagged frame on a port with no VLANs configured (port 1) -> drop
	inject(t, dp, 1, mkVlanPacket(100, RouteDst(0, 1)))
	if dp.Drops[ErrNoInterface] != 2 {
		t.Fatalf("tagged on VLAN-less port not dropped: drops=%v", dp.Drops[ErrNoInterface])
	}

	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

// TestVlanEgressRewrite covers the three L2 transitions: untagged->tagged
// (header grows into headroom), tagged->untagged (shrinks), and
// tagged->retagged (same size, different VID). Exact bytes verified.
func TestVlanEgressRewrite(t *testing.T) {
	dstMAC := [6]byte{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01}
	srcMAC := [6]byte{0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x02}

	cases := []struct {
		name            string
		inVlan, outVlan uint16
		wantL2Len       int
	}{
		{"untagged-to-tagged", 0, 300, 18},
		{"tagged-to-untagged", 100, 0, 14},
		{"tagged-to-retagged", 100, 300, 18},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: 4, Outputs: 2})
			if tc.inVlan != 0 {
				dp.AddInterface(0, tc.inVlan)
			}
			// route 0 -> adjacency 1, rebuilt with the egress VLAN
			dp.Adj[1] = NewAdjacency(dstMAC, srcMAC, tc.outVlan, 1)

			in := mkVlanPacket(tc.inVlan, RouteDst(0, 7))
			out, meta := inject(t, dp, 0, in)
			if out == nil {
				t.Fatalf("not forwarded: drops %+v", dp.Drops)
			}
			if meta.OutputIf != 1 {
				t.Fatalf("egress port = %d, want 1", meta.OutputIf)
			}

			// expected: adjacency L2 + original L3 payload with TTL-1 and
			// incrementally updated checksum
			inL2 := EthHeaderLen
			if tc.inVlan != 0 {
				inL2 += VlanTagLen
			}
			l3 := append([]byte(nil), in[inL2:]...)
			l3[8]--
			l3[10], l3[11] = 0, 0
			binary.BigEndian.PutUint16(l3[10:12], ChecksumIPv4(l3[:IPv4HeaderLen]))

			adj := NewAdjacency(dstMAC, srcMAC, tc.outVlan, 1)
			want := append(append([]byte(nil), adj.L2[:adj.L2Len]...), l3...)
			if len(out) != tc.wantL2Len+len(l3) {
				t.Fatalf("out len %d, want %d", len(out), tc.wantL2Len+len(l3))
			}
			if string(out) != string(want) {
				t.Fatalf("egress mismatch\n got %x\nwant %x", out, want)
			}
			if !ChecksumValid(out[tc.wantL2Len : tc.wantL2Len+IPv4HeaderLen]) {
				t.Fatal("egress IPv4 checksum invalid")
			}
		})
	}
}
