package dataplane

import (
	"testing"
	"time"
)

// A packet may be on its way to the node that waits for neighbors when an answer
// in the same vector resolves its next hop. It is sent at once: the packets after
// it do not wait, so if it did they would overtake it.
func TestAnswerBeforePacketWaits(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetInterfaceAddr(0, 0x0a010001)
	dp.AddConnectedV4(0x0a010000, 16, 0)
	dp.AddRouteV4(0x0b000000, 8, 0x0a010002, 0)
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)
	hop, dst := ourV6, ourV6
	hop[15]++
	dst[0]++
	dp.AddRoute6(mask6(dst, 64), 64, hop, 0)
	mac := [6]byte{2, 0, 0, 0, 0, 9}
	for _, tc := range []struct {
		node   string
		pkt    []byte
		ai     uint32
		answer func()
	}{
		{"ip4-arp", mkL4(0xc0000209, 0x0b000001, 17, 1, 2), dp.ifFib(0).Lookup(0x0b000001), func() {
			dp.neighborUpdate(0, 0x0a010002, mac, NeighborReachable, now.Add(neighborTTL))
		}},
		{"ip6-nd", mkV6L4(ourV6, dst, 17, 1, 2), dp.ifFib6(0).Lookup(&dst), func() {
			dp.neighbor6Update(0, hop, mac, NeighborReachable, now.Add(neighborTTL))
		}},
	} {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("no buffer")
		}
		copy(dp.Pool.Data(id)[Headroom:], tc.pkt)
		m := dp.Pool.Meta(id)
		m.Reset(Headroom, uint16(len(tc.pkt)), 1)
		m.L3Off, m.NextHop = 14, tc.ai
		tc.answer() // the packet has left the rewrite node by now
		sent := 0
		dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
			if [6]byte(b) == mac {
				sent++
			}
		}
		node, ok := dp.NodeByName(tc.node)
		if !ok {
			t.Fatal("no node", tc.node)
		}
		f := dp.GetFrame()
		f.Buffers[0], f.N = id, 1
		dp.SendFrame(node, f)
		dp.RunPending()
		if asked := dp.Arp.RequestsSent + dp.Nd.SolSent; sent != 1 || dp.parked != 0 || asked != 0 {
			t.Errorf("%s: %d sent, %d wait, %d asked for, want the packet sent", tc.node, sent, dp.parked, asked)
		}
	}
}
