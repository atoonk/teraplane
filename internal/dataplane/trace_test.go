package dataplane

import "testing"

// TestTraceRearmedWhilePacketParked: a traced packet waits for ARP, tracing is
// armed again, and the answer sends the packet on its way. It belongs to the
// old capture, so the new one must neither show it nor trip over it.
func TestTraceRearmedWhilePacketParked(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2, PoolSize: 64})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	dp.SetInterfaceAddr(1, 0x0a010001)
	dp.AddRouteV4(0x14000000, 16, 0x0a010009, 1)
	send := func(port uint16, frame []byte) {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("no buffer")
		}
		copy(dp.Pool.Data(id)[Headroom:], frame)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(frame)), port)
		in := dp.GetFrame()
		in.Buffers[0], in.N = id, 1
		dp.traceArm(in)
		dp.SendFrame(dp.EthernetInput, in)
		dp.RunPending()
		dp.traceDisarm()
	}
	sent := 0
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		if b[12] == 8 && b[13] == 0 {
			sent++
		}
	}
	data := mkVlanPacket(0, 0x14000001)

	dp.ArmTrace(5)
	send(0, data)
	if len(dp.Traces) != 1 || sent != 0 {
		t.Fatalf("%d traces, %d packets sent: the packet was to wait", len(dp.Traces), sent)
	}
	dp.ArmTrace(5) // and the reply comes before any packet that would be traced
	id, _ := dp.Pool.Alloc()
	reply := mkArp(0, arpOpReply, [6]byte{2, 9, 9, 9, 9, 9}, 0x0a010009, 0x0a010001, [6]byte{2, 0, 0, 0, 0, 2})
	copy(dp.Pool.Data(id)[Headroom:], reply)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(reply)), 1)
	in := dp.GetFrame()
	in.Buffers[0], in.N = id, 1
	dp.SendFrame(dp.EthernetInput, in)
	dp.RunPending()
	if sent != 1 {
		t.Fatalf("%d packets sent after the ARP reply, want 1", sent)
	}
	if len(dp.Traces) != 0 {
		t.Fatalf("the new capture holds a packet of the old one: %v", dp.Traces)
	}
}
