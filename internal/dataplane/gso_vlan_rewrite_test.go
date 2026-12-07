package dataplane

import (
	"testing"
)

// tagFrame splices an 802.1Q tag between the MACs and the EtherType, the shape
// a frame has once the afpacket driver has reinserted the tag the kernel
// stripped.
func tagFrame(frame []byte, vid uint16) []byte {
	out := make([]byte, 0, len(frame)+VlanTagLen)
	out = append(out, frame[:12]...)
	out = append(out, 0x81, 0x00, byte(vid>>8), byte(vid))
	return append(out, frame[12:]...)
}

// TestGSOChainRewriteShiftsDescriptorAcrossVlanChange
//
// A super-frame that arrives on a VLAN subinterface and is ROUTED out an
// untagged port has its L2 header shrink by the 4 tag bytes. hdr_len and
// csum_start are frame-relative, so both have to shrink with it. They did not:
// l2Rewrite kept the descriptor in step for BRIDGED frames, and the routed
// rewrite path never did.
//
// The consequence is not cosmetic and not visible in any counter. The
// segmenting kernel reads the L4 header 4 bytes late, so every segment goes out
// with a wrong checksum, the peer discards them all, and a bulk transfer
// collapses into retransmits. Found by synthetic-e2e 356 (16 MB over a VLAN
// subif with TSO on never completed; it now runs at line rate).
func TestGSOChainRewriteShiftsDescriptorAcrossVlanChange(t *testing.T) {
	const vid = 100

	t.Run("tagged in, untagged out: descriptor shrinks", func(t *testing.T) {
		dp := ttlRig4(t)
		dp.AddInterface(0, vid)       // VLAN subif on the ingress port
		dp.SetPortGSOCapable(1, true) // capable egress: the chain passes intact

		frame, hdrLen, csumStart := gsoBuildTCP4(3500, 1, 0)
		patchV4Addrs(frame, 0x0a000005, wan4)
		tagged := tagFrame(frame, vid)

		gotHdrLen, gotCsumStart, gotTotal, gotL3Off := injectTaggedChain(t, dp,
			tagged, hdrLen+VlanTagLen, csumStart+VlanTagLen)

		if gotL3Off != EthHeaderLen {
			t.Fatalf("egress L3Off = %d, want %d (untagged egress)", gotL3Off, EthHeaderLen)
		}
		if gotHdrLen != hdrLen || gotCsumStart != csumStart {
			t.Errorf("descriptor hdrLen/csumStart = %d/%d, want %d/%d: the tag came off the "+
				"frame but not off the descriptor, so the kernel would segment against the "+
				"wrong L4 offset", gotHdrLen, gotCsumStart, hdrLen, csumStart)
		}
		if want := len(tagged) - VlanTagLen; gotTotal != want {
			t.Errorf("chain total = %d, want %d (frame minus the popped tag)", gotTotal, want)
		}
	})

	t.Run("untagged in, tagged out: descriptor grows", func(t *testing.T) {
		dp := ttlRig4(t)
		sub := dp.AddInterface(1, vid) // route out a tagged subinterface
		dp.SetInterfaceAddr(sub, 0xcb000001)
		dp.AddNeighborStatic(sub, 0xcb000002, [6]byte{0x02, 0, 0, 0, 0, 0x99})
		dp.AddRouteV4(0xcb000000, 8, 0xcb000002, sub)
		dp.SetPortGSOCapable(1, true)

		frame, hdrLen, csumStart := gsoBuildTCP4(3500, 1, 0)
		patchV4Addrs(frame, 0x0a000005, wan4)

		gotHdrLen, gotCsumStart, gotTotal, gotL3Off := injectTaggedChain(t, dp,
			frame, hdrLen, csumStart)

		if gotL3Off != EthHeaderLen+VlanTagLen {
			t.Fatalf("egress L3Off = %d, want %d (tagged egress)", gotL3Off, EthHeaderLen+VlanTagLen)
		}
		if gotHdrLen != hdrLen+VlanTagLen || gotCsumStart != csumStart+VlanTagLen {
			t.Errorf("descriptor hdrLen/csumStart = %d/%d, want %d/%d: a tag was pushed onto "+
				"the frame but not onto the descriptor",
				gotHdrLen, gotCsumStart, hdrLen+VlanTagLen, csumStart+VlanTagLen)
		}
		if want := len(frame) + VlanTagLen; gotTotal != want {
			t.Errorf("chain total = %d, want %d (frame plus the pushed tag)", gotTotal, want)
		}
	})
}

// injectTaggedChain sends one super-frame through ethernet-input and reports the
// GSO descriptor, chain total and L3Off as they are at transmit.
func injectTaggedChain(t *testing.T, dp *Dataplane, frame []byte, hdrLen, csumStart int) (outHdrLen, outCsumStart, outTotal, outL3Off int) {
	t.Helper()
	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("AllocChainFrom failed")
	}
	m := dp.Pool.Meta(id)
	m.InputIf = 0
	m.GSOType = gsoTypeTCPv4
	dp.Pool.SetGSO(id, 0, 1000, hdrLen, csumStart, 16)

	seen := false
	dp.TxHook = func(tid BufferID, mm *PacketBuffer, _ []byte) {
		seen = true
		_, _, outHdrLen, outCsumStart, _ = dp.Pool.GSO(tid)
		outTotal = dp.Pool.Total(tid)
		outL3Off = int(mm.L3Off)
	}
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	dp.TxHook = nil

	if !seen {
		t.Fatalf("nothing reached tx (drops %v); the chain never made it to egress", dp.Drops)
	}
	return outHdrLen, outCsumStart, outTotal, outL3Off
}
