package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// A super-frame that arrives with a VLAN tag is segmented like any other.
//
// The tag stays on a frame until the egress rewrite, so a super-frame received
// on a VLAN subinterface reaches the segmenter tagged. The planner read the
// EtherType at byte 12, found 0x8100 instead of IP, and dropped the frame as a
// bad descriptor. Every destination that segments in software was unreachable
// for bulk TCP arriving on a subinterface of a NIC with receive offload on: a
// tunnel, a port without segmentation offload, an egress with a smaller MTU,
// and the router itself, which is how a BGP session on such a subinterface
// receives a full table.
func TestSegmentChainTagged(t *testing.T) {
	const vid = 2131
	for _, tc := range []struct {
		name    string
		tags    int
		gsoType uint8
		v4, udp bool
		build   func() ([]byte, int, int)
	}{
		{"tcp4, one tag", 1, gsoTypeTCPv4, true, false,
			func() ([]byte, int, int) { return gsoBuildTCP4(3500, 0x10000000, gsoTCPFlagPSH) }},
		{"tcp6, one tag", 1, gsoTypeTCPv6, false, false,
			func() ([]byte, int, int) { return gsoBuildTCP6(3500, 0x10000000, gsoTCPFlagPSH) }},
		{"udp4, one tag", 1, gsoTypeUDPL4, true, true,
			func() ([]byte, int, int) { return gsoBuildUDP4(3000) }},
		{"udp6, one tag", 1, gsoTypeUDPL4, false, true,
			func() ([]byte, int, int) { return gsoBuildUDP6(3000) }},
		{"tcp4, two tags", 2, gsoTypeTCPv4, true, false,
			func() ([]byte, int, int) { return gsoBuildTCP4(3500, 0x10000000, gsoTCPFlagPSH) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := newGSOTestDP(64)
			const mss, mtu = 1000, 1500
			plain, hdrLen, csumStart := tc.build()
			frame := plain
			for i := 0; i < tc.tags; i++ {
				frame = tagFrame(frame, vid)
			}
			l2 := EthHeaderLen + tc.tags*VlanTagLen
			shift := tc.tags * VlanTagLen
			id := gsoChainFixture(t, dp, frame, tc.gsoType, mss, hdrLen+shift, csumStart+shift)
			m := dp.Pool.Meta(id)
			m.L3Off = uint16(l2)

			var segs [gsoMaxOutSegs]BufferID
			count, ok := dp.segmentChain(id, m, mtu, &segs)
			if !ok {
				t.Fatalf("segmentChain refused a tagged super-frame (err=%d, stats %+v)", m.Error, dp.GSO)
			}
			payload := len(plain) - hdrLen
			if want := (payload + mss - 1) / mss; count != want {
				t.Fatalf("count=%d, want %d", count, want)
			}
			var got []byte
			for i := 0; i < count; i++ {
				sid := segs[i]
				sm := dp.Pool.Meta(sid)
				if int(sm.L3Off) != l2 || sm.GSOType != 0 || sm.InputIf != 3 || sm.NextHop != 7 {
					t.Fatalf("seg %d: L3Off=%d GSOType=%d InputIf=%d NextHop=%d; want L3Off %d",
						i, sm.L3Off, sm.GSOType, sm.InputIf, sm.NextHop, l2)
				}
				seg := dp.Pool.Bytes(sid, sm)
				if !bytes.Equal(seg[:l2], frame[:l2]) {
					t.Fatalf("seg %d: the L2 header, tags included, was not carried over", i)
				}
				if len(seg)-l2 > mtu {
					t.Fatalf("seg %d: %d bytes at L3, over the %d-byte MTU", i, len(seg)-l2, mtu)
				}
				// Checked against the same segment with its tags taken out, using
				// the references the untagged tests use.
				bare := append(append([]byte{}, seg[:12]...), seg[12+shift:]...)
				payLen := len(bare) - hdrLen
				if tc.v4 {
					if tl := int(binary.BigEndian.Uint16(bare[16:18])); tl != len(bare)-EthHeaderLen {
						t.Fatalf("seg %d: IPv4 total length %d, want %d", i, tl, len(bare)-EthHeaderLen)
					}
					if !gsoIPValid(bare, 20) {
						t.Fatalf("seg %d: IPv4 header checksum invalid", i)
					}
				} else if pl := int(binary.BigEndian.Uint16(bare[18:20])); pl != len(bare)-EthHeaderLen-40 {
					t.Fatalf("seg %d: IPv6 payload length %d, want %d", i, pl, len(bare)-EthHeaderLen-40)
				}
				proto := byte(protoTCP)
				if tc.udp {
					proto = protoUDP
				}
				if !gsoL4Valid(bare, tc.v4, csumStart, proto) {
					t.Fatalf("seg %d: L4 checksum invalid", i)
				}
				if !tc.udp {
					if seq := binary.BigEndian.Uint32(bare[csumStart+4:]); seq != 0x10000000+uint32(len(got)) {
						t.Fatalf("seg %d: seq=%#x, want %#x", i, seq, 0x10000000+uint32(len(got)))
					}
				}
				got = append(got, bare[hdrLen:hdrLen+payLen]...)
			}
			if !bytes.Equal(got, plain[hdrLen:]) {
				t.Fatal("the segments do not add up to the super-frame's payload")
			}
			dp.Pool.FreeChain(id)
			dp.Pool.FreeN(segs[:count])
			if dp.Pool.NumFree() != dp.Pool.Cap() {
				t.Fatalf("leak: NumFree=%d, cap=%d", dp.Pool.NumFree(), dp.Pool.Cap())
			}
		})
	}
}

// Three tags are not parsed: the frame is dropped, not mis-segmented.
func TestSegmentChainThreeTagsRefused(t *testing.T) {
	dp := newGSOTestDP(64)
	plain, hdrLen, csumStart := gsoBuildTCP4(3500, 1, 0)
	frame := tagFrame(tagFrame(tagFrame(plain, 1), 2), 3)
	id := gsoChainFixture(t, dp, frame, gsoTypeTCPv4, 1000, hdrLen+12, csumStart+12)
	var segs [gsoMaxOutSegs]BufferID
	if n, ok := dp.segmentChain(id, dp.Pool.Meta(id), 1500, &segs); ok {
		t.Fatalf("a triple-tagged frame was split into %d segments", n)
	}
	if dp.GSO.DropBadFrame != 1 {
		t.Fatalf("stats: %+v", dp.GSO)
	}
}

// The same through the graph: a tagged super-frame routed to a port that does
// not take super-frames leaves as ordinary packets, each within the MTU and
// carrying the egress interface's L2 header rather than the ingress tag.
func TestTaggedSuperFrameRoutedToPlainPortIsSegmented(t *testing.T) {
	const vid = 100
	dp := ttlRig4(t)
	dp.AddInterface(0, vid) // VLAN subinterface on the ingress port; port 1 takes no super-frames

	plain, hdrLen, csumStart := gsoBuildTCP4(3500, 0x10000000, gsoTCPFlagPSH)
	patchV4Addrs(plain, 0x0a000005, wan4)
	tagged := tagFrame(plain, vid)

	id, ok := dp.Pool.AllocChainFrom(tagged)
	if !ok {
		t.Fatal("AllocChainFrom failed")
	}
	m := dp.Pool.Meta(id)
	m.InputIf = 0
	m.GSOType = gsoTypeTCPv4
	dp.Pool.SetGSO(id, 0, 1000, hdrLen+VlanTagLen, csumStart+VlanTagLen, 16)

	var got []byte
	sent := 0
	dp.TxHook = func(tid BufferID, mm *PacketBuffer, _ []byte) {
		seg := dp.Pool.Bytes(tid, mm)
		if mm.GSOType != 0 || int(mm.L3Off) != EthHeaderLen || binary.BigEndian.Uint16(seg[12:14]) != EtherTypeIPv4 {
			t.Errorf("segment %d left as GSOType=%d L3Off=%d ethertype=%#x; want an untagged IPv4 packet",
				sent, mm.GSOType, mm.L3Off, binary.BigEndian.Uint16(seg[12:14]))
			return
		}
		if len(seg)-EthHeaderLen > 1500 {
			t.Errorf("segment %d is %d bytes at L3", sent, len(seg)-EthHeaderLen)
		}
		if !gsoIPValid(seg, 20) || !gsoL4Valid(seg, true, csumStart, protoTCP) {
			t.Errorf("segment %d: bad IPv4 or TCP checksum", sent)
		}
		if seq := binary.BigEndian.Uint32(seg[csumStart+4:]); seq != 0x10000000+uint32(len(got)) {
			t.Errorf("segment %d: seq=%#x, want %#x", sent, seq, 0x10000000+uint32(len(got)))
		}
		got = append(got, seg[hdrLen:]...)
		sent++
	}
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	dp.TxHook = nil

	if sent != 4 {
		t.Fatalf("%d packets left the egress, want 4 (drops %v, gso %+v)", sent, dp.Drops, dp.GSO)
	}
	if !bytes.Equal(got, plain[hdrLen:]) {
		t.Fatal("the packets that left do not add up to the super-frame's payload")
	}
}

// FuzzPlanGSO: the descriptor and the frame both come from outside (a guest,
// or the kernel on behalf of a peer). Whatever they say, planning and building
// must stay inside the frame and inside the segment buffer.
func FuzzPlanGSO(f *testing.F) {
	plain, hdrLen, csumStart := gsoBuildTCP4(3000, 1, 0)
	f.Add(plain, uint8(gsoTypeTCPv4), 1000, hdrLen, csumStart)
	f.Add(tagFrame(plain, 100), uint8(gsoTypeTCPv4), 1000, hdrLen+4, csumStart+4)
	f.Add(tagFrame(tagFrame(plain, 100), 200), uint8(gsoTypeTCPv4), 1000, hdrLen+8, csumStart+8)
	v6, h6, c6 := gsoBuildTCP6(3000, 1, 0)
	f.Add(tagFrame(v6, 100), uint8(gsoTypeTCPv6), 1200, h6+4, c6+4)
	u4, hu, cu := gsoBuildUDP4(3000)
	f.Add(tagFrame(u4, 100), uint8(gsoTypeUDPL4), 1200, hu+4, cu+4)
	f.Fuzz(func(t *testing.T, frame []byte, gsoType uint8, mss, hdrLen, csumStart int) {
		const segCap = 1514
		plan, ok := PlanGSO(gsoType, mss, hdrLen, csumStart, frame, len(frame), segCap)
		if !ok {
			return
		}
		if plan.Count < 1 || plan.Count > gsoMaxOutSegs {
			t.Fatalf("count %d", plan.Count)
		}
		seg := make([]byte, segCap)
		total := 0
		for i := 0; i < plan.Count; i++ {
			n := BuildGSOSeg(frame, &plan, i, seg)
			if n < hdrLen || n > segCap {
				t.Fatalf("segment %d is %d bytes (header %d, cap %d)", i, n, hdrLen, segCap)
			}
			total += n - hdrLen
		}
		if total != len(frame)-hdrLen {
			t.Fatalf("segments carry %d payload bytes, the frame has %d", total, len(frame)-hdrLen)
		}
	})
}
