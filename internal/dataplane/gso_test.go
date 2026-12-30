package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// Tests for the software GSO segmenter (gso.go), mirroring the assertions of
// internal/vhostuser/gso_test.go but with the source super-frame materialized
// as a buffer CHAIN, the form the dataplane actually segments.

// Independent checksum reference (deliberately not the gso.go helpers; named
// apart from checksum_test.go's folded-uint16 refSum).
func gsoRefSum(b []byte) uint32 {
	var s uint32
	i := 0
	for ; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if i < len(b) {
		s += uint32(b[i]) << 8
	}
	return s
}

// refRegionValid reports whether a checksummed region (checksum field included)
// verifies: the folded sum is all ones.
func refRegionValid(pseudo uint32, region []byte) bool {
	s := pseudo + gsoRefSum(region)
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return uint16(s) == 0xffff
}

func gsoIPValid(seg []byte, ipHdrLen int) bool { return refRegionValid(0, seg[14:14+ipHdrLen]) }

func gsoL4Valid(seg []byte, v4 bool, l4Off int, proto byte) bool {
	l4Len := len(seg) - l4Off
	var pseudo uint32
	if v4 {
		pseudo = gsoRefSum(seg[26:34])
	} else {
		pseudo = gsoRefSum(seg[22:54])
	}
	pseudo += uint32(proto) + uint32(l4Len)
	return refRegionValid(pseudo, seg[l4Off:])
}

// gsoBuildTCP4 builds an Ethernet/IPv4/TCP super-frame. Checksums are left
// bogus — the segmenter recomputes them per segment.
func gsoBuildTCP4(payloadLen int, seq0 uint32, flags byte) (frame []byte, hdrLen, csumStart int) {
	const eth, ip, tcp = 14, 20, 20
	f := make([]byte, eth+ip+tcp+payloadLen)
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 0x11})
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ipb := f[eth:]
	ipb[0] = 0x45
	binary.BigEndian.PutUint16(ipb[2:4], uint16(ip+tcp+payloadLen))
	binary.BigEndian.PutUint16(ipb[4:6], 0x1234) // base id
	ipb[8] = 64
	ipb[9] = 6 // TCP
	copy(ipb[12:16], []byte{10, 0, 1, 5})
	copy(ipb[16:20], []byte{10, 0, 2, 7})
	tcpb := f[eth+ip:]
	binary.BigEndian.PutUint16(tcpb[0:2], 1234)
	binary.BigEndian.PutUint16(tcpb[2:4], 80)
	binary.BigEndian.PutUint32(tcpb[4:8], seq0)
	tcpb[12] = 5 << 4
	tcpb[13] = flags
	binary.BigEndian.PutUint16(tcpb[14:16], 0xffff)
	// the super-frame's own IP checksum is valid (the kernel maintains it
	// through GRO); the TCP checksum stays the pseudo-header partial.
	binary.BigEndian.PutUint16(ipb[10:12], ChecksumIPv4(ipb[:IPv4HeaderLen]))
	for i := 0; i < payloadLen; i++ {
		f[eth+ip+tcp+i] = byte(i * 7)
	}
	return f, eth + ip + tcp, eth + ip
}

// gsoBuildTCP6 builds an Ethernet/IPv6/TCP super-frame.
func gsoBuildTCP6(payloadLen int, seq0 uint32, flags byte) (frame []byte, hdrLen, csumStart int) {
	const eth, ip6, tcp = 14, 40, 20
	f := make([]byte, eth+ip6+tcp+payloadLen)
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 0x11})
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x86dd)
	ipb := f[eth:]
	ipb[0] = 0x60
	binary.BigEndian.PutUint16(ipb[4:6], uint16(tcp+payloadLen))
	ipb[6] = 6 // next header TCP
	ipb[7] = 64
	ipb[8], ipb[23] = 0xfd, 0x01
	ipb[24], ipb[39] = 0xfd, 0x02
	tcpb := f[eth+ip6:]
	binary.BigEndian.PutUint16(tcpb[0:2], 1234)
	binary.BigEndian.PutUint16(tcpb[2:4], 80)
	binary.BigEndian.PutUint32(tcpb[4:8], seq0)
	tcpb[12] = 5 << 4
	tcpb[13] = flags
	binary.BigEndian.PutUint16(tcpb[14:16], 0xffff)
	for i := 0; i < payloadLen; i++ {
		f[eth+ip6+tcp+i] = byte(i*7 + 1)
	}
	return f, eth + ip6 + tcp, eth + ip6
}

// gsoBuildUDP4 builds an Ethernet/IPv4/UDP super-frame (UDP_SEGMENT source:
// one big datagram to slice into mss-sized independent datagrams).
func gsoBuildUDP4(payloadLen int) (frame []byte, hdrLen, csumStart int) {
	const eth, ip, udp = 14, 20, 8
	f := make([]byte, eth+ip+udp+payloadLen)
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 0x11})
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ipb := f[eth:]
	ipb[0] = 0x45
	binary.BigEndian.PutUint16(ipb[2:4], uint16(ip+udp+payloadLen))
	binary.BigEndian.PutUint16(ipb[4:6], 0x4321)
	ipb[8] = 64
	ipb[9] = 17 // UDP
	copy(ipb[12:16], []byte{10, 0, 1, 5})
	copy(ipb[16:20], []byte{10, 0, 2, 7})
	udpb := f[eth+ip:]
	binary.BigEndian.PutUint16(udpb[0:2], 4444)
	binary.BigEndian.PutUint16(udpb[2:4], 5201)
	binary.BigEndian.PutUint16(udpb[4:6], uint16(udp+payloadLen))
	binary.BigEndian.PutUint16(ipb[10:12], ChecksumIPv4(ipb[:IPv4HeaderLen]))
	for i := 0; i < payloadLen; i++ {
		f[eth+ip+udp+i] = byte(i*3 + 5)
	}
	return f, eth + ip + udp, eth + ip
}

// gsoBuildUDP6 is the IPv6 twin of gsoBuildUDP4.
func gsoBuildUDP6(payloadLen int) (frame []byte, hdrLen, csumStart int) {
	const eth, ip6, udp = 14, 40, 8
	f := make([]byte, eth+ip6+udp+payloadLen)
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 0x11})
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x86dd)
	ipb := f[eth:]
	ipb[0] = 0x60
	binary.BigEndian.PutUint16(ipb[4:6], uint16(udp+payloadLen))
	ipb[6] = 17
	ipb[7] = 64
	ipb[8], ipb[23] = 0xfd, 0x01
	ipb[24], ipb[39] = 0xfd, 0x02
	udpb := f[eth+ip6:]
	binary.BigEndian.PutUint16(udpb[0:2], 4444)
	binary.BigEndian.PutUint16(udpb[2:4], 5201)
	binary.BigEndian.PutUint16(udpb[4:6], uint16(udp+payloadLen))
	for i := 0; i < payloadLen; i++ {
		f[eth+ip6+udp+i] = byte(i*3 + 6)
	}
	return f, eth + ip6 + udp, eth + ip6
}

func newGSOTestDP(bufs int) *Dataplane {
	return &Dataplane{Pool: NewBufferPool(bufs, 2048)}
}

// newGSOTestDPSized builds the test dataplane at a chosen pool stride, for
// the cases where the tier decides the answer (segment caps at a jumbo MTU).
func newGSOTestDPSized(bufs, bufSize int) *Dataplane {
	return &Dataplane{Pool: NewBufferPool(bufs, bufSize)}
}

// gsoChainFixture materializes frame as a super-frame chain: allocated,
// GSO-typed, descriptor set, InputIf/NextHop stamped like a routed packet.
func gsoChainFixture(t *testing.T, dp *Dataplane, frame []byte, gsoType uint8, mss, hdrLen, csumStart int) BufferID {
	t.Helper()
	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("AllocChainFrom failed")
	}
	m := dp.Pool.Meta(id)
	m.GSOType = gsoType
	m.InputIf = 3
	m.NextHop = 7
	dp.Pool.SetGSO(id, 0, mss, hdrLen, csumStart, 16)
	return id
}

// segMeta sanity shared by every success case.
func checkSegMeta(t *testing.T, dp *Dataplane, sid BufferID, i int) []byte {
	t.Helper()
	sm := dp.Pool.Meta(sid)
	if sm.GSOType != 0 {
		t.Fatalf("seg %d: GSOType=%d, want 0", i, sm.GSOType)
	}
	if sm.DataOff != Headroom || sm.L3Off != EthHeaderLen {
		t.Fatalf("seg %d: DataOff=%d L3Off=%d", i, sm.DataOff, sm.L3Off)
	}
	if sm.InputIf != 3 || sm.NextHop != 7 {
		t.Fatalf("seg %d: InputIf=%d NextHop=%d not inherited", i, sm.InputIf, sm.NextHop)
	}
	if sm.Error != 0 {
		t.Fatalf("seg %d: Error=%d", i, sm.Error)
	}
	if dp.Pool.hasChain(sid) {
		t.Fatalf("seg %d: segment must be a single buffer", i)
	}
	return dp.Pool.Bytes(sid, sm)
}

func TestSegmentChainTCP4(t *testing.T) {
	dp := newGSOTestDP(64)
	const payloadLen, mss, mtu = 3500, 1000, 1500
	seq0 := uint32(0x10000000)
	frame, hdrLen, csumStart := gsoBuildTCP4(payloadLen, seq0, gsoTCPFlagPSH|gsoTCPFlagFIN)
	id := gsoChainFixture(t, dp, frame, gsoTypeTCPv4, mss, hdrLen, csumStart)
	m := dp.Pool.Meta(id)
	freeBefore := dp.Pool.NumFree()

	var segs [gsoMaxOutSegs]BufferID
	count, ok := dp.segmentChain(id, m, mtu, &segs)
	if !ok {
		t.Fatalf("segmentChain failed, err=%d", m.Error)
	}
	wantSegs := (payloadLen + mss - 1) / mss // 4
	if count != wantSegs {
		t.Fatalf("count=%d, want %d", count, wantSegs)
	}
	if dp.Pool.NumFree() != freeBefore-count {
		t.Fatalf("NumFree=%d, want %d", dp.Pool.NumFree(), freeBefore-count)
	}

	var reassembled []byte
	for i := 0; i < count; i++ {
		seg := checkSegMeta(t, dp, segs[i], i)
		if !bytes.Equal(seg[0:12], frame[0:12]) {
			t.Fatalf("seg %d: MACs changed", i)
		}
		payLen := len(seg) - hdrLen
		if tl := binary.BigEndian.Uint16(seg[16:18]); int(tl) != 40+payLen {
			t.Fatalf("seg %d: IP total_len=%d, want %d", i, tl, 40+payLen)
		}
		if ipID := binary.BigEndian.Uint16(seg[18:20]); ipID != 0x1234+uint16(i) {
			t.Fatalf("seg %d: IP id=%#x, want %#x", i, ipID, 0x1234+uint16(i))
		}
		if !gsoIPValid(seg, 20) {
			t.Fatalf("seg %d: IP checksum invalid", i)
		}
		if !gsoL4Valid(seg, true, csumStart, protoTCP) {
			t.Fatalf("seg %d: TCP checksum invalid", i)
		}
		if seq := binary.BigEndian.Uint32(seg[38:42]); seq != seq0+uint32(len(reassembled)) {
			t.Fatalf("seg %d: seq=%#x, want %#x", i, seq, seq0+uint32(len(reassembled)))
		}
		last := i == count-1
		hasFinPsh := seg[47]&(gsoTCPFlagFIN|gsoTCPFlagPSH) != 0
		if last != hasFinPsh {
			t.Fatalf("seg %d: FIN/PSH=%v, want on last only", i, hasFinPsh)
		}
		reassembled = append(reassembled, seg[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, frame[hdrLen:]) {
		t.Fatal("reassembled payload mismatch")
	}
	if dp.GSO.FramesSegmented != 1 || dp.GSO.SegmentsOut != uint64(count) {
		t.Fatalf("stats: %+v", dp.GSO)
	}
	// full conservation: freeing the chain and the segments restores the pool.
	dp.Pool.FreeChain(id)
	dp.Pool.FreeN(segs[:count])
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("leak: NumFree=%d, cap=%d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

func TestSegmentChainTCP6(t *testing.T) {
	dp := newGSOTestDP(64)
	const payloadLen, mss, mtu = 3000, 1200, 1500
	seq0 := uint32(0x20000000)
	frame, hdrLen, csumStart := gsoBuildTCP6(payloadLen, seq0, gsoTCPFlagPSH)
	id := gsoChainFixture(t, dp, frame, gsoTypeTCPv6, mss, hdrLen, csumStart)
	m := dp.Pool.Meta(id)

	var segs [gsoMaxOutSegs]BufferID
	count, ok := dp.segmentChain(id, m, mtu, &segs)
	if !ok || count != 3 {
		t.Fatalf("count=%d ok=%v, want 3 true (err=%d)", count, ok, m.Error)
	}
	var reassembled []byte
	for i := 0; i < count; i++ {
		seg := checkSegMeta(t, dp, segs[i], i)
		payLen := len(seg) - hdrLen
		if pl := binary.BigEndian.Uint16(seg[18:20]); int(pl) != 20+payLen {
			t.Fatalf("seg %d: IPv6 payload_len=%d, want %d", i, pl, 20+payLen)
		}
		if !gsoL4Valid(seg, false, csumStart, protoTCP) {
			t.Fatalf("seg %d: TCP checksum invalid", i)
		}
		if seq := binary.BigEndian.Uint32(seg[58:62]); seq != seq0+uint32(len(reassembled)) {
			t.Fatalf("seg %d: seq mismatch", i)
		}
		reassembled = append(reassembled, seg[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, frame[hdrLen:]) {
		t.Fatal("v6 reassembled payload mismatch")
	}
}

func TestSegmentChainUDP(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		name := "v4"
		if v6 {
			name = "v6"
		}
		t.Run(name, func(t *testing.T) {
			dp := newGSOTestDP(64)
			const payloadLen, mss, mtu = 3500, 1000, 1500
			var frame []byte
			var hdrLen, csumStart int
			if v6 {
				frame, hdrLen, csumStart = gsoBuildUDP6(payloadLen)
			} else {
				frame, hdrLen, csumStart = gsoBuildUDP4(payloadLen)
			}
			id := gsoChainFixture(t, dp, frame, gsoTypeUDPL4, mss, hdrLen, csumStart)
			m := dp.Pool.Meta(id)

			var segs [gsoMaxOutSegs]BufferID
			count, ok := dp.segmentChain(id, m, mtu, &segs)
			if !ok || count != 4 {
				t.Fatalf("count=%d ok=%v, want 4 true (err=%d)", count, ok, m.Error)
			}
			var reassembled []byte
			for i := 0; i < count; i++ {
				seg := checkSegMeta(t, dp, segs[i], i)
				payLen := len(seg) - hdrLen
				if ul := binary.BigEndian.Uint16(seg[csumStart+4 : csumStart+6]); int(ul) != 8+payLen {
					t.Fatalf("seg %d: UDP length=%d, want %d", i, ul, 8+payLen)
				}
				if !v6 {
					if ipID := binary.BigEndian.Uint16(seg[18:20]); ipID != 0x4321+uint16(i) {
						t.Fatalf("seg %d: IP id=%#x", i, ipID)
					}
					if !gsoIPValid(seg, 20) {
						t.Fatalf("seg %d: IP checksum invalid", i)
					}
				}
				if !gsoL4Valid(seg, !v6, csumStart, protoUDP) {
					t.Fatalf("seg %d: UDP checksum invalid", i)
				}
				reassembled = append(reassembled, seg[hdrLen:]...)
			}
			if !bytes.Equal(reassembled, frame[hdrLen:]) {
				t.Fatal("UDP reassembled payload mismatch")
			}
		})
	}
}

// TestSegmentChainSegCap: the per-egress cap sizes segments, both below the
// classic MTU and clamped to the buffer when the egress MTU is jumbo.
func TestSegmentChainSegCap(t *testing.T) {
	cases := []struct {
		name    string
		bufSize int
		mtu     uint16
		mss     int
		maxSeg  int // how long every emitted frame but the last is
	}{
		{"small-mtu-1000", 2048, 1000, 1400, 1014},
		{"jumbo-clamped", 2048, 9000, 9500, 2048 - Headroom}, // buffer bound, not the MTU
		{"middle-clamped", 4096, 9000, 9500, 4096 - Headroom},
		{"jumbo-tier", 9344, 9000, 9500, 9014}, // the MTU bounds it
		{"jumbo-mss", 9344, 9000, 5000, 5054},  // neither does
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dp := &Dataplane{Pool: newOwnPool(128, c.bufSize, c.bufSize+4160)} // no room is gained by the distance
			frame, hdrLen, csumStart := gsoBuildTCP4(20000, 1, 0)
			id := gsoChainFixture(t, dp, frame, gsoTypeTCPv4, c.mss, hdrLen, csumStart)
			m := dp.Pool.Meta(id)
			var segs [gsoMaxOutSegs]BufferID
			count, ok := dp.segmentChain(id, m, c.mtu, &segs)
			if !ok {
				t.Fatalf("segmentChain failed, err=%d", m.Error)
			}
			var reassembled []byte
			for i := 0; i < count; i++ {
				seg := checkSegMeta(t, dp, segs[i], i)
				if len(seg) > c.maxSeg || i < count-1 && len(seg) != c.maxSeg {
					t.Fatalf("seg %d of %d: len=%d, want %d, or less in the last", i, count, len(seg), c.maxSeg)
				}
				if !gsoL4Valid(seg, true, csumStart, protoTCP) {
					t.Fatalf("seg %d: TCP checksum invalid", i)
				}
				reassembled = append(reassembled, seg[hdrLen:]...)
			}
			if !bytes.Equal(reassembled, frame[hdrLen:]) {
				t.Fatal("reassembled payload mismatch")
			}
		})
	}
}

// TestSegmentChainHeaderOnly: a header-only super-frame (e.g. a bare FIN that
// GRO coalesced) yields exactly one segment, byte-identical modulo checksums.
func TestSegmentChainHeaderOnly(t *testing.T) {
	dp := newGSOTestDP(16)
	frame, hdrLen, csumStart := gsoBuildTCP4(0, 99, gsoTCPFlagFIN)
	id := gsoChainFixture(t, dp, frame, gsoTypeTCPv4, 1400, hdrLen, csumStart)
	m := dp.Pool.Meta(id)
	var segs [gsoMaxOutSegs]BufferID
	count, ok := dp.segmentChain(id, m, 1500, &segs)
	if !ok || count != 1 {
		t.Fatalf("count=%d ok=%v, want 1 true", count, ok)
	}
	seg := checkSegMeta(t, dp, segs[0], 0)
	if len(seg) != hdrLen {
		t.Fatalf("seg len=%d, want %d", len(seg), hdrLen)
	}
	if seg[47]&gsoTCPFlagFIN == 0 {
		t.Fatal("FIN lost on the only segment")
	}
	if !gsoL4Valid(seg, true, csumStart, protoTCP) {
		t.Fatal("TCP checksum invalid")
	}
}

// TestSegmentChainHostile: abusive/malformed descriptors are dropped whole
// (ErrGSOBadFrame), nothing leaks, and the pool is untouched.
func TestSegmentChainHostile(t *testing.T) {
	tcp4, hdrLen, csumStart := gsoBuildTCP4(4000, 1, 0)
	vlan := append([]byte(nil), tcp4...)
	binary.BigEndian.PutUint16(vlan[12:14], 0x8100) // 802.1Q: unsupported

	// A 60KB payload with mss 400 -> 150 segments, over gsoMaxOutSegs.
	big, bigHdr, bigCS := gsoBuildTCP4(60000, 1, 0)

	// IPv6 with a hop-by-hop extension header: csumStart lands past the fixed
	// 40-byte header, which the planner must reject.
	ext, extHdr, _ := gsoBuildTCP6(1000, 1, 0)

	cases := []struct {
		name       string
		frame      []byte
		gsoType    uint8
		mss        int
		hdrLen, cs int
	}{
		{"tiny-mss-over-cap", big, gsoTypeTCPv4, 400, bigHdr, bigCS},
		{"hdrlen-past-frame", tcp4, gsoTypeTCPv4, 1000, 60000, csumStart},
		{"csumstart-past-hdrlen", tcp4, gsoTypeTCPv4, 1000, hdrLen, hdrLen + 4},
		{"hdrlen-too-small", tcp4, gsoTypeTCPv4, 1000, 40, csumStart},
		{"mss-zero", tcp4, gsoTypeTCPv4, 0, hdrLen, csumStart},
		{"vlan-tagged", vlan, gsoTypeTCPv4, 1000, hdrLen, csumStart},
		{"v6-ext-headers", ext, gsoTypeTCPv6, 1000, extHdr + 8, 14 + 48},
		{"ufo-legacy", tcp4, 0x3, 1000, hdrLen, csumStart},
		{"udp-hdrlen-mismatch", tcp4, gsoTypeUDPL4, 1000, hdrLen, csumStart}, // hdrLen != csumStart+8
		{"tcp4-on-v6-ethertype", ext, gsoTypeTCPv4, 1000, extHdr, 14 + 40},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dp := newGSOTestDP(64)
			id := gsoChainFixture(t, dp, c.frame, c.gsoType, c.mss, c.hdrLen, c.cs)
			m := dp.Pool.Meta(id)
			freeBefore := dp.Pool.NumFree()
			var segs [gsoMaxOutSegs]BufferID
			if count, ok := dp.segmentChain(id, m, 1500, &segs); ok {
				t.Fatalf("hostile descriptor segmented into %d packets", count)
			}
			if m.Error != ErrGSOBadFrame {
				t.Fatalf("Error=%d, want ErrGSOBadFrame", m.Error)
			}
			if dp.Pool.NumFree() != freeBefore {
				t.Fatalf("pool disturbed: %d -> %d", freeBefore, dp.Pool.NumFree())
			}
			if dp.GSO.DropBadFrame != 1 {
				t.Fatalf("DropBadFrame=%d, want 1", dp.GSO.DropBadFrame)
			}
			// the chain is still intact and freeable by the caller's drop path.
			dp.Pool.FreeChain(id)
			if dp.Pool.NumFree() != dp.Pool.Cap() {
				t.Fatalf("leak after FreeChain: %d != %d", dp.Pool.NumFree(), dp.Pool.Cap())
			}
		})
	}
}

// TestSegmentChainPoolExhaustion: mid-build exhaustion frees the partial output
// exactly (all-or-nothing) and reports ErrNoBuffer.
func TestSegmentChainPoolExhaustion(t *testing.T) {
	// 3500B payload needs a 2-buffer chain; a 4-buffer pool leaves only 2 free
	// where 4 segments are needed.
	dp := newGSOTestDP(4)
	frame, hdrLen, csumStart := gsoBuildTCP4(3500, 1, 0)
	id := gsoChainFixture(t, dp, frame, gsoTypeTCPv4, 1000, hdrLen, csumStart)
	m := dp.Pool.Meta(id)
	freeBefore := dp.Pool.NumFree()
	var segs [gsoMaxOutSegs]BufferID
	if count, ok := dp.segmentChain(id, m, 1500, &segs); ok {
		t.Fatalf("segmented into %d packets with an exhausted pool", count)
	}
	if m.Error != ErrNoBuffer {
		t.Fatalf("Error=%d, want ErrNoBuffer", m.Error)
	}
	if dp.Pool.NumFree() != freeBefore {
		t.Fatalf("partial output leaked: %d -> %d", freeBefore, dp.Pool.NumFree())
	}
	if dp.GSO.DropNoBuffer != 1 {
		t.Fatalf("DropNoBuffer=%d, want 1", dp.GSO.DropNoBuffer)
	}
	dp.Pool.FreeChain(id)
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("leak after FreeChain")
	}
}

// TestGsoSegmentTo: segments are batched into pending frames aimed at the
// requested node, ready for RunPending.
func TestGsoSegmentTo(t *testing.T) {
	dp := newGSOTestDP(64)
	frame, hdrLen, csumStart := gsoBuildTCP4(3500, 1, 0)
	id := gsoChainFixture(t, dp, frame, gsoTypeTCPv4, 1000, hdrLen, csumStart)
	m := dp.Pool.Meta(id)
	const target = NodeID(5)
	if !dp.gsoSegmentTo(id, m, 1500, target) {
		t.Fatalf("gsoSegmentTo failed, err=%d", m.Error)
	}
	if len(dp.pending) != 1 {
		t.Fatalf("pending frames=%d, want 1", len(dp.pending))
	}
	pf := dp.pending[0]
	if pf.node != target {
		t.Fatalf("frame aimed at node %d, want %d", pf.node, target)
	}
	if pf.frame.N != 4 {
		t.Fatalf("frame holds %d buffers, want 4", pf.frame.N)
	}
}
