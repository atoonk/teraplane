package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// End-to-end graph tests for the software GSO segmentation hooks: a GSO
// super-frame chain routed or bridged to a chain-INCAPABLE egress is split
// into wire-correct packets (no ICMP, non-loss counter), while a capable
// egress still passes the chain intact.

// injectGSOChain materializes frame as a GSO chain on `port` and runs it
// through the vector graph, returning everything tx saw.
func injectGSOChain(t *testing.T, dp *Dataplane, port uint16, frame []byte, gsoType uint8, mss, hdrLen, csumStart int) (outs [][]byte, metas []PacketBuffer) {
	t.Helper()
	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("AllocChainFrom failed")
	}
	m := dp.Pool.Meta(id)
	m.InputIf = port
	m.GSOType = gsoType
	dp.Pool.SetGSO(id, 0, mss, hdrLen, csumStart, 16)
	dp.TxHook = func(_ BufferID, mm *PacketBuffer, b []byte) {
		outs = append(outs, append([]byte(nil), b...))
		metas = append(metas, *mm)
	}
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	dp.TxHook = nil
	return outs, metas
}

func patchV4Addrs(frame []byte, src, dst uint32) {
	binary.BigEndian.PutUint32(frame[26:30], src)
	binary.BigEndian.PutUint32(frame[30:34], dst)
	ip := frame[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
}

func TestGSOHookRoutedV4Segments(t *testing.T) {
	dp := ttlRig4(t)
	const payloadLen, mss = 3500, 1000
	seq0 := uint32(0x11000000)
	frame, hdrLen, csumStart := gsoBuildTCP4(payloadLen, seq0, gsoTCPFlagPSH|gsoTCPFlagFIN)
	patchV4Addrs(frame, 0x0a000005, wan4)

	outs, metas := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv4, mss, hdrLen, csumStart)
	if len(outs) != 4 {
		t.Fatalf("tx saw %d packets, want 4 segments (drops %v)", len(outs), dp.Drops)
	}
	var reassembled []byte
	for i, seg := range outs {
		if metas[i].OutputIf != 1 {
			t.Fatalf("seg %d egress if %d, want 1", i, metas[i].OutputIf)
		}
		if [6]byte(seg[0:6]) != [6]byte{0x02, 0, 0, 0, 0, 0x99} {
			t.Fatalf("seg %d dst MAC %x, want next hop", i, seg[0:6])
		}
		if len(seg) > EthHeaderLen+1500 {
			t.Fatalf("seg %d is %d bytes, over the egress MTU", i, len(seg))
		}
		ip := seg[EthHeaderLen:]
		if ip[8] != 63 {
			t.Fatalf("seg %d TTL %d, want 63 (decremented exactly once)", i, ip[8])
		}
		if !ChecksumValid(ip[:IPv4HeaderLen]) {
			t.Fatalf("seg %d IP checksum invalid", i)
		}
		if !gsoL4Valid(seg, true, csumStart, protoTCP) {
			t.Fatalf("seg %d TCP checksum invalid", i)
		}
		if seq := binary.BigEndian.Uint32(seg[38:42]); seq != seq0+uint32(len(reassembled)) {
			t.Fatalf("seg %d seq %#x, want %#x", i, seq, seq0+uint32(len(reassembled)))
		}
		reassembled = append(reassembled, seg[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, frame[hdrLen:]) {
		t.Fatal("reassembled payload mismatch")
	}
	if dp.Drops[ErrGSOSegmented] != 1 {
		t.Fatalf("gso-segmented=%d, want 1 (drops %v)", dp.Drops[ErrGSOSegmented], dp.Drops)
	}
	if dp.PacketTooBig != 0 {
		t.Fatal("ICMP Frag Needed emitted; segmentation must not trigger PMTUD")
	}
	if dp.GSO.FramesSegmented != 1 || dp.GSO.SegmentsOut != 4 {
		t.Fatalf("stats %+v", dp.GSO)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d != %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// A capable egress port still passes the chain intact (the passthrough fast
// path is unchanged by the segmenter).
func TestGSOHookCapableEgressPassesChain(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetPortGSOCapable(1, true)
	frame, hdrLen, csumStart := gsoBuildTCP4(3500, 1, 0)
	patchV4Addrs(frame, 0x0a000005, wan4)

	outs, metas := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv4, 1000, hdrLen, csumStart)
	if len(outs) != 1 {
		t.Fatalf("tx saw %d packets, want the 1 intact chain head", len(outs))
	}
	if metas[0].GSOType == 0 {
		t.Fatal("GSOType cleared; the chain must pass through as a super-frame")
	}
	if dp.GSO.FramesSegmented != 0 || dp.Drops[ErrGSOSegmented] != 0 {
		t.Fatalf("capable egress was segmented: %+v", dp.GSO)
	}
}

func TestGSOHookRoutedV6Segments(t *testing.T) {
	dp := ttlRig6(t)
	const payloadLen, mss = 3000, 1200
	frame, hdrLen, csumStart := gsoBuildTCP6(payloadLen, 0x22000000, gsoTCPFlagPSH)
	dst := mkIP6(0x2001, 0x0db8, 2)
	dst[15] = 0x07
	copy(frame[22:38], lanGw6[:]) // src: on-link at if0
	copy(frame[38:54], dst[:])

	outs, _ := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv6, mss, hdrLen, csumStart)
	if len(outs) != 3 {
		t.Fatalf("tx saw %d packets, want 3 segments (drops %v)", len(outs), dp.Drops)
	}
	var reassembled []byte
	for i, seg := range outs {
		ip := seg[EthHeaderLen:]
		if ip[7] != 63 {
			t.Fatalf("seg %d hop limit %d, want 63", i, ip[7])
		}
		if pl := binary.BigEndian.Uint16(ip[4:6]); int(pl) != len(seg)-EthHeaderLen-IPv6HeaderLen {
			t.Fatalf("seg %d payload length %d, want %d", i, pl, len(seg)-EthHeaderLen-IPv6HeaderLen)
		}
		if !gsoL4Valid(seg, false, csumStart, protoTCP) {
			t.Fatalf("seg %d TCP checksum invalid", i)
		}
		reassembled = append(reassembled, seg[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, frame[hdrLen:]) {
		t.Fatal("v6 reassembled payload mismatch")
	}
	if dp.Drops[ErrGSOSegmented] != 1 || dp.PacketTooBig != 0 {
		t.Fatalf("segmented=%d ptb=%d, want 1/0", dp.Drops[ErrGSOSegmented], dp.PacketTooBig)
	}
}

// A chain routed into a GRE tunnel is segmented at the tunnel MTU; every
// segment is encapsulated individually with the inner TTL decremented exactly
// once (the head never went through encap).
func TestGSOHookGRESegments(t *testing.T) {
	dp, _ := greRig(t)
	const payloadLen, mss = 3500, 1000
	frame, hdrLen, csumStart := gsoBuildTCP4(payloadLen, 0x33000000, gsoTCPFlagPSH)
	patchV4Addrs(frame, 0xc0a80105, 0xc0a80205) // 192.168.1.5 -> 192.168.2.5 via the tunnel

	outs, _ := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv4, mss, hdrLen, csumStart)
	if len(outs) != 4 {
		t.Fatalf("tx saw %d packets, want 4 GRE-encapsulated segments (drops %v)", len(outs), dp.Drops)
	}
	var reassembled []byte
	for i, out := range outs {
		if [6]byte(out[0:6]) != greNbrMAC {
			t.Fatalf("seg %d outer dst MAC %x, want underlay next hop", i, out[0:6])
		}
		outer := out[EthHeaderLen:]
		if outer[9] != 47 {
			t.Fatalf("seg %d outer proto %d, want GRE", i, outer[9])
		}
		if binary.BigEndian.Uint32(outer[16:20]) != greRemote {
			t.Fatalf("seg %d outer dst not the tunnel remote", i)
		}
		if !ChecksumValid(outer[:IPv4HeaderLen]) {
			t.Fatalf("seg %d outer IP checksum invalid", i)
		}
		inner := out[EthHeaderLen+greOverIP:]
		if inner[8] != 63 {
			t.Fatalf("seg %d inner TTL %d, want 63 (single decrement)", i, inner[8])
		}
		if !ChecksumValid(inner[:IPv4HeaderLen]) {
			t.Fatalf("seg %d inner IP checksum invalid", i)
		}
		// inner TCP checksum: rebuild an eth-framed view for the validator.
		seg := append(append([]byte(nil), frame[:EthHeaderLen]...), inner...)
		if !gsoL4Valid(seg, true, csumStart, protoTCP) {
			t.Fatalf("seg %d inner TCP checksum invalid", i)
		}
		reassembled = append(reassembled, inner[hdrLen-EthHeaderLen:]...)
	}
	if !bytes.Equal(reassembled, frame[hdrLen:]) {
		t.Fatal("inner reassembled payload mismatch")
	}
	if dp.Drops[ErrGSOSegmented] != 1 || dp.PacketTooBig != 0 {
		t.Fatalf("segmented=%d ptb=%d, want 1/0 (drops %v)", dp.Drops[ErrGSOSegmented], dp.PacketTooBig, dp.Drops)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

// A chain bridged (known-unicast) to an incapable member is segmented; the
// bridge does not rewrite MACs, so segments carry the original L2 header.
func TestGSOHookBridgedSegments(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	dp.SetInterfaceL2Bridge(0, 1)
	dp.SetInterfaceL2Bridge(1, 1)
	hostMAC := [6]byte{2, 0xaa, 0, 0, 0, 7}

	// learn hostMAC behind if1.
	learn := make([]byte, 60)
	copy(learn[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(learn[6:12], hostMAC[:])
	binary.BigEndian.PutUint16(learn[12:14], 0x0800)
	inject(t, dp, 1, learn)

	const payloadLen, mss = 3500, 1000
	frame, hdrLen, csumStart := gsoBuildTCP4(payloadLen, 0x44000000, 0)
	copy(frame[0:6], hostMAC[:]) // known unicast toward if1

	outs, metas := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv4, mss, hdrLen, csumStart)
	if len(outs) != 4 {
		t.Fatalf("tx saw %d packets, want 4 segments (drops %v, L2 %+v)", len(outs), dp.Drops, dp.L2)
	}
	var reassembled []byte
	for i, seg := range outs {
		if metas[i].OutputIf != 1 {
			t.Fatalf("seg %d egress port %d, want 1", i, metas[i].OutputIf)
		}
		if !bytes.Equal(seg[0:12], frame[0:12]) {
			t.Fatalf("seg %d bridged MACs changed", i)
		}
		ip := seg[EthHeaderLen:]
		if ip[8] != 64 {
			t.Fatalf("seg %d TTL %d, want 64 (bridging must not decrement)", i, ip[8])
		}
		if !gsoL4Valid(seg, true, csumStart, protoTCP) {
			t.Fatalf("seg %d TCP checksum invalid", i)
		}
		reassembled = append(reassembled, seg[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, frame[hdrLen:]) {
		t.Fatal("bridged reassembled payload mismatch")
	}
	if dp.Drops[ErrGSOSegmented] != 1 {
		t.Fatalf("gso-segmented=%d, want 1", dp.Drops[ErrGSOSegmented])
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

// A chain bridged to a VXLAN tunnel member is segmented BEFORE encap (a chain
// through encapVXLAN4 would be head-only rewritten and corrupt); each segment
// is then encapsulated and recirculated individually.
func TestGSOHookVXLANMemberSegments(t *testing.T) {
	dp, _ := vxlanRig(t)
	remoteMAC := [6]byte{2, 0xbb, 0, 0, 0, 2}
	// learn remoteMAC behind the tunnel via a decapsulated arrival.
	arr := vxlanArrival(vtepRemote, vtepLocal, testVNI,
		innerFrame([6]byte{2, 0xaa, 0, 0, 0, 1}, remoteMAC, 0x01))
	inject(t, dp, 1, arr)

	const payloadLen, mss = 3000, 1000
	frame, hdrLen, csumStart := gsoBuildTCP4(payloadLen, 0x55000000, 0)
	copy(frame[0:6], remoteMAC[:])
	copy(frame[6:12], []byte{2, 0xaa, 0, 0, 0, 1})

	outs, metas := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv4, mss, hdrLen, csumStart)
	if len(outs) != 3 {
		t.Fatalf("tx saw %d packets, want 3 encapsulated segments (drops %v, L2 %+v)", len(outs), dp.Drops, dp.L2)
	}
	var reassembled []byte
	for i, out := range outs {
		if metas[i].OutputIf != 1 {
			t.Fatalf("seg %d egress port %d, want 1 (underlay)", i, metas[i].OutputIf)
		}
		outer := out[EthHeaderLen:]
		if outer[9] != 17 || binary.BigEndian.Uint32(outer[16:20]) != vtepRemote {
			t.Fatalf("seg %d outer not VXLAN to the remote VTEP", i)
		}
		inner := out[EthHeaderLen+vxlanOverIP:]
		if !bytes.Equal(inner[0:12], frame[0:12]) {
			t.Fatalf("seg %d inner MACs changed", i)
		}
		if !gsoL4Valid(inner, true, csumStart, protoTCP) {
			t.Fatalf("seg %d inner TCP checksum invalid", i)
		}
		reassembled = append(reassembled, inner[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, frame[hdrLen:]) {
		t.Fatal("VXLAN inner reassembled payload mismatch")
	}
	if dp.Drops[ErrGSOSegmented] != 1 {
		t.Fatalf("gso-segmented=%d, want 1", dp.Drops[ErrGSOSegmented])
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

// Scalar parity: forwardOne segments through egressMTUConsumed4 and the segments
// dispatch through the vector rewrite node the scalar loop drains.
func TestGSOHookScalarParity(t *testing.T) {
	dp := ttlRig4(t)
	frame, hdrLen, csumStart := gsoBuildTCP4(3500, 0x66000000, 0)
	patchV4Addrs(frame, 0x0a000005, wan4)

	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("AllocChainFrom failed")
	}
	m := dp.Pool.Meta(id)
	m.InputIf = 0
	m.GSOType = gsoTypeTCPv4
	dp.Pool.SetGSO(id, 0, 1000, hdrLen, csumStart, 16)

	var outs [][]byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		outs = append(outs, append([]byte(nil), b...))
	}
	dp.forwardOne(id, nil)
	dp.RunPending() // scalar loop drains injected frames after each burst
	dp.TxHook = nil

	if len(outs) != 4 {
		t.Fatalf("scalar path produced %d segments, want 4 (drops %v)", len(outs), dp.Drops)
	}
	for i, seg := range outs {
		if seg[EthHeaderLen+8] != 63 {
			t.Fatalf("seg %d TTL %d, want 63", i, seg[EthHeaderLen+8])
		}
		if !gsoL4Valid(seg, true, csumStart, protoTCP) {
			t.Fatalf("seg %d TCP checksum invalid", i)
		}
	}
	if dp.Drops[ErrGSOSegmented] != 1 || dp.PacketTooBig != 0 {
		t.Fatalf("segmented=%d ptb=%d, want 1/0", dp.Drops[ErrGSOSegmented], dp.PacketTooBig)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d != %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// A bond whose ACTIVE members are all GSO-capable carries the chain intact
// (its TX path is chain-aware end to end); one incapable member makes the
// whole bond incapable, and the chain is segmented instead.
func TestGSOHookBondCapability(t *testing.T) {
	mk := func(t *testing.T) (*Dataplane, uint16, []byte, int, int) {
		dp, bondIf, _ := bondRig(t, 2)
		frame, hdrLen, csumStart := gsoBuildTCP4(3500, 0x77000000, 0)
		patchV4Addrs(frame, 0x0a000105, 0x01000005) // via the bond
		return dp, bondIf, frame, hdrLen, csumStart
	}

	t.Run("all-members-capable-passes", func(t *testing.T) {
		dp, _, frame, hdrLen, csumStart := mk(t)
		dp.SetPortGSOCapable(0, true)
		dp.SetPortGSOCapable(1, true)
		outs, metas := injectGSOChain(t, dp, 2, frame, gsoTypeTCPv4, 1000, hdrLen, csumStart)
		if len(outs) != 1 || metas[0].GSOType == 0 {
			t.Fatalf("chain not passed intact: outs=%d (drops %v)", len(outs), dp.Drops)
		}
		if metas[0].OutputIf != 0 && metas[0].OutputIf != 1 {
			t.Fatalf("egress port %d, want a bond member", metas[0].OutputIf)
		}
		if dp.GSO.FramesSegmented != 0 {
			t.Fatal("capable bond was segmented")
		}
	})

	t.Run("one-incapable-member-segments", func(t *testing.T) {
		dp, _, frame, hdrLen, csumStart := mk(t)
		dp.SetPortGSOCapable(0, true) // member 1 not capable
		outs, _ := injectGSOChain(t, dp, 2, frame, gsoTypeTCPv4, 1000, hdrLen, csumStart)
		if len(outs) != 4 {
			t.Fatalf("tx saw %d packets, want 4 segments (drops %v)", len(outs), dp.Drops)
		}
		for i, seg := range outs {
			if !gsoL4Valid(seg, true, csumStart, protoTCP) {
				t.Fatalf("seg %d TCP checksum invalid", i)
			}
		}
		if dp.Drops[ErrGSOSegmented] != 1 {
			t.Fatalf("gso-segmented=%d, want 1", dp.Drops[ErrGSOSegmented])
		}
	})

	t.Run("live-active-flip", func(t *testing.T) {
		dp, bondIf, frame, hdrLen, csumStart := mk(t)
		dp.SetPortGSOCapable(0, true) // only member 0 capable
		// active = {0}: every active member capable -> intact.
		if !dp.SetBondActive(bondIf, []uint16{0}) {
			t.Fatal("SetBondActive failed")
		}
		outs, metas := injectGSOChain(t, dp, 2, frame, gsoTypeTCPv4, 1000, hdrLen, csumStart)
		if len(outs) != 1 || metas[0].GSOType == 0 {
			t.Fatalf("capable active subset: outs=%d, want 1 intact chain", len(outs))
		}
		// active = {0,1}: the incapable member joins -> segment.
		if !dp.SetBondActive(bondIf, []uint16{0, 1}) {
			t.Fatal("SetBondActive failed")
		}
		frame2, h2, c2 := gsoBuildTCP4(3500, 0x78000000, 0)
		patchV4Addrs(frame2, 0x0a000105, 0x01000006)
		outs2, _ := injectGSOChain(t, dp, 2, frame2, gsoTypeTCPv4, 1000, h2, c2)
		if len(outs2) != 4 {
			t.Fatalf("after flip: tx saw %d packets, want 4 segments", len(outs2))
		}
	})
}

// A userspace tunnel interface (port == ifID) must never pass the GSO
// capability gate, even when an ephemeral port later claims the same index in
// the gsoPorts space (the aliasing hazard the userTun marker exists for).
func TestGSOTunnelIfaceNeverCapable(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	ts := dp.AddTunnelInterface([6]byte{2, 0, 0, 0, 0, 0xaa})
	dp.SetPortGSOCapable(ts, true) // a later hot-plugged port claiming the colliding index
	if dp.gsoPassOK(ts, gsoTypeTCPv4) {
		t.Fatal("tunnel interface passed the GSO gate via port-index aliasing")
	}
}

// A chain routed across a loopback pair is segmented before the loopback (it
// is not chain-capable) and each segment then makes both real forwarding hops.
func TestGSOHookLoopbackSegments(t *testing.T) {
	dp, dst, _ := loopChainRig(t, 2)
	frame, hdrLen, csumStart := gsoBuildTCP4(3500, 0x88000000, 0)
	patchV4Addrs(frame, 0x0a000005, dst)

	outs, _ := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv4, 1000, hdrLen, csumStart)
	if len(outs) != 4 {
		t.Fatalf("tx saw %d packets, want 4 segments (drops %v)", len(outs), dp.Drops)
	}
	var reassembled []byte
	for i, seg := range outs {
		ip := seg[EthHeaderLen:]
		if ip[8] != 62 {
			t.Fatalf("seg %d TTL %d, want 62 (two hops after segmentation)", i, ip[8])
		}
		if !ChecksumValid(ip[:IPv4HeaderLen]) {
			t.Fatalf("seg %d IP checksum invalid", i)
		}
		if !gsoL4Valid(seg, true, csumStart, protoTCP) {
			t.Fatalf("seg %d TCP checksum invalid", i)
		}
		reassembled = append(reassembled, seg[hdrLen:]...)
	}
	if !bytes.Equal(reassembled, frame[hdrLen:]) {
		t.Fatal("loopback reassembled payload mismatch")
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
}

// A chain bridged intact to a capable VLAN-tagged member is retagged in the
// head buffer; the sidecar total and the GSO descriptor geometry must follow.
func TestGSOChainRetagKeepsDescriptor(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	sub := dp.AddInterface(1, 100)
	dp.SetInterfaceL2Bridge(0, 1)
	dp.SetInterfaceL2Bridge(sub, 1)
	dp.SetPortGSOCapable(1, true)
	hostMAC := [6]byte{2, 0xcc, 0, 0, 0, 3}

	// learn hostMAC behind the tagged subinterface.
	learn := make([]byte, 64)
	copy(learn[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(learn[6:12], hostMAC[:])
	binary.BigEndian.PutUint16(learn[12:14], 0x8100)
	binary.BigEndian.PutUint16(learn[14:16], 100)
	binary.BigEndian.PutUint16(learn[16:18], 0x0800)
	inject(t, dp, 1, learn)

	frame, hdrLen, csumStart := gsoBuildTCP4(3000, 0x99000000, 0)
	copy(frame[0:6], hostMAC[:])

	var gotID BufferID
	var gotMeta PacketBuffer
	id, ok := dp.Pool.AllocChainFrom(frame)
	if !ok {
		t.Fatal("AllocChainFrom failed")
	}
	m := dp.Pool.Meta(id)
	m.InputIf = 0
	m.GSOType = gsoTypeTCPv4
	dp.Pool.SetGSO(id, 0, 1000, hdrLen, csumStart, 16)
	dp.TxHook = func(bid BufferID, mm *PacketBuffer, _ []byte) { gotID, gotMeta = bid, *mm }
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()
	dp.TxHook = nil

	if gotMeta.GSOType == 0 {
		t.Fatalf("chain not passed intact to the capable tagged member (drops %v)", dp.Drops)
	}
	head := dp.Pool.Bytes(gotID, &gotMeta)
	if binary.BigEndian.Uint16(head[12:14]) != 0x8100 || binary.BigEndian.Uint16(head[14:16]) != 100 {
		t.Fatalf("egress frame not tagged: %x", head[12:18])
	}
	if got, want := dp.Pool.Total(gotID), len(frame)+VlanTagLen; got != want {
		t.Fatalf("chain total %d, want %d after tag push", got, want)
	}
	_, _, gotHdr, gotCS, _ := dp.Pool.GSO(gotID)
	if gotHdr != hdrLen+VlanTagLen || gotCS != csumStart+VlanTagLen {
		t.Fatalf("descriptor not shifted: hdrLen %d csumStart %d, want %d/%d",
			gotHdr, gotCS, hdrLen+VlanTagLen, csumStart+VlanTagLen)
	}
}

// A capable egress segments to gso_size, not to its own MTU, so a super-frame
// whose segments are larger than the egress MTU (a jumbo-ingress GRO train
// into a 1500-byte port) must be software-segmented to that MTU even though
// the port carries chains; the same frame passes intact once the egress MTU
// takes the segments. Runs in the jumbo tier so a 4 KB segment fits one
// buffer and the boundary is the MTU, not the buffer.
func TestGSOHookCapableEgressSegmentsWhenMTUSmaller(t *testing.T) {
	const payloadLen, mss = 8000, 4000 // segments of 4054 bytes on the wire
	for _, tc := range []struct {
		name    string
		mtu     uint16
		wantOut int // packets tx sees
	}{
		{"egress-1500-segments", 1500, 6},
		{"egress-4100-passes", 4100, 1},
		{"egress-boundary-4054-passes", 20 + 20 + mss, 1},
		{"egress-boundary-4053-segments", 20 + 20 + mss - 1, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2, BufSize: 9344})
			dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
			dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
			dp.SetInterfaceAddr(0, 0x0a000001)
			dp.AddNeighborStatic(1, 0xcb000002, [6]byte{0x02, 0, 0, 0, 0, 0x99})
			dp.AddRouteV4(0xcb000000, 8, 0xcb000002, 1)
			dp.SetPortGSOCapable(1, true)
			dp.SetInterfaceMTU(1, tc.mtu)
			frame, hdrLen, csumStart := gsoBuildTCP4(payloadLen, 1, 0)
			patchV4Addrs(frame, 0x0a000005, wan4)
			outs, metas := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv4, mss, hdrLen, csumStart)
			if len(outs) != tc.wantOut {
				t.Fatalf("tx saw %d packets, want %d (drops %v)", len(outs), tc.wantOut, dp.Drops)
			}
			if tc.wantOut == 1 {
				if metas[0].GSOType == 0 || dp.GSO.FramesSegmented != 0 {
					t.Fatalf("segments fit the egress MTU yet the chain was segmented: %+v", dp.GSO)
				}
				return
			}
			var reassembled []byte
			for i, seg := range outs {
				if metas[i].GSOType != 0 {
					t.Fatalf("seg %d still carries GSOType %d", i, metas[i].GSOType)
				}
				if len(seg) > EthHeaderLen+int(tc.mtu) {
					t.Fatalf("seg %d is %d bytes, over the egress MTU %d", i, len(seg), tc.mtu)
				}
				if !gsoL4Valid(seg, true, csumStart, protoTCP) {
					t.Fatalf("seg %d TCP checksum invalid", i)
				}
				reassembled = append(reassembled, seg[hdrLen:]...)
			}
			if !bytes.Equal(reassembled, frame[hdrLen:]) {
				t.Fatal("reassembled payload mismatch")
			}
			if dp.Drops[ErrGSOSegmented] != 1 || dp.PacketTooBig != 0 {
				t.Fatalf("drops %v ptb %d", dp.Drops, dp.PacketTooBig)
			}
			if dp.Pool.NumFree() != dp.Pool.Cap() {
				t.Fatalf("buffer leak: %d != %d", dp.Pool.NumFree(), dp.Pool.Cap())
			}
		})
	}
}

// The bridged twin: a capable member whose MTU is below the head's segments
// gets software segments; raising its MTU passes the chain intact.
func TestGSOHookBridgedCapableMemberMTU(t *testing.T) {
	const payloadLen, mss = 8000, 4000
	for _, tc := range []struct {
		name    string
		mtu     uint16
		wantOut int
	}{
		{"member-1500-segments", 1500, 6},
		{"member-9000-passes", 9000, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2, BufSize: 9344})
			dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
			dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
			dp.SetInterfaceL2Bridge(0, 1)
			dp.SetInterfaceL2Bridge(1, 1)
			dp.SetPortGSOCapable(1, true)
			dp.SetInterfaceMTU(1, tc.mtu)
			hostMAC := [6]byte{2, 0xaa, 0, 0, 0, 7}
			learn := make([]byte, 60)
			copy(learn[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
			copy(learn[6:12], hostMAC[:])
			binary.BigEndian.PutUint16(learn[12:14], 0x0800)
			inject(t, dp, 1, learn)

			frame, hdrLen, csumStart := gsoBuildTCP4(payloadLen, 0x44000000, 0)
			copy(frame[0:6], hostMAC[:])
			outs, metas := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv4, mss, hdrLen, csumStart)
			if len(outs) != tc.wantOut {
				t.Fatalf("tx saw %d packets, want %d (drops %v, L2 %+v)", len(outs), tc.wantOut, dp.Drops, dp.L2)
			}
			for i, seg := range outs {
				if metas[i].OutputIf != 1 {
					t.Fatalf("seg %d egress port %d, want 1", i, metas[i].OutputIf)
				}
				if len(seg) > EthHeaderLen+int(tc.mtu) {
					t.Fatalf("seg %d is %d bytes, over the member MTU %d", i, len(seg), tc.mtu)
				}
			}
			if tc.wantOut == 1 && metas[0].GSOType == 0 {
				t.Fatal("chain was segmented although the member takes its segments")
			}
			if dp.Pool.NumFree() != dp.Pool.Cap() {
				t.Fatal("buffer leak")
			}
		})
	}
}

// The capability is per gso_type: a port whose netdev segments TCPv4 but not
// TCPv6 (`ethtool -K tx-tcp6-segmentation off`, or a driver without TSO6)
// passes a v4 chain intact and software-segments a v6 one. On the
// qdisc-bypass transmit path the kernel would have DROPPED the v6 super-frame
// (it refuses to segment there), so an all-or-nothing flag would either
// blackhole v6 bulk TCP or forgo v4 passthrough.
func TestGSOHookCapabilityPerType(t *testing.T) {
	dp := ttlRig6(t)
	dp.SetPortGSOTypes(1, GSOCapTCPv4) // TSO on, TSO6 off
	frame, hdrLen, csumStart := gsoBuildTCP6(3000, 0x22000000, gsoTCPFlagPSH)
	dst := mkIP6(0x2001, 0x0db8, 2)
	dst[15] = 0x07
	copy(frame[22:38], lanGw6[:])
	copy(frame[38:54], dst[:])
	outs, _ := injectGSOChain(t, dp, 0, frame, gsoTypeTCPv6, 1200, hdrLen, csumStart)
	if len(outs) != 3 || dp.Drops[ErrGSOSegmented] != 1 {
		t.Fatalf("v6 chain to a TSO4-only port: %d packets, segmented=%d; want 3 segments",
			len(outs), dp.Drops[ErrGSOSegmented])
	}

	dp4 := ttlRig4(t)
	dp4.SetPortGSOTypes(1, GSOCapTCPv6) // the mirror image: TSO6 on, TSO off
	frame4, hdrLen4, csum4 := gsoBuildTCP4(3500, 1, 0)
	patchV4Addrs(frame4, 0x0a000005, wan4)
	outs4, _ := injectGSOChain(t, dp4, 0, frame4, gsoTypeTCPv4, 1000, hdrLen4, csum4)
	if len(outs4) != 4 || dp4.Drops[ErrGSOSegmented] != 1 {
		t.Fatalf("v4 chain to a TSO6-only port: %d packets, segmented=%d; want 4 segments",
			len(outs4), dp4.Drops[ErrGSOSegmented])
	}
	dp4.SetPortGSOTypes(1, GSOCapTCPv6|GSOCapTCPv4)
	outs4, metas := injectGSOChain(t, dp4, 0, frame4, gsoTypeTCPv4, 1000, hdrLen4, csum4)
	if len(outs4) != 1 || metas[0].GSOType == 0 {
		t.Fatalf("v4 chain to a TSO+TSO6 port: %d packets, want the intact chain", len(outs4))
	}
}
