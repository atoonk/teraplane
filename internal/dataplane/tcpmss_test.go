package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// mkSYNIP builds an IPv4 packet (no Ethernet) carrying a TCP segment with the
// given flags and options (padded to a multiple of 4), with valid checksums.
func mkSYNIP(flags byte, opts []byte) []byte { return mkSYN4(0x0a000005, wan4, flags, opts) }

func mkSYN4(src, dst uint32, flags byte, opts []byte) []byte {
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	tcpLen := 20 + len(opts)
	p := make([]byte, IPv4HeaderLen+tcpLen)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 64, protoTCP
	binary.BigEndian.PutUint32(p[12:16], src)
	binary.BigEndian.PutUint32(p[16:20], dst)
	binary.BigEndian.PutUint16(p[10:12], ChecksumIPv4(p[:IPv4HeaderLen]))
	t := p[IPv4HeaderLen:]
	binary.BigEndian.PutUint16(t[0:2], 40000)
	binary.BigEndian.PutUint16(t[2:4], 80)
	t[12] = byte(tcpLen/4) << 4
	t[13] = flags
	copy(t[20:], opts)
	binary.BigEndian.PutUint16(t[16:18], gsoL4Checksum(p, true, IPv4HeaderLen, tcpLen, protoTCP))
	return p
}

// tcpCsumOK reports whether the TCP checksum of an IPv4 packet verifies.
func tcpCsumOK(ip []byte) bool {
	n := len(ip) - IPv4HeaderLen
	c := append([]byte(nil), ip...)
	got := binary.BigEndian.Uint16(c[IPv4HeaderLen+16:])
	c[IPv4HeaderLen+16], c[IPv4HeaderLen+17] = 0, 0
	return got == gsoL4Checksum(c, true, IPv4HeaderLen, n, protoTCP)
}

func mssOpt(v uint16) []byte { return []byte{2, 4, byte(v >> 8), byte(v)} }

func TestClampTCPMSSLowers(t *testing.T) {
	for _, flags := range []byte{0x02, 0x12} { // SYN, SYN-ACK
		p := mkSYNIP(flags, mssOpt(1460))
		if !clampTCPMSS(p[IPv4HeaderLen:], 1452) {
			t.Fatalf("flags %#x: not rewritten", flags)
		}
		if got := binary.BigEndian.Uint16(p[IPv4HeaderLen+22:]); got != 1452 {
			t.Fatalf("flags %#x: mss %d, want 1452", flags, got)
		}
		if !tcpCsumOK(p) {
			t.Fatalf("flags %#x: TCP checksum no longer verifies", flags)
		}
	}
}

func TestClampTCPMSSNeverRaises(t *testing.T) {
	p := mkSYNIP(0x02, mssOpt(1400))
	want := append([]byte(nil), p...)
	if clampTCPMSS(p[IPv4HeaderLen:], 1452) || !bytes.Equal(p, want) {
		t.Fatal("a smaller MSS must be left alone")
	}
}

func TestClampTCPMSSNotSyn(t *testing.T) {
	p := mkSYNIP(0x10, mssOpt(1460))
	want := append([]byte(nil), p...)
	if clampTCPMSS(p[IPv4HeaderLen:], 1452) || !bytes.Equal(p, want) {
		t.Fatal("an ACK must be left alone")
	}
}

func TestClampTCPMSSOddOffset(t *testing.T) {
	for _, nops := range []int{1, 2, 3} {
		opts := append(bytes.Repeat([]byte{1}, nops), mssOpt(1460)...)
		p := mkSYNIP(0x02, opts)
		if !clampTCPMSS(p[IPv4HeaderLen:], 1452) {
			t.Fatalf("%d NOPs: not rewritten", nops)
		}
		if got := binary.BigEndian.Uint16(p[IPv4HeaderLen+20+nops+2:]); got != 1452 {
			t.Fatalf("%d NOPs: mss %d", nops, got)
		}
		if !tcpCsumOK(p) {
			t.Fatalf("%d NOPs: TCP checksum no longer verifies", nops)
		}
	}
}

func TestClampTCPMSSAfterOtherOptions(t *testing.T) {
	opts := append([]byte{1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8}, mssOpt(1460)...)
	p := mkSYNIP(0x02, opts)
	if !clampTCPMSS(p[IPv4HeaderLen:], 1452) || !tcpCsumOK(p) {
		t.Fatal("MSS after timestamp not lowered with a valid checksum")
	}
}

func TestClampTCPMSSNoOption(t *testing.T) {
	p := mkSYNIP(0x02, []byte{1, 3, 3, 7})
	want := append([]byte(nil), p...)
	if clampTCPMSS(p[IPv4HeaderLen:], 1452) || !bytes.Equal(p, want) {
		t.Fatal("a SYN without an MSS option must be left alone")
	}
}

func TestClampTCPMSSMalformedLeavesPacket(t *testing.T) {
	cases := map[string][]byte{
		"len0":          {3, 0, 0, 0},
		"len1":          {3, 1, 0, 0},
		"overrun":       {3, 9, 0, 0},
		"mss len 3":     {2, 3, 5, 0xb4},
		"eol first":     append([]byte{0, 0, 0, 0}, mssOpt(1460)...),
		"trailing kind": {1, 1, 1, 2},
	}
	for name, opts := range cases {
		p := mkSYNIP(0x02, opts)
		want := append([]byte(nil), p...)
		if clampTCPMSS(p[IPv4HeaderLen:], 1452) || !bytes.Equal(p, want) {
			t.Errorf("%s: packet changed or reported rewritten", name)
		}
	}
	// header-length lies
	p := mkSYNIP(0x02, mssOpt(1460))
	tcp := p[IPv4HeaderLen:]
	tcp[12] = 4 << 4 // data offset 16 bytes
	if clampTCPMSS(tcp, 1452) {
		t.Error("data offset 4: rewritten")
	}
	tcp[12] = 15 << 4 // 60 bytes, segment is 24
	if clampTCPMSS(tcp, 1452) {
		t.Error("data offset past the segment: rewritten")
	}
	if clampTCPMSS(tcp[:19], 1452) {
		t.Error("short segment: rewritten")
	}
}

// --- through the graph ------------------------------------------------------

var (
	mac0 = [6]byte{0x02, 0, 0, 0, 0, 1} // port 0 in ttlRig4/ttlRig6
	mac1 = [6]byte{0x02, 0, 0, 0, 0, 2} // port 1
)

func eth(dst [6]byte, etype uint16, ip []byte) []byte {
	f := make([]byte, EthHeaderLen, EthHeaderLen+len(ip))
	copy(f[0:6], dst[:])
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x77})
	binary.BigEndian.PutUint16(f[12:14], etype)
	return append(f, ip...)
}

func mkSYNFrame4(dstMAC [6]byte, src, dst uint32, mss uint16) []byte {
	return eth(dstMAC, EtherTypeIPv4, mkSYN4(src, dst, 0x02, mssOpt(mss)))
}

func mkSYNFrame6(dstMAC [6]byte, src, dst IP6, mss uint16) []byte {
	opts := mssOpt(mss)
	tcpLen := 20 + len(opts)
	p := make([]byte, IPv6HeaderLen+tcpLen)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(tcpLen))
	p[6], p[7] = protoTCP, 64
	copy(p[8:24], src[:])
	copy(p[24:40], dst[:])
	t := p[IPv6HeaderLen:]
	binary.BigEndian.PutUint16(t[0:2], 40000)
	binary.BigEndian.PutUint16(t[2:4], 80)
	t[12] = byte(tcpLen/4) << 4
	t[13] = 0x02
	copy(t[20:], opts)
	binary.BigEndian.PutUint16(t[16:18], gsoL4Checksum(p, false, IPv6HeaderLen, tcpLen, protoTCP))
	return eth(dstMAC, EtherTypeIPv6, p)
}

// synMSS reads the MSS option of a forwarded SYN frame and checks the TCP
// checksum verifies. The option is the first one in every frame built here.
func synMSS(t *testing.T, out []byte, v6 bool) uint16 {
	t.Helper()
	if out == nil {
		t.Fatal("SYN not forwarded")
	}
	ip := out[EthHeaderLen:]
	hdr := IPv4HeaderLen
	if v6 {
		hdr = IPv6HeaderLen
	}
	tcp := append([]byte(nil), ip[hdr:]...)
	got := binary.BigEndian.Uint16(tcp[16:18])
	tcp[16], tcp[17] = 0, 0
	if want := gsoL4Checksum(append(append([]byte(nil), ip[:hdr]...), tcp...), !v6, hdr, len(tcp), protoTCP); got != want {
		t.Fatalf("TCP checksum %#04x, want %#04x", got, want)
	}
	if !v6 && !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatal("IPv4 header checksum invalid")
	}
	return binary.BigEndian.Uint16(tcp[22:24])
}

// ttlRig4Back adds the way back to 10.0.0.0/24 through if0.
func ttlRig4Back(dp *Dataplane) {
	dp.AddNeighborStatic(0, 0x0a000005, [6]byte{2, 0, 0, 0, 0, 5})
	dp.AddRouteV4(0x0a000000, 24, 0x0a000005, 0)
}

func ttlRig6Back(dp *Dataplane) {
	dp.AddNeighbor6Static(0, lanSrc6, [6]byte{2, 0, 0, 0, 0, 5})
	dp.AddRoute6(IP6{0x20, 0x01, 0x0d, 0xb8, 0, 1}, 64, lanSrc6, 0)
}

func TestTCPMSSClampEgress4(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceTCPMSS(1, 1452)
	out, _ := inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if got := synMSS(t, out, false); got != 1452 {
		t.Fatalf("mss %d, want 1452", got)
	}
}

func TestTCPMSSClampIngress4(t *testing.T) {
	dp := ttlRig4(t)
	ttlRig4Back(dp)
	dp.SetInterfaceTCPMSS(1, 1452)
	out, _ := inject(t, dp, 1, mkSYNFrame4(mac1, wan4, 0x0a000005, 1460))
	if got := synMSS(t, out, false); got != 1452 {
		t.Fatalf("mss %d, want 1452", got)
	}
}

func TestTCPMSSBothSidesTakesSmaller4(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceTCPMSS(0, 1400)
	dp.SetInterfaceTCPMSS(1, 1452)
	out, _ := inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if got := synMSS(t, out, false); got != 1400 {
		t.Fatalf("mss %d, want 1400", got)
	}
}

func TestTCPMSSOffLeavesSYN4(t *testing.T) {
	dp := ttlRig4(t)
	out, _ := inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if got := synMSS(t, out, false); got != 1460 {
		t.Fatalf("never configured: mss %d, want 1460", got)
	}
	dp.SetInterfaceTCPMSS(1, 1452)
	dp.SetInterfaceTCPMSS(1, 0)
	out, _ = inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if got := synMSS(t, out, false); got != 1460 {
		t.Fatalf("cleared: mss %d, want 1460", got)
	}
}

func TestTCPMSSFromMTUFollowsMTUChange(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceMTU(1, 1492)
	dp.SetInterfaceTCPMSS(1, TCPMSSFromMTU)
	out, _ := inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if got := synMSS(t, out, false); got != 1452 {
		t.Fatalf("mtu 1492: mss %d, want 1452", got)
	}
	dp.SetInterfaceMTU(1, 1400)
	out, _ = inject(t, dp, 0, mkSYNFrame4(mac0, 0x0a000005, wan4, 1460))
	if got := synMSS(t, out, false); got != 1360 {
		t.Fatalf("mtu 1400: mss %d, want 1360", got)
	}
}

func TestTCPMSSClampEgress6(t *testing.T) {
	dp := ttlRig6(t)
	dp.SetInterfaceMTU(1, 1492)
	dp.SetInterfaceTCPMSS(1, TCPMSSFromMTU)
	out, _ := inject(t, dp, 0, mkSYNFrame6(mac0, lanSrc6, wanDst6, 1440))
	if got := synMSS(t, out, true); got != 1432 {
		t.Fatalf("mss %d, want 1432", got)
	}
}

func TestTCPMSSClampIngress6(t *testing.T) {
	dp := ttlRig6(t)
	ttlRig6Back(dp)
	dp.SetInterfaceTCPMSS(1, 1400)
	out, _ := inject(t, dp, 1, mkSYNFrame6(mac1, wanDst6, lanSrc6, 1440))
	if got := synMSS(t, out, true); got != 1400 {
		t.Fatalf("mss %d, want 1400", got)
	}
}

func TestTCPMSSNonFirstFragment4(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceTCPMSS(1, 1452)
	ip := mkSYN4(0x0a000005, wan4, 0x02, mssOpt(1460))
	binary.BigEndian.PutUint16(ip[6:8], 100) // fragment offset: this is payload, not a header
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip[:IPv4HeaderLen]))
	out, _ := inject(t, dp, 0, eth(mac0, EtherTypeIPv4, ip))
	if out == nil {
		t.Fatalf("fragment dropped (drops %+v)", dp.Drops)
	}
	if got := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+22:]); got != 1460 {
		t.Fatalf("a non-first fragment was rewritten: %d", got)
	}
}

func TestTCPMSSClampAfterARPResolution(t *testing.T) {
	dp, _ := arpTestRig(t)
	dp.SetInterfaceTCPMSS(0, 1452)
	var outs [][]byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { outs = append(outs, append([]byte(nil), b...)) }
	send := func(frame []byte) {
		id, _ := dp.Pool.Alloc()
		copy(dp.Pool.Data(id)[Headroom:], frame)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(frame)), 0)
		f := dp.GetFrame()
		f.Buffers[0] = id
		f.N = 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	}
	portMAC := [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}
	send(mkSYNFrame4(portMAC, 0x0a000001, 0x01000007, 1460)) // parks: no neighbor yet
	for _, o := range outs {
		if binary.BigEndian.Uint16(o[12:14]) == EtherTypeIPv4 {
			t.Fatal("SYN left before the neighbor resolved")
		}
	}
	send(mkArp(0, arpOpReply, peerMACTest, peerIPTest, 0x0a020001, portMAC))
	dp.TxHook = nil
	for _, o := range outs {
		if binary.BigEndian.Uint16(o[12:14]) == EtherTypeIPv4 {
			if got := synMSS(t, o, false); got != 1452 {
				t.Fatalf("released SYN has mss %d, want 1452", got)
			}
			return
		}
	}
	t.Fatal("parked SYN never released")
}

func TestTCPMSSScalarMatchesGraph4(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceTCPMSS(1, 1452)
	frame := mkSYNFrame4(mac0, 0x0a000005, wan4, 1460)
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], frame)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(frame)), 0)
	var out []byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
	dp.forwardOne(id, nil)
	dp.RunPending()
	dp.TxHook = nil
	if got := synMSS(t, out, false); got != 1452 {
		t.Fatalf("scalar mode: mss %d, want 1452", got)
	}
}
