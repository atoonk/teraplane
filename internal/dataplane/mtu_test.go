package dataplane

// Egress-MTU enforcement: routed packets larger than the EGRESS interface MTU
// are dropped with ICMP Frag Needed (v4, DF set) / Packet Too Big (v6); DF-clear
// v4 drops silently (no v1 fragmentation); bridged frames obey the egress member
// MTU (drop, no ICMP). The check is egress-based, not ingress.

import (
	"encoding/binary"
	"testing"
	"time"
)

// mkBigV4 builds an Ethernet+IPv4 frame of exactly `total` bytes (IP total
// length = total-14), TTL 64, optional DF.
func mkBigV4(src, dst uint32, df bool, total int) []byte {
	p := make([]byte, total)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(total-EthHeaderLen))
	if df {
		h[6] = ipv4FlagDF
	}
	h[8], h[9] = 64, 17
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	return p
}

// mkBigV6 builds an Ethernet+IPv6 frame of exactly `total` bytes.
func mkBigV6(src, dst IP6, total int) []byte {
	p := make([]byte, total)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv6)
	h := p[EthHeaderLen : EthHeaderLen+IPv6HeaderLen]
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(total-EthHeaderLen-IPv6HeaderLen))
	h[6], h[7] = 17, 64
	copy(h[8:24], src[:])
	copy(h[24:40], dst[:])
	return p
}

// small enough to forward, and just over 1500 to trip the MTU.
func TestMTUUnderIsForwarded(t *testing.T) {
	dp := ttlRig4(t)
	// IP total length exactly 1500 == MTU: fits.
	out, meta := inject(t, dp, 0, mkBigV4(0x0a000005, wan4, true, EthHeaderLen+1500))
	if out == nil {
		t.Fatalf("1500-byte IP packet (== MTU) dropped (drops %+v)", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress if %d, want 1", meta.OutputIf)
	}
	if dp.PacketTooBig != 0 {
		t.Fatal("Frag Needed emitted for an in-MTU packet")
	}
}

func TestMTUOverWithDF_FragNeeded(t *testing.T) {
	dp := ttlRig4(t)
	out, _ := inject(t, dp, 0, mkBigV4(0x0a000005, wan4, true /*DF*/, EthHeaderLen+1501))
	if out == nil {
		t.Fatal("oversize DF packet should emit ICMP Frag Needed")
	}
	if dp.Drops[ErrMTUExceeded] != 1 || dp.PacketTooBig != 1 {
		t.Fatalf("drops=%d ptb=%d, want 1/1", dp.Drops[ErrMTUExceeded], dp.PacketTooBig)
	}
	ip := out[EthHeaderLen:]
	if ip[9] != protoICMP || beU32(ip[12:16]) != 0x0a000001 || beU32(ip[16:20]) != 0x0a000005 {
		t.Fatalf("Frag Needed IP wrong: proto %d %08x->%08x", ip[9], beU32(ip[12:16]), beU32(ip[16:20]))
	}
	if !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatal("Frag Needed IP checksum invalid")
	}
	icmp := ip[IPv4HeaderLen:]
	if icmp[0] != 3 || icmp[1] != 4 {
		t.Fatalf("ICMP type/code %d/%d, want 3/4 (Frag Needed)", icmp[0], icmp[1])
	}
	if binary.BigEndian.Uint16(icmp[4:6]) != 0 {
		t.Fatalf("Frag Needed unused field = %d, want 0", binary.BigEndian.Uint16(icmp[4:6]))
	}
	if nh := binary.BigEndian.Uint16(icmp[6:8]); nh != 1500 {
		t.Fatalf("Frag Needed next-hop MTU = %d, want 1500", nh)
	}
	if inetChecksum(icmp) != 0 {
		t.Fatal("Frag Needed ICMP checksum invalid")
	}
}

func TestMTUOverWithoutDF_SilentDrop(t *testing.T) {
	dp := ttlRig4(t)
	out, _ := inject(t, dp, 0, mkBigV4(0x0a000005, wan4, false /*no DF*/, EthHeaderLen+1600))
	if out != nil {
		t.Fatal("oversize non-DF packet must be dropped (v1: no fragmentation), no ICMP")
	}
	// distinct drop reason: this is "we'd have to fragment and don't", not a
	// generic MTU drop — operators can tell the silent case apart.
	if dp.Drops[ErrFragNotImpl] != 1 {
		t.Fatalf("frag-not-implemented drops = %d, want 1", dp.Drops[ErrFragNotImpl])
	}
	if dp.Drops[ErrMTUExceeded] != 0 {
		t.Fatalf("mtu-exceeded drops = %d, want 0 (DF-clear uses its own reason)", dp.Drops[ErrMTUExceeded])
	}
	if dp.PacketTooBig != 0 {
		t.Fatal("no ICMP should be sent when DF is clear")
	}
}

// TTL precedence (RFC 1812): a packet that is BOTH oversize and expiring gets
// Time Exceeded, not Frag Needed — `traceroute --mtu` sends exactly such
// probes and must see the hop, not a spurious PMTUD signal.
func TestMTUTTLPrecedence(t *testing.T) {
	dp := ttlRig4(t)
	in := mkBigV4(0x0a000005, wan4, true /*DF*/, EthHeaderLen+1600)
	setTTL4(in, 1)
	out, _ := inject(t, dp, 0, in)
	if out == nil {
		t.Fatal("expected an ICMP Time Exceeded")
	}
	icmp := out[EthHeaderLen+IPv4HeaderLen:]
	if icmp[0] != 11 || icmp[1] != 0 {
		t.Fatalf("ICMP type/code %d/%d, want 11/0 (TTL takes precedence over MTU)", icmp[0], icmp[1])
	}
	if dp.TimeExceeded != 1 || dp.PacketTooBig != 0 {
		t.Fatalf("TimeExceeded=%d PacketTooBig=%d, want 1/0", dp.TimeExceeded, dp.PacketTooBig)
	}
	if dp.Drops[ErrTTLExpired] != 1 || dp.Drops[ErrMTUExceeded] != 0 {
		t.Fatalf("drops ttl=%d mtu=%d, want 1/0", dp.Drops[ErrTTLExpired], dp.Drops[ErrMTUExceeded])
	}
}

func TestMTUOverV6_PacketTooBig(t *testing.T) {
	dp := ttlRig6(t)
	out, _ := inject(t, dp, 0, mkBigV6(lanSrc6, wanDst6, EthHeaderLen+1600))
	if out == nil {
		t.Fatal("oversize v6 packet should emit ICMPv6 Packet Too Big")
	}
	if dp.Drops[ErrMTUExceeded] != 1 || dp.PacketTooBig != 1 {
		t.Fatalf("drops=%d ptb=%d, want 1/1", dp.Drops[ErrMTUExceeded], dp.PacketTooBig)
	}
	ip := out[EthHeaderLen:]
	if ip[6] != protoICMPv6 {
		t.Fatalf("next-header %d, want ICMPv6", ip[6])
	}
	icmp := ip[IPv6HeaderLen:]
	if icmp[0] != 2 || icmp[1] != 0 {
		t.Fatalf("ICMPv6 type/code %d/%d, want 2/0 (Packet Too Big)", icmp[0], icmp[1])
	}
	if mtu := binary.BigEndian.Uint32(icmp[4:8]); mtu != 1500 {
		t.Fatalf("Packet Too Big MTU = %d, want 1500", mtu)
	}
	if !icmp6ChecksumValid(ip[:IPv6HeaderLen], icmp) {
		t.Fatal("Packet Too Big checksum invalid")
	}
}

// The same oversize packet forwards once the EGRESS MTU is raised.
func TestMTULargerEgressForwards(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceMTU(1, 9000) // egress if1
	out, meta := inject(t, dp, 0, mkBigV4(0x0a000005, wan4, true, EthHeaderLen+1600))
	if out == nil || meta.OutputIf != 1 {
		t.Fatalf("1600-byte packet should forward with egress MTU 9000 (out=%v)", out != nil)
	}
	if out[EthHeaderLen+9] == protoICMP {
		t.Fatal("should forward, not emit an ICMP")
	}
	if dp.PacketTooBig != 0 {
		t.Fatal("no ICMP expected when it fits the egress MTU")
	}
}

// The check uses the EGRESS interface MTU, not the ingress: a packet that fits
// the (large) ingress MTU but not the (small) egress MTU is dropped.
func TestMTUIsEgressBased(t *testing.T) {
	dp := ttlRig4(t)
	dp.SetInterfaceMTU(0, 9000) // ingress if0: large
	dp.SetInterfaceMTU(1, 1500) // egress  if1: small
	out, _ := inject(t, dp, 0, mkBigV4(0x0a000005, wan4, true, EthHeaderLen+1600))
	if out == nil {
		t.Fatal("expected an ICMP (egress MTU exceeded)")
	}
	if dp.Drops[ErrMTUExceeded] != 1 {
		t.Fatalf("mtu-exceeded drops = %d, want 1 (egress-based)", dp.Drops[ErrMTUExceeded])
	}
	// prove it: with the egress MTU raised, the same packet forwards.
	dp2 := ttlRig4(t)
	dp2.SetInterfaceMTU(0, 1500) // small ingress this time
	dp2.SetInterfaceMTU(1, 9000) // large egress
	if out2, _ := inject(t, dp2, 0, mkBigV4(0x0a000005, wan4, true, EthHeaderLen+1600)); out2 == nil {
		t.Fatal("small ingress MTU must NOT block forwarding — the check is egress-based")
	}
}

// Frag Needed is rate-limited to 20/s, independent of Time Exceeded.
func TestMTUFragNeededRateLimited(t *testing.T) {
	dp := ttlRig4(t)
	for i := 0; i < 8; i++ {
		inject(t, dp, 0, mkBigV4(0x0a000005, wan4, true, EthHeaderLen+1600))
	}
	if dp.Drops[ErrMTUExceeded] != 8 {
		t.Fatalf("mtu-exceeded drops = %d, want 8", dp.Drops[ErrMTUExceeded])
	}
	if dp.PacketTooBig != 1 {
		t.Fatalf("Frag Needed sent = %d, want 1 (rest rate-limited)", dp.PacketTooBig)
	}
	// its limiter is independent of Time Exceeded's.
	if dp.TimeExceeded != 0 {
		t.Fatalf("TimeExceeded = %d, want 0 (MTU uses a separate limiter)", dp.TimeExceeded)
	}
}

// Routed traffic egressing through a BVI must ultimately obey the MTU of the
// actual bridge MEMBER port it leaves on (checked at l2-output), not only the
// logical BVI's MTU (checked at ip4-rewrite).
func TestMTUBviMemberEnforced(t *testing.T) {
	// irbHome-style rig, but capturing the member logical ids (AddInterface
	// always appends a fresh entry, so the members are NOT ids 0/1).
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	m0 := dp.AddInterface(0, 0)
	dp.SetInterfaceL2Bridge(m0, 1)
	dp.SetInterfaceL2Bridge(dp.AddInterface(1, 0), 1)
	bvi := dp.AddBVI(1, bviMAC)
	dp.BindInterfaceV4Fib(bvi, 0)
	dp.SetInterfaceAddr(bvi, gwIP)
	dp.AddConnectedV4(0x0a000000, 24, bvi)
	wan := dp.AddInterface(2, 0)
	dp.SetPortMAC(2, wanMAC)
	dp.SetInterfaceAddr(wan, 0xc0a80001)
	dp.AddNeighborStatic(wan, wanNH, wanNHMAC)
	dp.AddRouteV4(0x01000000, 16, wanNH, wan)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	// learn the host's MAC on member 0, resolve it on the BVI, route to it
	inject(t, dp, 0, mkIP4(bviMAC, hostA, 0, hostIP, wanDst, 17, []byte{1}))
	dp.AddNeighborStatic(bvi, hostIP, hostA)
	dp.AddRouteV4(hostIP, 32, hostIP, bvi)

	dp.SetInterfaceMTU(m0, 1000) // the member port the host lives on: small MTU
	// WAN -> host: 1220-byte IP packet fits the BVI (default 1500) but not the
	// member (1000) — must drop at the member, no ICMP (L2 leg).
	big := mkIP4(wanMAC, wanNHMAC, 0, wanDst, hostIP, 17, make([]byte, 1200))
	if out, _ := inject(t, dp, 2, big); out != nil {
		t.Fatal("BVI egress ignored the member port's MTU")
	}
	if dp.Drops[ErrMTUExceeded] != 1 {
		t.Fatalf("mtu-exceeded drops = %d, want 1 (at the member port)", dp.Drops[ErrMTUExceeded])
	}
	// raise the member MTU: the same packet is bridged out to the host.
	dp.SetInterfaceMTU(m0, 1500)
	out, meta := inject(t, dp, 2, big)
	if out == nil {
		t.Fatalf("packet should forward once the member MTU fits (drops %+v)", dp.Drops)
	}
	if meta.OutputIf != 0 {
		t.Fatalf("egress port %d, want member port 0", meta.OutputIf)
	}
}

// --- bridged: obey the egress MEMBER MTU (drop, no ICMP) --------------------

func mtuBridge(t *testing.T) (*Dataplane, []uint16) {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	ids := make([]uint16, 3)
	for p := uint16(0); p < 3; p++ {
		dp.SetPortMAC(p, [6]byte{0x02, 0, 0, 0, 0, byte(p + 1)})
		ids[p] = dp.AddInterface(p, 0)
		dp.SetInterfaceL2Bridge(ids[p], 1)
	}
	return dp, ids
}

func TestMTUBridgedEgressMember(t *testing.T) {
	dp, ids := mtuBridge(t)
	dp.SetInterfaceMTU(ids[1], 1500) // member 1: standard
	dp.SetInterfaceMTU(ids[2], 9000) // member 2: jumbo
	// a 1600-byte L2 payload floods from port 0 to members 1 and 2.
	payload := make([]byte, 1600)
	frame := mkEthFrame([6]byte{0x02, 0, 0, 0, 0, 0xbb}, [6]byte{0x02, 0, 0, 0, 0, 0xaa}, 0, 0x0800, payload)

	outs, metas := injectAll(t, dp, 0, frame)
	if len(outs) != 1 {
		t.Fatalf("flood delivered to %d members, want 1 (the jumbo one; the 1500 member drops)", len(outs))
	}
	if metas[0].OutputIf != 2 {
		t.Fatalf("forwarded out port %d, want the jumbo member (port 2)", metas[0].OutputIf)
	}
	if dp.Drops[ErrMTUExceeded] != 1 {
		t.Fatalf("mtu-exceeded drops = %d, want 1 (the 1500 member)", dp.Drops[ErrMTUExceeded])
	}
	if dp.PacketTooBig != 0 {
		t.Fatal("bridging must not emit ICMP (L2)")
	}

	// under the member MTU it floods to both.
	small := mkEthFrame([6]byte{0x02, 0, 0, 0, 0, 0xcc}, [6]byte{0x02, 0, 0, 0, 0, 0xaa}, 0, 0x0800, make([]byte, 100))
	outs2, _ := injectAll(t, dp, 0, small)
	if len(outs2) != 2 {
		t.Fatalf("in-MTU frame flooded to %d members, want 2", len(outs2))
	}
}

// rawSource is a one-shot dataplane.Source feeding pre-built frames (for
// driving RunScalar in-process).
type rawSource struct {
	pkts [][]byte
	port uint16
}

func (s *rawSource) Read(dp *Dataplane, f *Frame, max int) int {
	n := 0
	for n < max && len(s.pkts) > 0 {
		p := s.pkts[0]
		if len(p) > dp.Pool.Capacity()-Headroom { // no port gives the graph more than fits
			s.pkts = s.pkts[1:]
			continue
		}
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		s.pkts = s.pkts[1:]
		copy(dp.Pool.Data(id)[Headroom:], p)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(p)), s.port)
		f.Buffers[f.N] = id
		f.N++
		n++
	}
	return n
}

func (s *rawSource) Close() error { return nil }

// The scalar L2 pipeline (bridgeOne) must enforce the same per-member egress
// MTU as the vector path — scalar/vector parity for bridging.
func TestMTUBridgedScalar(t *testing.T) {
	dp, ids := mtuBridge(t)
	dp.SetInterfaceMTU(ids[1], 1500) // standard
	dp.SetInterfaceMTU(ids[2], 9000) // jumbo
	frame := mkEthFrame([6]byte{0x02, 0, 0, 0, 0, 0xbb}, [6]byte{0x02, 0, 0, 0, 0, 0xaa}, 0, 0x0800, make([]byte, 1600))
	src := &rawSource{pkts: [][]byte{frame}, port: 0}
	dp.RunScalar(src, 16, 8)
	if dp.TxPackets != 1 {
		t.Fatalf("scalar flood forwarded %d, want 1 (only the jumbo member)", dp.TxPackets)
	}
	if dp.Drops[ErrMTUExceeded] != 1 {
		t.Fatalf("scalar mtu-exceeded drops = %d, want 1 (the 1500 member)", dp.Drops[ErrMTUExceeded])
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak in the scalar bridged MTU path")
	}
}
