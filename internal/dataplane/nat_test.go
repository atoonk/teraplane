package dataplane

import (
	"encoding/binary"
	"testing"
)

// mkTCP builds an Ethernet+IPv4+TCP frame with a correct IP checksum and a
// correct TCP checksum (pseudo-header + header, no payload).
func mkTCP(src, dst uint32, sport, dport uint16) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+20)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+20))
	h[8], h[9] = 64, protoTCP
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	tcp := p[EthHeaderLen+IPv4HeaderLen:]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	tcp[12] = 0x50 // data offset 5
	setTCPChecksum(h, tcp)
	return p
}

func setTCPChecksum(ip, tcp []byte) {
	tcp[16], tcp[17] = 0, 0
	var sum uint32
	// pseudo-header: src, dst, proto, tcp length
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	sum += uint32(protoTCP) + uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(tcp[16:18], ^uint16(sum))
}

func tcpChecksumValid(ip, tcp []byte) bool {
	var sum uint32
	for i := 12; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i : i+2]))
	}
	sum += uint32(protoTCP) + uint32(len(tcp))
	for i := 0; i+1 < len(tcp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(tcp[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum) == 0xffff
}

// mkICMP builds an Ethernet+IPv4+ICMP echo frame (type 8 request / 0 reply)
// with correct IP and ICMP checksums.
func mkICMP(src, dst uint32, typ byte, id, seq uint16) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+8)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+8))
	h[8], h[9] = 64, protoICMP
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	icmp := p[EthHeaderLen+IPv4HeaderLen:]
	icmp[0] = typ
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	setL3Checksum(icmp) // ICMP checksum: one's-complement over the ICMP message
	return p
}

// mkGRE builds an Ethernet+IPv4+GRE frame (a portless protocol: no L4 ports).
func mkGRE(src, dst uint32) []byte {
	p := make([]byte, EthHeaderLen+IPv4HeaderLen+8)
	copy(p[0:6], []byte{0x02, 0, 0, 0, 0, 1})
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(p[12:14], EtherTypeIPv4)
	h := p[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+8))
	h[8], h[9] = 64, 47 // GRE
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	binary.BigEndian.PutUint16(p[EthHeaderLen+IPv4HeaderLen+2:], 0x0800) // GRE proto = inner IPv4
	return p
}

// setL3Checksum writes a one's-complement checksum over buf into bytes 2:4
// (the ICMP checksum layout).
func setL3Checksum(buf []byte) {
	buf[2], buf[3] = 0, 0
	sum := l3Sum(buf)
	binary.BigEndian.PutUint16(buf[2:4], ^sum)
}

func l3Sum(buf []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(buf); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(buf[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

func icmpChecksumValid(icmp []byte) bool { return l3Sum(icmp) == 0xffff }

// natRig: if 0 = inside (10.0.0.0/24), if 1 = outside (203.0.113.0/24).
func natRig(t *testing.T, cfg NATConfig) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	// routes so translated packets forward somewhere (adjacency resolved)
	dp.AddNeighborStatic(0, 0x0a000005, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(1, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0a000000, 24, 0x0a000005, 0) // 10.0.0.0/24 via if0
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, 1) // 203.0.113.0/24 via if1
	dp.SetNAT(cfg)
	return dp
}

const (
	lanHost  = 0x0a000005 // 10.0.0.5
	wanHost  = 0xcb007109 // 203.0.113.9
	natExt   = 0xc6336405 // 198.51.100.5
	routerIP = 0xcb007101 // 203.0.113.1
)

// natInject pushes one packet through the graph and returns the tx frame.
func natInject(t *testing.T, dp *Dataplane, port uint16, pkt []byte) ([]byte, PacketBuffer) {
	return inject(t, dp, port, pkt)
}

// TestNAT1to1SNAT: inside src == internal → src rewritten to external;
// outside dst == external → dst rewritten to internal (the reverse).
func TestNAT1to1SNAT(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})

	// outbound: 10.0.0.5:1234 -> 203.0.113.9:80, enters inside
	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if out == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[12:16]) != natExt {
		t.Fatalf("source not SNATed: %08x", binary.BigEndian.Uint32(ip[12:16]))
	}
	if binary.BigEndian.Uint32(ip[16:20]) != wanHost {
		t.Fatal("destination changed on SNAT")
	}
	if !ChecksumValid(ip) {
		t.Fatal("IP checksum invalid after SNAT")
	}
	tcp := out[EthHeaderLen+IPv4HeaderLen:]
	if !tcpChecksumValid(ip, tcp) {
		t.Fatal("TCP checksum invalid after SNAT")
	}
	if dp.Nat.SNAT != 1 {
		t.Fatalf("SNAT count %d", dp.Nat.SNAT)
	}

	// return: 203.0.113.9:80 -> 198.51.100.5:1234, enters outside
	out, _ = natInject(t, dp, 1, mkTCP(wanHost, natExt, 80, 1234))
	if out == nil {
		t.Fatalf("return dropped: %v", dp.Drops)
	}
	ip = out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[16:20]) != lanHost {
		t.Fatalf("return dst not un-NATed: %08x", binary.BigEndian.Uint32(ip[16:20]))
	}
	if !ChecksumValid(ip) || !tcpChecksumValid(ip, out[EthHeaderLen+IPv4HeaderLen:]) {
		t.Fatal("checksums invalid after reverse SNAT")
	}
	if dp.Nat.DNAT != 1 {
		t.Fatalf("reverse (DNAT-side) count %d", dp.Nat.DNAT)
	}
}

// TestNATPortForward: outside dst (ext:8080) → internal (10.0.0.5:80);
// inside return (10.0.0.5:80) → src (ext:8080). Ports and checksums fixed.
func TestNATPortForward(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		PortForward: []NATPortForwardRule{{Name: "web", Proto: protoTCP,
			ExtAddr: routerIP, ExtPort: 8080, IntAddr: lanHost, IntPort: 80}},
	})

	// inbound: 203.0.113.9:5555 -> 203.0.113.1:8080
	out, _ := natInject(t, dp, 1, mkTCP(wanHost, routerIP, 5555, 8080))
	if out == nil {
		t.Fatalf("DNAT dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	tcp := out[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint32(ip[16:20]) != lanHost || binary.BigEndian.Uint16(tcp[2:4]) != 80 {
		t.Fatalf("DNAT wrong: dst=%08x port=%d", binary.BigEndian.Uint32(ip[16:20]), binary.BigEndian.Uint16(tcp[2:4]))
	}
	if binary.BigEndian.Uint16(tcp[0:2]) != 5555 { // source untouched
		t.Fatal("DNAT changed source port")
	}
	if !ChecksumValid(ip) || !tcpChecksumValid(ip, tcp) {
		t.Fatal("checksums invalid after DNAT+port")
	}

	// return: 10.0.0.5:80 -> 203.0.113.9:5555
	out, _ = natInject(t, dp, 0, mkTCP(lanHost, wanHost, 80, 5555))
	if out == nil {
		t.Fatalf("return dropped: %v", dp.Drops)
	}
	ip = out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	tcp = out[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint32(ip[12:16]) != routerIP || binary.BigEndian.Uint16(tcp[0:2]) != 8080 {
		t.Fatalf("reverse port-forward wrong: src=%08x port=%d",
			binary.BigEndian.Uint32(ip[12:16]), binary.BigEndian.Uint16(tcp[0:2]))
	}
	if !ChecksumValid(ip) || !tcpChecksumValid(ip, tcp) {
		t.Fatal("checksums invalid after reverse port-forward")
	}
}

// TestNATPassthrough: role-set interface, no matching rule → untouched +
// counted as passthrough. And a role-less interface is never touched.
func TestNATPassthrough(t *testing.T) {
	dp := natRig(t, NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})
	// inside packet from a non-matching source
	pkt := mkTCP(0x0a000063, wanHost, 1234, 80) // 10.0.0.99, no rule
	out, _ := natInject(t, dp, 0, pkt)
	if out == nil {
		t.Fatalf("passthrough dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[12:16]) != 0x0a000063 {
		t.Fatal("passthrough packet was translated")
	}
	if dp.Nat.Passthrough == 0 {
		t.Fatal("passthrough not counted")
	}
}

// TestNATDisabledFastPath: with nat == nil, the node must not touch any
// packet and must not depend on role state.
func TestNATDisabledFastPath(t *testing.T) {
	dp := natRig(t, NATConfig{}) // empty → dp.nat == nil
	if dp.nat != nil {
		t.Fatal("empty NAT config produced a table")
	}
	before := mkTCP(lanHost, wanHost, 1234, 80)
	out, _ := natInject(t, dp, 0, before)
	if out == nil {
		t.Fatalf("dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[12:16]) != lanHost || binary.BigEndian.Uint32(ip[16:20]) != wanHost {
		t.Fatal("NAT-disabled packet was modified")
	}
	if dp.Nat.SNAT+dp.Nat.DNAT+dp.Nat.Passthrough != 0 {
		t.Fatal("NAT counters moved with NAT disabled")
	}
}

// TestNATVLANRoles: roles are per-logical-interface, so a VLAN
// subinterface can be inside/outside independently of its parent.
func TestNATVLANRoles(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	inIf := dp.AddInterface(0, 100)  // VLAN 100 = inside
	outIf := dp.AddInterface(0, 200) // VLAN 200 = outside
	dp.BindInterfaceV4Fib(inIf, 0)
	dp.BindInterfaceV4Fib(outIf, 0)
	dp.AddNeighborStatic(inIf, 0x0a000005, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(outIf, 0xcb007109, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0x0a000000, 24, 0x0a000005, inIf)
	dp.AddRouteV4(0xcb007100, 24, 0xcb007109, outIf)
	dp.SetNAT(NATConfig{
		Roles:  map[uint16]uint8{inIf: natInside, outIf: natOutside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})

	// tagged inbound on VLAN 100 (inside): source SNATed
	out, _ := natInject(t, dp, 0, mkVLANTCP(100, lanHost, wanHost, 1234, 80))
	if out == nil {
		t.Fatalf("vlan inside dropped: %v", dp.Drops)
	}
	l3 := EthHeaderLen + VlanTagLen
	if binary.BigEndian.Uint32(out[l3+12:l3+16]) != natExt {
		t.Fatal("source not SNATed on VLAN inside")
	}
	// tagged inbound on VLAN 200 (outside): dest un-NATed
	out, _ = natInject(t, dp, 0, mkVLANTCP(200, wanHost, natExt, 80, 1234))
	if binary.BigEndian.Uint32(out[l3+16:l3+20]) != lanHost {
		t.Fatal("dest not un-NATed on VLAN outside")
	}
}

func mkVLANTCP(vid uint16, src, dst uint32, sport, dport uint16) []byte {
	base := mkTCP(src, dst, sport, dport)
	// splice a VLAN tag after the MACs
	out := make([]byte, len(base)+VlanTagLen)
	copy(out[0:12], base[0:12])
	out[12], out[13] = 0x81, 0x00
	binary.BigEndian.PutUint16(out[14:16], vid)
	copy(out[16:], base[12:]) // ethertype + payload
	return out
}

// TestNATLiveUpdate: SetNAT swaps the rule table live (mailbox semantics).
func TestNATLiveUpdate(t *testing.T) {
	dp := natRig(t, NATConfig{Roles: map[uint16]uint8{0: natInside, 1: natOutside}})
	// no rules yet: passthrough
	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if binary.BigEndian.Uint32(out[EthHeaderLen+12:EthHeaderLen+16]) != lanHost {
		t.Fatal("translated with no rules")
	}
	// add a rule live
	dp.SetNAT(NATConfig{
		Roles:  map[uint16]uint8{0: natInside, 1: natOutside},
		Static: []NATStaticRule{{Name: "pin", Internal: lanHost, External: natExt}},
	})
	out, _ = natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if binary.BigEndian.Uint32(out[EthHeaderLen+12:EthHeaderLen+16]) != natExt {
		t.Fatal("live rule not applied")
	}
	if rs := dp.NATRuleStats(); len(rs) != 1 || rs[0].Hits != 1 {
		t.Fatalf("rule stats: %+v", rs)
	}
}

// --- NAT-2: stateful PAT / masquerade --------------------------------------

// masqRig: if 0 inside (10.0.0.0/24) masqueraded behind 198.51.100.5,
// if 1 outside. idle timeouts overridable for the expiry test.
func masqRig(t *testing.T, idleUDP, idleTCP int64) *Dataplane {
	t.Helper()
	return natRig(t, NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natOutside},
		Masquerade: []NATMasqRule{{Name: "lan-out",
			Prefix: 0x0a000000, Mask: 0xffffff00, ExtAddr: natExt}},
		IdleUDPNs: idleUDP, IdleTCPNs: idleTCP,
	})
}

// TestNATMasqueradeRoundTrip: an inside flow is PAT'd behind the external
// address with an allocated source port, and the return packet is restored
// to the exact original inside address:port.
func TestNATMasqueradeRoundTrip(t *testing.T) {
	dp := masqRig(t, 0, 0)

	// outbound: 10.0.0.5:1234 -> 203.0.113.9:80
	out, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1234, 80))
	if out == nil {
		t.Fatalf("outbound dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	tcp := out[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint32(ip[12:16]) != natExt {
		t.Fatalf("source not masqueraded: %08x", binary.BigEndian.Uint32(ip[12:16]))
	}
	extPort := binary.BigEndian.Uint16(tcp[0:2])
	if extPort < natMinPort {
		t.Fatalf("allocated port %d below floor", extPort)
	}
	if binary.BigEndian.Uint32(ip[16:20]) != wanHost || binary.BigEndian.Uint16(tcp[2:4]) != 80 {
		t.Fatal("masquerade altered the destination")
	}
	if !ChecksumValid(ip) || !tcpChecksumValid(ip, tcp) {
		t.Fatal("checksums invalid after masquerade")
	}
	if dp.Nat.SessCreated != 1 || dp.Nat.SNAT != 1 {
		t.Fatalf("counters: created=%d snat=%d", dp.Nat.SessCreated, dp.Nat.SNAT)
	}
	if s := cgSessionsOf(dp); len(s) != 1 || s[0].ExtPort != extPort || s[0].InPort != 1234 {
		t.Fatalf("session snapshot wrong: %+v", s)
	}

	// return: 203.0.113.9:80 -> 198.51.100.5:<extPort>
	out, _ = natInject(t, dp, 1, mkTCP(wanHost, natExt, 80, extPort))
	if out == nil {
		t.Fatalf("return dropped: %v", dp.Drops)
	}
	ip = out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	tcp = out[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint32(ip[16:20]) != lanHost || binary.BigEndian.Uint16(tcp[2:4]) != 1234 {
		t.Fatalf("return not restored: dst=%08x port=%d",
			binary.BigEndian.Uint32(ip[16:20]), binary.BigEndian.Uint16(tcp[2:4]))
	}
	if !ChecksumValid(ip) || !tcpChecksumValid(ip, tcp) {
		t.Fatal("checksums invalid after reverse PAT")
	}
	if dp.Nat.DNAT != 1 {
		t.Fatalf("reverse DNAT count %d", dp.Nat.DNAT)
	}
	// still one session; second packet did not create a new one
	if dp.Nat.SessCreated != 1 {
		t.Fatalf("return created a new session: %d", dp.Nat.SessCreated)
	}
}

// TestNATMasqueradeICMP: masquerade must translate ICMP echo (a ping), using
// the Query Identifier as the PAT key, and restore it on the reply. Regression
// guard: NAT must be protocol-independent, not TCP/UDP-only.
func TestNATMasqueradeICMP(t *testing.T) {
	dp := masqRig(t, 0, 0)

	// outbound echo request: 10.0.0.5 (Id 0x1234) -> 203.0.113.9
	out, _ := natInject(t, dp, 0, mkICMP(lanHost, wanHost, 8, 0x1234, 1))
	if out == nil {
		t.Fatalf("outbound ICMP dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	icmp := out[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint32(ip[12:16]) != natExt {
		t.Fatalf("ICMP source not masqueraded: %08x", binary.BigEndian.Uint32(ip[12:16]))
	}
	extID := binary.BigEndian.Uint16(icmp[4:6])
	if extID == 0x1234 {
		t.Fatal("ICMP Identifier was not translated")
	}
	if extID < natMinPort {
		t.Fatalf("allocated Id %d below floor", extID)
	}
	if !ChecksumValid(ip) || !icmpChecksumValid(icmp) {
		t.Fatal("checksums invalid after ICMP masquerade")
	}
	if dp.Nat.SNAT != 1 || dp.Nat.SessCreated != 1 {
		t.Fatalf("counters: snat=%d created=%d", dp.Nat.SNAT, dp.Nat.SessCreated)
	}

	// return echo reply: 203.0.113.9 (Id extID) -> 198.51.100.5
	out, _ = natInject(t, dp, 1, mkICMP(wanHost, natExt, 0, extID, 1))
	if out == nil {
		t.Fatalf("ICMP return dropped: %v", dp.Drops)
	}
	ip = out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	icmp = out[EthHeaderLen+IPv4HeaderLen:]
	if binary.BigEndian.Uint32(ip[16:20]) != lanHost {
		t.Fatalf("ICMP return dst not restored: %08x", binary.BigEndian.Uint32(ip[16:20]))
	}
	if binary.BigEndian.Uint16(icmp[4:6]) != 0x1234 {
		t.Fatalf("ICMP return Id not restored: %04x", binary.BigEndian.Uint16(icmp[4:6]))
	}
	if !ChecksumValid(ip) || !icmpChecksumValid(icmp) {
		t.Fatal("checksums invalid after reverse ICMP PAT")
	}
	if dp.Nat.DNAT != 1 || dp.Nat.SessCreated != 1 {
		t.Fatalf("return counters: dnat=%d created=%d", dp.Nat.DNAT, dp.Nat.SessCreated)
	}
}

// TestNATMasqueradeGRE: masquerade must translate a portless protocol (GRE)
// by address alone, and restore the return by the reverse (proto,addr) session.
func TestNATMasqueradeGRE(t *testing.T) {
	dp := masqRig(t, 0, 0)

	// outbound GRE: 10.0.0.5 -> 203.0.113.9
	out, _ := natInject(t, dp, 0, mkGRE(lanHost, wanHost))
	if out == nil {
		t.Fatalf("outbound GRE dropped: %v", dp.Drops)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[12:16]) != natExt {
		t.Fatalf("GRE source not masqueraded: %08x", binary.BigEndian.Uint32(ip[12:16]))
	}
	if !ChecksumValid(ip) {
		t.Fatal("IP checksum invalid after GRE masquerade")
	}
	if dp.Nat.SNAT != 1 || dp.Nat.SessCreated != 1 {
		t.Fatalf("counters: snat=%d created=%d", dp.Nat.SNAT, dp.Nat.SessCreated)
	}

	// return GRE: 203.0.113.9 -> 198.51.100.5, restored to the inside host
	out, _ = natInject(t, dp, 1, mkGRE(wanHost, natExt))
	if out == nil {
		t.Fatalf("GRE return dropped: %v", dp.Drops)
	}
	ip = out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(ip[16:20]) != lanHost {
		t.Fatalf("GRE return dst not restored: %08x", binary.BigEndian.Uint32(ip[16:20]))
	}
	if !ChecksumValid(ip) {
		t.Fatal("IP checksum invalid after reverse GRE")
	}
	if dp.Nat.DNAT != 1 {
		t.Fatalf("reverse DNAT count %d", dp.Nat.DNAT)
	}
}

// TestNATMasqueradePortStickiness: distinct flows get distinct ports; the
// same flow reuses its session (no new port), and the port survives.
func TestNATMasqueradePortStickiness(t *testing.T) {
	dp := masqRig(t, 0, 0)

	o1, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1111, 80))
	o2, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 2222, 80)) // different sport
	o3, _ := natInject(t, dp, 0, mkTCP(lanHost, wanHost, 1111, 80)) // same as o1
	if o1 == nil || o2 == nil || o3 == nil {
		t.Fatal("a flow was dropped")
	}
	p1 := binary.BigEndian.Uint16(o1[EthHeaderLen+IPv4HeaderLen : EthHeaderLen+IPv4HeaderLen+2])
	p2 := binary.BigEndian.Uint16(o2[EthHeaderLen+IPv4HeaderLen : EthHeaderLen+IPv4HeaderLen+2])
	p3 := binary.BigEndian.Uint16(o3[EthHeaderLen+IPv4HeaderLen : EthHeaderLen+IPv4HeaderLen+2])
	if p1 == p2 {
		t.Fatalf("distinct flows shared a port: %d", p1)
	}
	if p3 != p1 {
		t.Fatalf("same flow got a new port: %d vs %d", p3, p1)
	}
	if dp.Nat.SessCreated != 2 {
		t.Fatalf("expected 2 sessions, got %d", dp.Nat.SessCreated)
	}
}

// TestNATMasqueradeUnsolicited: an outside packet with no matching session
// is not translated (passthrough), so no unsolicited inbound leaks in.
func TestNATMasqueradeUnsolicited(t *testing.T) {
	dp := masqRig(t, 0, 0)
	before := dp.Nat.DNAT
	// nothing was ever sent out for extPort 4000
	natInject(t, dp, 1, mkTCP(wanHost, natExt, 80, 4000))
	if dp.Nat.DNAT != before {
		t.Fatal("unsolicited inbound was translated")
	}
	if dp.Nat.Passthrough != 1 {
		t.Fatalf("expected 1 passthrough, got %d", dp.Nat.Passthrough)
	}
}

// TestMasqForVRFScope: a scoped rule matches only its table; two same-prefix
// rules in different VRFs select independently; an unscoped rule matches any
// table (backward compatible with pre-scoping configs).
func TestMasqForVRFScope(t *testing.T) {
	const (
		pfx  = 0xac1f0000 // 172.31.0.0/16
		mask = 0xffff0000
		src  = 0xac1f0005 // 172.31.0.5
		extA = 0xc6336405
		extB = 0xc6336406
	)
	scoped := &natTable{masq: []natMasq{
		{Prefix: pfx, Mask: mask, ExtAddr: extA, table: 1, scoped: true, rule: 0},
		{Prefix: pfx, Mask: mask, ExtAddr: extB, table: 2, scoped: true, rule: 1},
	}}
	if r := scoped.masqFor(src, 1); r == nil || r.ExtAddr != extA {
		t.Fatalf("scope 1 should pick extA, got %v", r)
	}
	if r := scoped.masqFor(src, 2); r == nil || r.ExtAddr != extB {
		t.Fatalf("scope 2 should pick extB, got %v", r)
	}
	if r := scoped.masqFor(src, 3); r != nil {
		t.Fatalf("scope 3 has no matching rule, got %v", r)
	}
	any := &natTable{masq: []natMasq{{Prefix: pfx, Mask: mask, ExtAddr: natExt, rule: 0}}}
	if r := any.masqFor(src, 7); r == nil || r.ExtAddr != natExt {
		t.Fatalf("unscoped rule should match any scope, got %v", r)
	}
}

// TestNATMasqueradeOverlappingVRFsE2E drives two packets with the SAME inside
// source through two interfaces in different VRFs and checks each is
// masqueraded behind its own external (the overlapping-"VPC" scenario). The
// egress port is irrelevant; the assertion is on the rewritten source.
func TestNATMasqueradeOverlappingVRFsE2E(t *testing.T) {
	const (
		vpcHost = 0xac1f0005 // 172.31.0.5 in BOTH vpc-a and vpc-b
		extA    = 0xc6336405
		extB    = 0xc6336406
		fibA    = FibID(1)
		fibB    = FibID(2)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	// port 0 = vpc-a inside, port 1 = vpc-b inside
	dp.BindInterfaceV4Fib(0, fibA)
	dp.BindInterfaceV4Fib(1, fibB)
	dp.AddNeighborStatic(0, wanHost, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddNeighborStatic(1, wanHost, [6]byte{2, 2, 2, 2, 2, 9})
	dp.AddRouteV4(0xcb007100, 24, wanHost, 0) // 203.0.113.0/24 in fibA via port0
	dp.AddRouteV4(0xcb007100, 24, wanHost, 1) // 203.0.113.0/24 in fibB via port1
	dp.SetNAT(NATConfig{
		Roles: map[uint16]uint8{0: natInside, 1: natInside},
		Masquerade: []NATMasqRule{
			{Name: "vpc-a", Prefix: 0xac1f0000, Mask: 0xffff0000, ExtAddr: extA, Table: fibA, Scoped: true},
			{Name: "vpc-b", Prefix: 0xac1f0000, Mask: 0xffff0000, ExtAddr: extB, Table: fibB, Scoped: true},
		},
	})

	outA, _ := natInject(t, dp, 0, mkTCP(vpcHost, wanHost, 40000, 443))
	if outA == nil {
		t.Fatalf("vpc-a outbound dropped: %v", dp.Drops)
	}
	if got := binary.BigEndian.Uint32(outA[EthHeaderLen+12 : EthHeaderLen+16]); got != extA {
		t.Fatalf("vpc-a source: want %08x got %08x", uint32(extA), got)
	}
	// identical inside packet on the other VRF must masquerade to extB, not extA
	outB, _ := natInject(t, dp, 1, mkTCP(vpcHost, wanHost, 40000, 443))
	if outB == nil {
		t.Fatalf("vpc-b outbound dropped: %v", dp.Drops)
	}
	if got := binary.BigEndian.Uint32(outB[EthHeaderLen+12 : EthHeaderLen+16]); got != extB {
		t.Fatalf("vpc-b source: want %08x got %08x (cross-wired to vpc-a?)", uint32(extB), got)
	}
	if n := cgSessionsOf(dp); len(n) != 2 {
		t.Fatalf("want 2 distinct sessions, got %d", len(n))
	}
}

// TestNATMasqueradeReturnVRFSteering: a return packet arrives on the outside
// interface, whose table (the shared uplink) has NO route to the private inside
// host. The session remembers the flow's origin VRF, so the reverse path
// re-points the lookup into that VRF and the return reaches the inside host.
// Without steering the return would be dropped (no route in the outside table).
func TestNATMasqueradeReturnVRFSteering(t *testing.T) {
	const (
		vpcHost = 0xac1f0005 // 172.31.0.5, inside host in vpc-a
		extA    = 0xc6336405 // 198.51.100.5, vpc-a public IP
		server  = wanHost    // 203.0.113.9
		fibA    = FibID(1)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1}) // vpc-a inside
	dp.SetPortMAC(2, [6]byte{0x02, 0, 0, 0, 0, 3}) // wan outside (default table)
	dp.BindInterfaceV4Fib(0, fibA)
	dp.AddNeighborStatic(0, vpcHost, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(0, server, [6]byte{2, 2, 2, 2, 2, 9})
	// both routes live in vpc-a; the WAN table (fib 0) stays empty
	dp.AddRouteV4(0xac1f0000, 24, vpcHost, 0) // 172.31.0.0/24 in vpc-a via port0
	dp.AddRouteV4(0xcb007100, 24, server, 0)  // 203.0.113.0/24 in vpc-a via port0
	dp.SetNAT(NATConfig{
		Roles:      map[uint16]uint8{0: natInside, 2: natOutside},
		Masquerade: []NATMasqRule{{Name: "vpc-a", Prefix: 0xac1f0000, Mask: 0xffff0000, ExtAddr: extA}},
	})

	// forward: vpc-a host -> server, masqueraded behind extA
	out, _ := natInject(t, dp, 0, mkTCP(vpcHost, server, 40000, 443))
	if out == nil {
		t.Fatalf("forward dropped: %v", dp.Drops)
	}
	if got := binary.BigEndian.Uint32(out[EthHeaderLen+12 : EthHeaderLen+16]); got != extA {
		t.Fatalf("forward source not masqueraded: %08x", got)
	}
	ss := cgSessionsOf(dp)
	if len(ss) != 1 {
		t.Fatalf("want 1 session, got %d", len(ss))
	}
	extPort := ss[0].ExtPort

	// return: server -> extA:extPort arrives on the WAN interface (fib 0, which
	// has no route to 172.31.0.5). Steering must route it into vpc-a.
	ret, meta := natInject(t, dp, 2, mkTCP(server, extA, 443, extPort))
	if ret == nil {
		t.Fatalf("return dropped: steering did not route into vpc-a: %v", dp.Drops)
	}
	rip := ret[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(rip[16:20]) != vpcHost {
		t.Fatalf("return dst not restored: %08x", binary.BigEndian.Uint32(rip[16:20]))
	}
	if meta.OutputIf != 0 {
		t.Fatalf("return steered to wrong egress: OutputIf=%d (want 0 = vpc-a inside)", meta.OutputIf)
	}
}

// TestNATMasqueradeEIFReturnVRFSteering: endpoint-independent filtering
// admits a packet from a NEW remote to a live external socket and creates a
// session for it. That session has no origin packet to learn the return
// interface from, so it must inherit the mapping's. The inside interface is
// deliberately NOT interface 0: with the origin left at zero, steering
// treated interface 0 (the outside, table 0) as the origin, looked the
// restored private destination up in the outside table and dropped it as
// no-route — seen on the EC2 ring rig as every second ping to an AF_XDP
// address lost. Port 0 = outside (table 0), port 1 = inside (vpc-a).
func TestNATMasqueradeEIFReturnVRFSteering(t *testing.T) {
	const (
		vpcHost = 0xac1f0005 // 172.31.0.5, inside host in vpc-a
		extA    = 0xc6336405 // 198.51.100.5
		peer1   = wanHost    // 203.0.113.9, the remote the inside host talked to
		peer2   = 0xcb00710a // 203.0.113.10, a remote the inside host never talked to
		wanGw   = 0xcb007101 // 203.0.113.1
		fibA    = FibID(1)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1}) // wan outside (default table)
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2}) // vpc-a inside
	dp.BindInterfaceV4Fib(1, fibA)
	dp.AddNeighborStatic(1, vpcHost, [6]byte{2, 2, 2, 2, 2, 5})
	dp.AddNeighborStatic(0, wanGw, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddRouteV4(0xac1f0000, 24, vpcHost, 1) // vpc-a: the inside subnet only, no way out
	dp.AddRouteV4(0xcb007100, 24, wanGw, 0)   // table 0: the peers, via the wan port
	dp.SetNAT(NATConfig{
		Roles: map[uint16]uint8{1: natInside, 0: natOutside},
		Masquerade: []NATMasqRule{{Name: "vpc-a",
			Prefix: 0xac1f0000, Mask: 0xffff0000, ExtAddr: extA, OutIf: 0, HasOutIf: true}},
	})

	// forward: inside host -> peer1 opens the mapping
	out, _ := natInject(t, dp, 1, mkTCP(vpcHost, peer1, 40000, 443))
	if out == nil {
		t.Fatalf("forward dropped: %v", dp.Drops)
	}
	ss := cgSessionsOf(dp)
	if len(ss) != 1 {
		t.Fatalf("want 1 session, got %d", len(ss))
	}
	extPort := ss[0].ExtPort

	// inbound from peer2, which has no session: EIF admits it on the mapping.
	// The restored destination 172.31.0.5 has no route in table 0, so only a
	// session that inherited the mapping's origin interface gets it home.
	ret, meta := natInject(t, dp, 0, mkTCP(peer2, extA, 5000, extPort))
	if ret == nil {
		t.Fatalf("EIF-admitted packet dropped: session did not inherit the mapping's origin: %v", dp.Drops)
	}
	rip := ret[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(rip[16:20]) != vpcHost {
		t.Fatalf("dst not restored: %08x", binary.BigEndian.Uint32(rip[16:20]))
	}
	if meta.OutputIf != 1 {
		t.Fatalf("steered to wrong egress: OutputIf=%d (want 1 = vpc-a inside)", meta.OutputIf)
	}
	if n := len(cgSessionsOf(dp)); n != 2 {
		t.Fatalf("want 2 sessions (origin + EIF-created), got %d", n)
	}

	// The same for an echo mapping, keyed by Identifier: what a ping from a
	// third party to the mapped address looks like.
	out, _ = natInject(t, dp, 1, mkICMP(vpcHost, peer1, 8, 0x4142, 1))
	if out == nil {
		t.Fatalf("forward echo dropped: %v", dp.Drops)
	}
	extID := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen+4:])
	ret, meta = natInject(t, dp, 0, mkICMP(peer2, extA, 8, extID, 1))
	if ret == nil {
		t.Fatalf("EIF-admitted echo dropped: %v", dp.Drops)
	}
	rip = ret[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(rip[16:20]) != vpcHost || meta.OutputIf != 1 {
		t.Fatalf("echo dst %08x OutputIf %d, want %08x on port 1", binary.BigEndian.Uint32(rip[16:20]), vpcHost, meta.OutputIf)
	}
}

// TestNATMasqueradeVPCGatewayRoundTrip is the full "VPC + shared NAT gateway"
// datapath with NO loopback stitch: a VM in its own VRF reaches the internet
// (forward steering into the uplink table) and the reply comes home (return
// steering back into the VRF). vpc-a has no internet route and the uplink table
// has no route to the private host, so both directions depend on NAT steering.
func TestNATMasqueradeVPCGatewayRoundTrip(t *testing.T) {
	const (
		vpcHost    = 0xac1f000a // 172.31.0.10
		ext        = 0xcb007102 // 203.0.113.2, the single public IP
		server     = 0x08080808 // 8.8.8.8
		internetGw = 0xcb007101 // 203.0.113.1
		fibA       = FibID(1)
	)
	dp := NewForwarder(Config{Routes: -1, Outputs: 3,
		IPv4Features: []Feature{{Name: "nat44", Fn: Nat44Fn}}})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1}) // vpc-a inside
	dp.SetPortMAC(2, [6]byte{0x02, 0, 0, 0, 0, 3}) // wan outside (default table)
	dp.BindInterfaceV4Fib(0, fibA)
	dp.AddNeighborStatic(0, vpcHost, [6]byte{2, 2, 2, 2, 2, 10})
	dp.AddNeighborStatic(2, internetGw, [6]byte{2, 2, 2, 2, 2, 1})
	dp.AddRouteV4(0xac1f0000, 24, vpcHost, 0) // vpc-a: only its connected subnet, NO internet route
	dp.AddRouteV4(0, 0, internetGw, 2)        // wan table: default route to the internet
	dp.SetNAT(NATConfig{
		Roles: map[uint16]uint8{0: natInside, 2: natOutside},
		Masquerade: []NATMasqRule{{Name: "internet",
			Prefix: 0xac1f0000, Mask: 0xffff0000, ExtAddr: ext, OutIf: 2, HasOutIf: true}},
	})

	// FORWARD: vpc-a host -> 8.8.8.8. vpc-a has no route to 8.8.8.8, so only
	// forward steering into the uplink table can deliver it.
	out, ometa := natInject(t, dp, 0, mkTCP(vpcHost, server, 40000, 443))
	if out == nil {
		t.Fatalf("forward dropped: forward steering into the uplink failed: %v", dp.Drops)
	}
	oip := out[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(oip[12:16]) != ext {
		t.Fatalf("forward src not masqueraded: %08x", binary.BigEndian.Uint32(oip[12:16]))
	}
	if binary.BigEndian.Uint32(oip[16:20]) != server {
		t.Fatal("forward dst changed")
	}
	if ometa.OutputIf != 2 {
		t.Fatalf("forward egress %d, want 2 (wan uplink)", ometa.OutputIf)
	}
	extPort := binary.BigEndian.Uint16(out[EthHeaderLen+IPv4HeaderLen : EthHeaderLen+IPv4HeaderLen+2])

	// RETURN: 8.8.8.8 -> ext:extPort on the wan interface. The uplink table has
	// no route to 172.31.0.10, so only return steering can bring it home.
	ret, rmeta := natInject(t, dp, 2, mkTCP(server, ext, 443, extPort))
	if ret == nil {
		t.Fatalf("return dropped: return steering into vpc-a failed: %v", dp.Drops)
	}
	rip := ret[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	if binary.BigEndian.Uint32(rip[16:20]) != vpcHost {
		t.Fatalf("return dst not restored: %08x", binary.BigEndian.Uint32(rip[16:20]))
	}
	if rmeta.OutputIf != 0 {
		t.Fatalf("return egress %d, want 0 (vpc-a)", rmeta.OutputIf)
	}
}
