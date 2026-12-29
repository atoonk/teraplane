package dataplane

import (
	"bytes"
	"encoding/binary"
	"github.com/atoonk/teraplane/internal/wire"
	"testing"
)

// IRB/BVI datapath tests (docs/DESIGN-IRB.md): a bridged LAN (two members of
// a bridge domain) with a BVI gateway, routing to/from a routed WAN port.

var (
	bviMAC   = [6]byte{0x02, 0xbb, 0x00, 0x00, 0x00, 0x01}
	wanMAC   = [6]byte{0x02, 0x0d, 0x57, 0x00, 0x00, 0x02}
	wanNHMAC = [6]byte{0x02, 0x44, 0x00, 0x00, 0x00, 0x09}
)

const (
	gwIP   = 0x0a000001 // 10.0.0.1  BVI gateway
	hostIP = 0x0a000005 // 10.0.0.5  a LAN host (hostA)
	wanNH  = 0xc0a80002 // 192.168.0.2 WAN next hop
	wanDst = 0x01000007 // 1.0.0.7  a routed destination
)

// mkIP4 builds an Ethernet+IPv4 packet with explicit MACs/VLAN/addresses.
func mkIP4(dstMAC, srcMAC [6]byte, vlan uint16, srcIP, dstIP uint32, proto byte, body []byte) []byte {
	l2 := EthHeaderLen
	if vlan != 0 {
		l2 += VlanTagLen
	}
	p := make([]byte, l2+IPv4HeaderLen+len(body))
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	n := 12
	if vlan != 0 {
		p[n], p[n+1] = 0x81, 0x00
		binary.BigEndian.PutUint16(p[n+2:n+4], vlan)
		n += 4
	}
	binary.BigEndian.PutUint16(p[n:n+2], EtherTypeIPv4)
	h := p[l2 : l2+IPv4HeaderLen]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(IPv4HeaderLen+len(body)))
	h[8] = 64
	h[9] = proto
	binary.BigEndian.PutUint32(h[12:16], srcIP)
	binary.BigEndian.PutUint32(h[16:20], dstIP)
	binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
	copy(p[l2:], p[l2:]) // header already written
	copy(p[l2+IPv4HeaderLen:], body)
	return p
}

// mkArpReq builds a broadcast ARP request for targetIP from srcMAC/senderIP.
func mkArpReq(srcMAC [6]byte, vlan uint16, senderIP, targetIP uint32) []byte {
	a := make([]byte, arpPktLen)
	binary.BigEndian.PutUint16(a[0:2], 1)
	binary.BigEndian.PutUint16(a[2:4], EtherTypeIPv4)
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:8], arpOpRequest)
	copy(a[8:14], srcMAC[:])
	binary.BigEndian.PutUint32(a[14:18], senderIP)
	binary.BigEndian.PutUint32(a[24:28], targetIP)
	return mkEthFrame(bcast, srcMAC, vlan, etherTypeARP, a)
}

// mkEchoReq builds an ICMP echo request.
func mkEchoReq(dstMAC, srcMAC [6]byte, vlan uint16, srcIP, dstIP uint32) []byte {
	icmp := make([]byte, 8)
	icmp[0] = icmp4EchoReq
	binary.BigEndian.PutUint16(icmp[4:6], 0x1234) // id
	binary.BigEndian.PutUint16(icmp[6:8], 1)      // seq
	var sum uint32
	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(icmp[2:4], ^uint16(sum))
	return mkIP4(dstMAC, srcMAC, vlan, srcIP, dstIP, protoICMP, icmp)
}

// irbHome builds a home-router dataplane: LAN ports 0,1 (vlan-tagged when
// vlan != 0) bridged into bd 1 with a BVI gateway 10.0.0.1/24, and a routed
// WAN on port 2 with a default route via 192.168.0.2.
func irbHome(t *testing.T, vlan uint16) (dp *Dataplane, bvi uint16) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 3})
	dp.SetInterfaceL2Bridge(dp.AddInterface(0, wire.VLAN(vlan)), 1)
	dp.SetInterfaceL2Bridge(dp.AddInterface(1, wire.VLAN(vlan)), 1)

	bvi = dp.AddBVI(1, bviMAC)
	dp.BindInterfaceV4Fib(bvi, 0)
	dp.SetInterfaceAddr(bvi, gwIP)
	dp.AddConnectedV4(0x0a000000, 24, bvi) // 10.0.0.0/24 on-link via the BVI

	wan := dp.AddInterface(2, 0)
	dp.SetPortMAC(2, wanMAC)
	dp.SetInterfaceAddr(wan, 0xc0a80001) // 192.168.0.1
	dp.AddNeighborStatic(wan, wanNH, wanNHMAC)
	dp.AddRouteV4(0x01000000, 16, wanNH, wan) // 1.0.0.0/16 via the WAN next hop
	return
}

// TestIRBRouteOut: a LAN host sends to the BVI's MAC, destined off-subnet.
// The frame is bridged up to the BVI, routed, and forwarded out the WAN.
func TestIRBRouteOut(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		dp, _ := irbHome(t, vlan)
		out, meta := inject(t, dp, 0,
			mkIP4(bviMAC, hostA, vlan, hostIP, wanDst, 17, []byte{1, 2, 3, 4}))
		if out == nil {
			t.Fatalf("vlan %d: routed-out packet dropped (drops %v)", vlan, dp.Drops)
		}
		if meta.OutputIf != 2 {
			t.Fatalf("vlan %d: egress port %d, want WAN port 2", vlan, meta.OutputIf)
		}
		if [6]byte(out[0:6]) != wanNHMAC || [6]byte(out[6:12]) != wanMAC {
			t.Fatalf("vlan %d: egress L2 = %x, want dst=%x src=%x", vlan, out[0:12], wanNHMAC, wanMAC)
		}
		// WAN is untagged: IP header at offset 14, TTL decremented 64 -> 63
		if out[14+8] != 63 {
			t.Fatalf("vlan %d: TTL %d, want 63", vlan, out[14+8])
		}
		if dp.L2.BviPunt == 0 {
			t.Fatalf("vlan %d: no BVI punt recorded (stats %+v)", vlan, dp.L2)
		}
	}
}

// TestIRBArpGateway: a LAN host ARPs for the gateway. The broadcast floods to
// the other member AND is punted to the BVI, which answers; the reply is
// bridged back to the requesting port with the BVI's MAC.
func TestIRBArpGateway(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		dp, _ := irbHome(t, vlan)
		outs, metas := injectAll(t, dp, 0, mkArpReq(hostA, vlan, hostIP, gwIP))

		var reply []byte
		var replyPort uint16
		for i, o := range outs {
			l3 := EthHeaderLen
			if vlan != 0 {
				l3 += VlanTagLen
			}
			et := binary.BigEndian.Uint16(o[l3-2 : l3])
			if et == etherTypeARP && binary.BigEndian.Uint16(o[l3+6:l3+8]) == arpOpReply {
				reply = o
				replyPort = metas[i].OutputIf
			}
		}
		if reply == nil {
			t.Fatalf("vlan %d: no ARP reply from the BVI (outs %d, stats %+v)", vlan, len(outs), dp.L2)
		}
		if replyPort != 0 {
			t.Fatalf("vlan %d: ARP reply egressed port %d, want 0", vlan, replyPort)
		}
		l3 := EthHeaderLen
		if vlan != 0 {
			l3 += VlanTagLen
		}
		a := reply[l3:]
		if [6]byte(reply[0:6]) != hostA || [6]byte(reply[6:12]) != bviMAC {
			t.Fatalf("vlan %d: reply L2 = %x, want dst=host src=bvi", vlan, reply[0:12])
		}
		if binary.BigEndian.Uint32(a[14:18]) != gwIP || [6]byte(a[8:14]) != bviMAC {
			t.Fatalf("vlan %d: reply ARP sender = %x/%08x, want bvi/%08x", vlan, a[8:14], binary.BigEndian.Uint32(a[14:18]), gwIP)
		}
	}
}

// TestIRBPingGateway: a LAN host pings the gateway address; the echo reply is
// sourced from the BVI and bridged back to the host.
func TestIRBPingGateway(t *testing.T) {
	dp, _ := irbHome(t, 10)
	out, meta := inject(t, dp, 0, mkEchoReq(bviMAC, hostA, 10, hostIP, gwIP))
	if out == nil {
		t.Fatalf("ping gateway dropped (drops %v)", dp.Drops)
	}
	if meta.OutputIf != 0 {
		t.Fatalf("echo reply egressed port %d, want 0", meta.OutputIf)
	}
	// egress is tagged vlan 10; IP header at offset 18
	if [6]byte(out[0:6]) != hostA || [6]byte(out[6:12]) != bviMAC {
		t.Fatalf("echo reply L2 = %x, want dst=host src=bvi", out[0:12])
	}
	ip := out[18:]
	if binary.BigEndian.Uint32(ip[12:16]) != gwIP || binary.BigEndian.Uint32(ip[16:20]) != hostIP {
		t.Fatalf("echo reply IPs = %08x->%08x, want %08x->%08x", binary.BigEndian.Uint32(ip[12:16]), binary.BigEndian.Uint32(ip[16:20]), gwIP, hostIP)
	}
	if out[18+IPv4HeaderLen] != icmp4EchoReply {
		t.Fatalf("not an echo reply: icmp type %d", out[18+IPv4HeaderLen])
	}
}

// TestIRBRouteIn: a packet from the WAN to a LAN host is routed to the BVI
// and bridged out to the host's member port with the member's VLAN tag.
func TestIRBRouteIn(t *testing.T) {
	dp, bvi := irbHome(t, 10)
	// the host must be known to both the BVI (ARP) and the bridge (l2fib):
	// send one frame from the host so it is learned on port 0.
	inject(t, dp, 0, mkIP4(bviMAC, hostA, 10, hostIP, wanDst, 17, []byte{1}))
	dp.AddNeighborStatic(bvi, hostIP, hostA)
	dp.AddRouteV4(hostIP, 32, hostIP, bvi) // /32 to the host, resolved statically

	out, meta := inject(t, dp, 2,
		mkIP4(wanMAC, wanNHMAC, 0, wanDst, hostIP, 17, []byte{9, 9, 9, 9}))
	if out == nil {
		t.Fatalf("WAN->LAN packet dropped (drops %v)", dp.Drops)
	}
	if meta.OutputIf != 0 {
		t.Fatalf("egress port %d, want LAN port 0", meta.OutputIf)
	}
	// bridged out tagged vlan 10, dst = host, src = BVI, TTL decremented
	if [6]byte(out[0:6]) != hostA || [6]byte(out[6:12]) != bviMAC {
		t.Fatalf("egress L2 = %x, want dst=host src=bvi", out[0:12])
	}
	if binary.BigEndian.Uint16(out[12:14]) != EtherTypeVlan || binary.BigEndian.Uint16(out[14:16]) != 10 {
		t.Fatalf("egress not tagged vlan 10: %x", out[12:16])
	}
	if out[18+8] != 63 {
		t.Fatalf("TTL %d, want 63", out[18+8])
	}
	if dp.L2.BviInject == 0 {
		t.Fatalf("no BVI inject recorded (stats %+v)", dp.L2)
	}
}

// TestIRBEgressACL: an egress ACL on the BVI filters traffic routed into the
// bridged LAN — the routed->bridged path applies it in bvi-output (which
// bypasses the acl-output node).
func TestIRBEgressACL(t *testing.T) {
	dp, bvi := irbHome(t, 10)
	// learn + resolve the LAN host (as in TestIRBRouteIn)
	inject(t, dp, 0, mkIP4(bviMAC, hostA, 10, hostIP, wanDst, 17, []byte{1}))
	dp.AddNeighborStatic(bvi, hostIP, hostA)
	dp.AddRouteV4(hostIP, 32, hostIP, bvi)
	// deny UDP toward the LAN, permit everything else
	dp.SetACL(ACLConfig{MaxIf: bvi, HasOut: true,
		Attach: map[uint16]ACLAttach{bvi: {Egress: []string{"lan-out"}}},
		Filters: []ACLSpec{{Name: "lan-out", HasDefault: true, DefaultPermit: true,
			Rules: []ACLRuleSpec{{Name: "no-udp", Proto: 17, Disp: ACLDeny}}}}})

	// a UDP packet routed toward the LAN host is dropped at the BVI egress
	drops := dp.Drops[ErrACLDeny]
	if out, _ := inject(t, dp, 2, mkIP4(wanMAC, wanNHMAC, 0, wanDst, hostIP, 17, []byte{9})); out != nil {
		t.Fatal("BVI egress ACL should have denied UDP into the LAN")
	}
	if dp.Drops[ErrACLDeny] != drops+1 {
		t.Fatalf("expected an ACL-deny drop, got %d", dp.Drops[ErrACLDeny]-drops)
	}
	// TCP is permitted by default → bridged to the host
	out, meta := inject(t, dp, 2, mkIP4(wanMAC, wanNHMAC, 0, wanDst, hostIP, 6, []byte{9}))
	if out == nil || meta.OutputIf != 0 {
		t.Fatalf("BVI egress ACL wrongly dropped permitted TCP (drops %v)", dp.Drops)
	}
}

// TestIRBBridgeStillBridges: with a BVI present, member-to-member traffic
// still switches at L2 (not routed), and the BVI is not a flood member.
func TestIRBBridgeStillBridges(t *testing.T) {
	dp, _ := irbHome(t, 0)
	pay := []byte{7, 7, 7, 7}
	// learn hostB on port 1, then hostA->hostB is a known L2 unicast
	injectAll(t, dp, 1, mkEthFrame(hostA, hostB, 0, 0x0800, pay))
	outs, metas := injectAll(t, dp, 0, mkEthFrame(hostB, hostA, 0, 0x0800, pay))
	if len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatalf("member-to-member not switched: %d copies", len(outs))
	}
	if !bytes.Equal(outs[0], mkEthFrame(hostB, hostA, 0, 0x0800, pay)) {
		t.Fatalf("bridged frame mutated: %x", outs[0])
	}
}
