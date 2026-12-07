package dataplane

import (
	"encoding/binary"
	"testing"
)

// IPv6-on-BVI regression tests, the v6 twin of the ARP-on-BVI path. Found on the
// wire (synthetic-e2e-tests/05-irb-bridging-l2): a BVI answered ARP for its own
// address (v4) but was completely deaf to IPv6 Neighbor Solicitation, so no host
// could resolve the gateway's v6 address and all IPv6 routing through an IRB was
// broken. The cause: nd-input generated the advertisement but sent it straight to
// tx (out the port-less BVI, port 0, untagged) instead of bridging it into the
// domain the way arp-input does. sendNS had the mirror gap on the resolve side.
var (
	gwV6   = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01) // BVI gateway
	lanV6  = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05) // a bridged host
	hostA6 = [6]byte{0x02, 0xaa, 0, 0, 0, 0x05}
)

// mkNSBridged is mkNS with the ethernet destination set to the target's
// solicited-node multicast MAC (33:33:ff:XX:XX:XX), as a real host sends it.
// mkNS via mkV6 hardcodes a unicast L2 dst, which would never trigger the L2
// flood + BVI punt that a multicast solicitation takes into a bridge domain.
func mkNSBridged(vlan uint16, src, target IP6, srcMAC [6]byte) []byte {
	p := mkNS(vlan, src, target, srcMAC)
	p[0], p[1], p[2] = 0x33, 0x33, 0xff
	p[3], p[4], p[5] = target[13], target[14], target[15]
	return p
}

// mkEcho6 builds an ICMPv6 echo request with explicit L2 addresses.
func mkEcho6(vlan uint16, src, dst IP6, srcMAC, dstMAC [6]byte) []byte {
	body := make([]byte, 16)
	body[0] = 128 // echo request
	binary.BigEndian.PutUint16(body[4:6], 0x1234)
	binary.BigEndian.PutUint16(body[6:8], 1)
	p := mkV6(vlan, src, dst, protoICMPv6, body, 64)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	return p
}

// TestIRBEcho6SecondBVI: an ICMPv6 echo request to a BVI's own address must be
// answered with a reply BRIDGED back into THAT BVI's domain (tagged, dst=solicitor,
// out a member of its own domain), not sent out the port-less BVI (port 0). ip4-local
// had this isBVI check; ip6-local did not, so v6 echo to a BVI only worked when port 0
// happened to sit on that BVI's domain. This rig has a SECOND BVI whose domain is
// port 1 (not port 0), reproducing the multi-bridge-domain wire failure (inter-vlan-irb).
func TestIRBEcho6SecondBVI(t *testing.T) {
	gw2V6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0x01)
	lan2V6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0x05)
	bvi2MAC := [6]byte{0x02, 0xbb, 0, 0, 0, 0x02}
	host2MAC := [6]byte{0x02, 0xcc, 0, 0, 0, 0x05}

	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	// bd 1: port 0 member + BVI1 (v6 gateway gwV6)
	dp.SetInterfaceL2Bridge(dp.AddInterface(0, 10), 1)
	bvi1 := dp.AddBVI(1, bviMAC)
	dp.BindInterfaceV6Fib(bvi1, 0)
	dp.SetInterfaceAddr6(bvi1, gwV6)
	dp.AddConnected6(mask6(gwV6, 64), 64, bvi1)
	// bd 2: port 1 member + BVI2 (v6 gateway gw2V6) — deliberately NOT port 0
	dp.SetInterfaceL2Bridge(dp.AddInterface(1, 20), 2)
	bvi2 := dp.AddBVI(2, bvi2MAC)
	dp.BindInterfaceV6Fib(bvi2, 0)
	dp.SetInterfaceAddr6(bvi2, gw2V6)
	dp.AddConnected6(mask6(gw2V6, 64), 64, bvi2)

	// echo to the SECOND BVI from a host on port 1 (bd 2)
	out, meta := inject(t, dp, 1, mkEcho6(20, lan2V6, gw2V6, host2MAC, bvi2MAC))
	if out == nil {
		t.Fatalf("echo request to the second BVI got no reply (drops %v)", dp.Drops)
	}
	if meta.OutputIf != 1 { // MUST egress bd2's member (port 1), not the port-less BVI (port 0)
		t.Fatalf("reply egress port %d, want bd2 member port 1 (the bug sent it out port 0)", meta.OutputIf)
	}
	if binary.BigEndian.Uint16(out[12:14]) != EtherTypeVlan || binary.BigEndian.Uint16(out[14:16]) != 20 {
		t.Fatalf("echo reply not bridged tagged vlan 20 into bd2: %x", out[12:16])
	}
	if [6]byte(out[0:6]) != host2MAC || [6]byte(out[6:12]) != bvi2MAC {
		t.Fatalf("reply L2 = %x, want dst=host2 src=bvi2", out[0:12])
	}
	l3 := EthHeaderLen + VlanTagLen
	if out[l3+6] != protoICMPv6 || out[l3+IPv6HeaderLen] != icmp6EchoReply {
		t.Fatalf("reply is not an ICMPv6 echo reply (type=%d)", out[l3+IPv6HeaderLen])
	}
}

// TestIRBRouteV6IntoSecondBVI: a routed IPv6 packet whose egress is a BVI must be
// bridged into THAT BVI's domain (ip6-rewrite -> bvi-output), not leaked out a raw
// port. rewriteArc only produced the BVI arc for IPv4 (guarded !a.V6), so routed v6
// into a bridge domain went straight to tx; it only "worked" when the BVI's port 0
// happened to be on its own domain. With a SECOND BVI (domain = port 1) the routed
// v6 packet egressed port 0 (wrong domain) — the inter-vlan-irb wire failure.
func TestIRBRouteV6IntoSecondBVI(t *testing.T) {
	gw2V6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0x01)
	host2V6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0x05)
	bvi2MAC := [6]byte{0x02, 0xbb, 0, 0, 0, 0x02}
	host2MAC := [6]byte{0x02, 0xcc, 0, 0, 0, 0x05}
	wanMAC6 := [6]byte{0x02, 0x0d, 0x57, 0, 0, 0x03}
	srcV6 := ip6(0x30, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07)

	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	// bd 1: port 0 + BVI1 (so the box has >1 BVI, and port 0 is NOT bd2)
	dp.SetInterfaceL2Bridge(dp.AddInterface(0, 10), 1)
	b1 := dp.AddBVI(1, bviMAC)
	dp.BindInterfaceV6Fib(b1, 0)
	dp.SetInterfaceAddr6(b1, gwV6)
	dp.AddConnected6(mask6(gwV6, 64), 64, b1)
	// bd 2: port 1 + BVI2, and a routed WAN on port 2 that forwards into bd2
	dp.SetInterfaceL2Bridge(dp.AddInterface(1, 20), 2)
	b2 := dp.AddBVI(2, bvi2MAC)
	dp.BindInterfaceV6Fib(b2, 0)
	dp.SetInterfaceAddr6(b2, gw2V6)
	dp.AddConnected6(mask6(gw2V6, 64), 64, b2)
	wan := dp.AddInterface(2, 0)
	dp.SetPortMAC(2, wanMAC6)
	dp.BindInterfaceV6Fib(wan, 0)
	dp.SetInterfaceAddr6(wan, srcV6)
	// learn host2's MAC in bd2, install the /128 route (unresolved), THEN resolve the
	// neighbor — the real order (route exists, ND resolves it through resolveAdjacency6).
	inject(t, dp, 1, mkV6(20, host2V6, gw2V6, 17, []byte{1}, 64)) // learn host2 MAC on port 1
	dp.AddRoute6(host2V6, 128, host2V6, b2)
	dp.AddNeighbor6Static(b2, host2V6, host2MAC)

	// a routed packet from the WAN toward host2 must bridge into bd2, out port 1
	out, meta := inject(t, dp, 2, mkV6(0, srcV6, host2V6, 17, []byte{9, 9, 9, 9}, 64))
	if out == nil {
		t.Fatalf("routed v6 into the second BVI's domain was dropped (drops %v)", dp.Drops)
	}
	if meta.OutputIf != 1 {
		t.Fatalf("egress port %d, want bd2 member port 1 (the bug leaked it out port 0)", meta.OutputIf)
	}
	if binary.BigEndian.Uint16(out[12:14]) != EtherTypeVlan || binary.BigEndian.Uint16(out[14:16]) != 20 {
		t.Fatalf("not bridged tagged vlan 20 into bd2: %x", out[12:16])
	}
	if [6]byte(out[0:6]) != host2MAC || [6]byte(out[6:12]) != bvi2MAC {
		t.Fatalf("egress L2 = %x, want dst=host2 src=bvi2 (v6 adjacency must source from the BVI MAC, not a port)", out[0:12])
	}
}

// irbHome6 adds an IPv6 gateway address + connected /64 to the BVI of irbHome.
func irbHome6(t *testing.T, vlan uint16) (dp *Dataplane, bvi uint16) {
	t.Helper()
	dp, bvi = irbHome(t, vlan)
	dp.BindInterfaceV6Fib(bvi, 0)
	dp.SetInterfaceAddr6(bvi, gwV6)
	dp.AddConnected6(mask6(gwV6, 64), 64, bvi)
	return
}

// TestIRBNeighborSolicitAnswered: an NS for the BVI's own v6 address, arriving
// from a bridged member, must be answered with an NA that is BRIDGED back into
// the domain (dst=host, src=BVI, tagged) — not sent untagged out the BVI's
// nonexistent port. This is exactly what was broken on the wire.
func TestIRBNeighborSolicitAnswered(t *testing.T) {
	dp, _ := irbHome6(t, 10)

	// the NS is multicast: it floods to the other member AND is punted to the BVI,
	// which answers. Collect every egress and find the NA bridged toward the host.
	outs, metas := injectAll(t, dp, 0, mkNSBridged(10, lanV6, gwV6, hostA6))
	l3 := EthHeaderLen + VlanTagLen
	var na []byte
	var naPort uint16 = 0xffff
	for i, o := range outs {
		if len(o) < l3+IPv6HeaderLen+24 {
			continue
		}
		if binary.BigEndian.Uint16(o[12:14]) != EtherTypeVlan { // must be tagged, not untagged out the BVI
			continue
		}
		if o[l3+6] == protoICMPv6 && o[l3+IPv6HeaderLen] == icmp6NeighAdv {
			na, naPort = o, metas[i].OutputIf
		}
	}
	if na == nil {
		t.Fatalf("NS for the BVI gateway was not answered with a bridged (tagged) NA (outs %d, drops %v)", len(outs), dp.Drops)
	}
	if naPort != 0 { // bridged toward the solicitor's member port, not the port-less BVI
		t.Fatalf("NA egressed port %d, want LAN member port 0", naPort)
	}
	if binary.BigEndian.Uint16(na[14:16]) != 10 {
		t.Fatalf("NA not tagged vlan 10: %x", na[12:16])
	}
	if [6]byte(na[0:6]) != hostA6 || [6]byte(na[6:12]) != bviMAC {
		t.Fatalf("NA L2 = %x, want dst=host src=bvi", na[0:12])
	}
	if [16]byte(na[l3+IPv6HeaderLen+8:l3+IPv6HeaderLen+24]) != gwV6 {
		t.Fatalf("NA target is not the BVI gateway address")
	}
}

// TestIRBNeighborSolicitSourced: resolving a bridged host's v6 next hop (a routed
// packet whose adjacency is incomplete) must FLOOD the NS into the domain, not
// emit it untagged out the BVI's port. Asserted via the on-wire solicitation.
func TestIRBNeighborSolicitSourced(t *testing.T) {
	dp, bvi := irbHome6(t, 10)
	// route a /128 to the bridged host via the BVI, adjacency unresolved
	dp.AddRoute6(lanV6, 128, lanV6, bvi)

	// a routed packet from the WAN toward the bridged host triggers ND resolution;
	// injectAll collects every frame the dataplane transmits, including the NS the
	// BVI floods into the domain.
	sol, _ := injectAll(t, dp, 2, mkV6(0, dstV6, lanV6, 17, []byte{9, 9, 9, 9}, 64))
	found := false
	for _, f := range sol {
		if len(f) < EthHeaderLen+VlanTagLen+IPv6HeaderLen+1 {
			continue
		}
		if binary.BigEndian.Uint16(f[12:14]) != EtherTypeVlan || binary.BigEndian.Uint16(f[14:16]) != 10 {
			continue
		}
		l3 := EthHeaderLen + VlanTagLen
		if f[l3+6] == protoICMPv6 && f[l3+IPv6HeaderLen] == icmp6NeighSol {
			found = true
		}
	}
	if !found {
		t.Fatalf("BVI did not flood a tagged Neighbor Solicitation into the domain for the bridged host")
	}
}
