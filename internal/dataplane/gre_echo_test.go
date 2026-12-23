package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// A ping of one of the router's own addresses that arrives through a GRE
// tunnel is answered through the same tunnel. A tunnel interface has no port,
// so the reply cannot go straight to tx as it does on an Ethernet interface:
// it used to, and tx indexed its per-port counters with 0xffff.

const greEchoKey = uint32(0x00c0ffee)

var (
	greEchoPayload = []byte("0123456789abcdefghijklmn") // 24 bytes after the id and sequence

	greEchoTunAddr4 = uint32(0x0aff0001) // 10.255.0.1, on the tunnel interface

	greEchoNoRoute4 = uint32(0xcb007107) // 203.0.113.7: the rigs have no route to it
	greEchoViaIf04  = uint32(0xc0a80105) // 192.168.1.5: a host route out of if0
)

func greEchoTunAddr6() IP6 { ip := mkIP6(0x2001, 0x0db8, 0xfe); ip[15] = 1; return ip } // on the tunnel interface
func greEchoIf0Addr6() IP6 { return mkIP6(0x2001, 0x0db8, 1) }                          // if0's address
func greEchoNoRoute6() IP6 { ip := mkIP6(0x2001, 0x0db8, 0x77); ip[15] = 7; return ip } // no route to it
func greEchoViaIf06() IP6  { ip := mkIP6(0x2001, 0x0db8, 1); ip[15] = 5; return ip }    // a host route out of if0

// greEchoReq4 is a bare IPv4 echo request, as it rides inside a tunnel.
func greEchoReq4(src, dst uint32, id, seq uint16) []byte {
	p := make([]byte, IPv4HeaderLen+8+len(greEchoPayload))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 9, protoICMP
	binary.BigEndian.PutUint32(p[12:16], src)
	binary.BigEndian.PutUint32(p[16:20], dst)
	binary.BigEndian.PutUint16(p[10:12], ChecksumIPv4(p[:IPv4HeaderLen]))
	icmp := p[IPv4HeaderLen:]
	icmp[0] = icmp4EchoReq
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], greEchoPayload)
	binary.BigEndian.PutUint16(icmp[2:4], ChecksumIPv4(icmp))
	return p
}

// greEchoReq6 is the IPv6 twin.
func greEchoReq6(src, dst IP6, id, seq uint16) []byte {
	p := make([]byte, IPv6HeaderLen+8+len(greEchoPayload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(8+len(greEchoPayload)))
	p[6], p[7] = protoICMPv6, 9
	copy(p[8:24], src[:])
	copy(p[24:40], dst[:])
	icmp := p[IPv6HeaderLen:]
	icmp[0] = icmp6EchoReq
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], greEchoPayload)
	putICMP6Checksum(p[:IPv6HeaderLen], icmp)
	return p
}

// checkGREEchoReply4 holds the inner packet of a reply against its request:
// the same packet turned around, with a TTL of 64 on the wire.
func checkGREEchoReply4(t *testing.T, got, req []byte) {
	t.Helper()
	if len(got) != len(req) {
		t.Fatalf("reply is %d bytes, the request was %d", len(got), len(req))
	}
	if got[0] != 0x45 || got[9] != protoICMP || !ChecksumValid(got[:IPv4HeaderLen]) {
		t.Fatalf("reply IPv4 header malformed: %x", got[:IPv4HeaderLen])
	}
	if int(binary.BigEndian.Uint16(got[2:4])) != len(got) {
		t.Fatalf("reply total length %d, want %d", binary.BigEndian.Uint16(got[2:4]), len(got))
	}
	if !bytes.Equal(got[12:16], req[16:20]) || !bytes.Equal(got[16:20], req[12:16]) {
		t.Fatalf("reply is %x -> %x, want the request's %x -> %x", got[12:16], got[16:20], req[16:20], req[12:16])
	}
	if got[8] != 64 {
		t.Fatalf("reply TTL on the wire = %d, want 64", got[8])
	}
	icmp, reqICMP := got[IPv4HeaderLen:], req[IPv4HeaderLen:]
	if icmp[0] != icmp4EchoReply || icmp[1] != 0 {
		t.Fatalf("ICMP type/code = %d/%d, want echo reply", icmp[0], icmp[1])
	}
	if !ChecksumValid(icmp) {
		t.Fatalf("ICMP checksum does not verify: %x", icmp)
	}
	if !bytes.Equal(icmp[4:], reqICMP[4:]) {
		t.Fatalf("identifier, sequence or payload changed:\n got  %x\n want %x", icmp[4:], reqICMP[4:])
	}
}

// checkGREEchoReply6 is the IPv6 twin: the ICMPv6 checksum covers the
// pseudo-header, so it also proves the addresses it was computed over.
func checkGREEchoReply6(t *testing.T, got, req []byte) {
	t.Helper()
	if len(got) != len(req) {
		t.Fatalf("reply is %d bytes, the request was %d", len(got), len(req))
	}
	if got[0]>>4 != 6 || got[6] != protoICMPv6 {
		t.Fatalf("reply IPv6 header malformed: %x", got[:IPv6HeaderLen])
	}
	if int(binary.BigEndian.Uint16(got[4:6])) != len(got)-IPv6HeaderLen {
		t.Fatalf("reply payload length %d, want %d", binary.BigEndian.Uint16(got[4:6]), len(got)-IPv6HeaderLen)
	}
	if !bytes.Equal(got[8:24], req[24:40]) || !bytes.Equal(got[24:40], req[8:24]) {
		t.Fatalf("reply is %x -> %x, want the request's %x -> %x", got[8:24], got[24:40], req[24:40], req[8:24])
	}
	if got[7] != 64 {
		t.Fatalf("reply hop limit on the wire = %d, want 64", got[7])
	}
	icmp, reqICMP := got[IPv6HeaderLen:], req[IPv6HeaderLen:]
	if icmp[0] != icmp6EchoReply || icmp[1] != 0 {
		t.Fatalf("ICMPv6 type/code = %d/%d, want echo reply", icmp[0], icmp[1])
	}
	if !icmp6ChecksumValid(got[:IPv6HeaderLen], icmp) {
		t.Fatalf("ICMPv6 checksum does not verify: %x", icmp)
	}
	if !bytes.Equal(icmp[4:], reqICMP[4:]) {
		t.Fatalf("identifier, sequence or payload changed:\n got  %x\n want %x", icmp[4:], reqICMP[4:])
	}
}

// checkOuterGREKeyed is checkOuterGRE for the keyed tunnel: the K bit and the
// key are in the header the reply leaves with.
func checkOuterGREKeyed(t *testing.T, out []byte, wantProto uint16) []byte {
	t.Helper()
	if [6]byte(out[0:6]) != greNbrMAC {
		t.Fatalf("outer dst MAC = %x, want the underlay next hop %x", out[0:6], greNbrMAC)
	}
	ip := out[EthHeaderLen:]
	if ip[0] != 0x45 || ip[9] != greProto || !ChecksumValid(ip[:IPv4HeaderLen]) {
		t.Fatalf("outer IP malformed: %x", ip[:IPv4HeaderLen])
	}
	if binary.BigEndian.Uint32(ip[12:16]) != greLocal || binary.BigEndian.Uint32(ip[16:20]) != greRemote {
		t.Fatalf("outer src/dst = %x -> %x, want %08x -> %08x", ip[12:16], ip[16:20], greLocal, greRemote)
	}
	if int(binary.BigEndian.Uint16(ip[2:4])) != len(out)-EthHeaderLen {
		t.Fatalf("outer IP total length %d != frame - L2 %d", binary.BigEndian.Uint16(ip[2:4]), len(out)-EthHeaderLen)
	}
	gre := ip[IPv4HeaderLen:]
	if f := binary.BigEndian.Uint16(gre[0:2]); f != 0x2000 {
		t.Fatalf("GRE flags = %#x, want the K bit 0x2000", f)
	}
	if got := binary.BigEndian.Uint16(gre[2:4]); got != wantProto {
		t.Fatalf("GRE proto type = %#x, want %#x", got, wantProto)
	}
	if k := binary.BigEndian.Uint32(gre[4:8]); k != greEchoKey {
		t.Fatalf("GRE key = %#x, want %#x", k, greEchoKey)
	}
	return gre[greHdrLen+4:]
}

// greEchoRig is one tunnel shape: how to build it, how a packet arrives
// through it, and what the outer header of a packet leaving through it is.
type greEchoRig struct {
	name   string
	build  func(t *testing.T) (*Dataplane, uint16)
	arrive func(inner []byte, proto uint16) []byte
	outer  func(t *testing.T, out []byte, proto uint16) []byte
}

var greEchoRigs = []greEchoRig{
	{"ipv4-underlay",
		func(t *testing.T) (*Dataplane, uint16) { return greRig(t) },
		greArrival, checkOuterGRE},
	{"ipv6-underlay",
		func(t *testing.T) (*Dataplane, uint16) { return gre6Rig(t) },
		gre6Arrival, checkOuterGRE6},
	{"ipv4-underlay-keyed",
		func(t *testing.T) (*Dataplane, uint16) {
			dp, tun := greKeyedRig(t, greEchoKey, nil)
			// The keyed rig is IPv4 only on if0: give it what the others have.
			dp.SetInterfaceAddr6(0, greEchoIf0Addr6())
			dp.AddNeighbor6Static(0, greEchoViaIf06(), greHostMAC)
			dp.AddRoute6(greEchoViaIf06(), 128, greEchoViaIf06(), 0)
			return dp, tun
		},
		func(inner []byte, proto uint16) []byte { return greArrivalKeyed(inner, proto, greEchoKey, true, -1) },
		checkOuterGREKeyed},
}

// greEchoBuild is the rig with an address of each family on the tunnel
// interface itself. Those two are synthetic: the configuration keeps a GRE
// interface unnumbered and refuses an address on one, so only a test can put
// them there. The dataplane answers for them all the same, and the case stays
// covered for the day a tunnel takes an address.
func greEchoBuild(t *testing.T, rig greEchoRig) *Dataplane {
	t.Helper()
	dp, tun := rig.build(t)
	dp.SetInterfaceAddr(tun, greEchoTunAddr4)
	dp.SetInterfaceAddr6(tun, greEchoTunAddr6())
	return dp
}

// greEchoPing sends one echo request through the tunnel and returns the inner
// packet of the reply. It asserts five things about how the reply left: out of
// the underlay port, from that port's MAC, with nothing dropped beside it, no
// buffer leaked, and the outer header the rig's tunnel writes. A panic in the
// graph is not asserted here: inject runs the graph on the test's goroutine
// with nothing to recover it, so it ends the test by itself. The counter of
// panics a worker recovered is read in the runner's test.
func greEchoPing(t *testing.T, dp *Dataplane, rig greEchoRig, req []byte, proto uint16) []byte {
	t.Helper()
	out, m := inject(t, dp, 1, rig.arrive(req, proto))
	if out == nil {
		t.Fatalf("no reply left the router: drops=%v", dp.Drops)
	}
	if m.OutputIf != 1 {
		t.Fatalf("reply left port %d, want 1 (the underlay)", m.OutputIf)
	}
	if [6]byte(out[6:12]) != greUnderlayMAC {
		t.Fatalf("outer src MAC = %x, want the underlay port's %x", out[6:12], greUnderlayMAC)
	}
	if dp.Drops != ([NumErrors]uint64{}) {
		t.Fatalf("the ping was answered and something was dropped as well: %v", dp.Drops)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak")
	}
	return rig.outer(t, out, proto)
}

// TestGREEchoReplyReturnsThroughTunnel: every inner family over every tunnel
// shape, to an address on the tunnel interface and to one on another
// interface, from a source the router has no route to and from one it routes
// out of a different interface. The reply is the request turned around, and
// it leaves through the tunnel in all of them: the responder answers on the
// interface the request arrived on, it does not look the source up.
func TestGREEchoReplyReturnsThroughTunnel(t *testing.T) {
	type target struct {
		name string
		v4   uint32
		v6   IP6
	}
	type source struct {
		name string
		v4   uint32
		v6   IP6
	}
	targets := []target{
		{"to-the-tunnel-address", greEchoTunAddr4, greEchoTunAddr6()},
		{"to-another-interface-address", ingressIP, greEchoIf0Addr6()},
	}
	sources := []source{
		{"source-has-no-return-route", greEchoNoRoute4, greEchoNoRoute6()},
		{"source-is-routed-out-of-another-interface", greEchoViaIf04, greEchoViaIf06()},
	}
	seq := uint16(0)
	for _, rig := range greEchoRigs {
		for _, tg := range targets {
			for _, src := range sources {
				seq++
				id, seq := 0xbeef-seq, seq
				t.Run(rig.name+"/ipv4-inner/"+tg.name+"/"+src.name, func(t *testing.T) {
					req := greEchoReq4(src.v4, tg.v4, id, seq)
					inner := greEchoPing(t, greEchoBuild(t, rig), rig, append([]byte(nil), req...), greProtoIPv4)
					checkGREEchoReply4(t, inner, req)
				})
				t.Run(rig.name+"/ipv6-inner/"+tg.name+"/"+src.name, func(t *testing.T) {
					req := greEchoReq6(src.v6, tg.v6, id, seq)
					inner := greEchoPing(t, greEchoBuild(t, rig), rig, append([]byte(nil), req...), greProtoIPv6)
					checkGREEchoReply6(t, inner, req)
				})
			}
		}
	}
}

// TestGREEchoSourcesAreWhatTheTestSays holds the two sources to what the
// cases above rely on: a packet from if0 to the first has no route, and one
// arriving through the tunnel for the second leaves on if0, not the tunnel.
// Without this a route added to a rig later would turn "no return route" into
// a case an ordinary lookup also passes.
func TestGREEchoSourcesAreWhatTheTestSays(t *testing.T) {
	for _, rig := range greEchoRigs {
		t.Run(rig.name, func(t *testing.T) {
			dp := greEchoBuild(t, rig)
			if out, _ := inject(t, dp, 0, innerV4(greEchoNoRoute4, 64, 8)); out != nil || dp.Drops[ErrNoRoute] != 1 {
				t.Fatalf("203.0.113.7 is routed (no-route drops = %d): the rig gained a route", dp.Drops[ErrNoRoute])
			}
			if out, _ := inject(t, dp, 0, innerV6(greEchoNoRoute6(), 64, 8)); out != nil || dp.Drops[ErrNoRoute] != 2 {
				t.Fatalf("2001:db8:77::7 is routed (no-route drops = %d): the rig gained a route", dp.Drops[ErrNoRoute])
			}
			out, m := inject(t, dp, 1, rig.arrive(bareV4(0x08080808, greEchoViaIf04, 64), greProtoIPv4))
			if out == nil || m.OutputIf != 0 {
				t.Fatalf("192.168.1.5 does not leave on if0 (port %d): %v", m.OutputIf, dp.Drops)
			}
			out, m = inject(t, dp, 1, rig.arrive(bareV6(greEchoViaIf06(), 64), greProtoIPv6))
			if out == nil || m.OutputIf != 0 {
				t.Fatalf("2001:db8:1::5 does not leave on if0 (port %d): %v", m.OutputIf, dp.Drops)
			}
		})
	}
}

// TestGREEchoRequestTTLOne: a request that arrives with a TTL of 1 is for the
// router and is answered. The reply's TTL is the router's own, so the tunnel's
// decrement on the way out has 65 to work on, never the request's 1.
func TestGREEchoRequestTTLOne(t *testing.T) {
	for _, rig := range greEchoRigs {
		t.Run(rig.name, func(t *testing.T) {
			req := greEchoReq4(greEchoNoRoute4, greEchoTunAddr4, 7, 1)
			req[8] = 1
			req[10], req[11] = 0, 0
			binary.BigEndian.PutUint16(req[10:12], ChecksumIPv4(req[:IPv4HeaderLen]))
			inner := greEchoPing(t, greEchoBuild(t, rig), rig, append([]byte(nil), req...), greProtoIPv4)
			checkGREEchoReply4(t, inner, req)

			req6 := greEchoReq6(greEchoNoRoute6(), greEchoTunAddr6(), 7, 1)
			req6[7] = 1
			inner = greEchoPing(t, greEchoBuild(t, rig), rig, append([]byte(nil), req6...), greProtoIPv6)
			checkGREEchoReply6(t, inner, req6)
		})
	}
}

// TestGREEchoOtherInterfacesKeepTTL: the extra one is for a tunnel only. A
// ping on an Ethernet interface of the same router is answered with 64, in
// both families.
func TestGREEchoOtherInterfacesKeepTTL(t *testing.T) {
	dp := greEchoBuild(t, greEchoRigs[0])
	req := mkEcho4(ingressIP, 42, 7)
	copy(req[0:6], greIf0MAC[:])
	out, m := inject(t, dp, 0, req)
	if out == nil || m.OutputIf != 0 {
		t.Fatalf("ping on if0 not answered on if0 (port %d): %v", m.OutputIf, dp.Drops)
	}
	if ip := out[EthHeaderLen:]; ip[8] != 64 || ip[IPv4HeaderLen] != icmp4EchoReply {
		t.Fatalf("reply on if0: TTL %d type %d, want 64 and an echo reply", ip[8], ip[IPv4HeaderLen])
	}

	req6 := mkEcho6(0, greEchoViaIf06(), greEchoIf0Addr6(), greHostMAC, greIf0MAC)
	out, m = inject(t, dp, 0, req6)
	if out == nil || m.OutputIf != 0 {
		t.Fatalf("IPv6 ping on if0 not answered on if0 (port %d): %v", m.OutputIf, dp.Drops)
	}
	if ip := out[EthHeaderLen:]; ip[7] != 64 || ip[IPv6HeaderLen] != icmp6EchoReply {
		t.Fatalf("IPv6 reply on if0: hop limit %d type %d, want 64 and an echo reply", ip[7], ip[IPv6HeaderLen])
	}
}

// A virtual address of a VRRP group on if0, which the router holds as master
// without owning it. A ping of one takes its own way through ip4-local and
// ip6-local, ahead of the ordinary responder, and chooses its arc there.
const greEchoVIP4 = uint32(0xc0a801fe) // 192.168.1.254

func greEchoVIP6() IP6 { ip := mkIP6(0x2001, 0x0db8, 1); ip[15] = 0xfe; return ip }

// greEchoVRRPBuild is greEchoBuild with the virtual router on if0, Active in
// both families, answering pings of its addresses or not.
func greEchoVRRPBuild(t *testing.T, rig greEchoRig, accept bool) *Dataplane {
	t.Helper()
	dp := greEchoBuild(t, rig)
	if !dp.SetVRRP(0, []VRRPGroup{
		{VRID: 7, Active: true, Accept: accept, Addrs4: []uint32{greEchoVIP4}},
		{VRID: 7, V6: true, Active: true, Accept: accept, Addrs6: []IP6{greEchoVIP6()}},
	}) {
		t.Fatal("SetVRRP refused if0")
	}
	return dp
}

// TestGREEchoVirtualAddressThroughTunnel: a ping of a VRRP virtual address
// that arrives through a GRE tunnel is answered through that tunnel, held to
// its request like any other, in both families and on every tunnel shape.
func TestGREEchoVirtualAddressThroughTunnel(t *testing.T) {
	for _, rig := range greEchoRigs {
		t.Run(rig.name+"/ipv4-inner", func(t *testing.T) {
			req := greEchoReq4(greEchoNoRoute4, greEchoVIP4, 0x1d, 3)
			inner := greEchoPing(t, greEchoVRRPBuild(t, rig, true), rig, append([]byte(nil), req...), greProtoIPv4)
			checkGREEchoReply4(t, inner, req)
		})
		t.Run(rig.name+"/ipv6-inner", func(t *testing.T) {
			req := greEchoReq6(greEchoNoRoute6(), greEchoVIP6(), 0x1d, 3)
			inner := greEchoPing(t, greEchoVRRPBuild(t, rig, true), rig, append([]byte(nil), req...), greProtoIPv6)
			checkGREEchoReply6(t, inner, req)
		})
	}
}

// TestGREEchoVirtualAddressNotAccepted: with accept off the same ping is not
// answered. It is dropped once, as addressed to a virtual address, and its
// buffer comes back. This is what tells the test above that the virtual
// router answered, and not an address the rig happens to hold.
func TestGREEchoVirtualAddressNotAccepted(t *testing.T) {
	for _, rig := range greEchoRigs {
		for _, tc := range []struct {
			name  string
			req   []byte
			proto uint16
		}{
			{"ipv4-inner", greEchoReq4(greEchoNoRoute4, greEchoVIP4, 0x1d, 3), greProtoIPv4},
			{"ipv6-inner", greEchoReq6(greEchoNoRoute6(), greEchoVIP6(), 0x1d, 3), greProtoIPv6},
		} {
			t.Run(rig.name+"/"+tc.name, func(t *testing.T) {
				dp := greEchoVRRPBuild(t, rig, false)
				out, _ := inject(t, dp, 1, rig.arrive(tc.req, tc.proto))
				if out != nil {
					t.Fatalf("a ping of a virtual address was answered with accept off: %x", out)
				}
				want := [NumErrors]uint64{}
				want[ErrVRRPAddress] = 1
				if dp.Drops != want {
					t.Fatalf("drops = %v, want one vrrp-address drop and nothing else", dp.Drops)
				}
				if dp.Pool.NumFree() != dp.Pool.Cap() {
					t.Fatal("buffer leak")
				}
			})
		}
	}
}
