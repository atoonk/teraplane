package dataplane

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"
)

// The VRRP test LAN. Port 0 is the LAN the virtual router serves
// (192.0.2.0/24, 2001:db8::/64), port 1 the way out (198.51.100.0/24,
// 2001:db8:1::/64). The router's own LAN address is .2; the virtual router's
// is .1.
const (
	vrOwn  = 0xc0000202 // 192.0.2.2: the router's own LAN address
	vrVIP  = 0xc0000201 // 192.0.2.1: the virtual router's
	vrHost = 0xc0000209 // 192.0.2.9: a host on the LAN
	vrUp   = 0xc6336401 // 198.51.100.1: the router's uplink address
	vrFar  = 0xc6336402 // 198.51.100.2: the next router
	vrVRID = 7
)

var (
	vrIfMAC   = [6]byte{0x02, 0x0d, 0x57, 0, 0, 0x01}
	vrUpMAC   = [6]byte{0x02, 0x0d, 0x57, 0, 0, 0x02}
	vrHostMAC = [6]byte{0x02, 0xaa, 0, 0, 0, 0x09}
	vrFarMAC  = [6]byte{0x02, 0xbb, 0, 0, 0, 0x02}

	vrOwn6    = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02)
	vrVIP6    = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	vrHost6   = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)
	vrUp6     = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	vrFar6    = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02)
	vrVLL6    = ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x02, vrVRID)
	vrHostLL6 = ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)

	vrMAC4 = [6]byte{0x00, 0x00, 0x5e, 0x00, 0x01, vrVRID}
	vrMAC6 = [6]byte{0x00, 0x00, 0x5e, 0x00, 0x02, vrVRID}
)

// vrrpRig builds the two-port router. It fails the test if a buffer is still
// held when the test ends: every path VRRP adds either sends or frees.
func vrrpRig(t *testing.T) *Dataplane {
	t.Helper()
	strictMAC(t)
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetPortMAC(0, vrIfMAC)
	dp.SetPortMAC(1, vrUpMAC)
	dp.SetInterfaceAddr(0, vrOwn)
	dp.AddConnectedV4(0xc0000200, 24, 0)
	dp.SetInterfaceAddr6(0, vrOwn6)
	dp.AddConnected6(mask6(vrOwn6, 64), 64, 0)
	if _, ok := dp.SetInterfaceLinkLocal6(0); !ok {
		t.Fatal("no link-local on port 0")
	}
	dp.SetInterfaceAddr(1, vrUp)
	dp.AddConnectedV4(0xc6336400, 24, 1)
	dp.SetInterfaceAddr6(1, vrUp6)
	dp.AddConnected6(mask6(vrUp6, 64), 64, 1)
	dp.AddNeighborStatic(0, vrHost, vrHostMAC)
	dp.AddNeighborStatic(1, vrFar, vrFarMAC)
	dp.AddNeighbor6Static(0, vrHost6, vrHostMAC)
	dp.AddNeighbor6Static(1, vrFar6, vrFarMAC)
	free := dp.Pool.NumFree()
	t.Cleanup(func() {
		if got := dp.Pool.NumFree(); got != free {
			t.Errorf("buffers leaked: %d free, %d before the test", got, free)
		}
	})
	return dp
}

func vrGroup4(active bool) VRRPGroup {
	return VRRPGroup{VRID: vrVRID, Active: active, Accept: true, Addrs4: []uint32{vrVIP}}
}

func vrGroup6(active bool) VRRPGroup {
	return VRRPGroup{VRID: vrVRID, V6: true, Active: active, Accept: true, Addrs6: []IP6{vrVLL6, vrVIP6}}
}

// vrSetBoth puts the virtual router on port 0 in both families.
func vrSetBoth(t *testing.T, dp *Dataplane, active bool) {
	t.Helper()
	if !dp.SetVRRP(0, []VRRPGroup{vrGroup4(active), vrGroup6(active)}) {
		t.Fatal("SetVRRP refused port 0")
	}
}

// vrPath is one of the two receive paths: both must make the same decisions.
type vrPath struct {
	name string
	send func(t *testing.T, dp *Dataplane, port uint16, pkt []byte) []byte
}

var vrPaths = []vrPath{
	{"vector", func(t *testing.T, dp *Dataplane, port uint16, pkt []byte) []byte {
		t.Helper()
		out, _ := inject(t, dp, port, pkt)
		return out
	}},
	{"scalar", func(t *testing.T, dp *Dataplane, port uint16, pkt []byte) (out []byte) {
		t.Helper()
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Fatal("pool exhausted")
		}
		copy(dp.Pool.Data(id)[Headroom:], pkt)
		dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), port)
		dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { out = append([]byte(nil), b...) }
		dp.forwardOne(id, nil)
		dp.RunPending()
		dp.TxHook = nil
		return out
	}},
}

// vrOwnTx runs fn and returns the frames the router sent of its own accord.
func vrOwnTx(dp *Dataplane, fn func()) (outs [][]byte) {
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) { outs = append(outs, append([]byte(nil), b...)) }
	fn()
	dp.RunPending()
	dp.TxHook = nil
	return outs
}

// vrFwd4 is a packet from the LAN host to the far router, addressed to dst at
// layer 2: what a host sends its default gateway.
func vrFwd4(dst [6]byte) []byte {
	return mkIP4(dst, vrHostMAC, 0, vrHost, vrFar, protoUDP, make([]byte, 8))
}

func vrFwd6(dst [6]byte) []byte {
	p := mkV6(0, vrHost6, vrFar6, protoUDP, make([]byte, 8), 64)
	copy(p[0:6], dst[:])
	copy(p[6:12], vrHostMAC[:])
	return p
}

func vrForwarded(out []byte) bool { return out != nil && [6]byte(out[0:6]) == vrFarMAC }

// A frame addressed to a virtual router MAC is taken only while this router
// is the Active Router of that virtual router, in that family. A switch
// floods such a frame to every port until it has learned the MAC, and a
// Backup that routed its copy would deliver every packet twice.
func TestVRRPVirtualMACOnlyWhileActive(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			drops := func() uint64 { return dp.Drops[ErrVRRPNotActive] }

			// No virtual router here: a virtual MAC is somebody else's MAC.
			if out := path.send(t, dp, 0, vrFwd4(vrMAC4)); out != nil || dp.Drops[ErrNotOurMAC] != 1 {
				t.Fatalf("an interface without vrrp took a frame to a virtual MAC: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, vrFwd4(vrIfMAC)); !vrForwarded(out) {
				t.Fatalf("a frame to the interface MAC was not routed: %v", dropNames(dp))
			}

			// Backup in both families.
			vrSetBoth(t, dp, false)
			rx := dp.RxPerIf[0]
			if out := path.send(t, dp, 0, vrFwd4(vrMAC4)); out != nil {
				t.Fatal("a Backup routed an IPv4 frame addressed to the virtual MAC")
			}
			if out := path.send(t, dp, 0, vrFwd6(vrMAC6)); out != nil {
				t.Fatal("a Backup routed an IPv6 frame addressed to the virtual MAC")
			}
			if drops() != 2 {
				t.Fatalf("vrrp-not-active = %d, want 2 (%v)", drops(), dropNames(dp))
			}
			if got := dp.RxPerIf[0] - rx; got != 2 {
				t.Fatalf("the dropped frames were counted as %d received on the interface, want 2", got)
			}
			// A Backup still routes what is addressed to its own MAC.
			if out := path.send(t, dp, 0, vrFwd4(vrIfMAC)); !vrForwarded(out) {
				t.Fatalf("a Backup dropped a frame addressed to its own MAC: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, vrFwd6(vrIfMAC)); !vrForwarded(out) {
				t.Fatalf("a Backup dropped an IPv6 frame addressed to its own MAC: %v", dropNames(dp))
			}
			// An ARP request sent to the virtual MAC (a host refreshing its
			// entry) is not the Backup's to answer either.
			before := drops()
			if out := path.send(t, dp, 0, mkArp(0, arpOpRequest, vrHostMAC, vrHost, vrVIP, vrMAC4)); out != nil {
				t.Fatal("a Backup answered an ARP request sent to the virtual MAC")
			}
			if drops() != before+1 {
				t.Fatalf("the ARP request was not dropped as vrrp-not-active: %v", dropNames(dp))
			}

			// Active for IPv4 only.
			dp.SetVRRP(0, []VRRPGroup{vrGroup4(true), vrGroup6(false)})
			before = drops()
			if out := path.send(t, dp, 0, vrFwd4(vrMAC4)); !vrForwarded(out) {
				t.Fatalf("the Active Router dropped a frame to its virtual MAC: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, vrFwd6(vrMAC6)); out != nil {
				t.Fatal("Active for IPv4 only, yet a frame to the IPv6 virtual MAC was routed")
			}
			// Another virtual router's MAC, in the same and in another word
			// of the bitmap.
			for _, vrid := range []uint8{vrVRID + 1, vrVRID + 64, vrVRID + 128} {
				if out := path.send(t, dp, 0, vrFwd4(vrrpMAC(false, vrid))); out != nil {
					t.Fatalf("a frame to virtual router %d's MAC was routed; only %d is here", vrid, vrVRID)
				}
			}
			if got := drops() - before; got != 4 {
				t.Fatalf("vrrp-not-active grew by %d, want 4", got)
			}

			// Active for IPv6 only, and for a high virtual router id.
			hi := VRRPGroup{VRID: 200, Active: true, Addrs4: []uint32{0xc00002c8}}
			dp.SetVRRP(0, []VRRPGroup{vrGroup4(false), vrGroup6(true), hi})
			if out := path.send(t, dp, 0, vrFwd6(vrMAC6)); !vrForwarded(out) {
				t.Fatalf("the Active Router dropped an IPv6 frame to its virtual MAC: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, vrFwd4(vrMAC4)); out != nil {
				t.Fatal("Active for IPv6 only, yet a frame to the IPv4 virtual MAC was routed")
			}
			if out := path.send(t, dp, 0, vrFwd4(vrrpMAC(false, 200))); !vrForwarded(out) {
				t.Fatalf("Active for virtual router 200, yet its MAC was refused: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, vrFwd4(vrrpMAC(false, 200-64))); out != nil {
				t.Fatal("Active for virtual router 200, and 136's MAC was taken too")
			}

			// A virtual router belongs to its interface: on the uplink, which
			// has none, the same MAC is somebody else's.
			back := func(dst [6]byte) []byte {
				return mkIP4(dst, vrFarMAC, 0, vrFar, vrHost, protoUDP, make([]byte, 8))
			}
			notOurs := dp.Drops[ErrNotOurMAC]
			if out := path.send(t, dp, 1, back(vrMAC4)); out != nil || dp.Drops[ErrNotOurMAC] != notOurs+1 {
				t.Fatalf("the interface without vrrp took a virtual MAC: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 1, back(vrUpMAC)); out == nil || [6]byte(out[0:6]) != vrHostMAC {
				t.Fatalf("the interface without vrrp did not route a frame to its own MAC: %v", dropNames(dp))
			}

			// Gone again: the MAC is nobody's here.
			dp.SetVRRP(0, nil)
			notOurs = dp.Drops[ErrNotOurMAC]
			if out := path.send(t, dp, 0, vrFwd4(vrMAC4)); out != nil || dp.Drops[ErrNotOurMAC] != notOurs+1 {
				t.Fatal("the virtual MAC outlived the virtual router")
			}
		})
	}
}

type vrSink struct {
	ifs   []uint16
	pkts  [][]byte
	other [][]byte // VRRPOtherPacket: VRIDs not configured on the interface
}

func (s *vrSink) VRRPPacket(ifID uint16, l3 []byte) {
	s.ifs = append(s.ifs, ifID)
	s.pkts = append(s.pkts, append([]byte(nil), l3...))
}

func (s *vrSink) VRRPOtherPacket(ifID uint16, l3 []byte) {
	s.other = append(s.other, append([]byte(nil), l3...))
}

func vrAdvert4(vlan uint16) []byte {
	body := []byte{0x31, vrVRID, 100, 1, 0, 100, 0, 0, 192, 0, 2, 1}
	return mkIP4([6]byte{0x01, 0x00, 0x5e, 0x00, 0x00, 0x12}, vrMAC4, vlan, 0xc0000203, 0xe0000012, protoVRRP, body)
}

func vrAdvert6(vlan uint16) []byte {
	body := make([]byte, 8+16)
	body[0], body[1], body[2], body[3], body[5] = 0x31, vrVRID, 100, 1, 100
	copy(body[8:], vrVLL6[:])
	src := ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03)
	dst := ip6(0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12)
	p := mkV6(vlan, src, dst, protoVRRP, body, 255)
	copy(p[0:6], []byte{0x33, 0x33, 0x00, 0x00, 0x00, 0x12})
	copy(p[6:12], vrMAC6[:])
	return p
}

// An advertisement arriving on an interface with a virtual router goes to the
// sink, whole from the IP header on, and nowhere else. On any other interface
// it is none of VRRP's business.
func TestVRRPAdvertisementsReachTheSink(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sub := dp.AddInterface(0, 100)
			sink := &vrSink{}
			dp.SetVRRPSink(sink)

			// No virtual router yet: nothing is captured.
			path.send(t, dp, 0, vrAdvert4(0))
			path.send(t, dp, 0, vrAdvert6(0))
			if len(sink.pkts) != 0 {
				t.Fatalf("%d advertisements captured on an interface without vrrp", len(sink.pkts))
			}

			vrSetBoth(t, dp, false)
			dp.SetVRRP(sub, []VRRPGroup{vrGroup4(false), vrGroup6(false)})
			consumed := dp.Drops[ErrLocalConsumed]
			cases := []struct {
				name string
				pkt  []byte
				ifID uint16
				l3   int
			}{
				{"IPv4", vrAdvert4(0), 0, EthHeaderLen},
				{"IPv6", vrAdvert6(0), 0, EthHeaderLen},
				{"IPv4 on a VLAN", vrAdvert4(100), sub, EthHeaderLen + VlanTagLen},
				{"IPv6 on a VLAN", vrAdvert6(100), sub, EthHeaderLen + VlanTagLen},
			}
			for i, c := range cases {
				if out := path.send(t, dp, 0, c.pkt); out != nil {
					t.Fatalf("%s: the advertisement was sent on (%d bytes)", c.name, len(out))
				}
				if len(sink.pkts) != i+1 {
					t.Fatalf("%s: not captured (%v)", c.name, dropNames(dp))
				}
				if sink.ifs[i] != c.ifID {
					t.Fatalf("%s: captured on interface %d, want %d", c.name, sink.ifs[i], c.ifID)
				}
				if !bytes.Equal(sink.pkts[i], c.pkt[c.l3:]) {
					t.Fatalf("%s: the sink did not get the packet from its IP header:\n got %x\nwant %x", c.name, sink.pkts[i], c.pkt[c.l3:])
				}
			}
			if got := dp.Drops[ErrLocalConsumed] - consumed; got != uint64(len(cases)) {
				t.Fatalf("local-consumed grew by %d, want %d (%v)", got, len(cases), dropNames(dp))
			}

			// The uplink has no virtual router: not captured there.
			n := len(sink.pkts)
			path.send(t, dp, 1, vrAdvert4(0))
			path.send(t, dp, 1, vrAdvert6(0))
			if len(sink.pkts) != n {
				t.Fatal("an advertisement was captured on an interface without vrrp")
			}

			// Another group's advertisement, a VRID not configured here, is
			// handed over as another's: it must not count against what the
			// interface's own virtual routers need to hear.
			other4 := vrAdvert4(0)
			other4[EthHeaderLen+20+1] = vrVRID + 1
			other6 := vrAdvert6(0)
			other6[EthHeaderLen+IPv6HeaderLen+1] = vrVRID + 1
			path.send(t, dp, 0, other4)
			path.send(t, dp, 0, other6)
			if len(sink.pkts) != n || len(sink.other) != 2 {
				t.Fatalf("another group's advertisements: %d taken as the interface's own, %d as another's; want 0 and 2",
					len(sink.pkts)-n, len(sink.other))
			}
			if !bytes.Equal(sink.other[0], other4[EthHeaderLen:]) || !bytes.Equal(sink.other[1], other6[EthHeaderLen:]) {
				t.Fatal("another group's advertisement was not handed over from its IP header")
			}

			// A frame too short to hold the IP header is not handed over as
			// if it were an advertisement.
			short4 := vrAdvert4(0)[:EthHeaderLen+12]
			short6 := vrAdvert6(0)[:EthHeaderLen+12]
			path.send(t, dp, 0, short4)
			path.send(t, dp, 0, short6)
			if len(sink.pkts) != n || len(sink.other) != 2 {
				t.Fatal("a truncated header reached the sink")
			}

			// Anything else on the interface is left alone.
			if out := path.send(t, dp, 0, vrFwd4(vrIfMAC)); !vrForwarded(out) {
				t.Fatalf("ordinary traffic stopped on an interface with vrrp: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, vrFwd6(vrIfMAC)); !vrForwarded(out) {
				t.Fatalf("ordinary IPv6 traffic stopped on an interface with vrrp: %v", dropNames(dp))
			}
			if len(sink.pkts) != n {
				t.Fatal("ordinary traffic reached the sink")
			}

			// Without a sink the advertisement is still consumed.
			dp.SetVRRPSink(nil)
			consumed = dp.Drops[ErrLocalConsumed]
			if out := path.send(t, dp, 0, vrAdvert4(0)); out != nil {
				t.Fatal("an advertisement was sent on with no sink attached")
			}
			if dp.Drops[ErrLocalConsumed] != consumed+1 {
				t.Fatalf("an advertisement with no sink attached was not consumed: %v", dropNames(dp))
			}
		})
	}
}

// Protocol 112 to anything but the VRRP group address is a host's traffic
// through the router. It is forwarded like the UDP packet beside it, on a
// Backup and on the Active Router, and the protocol never sees it.
func TestVRRPTransitProtocol112IsForwarded(t *testing.T) {
	for _, path := range vrPaths {
		for _, active := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/active=%v", path.name, active), func(t *testing.T) {
				dp := vrrpRig(t)
				sink := &vrSink{}
				dp.SetVRRPSink(sink)
				vrSetBoth(t, dp, active)
				consumed := dp.Drops[ErrLocalConsumed]

				p4 := mkIP4(vrIfMAC, vrHostMAC, 0, vrHost, vrFar, protoVRRP, make([]byte, 8))
				if out := path.send(t, dp, 0, p4); !vrForwarded(out) {
					t.Errorf("IPv4 protocol 112 for a far host was not forwarded: %v", dropNames(dp))
				}
				p6 := mkV6(0, vrHost6, vrFar6, protoVRRP, make([]byte, 8), 64)
				copy(p6[0:6], vrIfMAC[:])
				copy(p6[6:12], vrHostMAC[:])
				if out := path.send(t, dp, 0, p6); !vrForwarded(out) {
					t.Errorf("IPv6 protocol 112 for a far host was not forwarded: %v", dropNames(dp))
				}
				if len(sink.pkts) != 0 || dp.Drops[ErrLocalConsumed] != consumed {
					t.Errorf("transit protocol 112 reached the protocol: %d packets, %d consumed",
						len(sink.pkts), dp.Drops[ErrLocalConsumed]-consumed)
				}

				// The real thing still does.
				path.send(t, dp, 0, vrAdvert4(0))
				path.send(t, dp, 0, vrAdvert6(0))
				if len(sink.pkts) != 2 {
					t.Errorf("%d advertisements reached the protocol, want 2", len(sink.pkts))
				}
			})
		}
	}
}

func vrLocal4(dp *Dataplane, ip uint32) bool {
	ai := dp.v4Fibs[0].Lookup(ip)
	return ai != 0 && dp.Adj[ai].Kind == AdjLocal
}

func vrLocal6(dp *Dataplane, ip IP6) (ifID uint16, ok bool) {
	ai := dp.v6Fibs[0].Lookup(&ip)
	if ai == 0 || dp.Adj[ai].Kind != AdjLocal {
		return 0, false
	}
	return dp.Adj[ai].IfID, true
}

// The virtual addresses are on the interface exactly while the router is the
// Active Router, each with its local route; an address the interface holds
// anyway (the owner's) is never VRRP's to take off.
func TestVRRPAddressesFollowTheState(t *testing.T) {
	dp := vrrpRig(t)
	has := func() (v4, vip6, vll6 bool) {
		a4, a6 := dp.InterfaceAddrs(0)
		return has4(a4, vrVIP), has6(a6, vrVIP6), has6(a6, vrVLL6)
	}
	check := func(when string, want bool) {
		t.Helper()
		v4, vip6, vll6 := has()
		_, l6 := vrLocal6(dp, vrVIP6)
		_, lll := vrLocal6(dp, vrVLL6)
		if v4 != want || vip6 != want || vll6 != want {
			t.Fatalf("%s: virtual addresses on the interface: %v %v %v, want all %v", when, v4, vip6, vll6, want)
		}
		if vrLocal4(dp, vrVIP) != want || l6 != want || lll != want {
			t.Fatalf("%s: local routes for the virtual addresses: %v %v %v, want all %v", when, vrLocal4(dp, vrVIP), l6, lll, want)
		}
		// The router's own addresses never move.
		a4, a6 := dp.InterfaceAddrs(0)
		if !has4(a4, vrOwn) || !has6(a6, vrOwn6) || !vrLocal4(dp, vrOwn) {
			t.Fatalf("%s: the router's own address is gone", when)
		}
	}

	if dp.hasVRRP {
		t.Fatal("hasVRRP before any virtual router")
	}
	vrSetBoth(t, dp, false)
	check("backup", false)
	if !dp.hasVRRP {
		t.Fatal("hasVRRP not set")
	}
	if got := dp.VRRPGroups(0); len(got) != 2 || got[0].VRID != vrVRID || got[1].V6 != true {
		t.Fatalf("VRRPGroups = %+v", got)
	}
	vrSetBoth(t, dp, true)
	check("active", true)
	vrSetBoth(t, dp, true) // again: nothing doubles
	check("active, set twice", true)
	if a4, a6 := dp.InterfaceAddrs(0); len(a4) != 2 || len(a6) != 4 {
		t.Fatalf("addresses after a repeated SetVRRP: %x %x", a4, a6)
	}
	vrSetBoth(t, dp, false)
	check("backup again", false)
	// The subnet route is what the virtual address resolves by again.
	if ai := dp.v4Fibs[0].Lookup(vrVIP); ai == 0 {
		t.Fatal("no route for the virtual address after stepping down: the connected route went with it")
	}
	if ai := dp.v6Fibs[0].Lookup(&vrVIP6); ai == 0 {
		t.Fatal("no IPv6 route for the virtual address after stepping down")
	}

	// One family at a time.
	dp.SetVRRP(0, []VRRPGroup{vrGroup4(true), vrGroup6(false)})
	if v4, vip6, vll6 := has(); !v4 || vip6 || vll6 {
		t.Fatalf("active for IPv4 only: %v %v %v", v4, vip6, vll6)
	}
	dp.SetVRRP(0, []VRRPGroup{vrGroup4(false), vrGroup6(true)})
	if v4, vip6, vll6 := has(); v4 || !vip6 || !vll6 {
		t.Fatalf("active for IPv6 only: %v %v %v", v4, vip6, vll6)
	}

	// An address that leaves the group leaves the interface; one that stays,
	// stays.
	two := vrGroup4(true)
	two.Addrs4 = []uint32{vrVIP, vrVIP + 0x63}
	dp.SetVRRP(0, []VRRPGroup{two})
	if a4, _ := dp.InterfaceAddrs(0); !has4(a4, vrVIP) || !has4(a4, vrVIP+0x63) {
		t.Fatalf("two virtual addresses: %x", a4)
	}
	dp.SetVRRP(0, []VRRPGroup{vrGroup4(true)})
	if a4, _ := dp.InterfaceAddrs(0); !has4(a4, vrVIP) || has4(a4, vrVIP+0x63) || vrLocal4(dp, vrVIP+0x63) {
		t.Fatalf("the address taken out of the group is still there: %x", a4)
	}
	if !vrLocal4(dp, vrVIP) {
		t.Fatal("the address that stayed in the group lost its local route")
	}

	// Removing the virtual router takes its addresses along.
	dp.SetVRRP(0, nil)
	check("removed", false)
	if dp.hasVRRP || dp.VRRPGroups(0) != nil {
		t.Fatal("the virtual router is still there after its removal")
	}

	// The owner: the address is the interface's own, before and after.
	owner := VRRPGroup{VRID: vrVRID, Active: true, Owner: true, Addrs4: []uint32{vrOwn}}
	owner6 := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Owner: true, Addrs6: []IP6{vrOwn6}}
	dp.SetVRRP(0, []VRRPGroup{owner, owner6})
	owner.Active, owner6.Active = false, false
	dp.SetVRRP(0, []VRRPGroup{owner, owner6})
	check("owner stopped", false)
	dp.SetVRRP(0, nil)
	check("owner removed", false)
	// And a group that claims an address the interface already holds, without
	// being marked the owner, does not get to remove it either.
	wrong := VRRPGroup{VRID: vrVRID, Active: true, Addrs4: []uint32{vrOwn}}
	wrong6 := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Addrs6: []IP6{vrOwn6}}
	dp.SetVRRP(0, []VRRPGroup{wrong, wrong6})
	dp.SetVRRP(0, nil)
	check("a group over the interface's own address", false)

	// A router that is Active for an address and is then made its owner: the
	// address VRRP put on the interface is the interface's own from then on.
	// It stays when the group says so, and when the virtual router goes,
	// whether the owner was running at that moment or not.
	for _, running := range []bool{true, false} {
		vrSetBoth(t, dp, true)
		mine, mine6 := vrGroup4(running), vrGroup6(running)
		mine.Owner, mine6.Owner = true, true
		dp.SetVRRP(0, []VRRPGroup{mine, mine6})
		check(fmt.Sprintf("made the owner (running %v)", running), true)
		dp.SetVRRP(0, nil)
		check(fmt.Sprintf("the new owner's virtual router removed (running %v)", running), true)
		dp.vrrpDelAddr4(0, vrVIP)
		for _, ip := range []IP6{vrVIP6, vrVLL6} {
			dp.RemoveInterfaceAddr6(0, ip, 128)
		}
		check("the addresses taken off again", false)
	}

	// hasVRRP follows the last interface to have one.
	dp.SetVRRP(0, []VRRPGroup{vrGroup4(false)})
	dp.SetVRRP(1, []VRRPGroup{{VRID: 9, Addrs4: []uint32{vrUp + 0x10}}})
	dp.SetVRRP(0, nil)
	if !dp.hasVRRP {
		t.Fatal("hasVRRP cleared while the uplink still has a virtual router")
	}
	dp.SetVRRP(1, nil)
	if dp.hasVRRP {
		t.Fatal("hasVRRP still set with no virtual router left")
	}

	if dp.SetVRRP(999, []VRRPGroup{vrGroup4(true)}) {
		t.Fatal("SetVRRP accepted an interface that does not exist")
	}

	// The caller's slices are not kept.
	g := vrGroup4(true)
	dp.SetVRRP(0, []VRRPGroup{g})
	g.Addrs4[0] = 0x01020304
	if got := dp.VRRPGroups(0); got[0].Addrs4[0] != vrVIP {
		t.Fatal("SetVRRP kept the caller's address slice")
	}
	dp.SetVRRP(0, nil)
}

// The same virtual router id on two VLANs gives both the same link-local
// virtual address, and one local route between them. Each interface must
// answer for it while it is Active there, whatever the other does.
func TestVRRPLinkLocalSharedByTwoInterfaces(t *testing.T) {
	dp := vrrpRig(t)
	a := dp.AddInterface(0, 10)
	b := dp.AddInterface(0, 20)
	g := []VRRPGroup{vrGroup6(true)}
	ns := func(vlan uint16) []byte { return mkNS(vlan, vrHostLL6, vrVLL6, vrHostMAC) }
	answers := func(vlan uint16) bool {
		out, _ := inject(t, dp, 0, ns(vlan))
		return out != nil && out[EthHeaderLen+VlanTagLen+IPv6HeaderLen] == icmp6NeighAdv
	}
	ping := func(vlan uint16) bool {
		out, _ := inject(t, dp, 0, mkEcho6(vlan, vrHostLL6, vrVLL6, vrHostMAC, vrMAC6))
		return out != nil && out[EthHeaderLen+VlanTagLen+IPv6HeaderLen] == icmp6EchoReply
	}

	dp.SetVRRP(a, g)
	dp.SetVRRP(b, g)
	if !answers(10) || !answers(20) || !ping(10) || !ping(20) {
		t.Fatalf("both Active: %v %v %v %v", answers(10), answers(20), ping(10), ping(20))
	}
	// The first to hold the address steps down: the second still answers.
	dp.SetVRRP(a, []VRRPGroup{vrGroup6(false)})
	if answers(10) || ping(10) {
		t.Fatal("the Backup interface still answers for the link-local virtual address")
	}
	if !answers(20) || !ping(20) {
		t.Fatalf("the other interface lost the shared link-local: %v", dropNames(dp))
	}
	if ifID, ok := vrLocal6(dp, vrVLL6); !ok || ifID != b {
		t.Fatalf("the local route names interface %d (ok=%v), want %d", ifID, ok, b)
	}
	// What the other interface does to a ping is its own choice too.
	quiet := vrGroup6(true)
	quiet.Accept = false
	dp.SetVRRP(a, g)
	dp.SetVRRP(b, []VRRPGroup{quiet})
	if !ping(10) {
		t.Fatalf("the accepting interface dropped a ping: %v", dropNames(dp))
	}
	if ping(20) {
		t.Fatal("the interface with accept off answered a ping, by the other interface's setting")
	}
	dp.SetVRRP(a, nil)
	dp.SetVRRP(b, nil)
	if _, ok := vrLocal6(dp, vrVLL6); ok {
		t.Fatal("the link-local virtual address outlived both virtual routers")
	}
}

// arpFields returns the interesting fields of an ARP frame.
func vrArp(t *testing.T, out []byte) (ethSrc, senderMAC [6]byte, op uint16, senderIP, targetIP uint32) {
	t.Helper()
	if len(out) < EthHeaderLen+arpPktLen || binary.BigEndian.Uint16(out[12:14]) != etherTypeARP {
		t.Fatalf("not an ARP frame: %x", out)
	}
	a := out[EthHeaderLen:]
	return [6]byte(out[6:12]), [6]byte(a[8:14]), binary.BigEndian.Uint16(a[6:8]),
		binary.BigEndian.Uint32(a[14:18]), binary.BigEndian.Uint32(a[24:28])
}

// A virtual address is answered for with the virtual MAC, as the ARP sender
// and as the Ethernet source, while Active; not at all while Backup. The
// router's own address keeps the interface MAC throughout.
func TestVRRPArpAnswers(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			req := func(target uint32) []byte { return mkArpReq(vrHostMAC, 0, vrHost, target) }

			vrSetBoth(t, dp, false)
			if out := path.send(t, dp, 0, req(vrVIP)); out != nil {
				t.Fatalf("a Backup answered ARP for the virtual address: %x", out)
			}
			out := path.send(t, dp, 0, req(vrOwn))
			if out == nil {
				t.Fatal("a Backup did not answer ARP for its own address")
			}
			if eth, mac, _, ip, _ := vrArp(t, out); eth != vrIfMAC || mac != vrIfMAC || ip != vrOwn {
				t.Fatalf("own address answered with %x/%x for %x", eth, mac, ip)
			}

			vrSetBoth(t, dp, true)
			out = path.send(t, dp, 0, req(vrVIP))
			if out == nil {
				t.Fatalf("the Active Router did not answer ARP for the virtual address: %v", dropNames(dp))
			}
			eth, mac, op, ip, tip := vrArp(t, out)
			if op != arpOpReply || ip != vrVIP || tip != vrHost || [6]byte(out[0:6]) != vrHostMAC {
				t.Fatalf("reply: op %d, sender %x, target %x, to %x", op, ip, tip, out[0:6])
			}
			if mac != vrMAC4 {
				t.Fatalf("the virtual address was answered with %x, want the virtual MAC %x", mac, vrMAC4)
			}
			if eth != vrMAC4 {
				t.Fatalf("the reply left from %x, want the virtual MAC %x", eth, vrMAC4)
			}
			// The same request sent to the virtual MAC itself.
			out = path.send(t, dp, 0, mkArp(0, arpOpRequest, vrHostMAC, vrHost, vrVIP, vrMAC4))
			if out == nil {
				t.Fatal("the Active Router did not answer an ARP request sent to its virtual MAC")
			}
			// Its own address: still the interface MAC.
			out = path.send(t, dp, 0, req(vrOwn))
			if eth, mac, _, ip, _ := vrArp(t, out); eth != vrIfMAC || mac != vrIfMAC || ip != vrOwn {
				t.Fatalf("own address answered with %x/%x for %x while Active", eth, mac, ip)
			}

			// Another router of the virtual router announces that it has
			// taken over: a gratuitous request for the virtual address, from
			// the virtual MAC. An answer would leave from the virtual MAC too
			// and move it back to this router's switch port, so there is none.
			// (Seen in lab 503: a second of loss on every preemption.)
			if out := path.send(t, dp, 0, mkArpReq(vrMAC4, 0, vrVIP, vrVIP)); out != nil {
				t.Fatalf("the Active Router answered another router's gratuitous ARP for the virtual address: %x", out)
			}
			// The same announcement for the router's own address is still
			// answered: that is an address conflict, and not VRRP's business.
			if out := path.send(t, dp, 0, mkArpReq(vrHostMAC, 0, vrOwn, vrOwn)); out == nil {
				t.Fatal("a gratuitous ARP for the router's own address is no longer answered")
			}

			// The owner answers for its own address with the virtual MAC: a
			// host must hold one MAC for the address, whichever router has it.
			owner := VRRPGroup{VRID: vrVRID, Active: true, Owner: true, Addrs4: []uint32{vrOwn}}
			dp.SetVRRP(0, []VRRPGroup{owner})
			out = path.send(t, dp, 0, req(vrOwn))
			if eth, mac, _, ip, _ := vrArp(t, out); eth != vrMAC4 || mac != vrMAC4 || ip != vrOwn {
				t.Fatalf("the owner answered with %x/%x for %x, want the virtual MAC", eth, mac, ip)
			}
			// And is as silent when another router announces that address.
			if out := path.send(t, dp, 0, mkArpReq(vrMAC4, 0, vrOwn, vrOwn)); out != nil {
				t.Fatalf("the owner answered another router's gratuitous ARP for its address: %x", out)
			}
			dp.SetVRRP(0, nil)
		})
	}
}

// vrNA returns the interesting fields of a neighbor advertisement.
func vrNA(t *testing.T, out []byte) (ethSrc, tlla [6]byte, flags byte, src, target IP6) {
	t.Helper()
	if len(out) < EthHeaderLen+IPv6HeaderLen+32 || out[EthHeaderLen+IPv6HeaderLen] != icmp6NeighAdv {
		t.Fatalf("not a neighbor advertisement: %x", out)
	}
	ip := out[EthHeaderLen : EthHeaderLen+IPv6HeaderLen]
	icmp := out[EthHeaderLen+IPv6HeaderLen:]
	if !icmp6ChecksumValid(ip, icmp) {
		t.Fatal("advertisement checksum invalid")
	}
	return [6]byte(out[6:12]), [6]byte(icmp[26:32]), icmp[4], IP6(ip[8:24]), IP6(icmp[8:24])
}

// The IPv6 twin: the advertisement for a virtual address carries the virtual
// MAC and the Router flag.
func TestVRRPNeighborAdvertisements(t *testing.T) {
	dp := vrrpRig(t)
	ns := func(target IP6) []byte { return mkNS(0, vrHost6, target, vrHostMAC) }

	vrSetBoth(t, dp, false)
	for _, target := range []IP6{vrVIP6, vrVLL6} {
		if out, _ := inject(t, dp, 0, ns(target)); out != nil {
			t.Fatalf("a Backup answered a solicitation for a virtual address: %x", out)
		}
	}
	out, _ := inject(t, dp, 0, ns(vrOwn6))
	if eth, tlla, flags, _, _ := vrNA(t, out); eth != vrIfMAC || tlla != vrIfMAC || flags != naFlagSolicited|naFlagOverride {
		t.Fatalf("own address: from %x, TLLA %x, flags %#x", eth, tlla, flags)
	}

	vrSetBoth(t, dp, true)
	for _, target := range []IP6{vrVIP6, vrVLL6} {
		out, _ := inject(t, dp, 0, ns(target))
		if out == nil {
			t.Fatalf("the Active Router did not answer for %x: %v", target, dropNames(dp))
		}
		eth, tlla, flags, src, tgt := vrNA(t, out)
		if tgt != target || src != target {
			t.Fatalf("advertisement for %x from %x, want %x", tgt, src, target)
		}
		if tlla != vrMAC6 || eth != vrMAC6 {
			t.Fatalf("%x advertised with %x from %x, want the virtual MAC %x", target, tlla, eth, vrMAC6)
		}
		if flags != naFlagRouter|naFlagSolicited|naFlagOverride {
			t.Fatalf("flags %#x, want Router, Solicited, Override", flags)
		}
	}
	// A host probing its gateway entry asks the address directly, at the
	// virtual MAC.
	probe := mkV6(0, vrHost6, vrVIP6, protoICMPv6, ns(vrVIP6)[EthHeaderLen+IPv6HeaderLen:], 255)
	copy(probe[0:6], vrMAC6[:])
	copy(probe[6:12], vrHostMAC[:])
	out, _ = inject(t, dp, 0, probe)
	if out == nil {
		t.Fatalf("a unicast solicitation for the virtual address went unanswered: %v", dropNames(dp))
	}
	if eth, tlla, _, _, _ := vrNA(t, out); eth != vrMAC6 || tlla != vrMAC6 {
		t.Fatalf("unicast probe answered with %x from %x", tlla, eth)
	}
	// The router's own address is advertised as before.
	out, _ = inject(t, dp, 0, ns(vrOwn6))
	if eth, tlla, flags, _, _ := vrNA(t, out); eth != vrIfMAC || tlla != vrIfMAC || flags != naFlagSolicited|naFlagOverride {
		t.Fatalf("own address while Active: from %x, TLLA %x, flags %#x", eth, tlla, flags)
	}

	// The owner.
	owner := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Owner: true, Addrs6: []IP6{vrOwn6}}
	dp.SetVRRP(0, []VRRPGroup{owner})
	out, _ = inject(t, dp, 0, ns(vrOwn6))
	if eth, tlla, flags, _, _ := vrNA(t, out); eth != vrMAC6 || tlla != vrMAC6 || flags&naFlagRouter == 0 {
		t.Fatalf("the owner advertised %x from %x, flags %#x", tlla, eth, flags)
	}
	dp.SetVRRP(0, nil)
}

// A router asks from an address with the MAC that address is answered for
// with: the owner of a virtual address with the virtual MAC, and every other
// request (which is never from a virtual address) with the interface's.
func TestVRRPOwnRequests(t *testing.T) {
	dp := vrrpRig(t)
	const target = 0xc0000263
	target6 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x63)
	ns6 := func(out []byte) (eth, slla [6]byte, src IP6) {
		icmp := out[EthHeaderLen+IPv6HeaderLen:]
		if icmp[0] != icmp6NeighSol {
			t.Fatalf("not a solicitation: %x", out)
		}
		return [6]byte(out[6:12]), [6]byte(icmp[26:32]), IP6(out[EthHeaderLen+8 : EthHeaderLen+24])
	}
	arp := func() []byte {
		outs := vrOwnTx(dp, func() { dp.sendArpRequest(0, target) })
		if len(outs) != 1 {
			t.Fatalf("%d ARP requests sent, want 1", len(outs))
		}
		return outs[0]
	}
	sol := func(tgt IP6) []byte {
		outs := vrOwnTx(dp, func() { dp.sendNS(0, tgt) })
		if len(outs) != 1 {
			t.Fatalf("%d solicitations sent, want 1", len(outs))
		}
		return outs[0]
	}

	// Active for a virtual address it does not own: the request is from the
	// router's own address and MAC. The virtual addresses are put first, to
	// show they are passed over and not merely later in the list.
	vrSetBoth(t, dp, true)
	e := &dp.ifs.entries[0]
	vrVirtualFirst(e)
	if eth, mac, _, ip, _ := vrArp(t, arp()); ip != vrOwn || mac != vrIfMAC || eth != vrIfMAC {
		t.Fatalf("ARP request from %x (%x, frame from %x), want the router's own address and MAC", ip, mac, eth)
	}
	if eth, slla, src := ns6(sol(target6)); src != vrOwn6 || slla != vrIfMAC || eth != vrIfMAC {
		t.Fatalf("solicitation from %x (%x, frame from %x), want the router's own address and MAC", src, slla, eth)
	}
	// A link-local target is asked from the interface's own link-local.
	if _, _, src := ns6(sol(vrHostLL6)); src != e.ll6 || src == vrVLL6 {
		t.Fatalf("link-local solicitation from %x, want the interface's own %x", src, e.ll6)
	}

	// The owner asks from the address with the virtual MAC.
	owner := VRRPGroup{VRID: vrVRID, Active: true, Owner: true, Addrs4: []uint32{vrOwn}}
	owner6 := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Owner: true, Addrs6: []IP6{vrOwn6}}
	dp.SetVRRP(0, []VRRPGroup{owner, owner6})
	if eth, mac, _, ip, _ := vrArp(t, arp()); ip != vrOwn || mac != vrMAC4 || eth != vrMAC4 {
		t.Fatalf("the owner's ARP request: from %x with %x (frame from %x), want the virtual MAC", ip, mac, eth)
	}
	if eth, slla, src := ns6(sol(target6)); src != vrOwn6 || slla != vrMAC6 || eth != vrMAC6 {
		t.Fatalf("the owner's solicitation: from %x with %x (frame from %x), want the virtual MAC", src, slla, eth)
	}
	// From its link-local, which no virtual router holds: the interface MAC.
	if eth, slla, _ := ns6(sol(vrHostLL6)); slla != vrIfMAC || eth != vrIfMAC {
		t.Fatalf("the owner's link-local solicitation carries %x (frame from %x)", slla, eth)
	}
	// An owner that is not running (its link was down a moment ago) asks as
	// itself.
	owner.Active, owner6.Active = false, false
	dp.SetVRRP(0, []VRRPGroup{owner, owner6})
	if _, mac, _, _, _ := vrArp(t, arp()); mac != vrIfMAC {
		t.Fatalf("a stopped owner asked with %x", mac)
	}
	if eth, slla, _ := ns6(sol(target6)); slla != vrIfMAC || eth != vrIfMAC {
		t.Fatalf("a stopped owner solicited with %x (frame from %x)", slla, eth)
	}
	dp.SetVRRP(0, nil)
}

// vrVirtualFirst moves the addresses VRRP added to the head of the lists.
func vrVirtualFirst(e *ifEntry) {
	var v4, o4 []uint32
	for _, a := range e.addrs {
		if e.vrrp.virtual4(a) {
			v4 = append(v4, a)
		} else {
			o4 = append(o4, a)
		}
	}
	e.addrs = append(v4, o4...)
	var v6, o6 []IP6
	for _, a := range e.addrs6 {
		if e.vrrp.virtual6(a) {
			v6 = append(v6, a)
		} else {
			o6 = append(o6, a)
		}
	}
	e.addrs6 = append(v6, o6...)
}

// Nothing the router sends of its own comes from a virtual address it does
// not own: an ICMP error from it would be answered to whichever router is
// Active by then.
func TestVRRPVirtualAddressIsNeverASource(t *testing.T) {
	dp := vrrpRig(t)
	vrSetBoth(t, dp, true)
	e := &dp.ifs.entries[0]
	vrVirtualFirst(e)
	if e.addrs[0] != vrVIP || !e.vrrp.virtual6(e.addrs6[0]) {
		t.Fatalf("rig: the virtual addresses are not first: %x %x", e.addrs, e.addrs6)
	}

	if got := e.srcAddrFor(vrHost); got != vrOwn {
		t.Fatalf("srcAddrFor on-link = %x, want %x", got, vrOwn)
	}
	if got := e.srcAddrFor(0x08080808); got != vrOwn {
		t.Fatalf("srcAddrFor off-link = %x, want %x", got, vrOwn)
	}
	if got := e.srcAddr6For(vrHost6); got != vrOwn6 {
		t.Fatalf("srcAddr6For on-link = %x, want %x", got, vrOwn6)
	}
	if got := e.srcAddr6For(vrHostLL6); got != e.ll6 {
		t.Fatalf("srcAddr6For link-local = %x, want %x", got, e.ll6)
	}
	far := ip6(0x26, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
	if got := e.srcAddr6For(far); got == vrVIP6 || got == vrVLL6 || got == (IP6{}) {
		t.Fatalf("srcAddr6For off-link = %x", got)
	}
	// An error for a packet that arrived on the uplink borrows a global
	// address from another interface: not the virtual one.
	_, up6 := dp.InterfaceAddrs(1)
	for _, a := range up6 {
		dp.RemoveInterfaceAddr6(1, a, 64)
	}
	if got := dp.borrowGlobal6(1); got != vrOwn6 {
		t.Fatalf("borrowGlobal6 = %x, want %x", got, vrOwn6)
	}

	// On the wire: a packet from the LAN host that expires here.
	ttl1 := vrFwd4(vrMAC4)
	ttl1[EthHeaderLen+8] = 1
	binary.BigEndian.PutUint16(ttl1[EthHeaderLen+10:], 0)
	binary.BigEndian.PutUint16(ttl1[EthHeaderLen+10:], ChecksumIPv4(ttl1[EthHeaderLen:EthHeaderLen+IPv4HeaderLen]))
	out, _ := inject(t, dp, 0, ttl1)
	if out == nil || out[EthHeaderLen+9] != protoICMP {
		t.Fatalf("no time-exceeded for the expired packet: %v", dropNames(dp))
	}
	if src := binary.BigEndian.Uint32(out[EthHeaderLen+12:]); src != vrOwn {
		t.Fatalf("time-exceeded sent from %x, want the router's own %x", src, vrOwn)
	}

	// An interface left with nothing but a virtual address has no source.
	only := &ifEntry{addrs: []uint32{vrVIP}, addrs6: []IP6{vrVIP6}, vrrp: e.vrrp}
	if got := only.srcAddrFor(vrHost); got != 0 {
		t.Fatalf("srcAddrFor with only a virtual address = %x, want none", got)
	}
	if got := only.srcAddr6For(vrHost6); got != (IP6{}) {
		t.Fatalf("srcAddr6For with only a virtual address = %x, want none", got)
	}

	// The owner's address is its own, and a source like any other.
	owner := VRRPGroup{VRID: vrVRID, Active: true, Owner: true, Addrs4: []uint32{vrOwn}}
	owner6 := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Owner: true, Addrs6: []IP6{vrOwn6}}
	dp.SetVRRP(0, []VRRPGroup{owner, owner6})
	e = &dp.ifs.entries[0]
	if got := e.srcAddrFor(vrHost); got != vrOwn {
		t.Fatalf("the owner's srcAddrFor = %x, want %x", got, vrOwn)
	}
	if got := e.srcAddr6For(vrHost6); got != vrOwn6 {
		t.Fatalf("the owner's srcAddr6For = %x, want %x", got, vrOwn6)
	}
	if got := dp.borrowGlobal6(1); got != vrOwn6 {
		t.Fatalf("the owner's address is not borrowed: %x", got)
	}
	dp.SetVRRP(0, nil)
}

// The interface's start-up announcements leave a virtual router's addresses
// out: VRRP announces those itself, with the virtual MAC, and one sent here
// with the interface MAC would undo that in every host.
func TestVRRPAnnouncementsSkipVirtualAddresses(t *testing.T) {
	dp := vrrpRig(t)
	announce := func() (arps []uint32, nas []IP6) {
		for _, out := range vrOwnTx(dp, func() { dp.SendGratuitousArp(0); dp.SendUnsolicitedNA(0) }) {
			if [6]byte(out[6:12]) != vrIfMAC {
				t.Fatalf("an announcement left from %x", out[6:12])
			}
			if binary.BigEndian.Uint16(out[12:14]) == etherTypeARP {
				arps = append(arps, binary.BigEndian.Uint32(out[EthHeaderLen+14:]))
			} else {
				nas = append(nas, IP6(out[EthHeaderLen+IPv6HeaderLen+8:EthHeaderLen+IPv6HeaderLen+24]))
			}
		}
		return arps, nas
	}
	arps, nas := announce()
	if len(arps) != 1 || len(nas) != 2 {
		t.Fatalf("rig: %d ARP and %d NA announcements without vrrp, want 1 and 2", len(arps), len(nas))
	}

	vrSetBoth(t, dp, true)
	arps, nas = announce()
	if len(arps) != 1 || arps[0] != vrOwn {
		t.Fatalf("gratuitous ARP for %x, want only the router's own %x", arps, vrOwn)
	}
	if len(nas) != 2 || has6(nas, vrVIP6) || has6(nas, vrVLL6) {
		t.Fatalf("unsolicited advertisements for %x: the virtual addresses are among them", nas)
	}

	// The owner's address is the virtual router's too.
	owner := VRRPGroup{VRID: vrVRID, Active: true, Owner: true, Addrs4: []uint32{vrOwn}}
	owner6 := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Owner: true, Addrs6: []IP6{vrOwn6}}
	dp.SetVRRP(0, []VRRPGroup{owner, owner6})
	arps, nas = announce()
	if len(arps) != 0 {
		t.Fatalf("the owner's address was announced with the interface MAC: %x", arps)
	}
	if len(nas) != 1 || nas[0] == vrOwn6 {
		t.Fatalf("the owner's IPv6 address was announced with the interface MAC: %x", nas)
	}
	dp.SetVRRP(0, nil)
}

func vrEcho4(dstMAC [6]byte, dst uint32) []byte {
	return mkEchoReq(dstMAC, vrHostMAC, 0, vrHost, dst)
}

func vrIsEchoReply4(out []byte, from uint32) bool {
	return out != nil && out[EthHeaderLen+9] == protoICMP && out[EthHeaderLen+IPv4HeaderLen] == icmp4EchoReply &&
		binary.BigEndian.Uint32(out[EthHeaderLen+12:]) == from && [6]byte(out[0:6]) == vrHostMAC
}

func vrIsEchoReply6(out []byte, from IP6) bool {
	return out != nil && out[EthHeaderLen+6] == protoICMPv6 && out[EthHeaderLen+IPv6HeaderLen] == icmp6EchoReply &&
		IP6(out[EthHeaderLen+8:EthHeaderLen+24]) == from && [6]byte(out[0:6]) == vrHostMAC
}

// A virtual address the router does not own answers a ping when the group
// accepts, and nothing else: no service listens on an address that moves to
// another router at a failover.
func TestVRRPLocalDelivery(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			refused := func() uint64 { return dp.Drops[ErrVRRPAddress] }
			tcp4 := mkIP4(vrMAC4, vrHostMAC, 0, vrHost, vrVIP, protoTCP, make([]byte, 20))
			udp6 := func(dst IP6) []byte {
				p := mkV6(0, vrHost6, dst, protoUDP, make([]byte, 8), 64)
				copy(p[0:6], vrMAC6[:])
				copy(p[6:12], vrHostMAC[:])
				return p
			}

			vrSetBoth(t, dp, true)
			if out := path.send(t, dp, 0, vrEcho4(vrMAC4, vrVIP)); !vrIsEchoReply4(out, vrVIP) {
				t.Fatalf("a ping of the virtual address went unanswered: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, mkEcho6(0, vrHost6, vrVIP6, vrHostMAC, vrMAC6)); !vrIsEchoReply6(out, vrVIP6) {
				t.Fatalf("a ping of the IPv6 virtual address went unanswered: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, mkEcho6(0, vrHostLL6, vrVLL6, vrHostMAC, vrMAC6)); !vrIsEchoReply6(out, vrVLL6) {
				t.Fatalf("a ping of the link-local virtual address went unanswered: %v", dropNames(dp))
			}
			if refused() != 0 {
				t.Fatalf("answered pings were counted as vrrp-address: %v", dropNames(dp))
			}
			// Anything but a ping stops here, under its own name.
			if out := path.send(t, dp, 0, tcp4); out != nil {
				t.Fatalf("TCP to the virtual address drew an answer: %x", out)
			}
			if out := path.send(t, dp, 0, udp6(vrVIP6)); out != nil {
				t.Fatalf("UDP to the IPv6 virtual address drew an answer: %x", out)
			}
			if refused() != 2 || dp.Drops[ErrLocal] != 0 {
				t.Fatalf("vrrp-address = %d, want 2 (%v)", refused(), dropNames(dp))
			}
			// The address answers whichever interface the ping came in on.
			in := mkEchoReq(vrUpMAC, vrFarMAC, 0, vrFar, vrVIP)
			out := path.send(t, dp, 1, in)
			if out == nil || out[EthHeaderLen+IPv4HeaderLen] != icmp4EchoReply ||
				binary.BigEndian.Uint32(out[EthHeaderLen+12:]) != vrVIP || [6]byte(out[0:6]) != vrFarMAC {
				t.Fatalf("a ping of the virtual address from the uplink went unanswered: %v", dropNames(dp))
			}
			// The router's own address is untouched by all this.
			if out := path.send(t, dp, 0, vrEcho4(vrIfMAC, vrOwn)); !vrIsEchoReply4(out, vrOwn) {
				t.Fatalf("a ping of the router's own address went unanswered: %v", dropNames(dp))
			}
			own := mkIP4(vrIfMAC, vrHostMAC, 0, vrHost, vrOwn, protoTCP, make([]byte, 20))
			if path.send(t, dp, 0, own); dp.Drops[ErrLocal] != 1 || refused() != 2 {
				t.Fatalf("TCP to the router's own address: %v", dropNames(dp))
			}

			// accept off: not even a ping.
			q4, q6 := vrGroup4(true), vrGroup6(true)
			q4.Accept, q6.Accept = false, false
			dp.SetVRRP(0, []VRRPGroup{q4, q6})
			before := refused()
			if out := path.send(t, dp, 0, vrEcho4(vrMAC4, vrVIP)); out != nil {
				t.Fatal("accept off, and a ping of the virtual address was answered")
			}
			if out := path.send(t, dp, 0, mkEcho6(0, vrHost6, vrVIP6, vrHostMAC, vrMAC6)); out != nil {
				t.Fatal("accept off, and a ping of the IPv6 virtual address was answered")
			}
			if out := path.send(t, dp, 0, mkEcho6(0, vrHostLL6, vrVLL6, vrHostMAC, vrMAC6)); out != nil {
				t.Fatal("accept off, and a ping of the link-local virtual address was answered")
			}
			if got := refused() - before; got != 3 {
				t.Fatalf("vrrp-address grew by %d, want 3 (%v)", got, dropNames(dp))
			}
			// Whichever interface it came in on: the rule is the address's.
			if out := path.send(t, dp, 1, in); out != nil || refused()-before != 4 {
				t.Fatalf("accept off, and a ping from the uplink was answered: %v", dropNames(dp))
			}

			// The owner's address is the router's own: accept does not apply.
			owner := VRRPGroup{VRID: vrVRID, Active: true, Owner: true, Addrs4: []uint32{vrOwn}}
			owner6 := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Owner: true, Addrs6: []IP6{vrOwn6}}
			dp.SetVRRP(0, []VRRPGroup{owner, owner6})
			before = refused()
			if out := path.send(t, dp, 0, vrEcho4(vrMAC4, vrOwn)); !vrIsEchoReply4(out, vrOwn) {
				t.Fatalf("the owner did not answer a ping of its address: %v", dropNames(dp))
			}
			if out := path.send(t, dp, 0, mkEcho6(0, vrHost6, vrOwn6, vrHostMAC, vrMAC6)); !vrIsEchoReply6(out, vrOwn6) {
				t.Fatalf("the owner did not answer a ping of its IPv6 address: %v", dropNames(dp))
			}
			local := dp.Drops[ErrLocal]
			path.send(t, dp, 0, mkIP4(vrMAC4, vrHostMAC, 0, vrHost, vrOwn, protoTCP, make([]byte, 20)))
			path.send(t, dp, 0, udp6(vrOwn6))
			if refused() != before || dp.Drops[ErrLocal] != local+2 {
				t.Fatalf("the owner's address was treated as a virtual one: %v", dropNames(dp))
			}
			dp.SetVRRP(0, nil)
		})
	}
}

// On a Linux Control Plane interface the twin answers ARP and neighbor
// discovery and receives what is addressed to the router. Not for a virtual
// address: the twin does not hold it. While Active the dataplane answers for
// it itself; while Backup the interface behaves as it did without VRRP.
func TestVRRPOnLinuxControlPlane(t *testing.T) {
	dp := vrrpRig(t)
	rec := &puntRecorder{}
	dp.SetPuntSink(rec)
	dp.SetInterfaceLCP(0, true)
	punted := func() int {
		n := len(rec.frames)
		rec.frames = nil
		return n
	}
	arpReq := func(target uint32) []byte { return mkArpReq(vrHostMAC, 0, vrHost, target) }
	ns := func(target IP6) []byte { return mkNS(0, vrHost6, target, vrHostMAC) }
	tcp4 := mkIP4(vrMAC4, vrHostMAC, 0, vrHost, vrVIP, protoTCP, make([]byte, 20))

	// Backup: every question goes to the twin, which has no answer for the
	// virtual address.
	vrSetBoth(t, dp, false)
	for name, pkt := range map[string][]byte{
		"ARP for the virtual address":          arpReq(vrVIP),
		"ARP for the router's address":         arpReq(vrOwn),
		"solicitation for the virtual address": ns(vrVIP6),
		"solicitation for the link-local one":  ns(vrVLL6),
		"solicitation for the router's own":    ns(vrOwn6),
	} {
		if out, _ := inject(t, dp, 0, pkt); out != nil {
			t.Fatalf("backup, %s: answered by the dataplane", name)
		}
		if n := punted(); n != 1 {
			t.Fatalf("backup, %s: %d frames to the twin, want 1", name, n)
		}
	}

	// A packet to the link-local virtual address goes the way of everything
	// link-local on such an interface.
	if out, _ := inject(t, dp, 0, mkEcho6(0, vrHostLL6, vrVLL6, vrHostMAC, vrIfMAC)); out != nil || punted() != 1 {
		t.Fatal("backup: a packet to the link-local virtual address was kept from the twin")
	}

	// Active.
	vrSetBoth(t, dp, true)
	out, _ := inject(t, dp, 0, arpReq(vrVIP))
	if out == nil {
		t.Fatalf("active: ARP for the virtual address unanswered: %v", dropNames(dp))
	}
	if eth, mac, _, ip, _ := vrArp(t, out); eth != vrMAC4 || mac != vrMAC4 || ip != vrVIP {
		t.Fatalf("active: ARP answered with %x/%x for %x", eth, mac, ip)
	}
	for _, target := range []IP6{vrVIP6, vrVLL6} {
		out, _ = inject(t, dp, 0, ns(target))
		if out == nil {
			t.Fatalf("active: solicitation for %x unanswered: %v", target, dropNames(dp))
		}
		if eth, tlla, _, _, _ := vrNA(t, out); eth != vrMAC6 || tlla != vrMAC6 {
			t.Fatalf("active: %x advertised with %x from %x", target, tlla, eth)
		}
	}
	probe := mkV6(0, vrHost6, vrVIP6, protoICMPv6, ns(vrVIP6)[EthHeaderLen+IPv6HeaderLen:], 255)
	copy(probe[0:6], vrMAC6[:])
	copy(probe[6:12], vrHostMAC[:])
	if out, _ = inject(t, dp, 0, probe); out == nil {
		t.Fatalf("active: a unicast solicitation for the virtual address unanswered: %v", dropNames(dp))
	}
	if out, _ = inject(t, dp, 0, vrEcho4(vrMAC4, vrVIP)); !vrIsEchoReply4(out, vrVIP) {
		t.Fatalf("active: ping of the virtual address unanswered: %v", dropNames(dp))
	}
	if out, _ = inject(t, dp, 0, mkEcho6(0, vrHost6, vrVIP6, vrHostMAC, vrMAC6)); !vrIsEchoReply6(out, vrVIP6) {
		t.Fatalf("active: ping of the IPv6 virtual address unanswered: %v", dropNames(dp))
	}
	if out, _ = inject(t, dp, 0, mkEcho6(0, vrHostLL6, vrVLL6, vrHostMAC, vrMAC6)); !vrIsEchoReply6(out, vrVLL6) {
		t.Fatalf("active: ping of the link-local virtual address unanswered: %v", dropNames(dp))
	}
	if out, _ = inject(t, dp, 0, tcp4); out != nil || dp.Drops[ErrVRRPAddress] != 1 {
		t.Fatalf("active: TCP to the virtual address: %v", dropNames(dp))
	}
	if n := punted(); n != 0 {
		t.Fatalf("active: %d frames about the virtual addresses went to the twin, which does not hold them", n)
	}
	// What is the router's own is still the twin's.
	for name, pkt := range map[string][]byte{
		"ARP for the router's address":      arpReq(vrOwn),
		"solicitation for the router's own": ns(vrOwn6),
		"ping of the router's address":      vrEcho4(vrIfMAC, vrOwn),
		"ping of the router's IPv6 address": mkEcho6(0, vrHost6, vrOwn6, vrHostMAC, vrIfMAC),
	} {
		if out, _ := inject(t, dp, 0, pkt); out != nil {
			t.Fatalf("active, %s: answered by the dataplane", name)
		}
		if n := punted(); n != 1 {
			t.Fatalf("active, %s: %d frames to the twin, want 1", name, n)
		}
	}

	// Only a request is answered here. A reply that happens to name the
	// virtual address as its target is the twin's to learn from, like any.
	reply := mkArp(0, arpOpReply, vrHostMAC, vrHost, vrVIP, vrMAC4)
	if out, _ := inject(t, dp, 0, reply); out != nil || punted() != 1 {
		t.Fatal("active: an ARP reply was kept from the twin")
	}
	send := vrPaths[1].send
	if out := send(t, dp, 0, reply); out != nil || punted() != 1 {
		t.Fatal("scalar: an ARP reply was kept from the twin")
	}

	// The scalar path keeps the same rule for ARP.
	if out := send(t, dp, 0, arpReq(vrVIP)); out == nil || punted() != 0 {
		t.Fatal("scalar: ARP for the virtual address went to the twin")
	}
	if out := send(t, dp, 0, arpReq(vrOwn)); out != nil || punted() != 1 {
		t.Fatal("scalar: ARP for the router's address was not left to the twin")
	}

	// The owner's address is on the twin, and yet the dataplane answers for
	// it: the twin would answer with the interface MAC.
	owner := VRRPGroup{VRID: vrVRID, Active: true, Owner: true, Addrs4: []uint32{vrOwn}}
	owner6 := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Owner: true, Addrs6: []IP6{vrOwn6}}
	dp.SetVRRP(0, []VRRPGroup{owner, owner6})
	out, _ = inject(t, dp, 0, arpReq(vrOwn))
	if out == nil {
		t.Fatal("owner: ARP for its address was left to the twin")
	}
	if eth, mac, _, _, _ := vrArp(t, out); eth != vrMAC4 || mac != vrMAC4 {
		t.Fatalf("owner: ARP answered with %x/%x", eth, mac)
	}
	out, _ = inject(t, dp, 0, ns(vrOwn6))
	if out == nil {
		t.Fatal("owner: a solicitation for its address was left to the twin")
	}
	if eth, tlla, _, _, _ := vrNA(t, out); eth != vrMAC6 || tlla != vrMAC6 {
		t.Fatalf("owner: advertised with %x from %x", tlla, eth)
	}
	if n := punted(); n != 0 {
		t.Fatalf("owner: %d frames went to the twin", n)
	}
	// What is sent to the owner's address is the twin's, as for any address
	// of the router.
	if out, _ := inject(t, dp, 0, vrEcho4(vrMAC4, vrOwn)); out != nil || punted() != 1 {
		t.Fatal("owner: a ping of its address was not left to the twin")
	}
	if out, _ := inject(t, dp, 0, mkEcho6(0, vrHost6, vrOwn6, vrHostMAC, vrMAC6)); out != nil || punted() != 1 {
		t.Fatal("owner: a ping of its IPv6 address was not left to the twin")
	}
	// So is the answer to the twin's own solicitation, or the kernel would
	// never resolve a neighbor from that address.
	na := mkNA(0, vrHost6, vrHostMAC, vrOwn6)
	copy(na[0:6], vrMAC6[:])
	if out, _ := inject(t, dp, 0, na); out != nil || punted() != 1 {
		t.Fatal("owner: a neighbor advertisement sent to its address was kept from the twin")
	}
	dp.SetVRRP(0, nil)
}

// TestVRRPPuntGoesToTheTwinsMAC: a frame that came in for a virtual router
// MAC and is the kernel's to answer reaches the twin addressed to the twin.
// A kernel drops a unicast frame for a MAC that is not the device's, so a host
// behind the virtual gateway could not reach the Active Router's address on
// another interface, and nothing reached an address owner's kernel at all.
func TestVRRPPuntGoesToTheTwinsMAC(t *testing.T) {
	dp := vrrpRig(t)
	rec := &puntRecorder{}
	dp.SetPuntSink(rec)
	dp.SetInterfaceLCP(0, true)
	dp.SetInterfaceLCP(1, true)
	vrSetBoth(t, dp, true)
	// dst sends one frame in on a port and returns the destination MAC the
	// twin was handed.
	dst := func(name string, port uint16, pkt []byte) [6]byte {
		t.Helper()
		rec.frames = nil
		if out, _ := inject(t, dp, port, pkt); out != nil {
			t.Fatalf("%s: answered or forwarded by the dataplane", name)
		}
		if len(rec.frames) != 1 || rec.ifID != port {
			t.Fatalf("%s: %d frames to the twin (interface %d), want 1 on %d: %v", name, len(rec.frames), rec.ifID, port, dropNames(dp))
		}
		var m [6]byte
		copy(m[:], rec.frames[0][:6])
		// Nothing else in the frame moves.
		if !bytes.Equal(rec.frames[0][6:len(pkt)], pkt[6:]) {
			t.Fatalf("%s: the frame was changed beyond its destination MAC", name)
		}
		return m
	}
	ll := mkEcho6(0, vrHostLL6, dp.ifs.entries[0].ll6, vrHostMAC, vrMAC6)
	for _, c := range []struct {
		name string
		pkt  []byte
	}{
		{"IPv4 to the address on the far side", vrEcho4(vrMAC4, vrUp)},
		{"IPv6 to the address on the far side", mkEcho6(0, vrHost6, vrUp6, vrHostMAC, vrMAC6)},
		{"IPv4 to the address on this side", vrEcho4(vrMAC4, vrOwn)},
		{"IPv6 to the address on this side", mkEcho6(0, vrHost6, vrOwn6, vrHostMAC, vrMAC6)},
		{"IPv6 to the interface's link-local address", ll},
		// The MAC of the other family's virtual router is this router's too.
		{"IPv4 in a frame for the IPv6 virtual MAC", vrEcho4(vrMAC6, vrUp)},
	} {
		if got := dst(c.name, 0, c.pkt); got != vrIfMAC {
			t.Errorf("%s: handed to the twin for %x, want the interface's %x", c.name, got, vrIfMAC)
		}
	}
	// What was not sent to a virtual MAC is handed over as it came.
	bcast := [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if got := dst("ARP for the router's address", 0, mkArpReq(vrHostMAC, 0, vrHost, vrOwn)); got != bcast {
		t.Errorf("a broadcast was readdressed to %x", got)
	}
	if got := dst("a frame for the interface MAC", 0, vrEcho4(vrIfMAC, vrUp)); got != vrIfMAC {
		t.Errorf("a frame for the interface MAC was readdressed to %x", got)
	}
	// What is for nobody here never reaches the twin: a MAC outside the two
	// VRRP ranges, and a virtual MAC on an interface with no virtual router.
	almost := [6]byte{0x00, 0x00, 0x5e, 0x00, 0x03, vrVRID}
	for name, c := range map[string]struct {
		port uint16
		pkt  []byte
	}{
		"a frame for 00:00:5e:00:03": {0, vrEcho4(almost, vrUp)},
		"the interface without VRRP": {1, mkEchoReq(vrMAC4, vrFarMAC, 0, vrFar, vrUp)},
	} {
		rec.frames = nil
		before := dp.Drops[ErrNotOurMAC]
		if out, _ := inject(t, dp, c.port, c.pkt); out != nil || len(rec.frames) != 0 || dp.Drops[ErrNotOurMAC] != before+1 {
			t.Errorf("%s: taken (answered %v, %d frames to the twin): %v", name, out != nil, len(rec.frames), dropNames(dp))
		}
	}
	// The address owner: its addresses are the kernel's.
	owner := VRRPGroup{VRID: vrVRID, Active: true, Owner: true, Addrs4: []uint32{vrOwn}}
	owner6 := VRRPGroup{VRID: vrVRID, V6: true, Active: true, Owner: true, Addrs6: []IP6{vrOwn6}}
	dp.SetVRRP(0, []VRRPGroup{owner, owner6})
	if got := dst("owner, IPv4", 0, vrEcho4(vrMAC4, vrOwn)); got != vrIfMAC {
		t.Errorf("owner: its address handed to the twin for %x", got)
	}
	if got := dst("owner, IPv6", 0, mkEcho6(0, vrHost6, vrOwn6, vrHostMAC, vrMAC6)); got != vrIfMAC {
		t.Errorf("owner: its IPv6 address handed to the twin for %x", got)
	}
	dp.SetVRRP(0, nil)
}

// A frame that is not IP (an OSI one here) for a virtual router MAC, on an
// interface with a Linux twin: the twin gets it under the interface's MAC
// from the Active Router, and under the virtual MAC, which the kernel drops,
// from a router that is not.
func TestVRRPNonIPPuntKeepsVirtualMACOnBackup(t *testing.T) {
	for _, active := range []bool{false, true} {
		dp := vrrpRig(t)
		rec := &puntRecorder{}
		dp.SetPuntSink(rec)
		dp.SetInterfaceLCP(0, true)
		vrSetBoth(t, dp, active)
		osi := make([]byte, 60)
		copy(osi[0:6], vrMAC4[:])
		copy(osi[6:12], vrHostMAC[:])
		osi[12], osi[13] = 0x00, 0x2e // 802.3 length
		osi[14], osi[15], osi[16] = 0xfe, 0xfe, 0x03
		inject(t, dp, 0, osi)
		if len(rec.frames) != 1 {
			t.Fatalf("active %v: %d frames reached the twin, want 1", active, len(rec.frames))
		}
		want := vrMAC4
		if active {
			want = vrIfMAC
		}
		if got := [6]byte(rec.frames[0][:6]); got != want {
			t.Errorf("active %v: the twin saw destination %x, want %x", active, got, want)
		}
	}
}
