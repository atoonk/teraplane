package dataplane

import (
	"testing"
	"time"
)

// dbRig: three connected subnets on three interfaces and a default route.
//
//	if 0  10.0.0.1/24
//	if 1  192.168.1.1/24, 172.16.0.1/16 (secondary), 192.168.3.0/31
//	if 2  192.168.2.1/30, default via 192.168.2.2
func dbRig(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	dp.SetPortMAC(0, [6]byte{0x02, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{0x02, 0, 0, 0, 0, 2})
	dp.SetPortMAC(2, [6]byte{0x02, 0, 0, 0, 0, 3})
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.AddConnectedV4(0x0a000000, 24, 0)
	dp.SetInterfaceAddr(1, 0xc0a80101)
	dp.AddConnectedV4(0xc0a80100, 24, 1)
	dp.SetInterfaceAddr(1, 0xac100001)
	dp.AddConnectedV4(0xac100000, 16, 1)
	dp.SetInterfaceAddr(1, 0xc0a80300)
	dp.AddConnectedV4(0xc0a80300, 31, 1)
	dp.SetInterfaceAddr(2, 0xc0a80201)
	dp.AddConnectedV4(0xc0a80200, 30, 2)
	dp.AddNeighborStatic(2, 0xc0a80202, [6]byte{0x02, 0, 0, 0, 0, 0x99})
	dp.AddRouteV4(0, 0, 0xc0a80202, 2)
	dp.Clock = func() time.Time { return time.Unix(1000, 0) }
	return dp
}

// TestDirectedBroadcastNotResolved: a packet to the broadcast (or network)
// address of a connected subnet is dropped by name. It used to be treated as
// one more host on the subnet: the router sent ARP requests for the broadcast
// address, installed a /32 host route for it, parked the packet, and counted
// it as arp-pending three seconds later.
func TestDirectedBroadcastNotResolved(t *testing.T) {
	const lan = 0x0a000002 // 10.0.0.2 on if 0
	for _, c := range []struct {
		name string
		in   uint16 // arrival interface
		src  uint32
		dst  uint32
		ifID uint16 // the subnet's interface
		want ErrorCode
	}{
		{"/24 broadcast from another interface", 0, lan, 0xc0a801ff, 1, ErrDirectedBroadcast},
		{"/24 network address from another interface", 0, lan, 0xc0a80100, 1, ErrDirectedBroadcast},
		{"/16 broadcast", 0, lan, 0xac10ffff, 1, ErrDirectedBroadcast},
		{"/16 network address", 0, lan, 0xac100000, 1, ErrDirectedBroadcast},
		{"/30 broadcast", 0, lan, 0xc0a80203, 2, ErrDirectedBroadcast},
		{"/30 network address", 0, lan, 0xc0a80200, 2, ErrDirectedBroadcast},
		// The subnet's own hosts broadcasting on it: for the router, not through it.
		{"/24 broadcast from the subnet itself", 1, 0xc0a80107, 0xc0a801ff, 1, ErrLocal},
		{"/24 network address from the subnet itself", 1, 0xc0a80107, 0xc0a80100, 1, ErrLocal},

		// Hosts: resolved as before.
		{"/24 host", 0, lan, 0xc0a80109, 1, ErrNone},
		{"/24 host .254", 0, lan, 0xc0a801fe, 1, ErrNone},
		{"/24 host .1 on its own subnet", 1, 0xc0a80107, 0xc0a80109, 1, ErrNone},
		{"/16 host ending .255", 0, lan, 0xac1005ff, 1, ErrNone},
		{"/16 host ending .0", 0, lan, 0xac100500, 1, ErrNone},
		{"/30 host", 0, lan, 0xc0a80202, 2, ErrNone},
		{"/31 upper address", 0, lan, 0xc0a80301, 1, ErrNone},
	} {
		dp := dbRig(t)
		before := dp.ifFib(c.ifID).hostRoutes()
		out, _ := inject(t, dp, c.in, mkV4Flow(c.dst, c.src, 1234, 9, 17))
		arps, routes := dp.Arp.RequestsSent, dp.ifFib(c.ifID).hostRoutes()-before
		if c.want == ErrNone {
			if c.dst == 0xc0a80202 { // the static neighbor: forwarded outright
				if out == nil {
					t.Errorf("%s: dropped (%v), want forwarded", c.name, dropNames(dp))
				}
				continue
			}
			if arps != 1 || routes != 1 || len(dropNames(dp)) != 0 {
				t.Errorf("%s: ARP requests %d, host routes %d, drops %v; want 1, 1, none (resolving)",
					c.name, arps, routes, dropNames(dp))
			}
			continue
		}
		if out != nil {
			t.Errorf("%s: a frame was transmitted, want the packet dropped as %s", c.name, ErrorNames[c.want])
		}
		if dp.Drops[c.want] != 1 {
			t.Errorf("%s: %s counted %d, want 1 (drops: %v)", c.name, ErrorNames[c.want], dp.Drops[c.want], dropNames(dp))
		}
		if arps != 0 {
			t.Errorf("%s: %d ARP request(s) sent for a broadcast address", c.name, arps)
		}
		if routes != 0 {
			t.Errorf("%s: %d host route(s) installed for a broadcast address", c.name, routes)
		}
	}
}

// TestDirectedBroadcastOfARemoteSubnetForwarded: the router knows the prefix
// lengths of its own subnets only. An address that may be the broadcast of a
// subnet somewhere else is forwarded like any other.
func TestDirectedBroadcastOfARemoteSubnetForwarded(t *testing.T) {
	dp := dbRig(t)
	for _, dst := range []uint32{0xc63364ff, 0xc6336400, 0xcb0071ff} {
		if out, _ := inject(t, dp, 0, mkV4Flow(dst, 0x0a000002, 1234, 9, 17)); out == nil {
			t.Errorf("%08x: dropped (%v), want forwarded by the default route", dst, dropNames(dp))
		}
	}
}

// TestDirectedBroadcastScalar: the scalar path shares the decision.
func TestDirectedBroadcastScalar(t *testing.T) {
	dp := dbRig(t)
	src := &rawSource{port: 0, pkts: [][]byte{
		mkV4Flow(0xc0a801ff, 0x0a000002, 1234, 9, 17),
		mkV4Flow(0xc0a80109, 0x0a000002, 1234, 9, 17),
	}}
	dp.RunScalar(src, 16, 2)
	if dp.Drops[ErrDirectedBroadcast] != 1 {
		t.Errorf("directed-broadcast counted %d, want 1 (drops: %v)", dp.Drops[ErrDirectedBroadcast], dropNames(dp))
	}
	if dp.Arp.RequestsSent != 1 || dp.ifFib(1).hostRoutes() != 1 {
		t.Errorf("ARP requests %d, host routes %d; want 1 and 1 (the host only)", dp.Arp.RequestsSent, dp.ifFib(1).hostRoutes())
	}
}
