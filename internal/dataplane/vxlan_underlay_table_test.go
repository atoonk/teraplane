package dataplane

import (
	"encoding/binary"
	"testing"
)

// A gateway that routes into a VXLAN segment (docs: bridge-domain with a
// `vxlan` block and an `irb` gateway):
//
//	port 0  local member of the domain
//	port 1  underlay, 192.0.2.1/24, remote VTEP 192.0.2.9 on-link
//	port 2  routed uplink, 198.51.100.1/24, the sender 203.0.113.5 behind 198.51.100.2
//	BVI     10.20.0.1/24 and 2001:db8:20::1/64; host 10.20.0.9 behind the tunnel
const (
	pmVtepLocal  = uint32(0xc0000201)
	pmVtepRemote = uint32(0xc0000209)
	pmGw         = uint32(0x0a140001)
	pmRemoteHost = uint32(0x0a140009)
	pmUplinkIP   = uint32(0xc6336401)
	pmUplinkNH   = uint32(0xc6336402)
	pmSender     = uint32(0xcb007105)
)

var (
	pmUplinkMAC   = [6]byte{0x02, 0, 0, 0, 0, 1} // what mkBigV4/mkBigV6 address
	pmUplinkNHMAC = [6]byte{0x02, 0, 0, 0, 0, 2}
	pmRemoteMAC   = [6]byte{0x02, 0xee, 0, 0, 0, 9}
	pmGw6         = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	pmRemote6     = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}
	pmUplink6     = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	pmUplinkNH6   = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	pmSender6     = IP6{0x20, 0x01, 0x0d, 0xb8, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5}
)

// pmSplit sorts what the router transmitted into encapsulated frames on the
// underlay port and everything else.
func pmSplit(outs [][]byte, metas []PacketBuffer) (encap, other [][]byte, otherIf []uint16) {
	for i, o := range outs {
		if metas[i].OutputIf == 1 && len(o) > EthHeaderLen+vxlanOverIP &&
			o[EthHeaderLen+9] == 17 && binary.BigEndian.Uint16(o[EthHeaderLen+22:EthHeaderLen+24]) == vxlanPort {
			encap = append(encap, o)
			continue
		}
		other = append(other, o)
		otherIf = append(otherIf, metas[i].OutputIf)
	}
	return
}

// vxlanTableRig is the gateway rig with the tenant side (gateway and uplink)
// in one routing table and the underlay port in another.
func vxlanTableRig(tenant, underlay FibID) (*Dataplane, uint16) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, underlayPortMAC)
	dp.BindInterfaceV4Fib(1, underlay)
	dp.SetInterfaceAddr(1, pmVtepLocal)
	dp.AddNeighborStatic(1, pmVtepRemote, underlayNbrMAC)
	dp.AddRouteV4(pmVtepRemote, 32, pmVtepRemote, 1)
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	dp.AddVXLANTunnel(1, pmVtepLocal, pmVtepRemote, testVNI)
	bvi := dp.AddBVI(1, bviMAC)
	dp.BindInterfaceV4Fib(bvi, tenant)
	dp.SetInterfaceAddr(bvi, pmGw)
	dp.AddConnectedV4(pmGw&^0xff, 24, bvi)
	dp.SetPortMAC(2, pmUplinkMAC)
	dp.BindInterfaceV4Fib(2, tenant)
	dp.SetInterfaceAddr(2, pmUplinkIP)
	dp.AddNeighborStatic(2, pmUplinkNH, pmUplinkNHMAC)
	dp.AddRouteV4(0xcb007100, 24, pmUplinkNH, 2)
	dp.AddNeighborStatic(bvi, pmRemoteHost, pmRemoteMAC)
	return dp, bvi
}

// TestVXLANUnderlayLookupTable: the encapsulated packet is looked up in the
// table of the local VTEP, not in the table of whatever interface the inner
// frame came from. With the gateway in a routing table of its own the lookup
// used to run there and end as no-route; with the underlay in a table of its
// own it ran in the default one.
func TestVXLANUnderlayLookupTable(t *testing.T) {
	for _, c := range []struct {
		name             string
		tenant, underlay FibID
	}{
		{"tenant in table 7, VTEPs in the default table", 7, 0},
		{"tenant in the default table, VTEPs in table 5", 0, 5},
		{"tenant in table 7, VTEPs in table 5", 7, 5},
		{"one table for both", 0, 0},
	} {
		// known unicast: the inner packet's ingress is the uplink
		dp, _ := vxlanTableRig(c.tenant, c.underlay)
		inject(t, dp, 1, vxlanArrival(pmVtepRemote, pmVtepLocal, testVNI, innerFrame(bcast, pmRemoteMAC, 1)))
		outs, metas := injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+500))
		if encap, _, _ := pmSplit(outs, metas); len(encap) != 1 {
			t.Errorf("%s, known unicast: %d encapsulated frame(s) on the underlay, want 1 (drops %v)", c.name, len(encap), dropNames(dp))
		}

		// unknown unicast: flooded from the gateway
		dp, _ = vxlanTableRig(c.tenant, c.underlay)
		outs, metas = injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+500))
		if encap, _, _ := pmSplit(outs, metas); len(encap) != 1 {
			t.Errorf("%s, flood: %d encapsulated frame(s) on the underlay, want 1 (drops %v)", c.name, len(encap), dropNames(dp))
		}

		// bridged: a frame from the local member port
		dp, _ = vxlanTableRig(c.tenant, c.underlay)
		dp.BindInterfaceV4Fib(0, c.tenant) // a member port's own binding must not matter either
		inject(t, dp, 1, vxlanArrival(pmVtepRemote, pmVtepLocal, testVNI, innerFrame(bcast, pmRemoteMAC, 1)))
		outs, metas = injectAll(t, dp, 0, innerFrame(pmRemoteMAC, hostA, 2))
		if encap, _, _ := pmSplit(outs, metas); len(encap) != 1 {
			t.Errorf("%s, bridged: %d encapsulated frame(s) on the underlay, want 1 (drops %v)", c.name, len(encap), dropNames(dp))
		}
	}
}

// TestVXLANUnderlayTableFollowsVTEP: the tunnel follows its local VTEP when
// the interface that owns the address is moved to another table, and when the
// address is configured after the tunnel.
func TestVXLANUnderlayTableFollowsVTEP(t *testing.T) {
	send := func(dp *Dataplane) int {
		inject(t, dp, 1, vxlanArrival(pmVtepRemote, pmVtepLocal, testVNI, innerFrame(bcast, pmRemoteMAC, 1)))
		outs, metas := injectAll(t, dp, 2, mkBigV4(pmSender, pmRemoteHost, true, EthHeaderLen+500))
		encap, _, _ := pmSplit(outs, metas)
		return len(encap)
	}

	// The underlay port moves to table 5 after the tunnel exists. The route to
	// the remote VTEP is in table 5 only.
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, underlayPortMAC)
	dp.SetInterfaceAddr(1, pmVtepLocal)
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	dp.AddVXLANTunnel(1, pmVtepLocal, pmVtepRemote, testVNI)
	bvi := dp.AddBVI(1, bviMAC)
	dp.SetInterfaceAddr(bvi, pmGw)
	dp.AddConnectedV4(pmGw&^0xff, 24, bvi)
	dp.SetPortMAC(2, pmUplinkMAC)
	dp.SetInterfaceAddr(2, pmUplinkIP)
	dp.AddNeighborStatic(bvi, pmRemoteHost, pmRemoteMAC)
	dp.BindInterfaceV4Fib(1, 5)
	dp.AddNeighborStatic(1, pmVtepRemote, underlayNbrMAC)
	dp.AddRouteV4(pmVtepRemote, 32, pmVtepRemote, 1)
	if n := send(dp); n != 1 {
		t.Errorf("underlay port moved to table 5: %d encapsulated frame(s), want 1 (drops %v)", n, dropNames(dp))
	}

	// The local VTEP address is configured after the tunnel, on a port that is
	// already in table 5.
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, underlayPortMAC)
	dp.BindInterfaceV4Fib(1, 5)
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	dp.AddVXLANTunnel(1, pmVtepLocal, pmVtepRemote, testVNI)
	bvi = dp.AddBVI(1, bviMAC)
	dp.SetInterfaceAddr(bvi, pmGw)
	dp.AddConnectedV4(pmGw&^0xff, 24, bvi)
	dp.SetPortMAC(2, pmUplinkMAC)
	dp.SetInterfaceAddr(2, pmUplinkIP)
	dp.AddNeighborStatic(bvi, pmRemoteHost, pmRemoteMAC)
	dp.SetInterfaceAddr(1, pmVtepLocal)
	dp.AddNeighborStatic(1, pmVtepRemote, underlayNbrMAC)
	dp.AddRouteV4(pmVtepRemote, 32, pmVtepRemote, 1)
	if n := send(dp); n != 1 {
		t.Errorf("VTEP address configured after the tunnel: %d encapsulated frame(s), want 1 (drops %v)", n, dropNames(dp))
	}

	// The tunnel is created last, with everything else in place: what EVPN
	// does when a remote VTEP is advertised.
	dp = NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, underlayPortMAC)
	dp.BindInterfaceV4Fib(1, 5)
	dp.SetInterfaceAddr(1, pmVtepLocal)
	dp.AddNeighborStatic(1, pmVtepRemote, underlayNbrMAC)
	dp.AddRouteV4(pmVtepRemote, 32, pmVtepRemote, 1)
	dp.SetPortMAC(0, localPortMAC)
	dp.SetInterfaceL2Bridge(0, 1)
	bvi = dp.AddBVI(1, bviMAC)
	dp.SetInterfaceAddr(bvi, pmGw)
	dp.AddConnectedV4(pmGw&^0xff, 24, bvi)
	dp.SetPortMAC(2, pmUplinkMAC)
	dp.SetInterfaceAddr(2, pmUplinkIP)
	dp.AddNeighborStatic(bvi, pmRemoteHost, pmRemoteMAC)
	dp.AddVXLANTunnel(1, pmVtepLocal, pmVtepRemote, testVNI)
	if n := send(dp); n != 1 {
		t.Errorf("tunnel created last: %d encapsulated frame(s), want 1 (drops %v)", n, dropNames(dp))
	}
}

// TestVXLANUnderlayLookupTableScalar: the scalar path shares the encap. It has
// no gateway (scalar mode does not do IRB), so the frame is bridged from a
// member port that sits in another table.
func TestVXLANUnderlayLookupTableScalar(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 4})
	dp.SetPortMAC(1, underlayPortMAC)
	dp.SetInterfaceAddr(1, pmVtepLocal)
	dp.AddNeighborStatic(1, pmVtepRemote, underlayNbrMAC)
	dp.AddRouteV4(pmVtepRemote, 32, pmVtepRemote, 1)
	dp.SetPortMAC(0, localPortMAC)
	dp.BindInterfaceV4Fib(0, 7)
	dp.SetInterfaceL2Bridge(0, 1)
	dp.AddVXLANTunnel(1, pmVtepLocal, pmVtepRemote, testVNI)
	n := 0
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		if m.OutputIf == 1 {
			n++
		}
	}
	src := &rawSource{port: 0, pkts: [][]byte{
		innerFrame(bcast, hostA, 1), // flooded from the member port to the tunnel
	}}
	dp.RunScalar(src, 16, 1)
	if n != 1 {
		t.Errorf("scalar: %d frame(s) on the underlay, want 1 (drops %v)", n, dropNames(dp))
	}
}
