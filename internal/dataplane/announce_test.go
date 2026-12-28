package dataplane

import (
	"encoding/binary"
	"testing"
)

// announced is what left the router for one announcement call: per frame the
// interface it left on, the source MAC and the address announced.
type announced struct {
	outIf uint16
	src   [6]byte
	arp   uint32
	na    IP6
}

func announceTx(dp *Dataplane, fn func()) (got []announced) {
	dp.TxHook = func(_ BufferID, m *PacketBuffer, b []byte) {
		a := announced{outIf: m.OutputIf, src: [6]byte(b[6:12])}
		if binary.BigEndian.Uint16(b[12:14]) == EtherTypeVlan {
			// Without the tag. The packet itself stays as it is: the first part has no
			// room behind it, so append makes a copy.
			b = append(b[:12:12], b[12+VlanTagLen:]...)
		}
		if binary.BigEndian.Uint16(b[12:14]) == etherTypeARP {
			a.arp = binary.BigEndian.Uint32(b[EthHeaderLen+14:])
		} else {
			a.na = IP6(b[EthHeaderLen+IPv6HeaderLen+8 : EthHeaderLen+IPv6HeaderLen+24])
		}
		got = append(got, a)
	}
	fn()
	dp.RunPending()
	dp.TxHook = nil
	return got
}

// An address added to a running interface is announced once, from the
// interface's MAC: a host that had it at another MAC learns the new one now.
// An address the interface does not have is not announced, and neither is one
// a virtual router holds (VRRP announces that, from the virtual MAC).
func TestAnnounceAddr(t *testing.T) {
	dp := vrrpRig(t)
	got := announceTx(dp, func() { dp.AnnounceAddr4(0, vrOwn); dp.AnnounceAddr6(0, vrOwn6) })
	if len(got) != 2 || got[0].arp != vrOwn || got[1].na != vrOwn6 {
		t.Fatalf("announced %+v, want one ARP for %x and one NA for %x", got, vrOwn, vrOwn6)
	}
	for _, a := range got {
		if a.src != vrIfMAC {
			t.Fatalf("an announcement left from %x, want the interface's %x", a.src, vrIfMAC)
		}
	}
	if got := announceTx(dp, func() { dp.AnnounceAddr4(0, 0x0a630001); dp.AnnounceAddr6(0, IP6{0x20, 0x01, 0xd, 0xb8, 0xff, 15: 1}) }); len(got) != 0 {
		t.Fatalf("announced %+v for addresses the interface does not have", got)
	}
	vrSetBoth(t, dp, true)
	if got := announceTx(dp, func() { dp.AnnounceAddr4(0, vrVIP); dp.AnnounceAddr6(0, vrVIP6) }); len(got) != 0 {
		t.Fatalf("announced %+v for a virtual router's addresses", got)
	}
}

// From a BVI the announcement goes into the bridge domain, out of its member
// ports, with the BVI's MAC. It has no port of its own to leave by.
func TestAnnounceAddrFromBVI(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 3})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	dp.SetPortMAC(2, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x03})
	dp.SetInterfaceL2Bridge(1, 1)
	dp.SetInterfaceL2Bridge(2, 1)
	mac := [6]byte{0x02, 0, 0, 0, 5, 1}
	bvi := dp.AddBVI(1, mac)
	v6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 5, 15: 1}
	dp.SetInterfaceAddr(bvi, 0x0a050001)
	dp.SetInterfaceAddr6(bvi, v6)
	got := announceTx(dp, func() { dp.AnnounceAddr4(bvi, 0x0a050001); dp.AnnounceAddr6(bvi, v6) })
	seen := map[uint16][2]bool{}
	for _, a := range got {
		if a.src != mac {
			t.Fatalf("an announcement left from %x, want the BVI's %x", a.src, mac)
		}
		s := seen[a.outIf]
		s[0], s[1] = s[0] || a.arp == 0x0a050001, s[1] || a.na == v6
		seen[a.outIf] = s
	}
	if len(got) != 4 || seen[1] != [2]bool{true, true} || seen[2] != [2]bool{true, true} {
		t.Fatalf("announced %+v, want the ARP and the NA on each of the two member ports", got)
	}
}

// A tunnel has no link layer to announce an address on: nothing is sent, and
// nothing is taken from the pool.
func TestAnnounceAddrOnATunnel(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetPortMAC(1, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x02})
	gre := dp.AddGRETunnel(0xc0000201, 0xc0000202, GREOptions{})
	v6 := IP6{0x20, 0x01, 0x0d, 0xb8, 0, 9, 15: 1}
	dp.SetInterfaceAddr(gre, 0x0a090001)
	dp.SetInterfaceAddr6(gre, v6)
	free := dp.Pool.NumFree()
	got := announceTx(dp, func() {
		dp.AnnounceAddr4(gre, 0x0a090001)
		dp.AnnounceAddr6(gre, v6)
	})
	if len(got) != 0 {
		t.Errorf("a tunnel's address was announced in an Ethernet frame: %+v", got)
	}
	if now := dp.Pool.NumFree(); now != free {
		t.Errorf("%d buffers free before, %d after", free, now)
	}
}

// A VLAN on a bond announces through a member that sends now, not through
// the port it was created on: that one may have left the bond or lost its
// link since, and under LACP a member outside the bundle sends nothing.
func TestAnnounceAddrOnABondVLAN(t *testing.T) {
	for _, mode := range []string{"the first member down", "lacp, the second member distributing", "the first member removed"} {
		t.Run(mode, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2})
			mac := [6]byte{2, 0, 0, 0, 0, 7}
			dp.SetPortMAC(0, mac)
			dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 8})
			b := dp.AddBond(mac, []uint16{0, 1})
			v := dp.AddBondSubif(b, 100)
			switch mode {
			case "lacp, the second member distributing":
				dp.SetBondLACP(b, true, []uint16{1})
			case "the first member removed":
				dp.SetBondMembers(b, []uint16{1})
			}
			dp.SetBondActive(b, []uint16{1})
			ip, ip6 := uint32(0xc0000201), IP6{0x20, 1, 0xd, 0xb8, 15: 1}
			for _, ifID := range []uint16{b, v} {
				dp.SetInterfaceAddr(ifID, ip)
				dp.SetInterfaceAddr6(ifID, ip6)
				got := announceTx(dp, func() { dp.AnnounceAddr4(ifID, ip); dp.AnnounceAddr6(ifID, ip6) })
				if len(got) != 2 || got[0].outIf != 1 || got[1].outIf != 1 {
					t.Errorf("interface %d: sent %+v, want both on port 1 (dropped by LACP: %d)", ifID, got, dp.Drops[ErrLACPNotDistributing])
				}
			}
		})
	}
}

// A bond with no member to send on announces nothing: not through the member
// it was made with (which may have left it), and not through one LACP has not
// admitted.
func TestAnnounceAddrOnABondThatSendsNothing(t *testing.T) {
	for _, mode := range []string{"every member down", "lacp, nobody distributing", "the first member removed, the other down"} {
		t.Run(mode, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2})
			mac := [6]byte{2, 0, 0, 0, 0, 7}
			dp.SetPortMAC(0, mac)
			dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 8})
			b := dp.AddBond(mac, []uint16{0, 1})
			v := dp.AddBondSubif(b, 100)
			switch mode {
			case "lacp, nobody distributing":
				dp.SetBondLACP(b, true, nil)
			case "the first member removed, the other down":
				dp.SetBondMembers(b, []uint16{1})
			}
			dp.SetBondActive(b, nil)
			ip, ip6 := uint32(0xc0000201), IP6{0x20, 1, 0xd, 0xb8, 15: 1}
			for _, ifID := range []uint16{b, v} {
				dp.SetInterfaceAddr(ifID, ip)
				dp.SetInterfaceAddr6(ifID, ip6)
				if got := announceTx(dp, func() { dp.AnnounceAddr4(ifID, ip); dp.AnnounceAddr6(ifID, ip6) }); len(got) != 0 {
					t.Errorf("interface %d: sent %+v, want nothing", ifID, got)
				}
			}
		})
	}
}

// A VLAN on a bond asks for its neighbors through a member the bond has now,
// as the bond does: not through the one it had when the VLAN was made.
func TestBondVLANAsksThroughALiveMember(t *testing.T) {
	for _, mode := range []string{"the first member down", "the first member removed"} {
		t.Run(mode, func(t *testing.T) {
			dp := NewForwarder(Config{Routes: -1, Outputs: 2})
			mac := [6]byte{2, 0, 0, 0, 0, 7}
			dp.SetPortMAC(0, mac)
			dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 8})
			b := dp.AddBond(mac, []uint16{0, 1})
			v := dp.AddBondSubif(b, 100)
			if mode == "the first member removed" {
				dp.SetBondMembers(b, []uint16{1})
			}
			dp.SetBondActive(b, []uint16{1})
			for _, ifID := range []uint16{b, v} {
				dp.SetInterfaceAddr(ifID, 0xc0000201)
				var out []uint16
				dp.TxHook = func(_ BufferID, m *PacketBuffer, _ []byte) { out = append(out, m.OutputIf) }
				dp.sendArpRequest(ifID, 0xc0000209)
				dp.RunPending()
				dp.TxHook = nil
				if len(out) != 1 || out[0] != 1 {
					t.Errorf("interface %d: the request left on %v, want port 1", ifID, out)
				}
			}
		})
	}
}
