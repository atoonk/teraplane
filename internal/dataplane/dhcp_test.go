package dataplane

import (
	"bytes"
	"encoding/binary"
	"testing"
)

type dhcpSinkT struct {
	ifs  []uint16
	pkts [][]byte
}

func (s *dhcpSinkT) DHCPPacket(ifID uint16, l3 []byte) {
	s.ifs = append(s.ifs, ifID)
	s.pkts = append(s.pkts, append([]byte(nil), l3...))
}

var bcastMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// dhcpReply is a server (192.0.2.254) reply for the client of the rig's
// interface (chaddr vrIfMAC), UDP 67 -> 68.
func dhcpReply(dstMAC [6]byte, vlan uint16, dstIP uint32) []byte {
	return dhcpReplyFor(vrIfMAC, dstMAC, vlan, dstIP)
}

// dhcpReplyFor is a BOOTREPLY for the client whose hardware address is chaddr.
func dhcpReplyFor(chaddr, dstMAC [6]byte, vlan uint16, dstIP uint32) []byte {
	u := make([]byte, 8+240)
	binary.BigEndian.PutUint16(u[0:], 67)
	binary.BigEndian.PutUint16(u[2:], 68)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	b := u[8:]
	b[0], b[1], b[2] = 2, 1, 6 // BOOTREPLY, Ethernet, 6-byte address
	copy(b[28:], chaddr[:])
	return mkIP4(dstMAC, vrFarMAC, vlan, 0xc00002fe, dstIP, protoUDP, u)
}

func TestDHCPRx(t *testing.T) {
	for _, path := range vrPaths {
		t.Run(path.name, func(t *testing.T) {
			dp := vrrpRig(t)
			sub := dp.AddInterface(0, 100)
			sink := &dhcpSinkT{}
			dp.SetDHCPSink(sink)
			dp.SetDHCP(0, true, vrIfMAC)
			dp.SetDHCP(sub, true, vrIfMAC)
			consumed := dp.Drops[ErrLocalConsumed]

			cases := []struct {
				name string
				pkt  []byte
				ifID uint16
				l3   int
			}{
				{"broadcast", dhcpReply(bcastMAC, 0, 0xffffffff), 0, EthHeaderLen},
				{"unicast to yiaddr and the port MAC", dhcpReply(vrIfMAC, 0, 0xc0000263), 0, EthHeaderLen},
				{"renewing, to the leased address", dhcpReply(vrIfMAC, 0, vrOwn), 0, EthHeaderLen},
				{"VLAN", dhcpReply(bcastMAC, 100, 0xffffffff), sub, EthHeaderLen + VlanTagLen},
			}
			for i, c := range cases {
				if out := path.send(t, dp, 0, c.pkt); out != nil {
					t.Fatalf("%s: sent on", c.name)
				}
				if len(sink.pkts) != i+1 || sink.ifs[i] != c.ifID || !bytes.Equal(sink.pkts[i], c.pkt[c.l3:]) {
					t.Fatalf("%s: not handed over right (%d pkts, ifs %v)", c.name, len(sink.pkts), sink.ifs)
				}
			}
			if got := dp.Drops[ErrLocalConsumed] - consumed; got != uint64(len(cases)) {
				t.Fatalf("local-consumed grew by %d, want %d", got, len(cases))
			}

			n := len(sink.pkts)
			// Not a reply: a fragment, a request (68 -> 67), a truncated UDP header.
			frag := dhcpReply(bcastMAC, 0, 0xffffffff)
			frag[EthHeaderLen+6] = 0x20 // more fragments
			req := dhcpReply(bcastMAC, 0, 0xffffffff)
			req[EthHeaderLen+IPv4HeaderLen+1], req[EthHeaderLen+IPv4HeaderLen+3] = 68, 67
			short := dhcpReply(bcastMAC, 0, 0xffffffff)[:EthHeaderLen+IPv4HeaderLen+3]
			// Nor this client's: a reply for another hardware address (a relay
			// answering a client behind this router), a BOOTREQUEST from port
			// 67 (a relay forwarding one), a UDP payload too short to say.
			other := dhcpReplyFor([6]byte{2, 0, 0, 0, 0, 0x99}, vrIfMAC, 0, vrOwn)
			bootreq := dhcpReply(vrIfMAC, 0, vrOwn)
			bootreq[EthHeaderLen+IPv4HeaderLen+8] = 1
			stub := dhcpReply(vrIfMAC, 0, vrOwn)[:EthHeaderLen+IPv4HeaderLen+8+20]
			for _, p := range [][]byte{frag, req, short, other, bootreq, stub} {
				path.send(t, dp, 0, p)
			}
			if got := dp.Drops[ErrLocalConsumed] - consumed; got != uint64(len(cases)) {
				t.Fatalf("local-consumed grew to %d on packets that are not this client's, want %d", got, len(cases))
			}
			// And one in transit, a relay's reply for a host past the router:
			// routed out of port 1 to the next router, as any packet.
			transit := dhcpReplyFor([6]byte{2, 0, 0, 0, 0, 0x98}, vrIfMAC, 0, vrFar)
			if out := path.send(t, dp, 0, transit); out == nil || [6]byte(out[0:6]) != vrFarMAC {
				t.Fatalf("a reply for another client, in transit, was not forwarded: %v", dropNames(dp))
			}
			// An interface that runs no client.
			path.send(t, dp, 1, dhcpReply(bcastMAC, 0, 0xffffffff))
			path.send(t, dp, 1, dhcpReply(vrUpMAC, 0, vrUp))
			if len(sink.pkts) != n {
				t.Fatalf("%d packets reached the sink that should not have", len(sink.pkts)-n)
			}

			// Off again, and the check is gone; no sink still consumes.
			dp.SetDHCP(0, false, [6]byte{})
			dp.SetDHCP(sub, false, [6]byte{})
			if dp.hasDHCP {
				t.Fatal("hasDHCP still set")
			}
			path.send(t, dp, 0, dhcpReply(bcastMAC, 0, 0xffffffff))
			if len(sink.pkts) != n {
				t.Fatal("reply taken after SetDHCP(false)")
			}
			dp.SetDHCPSink(nil)
			dp.SetDHCP(0, true, vrIfMAC)
			consumed = dp.Drops[ErrLocalConsumed]
			path.send(t, dp, 0, dhcpReply(bcastMAC, 0, 0xffffffff))
			if dp.Drops[ErrLocalConsumed] != consumed+1 {
				t.Fatal("reply with no sink not consumed")
			}
		})
	}
}

// What a DHCP client sends for its server leaves by its own interface or not
// at all: a route out of another one is no route for it.
func TestNextHopOn4OwnInterfaceOnly(t *testing.T) {
	dp := vrrpRig(t)
	if mac, st := dp.NextHopOn4(1, vrFar); st != EgressOK || mac != vrFarMAC {
		t.Fatalf("on its own link: %x %v", mac, st)
	}
	if _, st := dp.NextHopOn4(0, vrFar); st != EgressNoRoute {
		t.Fatalf("toward a host on the other port: %v, want EgressNoRoute", st)
	}
}

// On a VLAN of a port the next hop is the VLAN's own: NextHopOn4 takes it
// there, and refuses it from the untagged interface of the same port.
func TestNextHopOn4VLAN(t *testing.T) {
	dp := vrrpRig(t)
	sub := dp.AddInterface(0, 100)
	const subNet, subNH = 0xcb007100, 0xcb007109 // 203.0.113.0/24, .9
	dp.SetInterfaceAddr(sub, subNet+2)
	dp.AddConnectedV4(subNet, 24, sub)
	nhMAC := [6]byte{2, 0xcc, 0, 0, 0, 9}
	dp.AddNeighborStatic(sub, subNH, nhMAC)
	if mac, st := dp.NextHopOn4(sub, subNH); st != EgressOK || mac != nhMAC {
		t.Fatalf("on the VLAN: %x %v", mac, st)
	}
	if _, st := dp.NextHopOn4(0, subNH); st != EgressNoRoute {
		t.Fatalf("from the untagged interface of the same port: %v, want EgressNoRoute", st)
	}
}

// Of a route with several next hops, NextHopOn4 answers with the one on the
// interface asked about, for every destination: not with whichever the first
// bucket holds, and not with none because that one is elsewhere.
func TestNextHopOn4ECMP(t *testing.T) {
	dp, macs, nh := ecmp3(t)
	dp.AddRouteV4Multi(0xc6336400, 24, nh[:2], []uint16{0, 1})
	for i := uint32(1); i < 255; i++ {
		for ifID := uint16(0); ifID < 2; ifID++ {
			if via, st := dp.NextHopOn4(ifID, 0xc6336400+i); st != EgressOK || via != macs[ifID] {
				t.Fatalf("198.51.100.%d from interface %d: %x %v, want %x", i, ifID, via, st, macs[ifID])
			}
		}
		if _, st := dp.NextHopOn4(2, 0xc6336400+i); st != EgressNoRoute {
			t.Fatalf("198.51.100.%d from an interface with no path: %v", i, st)
		}
	}
}

// The bridge hands the gateway of a domain (its irb unit) the replies the
// DHCP client is waiting for, as it does on a routed port. A broadcast reply
// is also flooded on: other members of the domain may be waiting for it.
func TestDHCPOnBVIUnicast(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	sink := &dhcpSinkT{}
	dp.SetDHCPSink(sink)
	dp.SetDHCP(bvi, true, bviMAC)
	pkt := dhcpReplyFor(bviMAC, bviMAC, 0, hostIP)
	outs, _ := injectAll(t, dp, 0, pkt)
	if len(outs) != 0 {
		t.Fatalf("the reply was forwarded %d times", len(outs))
	}
	if len(sink.pkts) != 1 || sink.ifs[0] != bvi || !bytes.Equal(sink.pkts[0], pkt[EthHeaderLen:]) {
		t.Fatalf("not handed over right (%d pkts, ifs %v)", len(sink.pkts), sink.ifs)
	}
}

func TestDHCPOnBVIFlooded(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	sink := &dhcpSinkT{}
	dp.SetDHCPSink(sink)
	dp.SetDHCP(bvi, true, bviMAC)
	pkt := dhcpReplyFor(bviMAC, bcastMAC, 0, 0xffffffff)
	outs, metas := injectAll(t, dp, 0, pkt)
	if len(sink.pkts) != 1 || sink.ifs[0] != bvi || !bytes.Equal(sink.pkts[0], pkt[EthHeaderLen:]) {
		t.Fatalf("not handed over right (%d pkts, ifs %v)", len(sink.pkts), sink.ifs)
	}
	if len(outs) != 1 || metas[0].OutputIf != 1 {
		t.Fatalf("the reply went to %d members, want the one other member", len(outs))
	}
}

func TestDHCPOnBVIOff(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	sink := &dhcpSinkT{}
	dp.SetDHCPSink(sink)
	dp.SetDHCP(bvi, true, bviMAC)
	dp.SetDHCP(bvi, false, bviMAC)
	injectAll(t, dp, 0, dhcpReplyFor(bviMAC, bcastMAC, 0, 0xffffffff))
	injectAll(t, dp, 0, dhcpReplyFor(bviMAC, bviMAC, 0, hostIP))
	if len(sink.pkts) != 0 {
		t.Fatalf("a reply was taken on an irb unit without dhcp")
	}
}

// A gateway detached from its domain sends nothing into it but what its DHCP
// client sends: the RELEASE of the lease it held there, which a commit that
// took the gateway away gives back only after the detach.
func TestDHCPFromDetachedBVI(t *testing.T) {
	dp, bvi := irbHome(t, 0)
	udp := func(src, dst uint16) []byte {
		u := make([]byte, 8+240)
		binary.BigEndian.PutUint16(u[0:], src)
		binary.BigEndian.PutUint16(u[2:], dst)
		binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
		return u
	}
	const server = 0xc00002fe
	client := mkIP4(hostA, bviMAC, 0, hostIP, server, protoUDP, udp(68, 67))
	others := map[string][]byte{
		"from the server port": mkIP4(hostA, bviMAC, 0, hostIP, server, protoUDP, udp(67, 68)),
		"to another port":      mkIP4(hostA, bviMAC, 0, hostIP, server, protoUDP, udp(68, 53)),
		"not UDP":              mkIP4(hostA, bviMAC, 0, hostIP, server, protoTCP, udp(68, 67)),
	}
	send := func(frame []byte) (ports []uint16) {
		dp.TxHook = func(_ BufferID, m *PacketBuffer, _ []byte) { ports = append(ports, m.OutputIf) }
		dp.TxRawBatch([]RawFrame{{Port: bvi, Data: frame}})
		dp.RunPending()
		dp.TxHook = nil
		return ports
	}
	if p := send(client); len(p) != 2 {
		t.Fatalf("attached: the client's frame left by %v, want both members", p)
	}
	for name, f := range others {
		if p := send(f); len(p) != 2 {
			t.Fatalf("attached: a frame %s left by %v, want both members", name, p)
		}
	}
	dp.DetachBVI(1)
	if p := send(client); len(p) != 2 {
		t.Fatalf("detached: the client's frame left by %v, want both members", p)
	}
	for name, f := range others {
		was := dp.Drops[ErrNoRoute]
		if p := send(f); len(p) != 0 || dp.Drops[ErrNoRoute] != was+1 {
			t.Fatalf("detached: a frame %s left by %v (no-route drops %d to %d), want dropped", name, p, was, dp.Drops[ErrNoRoute])
		}
	}
	dp.AddBVI(1, bviMAC) // back in service: everything goes again
	for name, f := range others {
		if p := send(f); len(p) != 2 {
			t.Fatalf("attached again: a frame %s left by %v", name, p)
		}
	}
}
