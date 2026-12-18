package dataplane

import "encoding/binary"

// DHCP client support in the dataplane. The protocol runs outside (the
// runner); the dataplane only hands it the server's replies. A reply (UDP
// source port 67, destination 68, a BOOTREPLY for the client's own hardware
// address) arriving on an interface that runs a client goes to the DHCPSink
// and is consumed, whatever its destination IP or MAC: it may be broadcast,
// unicast to the address being offered (which the interface does not have
// yet) and the port MAC, or, while renewing, unicast to the leased address.
// Received checksums are not validated here.
//
// Anything else from port 67 to port 68 is not this client's and is left to
// the graph: a relay's reply to a client behind this router is forwarded like
// any other packet.

// DHCPSink receives DHCP replies. It is called on a worker goroutine in the
// receive path: it must copy the packet (the buffer is reused as soon as it
// returns) and must not block. l3 starts at the IP header.
type DHCPSink interface {
	DHCPPacket(ifID uint16, l3 []byte)
}

// SetDHCPSink attaches (nil detaches) the consumer of DHCP replies. Called on
// the worker goroutine via the runner mailbox.
func (dp *Dataplane) SetDHCPSink(s DHCPSink) { dp.dhcpSink = s }

// SetDHCP marks whether a logical interface runs a DHCP client, and the
// hardware address the client sends as its own (chaddr): a reply is the
// client's when it carries that address. Called on the worker goroutine via
// the runner mailbox.
func (dp *Dataplane) SetDHCP(ifID uint16, on bool, mac [6]byte) {
	if int(ifID) >= len(dp.ifs.entries) {
		return
	}
	dp.ifs.entries[ifID].dhcp = on
	dp.ifs.entries[ifID].dhcpMAC = mac
	dp.hasDHCP = false
	for i := range dp.ifs.entries {
		if dp.ifs.entries[i].dhcp {
			dp.hasDHCP = true
			break
		}
	}
}

// dhcpRx takes a DHCP reply on an interface that runs a client: ErrLocalConsumed
// when it did, ErrNone to leave the frame alone.
func (dp *Dataplane) dhcpRx(m *PacketBuffer, d []byte, next uint8) ErrorCode {
	if next != EthNextIP4 || int(m.InputIf) >= len(dp.ifs.entries) || !dp.ifs.entries[m.InputIf].dhcp {
		return ErrNone
	}
	l3 := int(m.L3Off)
	if len(d) < l3+20 || d[l3+9] != protoUDP || binary.BigEndian.Uint16(d[l3+6:])&0x3fff != 0 {
		return ErrNone // not UDP, or a fragment
	}
	u := l3 + int(d[l3]&0x0f)*4
	if len(d) < u+8 || binary.BigEndian.Uint16(d[u:]) != 67 || binary.BigEndian.Uint16(d[u+2:]) != 68 {
		return ErrNone
	}
	// The BOOTP header follows: op at 0 (2 is a reply), chaddr at 28.
	b := u + 8
	if len(d) < b+34 || d[b] != 2 || [6]byte(d[b+28:b+34]) != dp.ifs.entries[m.InputIf].dhcpMAC {
		return ErrNone // somebody else's, or no reply at all: forwarded or dropped as any packet
	}
	if dp.dhcpSink != nil {
		dp.dhcpSink.DHCPPacket(m.InputIf, d[l3:])
	}
	return ErrLocalConsumed
}

// NextHopOn4 is the MAC of the next hop toward dst from ifID, routed in
// ifID's table, when that next hop is on ifID itself. A route that leaves by
// another interface is EgressNoRoute: what a DHCP client sends for its server
// belongs on its own link, whatever else the table holds (another client's
// network, a LAN with the server's address). Of a route with several next
// hops it is the first one on ifID, whichever of them a packet's flow would
// pick: the caller sends the frame itself, to this MAC out of ifID's port, so
// no second lookup can choose another path. On EgressPending the ARP request
// has left on ifID. Runs on a worker goroutine.
func (dp *Dataplane) NextHopOn4(ifID uint16, dst uint32) ([6]byte, EgressStatus) {
	fibIdx := dp.v4FibIdx(ifID)
	if int(fibIdx) >= len(dp.v4Fibs) {
		return [6]byte{}, EgressNoTable
	}
	h, plen := dp.v4Fibs[fibIdx].LookupPlen(dst)
	if h == 0 {
		return [6]byte{}, EgressNoRoute
	}
	paths := []uint32{h}
	if fwdIsObj(h) && fwdKind(h) == fwdLB {
		paths = dp.lb[fwdIndex(h)].buckets
	}
	var last uint32
	for _, b := range paths {
		a := dp.adjRepresentative(b)
		if a == 0 || a == last {
			continue
		}
		last = a
		// Before egressOfAdj4, which asks for the MAC of a next hop it has
		// none for: no ARP request leaves by an interface that is not ifID.
		if dp.Adj[a].Kind != AdjLocal && dp.Adj[a].IfID != ifID {
			continue
		}
		adj, _, st := dp.egressOfAdj4(a, dst, plen)
		if adj != nil && adj.IfID != ifID {
			continue
		}
		if st != EgressOK {
			return [6]byte{}, st
		}
		return [6]byte(adj.L2[:6]), EgressOK
	}
	return [6]byte{}, EgressNoRoute
}

// RawTxReady reports whether a frame handed to TxSlow for port would leave: a
// bond needs a member to send on. Runs on a worker goroutine.
func (dp *Dataplane) RawTxReady(port uint16) bool {
	if dp.hasBond && int(port) < len(dp.ifs.entries) {
		if bs := dp.ifs.entries[port].bond; bs != nil {
			return len(bs.buckets) != 0
		}
	}
	return true
}

// dhcpClientFrame reports whether frame is an untagged IPv4 UDP datagram from
// the DHCP client port to the server port (68 to 67): what a DHCP client sends.
func dhcpClientFrame(frame []byte) bool {
	if len(frame) < EthHeaderLen+20+8 || binary.BigEndian.Uint16(frame[12:14]) != EtherTypeIPv4 {
		return false
	}
	ip := frame[EthHeaderLen:]
	ihl := int(ip[0]&0x0f) * 4
	if ip[0]>>4 != 4 || ihl < 20 || ip[9] != protoUDP || len(ip) < ihl+8 {
		return false
	}
	return binary.BigEndian.Uint16(ip[ihl:]) == 68 && binary.BigEndian.Uint16(ip[ihl+2:]) == 67
}
