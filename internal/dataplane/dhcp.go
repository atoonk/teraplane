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

// OriginateFrom4 sends an IPv4 packet this router originates, routed in the
// table of ifID, when the next hop's MAC is known: the graph does the lookup,
// the rewrite and the transmit (InjectLocalFrom). Any other status says why
// it was not sent. On EgressPending the ARP request has left, and the caller
// may try again. Runs on a worker goroutine.
func (dp *Dataplane) OriginateFrom4(ip []byte, ifID uint16) EgressStatus {
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return EgressNoRoute
	}
	_, _, st := dp.egressAdj4(dp.v4FibIdx(ifID), binary.BigEndian.Uint32(ip[16:20]))
	if st == EgressOK && !dp.InjectLocalFrom(ip, ifID) {
		return EgressNoRoute // no buffer, counted under Drops
	}
	return st
}
