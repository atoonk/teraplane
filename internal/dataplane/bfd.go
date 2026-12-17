package dataplane

import "encoding/binary"

// BFD (RFC 5880/5881) support in the dataplane. The protocol runs outside (the
// daemon); the dataplane only hands it the control packets: UDP to port 3784,
// addressed to the router, arriving on an interface marked as running BFD. The
// TTL / hop limit (255) is checked by the daemon, not here.

const bfdPort = 3784

// BFDSink receives BFD control packets. It is called on a worker goroutine in
// the receive path: it must copy the packet (the buffer is reused as soon as it
// returns) and must not block. l3 starts at the IP header.
type BFDSink interface {
	BFDPacket(ifID uint16, l3 []byte)
}

// SetBFDSink attaches (nil detaches) the consumer of BFD packets. Called on the
// worker goroutine via the runner mailbox.
func (dp *Dataplane) SetBFDSink(s BFDSink) { dp.bfdSink = s }

// SetBFD marks whether a logical interface runs BFD. Called on the worker
// goroutine via the runner mailbox.
func (dp *Dataplane) SetBFD(ifID uint16, on bool) {
	if int(ifID) >= len(dp.ifs.entries) {
		return
	}
	dp.ifs.entries[ifID].bfd = on
	dp.hasBFD = false
	for i := range dp.ifs.entries {
		if dp.ifs.entries[i].bfd {
			dp.hasBFD = true
			break
		}
	}
}

// bfdRx hands a BFD control packet (already known to be addressed to us) to the
// sink: true when it took it.
func (dp *Dataplane) bfdRx(m *PacketBuffer, d []byte, v6 bool) bool {
	if m.isSuperFrame() || int(m.InputIf) >= len(dp.ifs.entries) || !dp.ifs.entries[m.InputIf].bfd {
		return false
	}
	l3 := int(m.L3Off)
	var u int
	if v6 {
		// Only UDP directly after the fixed header: BFD does not use extension headers.
		if len(d) < l3+40+8 || d[l3+6] != protoUDP {
			return false
		}
		u = l3 + 40
	} else {
		if len(d) < l3+20 || d[l3+9] != protoUDP || binary.BigEndian.Uint16(d[l3+6:])&0x3fff != 0 {
			return false // not UDP, or a fragment
		}
		u = l3 + int(d[l3]&0x0f)*4
		if len(d) < u+8 {
			return false
		}
	}
	if binary.BigEndian.Uint16(d[u+2:]) != bfdPort {
		return false
	}
	if dp.bfdSink != nil {
		dp.bfdSink.BFDPacket(m.InputIf, d[l3:])
	}
	return true
}
