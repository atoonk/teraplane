// Package lacp is the Link Aggregation Control Protocol of IEEE 802.1AX
// (802.3ad) for one link bundle: the LACPDU codec, the receive, periodic,
// selection, mux and transmit machines, and the marker responder.
//
// The package is protocol only. It owns no socket, no goroutine and no clock:
// the caller hands it received frames, link changes and the time, and collects
// the frames to transmit and the set of members allowed to carry traffic. One
// Aggregator is not safe for concurrent use.
package lacp

import (
	"encoding/binary"
	"errors"
)

// Slow-protocol framing (IEEE 802.3 Annex 57A).
const (
	EtherType     = 0x8809 // Slow Protocols
	SubtypeLACP   = 1
	SubtypeMarker = 2

	pduLen = 110 // LACPDU and Marker PDU, both
	// FrameLen is a whole LACPDU on the wire, without the FCS.
	FrameLen = 14 + pduLen

	tlvActor      = 1
	tlvPartner    = 2
	tlvCollector  = 3
	infoLen       = 20
	collectorLen  = 16
	markerInfo    = 1
	markerResp    = 2
	markerInfoLen = 16
)

// SlowProtocolsMAC is the link-local group address every slow-protocol frame
// is sent to. A bridge never forwards it.
var SlowProtocolsMAC = [6]byte{0x01, 0x80, 0xc2, 0x00, 0x00, 0x02}

// State is the one-byte port state carried for the actor and the partner.
type State uint8

const (
	Activity        State = 1 << iota // sends LACPDUs unasked (active mode)
	Timeout                           // wants the other end to send every second (short timeout)
	Aggregation                       // the link may be bundled with others
	Synchronization                   // the link is in the right bundle
	Collecting                        // frames received on the link are accepted
	Distributing                      // frames are sent on the link
	Defaulted                         // no LACPDU from a partner: the partner fields are defaults
	Expired                           // the partner stopped sending; waiting before giving up
)

// String prints the state as eight flags, a dash for each bit that is clear:
// A activity, F fast (short timeout), G aggregation, S synchronization,
// C collecting, D distributing, d defaulted, e expired.
func (s State) String() string {
	const letters = "AFGSCDde"
	var b [8]byte
	for i := 0; i < 8; i++ {
		if s&(1<<i) != 0 {
			b[i] = letters[i]
		} else {
			b[i] = '-'
		}
	}
	return string(b[:])
}

// Info is what one end says about itself, or about the other end as it last
// heard it.
type Info struct {
	SystemPriority uint16
	System         [6]byte
	Key            uint16
	PortPriority   uint16
	Port           uint16
	State          State
}

// sameLink reports whether two Infos name the same port of the same system
// with the same key and the same willingness to aggregate: the fields that
// decide which bundle a link belongs to.
func (i Info) sameLink(o Info) bool {
	return i.Port == o.Port && i.PortPriority == o.PortPriority &&
		i.System == o.System && i.SystemPriority == o.SystemPriority &&
		i.Key == o.Key && (i.State&Aggregation) == (o.State&Aggregation)
}

// PDU is a version 1 LACPDU.
type PDU struct {
	Actor             Info
	Partner           Info
	CollectorMaxDelay uint16
}

var (
	errShort   = errors.New("lacp: frame too short")
	errNotSlow = errors.New("lacp: not a slow-protocol frame")
	errSubtype = errors.New("lacp: not an LACPDU")
	errVersion = errors.New("lacp: version 0")
	errTLV     = errors.New("lacp: actor or partner TLV malformed")
)

// Subtype returns the slow-protocol subtype of an untagged Ethernet frame and
// whether the frame is a slow-protocol frame at all.
func Subtype(frame []byte) (uint8, bool) {
	if len(frame) < 15 || binary.BigEndian.Uint16(frame[12:14]) != EtherType {
		return 0, false
	}
	return frame[14], true
}

// Parse decodes the LACPDU in an untagged Ethernet frame.
//
// A later protocol version keeps the version 1 layout and adds TLVs after the
// collector, so any version from 1 up is read as version 1 and the rest is
// ignored, as the standard asks of a version 1 receiver. The collector TLV and
// the terminator are not required: nothing here depends on them, and refusing
// a partner over padding would cost the link.
func Parse(frame []byte) (PDU, error) {
	var p PDU
	st, ok := Subtype(frame)
	if !ok {
		if len(frame) < 15 {
			return p, errShort
		}
		return p, errNotSlow
	}
	if st != SubtypeLACP {
		return p, errSubtype
	}
	b := frame[14:]
	if len(b) < 2+2*infoLen {
		return p, errShort
	}
	if b[1] == 0 {
		return p, errVersion
	}
	if b[2] != tlvActor || b[3] != infoLen || b[2+infoLen] != tlvPartner || b[3+infoLen] != infoLen {
		return p, errTLV
	}
	p.Actor = getInfo(b[4:])
	p.Partner = getInfo(b[4+infoLen:])
	if c := b[2+2*infoLen:]; len(c) >= 4 && c[0] == tlvCollector && c[1] == collectorLen {
		p.CollectorMaxDelay = binary.BigEndian.Uint16(c[2:4])
	}
	return p, nil
}

func getInfo(b []byte) Info {
	var i Info
	i.SystemPriority = binary.BigEndian.Uint16(b[0:2])
	copy(i.System[:], b[2:8])
	i.Key = binary.BigEndian.Uint16(b[8:10])
	i.PortPriority = binary.BigEndian.Uint16(b[10:12])
	i.Port = binary.BigEndian.Uint16(b[12:14])
	i.State = State(b[14])
	return i
}

func putInfo(b []byte, typ byte, i Info) {
	b[0], b[1] = typ, infoLen
	binary.BigEndian.PutUint16(b[2:4], i.SystemPriority)
	copy(b[4:10], i.System[:])
	binary.BigEndian.PutUint16(b[10:12], i.Key)
	binary.BigEndian.PutUint16(b[12:14], i.PortPriority)
	binary.BigEndian.PutUint16(b[14:16], i.Port)
	b[16] = byte(i.State)
	// b[17:20] reserved, zero
}

// AppendFrame appends the PDU as a whole Ethernet frame sent from src.
func (p PDU) AppendFrame(dst []byte, src [6]byte) []byte {
	n := len(dst)
	dst = append(dst, make([]byte, FrameLen)...)
	f := dst[n:]
	copy(f[0:6], SlowProtocolsMAC[:])
	copy(f[6:12], src[:])
	binary.BigEndian.PutUint16(f[12:14], EtherType)
	b := f[14:]
	b[0], b[1] = SubtypeLACP, 1
	putInfo(b[2:], tlvActor, p.Actor)
	putInfo(b[2+infoLen:], tlvPartner, p.Partner)
	c := b[2+2*infoLen:]
	c[0], c[1] = tlvCollector, collectorLen
	binary.BigEndian.PutUint16(c[2:4], p.CollectorMaxDelay)
	// Terminator TLV (type 0, length 0) and 50 reserved bytes: all zero.
	return dst
}

// MarkerResponse builds the answer to a Marker Information PDU: the same PDU
// with the TLV type turned into Marker Response, sent from src. It returns
// false for anything that is not a marker request (a response, another
// subtype, a short frame), which the caller drops.
//
// Teraplane never sends marker requests: it moves a flow between members
// without asking the partner to flush first. Answering is still required, so
// a partner that does use the marker protocol is not left waiting.
func MarkerResponse(frame []byte, src [6]byte) ([]byte, bool) {
	st, ok := Subtype(frame)
	if !ok || st != SubtypeMarker {
		return nil, false
	}
	b := frame[14:]
	if len(b) < 2+markerInfoLen || b[1] == 0 || b[2] != markerInfo || b[3] != markerInfoLen {
		return nil, false
	}
	out := make([]byte, FrameLen)
	copy(out[0:6], SlowProtocolsMAC[:])
	copy(out[6:12], src[:])
	binary.BigEndian.PutUint16(out[12:14], EtherType)
	n := len(b)
	if n > pduLen {
		n = pduLen
	}
	copy(out[14:], b[:n])
	out[14+2] = markerResp
	return out, true
}
