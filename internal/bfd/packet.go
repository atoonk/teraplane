// Package bfd holds the pure parts of BFD (RFC 5880/5881): the control packet
// and its IP/UDP framing. No sockets and no clock live here.
package bfd

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// Port is the UDP destination port of single-hop BFD control packets (RFC 5881).
const Port = 3784

const packetLen = 24

// State is the session state, valued as on the wire.
type State uint8

const (
	StateAdminDown State = 0
	StateDown      State = 1
	StateInit      State = 2
	StateUp        State = 3
)

func (s State) String() string {
	switch s {
	case StateAdminDown:
		return "admin-down"
	case StateDown:
		return "down"
	case StateInit:
		return "init"
	case StateUp:
		return "up"
	}
	return fmt.Sprintf("state(%d)", uint8(s))
}

// Diag is the diagnostic code, valued as on the wire.
type Diag uint8

const (
	DiagNone         Diag = 0
	DiagTimeExpired  Diag = 1
	DiagNeighborDown Diag = 3
	DiagAdminDown    Diag = 7
)

func (d Diag) String() string {
	switch d {
	case DiagNone:
		return "none"
	case DiagTimeExpired:
		return "detection-time-expired"
	case DiagNeighborDown:
		return "neighbor-signaled-down"
	case DiagAdminDown:
		return "admin-down"
	}
	return fmt.Sprintf("diag(%d)", uint8(d))
}

// Packet is a BFD control packet without authentication. Required Min Echo RX
// is always sent as 0 (no echo) and ignored on receipt.
type Packet struct {
	Diag                        Diag
	State                       State
	Poll, Final                 bool
	DetectMult                  uint8
	MyDisc, YourDisc            uint32
	DesiredMinTx, RequiredMinRx time.Duration // microseconds on the wire
}

// Marshal encodes the packet: version 1, length 24, C/A/D/M clear, echo 0.
func (p Packet) Marshal() []byte {
	b := make([]byte, packetLen)
	b[0] = 1<<5 | byte(p.Diag)&0x1f
	b[1] = byte(p.State) << 6
	if p.Poll {
		b[1] |= 0x20
	}
	if p.Final {
		b[1] |= 0x10
	}
	b[2] = p.DetectMult
	b[3] = packetLen
	binary.BigEndian.PutUint32(b[4:], p.MyDisc)
	binary.BigEndian.PutUint32(b[8:], p.YourDisc)
	binary.BigEndian.PutUint32(b[12:], uint32(p.DesiredMinTx/time.Microsecond))
	binary.BigEndian.PutUint32(b[16:], uint32(p.RequiredMinRx/time.Microsecond))
	return b
}

// ParsePacket applies the RFC 5880 6.8.6 reception checks that do not depend on
// session state. Your Discriminator vs. state is left to the session.
func ParsePacket(b []byte) (Packet, error) {
	if len(b) < packetLen {
		return Packet{}, errors.New("bfd: short packet")
	}
	if v := b[0] >> 5; v != 1 {
		return Packet{}, fmt.Errorf("bfd: version %d", v)
	}
	if n := int(b[3]); n < packetLen || n > len(b) {
		return Packet{}, fmt.Errorf("bfd: bad length %d", n)
	}
	if b[1]&0x04 != 0 {
		return Packet{}, errors.New("bfd: authentication not supported")
	}
	if b[1]&0x01 != 0 {
		return Packet{}, errors.New("bfd: multipoint bit set")
	}
	if b[2] == 0 {
		return Packet{}, errors.New("bfd: detect mult 0")
	}
	p := Packet{
		Diag:          Diag(b[0] & 0x1f),
		State:         State(b[1] >> 6),
		Poll:          b[1]&0x20 != 0,
		Final:         b[1]&0x10 != 0,
		DetectMult:    b[2],
		MyDisc:        binary.BigEndian.Uint32(b[4:]),
		YourDisc:      binary.BigEndian.Uint32(b[8:]),
		DesiredMinTx:  time.Duration(binary.BigEndian.Uint32(b[12:])) * time.Microsecond,
		RequiredMinRx: time.Duration(binary.BigEndian.Uint32(b[16:])) * time.Microsecond,
	}
	if p.MyDisc == 0 {
		return Packet{}, errors.New("bfd: my discriminator 0")
	}
	return p, nil
}
