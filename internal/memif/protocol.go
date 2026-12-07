// Package memif implements a VPP-compatible shared-memory interface (memif
// protocol version 2.0). The router acts as the memif MASTER: it listens on a
// UNIX SOCK_SEQPACKET socket, and peers connect as SLAVES that allocate the
// shared memory and pass the region/interrupt file descriptors over SCM_RIGHTS.
//
// This file is the control-channel codec. Every control message is exactly one
// 128-byte datagram whose first 16-bit word is the message type and whose
// payload begins at byte offset 2 (the C structs are __attribute__((packed))).
// Offsets here are hard-coded to the on-wire ABI rather than derived from Go
// struct layout, and verified byte-for-byte against VPP 26.02
// (src/plugins/memif/memif.h). All integers are little-endian (memif has no
// byte-swapping; both peers must share endianness, which is fine same-host).
package memif

import (
	"encoding/binary"
	"fmt"
)

// Protocol constants (memif.h).
const (
	Version uint16 = 0x0200    // major 2, minor 0
	Cookie  uint32 = 0x3E31F20 // written into every ring header; master validates it
	MsgSize        = 128       // every control datagram is exactly this many bytes
	// MaxRegionSize caps a peer-requested shared-memory region. A hostile peer
	// must not be able to make the master mmap an arbitrary/gigantic size. 1 GiB
	// is far above any legitimate ring+buffer region (jumbo rings of 64-bit MTU
	// buffers are a few MiB).
	MaxRegionSize uint64 = 1 << 30
	SecretSize           = 24
	NameSize             = 32
	IfNameSize           = 32
	CacheLine            = 64
)

// Advertised limits (sent in HELLO as MAX INDICES, not counts; the peer clamps
// with min(). Matches VPP's MEMIF_MAX_* / defaults).
const (
	MaxRegionIndex   uint16 = 255
	MaxS2MRingIndex  uint16 = 255
	MaxM2SRingIndex  uint16 = 255
	MaxLog2RingSize  uint8  = 14
	DefaultLog2Ring  uint8  = 10   // 1024 slots
	DefaultBufferLen uint32 = 2048 // MEMIF_DEFAULT_BUFFER_SIZE
)

// MsgType is the 16-bit message discriminator at offset 0.
type MsgType uint16

const (
	MsgNone       MsgType = 0
	MsgAck        MsgType = 1
	MsgHello      MsgType = 2
	MsgInit       MsgType = 3
	MsgAddRegion  MsgType = 4
	MsgAddRing    MsgType = 5
	MsgConnect    MsgType = 6
	MsgConnected  MsgType = 7
	MsgDisconnect MsgType = 8
)

func (t MsgType) String() string {
	switch t {
	case MsgNone:
		return "none"
	case MsgAck:
		return "ack"
	case MsgHello:
		return "hello"
	case MsgInit:
		return "init"
	case MsgAddRegion:
		return "add-region"
	case MsgAddRing:
		return "add-ring"
	case MsgConnect:
		return "connect"
	case MsgConnected:
		return "connected"
	case MsgDisconnect:
		return "disconnect"
	}
	return fmt.Sprintf("msg(%d)", uint16(t))
}

// Interface modes (INIT.mode). Only Ethernet is supported in v1.
type Mode uint8

const (
	ModeEthernet   Mode = 0
	ModeIP         Mode = 1
	ModePuntInject Mode = 2
)

// ADD_RING.flags bit: set => S2M ring, clear => M2S ring.
const addRingFlagS2M uint16 = 1 << 0

// MsgType returns the discriminator of a 128-byte control datagram.
func msgTypeOf(b []byte) MsgType { return MsgType(binary.LittleEndian.Uint16(b[0:2])) }

var le = binary.LittleEndian

// --- HELLO (master->slave, offset 2..44) ------------------------------------

type Hello struct {
	Name            [NameSize]byte
	MinVersion      uint16
	MaxVersion      uint16
	MaxRegion       uint16 // max region INDEX
	MaxM2SRing      uint16 // max M2S ring INDEX
	MaxS2MRing      uint16 // max S2M ring INDEX
	MaxLog2RingSize uint8
}

func (h *Hello) encode() []byte {
	b := make([]byte, MsgSize)
	le.PutUint16(b[0:2], uint16(MsgHello))
	copy(b[2:34], h.Name[:])
	le.PutUint16(b[34:36], h.MinVersion)
	le.PutUint16(b[36:38], h.MaxVersion)
	le.PutUint16(b[38:40], h.MaxRegion)
	le.PutUint16(b[40:42], h.MaxM2SRing)
	le.PutUint16(b[42:44], h.MaxS2MRing)
	b[44] = h.MaxLog2RingSize
	return b
}

func decodeHello(b []byte) (h Hello) {
	copy(h.Name[:], b[2:34])
	h.MinVersion = le.Uint16(b[34:36])
	h.MaxVersion = le.Uint16(b[36:38])
	h.MaxRegion = le.Uint16(b[38:40])
	h.MaxM2SRing = le.Uint16(b[40:42])
	h.MaxS2MRing = le.Uint16(b[42:44])
	h.MaxLog2RingSize = b[44]
	return
}

// --- INIT (slave->master, offset 2..64) -------------------------------------

type Init struct {
	Version uint16
	ID      uint32
	Mode    Mode
	Secret  [SecretSize]byte
	Name    [NameSize]byte
}

func (m *Init) encode() []byte {
	b := make([]byte, MsgSize)
	le.PutUint16(b[0:2], uint16(MsgInit))
	le.PutUint16(b[2:4], m.Version)
	le.PutUint32(b[4:8], m.ID)
	b[8] = byte(m.Mode)
	copy(b[9:33], m.Secret[:])
	copy(b[33:65], m.Name[:])
	return b
}

func decodeInit(b []byte) (m Init) {
	m.Version = le.Uint16(b[2:4])
	m.ID = le.Uint32(b[4:8])
	m.Mode = Mode(b[8])
	copy(m.Secret[:], b[9:33])
	copy(m.Name[:], b[33:65])
	return
}

// --- ADD_REGION (slave->master, carries region fd via SCM_RIGHTS) -----------

type AddRegion struct {
	Index uint16
	Size  uint64
}

func (m *AddRegion) encode() []byte {
	b := make([]byte, MsgSize)
	le.PutUint16(b[0:2], uint16(MsgAddRegion))
	le.PutUint16(b[2:4], m.Index)
	le.PutUint64(b[4:12], m.Size)
	return b
}

func decodeAddRegion(b []byte) (m AddRegion) {
	m.Index = le.Uint16(b[2:4])
	m.Size = le.Uint64(b[4:12])
	return
}

// --- ADD_RING (slave->master, carries interrupt eventfd via SCM_RIGHTS) ------

type AddRing struct {
	S2M            bool // true => S2M ring (flags bit 0)
	Index          uint16
	Region         uint16
	Offset         uint32
	Log2RingSize   uint8
	PrivateHdrSize uint16 // must be 0; master rejects non-zero
}

func (m *AddRing) encode() []byte {
	b := make([]byte, MsgSize)
	le.PutUint16(b[0:2], uint16(MsgAddRing))
	var flags uint16
	if m.S2M {
		flags |= addRingFlagS2M
	}
	le.PutUint16(b[2:4], flags)
	le.PutUint16(b[4:6], m.Index)
	le.PutUint16(b[6:8], m.Region)
	le.PutUint32(b[8:12], m.Offset)
	b[12] = m.Log2RingSize
	le.PutUint16(b[13:15], m.PrivateHdrSize) // note: byte offset 13 is intentionally unaligned (packed C struct)
	return b
}

func decodeAddRing(b []byte) (m AddRing) {
	m.S2M = le.Uint16(b[2:4])&addRingFlagS2M != 0
	m.Index = le.Uint16(b[4:6])
	m.Region = le.Uint16(b[6:8])
	m.Offset = le.Uint32(b[8:12])
	m.Log2RingSize = b[12]
	m.PrivateHdrSize = le.Uint16(b[13:15])
	return
}

// --- CONNECT / CONNECTED (if_name[32] at offset 2) --------------------------

func encodeConnect(t MsgType, ifName [IfNameSize]byte) []byte {
	b := make([]byte, MsgSize)
	le.PutUint16(b[0:2], uint16(t))
	copy(b[2:34], ifName[:])
	return b
}

func decodeIfName(b []byte) (name [IfNameSize]byte) {
	copy(name[:], b[2:34])
	return
}

// --- DISCONNECT (code u32 @2, string[96] @6) --------------------------------

type Disconnect struct {
	Code   uint32
	Reason string
}

func (m *Disconnect) encode() []byte {
	b := make([]byte, MsgSize)
	le.PutUint16(b[0:2], uint16(MsgDisconnect))
	le.PutUint32(b[2:6], m.Code)
	reason := m.Reason
	if len(reason) > 95 {
		reason = reason[:95]
	}
	copy(b[6:6+len(reason)], reason)
	return b
}

func decodeDisconnect(b []byte) (m Disconnect) {
	m.Code = le.Uint32(b[2:6])
	s := b[6:102]
	n := 0
	for n < len(s) && s[n] != 0 {
		n++
	}
	m.Reason = string(s[:n])
	return
}

// --- ACK --------------------------------------------------------------------

func encodeAck() []byte {
	b := make([]byte, MsgSize)
	le.PutUint16(b[0:2], uint16(MsgAck))
	return b
}

// nameField packs a Go string into a fixed C char[N] (truncated, zero-padded).
func nameField(s string, n int) []byte {
	b := make([]byte, n)
	copy(b, s)
	return b
}

// cstr trims a fixed C char array to its NUL-terminated string.
func cstr(b []byte) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return string(b[:n])
}
