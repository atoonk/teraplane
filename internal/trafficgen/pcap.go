package trafficgen

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

// WritePcapHeader writes the 24-byte classic-pcap global header (little-endian,
// microsecond magic) for a capture with the given snap length and link-layer
// type (1 = LINKTYPE_ETHERNET, 101 = LINKTYPE_RAW for bare-IP tunnel captures).
func WritePcapHeader(w io.Writer, snaplen, linkType uint32) error {
	var h [24]byte
	binary.LittleEndian.PutUint32(h[0:4], 0xa1b2c3d4) // µs magic
	binary.LittleEndian.PutUint16(h[4:6], 2)          // version major
	binary.LittleEndian.PutUint16(h[6:8], 4)          // version minor
	// h[8:16] thiszone + sigfigs = 0
	binary.LittleEndian.PutUint32(h[16:20], snaplen)
	binary.LittleEndian.PutUint32(h[20:24], linkType)
	_, err := w.Write(h[:])
	return err
}

// WritePcapRecord writes one packet record (16-byte header + bytes). tsSec/tsUsec
// are the capture timestamp; the frame is written as both captured and original
// length (no truncation).
func WritePcapRecord(w io.Writer, tsSec, tsUsec uint32, data []byte) error {
	var r [16]byte
	binary.LittleEndian.PutUint32(r[0:4], tsSec)
	binary.LittleEndian.PutUint32(r[4:8], tsUsec)
	binary.LittleEndian.PutUint32(r[8:12], uint32(len(data)))
	binary.LittleEndian.PutUint32(r[12:16], uint32(len(data)))
	if _, err := w.Write(r[:]); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// ReadPcap loads every Ethernet frame from a classic (non-pcapng) .pcap file
// into memory so the generator can replay it in a loop. Both byte orders and
// the microsecond/nanosecond magics are accepted; only LINKTYPE_ETHERNET (1)
// is supported (raw-IP or other link types can't be transmitted onto an L2
// interface without re-framing).
func ReadPcap(path string) ([][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 24 {
		return nil, fmt.Errorf("pcap %s: too short to be a capture", path)
	}
	// Magic: BE bytes a1 b2 c3 d4 (µs) / a1 b2 3c 4d (ns), or LE reversed.
	var bo binary.ByteOrder
	switch {
	case b[0] == 0xa1 && b[1] == 0xb2 && (b[2] == 0xc3 || b[2] == 0x3c):
		bo = binary.BigEndian
	case b[3] == 0xa1 && b[2] == 0xb2 && (b[1] == 0xc3 || b[1] == 0x3c):
		bo = binary.LittleEndian
	default:
		return nil, fmt.Errorf("pcap %s: not a classic .pcap file (pcapng is not supported)", path)
	}
	if lt := bo.Uint32(b[20:24]); lt != 1 {
		return nil, fmt.Errorf("pcap %s: link-layer type %d is not Ethernet (1)", path, lt)
	}

	var frames [][]byte
	for pos := 24; pos+16 <= len(b); {
		inclLen := int(bo.Uint32(b[pos+8 : pos+12]))
		pos += 16
		if inclLen <= 0 || pos+inclLen > len(b) {
			break // truncated final record
		}
		f := make([]byte, inclLen)
		copy(f, b[pos:pos+inclLen])
		frames = append(frames, f)
		pos += inclLen
	}
	if len(frames) == 0 {
		return nil, fmt.Errorf("pcap %s: no packets found", path)
	}
	return frames, nil
}
