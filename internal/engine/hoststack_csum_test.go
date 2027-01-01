package engine

import (
	"encoding/binary"
	"testing"
)

// TestFinishL4Checksum verifies the software completion of a CHECKSUM_PARTIAL
// transport checksum against a receiver-style verification: pseudo-header sum
// seeded in the field, completed over the L4 range, and the final packet must
// fold to 0xffff the way every receiving stack checks it.
func TestFinishL4Checksum(t *testing.T) {
	sum16 := func(b []byte, seed uint32) uint32 {
		s := seed
		for i := 0; i+1 < len(b); i += 2 {
			s += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		if len(b)%2 == 1 {
			s += uint32(b[len(b)-1]) << 8
		}
		return s
	}
	fold := func(s uint32) uint16 {
		for s > 0xffff {
			s = (s >> 16) + (s & 0xffff)
		}
		return uint16(s)
	}

	for _, payloadLen := range []int{0, 1, 5, 20, 1000, 1001} {
		// A minimal IPv4+TCP packet: 20B IP header, 20B TCP header, payload.
		ip := make([]byte, 20+20+payloadLen)
		ip[0] = 0x45
		for i := range ip[40:] {
			ip[40+i] = byte(i*31 + 7)
		}
		binary.BigEndian.PutUint32(ip[12:], 0xc0000201)                   // 192.0.2.1
		binary.BigEndian.PutUint32(ip[16:], 0xc0000202)                   // 192.0.2.2
		copy(ip[20:], "\xc0\x01\x00\xb3\x12\x34\x56\x78\x9a\xbc\xde\xf1") // ports, sequence, acknowledgement
		ip[20+12] = 5 << 4                                                // TCP data offset

		// Pseudo-header sum, un-complemented, seeded into the checksum field
		// (gVisor's CHECKSUM_PARTIAL shape).
		l4len := uint32(20 + payloadLen)
		pseudo := sum16(ip[12:20], 0) + 6 + l4len
		binary.BigEndian.PutUint16(ip[20+16:], uint16(fold(pseudo)))

		if !finishL4Checksum(ip, 20, 16) {
			t.Fatalf("payload %d: refused a valid packet", payloadLen)
		}
		// Receiver check: pseudo-header + full L4 range folds to 0xffff.
		if got := fold(sum16(ip[20:], sum16(ip[12:20], 0)+6+l4len)); got != 0xffff {
			t.Fatalf("payload %d: receiver fold = %#04x, want 0xffff", payloadLen, got)
		}
	}

	// Truncated: field beyond the packet must be refused, not written.
	short := []byte{0x45, 0, 0, 20}
	if finishL4Checksum(short, 20, 16) {
		t.Fatal("accepted a packet too short to hold the checksum field")
	}
}
