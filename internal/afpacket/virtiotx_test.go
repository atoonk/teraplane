package afpacket

import "testing"

// TestVirtioHdrMarshal pins the 10-byte little-endian virtio-net header layout
// (flags, gso_type, hdr_len, gso_size, csum_start, csum_offset) that the kernel
// parses. A wrong offset here is silent corruption, so lock it down.
func TestVirtioHdrMarshal(t *testing.T) {
	h := VirtioHdr{
		Flags:      VirtioNeedsCsum,
		GSOType:    VirtioGSOTCPv4,
		HdrLen:     66,   // 14 eth + 20 ip + 32 tcp
		GSOSize:    1448, // MSS
		CsumStart:  34,   // 14 + 20
		CsumOffset: 16,   // TCP checksum offset
	}
	var b [VirtioHdrLen]byte
	h.marshal(b[:])
	want := [VirtioHdrLen]byte{
		1,     // flags
		1,     // gso_type = TCPv4
		66, 0, // hdr_len LE
		0xa8, 0x05, // gso_size = 1448 LE
		34, 0, // csum_start LE
		16, 0, // csum_offset LE
	}
	if b != want {
		t.Fatalf("virtio header layout:\n got %v\nwant %v", b, want)
	}
}
