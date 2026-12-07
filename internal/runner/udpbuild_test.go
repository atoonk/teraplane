package runner

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// verifyChecksum sums a byte range the way a receiver does; a correct packet
// sums to 0xffff.
func verifySum(b []byte, pseudo ...uint32) uint16 {
	var s uint32
	for _, p := range pseudo {
		s += p
	}
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// TestBuildUDPv4Checksums: the transport builds its own datagrams, so a wrong
// checksum would be silently dropped by every peer and look like packet loss.
// TestBuildUDPv4NoChecksum covers the no-transport-checksum config: the UDP
// checksum field must be exactly zero (RFC 768 "not computed"), everything
// else identical to the checksummed datagram.
func TestBuildUDPv4NoChecksum(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.0.11:41999")
	dst := netip.MustParseAddrPort("192.168.0.2:52000")
	payload := []byte("aead-authenticated ciphertext stands in for wireguard")
	with := buildUDPv4(src, dst, payload, true)
	without := buildUDPv4(src, dst, payload, false)
	if binary.BigEndian.Uint16(without[26:]) != 0 {
		t.Fatalf("no-checksum datagram has checksum %#04x, want 0", binary.BigEndian.Uint16(without[26:]))
	}
	// zero the checksum field on the checksummed copy: the rest must match
	with[26], with[27] = 0, 0
	if !bytes.Equal(with, without) {
		t.Fatalf("datagrams differ beyond the checksum field")
	}
}

func TestBuildUDPv4Checksums(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.0.11:41999")
	dst := netip.MustParseAddrPort("192.168.0.2:52000")
	for _, n := range []int{0, 1, 2, 63, 64, 1200} {
		payload := make([]byte, n)
		for i := range payload {
			payload[i] = byte(i * 7)
		}
		b := buildUDPv4(src, dst, payload, true)
		if got, want := len(b), 28+n; got != want {
			t.Fatalf("n=%d: length %d, want %d", n, got, want)
		}
		if b[0] != 0x45 || b[9] != 17 {
			t.Errorf("n=%d: bad IPv4 header", n)
		}
		if s := verifySum(b[:20]); s != 0xffff {
			t.Errorf("n=%d: IP checksum verifies to %#04x, want 0xffff", n, s)
		}
		s4, d4 := src.Addr().As4(), dst.Addr().As4()
		u := b[20:]
		pseudo := []uint32{
			uint32(binary.BigEndian.Uint16(s4[0:])), uint32(binary.BigEndian.Uint16(s4[2:])),
			uint32(binary.BigEndian.Uint16(d4[0:])), uint32(binary.BigEndian.Uint16(d4[2:])),
			17, uint32(len(u)),
		}
		if s := verifySum(u, pseudo...); s != 0xffff {
			t.Errorf("n=%d: UDP checksum verifies to %#04x, want 0xffff", n, s)
		}
		if binary.BigEndian.Uint16(u[0:]) != src.Port() || binary.BigEndian.Uint16(u[2:]) != dst.Port() {
			t.Errorf("n=%d: ports wrong", n)
		}
		if binary.BigEndian.Uint16(u[6:]) == 0 {
			t.Errorf("n=%d: transmitted a zero UDP checksum (must be 0xffff)", n)
		}
	}
}

// TestBuildUDPv6Checksums mirrors the v4 test for the IPv6 builder: the v6 UDP
// checksum is MANDATORY (RFC 8200; receivers drop a zero checksum), so a wrong
// pseudo-header sum here reads as "every v6 peer stuck on DERP" with no error
// anywhere. Verified receiver-style: pseudo-header + UDP section sums to 0xffff.
func TestBuildUDPv6Checksums(t *testing.T) {
	src := netip.MustParseAddrPort("[2001:db8::11]:41999")
	dst := netip.MustParseAddrPort("[2001:db8::2]:52000")
	for _, n := range []int{0, 1, 2, 63, 64, 1200} {
		payload := make([]byte, n)
		for i := range payload {
			payload[i] = byte(i * 13)
		}
		b := buildUDPv6(src, dst, payload)
		if got, want := len(b), 40+8+n; got != want {
			t.Fatalf("n=%d: length %d, want %d", n, got, want)
		}
		if b[0]>>4 != 6 || b[6] != 17 {
			t.Fatalf("n=%d: version/next-header %d/%d, want 6/17", n, b[0]>>4, b[6])
		}
		if got := int(binary.BigEndian.Uint16(b[4:])); got != 8+n {
			t.Fatalf("n=%d: payload length %d, want %d", n, got, 8+n)
		}
		// Receiver verification: pseudo-header (src, dst, udp length, next
		// header) plus the UDP section must fold to 0xffff.
		var pseudo []uint32
		for i := 8; i < 40; i += 2 { // src + dst addresses
			pseudo = append(pseudo, uint32(binary.BigEndian.Uint16(b[i:])))
		}
		pseudo = append(pseudo, uint32(8+n), 17)
		if got := verifySum(b[40:], pseudo...); got != 0xffff {
			t.Fatalf("n=%d: receiver sum %#04x, want 0xffff", n, got)
		}
		if binary.BigEndian.Uint16(b[46:]) == 0 {
			t.Fatalf("n=%d: v6 UDP checksum is zero (illegal on the wire)", n)
		}
	}
}

// A batch arena is reused across packets, so a datagram built into it sits on
// the PREVIOUS packet's bytes. The builder does not write every header field --
// TOS, the identification field, the fragment offset, and (with checksums off)
// the UDP checksum are all left at zero on the assumption that make() zeroed
// them. If the arena is not cleared those fields inherit garbage, producing
// packets that are subtly malformed rather than obviously broken.
func TestBuildUDPv4IntoDoesNotInheritArenaGarbage(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.43.1:41641")
	dst := netip.MustParseAddrPort("192.168.43.9:41641")

	// A dirty arena: every byte set, as a previous larger packet would leave it.
	arena := make([]byte, 4096)
	for i := range arena {
		arena[i] = 0xAA
	}

	for _, csum := range []bool{true, false} {
		got := buildUDPv4Into(arena, src, dst, bytes.Repeat([]byte{7}, 40), csum)
		clean := buildUDPv4(src, dst, bytes.Repeat([]byte{7}, 40), csum)
		if !bytes.Equal(got, clean) {
			t.Fatalf("csum=%v: arena-built packet differs from a freshly allocated one\n arena: %x\n clean: %x", csum, got, clean)
		}
		// Name the fields explicitly so a failure says WHICH one leaked.
		if got[1] != 0 {
			t.Errorf("csum=%v: IP TOS = %#x, want 0 (stale arena byte)", csum, got[1])
		}
		if binary.BigEndian.Uint16(got[4:]) != 0 {
			t.Errorf("csum=%v: IP identification = %#x, want 0", csum, binary.BigEndian.Uint16(got[4:]))
		}
		if got[7] != 0 {
			t.Errorf("csum=%v: fragment offset low byte = %#x, want 0", csum, got[7])
		}
		if !csum && binary.BigEndian.Uint16(got[26:]) != 0 {
			t.Errorf("checksums off: UDP checksum = %#x, want 0 (RFC 768)", binary.BigEndian.Uint16(got[26:]))
		}
	}
}

// Successive packets carved from one arena must not overlap: the second build
// must not scribble over the first packet's bytes.
func TestBuildUDPv4IntoPacketsDoNotOverlap(t *testing.T) {
	src := netip.MustParseAddrPort("192.168.43.1:41641")
	dst := netip.MustParseAddrPort("192.168.43.9:41641")
	arena := make([]byte, 4096)

	first := buildUDPv4Into(arena, src, dst, bytes.Repeat([]byte{1}, 60), true)
	snapshot := append([]byte(nil), first...)
	arena = arena[len(first):]
	second := buildUDPv4Into(arena, src, dst, bytes.Repeat([]byte{2}, 60), true)

	if !bytes.Equal(first, snapshot) {
		t.Fatal("building the second packet overwrote the first (arena not advanced or cap not set)")
	}
	if &first[0] == &second[0] {
		t.Fatal("both packets start at the same address")
	}
	// Appending to the first must not reach into the second, which is what the
	// three-index slice cap protects against.
	first = append(first, 0xFF)
	if second[0] == 0xFF {
		t.Fatal("append to the first packet corrupted the second: arena slice is not capped")
	}
}
