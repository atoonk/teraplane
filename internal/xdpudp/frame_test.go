package xdpudp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func mustAddrPort(s string) netip.AddrPort {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		panic(err)
	}
	return ap
}

// buildUDPFrame followed by ParseUDPFrame must recover the addressing and
// payload exactly, both untagged and 802.1Q-tagged (the NIC may or may not have
// stripped the tag by the time RX sees it).
func TestFrameRoundTrip(t *testing.T) {
	srcMAC := [6]byte{0x02, 0, 0, 0, 0, 0x01}
	dstMAC := [6]byte{0x02, 0, 0, 0, 0, 0x02}
	src := mustAddrPort("192.168.0.3:42001")
	dst := mustAddrPort("192.168.0.11:9001")
	payload := []byte("wireguard-transport-ciphertext-bytes")

	for _, vlan := range []uint16{0, 2131} {
		frame := make([]byte, 2048)
		n := buildUDPFrame(frame, srcMAC, dstMAC, vlan, src, dst, payload)
		if n == 0 {
			t.Fatalf("vlan=%d: buildUDPFrame returned 0", vlan)
		}
		wantL2 := ethHdrLen
		if vlan != 0 {
			wantL2 = ethHdrLen + vlanTag
		}
		if n != wantL2+ipHdrLen+udpHdrLen+len(payload) {
			t.Fatalf("vlan=%d: frame len %d, want %d", vlan, n, wantL2+ipHdrLen+udpHdrLen+len(payload))
		}

		dstIP, dstPort, srcIP, srcPort, got, ok := ParseUDPFrame(frame[:n])
		if !ok {
			t.Fatalf("vlan=%d: ParseUDPFrame ok=false", vlan)
		}
		if srcIP != beIP(src.Addr()) || dstIP != beIP(dst.Addr()) {
			t.Fatalf("vlan=%d: IP mismatch src=%08x dst=%08x", vlan, srcIP, dstIP)
		}
		if srcPort != src.Port() || dstPort != dst.Port() {
			t.Fatalf("vlan=%d: port mismatch src=%d dst=%d", vlan, srcPort, dstPort)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("vlan=%d: payload mismatch %q", vlan, got)
		}
	}
}

func beIP(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

// The IPv4 header checksum a receiver recomputes over the header (with the
// checksum field included) must fold to zero for a well-formed frame.
func TestIPChecksumValid(t *testing.T) {
	frame := make([]byte, 2048)
	buildUDPFrame(frame, [6]byte{}, [6]byte{}, 2131,
		mustAddrPort("10.1.2.3:1111"), mustAddrPort("10.4.5.6:2222"), []byte("x"))
	ip := frame[ethHdrLen+vlanTag : ethHdrLen+vlanTag+ipHdrLen]
	if got := ipChecksum(ip); got != 0 {
		t.Fatalf("checksum over header including csum field = %#x, want 0", got)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	good := make([]byte, 2048)
	n := buildUDPFrame(good, [6]byte{}, [6]byte{}, 0,
		mustAddrPort("10.0.0.1:5000"), mustAddrPort("10.0.0.2:6000"), []byte("payload"))
	good = good[:n]

	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"non-ipv4 ethertype", func(f []byte) []byte { c := clone(f); binary.BigEndian.PutUint16(c[12:14], 0x86dd); return c }},
		{"ip options (ihl 6)", func(f []byte) []byte { c := clone(f); c[ethHdrLen] = 0x46; return c }},
		{"not udp", func(f []byte) []byte { c := clone(f); c[ethHdrLen+9] = 6; return c }},
		{"fragment MF set", func(f []byte) []byte { c := clone(f); binary.BigEndian.PutUint16(c[ethHdrLen+6:], 0x2000); return c }},
		{"fragment offset set", func(f []byte) []byte { c := clone(f); binary.BigEndian.PutUint16(c[ethHdrLen+6:], 0x0001); return c }},
		{"truncated below eth", func(f []byte) []byte { return clone(f)[:10] }},
		{"truncated mid-ip", func(f []byte) []byte { return clone(f)[:ethHdrLen+10] }},
		{"ip total len past frame", func(f []byte) []byte { c := clone(f); binary.BigEndian.PutUint16(c[ethHdrLen+2:], 0xffff); return c }},
	}
	for _, tc := range tests {
		if _, _, _, _, _, ok := ParseUDPFrame(tc.mutate(good)); ok {
			t.Errorf("%s: ParseUDPFrame ok=true, want false", tc.name)
		}
	}
	// The unmutated frame must still parse.
	if _, _, _, _, _, ok := ParseUDPFrame(good); !ok {
		t.Fatal("control frame failed to parse")
	}
}

func clone(b []byte) []byte { return append([]byte(nil), b...) }

// A payload that would overflow the frame buffer returns 0 rather than panicking.
func TestBuildRejectsOversize(t *testing.T) {
	small := make([]byte, 60)
	if n := buildUDPFrame(small, [6]byte{}, [6]byte{}, 0,
		mustAddrPort("10.0.0.1:1"), mustAddrPort("10.0.0.2:2"), make([]byte, 100)); n != 0 {
		t.Fatalf("oversize payload returned %d, want 0", n)
	}
}
