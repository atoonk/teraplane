package bfd

import (
	"bytes"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

func frameRoundTrip(t *testing.T, src, dst netip.AddrPort) []byte {
	t.Helper()
	payload := []byte("0123456789abcdefghijklmn")
	f := Frame(src, dst, payload)
	s, d, ttl, got, ok := Unframe(f)
	if !ok || s != src || d != dst || ttl != 255 || !bytes.Equal(got, payload) {
		t.Fatalf("got %v %v %d %q %v", s, d, ttl, got, ok)
	}
	return f
}

func udpValid(u header.UDP, src, dst netip.Addr, payload []byte) bool {
	return u.IsChecksumValid(tcpip.AddrFromSlice(src.AsSlice()), tcpip.AddrFromSlice(dst.AsSlice()),
		checksum.Checksum(payload, 0))
}

func TestFrameRoundTrip4(t *testing.T) {
	src, dst := netip.MustParseAddrPort("192.0.2.1:49200"), netip.MustParseAddrPort("192.0.2.2:3784")
	f := frameRoundTrip(t, src, dst)
	if !header.IPv4(f).IsChecksumValid() {
		t.Fatal("ip checksum")
	}
	if !udpValid(header.UDP(f[20:]), src.Addr(), dst.Addr(), f[28:]) {
		t.Fatal("udp checksum")
	}
}

func TestFrameRoundTrip6(t *testing.T) {
	src, dst := netip.MustParseAddrPort("[2001:db8::1]:49200"), netip.MustParseAddrPort("[2001:db8::2]:3784")
	f := frameRoundTrip(t, src, dst)
	if !udpValid(header.UDP(f[40:]), src.Addr(), dst.Addr(), f[48:]) {
		t.Fatal("udp checksum")
	}
}

func TestUnframeRejects(t *testing.T) {
	src, dst := netip.MustParseAddrPort("192.0.2.1:49200"), netip.MustParseAddrPort("192.0.2.2:3784")
	f := Frame(src, dst, []byte("x"))
	frag := append([]byte(nil), f...)
	frag[6] |= 0x20 // MF
	udpLen := append([]byte(nil), f...)
	udpLen[24], udpLen[25] = 0, 99
	f6 := Frame(netip.MustParseAddrPort("[2001:db8::1]:1"), netip.MustParseAddrPort("[2001:db8::2]:2"), []byte("x"))
	notUDP := append([]byte(nil), f6...)
	notUDP[6] = 6
	for name, b := range map[string][]byte{
		"fragment": frag, "truncated": f[:25], "udp length": udpLen, "v6 not udp": notUDP,
		"empty": nil, "garbage": {0x10, 0},
	} {
		if _, _, _, _, ok := Unframe(b); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUnframeIPv4Options(t *testing.T) {
	src, dst := netip.MustParseAddrPort("192.0.2.1:49200"), netip.MustParseAddrPort("192.0.2.2:3784")
	f := Frame(src, dst, []byte("hi"))
	// Insert 4 option bytes (NOPs) and bump IHL/total length.
	g := append(append(append([]byte(nil), f[:20]...), 1, 1, 1, 1), f[20:]...)
	g[0] = 4<<4 | 6
	g[2], g[3] = 0, byte(len(g))
	if _, _, _, p, ok := Unframe(g); !ok || string(p) != "hi" {
		t.Fatal("options not handled")
	}
}

// A UDP checksum that computes to 0 goes out as 0xffff (RFC 768; RFC 8200
// 8.1: 0 is "no checksum" in IPv4 and invalid in IPv6). The payload's last
// two bytes are set to the checksum of the same frame without them, which
// makes the one's complement sum 0xffff.
func TestFrameZeroChecksum(t *testing.T) {
	for _, pair := range [][2]string{{"192.0.2.1:49200", "192.0.2.2:3784"}, {"[2001:db8::1]:49200", "[2001:db8::2]:3784"}} {
		src, dst := netip.MustParseAddrPort(pair[0]), netip.MustParseAddrPort(pair[1])
		payload := make([]byte, 24)
		f := Frame(src, dst, payload)
		udp := header.UDP(f[len(f)-header.UDPMinimumSize-len(payload):])
		c := udp.Checksum()
		payload[22], payload[23] = byte(c>>8), byte(c)
		f = Frame(src, dst, payload)
		udp = header.UDP(f[len(f)-header.UDPMinimumSize-len(payload):])
		if udp.Checksum() != 0xffff || !udpValid(udp, src.Addr(), dst.Addr(), payload) {
			t.Fatalf("%v: checksum %#04x", src, udp.Checksum())
		}
	}
}
