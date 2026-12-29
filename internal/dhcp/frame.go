package dhcp

import (
	"encoding/binary"
	"errors"
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"

	"github.com/atoonk/teraplane/internal/vrrp"
)

var bcastMAC = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// checksum is the Internet checksum of b, folded, not yet complemented.
func checksum(sum uint32, b []byte) uint32 {
	for ; len(b) > 1; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// ipUDP wraps a DHCP message in UDP 68 to 67 and IPv4, checksums filled.
func ipUDP(src, dst netip.Addr, msg []byte) []byte {
	p := make([]byte, 28+len(msg))
	s, d := src.As4(), dst.As4()
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, 17
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	binary.BigEndian.PutUint16(p[10:], fold(checksum(0, p[:20])))

	binary.BigEndian.PutUint16(p[20:], 68)
	binary.BigEndian.PutUint16(p[22:], 67)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(msg)))
	copy(p[28:], msg)
	sum := checksum(0, p[12:20]) + 17 + uint32(8+len(msg))
	c := fold(checksum(sum, p[20:]))
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(p[26:], c)
	return p
}

// ethFrame is the packet in an Ethernet frame to the broadcast MAC: the
// client has no ARP entry for the server, and a broadcast reaches it.
func ethFrame(src [6]byte, vlan wire.VLAN, ip []byte) []byte {
	return vrrp.Frame(bcastMAC, src, vlan, 0x0800, ip)
}

var errNotDHCP = errors.New("not a DHCP reply")

// udpPayload returns the UDP payload of an IPv4 packet from port 67 to 68.
func udpPayload(l3 []byte) ([]byte, error) {
	if len(l3) < 20 || l3[0]>>4 != 4 {
		return nil, errNotDHCP
	}
	ihl := int(l3[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(l3[2:]))
	if ihl < 20 || total < ihl+8 || total > len(l3) || l3[9] != 17 {
		return nil, errNotDHCP
	}
	if binary.BigEndian.Uint16(l3[6:])&0x3fff != 0 { // fragment
		return nil, errNotDHCP
	}
	u := l3[ihl:total]
	n := int(binary.BigEndian.Uint16(u[4:]))
	if binary.BigEndian.Uint16(u[0:]) != 67 || binary.BigEndian.Uint16(u[2:]) != 68 || n < 8 || n > len(u) {
		return nil, errNotDHCP
	}
	return u[8:n], nil
}
