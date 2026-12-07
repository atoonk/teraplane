package afpacket

// VirtioTx sends GSO "super-frames" whole through an AF_PACKET socket with
// PACKET_VNET_HDR: each frame is prefixed with a virtio-net header describing
// the segmentation + checksum offload, and the KERNEL segments it to MTU (and,
// over a veth, the peer GROs it). This is how the host stack reaches near
// line-rate: netstack emits one ~32KB TCP super-segment instead of ~20 MSS
// packets, and we hand it to the kernel to slice — the same trick the kernel's
// own TCP stack uses over veth.
//
// This is entirely our code over the standard AF_PACKET API; gVisor is untouched.

import (
	"fmt"
	"syscall"
)

const packetVnetHdr = 15 // PACKET_VNET_HDR (linux/if_packet.h)

// virtio-net header GSO/checksum flags (linux/virtio_net.h). This is the one
// place the package spells them; the receive path in tpacket_linux.go uses
// these too.
const (
	VirtioNeedsCsum = 1 // VIRTIO_NET_HDR_F_NEEDS_CSUM
	VirtioGSOTCPv4  = 1 // VIRTIO_NET_HDR_GSO_TCPV4
	VirtioGSOTCPv6  = 4 // VIRTIO_NET_HDR_GSO_TCPV6
)

// VirtioHdr is the 10-byte virtio-net header (no mergeable-rxbuf field on TX).
type VirtioHdr struct {
	Flags      uint8  // VirtioNeedsCsum when the L4 checksum is partial
	GSOType    uint8  // VirtioGSO* (None => no segmentation, a plain frame)
	HdrLen     uint16 // bytes of headers (L2+L3+L4) to replicate per segment
	GSOSize    uint16 // MSS: payload bytes per segment
	CsumStart  uint16 // offset from frame start to the L4 header (csum region)
	CsumOffset uint16 // offset from CsumStart to the 2-byte checksum field
}

// marshal writes the header little-endian into dst[:VirtioHdrLen].
func (h VirtioHdr) marshal(dst []byte) {
	dst[0] = h.Flags
	dst[1] = h.GSOType
	dst[2], dst[3] = byte(h.HdrLen), byte(h.HdrLen>>8)
	dst[4], dst[5] = byte(h.GSOSize), byte(h.GSOSize>>8)
	dst[6], dst[7] = byte(h.CsumStart), byte(h.CsumStart>>8)
	dst[8], dst[9] = byte(h.CsumOffset), byte(h.CsumOffset>>8)
}

// VirtioHdrLen is the on-wire size of the TX virtio-net header.
const VirtioHdrLen = 10

// VirtioTx is a PACKET_VNET_HDR AF_PACKET socket used only for GSO egress. One
// socket serves every interface (the target is chosen per-Send via ifIndex).
type VirtioTx struct {
	fd     int
	closed bool
	buf    []byte // reusable [virtio hdr | frame] scratch
}

// OpenVirtioTx creates the GSO egress socket. Needs CAP_NET_RAW.
func OpenVirtioTx() (*VirtioTx, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, fmt.Errorf("afpacket virtiotx: socket: %w (need root/CAP_NET_RAW)", err)
	}
	if err := syscall.SetsockoptInt(fd, solPacket, packetVnetHdr, 1); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("afpacket virtiotx: PACKET_VNET_HDR: %w", err)
	}
	syscall.SetsockoptInt(fd, solPacket, packetQdiscBypass, 1)
	syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 16<<20)
	return &VirtioTx{fd: fd, buf: make([]byte, 0, 1<<16+VirtioHdrLen)}, nil
}

// Send transmits one Ethernet frame (possibly a GSO super-frame) out ifIndex,
// prefixed with h. The frame must include its L2 header; the kernel segments per
// h.GSOSize and finalizes the L4 checksum when h.Flags has VirtioNeedsCsum.
func (t *VirtioTx) Send(ifIndex int, h VirtioHdr, frame []byte) error {
	n := VirtioHdrLen + len(frame)
	if cap(t.buf) < n {
		t.buf = make([]byte, n)
	}
	t.buf = t.buf[:n]
	h.marshal(t.buf[:VirtioHdrLen])
	copy(t.buf[VirtioHdrLen:], frame)
	return syscall.Sendto(t.fd, t.buf, 0, &syscall.SockaddrLinklayer{Ifindex: ifIndex})
}

// Close releases the socket.
func (t *VirtioTx) Close() error {
	if t.closed {
		return nil
	}
	t.closed = true
	return syscall.Close(t.fd)
}

// IfIndex returns the kernel interface index this handle is bound to (so a GSO
// egress can target it).
func (h *Handle) IfIndex() int { return h.ifIndex }
