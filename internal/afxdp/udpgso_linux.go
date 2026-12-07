package afxdp

// Can a packet socket be handed a UDP segmentation super-frame?
//
// A socket opened with PACKET_VNET_HDR gets each super-frame with a virtio-net
// header that names its kind. Until Linux 6.2 that header had no name for UDP
// segmentation (VIRTIO_NET_HDR_GSO_UDP_L4 arrived with it), and a kernel that
// cannot describe a frame does not deliver it: the ring counts a drop, and a
// plain recv returns EINVAL. A sender on the far end of a veth that uses
// UDP_SEGMENT (QUIC stacks, wireguard-go, tailscale) then loses every datagram
// it sends that way, and nothing on its side says so. Measured on Ubuntu 22.04
// (5.15) and Debian 12 (6.1): 20 of 20 dropped. RHEL 9's 5.14 carries the newer
// header, which is why this asks the kernel and does not read its version.

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ethtoolGDrvInfo = 0x00000003
	drvInfoSize     = 196 // struct ethtool_drvinfo

	virtioNetHdrLen      = 10
	virtioNetHdrGSOUDPL4 = 5
	udpSegment           = 103 // UDP_SEGMENT
)

var packetUDPGSO struct {
	once sync.Once
	ok   bool
}

// PacketSocketUDPGSO reports whether this kernel delivers a UDP segmentation
// super-frame to a packet socket that asked for virtio-net headers, and takes
// one from it on transmit. It is asked once; the answer cannot change while
// the kernel runs.
func PacketSocketUDPGSO() bool {
	packetUDPGSO.once.Do(func() {
		ok, err := probePacketUDPGSO()
		if err != nil {
			// The probe needs CAP_NET_RAW and a loopback that is up. Without
			// them the release number decides.
			ok = kernelAtLeast(kernelRelease(), 6, 2)
			slog.Debug("UDP segmentation at packet sockets: probe did not run, going by the kernel release",
				"err", err, "carried", ok)
		}
		packetUDPGSO.ok = ok
	})
	return packetUDPGSO.ok
}

// probePacketUDPGSO sends one UDP_SEGMENT datagram over loopback and reads it
// back from a packet socket with a virtio-net header. An error means the probe
// could not tell.
func probePacketUDPGSO() (bool, error) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return false, err
	}
	// Somewhere for the datagram to land, so nothing answers it with an ICMP
	// error.
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return false, err
	}
	defer sink.Close()
	port := sink.LocalAddr().(*net.UDPAddr).Port

	// Protocol 0: the socket receives nothing until it is bound, by which
	// time the filter is in place.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VNET_HDR, 1); err != nil {
		return false, err
	}
	// IPv4, UDP, to our port: with only the probe's own datagram let through,
	// an EINVAL from recv can only be about that datagram.
	filter := []unix.SockFilter{
		{Code: 0x28, K: 12},                  // ldh [12]
		{Code: 0x15, Jf: 5, K: 0x0800},       // IPv4, or drop
		{Code: 0x30, K: 23},                  // ldb [23]
		{Code: 0x15, Jf: 3, K: 17},           // UDP, or drop
		{Code: 0xb1, K: 14},                  // ldxb 4*([14]&0xf)
		{Code: 0x48, K: 16},                  // ldh [x+16]: destination port
		{Code: 0x15, Jt: 1, K: uint32(port)}, // ours, or drop
		{Code: 0x06, K: 0},
		{Code: 0x06, K: 0x40000},
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER,
		&unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}); err != nil {
		return false, err
	}
	tv := unix.NsecToTimeval((200 * time.Millisecond).Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return false, err
	}
	var proto [2]byte
	binary.BigEndian.PutUint16(proto[:], unix.ETH_P_IP)
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{
		Protocol: binary.NativeEndian.Uint16(proto[:]), Ifindex: lo.Index}); err != nil {
		return false, err
	}

	src, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return false, err
	}
	defer src.Close()
	raw, err := src.SyscallConn()
	if err != nil {
		return false, err
	}
	var serr error
	if err := raw.Control(func(s uintptr) {
		serr = unix.SetsockoptInt(int(s), unix.IPPROTO_UDP, udpSegment, 1200)
	}); err != nil {
		return false, err
	}
	if serr != nil {
		return false, nil // no UDP_SEGMENT at all (before 4.18): nothing to carry
	}
	if _, err := src.Write(make([]byte, 3000)); err != nil {
		return false, err
	}

	buf := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EINVAL):
			return false, nil // the kernel has no way to describe the frame
		case err != nil:
			return false, err
		case n < virtioNetHdrLen:
			return false, errors.New("short read from the packet socket")
		}
		if buf[1]&^0x80 == virtioNetHdrGSOUDPL4 { // gso_type, without the ECN bit
			return true, nil
		}
		// It arrived already segmented: loopback has the offload turned off,
		// and this path says nothing about the header.
		return false, errors.New("loopback does not carry UDP segmentation")
	}
}

func kernelRelease() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// kernelAtLeast compares the first two numbers of a release string such as
// "5.15.0-203-generic". A string it cannot read is taken to be new.
func kernelAtLeast(release string, major, minor int) bool {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return true
	}
	maj, err1 := strconv.Atoi(parts[0])
	end := strings.IndexFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' })
	if end < 0 {
		end = len(parts[1])
	}
	min, err2 := strconv.Atoi(parts[1][:end])
	if err1 != nil || err2 != nil {
		return true
	}
	return maj > major || (maj == major && min >= minor)
}

// NetdevDriver is the kernel driver behind a netdev ("veth", "ixgbe"), or ""
// when the device does not say.
func NetdevDriver(ifname string) string {
	buf := make([]byte, drvInfoSize)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolGDrvInfo)
	if err := ethtoolCmd(ifname, buf); err != nil {
		return ""
	}
	return unix.ByteSliceToString(buf[4:36])
}
