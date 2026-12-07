package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/api"
)

// ethtool SIOCETHTOOL command numbers (legacy value ioctls).
const (
	ethtoolSTXCSUM = 0x17
	ethtoolSRXCSUM = 0x15
	ethtoolSTSO    = 0x1f
	ethtoolSGSO    = 0x24
	ethtoolSGRO    = 0x2c
	ethtoolSSG     = 0x19 // scatter-gather (dep of tx-csum)
)

type ethtoolValue struct {
	cmd  uint32
	data uint32
}

// A veth leaves the kernel's work undone on purpose. With transmit checksum
// offload on, a TCP or UDP packet leaves the pod with a checksum that covers
// the pseudo-header only, to be finished by whatever device sends it; with
// segmentation offload on, the pod hands over one 64 KiB TCP frame for
// thousands of bytes of stream. A dataplane port that carries offloads (the
// attach reply says so) takes both as they are: it finishes the checksum or
// passes the obligation on, and forwards the big frame whole or cuts it up
// where the next device cannot take it. Bulk TCP between pods is five to nine
// times faster that way, so the veth keeps the offloads the kernel gave it.
//
// A port without offloads forwards each frame as it was read. The unfinished
// checksum then reaches the receiver, which drops the packet (ping, always
// checksummed in software, still works). For such a port the offloads must be
// off on both ends of the veth.
func keepOffloads(port api.PortInfo) bool { return port.Offloads }

// offloadsOff disables checksum/segmentation offloads on an interface via the
// legacy ethtool value ioctls (no ethtool binary dependency).
func offloadsOff(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	set := func(cmd uint32) {
		v := ethtoolValue{cmd: cmd, data: 0}
		var ifr struct {
			name [16]byte
			data uintptr
		}
		copy(ifr.name[:], name)
		ifr.data = uintptr(unsafe.Pointer(&v))
		_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
	}
	// order matters: SG/TSO/GSO/GRO before tx-csum so dependencies clear cleanly
	for _, c := range []uint32{ethtoolSGRO, ethtoolSGSO, ethtoolSTSO, ethtoolSSG, ethtoolSTXCSUM, ethtoolSRXCSUM} {
		set(c)
	}
	// The value ioctls know the kinds of TCP segmentation that existed when
	// they were frozen. A kernel that has grown another since (AccECN, in
	// Linux 7.0) keeps that one on, and `ethtool -k` goes on reporting
	// tcp-segmentation-offload as on.
	_ = featuresOff(name, func(feature string) bool {
		return strings.HasPrefix(feature, "tx-tcp") && strings.HasSuffix(feature, "-segmentation")
	})
	return nil
}

// ethtool commands that address a feature by its name. The legacy value
// ioctls above have no number for UDP segmentation, nor for a kind of TCP
// segmentation newer than they are.
const (
	ethtoolGSSetInfo = 0x37
	ethtoolGStrings  = 0x1b
	ethtoolSFeatures = 0x3b
	ethSSFeatures    = 4  // ETH_SS_FEATURES
	ethGStringLen    = 32 // ETH_GSTRING_LEN
)

// A port may carry offloads and still be unable to take a UDP segmentation
// super-frame (api.PortInfo.NoUDPSegmentation: a kernel before Linux 6.2
// drops one on its way to the daemon). The pod then keeps its other offloads
// and loses this one, so a QUIC or WireGuard sender in it has its datagrams
// cut up by its own kernel instead of dropped by the node's.
func udpSegmentationOff(port api.PortInfo) bool { return port.Offloads && port.NoUDPSegmentation }

// featuresOff turns off every ethtool feature whose name the caller picks. A
// device that lists none of them has nothing to turn off.
func featuresOff(name string, pick func(feature string) bool) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	cmd := func(buf []byte) error {
		var ifr struct {
			name [16]byte
			data uintptr
		}
		copy(ifr.name[:15], name)
		ifr.data = uintptr(unsafe.Pointer(&buf[0]))
		_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&ifr)))
		runtime.KeepAlive(buf)
		if e != 0 {
			return e
		}
		return nil
	}
	// The position of a feature is the kernel's own business and differs
	// between versions: read the names, find ours.
	// struct ethtool_sset_info { u32 cmd; u32 reserved; u64 sset_mask; u32 data[]; }
	info := make([]byte, 20)
	binary.NativeEndian.PutUint32(info[0:], ethtoolGSSetInfo)
	binary.NativeEndian.PutUint64(info[8:], 1<<ethSSFeatures)
	if err := cmd(info); err != nil {
		return fmt.Errorf("%s: feature names: %w", name, err)
	}
	n := int(binary.NativeEndian.Uint32(info[16:]))
	if binary.NativeEndian.Uint64(info[8:]) == 0 || n <= 0 || n > 1024 {
		return fmt.Errorf("%s: the device lists no features", name)
	}
	// struct ethtool_gstrings { u32 cmd; u32 string_set; u32 len; u8 data[]; }
	names := make([]byte, 12+n*ethGStringLen)
	binary.NativeEndian.PutUint32(names[0:], ethtoolGStrings)
	binary.NativeEndian.PutUint32(names[4:], ethSSFeatures)
	binary.NativeEndian.PutUint32(names[8:], uint32(n))
	if err := cmd(names); err != nil {
		return fmt.Errorf("%s: feature names: %w", name, err)
	}
	// struct ethtool_sfeatures { u32 cmd; u32 size; { u32 valid, requested } features[]; }
	blocks := (n + 31) / 32
	set := make([]byte, 8+blocks*8)
	binary.NativeEndian.PutUint32(set[0:], ethtoolSFeatures)
	binary.NativeEndian.PutUint32(set[4:], uint32(blocks))
	var picked []string
	for i := 0; i < n; i++ {
		feature := unix.ByteSliceToString(names[12+i*ethGStringLen : 12+(i+1)*ethGStringLen])
		if !pick(feature) {
			continue
		}
		picked = append(picked, feature)
		valid := set[8+(i/32)*8:] // "valid" names the bit; "requested" stays 0
		binary.NativeEndian.PutUint32(valid, binary.NativeEndian.Uint32(valid)|1<<(uint(i)%32))
	}
	if len(picked) == 0 {
		return nil
	}
	if err := cmd(set); err != nil {
		return fmt.Errorf("%s: %s off: %w", name, strings.Join(picked, ", "), err)
	}
	return nil
}

// prepHostVeth readies the host veth end for afpacket forwarding by teraplane and
// keeps the kernel from double-forwarding the packets it also sees on this
// interface (DESIGN 5.5): bring it up, turn off kernel forwarding + ARP + IPv6
// on the interface. Its offloads are decided after the attach (keepOffloads).
func prepHostVeth(name string) error {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("host veth %q: %w", name, err)
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return err
	}
	sysctl("net/ipv4/conf/"+name+"/forwarding", "0")
	sysctl("net/ipv4/conf/"+name+"/rp_filter", "0")
	sysctl("net/ipv6/conf/"+name+"/disable_ipv6", "1")
	// ARP off: the kernel must not answer/originate ARP on a dataplane veth
	// (teraplane owns L2 here). NOARP flag via netlink.
	if err := netlink.LinkSetARPOff(l); err != nil {
		return err
	}
	return nil
}

func sysctl(path, val string) {
	_ = os.WriteFile("/proc/sys/"+path, []byte(val), 0o644)
}
