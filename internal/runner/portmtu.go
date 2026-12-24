package runner

// How a port's frames are sized, and what it may then be asked to carry.
//
// The workers' packet buffers are one stride for the whole plane, chosen
// from the largest MTU in the config (config.PoolBufSize). Each backend has
// a frame of its own -- a UMEM chunk, a ring frame, an mbuf -- and it is
// sized here from the same tier, so a port can carry whatever the pool can
// unless its backend cannot (an AF_XDP socket without multi-buffer stops
// at one chunk). What a port was actually opened with is recorded as its
// ceiling (PortMTUCeiling), and an mtu edit past it is refused at commit
// rather than found as a truncated packet.

import (
	"fmt"

	"github.com/atoonk/teraplane/internal/config"
)

// portL2Overhead is what a frame carries besides the MTU: an Ethernet
// header and one 802.1Q tag. Every port is sized for the tag, whether or
// not it has subinterfaces today, so adding one later needs no restart.
const portL2Overhead = 14 + 4

// portL2OverheadFor is portL2Overhead, plus the second tag's 4 bytes on a port
// that carries a unit behind two tags (or is a member of a bond that does).
func portL2OverheadFor(cfg *config.Config, dev string) int {
	if cfg.PortHasStacked(dev) {
		return portL2Overhead + 4
	}
	return portL2Overhead
}

// portMaxMTU is the largest MTU configured on anything that transmits
// through the physical port dev: the interface itself, its VLAN
// subinterfaces, and any bond it is a member of together with that bond's
// subinterfaces. 1500 when nothing says otherwise.
func portMaxMTU(cfg *config.Config, dev string) int {
	m := 1500
	take := func(ifc *config.Interface) {
		if ifc.MTU > m {
			m = ifc.MTU
		}
		for _, sub := range ifc.VLANs {
			if sub.MTU > m {
				m = sub.MTU
			}
		}
	}
	if ifc := cfg.Interfaces[dev]; ifc != nil {
		take(ifc)
	}
	for _, ifc := range cfg.Interfaces {
		if ifc.Bond == nil {
			continue
		}
		for _, mem := range ifc.Bond.Members {
			if mem == dev {
				take(ifc)
				break
			}
		}
	}
	return m
}

// stackedExtra is what a frame behind two tags carries beyond the L3 MTU that
// a netdev must accept: the kernel gives a socket a second tag's room only for
// 802.1Q (0x8100), not for 802.1ad (0x88a8), so an outgoing pair needs the
// netdev MTU raised by the 8 bytes of both tags (measured on 6.12: EMSGSIZE at
// 1504, sent at 1508 for a 1500 packet).
const stackedExtra = 8

// portNetdevMTU is what the kernel netdev under dev must be raised to: the
// port's largest MTU (portMaxMTU), or, when a double-tagged unit transmits
// through it, that unit's MTU plus the room of its two tags if that is more.
// A bond's members take it from the bond's units.
func portNetdevMTU(cfg *config.Config, dev string) int {
	m := portMaxMTU(cfg, dev)
	take := func(ifc *config.Interface) {
		for v := range ifc.VLANs {
			if !v.IsStacked() {
				continue
			}
			mtu := ifc.UnitMTU(v)
			if mtu == 0 {
				mtu = 1500
			}
			if mtu+stackedExtra > m {
				m = mtu + stackedExtra
			}
		}
	}
	if ifc := cfg.Interfaces[dev]; ifc != nil {
		take(ifc)
	}
	for _, ifc := range cfg.Interfaces {
		if ifc.Bond == nil {
			continue
		}
		for _, mem := range ifc.Bond.Members {
			if mem == dev {
				take(ifc)
				break
			}
		}
	}
	return m
}

// portFrameFor is the frame a port must carry for its configured MTU.
func portFrameFor(cfg *config.Config, dev string) int {
	return portMaxMTU(cfg, dev) + portL2OverheadFor(cfg, dev)
}

// checkPortFrame refuses a port whose backend frame is smaller than its
// configured MTU needs, and records the ceiling the frame does give. maxFrame
// is what the backend delivers into one frame (its Capabilities, not the
// frame size: headroom comes off the top). 0 means the backend did not say,
// and the pool's own ceiling is the only bound.
func (r *Runner) checkPortFrame(cfg *config.Config, dev, backend string, maxFrame int) error {
	if maxFrame <= 0 {
		return nil
	}
	if need := portFrameFor(cfg, dev); maxFrame < need {
		return fmt.Errorf("%s %s: the port's frames carry %d bytes and its mtu %d needs %d "+
			"(with its VLAN tags); this backend cannot carry that mtu",
			backend, dev, maxFrame, portMaxMTU(cfg, dev), need)
	}
	r.setPortMTUCap(dev, maxFrame-portL2OverheadFor(cfg, dev))
	return nil
}

// tierFrameSize is a backend frame size, a power of two, that holds one
// pool buffer's worth of packet: 2048 in the default tier, 4096 in the
// middle one, 16384 for jumbo. Backends whose frame must be a power of two
// (afpacket, mlx5, dpdk) size from this.
func tierFrameSize(poolBufSize int) int {
	switch {
	case poolBufSize <= config.PoolBufSizeDefault:
		return 2048
	case poolBufSize <= config.PoolBufSizeMid:
		return 4096
	default:
		return 16384
	}
}

// chainFrameSizeFor is the frame of a multi-buffer afpacket device, on which
// a super-frame arrives across frames that map one-to-one onto the chain it
// becomes: the next power of two above a pool buffer plus its headroom,
// because a chain tail carries a full buffer and the head 64 bytes less.
// Sizing it to the buffer alone silently dropped every super-frame once.
func chainFrameSizeFor(poolBufSize int) int {
	n := 2048
	for n < poolBufSize+64 {
		n <<= 1
	}
	return n
}

// afxdpFrameSizeFor is the UMEM chunk for an AF_XDP port: 0 leaves the
// library's choice (2048, or 4096 on an ENA) when the port's frame fits the
// 1792 bytes a 2048-byte chunk delivers behind the kernel's 256-byte XDP
// headroom; 4096 -- the largest chunk the kernel takes -- otherwise. Above
// what one 4096 chunk carries the socket needs multi-buffer
// (afxdpMultiBufferFor).
func afxdpFrameSizeFor(poolBufSize, portFrame int) int {
	if poolBufSize > config.PoolBufSizeDefault || portFrame > 2048-256 {
		return 4096
	}
	return 0
}

// afxdpMultiBufferFor says whether an AF_XDP port's frame needs the socket
// bound multi-buffer: it exceeds the 3840 bytes one 4096-byte chunk delivers
// behind the kernel's 256-byte XDP headroom, so a packet must cross the
// rings as a chain of chunks. That is a copy-mode contract -- in-place mode
// (the pool is the UMEM, one chunk per buffer) is declined for such a port
// -- and it costs the single-chunk ceiling nothing: a port at mtu 1500 or
// 3000 keeps the plain socket.
func afxdpMultiBufferFor(portFrame int) bool { return portFrame > 4096-256 }
