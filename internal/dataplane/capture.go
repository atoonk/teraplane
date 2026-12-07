package dataplane

// Packet capture for the `teractl traffic capture` command: copy full L2 frames
// crossing a chosen physical port into a worker-owned ring, to be drained by the
// runner and written as a pcap. Like tracing (trace.go), the whole feature is one
// predictable `if dp.capturing` branch per frame when disarmed, so a router that
// is not capturing pays nothing on the hot path.
//
// A small native filter (direction + protocol + host + port) selects packets so
// the count budget is spent on interesting traffic; arbitrary BPF is delegated to
// the consumer (`teractl traffic capture ... -o - | tcpdump -r - '<expr>'`).

import (
	"encoding/binary"
	"time"
)

// CapturedPacket is one captured L2 frame with its capture timestamp.
type CapturedPacket struct {
	TsSec  uint32
	TsUsec uint32
	Data   []byte
}

// Capture direction bits.
const (
	CapIn  uint8 = 1 << 0
	CapOut uint8 = 1 << 1
)

// CaptureFilter selects which frames on the port are captured. Zero fields mean
// "any". Proto is an IP protocol number (1 ICMP, 6 TCP, 17 UDP, 58 ICMPv6); Arp
// matches the ARP ethertype instead. Host matches either source or destination;
// Port matches either source or destination L4 port.
type CaptureFilter struct {
	Dir      uint8 // CapIn|CapOut; 0 == both
	Proto    uint8 // 0 == any
	Arp      bool
	HasHost  bool
	HostIsV6 bool
	HostV4   uint32
	HostV6   IP6
	Port     uint16 // 0 == any
}

func (f CaptureFilter) dir() uint8 {
	if f.Dir == 0 {
		return CapIn | CapOut
	}
	return f.Dir
}

// CaptureTargets names what to capture. A capture is on exactly one interface,
// which resolves to either a set of physical Ports (a physical interface is one
// port; a bond is all its member ports, so `capture -i bond0` catches whichever
// member each flow hashed to) or a set of logical ifIDs (IfIDs): a GRE tunnel
// (its inner IP packets, captured at decap/encap) or a BVI (the L2 frames it
// routes in and out of a bridge domain). Ports and ifIDs are separate namespaces:
// physical frames match on port, tunnel/BVI packets on the logical ifID.
type CaptureTargets struct {
	Ports []uint16
	IfIDs []uint16
}

// ArmCapture begins capturing up to budget packets matching f on the given
// targets.
func (dp *Dataplane) ArmCapture(t CaptureTargets, f CaptureFilter, budget int) {
	dp.capPorts = denseSet(t.Ports) // one branch+load per packet while armed
	dp.capIfSet = denseSet(t.IfIDs)
	dp.capturing = true
	dp.capDir = f.dir()
	dp.capFilter = f
	dp.capLeft = budget
	dp.capBuf = nil
}

// denseSet builds a bool slice indexed by id, true for each id in the list.
func denseSet(ids []uint16) []bool {
	max := -1
	for _, p := range ids {
		if int(p) > max {
			max = int(p)
		}
	}
	if max < 0 {
		return nil
	}
	s := make([]bool, max+1)
	for _, p := range ids {
		s[p] = true
	}
	return s
}

func (dp *Dataplane) capturePort(port uint16) bool {
	return int(port) < len(dp.capPorts) && dp.capPorts[port]
}

func (dp *Dataplane) capIfMatch(ifID uint16) bool {
	return int(ifID) < len(dp.capIfSet) && dp.capIfSet[ifID]
}

// captureRx/captureTx copy a frame if capture is armed for this port/direction
// and the filter matches. Called under the dp.capturing gate from the hot path.
func (dp *Dataplane) captureRx(port uint16, data []byte) {
	if dp.capLeft <= 0 || dp.capDir&CapIn == 0 || !dp.capturePort(port) {
		return
	}
	dp.captureCopy(data)
}

func (dp *Dataplane) captureTx(port uint16, data []byte) {
	if dp.capLeft <= 0 || dp.capDir&CapOut == 0 || !dp.capturePort(port) {
		return
	}
	dp.captureCopy(data)
}

// captureTunIn/captureTunOut copy a tunnel's decapsulated (in) / to-be-
// encapsulated (out) inner IP packet, matched by the tunnel ifID. The inner is a
// bare IP packet (no Ethernet header), so the pcap is written with LINKTYPE_RAW.
func (dp *Dataplane) captureTunIn(ifID uint16, data []byte) {
	if dp.capLeft <= 0 || dp.capDir&CapIn == 0 || !dp.capIfMatch(ifID) {
		return
	}
	dp.captureCopyMatch(data, dp.capFilter.matchInner(data))
}

func (dp *Dataplane) captureTunOut(ifID uint16, data []byte) {
	if dp.capLeft <= 0 || dp.capDir&CapOut == 0 || !dp.capIfMatch(ifID) {
		return
	}
	dp.captureCopyMatch(data, dp.capFilter.matchInner(data))
}

// captureBviIn/captureBviOut copy an Ethernet frame that a BVI routes out of (in)
// / into (out) its bridge domain, matched by the BVI ifID. These frames carry a
// full L2 header (the BVI's MAC), so the pcap is written with LINKTYPE_ETHERNET,
// like a physical port. "in" = a bridged frame addressed to the BVI being routed
// up to L3; "out" = a routed/BVI-sourced frame being bridged into the domain.
func (dp *Dataplane) captureBviIn(ifID uint16, data []byte) {
	if dp.capLeft <= 0 || dp.capDir&CapIn == 0 || !dp.capIfMatch(ifID) {
		return
	}
	dp.captureCopyMatch(data, dp.capFilter.match(data))
}

func (dp *Dataplane) captureBviOut(ifID uint16, data []byte) {
	if dp.capLeft <= 0 || dp.capDir&CapOut == 0 || !dp.capIfMatch(ifID) {
		return
	}
	dp.captureCopyMatch(data, dp.capFilter.match(data))
}

func (dp *Dataplane) captureCopy(data []byte) {
	dp.captureCopyMatch(data, dp.capFilter.match(data))
}

func (dp *Dataplane) captureCopyMatch(data []byte, ok bool) {
	if !ok {
		return
	}
	now := time.Now()
	dp.capBuf = append(dp.capBuf, CapturedPacket{
		TsSec:  uint32(now.Unix()),
		TsUsec: uint32(now.Nanosecond() / 1000),
		Data:   append([]byte(nil), data...),
	})
	dp.capLeft--
}

// DrainCapture returns and clears the packets captured on this worker so far.
func (dp *Dataplane) DrainCapture() []CapturedPacket {
	out := dp.capBuf
	dp.capBuf = nil
	return out
}

// DisarmCapture turns capture off and drops any pending buffer.
func (dp *Dataplane) DisarmCapture() {
	dp.capturing = false
	dp.capBuf = nil
	dp.capLeft = 0
}

// match reports whether a full L2 frame passes the filter. An all-zero filter
// matches everything. VLAN/QinQ tags are skipped; IPv6 is matched on the first
// next-header only (no extension-header walk in v1).
func (f CaptureFilter) match(data []byte) bool {
	if f.passAll() {
		return true // direction-only capture
	}
	if len(data) < 14 {
		return false
	}
	et := binary.BigEndian.Uint16(data[12:14])
	off := 14
	for et == 0x8100 || et == 0x88a8 { // 802.1Q / QinQ
		if len(data) < off+4 {
			return false
		}
		et = binary.BigEndian.Uint16(data[off+2 : off+4])
		off += 4
	}
	if f.Arp {
		return et == 0x0806
	}
	switch et {
	case 0x0800: // IPv4
		return f.matchIPv4(data, off)
	case 0x86dd: // IPv6
		return f.matchIPv6(data, off)
	default:
		return false // filter set, but not IP/ARP
	}
}

// matchInner reports whether a bare inner IP packet (tunnel payload, no Ethernet
// header) passes the filter. ARP never appears inside an IP tunnel.
func (f CaptureFilter) matchInner(data []byte) bool {
	if f.passAll() {
		return true
	}
	if f.Arp || len(data) == 0 {
		return false
	}
	switch data[0] >> 4 { // IP version nibble
	case 4:
		return f.matchIPv4(data, 0)
	case 6:
		return f.matchIPv6(data, 0)
	}
	return false
}

func (f CaptureFilter) passAll() bool {
	return !f.Arp && !f.HasHost && f.Proto == 0 && f.Port == 0
}

// matchIPv4/matchIPv6 match the L3/L4 filter fields against an IP header at off.
func (f CaptureFilter) matchIPv4(data []byte, off int) bool {
	if len(data) < off+20 {
		return false
	}
	ihl := int(data[off]&0x0f) * 4
	proto := data[off+9]
	src := binary.BigEndian.Uint32(data[off+12 : off+16])
	dst := binary.BigEndian.Uint32(data[off+16 : off+20])
	if f.Proto != 0 && proto != f.Proto {
		return false
	}
	if f.HasHost && (f.HostIsV6 || (src != f.HostV4 && dst != f.HostV4)) {
		return false
	}
	return f.matchPort(data, off+ihl, proto)
}

func (f CaptureFilter) matchIPv6(data []byte, off int) bool {
	if len(data) < off+40 {
		return false
	}
	proto := data[off+6] // next header (first)
	var src, dst IP6
	copy(src[:], data[off+8:off+24])
	copy(dst[:], data[off+24:off+40])
	if f.Proto != 0 && proto != f.Proto {
		return false
	}
	if f.HasHost && (!f.HostIsV6 || (src != f.HostV6 && dst != f.HostV6)) {
		return false
	}
	return f.matchPort(data, off+40, proto)
}

// matchPort checks the L4 source/destination port when a port filter is set and
// the protocol carries ports (TCP/UDP); otherwise it passes.
func (f CaptureFilter) matchPort(data []byte, l4 int, proto uint8) bool {
	if f.Port == 0 {
		return true
	}
	if proto != 6 && proto != 17 { // only TCP/UDP have ports
		return false
	}
	if len(data) < l4+4 {
		return false
	}
	sp := binary.BigEndian.Uint16(data[l4 : l4+2])
	shp := binary.BigEndian.Uint16(data[l4+2 : l4+4])
	return sp == f.Port || shp == f.Port
}
