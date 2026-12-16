package dataplane

import (
	"encoding/binary"

	"github.com/atoonk/teraplane/internal/envknob"
)

// The destination MAC of what a routed interface receives.
//
// A port takes every frame the wire carries (the NIC filter is open, because
// the dataplane joins no multicast group and holds virtual router MACs the NIC
// does not know). So the frames that are for this router are told from the
// rest here, the way a kernel drops what it marks "other host": a unicast
// frame is taken when it is for the interface's own MAC, or for the MAC of a
// virtual router on it (vrrpRx then asks whether this router is Active).
//
// The rest is not rare. A switch that has not learned a destination floods
// the frame to every port of the VLAN. Routed, that copy reaches the host a
// second time: once from the router it was for and once from here.
//
// Broadcast and multicast are not judged here; each protocol does that.
// Bridged interfaces never come here (the bridge domain forwards by MAC, and
// hands its gateway only what is for the gateway), nor does a tunnel's inner
// packet, which has no Ethernet header of its own. An interface without a MAC
// has nothing to compare with and takes everything. OSI frames (IS-IS) are
// handed to the linux-cp twin before classification ends, so they never come
// here either: the twin's kernel judges them, and nothing is forwarded.

// AcceptAnyMAC turns the check off: TERAPLANE_ACCEPT_ANY_MAC=1. For a setup
// that sends to the router at a MAC it never announced.
var AcceptAnyMAC = envknob.Get("ACCEPT_ANY_MAC") == "1"

// rxMACUnknown is the rxMACs value of an interface the check has not worked
// out yet. No frame reads as it: macKey has 48 bits.
const rxMACUnknown = ^uint64(0)

// macKey reads a frame's destination MAC as one integer.
func macKey(d []byte) uint64 {
	return uint64(binary.LittleEndian.Uint32(d)) | uint64(binary.LittleEndian.Uint16(d[4:]))<<32
}

// rxMACHit is the inlined common case: the frame is for the MAC the last
// frame taken on this interface was for. False sends it to rxMACOurs, it
// does not mean the frame is somebody else's. The caller has classified the
// frame, so it holds an Ethernet header.
func (dp *Dataplane) rxMACHit(m *PacketBuffer, d []byte) bool {
	t := dp.ifs.rxMACs
	return int(m.InputIf) < len(t) && t[m.InputIf] == macKey(d)
}

// rxMACOurs is the full answer for a frame rxMACHit did not recognise.
func (dp *Dataplane) rxMACOurs(m *PacketBuffer, d []byte) bool {
	if d[0]&1 != 0 || AcceptAnyMAC || int(m.InputIf) >= len(dp.ifs.entries) {
		return true
	}
	e := &dp.ifs.entries[m.InputIf]
	own := e.mac
	if own == ([6]byte{}) && int(e.port) < len(dp.ifs.portMACs) {
		own = dp.ifs.portMACs[e.port]
	}
	if own == ([6]byte{}) {
		return true
	}
	if [6]byte(d[:6]) == own {
		t := dp.ifs.rxMACs
		for int(m.InputIf) >= len(t) {
			t = append(t, rxMACUnknown)
		}
		t[m.InputIf] = macKey(d)
		dp.ifs.rxMACs = t
		return true
	}
	// A virtual router MAC, on an interface that has virtual routers.
	return e.vrrp != nil && d[0] == 0x00 && d[1] == 0x00 && d[2] == 0x5e && d[3] == 0x00 && (d[4] == 0x01 || d[4] == 0x02)
}

// forgetRxMACs makes the next frame on every interface ask rxMACOurs again.
// Called when a MAC changes.
func (dp *Dataplane) forgetRxMACs() {
	for i := range dp.ifs.rxMACs {
		dp.ifs.rxMACs[i] = rxMACUnknown
	}
}
