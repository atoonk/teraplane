package afpacket

// L4HeaderBounds is l4HeaderBounds, exported for the packetio adapter.
//
// It exists as a separate name because the reason to call it is subtle and
// worth stating once: the kernel's virtio header carries hdr_len, csum_start
// and csum_offset, and on a GRO-coalesced frame those fields are not
// reliable -- GRO does not fill them the way a segmenting sender would. Both
// receive paths in this tree therefore parse the packet and use the kernel's
// numbers only as a fallback. An adapter that trusts the header instead
// inherits a bug this tree already fixed.
func L4HeaderBounds(frame []byte) (hdrLen, csumStart, csumOff int, ok bool) {
	return l4HeaderBounds(frame)
}

// L4HeaderEnd is l4HeaderEnd, exported for the packetio adapter: the header
// length of a super-frame L4HeaderBounds could not parse, from the kernel's
// csum_start.
func L4HeaderEnd(frame []byte, csumStart int, udp bool) (hdrLen int, ok bool) {
	return l4HeaderEnd(frame, csumStart, udp)
}

// MaxSuperFrame is the largest coalesced frame the chain path accepts here.
// A backend may accept less -- packetio's usable frame span is its frame size
// less the receive headroom -- so a port bounds by its own capability and
// falls back to this.
const MaxSuperFrame = maxSuperFrame
