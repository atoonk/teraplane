package vhostuser

import (
	"encoding/binary"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// Checksum offload (VIRTIO_NET_F_CSUM). When a guest offloads an L4 checksum it
// sends the frame with VIRTIO_NET_HDR_F_NEEDS_CSUM and two UNTRUSTED offsets in
// the virtio-net header: csum_start (where the checksummed region begins) and
// csum_offset (where, past csum_start, the 16-bit checksum goes). The guest has
// pre-seeded that field with the L4 pseudo-header partial sum; the device must
// finish the internet checksum over [csum_start, end) and store it. This is
// exactly Linux's skb_checksum_help: sum the whole range (the partial field is
// part of it), fold, complement — no L3/L4 parsing required.
//
// SECURITY: csum_start/csum_offset come straight from the guest. completeL4Checksum
// validates that the 16-bit field lies wholly within the packet before writing;
// a bad offset drops the frame (caller) rather than writing out of range.

// completeL4Checksum finishes a partial (pseudo-header-seeded) checksum in place
// and returns true; it returns false — writing nothing — if csumStart/csumOffset
// place the checksum field outside pkt.
func completeL4Checksum(pkt []byte, csumStart, csumOffset int) bool {
	if csumStart < 0 || csumOffset < 0 {
		return false
	}
	field := csumStart + csumOffset
	// The checksum field (2 bytes at field) and the summed region both must be
	// in range. field >= csumStart always, so field+2 <= len covers csumStart too.
	if field+2 > len(pkt) {
		return false
	}
	c := dataplane.ChecksumFold(dataplane.ChecksumSum(pkt[csumStart:]))
	if c == 0 {
		c = 0xffff // one's-complement -0; also UDP's "no checksum" escape (0 -> 0xffff)
	}
	binary.BigEndian.PutUint16(pkt[field:field+2], c)
	return true
}
