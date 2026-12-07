package vhostuser

// virtio-net prepends a header to every packet on the wire between guest and
// device. With VIRTIO_NET_F_MRG_RXBUF negotiated (which we advertise) it is 12
// bytes; without it, 10. On transmit to the guest the header is all zeros except
// num_buffers=1 (one buffer per frame). On receive from the guest we read its
// flags/gso_type/csum fields (see parseRxHdr) and then strip it.
//
// Layout (little-endian): u8 flags, u8 gso_type, u16 hdr_len, u16 gso_size,
// u16 csum_start, u16 csum_offset, [u16 num_buffers].
const (
	netHdrLen      = 10
	netHdrLenMerge = 12
	hdrFlagsOff    = 0  // u8 flags
	hdrGSOTypeOff  = 1  // u8 gso_type
	hdrGSOSizeOff  = 4  // u16 gso_size (MSS)
	hdrCsumStart   = 6  // u16 csum_start
	hdrCsumOffset  = 8  // u16 csum_offset
	numBuffersOff  = 10 // u16 num_buffers, only present in the 12-byte form
	hdrHdrLenOff   = 2  // u16 hdr_len (header bytes to copy per GSO segment)
)

// hdrLenFor returns the virtio-net header size for the negotiated features.
func hdrLenFor(features uint64) int {
	if features&(1<<featVirtioNetMrgRxbuf) != 0 {
		return netHdrLenMerge
	}
	return netHdrLen
}

// rxHdr is the decoded, UNTRUSTED virtio-net header of a received buffer plus the
// Ethernet frame that follows it.
type rxHdr struct {
	eth       []byte
	gsoType   byte // ECN flag already masked off
	mss       int  // gso_size: bytes of payload per segment
	hdrLen    int  // header bytes (eth+ip+l4) to replicate into each segment
	csumStart int  // offset of the L4 header within eth
	csumOff   int  // offset of the checksum field within the L4 header
	needsCsum bool
}

// parseRxHdr splits the hdrLen-byte virtio-net header off a gathered buffer and
// decodes the offload fields. Every field is guest-controlled; callers validate
// them before use (completeL4Checksum bounds-checks csum_*, planTSO the GSO set).
func parseRxHdr(buf []byte, virtioHdrLen int) (rxHdr, bool) {
	if len(buf) < virtioHdrLen {
		return rxHdr{}, false
	}
	h := buf[:virtioHdrLen]
	return rxHdr{
		eth:       buf[virtioHdrLen:],
		gsoType:   h[hdrGSOTypeOff] &^ virtioNetHdrGSOECN,
		mss:       int(le.Uint16(h[hdrGSOSizeOff:])),
		hdrLen:    int(le.Uint16(h[hdrHdrLenOff:])),
		csumStart: int(le.Uint16(h[hdrCsumStart:])),
		csumOff:   int(le.Uint16(h[hdrCsumOffset:])),
		needsCsum: h[hdrFlagsOff]&virtioNetHdrFNeedsCsum != 0,
	}, true
}
