package afpacket

// TPACKET_V3 mmap RX ring: the fast receive path.
//
// The plain recvmmsg path (afpacket_linux.go) costs one syscall and one copy
// per batch, with the socket's SO_RCVBUF as the only burst absorber. Measured
// on a 100G box it forwarded ~600-700 kpps and the kernel dropped a third to
// half of any faster offered load at the socket ring, invisible except through
// PACKET_STATISTICS. VPP forwarded ~900 kpps with near-zero ring loss on the
// identical rig (docs/RESULTS-TAILSCALE-HEAD2HEAD.md round 19).
//
// The whole difference is here: the kernel mmaps a large ring of frames and
// fills it at its own pace; the reader walks the ring in shared memory with no
// syscall per packet, so a burst the reader is briefly behind on sits in the
// 5120-frame ring instead of being dropped. We still copy each frame into a
// pool buffer; the win is the syscall elimination and the deep ring, not the
// copy.
//
// V3 is block-based: the kernel fills a whole block with variable-length frames
// and flips the block's status to TP_STATUS_USER; the reader walks every frame
// in the block, then retires the whole block back with TP_STATUS_KERNEL. One
// status write per block instead of per frame.

import (
	"fmt"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/envknob"
)

const (
	packetVersion = 10 // PACKET_VERSION
	packetRxRing  = 5  // PACKET_RX_RING
	tpacketV3     = 2  // TPACKET_V3

	tpStatusUser   = 1 << 0 // RX block/frame ready for userspace
	tpStatusKernel = 0      // RX block returned to the kernel

	// Ring geometry: 160 blocks of 32 2048-byte frames = 5120 frames, ~10 MB
	// per port. Deep enough that a reader briefly behind never makes the kernel
	// drop.
	rxFrameSize      = 2048
	rxFramesPerBlock = 32
	rxBlockSize      = rxFrameSize * rxFramesPerBlock // 64 KiB
	rxBlockNr        = 160
	rxRetireTovMs    = 1 // block timeout: flush a partly-filled block after 1 ms

	// GSO ring geometry (vnetHdr). PACKET_VNET_HDR super-frames are up to ~64
	// KB, so each ring frame must hold one. 69632 = 17 pages holds a full
	// 65535-byte IP packet plus L2 and the virtio header. Fewer, far bigger
	// frames than the ordinary ring; only used when GSO is on.
	gsoFrameSize      = 69632
	gsoFramesPerBlock = 4
	gsoBlockSize      = gsoFrameSize * gsoFramesPerBlock // 272 KiB, page-aligned
	gsoBlockNr        = 64

	// virtio_net_hdr (RX, non-mergeable): u8 flags, u8 gso_type, u16 hdr_len,
	// u16 gso_size, u16 csum_start, u16 csum_offset. 10 bytes, right before the
	// frame data (at tp_mac - VirtioHdrLen). The sockopt, the length and the
	// flags are declared once, in virtiotx_linux.go.

	// maxSuperFrame is the largest super-frame the chain path accepts: a
	// 65535-byte IP datagram plus Ethernet and two VLAN tags (a double-tagged
	// unit: the outer one is stripped on arrival and put back here). Bigger
	// cannot be a legal packet, and sizing gsoMaxIov for it would be sizing for
	// a bug.
	maxSuperFrame = 65535 + 14 + 4 + 4

	// gsoMaxIov is the iovec budget per TX message in VNET_HDR mode: one for
	// the virtio header plus one per chain buffer. maxSuperFrame with the
	// 2048-byte pool geometry is still 33 buffers (head holds bufSize-Headroom, each
	// tail a full buffer), so 34 iovecs. writeIDsGSO drops rather than
	// truncates if a chain ever exceeds this.
	gsoMaxIov = 34
)

// tpacketReq3 is struct tpacket_req3 (setsockopt PACKET_RX_RING under V3).
type tpacketReq3 struct {
	blockSize      uint32
	blockNr        uint32
	frameSize      uint32
	frameNr        uint32
	retireBlkTov   uint32
	sizeofPriv     uint32
	featureReqWord uint32
}

// tpacketBlockDesc is struct tpacket_block_desc: the per-block header at the
// start of every block. Only the tpacket_hdr_v1 fields we read are named.
type tpacketBlockDesc struct {
	version       uint32
	offsetToPriv  uint32
	blockStatus   uint32 // hdr.bh1.block_status
	numPkts       uint32
	offsetToFirst uint32
	blkLen        uint32
	seqNum        uint64
	tsFirst       [2]uint32
	tsLast        [2]uint32
}

// tpacket3Hdr is struct tpacket3_hdr: the per-frame header inside a block.
type tpacket3Hdr struct {
	tpNextOffset uint32
	tpSec        uint32
	tpNsec       uint32
	tpSnaplen    uint32
	tpLen        uint32
	tpStatus     uint32
	tpMac        uint16
	tpNet        uint16
	tpRxhash     uint32 // hv1.tp_rxhash
	tpVlanTci    uint32 // hv1.tp_vlan_tci
	tpVlanTpid   uint16 // hv1.tp_vlan_tpid
	tpPadding    uint16
	tpPad2       [8]uint8
}

// ringEnabled reports whether the mmap RX ring is on (default yes; set
// TERAPLANE_AFPACKET_RING=0 to force the legacy recvmmsg path).
func ringEnabled() bool { return envknob.Get("AFPACKET_RING") != "0" }

// setupRxRing switches the socket to TPACKET_V3 and mmaps the RX ring. On any
// failure it returns an error and the caller falls back to recvmmsg (the ring
// fields stay nil), so a kernel without V3 support still works.
func (h *Handle) setupRxRing() error {
	if e := syscall.SetsockoptInt(h.fd, solPacket, packetVersion, tpacketV3); e != nil {
		return fmt.Errorf("PACKET_VERSION v3: %w", e)
	}
	blockSize, blockNr, frameSize, framesPerBlock := uint32(rxBlockSize), uint32(rxBlockNr), uint32(rxFrameSize), uint32(rxFramesPerBlock)
	if h.vnetHdr {
		// PACKET_VNET_HDR: the kernel prefixes each RX frame with a virtio
		// header and delivers TSO/checksum-offloaded traffic as whole
		// super-frames instead of dropping or truncating it. Needs the big-
		// frame ring above.
		if e := syscall.SetsockoptInt(h.fd, solPacket, packetVnetHdr, 1); e != nil {
			return fmt.Errorf("PACKET_VNET_HDR: %w", e)
		}
		blockSize, blockNr, frameSize, framesPerBlock = gsoBlockSize, gsoBlockNr, gsoFrameSize, gsoFramesPerBlock
	}
	req := tpacketReq3{
		blockSize:    blockSize,
		blockNr:      blockNr,
		frameSize:    frameSize,
		frameNr:      blockNr * framesPerBlock,
		retireBlkTov: rxRetireTovMs,
	}
	h.rxBlockSize = blockSize
	h.rxBlockNr = blockNr
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(h.fd),
		uintptr(solPacket), uintptr(packetRxRing),
		uintptr(unsafe.Pointer(&req)), unsafe.Sizeof(req), 0); e != 0 {
		return fmt.Errorf("PACKET_RX_RING: %w", e)
	}
	ring, e := syscall.Mmap(h.fd, 0, int(h.rxBlockSize*h.rxBlockNr),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_LOCKED)
	if e != nil {
		// MAP_LOCKED can fail on a low memlock limit; retry unlocked before
		// giving up (the lock is not essential).
		ring, e = syscall.Mmap(h.fd, 0, int(h.rxBlockSize*h.rxBlockNr),
			syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
		if e != nil {
			// The ring is CONFIGURED in the kernel even though we could not map
			// it, and a configured ring diverts packets away from the receive
			// queue (so the recvmmsg fallback would go deaf) and makes further
			// PACKET_VERSION / PACKET_VNET_HDR setsockopts return EBUSY. Tear
			// it down so the caller's fallbacks actually work.
			h.teardownRxRing()
			return fmt.Errorf("mmap rx ring: %w", e)
		}
	}
	h.rxRing = ring
	h.rxBlock = 0
	return nil
}

// teardownRxRing unconfigures a ring the kernel accepted but we could not map,
// by requesting a zero-sized one (the kernel's "free the ring" request).
func (h *Handle) teardownRxRing() {
	var req tpacketReq3
	syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(h.fd),
		uintptr(solPacket), uintptr(packetRxRing),
		uintptr(unsafe.Pointer(&req)), unsafe.Sizeof(req), 0)
	h.rxBlockSize, h.rxBlockNr = 0, 0
}

// blockDesc returns the block header for ring block i. Indexing the mmap slice
// (rather than uintptr arithmetic) keeps the access bounds-checked and clear of
// the GC-move hazard vet warns about — the ring is mmap memory, never moved,
// but slice indexing is the honest way to say so.
func (h *Handle) blockDesc(i uint32) *tpacketBlockDesc {
	return (*tpacketBlockDesc)(unsafe.Pointer(&h.rxRing[i*h.rxBlockSize]))
}

// frameHdr returns the frame header at byte offset off within the ring.
func (h *Handle) frameHdr(off uint32) *tpacket3Hdr {
	return (*tpacket3Hdr)(unsafe.Pointer(&h.rxRing[off]))
}

// frameInBlock reports whether a frame at block-relative offset frameOff, with
// the header and payload the kernel describes, lies wholly inside the block.
// Every cursor value comes from kernel-written ring fields (offset_to_first_pkt,
// tp_next_offset); a wrong one would make frameHdr's unchecked struct read walk
// past the mapping or into a block the kernel still owns. Cheap: two compares
// per frame, on a path that already copies the packet.
func (h *Handle) frameInBlock(frameOff uint32, tph *tpacket3Hdr) bool {
	// tp_mac must leave room for the virtio header the kernel writes just
	// before the frame data (VNET_HDR mode reads rxRing[dataOff-VirtioHdrLen:]),
	// or that subtraction underflows into a slice bound.
	mac := uint32(tph.tpMac)
	if mac < VirtioHdrLen {
		return false
	}
	// Subtract, never add: tp_mac + tp_snaplen is kernel-written and would wrap
	// a uint32, which is how a wildly oversized snaplen used to pass this check.
	avail := h.rxBlockSize - frameOff // frameOff <= rxBlockSize (frameHdrFits)
	if mac > avail {
		return false
	}
	return tph.tpSnaplen <= avail-mac
}

// frameHdrFits reports whether a frame header at block-relative offset frameOff
// lies inside the block at all — checked before frameHdr's unchecked struct
// read, i.e. before frameInBlock can look at the header's own fields.
func (h *Handle) frameHdrFits(frameOff uint32) bool {
	return frameOff+uint32(unsafe.Sizeof(tpacket3Hdr{})) <= h.rxBlockSize
}

// readRing is the ring equivalent of readBatch: it drains ready frames from the
// current block into pool buffers, up to max, and returns how many it produced.
// Non-blocking — if the current block is not yet TP_STATUS_USER it returns 0,
// and the caller (MultiPort.wait / a poll on the fd) parks. Runs only on the
// owning worker goroutine, so the per-handle cursor needs no lock.
func (h *Handle) readRing(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	if room := dataplane.MaxFrame - f.N; max > room {
		max = room
	}
	if max <= 0 {
		return 0
	}
	out := 0
	// Drain CONSECUTIVE ready blocks until the caller's vector is full.
	//
	// A block holds only rxFramesPerBlock (32) frames, but the graph's vector
	// is MaxFrame (256). Returning after one block handed the forwarder
	// 32-packet vectors and paid the per-vector dispatch cost eight times over
	// -- measured as the ring performing no better than recvmmsg, which fills
	// the whole 256 in one syscall. Continuing into the next ready block here
	// means one Read still returns "the largest available vector".
	for out < max {
		n, more := h.drainBlock(dp, f, max-out)
		out += n
		if !more {
			break
		}
	}
	h.RxPackets += uint64(out)
	return out
}

// drainBlock consumes up to max frames from the current ring block. It returns
// how many it produced and whether the block was fully consumed (so the caller
// may immediately try the next one).
func (h *Handle) drainBlock(dp *dataplane.Dataplane, f *dataplane.Frame, max int) (int, bool) {
	blockOff := h.rxBlock * h.rxBlockSize
	bd := h.blockDesc(h.rxBlock)
	// Acquire load: pairs with the kernel's release when it hands us the block,
	// so the frames it wrote are visible before we read them.
	if atomic.LoadUint32(&bd.blockStatus)&tpStatusUser == 0 {
		return 0, false
	}
	if !h.rxPending {
		h.rxNumPkts = bd.numPkts
		h.rxFrameOff = bd.offsetToFirst // offset from the block start
	}
	h.rxPending = false

	pool := dp.Pool
	out, bytes := 0, uint64(0)
	for h.rxNumPkts > 0 && out < max {
		// The block's own cursor chain is kernel-written: if it points outside
		// the block, stop trusting it, ABANDON THE REST OF THE BLOCK (numPkts
		// = 0, so the tail hands it back rather than resuming on the same bad
		// offset forever) and continue with the next block. Counted as
		// oversize, this driver's "the kernel gave us something unusable"
		// counter.
		if !h.frameHdrFits(h.rxFrameOff) {
			h.RxOversize++
			h.rxNumPkts = 0
			break
		}
		frameOff := blockOff + h.rxFrameOff // absolute offset into the ring
		tph := h.frameHdr(frameOff)
		next := tph.tpNextOffset
		if !h.frameInBlock(h.rxFrameOff, tph) {
			h.RxOversize++
			h.rxNumPkts = 0
			break
		}
		// A frame the kernel truncated (its real length exceeds what it
		// stored) is a receive-side offload coalescing segments into a
		// super-frame larger than a ring frame. Count and skip it, same
		// contract as the recvmmsg path's oversize handling; do not forward a
		// half packet. (See round 17: GRO must be off.)
		if tph.tpLen != tph.tpSnaplen {
			h.RxOversize++
			h.advanceFrame(next)
			continue
		}
		plen := int(tph.tpSnaplen)
		if plen == 0 { // nothing to forward; never build a zero-length buffer
			h.advanceFrame(next)
			continue
		}
		dataOff0 := frameOff + uint32(tph.tpMac)
		// The kernel strips the 802.1Q tag into the frame header; both the
		// ordinary and the offload path must put it back, or a subinterface's
		// ACLs/NAT/routing never see their own traffic.
		tpid, tci := uint16(0), uint16(0)
		if tph.tpStatus&tpStatusVlanValid != 0 && plen >= 12 {
			if tpid = tph.tpVlanTpid; tpid == 0 {
				tpid = 0x8100
			}
			tci = uint16(tph.tpVlanTci)
		}
		// GSO / checksum-offloaded frame: with PACKET_VNET_HDR the kernel
		// prefixes a virtio header (at tp_mac - VirtioHdrLen). A TSO super-frame
		// or a checksum-partial frame is carried through the graph as a chain
		// with its GSO descriptor, exactly like the vhost-user path, and
		// re-emitted whole on TX (the kernel segments). Without this the frame
		// is either truncated (super-frame) or forwarded with an incomplete
		// checksum the receiver drops -- the round-22 offloads-on failure.
		if h.vnetHdr {
			vh := h.rxRing[dataOff0-VirtioHdrLen : dataOff0]
			gsoType := vh[1] &^ 0x80 // strip VIRTIO_NET_HDR_GSO_ECN
			if gsoType != 0 || vh[0]&VirtioNeedsCsum != 0 {
				if n, ok := h.rxGSO(dp, f, vh, dataOff0, plen, tpid, tci); ok {
					if n > 0 {
						bytes += uint64(plen)
					}
					out += n
					h.advanceFrame(next)
					continue
				}
				// pool pressure building the chain: drop, resume next call
				h.rxPending = true
				break
			}
		}
		id, ok := pool.Alloc()
		if !ok {
			// Out of buffers: stop mid-block and resume here next call,
			// without re-reading the block header.
			h.rxPending = true
			break
		}
		buf := pool.Data(id)
		if plen > len(buf)-dataplane.Headroom {
			// Frame bigger than a pool buffer (should not happen with a
			// 2048-byte ring frame and 2048 buffers, but never overrun).
			pool.Free(id)
			h.RxOversize++
			h.advanceFrame(next)
			continue
		}
		src := h.rxRing[dataOff0 : dataOff0+uint32(plen)]
		off := uint16(dataplane.Headroom)
		copy(buf[off:], src)
		if tpid != 0 {
			// Reinsert the stripped tag, moving the MACs back 4 bytes to open
			// room (identical to the recvmmsg path).
			copy(buf[off-4:off+8], buf[off:off+12])
			buf[off+8], buf[off+9] = byte(tpid>>8), byte(tpid)
			buf[off+10], buf[off+11] = byte(tci>>8), byte(tci)
			off -= 4
			plen += 4
		}
		pool.Meta(id).Reset(off, uint16(plen), h.Port)
		f.Buffers[f.N] = id
		f.N++
		out++
		bytes += uint64(plen)
		h.advanceFrame(next)
	}

	h.RxBytes += bytes
	if h.rxNumPkts == 0 {
		// Whole block consumed: hand it back to the kernel and move on.
		// Release store: the kernel must see our reads finish before it reuses
		// the block.
		atomic.StoreUint32(&bd.blockStatus, tpStatusKernel)
		h.rxBlock = (h.rxBlock + 1) % h.rxBlockNr
		return out, true // caller may try the next block
	}
	// Stopped mid-block on max/buffers: resume from here next call.
	h.rxPending = true
	return out, false
}

// receiveRing is the ring path for Receive: it copies raw frames (with the
// VLAN tag reinserted, matching recvmmsg's PACKET_AUXDATA behavior) into the
// caller's buffers and returns their lengths. Used by traffic tooling and
// tests, which is why it does not touch the buffer pool.
//
// ts, when non-nil, receives the kernel's arrival timestamp per frame in unix
// nanoseconds. It is worth the extra field because a block is only handed to
// userspace once it fills or its retire timer expires, so the moment this
// function returns a frame can be milliseconds after the frame actually
// arrived. Anything measuring delay must use the kernel's stamp; reading the
// clock on return measures our own batching.
func (h *Handle) receiveRing(bufs [][]byte, lens []int, ts []int64) int {
	n := len(bufs)
	bd := h.blockDesc(h.rxBlock)
	if atomic.LoadUint32(&bd.blockStatus)&tpStatusUser == 0 {
		return 0
	}
	blockOff := h.rxBlock * h.rxBlockSize
	if !h.rxPending {
		h.rxNumPkts = bd.numPkts
		h.rxFrameOff = bd.offsetToFirst
	}
	h.rxPending = false

	out := 0
	for h.rxNumPkts > 0 && out < n {
		if !h.frameHdrFits(h.rxFrameOff) { // same cursor validation as drainBlock
			h.RxOversize++
			h.rxNumPkts = 0
			break
		}
		frameOff := blockOff + h.rxFrameOff
		tph := h.frameHdr(frameOff)
		next := tph.tpNextOffset
		if !h.frameInBlock(h.rxFrameOff, tph) {
			h.RxOversize++
			h.rxNumPkts = 0
			break
		}
		plen := int(tph.tpSnaplen)
		dst := bufs[out]
		d := frameOff + uint32(tph.tpMac)

		// The kernel strips the 802.1Q tag into the frame header; put it back,
		// as the forwarding paths do.
		tagLen, tpid, tci := 0, uint16(0), uint16(0)
		if tph.tpStatus&tpStatusVlanValid != 0 && plen >= 12 {
			if tpid = tph.tpVlanTpid; tpid == 0 {
				tpid = 0x8100
			}
			tci = uint16(tph.tpVlanTci)
			tagLen = 4
		}
		// Does not fit the caller's buffer: count it and skip it, the same
		// treatment drainBlock gives the same condition. Delivering a clamped
		// length instead would make a 64 KB super-frame look like one
		// buffer-sized packet to a traffic sink -- wrong packet count, wrong
		// byte count, and nothing saying so.
		if plen+tagLen > len(dst) {
			h.RxOversize++
			h.advanceFrame(next)
			continue
		}
		w := plen + tagLen
		if tagLen != 0 {
			copy(dst[0:12], h.rxRing[d:d+12])
			dst[12], dst[13] = byte(tpid>>8), byte(tpid)
			dst[14], dst[15] = byte(tci>>8), byte(tci)
			copy(dst[16:], h.rxRing[d+12:d+uint32(plen)])
		} else {
			copy(dst, h.rxRing[d:d+uint32(plen)])
		}
		// Offload passthrough is on by default, so a frame here may carry only
		// the pseudo-header partial in its L4 checksum field. Finish it, or
		// everything downstream of this path sees a corrupt packet. csum_start
		// is frame-relative, so it moves with the reinserted tag.
		if h.vnetHdr {
			vh := h.rxRing[d-VirtioHdrLen : d]
			// Only a frame that is NOT segmented. A super-frame's partial is
			// what the segmenter works from, so finishing it here writes a sum
			// over the whole coalesced frame into the field the kernel needs
			// the pseudo-header partial in, and every segment then leaves with
			// a wrong checksum -- silently, since nothing downstream can tell.
			// rxGSO gets this right by construction (it completes only in its
			// gsoType == 0 branch); this path has to say it.
			if vh[0]&VirtioNeedsCsum != 0 && vh[1]&^0x80 == 0 {
				csumStart := int(vh[6]) | int(vh[7])<<8
				csumOff := int(vh[8]) | int(vh[9])<<8
				completeL4(dst[:w], csumStart+tagLen, csumOff)
			}
		}
		lens[out] = w
		if ts != nil {
			ts[out] = int64(tph.tpSec)*1e9 + int64(tph.tpNsec)
		}
		out++
		h.advanceFrame(next)
	}
	if h.rxNumPkts == 0 {
		atomic.StoreUint32(&bd.blockStatus, tpStatusKernel)
		h.rxBlock = (h.rxBlock + 1) % h.rxBlockNr
	} else {
		h.rxPending = true
	}
	h.RxPackets += uint64(out)
	return out
}

// rxGSO builds a buffer chain from a super-frame or checksum-partial frame and
// enqueues it with its virtio GSO descriptor, exactly as the vhost-user ingress
// does. vh is the 10-byte virtio_net_hdr; the frame data is plen bytes at
// dataOff in the ring. Returns (packets produced, ok); ok=false only on pool
// pressure (caller drops and resumes).
// tpid/tci carry an 802.1Q tag the kernel stripped (tpid 0 = untagged): it is
// reinserted here too, and the descriptor offsets shift by the 4 bytes, so a
// subinterface sees its own offloaded traffic.
func (h *Handle) rxGSO(dp *dataplane.Dataplane, f *dataplane.Frame, vh []byte, dataOff uint32, plen int, tpid, tci uint16) (int, bool) {
	pool := dp.Pool
	le := func(b []byte) int { return int(b[0]) | int(b[1])<<8 }
	// virtio_net_hdr: [0]flags [1]gso_type [2:4]hdr_len [4:6]gso_size
	// [6:8]csum_start [8:10]csum_offset.
	gsoType := vh[1] &^ 0x80
	// tag is the 802.1Q tag to reinsert, empty when the frame arrived untagged.
	// One value drives both the size checks and the copies below.
	var tagBuf [4]byte
	var tag []byte
	if tpid != 0 {
		tagBuf[0], tagBuf[1] = byte(tpid>>8), byte(tpid)
		tagBuf[2], tagBuf[3] = byte(tci>>8), byte(tci)
		tag = tagBuf[:]
	}

	if gsoType == 0 {
		// Checksum-offloaded but NOT segmented: a single frame (a TCP
		// handshake packet, a small write) whose L4 checksum the sender left
		// partial for hardware to finish. There is no hardware on a veth, so
		// finish it in software and forward as an ordinary complete frame --
		// no TX descriptor needed, no ambiguity with GSOType==0 plain frames.
		id, ok := pool.Alloc()
		if !ok {
			return 0, false
		}
		buf := pool.Data(id)
		tagLen := len(tag)
		if plen+tagLen > len(buf)-dataplane.Headroom {
			pool.Free(id)
			h.RxOversize++
			return 0, true // counted; treat as consumed
		}
		off := dataplane.Headroom
		src := h.rxRing[dataOff : dataOff+uint32(plen)]
		csumStart := le(vh[6:8])
		if tagLen != 0 {
			copy(buf[off:], src[:12])
			copy(buf[off+12:], tag)
			copy(buf[off+12+tagLen:], src[12:])
			csumStart += tagLen
			plen += tagLen
		} else {
			copy(buf[off:], src)
		}
		completeL4(buf[off:off+plen], csumStart, le(vh[8:10]))
		pool.Meta(id).Reset(uint16(off), uint16(plen), h.Port)
		f.Buffers[f.N] = id
		f.N++
		return 1, true
	}

	// A real TSO super-frame: carry it whole as a chain with its GSO
	// descriptor and let the TX side hand it back to the kernel to segment.
	// Bound the frame we are about to BUILD (payload plus any tag we reinsert),
	// not just what arrived: the tag is what the chain has to carry.
	if plen+len(tag) > maxSuperFrame {
		// Larger than any legal IP datagram: the chain would need more iovecs
		// than TX has, and nothing downstream can size it. Drop, don't
		// truncate.
		h.RxOversize++
		return 0, true
	}
	src := h.rxRing[dataOff : dataOff+uint32(plen)]
	// GRO does not reliably fill hdr_len/csum_start in the RX virtio header, so
	// compute them from the packet. The kernel needs hdr_len (bytes to
	// replicate per segment) and csum_start (the L4 offset) to segment and
	// checksum correctly; a wrong value corrupts every segment.
	hdrLen, csumStart, csumOff, ok2 := l4HeaderBounds(src)
	if !ok2 {
		// Cannot parse: fall back to the header the kernel gave us, except for
		// hdr_len, which on receive is not the header length (l4HeaderEnd).
		hdrLen, csumStart, csumOff = le(vh[2:4]), le(vh[6:8]), le(vh[8:10])
		tcp := gsoType == dataplane.GSOTypeTCPv4 || gsoType == dataplane.GSOTypeTCPv6
		if vh[0]&VirtioNeedsCsum != 0 && (tcp || gsoType == dataplane.GSOTypeUDPL4) {
			if n, ok := l4HeaderEnd(src, csumStart, !tcp); ok {
				hdrLen = n
			}
		}
	}
	var head dataplane.BufferID
	var allocOK bool
	if len(tag) != 0 { // reinsert the stripped tag between the MACs and the payload
		head, allocOK = pool.AllocChainFromSegs([][]byte{src[:12], tag, src[12:]}, 0, plen+len(tag))
		hdrLen += len(tag)
		csumStart += len(tag)
	} else {
		head, allocOK = pool.AllocChainFrom(src)
	}
	if !allocOK {
		return 0, false
	}
	pool.SetGSO(head, VirtioNeedsCsum, le(vh[4:6]), hdrLen, csumStart, csumOff)
	m := pool.Meta(head)
	m.InputIf = h.Port
	m.GSOType = gsoType
	f.Buffers[f.N] = head
	f.N++
	return 1, true
}

// l4HeaderBounds parses eth/IP/L4 to return the total header length (L2+L3+L4,
// the bytes the kernel replicates per GSO segment), csumStart (the L4 offset)
// and csumOff (the checksum field within L4). Handles TCP (TSO/GRO) and UDP
// (UDP_SEGMENT) over IPv4 or IPv6 without extension headers, behind up to two
// VLAN tags.
//
// The tags are not a corner case. A NIC strips the tag and the receive path
// puts it back before the frame is parsed, so every super-frame that arrives
// for a VLAN subinterface on a hardware NIC is a tagged one here. A parser that
// gives up on the tag leaves the caller with the kernel's hdr_len, which is how
// much of the packet the driver kept in one piece and not the header length:
// 1518 on an X550 for a frame whose headers are 70 bytes.
func l4HeaderBounds(frame []byte) (hdrLen, csumStart, csumOff int, ok bool) {
	if len(frame) < 34 {
		return 0, 0, 0, false
	}
	l2 := 14
	et := uint16(frame[12])<<8 | uint16(frame[13])
	for tags := 0; et == 0x8100 || et == 0x88a8; tags++ {
		if tags == 2 || len(frame) < l2+4+20 {
			return 0, 0, 0, false
		}
		et = uint16(frame[l2+2])<<8 | uint16(frame[l2+3])
		l2 += 4
	}
	var l3End int
	var proto byte
	switch et {
	case 0x0800: // IPv4
		ihl := int(frame[l2] & 0x0f)
		if ihl < 5 { // shorter than a header: not IPv4, whatever the EtherType says
			return 0, 0, 0, false
		}
		l3End = l2 + ihl*4
		proto = frame[l2+9]
	case 0x86dd: // IPv6 (no extension headers)
		l3End = l2 + 40
		proto = frame[l2+6]
	default:
		return 0, 0, 0, false
	}
	switch proto {
	case 6: // TCP: header length from the data-offset field, csum at +16
		if l3End+20 > len(frame) {
			return 0, 0, 0, false
		}
		tcpHdr := int(frame[l3End+12]>>4) * 4
		if tcpHdr < 20 || l3End+tcpHdr > len(frame) {
			return 0, 0, 0, false
		}
		return l3End + tcpHdr, l3End, 16, true
	case 17: // UDP: fixed 8-byte header, csum at +6
		if l3End+8 > len(frame) {
			return 0, 0, 0, false
		}
		return l3End + 8, l3End, 6, true
	}
	return 0, 0, 0, false
}

// l4HeaderEnd is the fallback for a super-frame l4HeaderBounds cannot parse
// (IPv6 extension headers, say): given the kernel's csum_start, which is the
// L4 offset and is right when the kernel set it, it returns where the L4
// header ends. The kernel's own hdr_len cannot stand in for this. On receive
// it is skb_headlen, a hint about how much of the packet is linear, and a
// driver that builds its packets around the receive page reports the whole
// first segment there.
func l4HeaderEnd(frame []byte, csumStart int, udp bool) (hdrLen int, ok bool) {
	if csumStart < 34 {
		return 0, false
	}
	if udp {
		if csumStart+8 > len(frame) {
			return 0, false
		}
		return csumStart + 8, true
	}
	if csumStart+20 > len(frame) {
		return 0, false
	}
	tcpHdr := int(frame[csumStart+12]>>4) * 4
	if tcpHdr < 20 || csumStart+tcpHdr > len(frame) {
		return 0, false
	}
	return csumStart + tcpHdr, true
}

// writeIDsGSO is the TX path when the socket carries a virtio header
// (PACKET_VNET_HDR). Every message is a small iovec vector: [0] the 10-byte
// virtio_net_hdr (zero for an ordinary frame, the GSO descriptor for a
// super-frame so the kernel segments it on egress), then one iovec per pool
// buffer. Ordinary frames therefore stay zero-copy like the plain path, and a
// chain is gathered by the kernel instead of being linearized here.
func (h *Handle) writeIDsGSO(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	pool := dp.Pool
	bytes := uint64(0)
	// nmsg indexes the messages actually built: an unsendable buffer (a chain
	// deeper than the iovec budget) is skipped entirely rather than turned into
	// a degenerate zero-length message, which the kernel would reject and which
	// would take the rest of the batch down with it.
	nmsg := 0
	for _, id := range ids {
		m := pool.Meta(id)
		iov := h.txIovG[nmsg*gsoMaxIov : (nmsg+1)*gsoMaxIov]
		hdr := h.txHdrs[nmsg][:]
		var vh VirtioHdr
		if m.GSOType != 0 {
			flags, gsoSize, hdrLen, csumStart, csumOff := pool.GSO(id)
			vh = VirtioHdr{
				Flags: flags, GSOType: m.GSOType,
				HdrLen: uint16(hdrLen), GSOSize: uint16(gsoSize),
				CsumStart: uint16(csumStart), CsumOffset: uint16(csumOff),
			}
		}
		vh.marshal(hdr)
		iov[0].Base = &hdr[0]
		iov[0].SetLen(VirtioHdrLen)
		niov, n := 1, 0
		for cur, ok := id, true; ok; cur, ok = pool.NextInChain(cur) {
			b := pool.Bytes(cur, pool.Meta(cur))
			if len(b) == 0 {
				continue // never hand the kernel a &b[0] of an empty buffer
			}
			if niov == gsoMaxIov { // deeper than any legal frame: drop, don't truncate
				niov, n = 0, 0
				break
			}
			iov[niov].Base = &b[0]
			iov[niov].SetLen(len(b))
			niov++
			n += len(b)
		}
		// niov == 0: chain deeper than the iovec budget (reset above).
		// niov == 1: header only, every buffer was empty. Neither is sendable.
		if niov <= 1 {
			h.TxDrops++
			continue
		}
		h.txMsgs[nmsg].hdr.Iov = &iov[0]
		h.txMsgs[nmsg].hdr.Iovlen = uint64(niov)
		bytes += uint64(n)
		nmsg++
	}
	sent := h.sendAll(nmsg)
	h.TxPackets += uint64(sent)
	h.TxBytes += bytes
	pool.FreeChainN(ids) // chains: free the tails too
}

// completeL4 finishes a partial (offload-style) L4 checksum in place: the
// checksum field holds the pseudo-header sum, so summing the whole L4 range
// (field included) and folding yields the final value -- what a NIC asked for
// CHECKSUM_PARTIAL would compute. csumStart is the L4 offset within the frame,
// csumOff the checksum field within L4.
func completeL4(frame []byte, csumStart, csumOff int) {
	at := csumStart + csumOff
	if csumStart < 14 || at+2 > len(frame) {
		return
	}
	// End the L4 range at the IP payload's real end, not the frame's: a small
	// frame is padded to the 60-byte Ethernet minimum, and summing the padding
	// corrupts the checksum. Derive the end from the L3 header.
	end := len(frame)
	switch uint16(frame[12])<<8 | uint16(frame[13]) {
	case 0x0800: // IPv4: eth(14) + total_length
		end = 14 + int(uint16(frame[16])<<8|uint16(frame[17]))
	case 0x86dd: // IPv6: eth(14) + fixed 40 + payload_length
		end = 14 + 40 + int(uint16(frame[18])<<8|uint16(frame[19]))
	}
	// A length field that cannot describe its own frame is not a bound. Above
	// 65535 the IPv4 total_length wraps, and a wrapped value names a SHORT
	// range that passes every check here -- summing a few dozen bytes of a
	// 64 KiB frame and writing a confident wrong checksum. Distrust it and use
	// the frame, which is only ever too long (padding), never too short.
	if end > len(frame) || end <= csumStart || len(frame) > 14+0xffff {
		end = len(frame)
	}
	var sum uint32
	l4 := frame[csumStart:end]
	for i := 0; i+1 < len(l4); i += 2 {
		sum += uint32(l4[i])<<8 | uint32(l4[i+1])
	}
	if len(l4)%2 == 1 {
		sum += uint32(l4[len(l4)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	c := ^uint16(sum)
	frame[at], frame[at+1] = byte(c>>8), byte(c)
}

// advanceFrame steps the cursor to the next frame in the block. num_pkts is the
// loop bound; tp_next_offset is 0 on the last frame, and adding 0 is
// harmless because the count reaches 0 and the walk ends.
func (h *Handle) advanceFrame(next uint32) {
	h.rxNumPkts--
	h.rxFrameOff += next
}
