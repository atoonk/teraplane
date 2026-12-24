//go:build linux

package afpacket

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/atoonk/teraplane/internal/dataplane"
)

// A synthetic TPACKET_V3 ring: the reader only ever reads h.rxRing, which is an
// ordinary byte slice (Mmap returns one), so a test can lay out block
// descriptors and frame headers by hand and drive the real drainBlock/rxGSO
// with no socket, no NIC and no root. That is the point — the offload receive
// path is otherwise reachable only from root-gated tests, every one of which
// turns offloads off, so none of it runs in CI.

// testMacOff is the frame-relative offset of the packet bytes. Past the 48-byte
// tpacket3_hdr, 8-aligned, and comfortably past VirtioHdrLen so the virtio header
// the kernel writes just before the data has room.
const testMacOff = 64

// ringFrame describes one frame to lay into a block. The zero value of each
// override means "compute the correct value"; setting one is how a test forges
// the kernel-written cursor fields that drainBlock is supposed to distrust.
type ringFrame struct {
	data []byte // packet bytes as the kernel stored them (VLAN tag stripped)
	vnet []byte // 10-byte virtio_net_hdr; nil for a plain ring
	tpid uint16 // stripped 802.1Q tag (0 = the frame arrived untagged)
	tci  uint16

	sec  uint32 // kernel arrival timestamp (tp_sec / tp_nsec)
	nsec uint32

	macOff  uint16 // override tp_mac
	snaplen uint32 // override tp_snaplen
	tpLen   uint32 // override tp_len (differs from snaplen => kernel truncated it)
	next    uint32 // override tp_next_offset
}

// newRingHandle returns a Handle backed by a synthetic ring of the geometry the
// real setupRxRing would have chosen for this mode.
func newRingHandle(vnetHdr bool) *Handle {
	h := &Handle{vnetHdr: vnetHdr, Port: 3}
	h.rxBlockSize, h.rxBlockNr = rxBlockSize, 4
	if vnetHdr {
		h.rxBlockSize = gsoBlockSize
	}
	h.rxRing = make([]byte, int(h.rxBlockSize)*int(h.rxBlockNr))
	return h
}

// armBlock lays frames into block blk and marks it ready for userspace, exactly
// as the kernel would. firstOff is where the first frame header goes.
func armBlock(t *testing.T, h *Handle, blk uint32, firstOff uint32, frames ...ringFrame) {
	t.Helper()
	blockOff := blk * h.rxBlockSize
	bd := h.blockDesc(blk)
	*bd = tpacketBlockDesc{version: 1, numPkts: uint32(len(frames)), offsetToFirst: firstOff}

	off := firstOff
	for i, fr := range frames {
		mac := fr.macOff
		if mac == 0 {
			mac = testMacOff
		}
		snap := fr.snaplen
		if snap == 0 {
			snap = uint32(len(fr.data))
		}
		tpLen := fr.tpLen
		if tpLen == 0 {
			tpLen = snap
		}
		// stride to the next frame, 8-aligned so every header stays aligned
		stride := (uint32(mac) + uint32(len(fr.data)) + 7) &^ 7
		next := fr.next
		if next == 0 && i < len(frames)-1 {
			next = stride
		}
		tph := h.frameHdr(blockOff + off)
		*tph = tpacket3Hdr{
			tpNextOffset: next,
			tpSec:        fr.sec,
			tpNsec:       fr.nsec,
			tpSnaplen:    snap,
			tpLen:        tpLen,
			tpMac:        mac,
		}
		if fr.tpid != 0 {
			tph.tpStatus |= tpStatusVlanValid
			tph.tpVlanTpid = fr.tpid
			tph.tpVlanTci = uint32(fr.tci)
		}
		dataOff := blockOff + off + uint32(mac)
		if fr.vnet != nil {
			copy(h.rxRing[dataOff-VirtioHdrLen:dataOff], fr.vnet)
		}
		copy(h.rxRing[dataOff:], fr.data)
		off += stride
	}
	bd.blockStatus = tpStatusUser
}

// virtioHdr builds the 10-byte RX virtio_net_hdr the kernel prefixes in
// PACKET_VNET_HDR mode: flags, gso_type, hdr_len, gso_size, csum_start,
// csum_offset (all little-endian).
func virtioHdr(flags, gsoType byte, hdrLen, gsoSize, csumStart, csumOff uint16) []byte {
	b := make([]byte, VirtioHdrLen)
	b[0], b[1] = flags, gsoType
	binary.LittleEndian.PutUint16(b[2:4], hdrLen)
	binary.LittleEndian.PutUint16(b[4:6], gsoSize)
	binary.LittleEndian.PutUint16(b[6:8], csumStart)
	binary.LittleEndian.PutUint16(b[8:10], csumOff)
	return b
}

// tsoFrame builds an Ethernet/IPv4/TCP super-frame with the given payload size.
func tsoFrame(payload int) []byte {
	f := testV4(5, 6, testTCPHdr(5))
	return append(f, bytes.Repeat([]byte{0xab}, payload)...)
}

func readOnce(t *testing.T, h *Handle, dp *dataplane.Dataplane) *dataplane.Frame {
	t.Helper()
	f := dp.GetFrame()
	h.readRing(dp, f, dataplane.MaxFrame)
	return f
}

// TestRingGSOChainReinsertsVlan is the regression test for the arc's biggest
// correctness fix: the kernel strips the 802.1Q tag into the frame header, and
// the offloaded branch used to skip reinserting it, so a subinterface's ACLs,
// NAT and routing never saw their own offloaded traffic. The GSO descriptor
// offsets must shift by the 4 tag bytes too, or the kernel segments the frame
// against the wrong header geometry on the way out.
func TestRingGSOChainReinsertsVlan(t *testing.T) {
	h := newRingHandle(true)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool

	frame := tsoFrame(4000) // > one buffer: this must land as a chain
	armBlock(t, h, 0, 64, ringFrame{
		data: frame,
		vnet: virtioHdr(VirtioNeedsCsum, 1 /* TCPV4 */, 54, 1400, 34, 16),
		tpid: 0x8100, tci: 100,
	})

	f := readOnce(t, h, dp)
	if f.N != 1 {
		t.Fatalf("got %d buffers, want 1 super-frame", f.N)
	}
	head := f.Buffers[0]
	m := pool.Meta(head)
	if m.GSOType != 1 {
		t.Errorf("GSOType = %d, want 1", m.GSOType)
	}
	if got, want := pool.Total(head), len(frame)+4; got != want {
		t.Errorf("chain total = %d, want %d (frame + reinserted tag)", got, want)
	}

	// The tag must be back between the MACs and the EtherType.
	got := make([]byte, pool.Total(head))
	pool.ChainInto(head, got)
	if !bytes.Equal(got[0:12], frame[0:12]) {
		t.Errorf("MACs corrupted: %x", got[0:12])
	}
	if tpid := binary.BigEndian.Uint16(got[12:14]); tpid != 0x8100 {
		t.Errorf("TPID = %#04x, want 0x8100 (tag not reinserted)", tpid)
	}
	if tci := binary.BigEndian.Uint16(got[14:16]); tci != 100 {
		t.Errorf("TCI = %d, want 100", tci)
	}
	if !bytes.Equal(got[16:], frame[12:]) {
		t.Error("payload shifted incorrectly under the reinserted tag")
	}

	// hdr_len and csum_start are frame-relative, so both move by the tag.
	_, gsoSize, hdrLen, csumStart, csumOff := pool.GSO(head)
	if hdrLen != 54+4 {
		t.Errorf("hdrLen = %d, want 58 (54 + tag)", hdrLen)
	}
	if csumStart != 34+4 {
		t.Errorf("csumStart = %d, want 38 (34 + tag)", csumStart)
	}
	if gsoSize != 1400 || csumOff != 16 {
		t.Errorf("gsoSize/csumOff = %d/%d, want 1400/16", gsoSize, csumOff)
	}
}

// TestRingGSOChecksumOnlyReinsertsVlan: the same tag reinsertion on the other
// branch of rxGSO — a checksum-offloaded frame that was never segmented is
// completed in software and forwarded as one ordinary buffer.
func TestRingGSOChecksumOnlyReinsertsVlan(t *testing.T) {
	h := newRingHandle(true)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	pool := dp.Pool

	frame := tsoFrame(100)
	armBlock(t, h, 0, 64, ringFrame{
		data: frame,
		vnet: virtioHdr(VirtioNeedsCsum, 0 /* not segmented */, 54, 0, 34, 16),
		tpid: 0x8100, tci: 7,
	})

	f := readOnce(t, h, dp)
	if f.N != 1 {
		t.Fatalf("got %d buffers, want 1", f.N)
	}
	id := f.Buffers[0]
	m := pool.Meta(id)
	if m.GSOType != 0 {
		t.Errorf("GSOType = %d, want 0 (completed, not carried as a chain)", m.GSOType)
	}
	if got, want := int(m.Length), len(frame)+4; got != want {
		t.Errorf("length = %d, want %d (frame + tag)", got, want)
	}
	b := pool.Bytes(id, m)
	if tpid := binary.BigEndian.Uint16(b[12:14]); tpid != 0x8100 {
		t.Errorf("TPID = %#04x, want 0x8100 (tag not reinserted)", tpid)
	}
	if tci := binary.BigEndian.Uint16(b[14:16]); tci != 7 {
		t.Errorf("TCI = %d, want 7", tci)
	}
	// csum_start shifted by the tag, so the checksum landed in the TCP header
	// (offset 38+16) and not 4 bytes short of it.
	if binary.BigEndian.Uint16(b[38+16:38+18]) == 0 {
		t.Error("L4 checksum not completed at the shifted csum_start")
	}
}

// TestRingGSOMaxSuperFrameCountsTheTag: maxSuperFrame must be checked against
// the frame we are about to BUILD, not the one that arrived. A frame 4 bytes
// under the limit that carries a stripped tag would otherwise build a chain 4
// bytes over it — round 2's correction.
func TestRingGSOMaxSuperFrameCountsTheTag(t *testing.T) {
	h := newRingHandle(true)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})

	frame := make([]byte, maxSuperFrame-2) // legal alone, 2 bytes over with a tag
	copy(frame, tsoFrame(0))
	armBlock(t, h, 0, 64, ringFrame{
		data: frame,
		vnet: virtioHdr(VirtioNeedsCsum, 1, 54, 1400, 34, 16),
		tpid: 0x8100, tci: 5,
	})

	before := dp.Pool.NumFree()
	f := readOnce(t, h, dp)
	if f.N != 0 {
		t.Errorf("got %d buffers, want 0 (over maxSuperFrame once tagged)", f.N)
	}
	if h.RxOversize != 1 {
		t.Errorf("RxOversize = %d, want 1", h.RxOversize)
	}
	if got := dp.Pool.NumFree(); got != before {
		t.Errorf("pool leaked: %d free, want %d", got, before)
	}
}

// TestRingBadCursorDoesNotWedgeReader: the block's cursor chain is
// kernel-written, so a bad value must cost that block and nothing more. The
// failure this pins is a reader that abandons the block WITHOUT clearing
// rxNumPkts: the tail then marks the block pending instead of handing it back,
// and every later call re-breaks at the same bad offset — the ring stalls
// forever on one bad frame.
func TestRingBadCursorDoesNotWedgeReader(t *testing.T) {
	// Each case is a block of two frames: a good one the reader must consume,
	// then a frame the reader must refuse. The first case forges the LINK
	// (tp_next_offset on the good frame) rather than the frame it points at,
	// because that is the field that sends the cursor out of the block.
	for _, tc := range []struct {
		name   string
		frames []ringFrame
	}{
		{"header outside block", []ringFrame{
			{data: tsoFrame(64), next: rxBlockSize - 8}, // link past the block end
			{data: tsoFrame(64)},
		}},
		{"payload outside block", []ringFrame{
			{data: tsoFrame(64)},
			{data: tsoFrame(64), snaplen: rxBlockSize}, // tp_mac+tp_snaplen overruns
		}},
		{"tp_mac under VirtioHdrLen", []ringFrame{
			{data: tsoFrame(64)},
			{data: tsoFrame(64), macOff: 4}, // no room for the virtio header
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRingHandle(false)
			dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})

			armBlock(t, h, 0, 64, tc.frames...)
			// A second, wholly valid block: the reader must reach it.
			armBlock(t, h, 1, 64, ringFrame{data: tsoFrame(32)})

			f := readOnce(t, h, dp)
			if h.RxOversize == 0 {
				t.Fatal("bad cursor not counted; the forged frame was accepted")
			}
			if bd := h.blockDesc(0); bd.blockStatus&tpStatusUser != 0 {
				t.Error("block 0 never handed back to the kernel: the ring is wedged")
			}
			if h.rxBlock == 0 {
				t.Error("reader still parked on block 0")
			}
			// The good frame from block 0 and the one from block 1 both arrive.
			if f.N != 2 {
				t.Errorf("got %d buffers, want 2 (one per block)", f.N)
			}
		})
	}
}

// TestRingTruncatedFrameSkipped: tp_len != tp_snaplen means a receive-side
// offload coalesced segments into something bigger than the ring frame. Count
// and skip it — never forward a half packet — and keep draining the block.
func TestRingTruncatedFrameSkipped(t *testing.T) {
	h := newRingHandle(false)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})

	armBlock(t, h, 0, 64,
		ringFrame{data: tsoFrame(64), tpLen: 9000}, // truncated
		ringFrame{data: tsoFrame(32)},              // good, must still arrive
	)

	f := readOnce(t, h, dp)
	if h.RxOversize != 1 {
		t.Errorf("RxOversize = %d, want 1", h.RxOversize)
	}
	if f.N != 1 {
		t.Errorf("got %d buffers, want 1 (truncated one skipped, good one kept)", f.N)
	}
}

// TestRingGSOMaxSuperFrameBehindAPair: a 65535-byte datagram behind two tags
// is 14 + 4 (the inner tag, still in the frame) + 65535 on arrival and 4 more
// once the stripped outer tag is put back. That is legal and must be carried.
func TestRingGSOMaxSuperFrameBehindAPair(t *testing.T) {
	h := newRingHandle(true)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})

	frame := make([]byte, 14+4+65535)
	copy(frame, tsoFrame(0))
	armBlock(t, h, 0, 64, ringFrame{
		data: frame,
		vnet: virtioHdr(VirtioNeedsCsum, 1, 54, 1400, 34, 16),
		tpid: 0x88a8, tci: 5,
	})

	f := readOnce(t, h, dp)
	if f.N == 0 || h.RxOversize != 0 {
		t.Errorf("got %d buffers, RxOversize %d: a legal frame behind two tags was dropped", f.N, h.RxOversize)
	}
}
