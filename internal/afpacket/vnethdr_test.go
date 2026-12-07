//go:build linux

package afpacket

import (
	"encoding/binary"
	"testing"
)

// Unit tests for the two pure functions the VNET_HDR receive path depends on.
// Both parse bytes the kernel hands us (unreliable after GRO), so they are the
// right place to be paranoid, and they need no socket, no root, and no veth.

// eth builds an Ethernet header with the given EtherType.
func testEthHdr(et uint16) []byte {
	b := make([]byte, 14)
	copy(b[0:6], []byte{2, 0, 0, 0, 0, 1})
	copy(b[6:12], []byte{2, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(b[12:14], et)
	return b
}

// v4 builds Ethernet+IPv4 with the given IHL (in words), protocol and payload.
func testV4(ihl int, proto byte, payload []byte) []byte {
	f := append(testEthHdr(0x0800), make([]byte, ihl*4)...)
	f[14] = 0x40 | byte(ihl)
	f[23] = proto
	binary.BigEndian.PutUint16(f[16:18], uint16(ihl*4+len(payload)))
	return append(f, payload...)
}

// v6 builds Ethernet+IPv6 with the given next header and payload.
func testV6(next byte, payload []byte) []byte {
	f := append(testEthHdr(0x86dd), make([]byte, 40)...)
	f[14] = 0x60
	f[20] = next
	binary.BigEndian.PutUint16(f[18:20], uint16(len(payload)))
	return append(f, payload...)
}

func testTCPHdr(dataOffWords int) []byte {
	b := make([]byte, dataOffWords*4)
	b[12] = byte(dataOffWords) << 4
	return b
}

func TestL4HeaderBounds(t *testing.T) {
	tests := []struct {
		name                       string
		frame                      []byte
		wantOK                     bool
		hdrLen, csumStart, csumOff int
	}{
		{"tcp4", testV4(5, 6, testTCPHdr(5)), true, 54, 34, 16},
		{"tcp4 with options", testV4(5, 6, testTCPHdr(8)), true, 66, 34, 16},
		{"tcp4 ip options", testV4(6, 6, testTCPHdr(5)), true, 58, 38, 16},
		{"udp4", testV4(5, 17, make([]byte, 8)), true, 42, 34, 6},
		{"tcp6", testV6(6, testTCPHdr(5)), true, 74, 54, 16},
		{"udp6", testV6(17, make([]byte, 8)), true, 62, 54, 6},
		// What a hardware NIC's VLAN subinterface delivers: the tag is back in
		// the frame before it is parsed.
		{"tcp4 tagged", testTagged(testV4(5, 6, testTCPHdr(8)), 0x8100), true, 70, 38, 16},
		{"udp4 tagged", testTagged(testV4(5, 17, make([]byte, 8)), 0x8100), true, 46, 38, 6},
		{"tcp6 tagged", testTagged(testV6(6, testTCPHdr(5)), 0x8100), true, 78, 58, 16},
		{"tcp4 double tagged", testTagged(testTagged(testV4(5, 6, testTCPHdr(5)), 0x8100), 0x88a8), true, 62, 42, 16},
		{"three tags", testTagged(testTagged(testTagged(testV4(5, 6, testTCPHdr(5)), 0x8100), 0x8100), 0x88a8), false, 0, 0, 0},
		{"tag then nothing", testTagged(testV4(5, 6, testTCPHdr(5)), 0x8100)[:36], false, 0, 0, 0},

		{"too short", make([]byte, 20), false, 0, 0, 0},
		{"unknown ethertype", append(testEthHdr(0x0806), make([]byte, 40)...), false, 0, 0, 0},
		{"ihl below minimum", testV4(4, 6, testTCPHdr(5)), false, 0, 0, 0},
		{"unsupported proto", testV4(5, 47, make([]byte, 20)), false, 0, 0, 0},
		{"tcp4 truncated before l4", testV4(5, 6, make([]byte, 4)), false, 0, 0, 0},
		{"tcp4 data offset below minimum", testV4(5, 6, testTCPHdr(4)), false, 0, 0, 0},
		{"tcp4 data offset past frame", testV4(5, 6, testTCPHdr(5))[:54-8], false, 0, 0, 0},
		{"udp4 truncated", testV4(5, 17, make([]byte, 4)), false, 0, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hdrLen, csumStart, csumOff, ok := l4HeaderBounds(tt.frame)
			if ok != tt.wantOK {
				t.Fatalf("ok=%v, want %v (hdrLen=%d csumStart=%d)", ok, tt.wantOK, hdrLen, csumStart)
			}
			if !ok {
				return
			}
			if hdrLen != tt.hdrLen || csumStart != tt.csumStart || csumOff != tt.csumOff {
				t.Fatalf("got hdrLen=%d csumStart=%d csumOff=%d, want %d/%d/%d",
					hdrLen, csumStart, csumOff, tt.hdrLen, tt.csumStart, tt.csumOff)
			}
			// whatever it returns must be inside the frame
			if csumStart+csumOff+2 > len(tt.frame) || hdrLen > len(tt.frame) {
				t.Fatalf("returned offsets outside the frame (len %d)", len(tt.frame))
			}
		})
	}
}

// testTagged puts one tag of the given TPID in front of frame's EtherType.
func testTagged(frame []byte, tpid uint16) []byte {
	out := make([]byte, 0, len(frame)+4)
	out = append(out, frame[:12]...)
	out = append(out, byte(tpid>>8), byte(tpid), 0x08, 0x53) // VLAN 2131
	return append(out, frame[12:]...)
}

// The kernel's hdr_len is not the header length on receive, so a frame the
// parser cannot read gets its header length from csum_start instead.
func TestL4HeaderEnd(t *testing.T) {
	// IPv6 with an 8-byte extension header in front of TCP: l4HeaderBounds
	// refuses it, and the kernel reports csum_start 62.
	ext := append(make([]byte, 8), testTCPHdr(8)...)
	frame := testV6(60, ext)
	if _, _, _, ok := l4HeaderBounds(frame); ok {
		t.Fatal("the parser read an extension header as L4; the fallback is untested")
	}
	if n, ok := l4HeaderEnd(frame, 62, false); !ok || n != 62+32 {
		t.Fatalf("tcp: got %d, %v; want 94, true", n, ok)
	}
	if n, ok := l4HeaderEnd(frame, 62, true); !ok || n != 70 {
		t.Fatalf("udp: got %d, %v; want 70, true", n, ok)
	}
	for _, bad := range []int{0, 33, len(frame) - 19, len(frame), 1 << 16} {
		if n, ok := l4HeaderEnd(frame, bad, false); ok {
			t.Fatalf("csum_start %d in a %d-byte frame gave %d", bad, len(frame), n)
		}
	}
	short := testV4(5, 6, testTCPHdr(4)) // data offset below a TCP header
	if n, ok := l4HeaderEnd(short, 34, false); ok {
		t.Fatalf("a 16-byte TCP header gave %d", n)
	}
}

// FuzzL4HeaderBounds: whatever the kernel hands us, the parser must not panic,
// and any offsets it blesses must lie inside the frame.
func FuzzL4HeaderBounds(f *testing.F) {
	f.Add(testV4(5, 6, testTCPHdr(5)))
	f.Add(testV6(17, make([]byte, 8)))
	f.Add(make([]byte, 14))
	f.Fuzz(func(t *testing.T, frame []byte) {
		hdrLen, csumStart, csumOff, ok := l4HeaderBounds(frame)
		if !ok {
			return
		}
		if hdrLen < 0 || csumStart < 0 || csumOff < 0 {
			t.Fatalf("negative offsets: %d/%d/%d", hdrLen, csumStart, csumOff)
		}
		if hdrLen > len(frame) || csumStart+csumOff+2 > len(frame) {
			t.Fatalf("offsets outside a %d-byte frame: hdrLen=%d csumStart=%d csumOff=%d",
				len(frame), hdrLen, csumStart, csumOff)
		}
	})
}

// checksum reference: the internet checksum of b, as a receiver computes it.
func testRefChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func TestCompleteL4(t *testing.T) {
	// A UDP4 frame whose checksum field holds the pseudo-header partial sum,
	// exactly as an offloading sender leaves it.
	payload := []byte("hello checksum")
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], 1234)
	binary.BigEndian.PutUint16(udp[2:4], 5678)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	frame := testV4(5, 17, udp)

	completeL4(frame, 34, 6)
	if got := testRefChecksum(frame[34:]); got != 0xffff && got != 0 {
		t.Fatalf("completed checksum does not verify (residual %#x)", got)
	}

	t.Run("ignores ethernet padding", func(t *testing.T) {
		// The same frame padded to the 60-byte Ethernet minimum: the padding
		// must not enter the sum, or every small packet leaves with a wrong
		// checksum. Compare against the unpadded result.
		a := testV4(5, 17, udp)
		completeL4(a, 34, 6)
		want := binary.BigEndian.Uint16(a[40:42])

		b := append(testV4(5, 17, udp), make([]byte, 60-len(a))...)
		completeL4(b, 34, 6)
		if got := binary.BigEndian.Uint16(b[40:42]); got != want {
			t.Fatalf("padding changed the checksum: %#x vs %#x", got, want)
		}
	})

	t.Run("out-of-range offsets write nothing", func(t *testing.T) {
		f := testV4(5, 17, udp)
		before := append([]byte(nil), f...)
		completeL4(f, 34, len(f))  // field past the end
		completeL4(f, -1, 6)       // negative start
		completeL4(f, len(f)-1, 6) // start at the very end
		for i := range f {
			if f[i] != before[i] {
				t.Fatalf("frame modified at byte %d despite bad offsets", i)
			}
		}
	})
}

// TestFrameGuards: the ring cursor comes from the kernel, so a bad value must
// be rejected rather than trusted. These are the two guards that stand between
// a kernel-written offset and an unchecked struct read / slice bound; both
// wedged or crashed the reader before they existed.
func TestFrameGuards(t *testing.T) {
	h := &Handle{rxBlockSize: 4096}

	t.Run("header must fit the block", func(t *testing.T) {
		hdrSize := uint32(48) // sizeof(tpacket3Hdr)
		if !h.frameHdrFits(h.rxBlockSize - hdrSize) {
			t.Fatal("a header ending exactly at the block end must be accepted")
		}
		if h.frameHdrFits(h.rxBlockSize - hdrSize + 1) {
			t.Fatal("a header straddling the block end must be rejected")
		}
		if h.frameHdrFits(h.rxBlockSize) {
			t.Fatal("a header starting at the block end must be rejected")
		}
	})

	t.Run("tp_mac must leave room for the virtio header", func(t *testing.T) {
		// A tp_mac below VirtioHdrLen makes dataOff-VirtioHdrLen underflow.
		if h.frameInBlock(0, &tpacket3Hdr{tpMac: VirtioHdrLen - 1, tpSnaplen: 64}) {
			t.Fatal("tp_mac below the virtio header length must be rejected")
		}
		if !h.frameInBlock(0, &tpacket3Hdr{tpMac: VirtioHdrLen, tpSnaplen: 64}) {
			t.Fatal("tp_mac exactly at the virtio header length must be accepted")
		}
	})

	t.Run("payload must fit the block", func(t *testing.T) {
		if !h.frameInBlock(1024, &tpacket3Hdr{tpMac: 16, tpSnaplen: h.rxBlockSize - 1024 - 16}) {
			t.Fatal("a frame ending exactly at the block end must be accepted")
		}
		if h.frameInBlock(1024, &tpacket3Hdr{tpMac: 16, tpSnaplen: h.rxBlockSize - 1024 - 15}) {
			t.Fatal("a frame running past the block end must be rejected")
		}
		if h.frameInBlock(0, &tpacket3Hdr{tpMac: 16, tpSnaplen: ^uint32(0)}) {
			t.Fatal("a wildly oversized snaplen must be rejected, not overflow")
		}
	})
}

// TestCompleteL4DistrustsAWrappedLength pins the rule that a length field too
// small to describe its own frame is not a bound.
//
// Above 65535 the IPv4 total_length wraps. A wrapped value names a SHORT
// range that passes every bounds check -- it fits the frame and it is past
// csum_start -- so the sum runs over a few dozen bytes of a 64 KiB frame and
// writes a confident wrong answer. Falling back to the frame is only ever too
// long (Ethernet padding), never too short.
func TestCompleteL4DistrustsAWrappedLength(t *testing.T) {
	const plen = 70000 // a coalesced frame; its length cannot fit total_length
	udp := make([]byte, plen-34)
	binary.BigEndian.PutUint16(udp[0:2], 1234)
	binary.BigEndian.PutUint16(udp[2:4], 5678)
	for i := 8; i < len(udp); i++ {
		udp[i] = byte(i)
	}
	frame := testV4(5, 17, udp)
	// total_length as the kernel would leave it on a coalesced frame: the low
	// 16 bits of a number that does not fit.
	binary.BigEndian.PutUint16(frame[16:18], uint16(len(frame)-14))

	completeL4(frame, 34, 6)
	if got := testRefChecksum(frame[34:]); got != 0xffff && got != 0 {
		t.Fatalf("checksum does not verify over the real payload (residual %#x) -- "+
			"the wrapped total_length was trusted as a bound", got)
	}
}

// TestReceiveRingLeavesSuperFramePartialsAlone drives the real receive path
// with a coalesced TCP frame -- partial checksum AND segmented, which is what
// the kernel hands up for GRO'd traffic -- and requires the partial to survive.
//
// The rule rxGSO gets right by construction (it completes only in its
// gsoType == 0 branch), this path has to state. Completing a super-frame's
// partial writes a sum over the whole coalesced frame into the field the
// segmenter needs the pseudo-header partial in, so every segment leaves with a
// wrong checksum -- and nothing downstream can tell, which is what makes it
// worth a test rather than a comment.
func TestReceiveRingLeavesSuperFramePartialsAlone(t *testing.T) {
	h := newRingHandle(true)
	payload := make([]byte, 4000)
	for i := range payload {
		payload[i] = byte(i)
	}
	frame := testV4(5, 6, append(testTCPHdr(5), payload...))
	partial := binary.BigEndian.Uint16(frame[50:52]) // the TCP checksum field

	armBlock(t, h, 0, 64, ringFrame{
		data: frame,
		vnet: virtioHdr(VirtioNeedsCsum, 1 /* TCPv4, i.e. segmented */, 54, 1400, 34, 16),
	})

	bufs := [][]byte{make([]byte, 8192)}
	lens := make([]int, 1)
	if n := h.receiveRing(bufs, lens, nil); n != 1 {
		t.Fatalf("received %d frames, want 1", n)
	}
	if got := binary.BigEndian.Uint16(bufs[0][50:52]); got != partial {
		t.Fatalf("super-frame partial was completed: %#x -> %#x; the segmenter "+
			"works from the partial, so every segment would leave with a wrong sum",
			partial, got)
	}
}
