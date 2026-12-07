//go:build linux

package afpacket

import (
	"encoding/binary"
	"testing"
)

// Handle.Receive is the tooling path: teractl's traffic sink and the traffic
// generator read through it (internal/trafficgen/afpacket.go), and they open a
// PLAIN afpacket.Open, which means offload passthrough is on by default. So the
// frames arriving here are the offloaded ones, and this path has to be as
// honest about them as the forwarding path is.

// TestReceiveRingSkipsOversizeInsteadOfTruncating: a frame that does not fit the
// caller's buffer used to be silently clamped, and the clamped length reported
// as the packet length. For a sink that is the worst kind of wrong: a 64 KB TSO
// super-frame counts as one buffer-sized packet, so both the packet count and
// the byte count are off and nothing says so. Count it and skip it, exactly as
// drainBlock does for the same condition.
func TestReceiveRingSkipsOversizeInsteadOfTruncating(t *testing.T) {
	h := newRingHandle(false)
	big := tsoFrame(3000) // larger than the 2048-byte caller buffer below
	small := tsoFrame(100)
	armBlock(t, h, 0, 64, ringFrame{data: big}, ringFrame{data: small})

	bufs := [][]byte{make([]byte, 2048), make([]byte, 2048)}
	lens := []int{0, 0}
	n := h.receiveRing(bufs, lens, nil)

	if n != 1 {
		t.Fatalf("received %d frames, want 1: the oversize frame must be skipped, "+
			"not delivered truncated", n)
	}
	if lens[0] != len(small) {
		t.Errorf("delivered length %d, want %d (the small frame, not a clamped big one)",
			lens[0], len(small))
	}
	if h.RxOversize != 1 {
		t.Errorf("RxOversize = %d, want 1: the dropped frame must be visible", h.RxOversize)
	}
}

// TestReceiveRingCompletesOffloadedChecksum: with passthrough on, a
// checksum-offloaded frame arrives with only the pseudo-header partial in its
// L4 checksum field. The forwarding path finishes it; this path did not, so
// anything validating checksums saw every offloaded packet as corrupt.
func TestReceiveRingCompletesOffloadedChecksum(t *testing.T) {
	h := newRingHandle(true)

	// A UDP4 frame whose checksum field holds the pseudo-header partial, as an
	// offloading sender leaves it (same construction as TestCompleteL4).
	payload := []byte("hello checksum")
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], 1234)
	binary.BigEndian.PutUint16(udp[2:4], 5678)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	frame := testV4(5, 17, udp)

	armBlock(t, h, 0, 64, ringFrame{
		data: frame,
		vnet: virtioHdr(VirtioNeedsCsum, 0 /* not segmented */, 42, 0, 34, 6),
	})

	bufs := [][]byte{make([]byte, 2048)}
	lens := []int{0}
	if n := h.receiveRing(bufs, lens, nil); n != 1 {
		t.Fatalf("received %d frames, want 1", n)
	}
	got := bufs[0][:lens[0]]
	if residual := testRefChecksum(got[34:]); residual != 0xffff && residual != 0 {
		t.Fatalf("L4 checksum not completed (residual %#x): a sink validating "+
			"checksums would see every offloaded frame as corrupt", residual)
	}
}

// A tagged frame that does not fit once its stripped VLAN tag is reinserted must
// take the same treatment: the old code fell through to the untagged branch,
// which clamped it AND dropped the tag.
func TestReceiveRingOversizeCountsTheTag(t *testing.T) {
	h := newRingHandle(false)
	// Fits on its own, over the limit once the 4 tag bytes go back in.
	frame := tsoFrame(2048 - 14 - 2)
	armBlock(t, h, 0, 64, ringFrame{data: frame, tpid: 0x8100, tci: 100})

	bufs := [][]byte{make([]byte, 2048)}
	lens := []int{0}
	n := h.receiveRing(bufs, lens, nil)

	if n != 0 {
		t.Errorf("received %d frames, want 0 (does not fit once retagged); "+
			"delivered length %d", n, lens[0])
	}
	if h.RxOversize != 1 {
		t.Errorf("RxOversize = %d, want 1", h.RxOversize)
	}
}

// TestReceiveRingReportsKernelArrivalTime: the ring hands a whole block to
// userspace only once it fills or its 1 ms retire timer fires, so the moment
// Receive returns is not when the frame arrived. A sink that reads its own
// clock therefore measures the ring's batching: on a veth at 100 kpps that was
// a p50 of 1.44 ms against a true delay of tens of microseconds. The kernel
// already records the real arrival time per frame, and this is where it comes
// out. It must also follow the frames when some are skipped, or every delay
// after an oversize frame is attributed to the wrong packet.
func TestReceiveRingReportsKernelArrivalTime(t *testing.T) {
	h := newRingHandle(false)
	tooBig := tsoFrame(3000) // does not fit the 2048-byte buffers below
	armBlock(t, h, 0, 64,
		ringFrame{data: tooBig, sec: 100, nsec: 5},
		ringFrame{data: tsoFrame(100), sec: 111, nsec: 222},
		ringFrame{data: tsoFrame(100), sec: 333, nsec: 444},
	)

	bufs := [][]byte{make([]byte, 2048), make([]byte, 2048)}
	lens := []int{0, 0}
	ts := []int64{-1, -1}
	n := h.receiveRing(bufs, lens, ts)

	if n != 2 {
		t.Fatalf("received %d frames, want 2 (the oversize one is skipped)", n)
	}
	want := []int64{111*1e9 + 222, 333*1e9 + 444}
	for i, w := range want {
		if ts[i] != w {
			t.Errorf("ts[%d] = %d, want %d: the timestamp did not follow the frame past "+
				"the skipped one", i, ts[i], w)
		}
	}
}

// A nil timestamp slice is the ordinary Receive path and must not fault.
func TestReceiveRingWithoutTimestamps(t *testing.T) {
	h := newRingHandle(false)
	armBlock(t, h, 0, 64, ringFrame{data: tsoFrame(100), sec: 7, nsec: 8})

	bufs := [][]byte{make([]byte, 2048)}
	if n := h.receiveRing(bufs, []int{0}, nil); n != 1 {
		t.Fatalf("received %d frames, want 1", n)
	}
}
