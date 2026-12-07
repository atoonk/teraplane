package vhostuser

import (
	"bytes"
	"encoding/binary"
	"github.com/atoonk/teraplane/internal/dataplane"
	"testing"
	"time"
)

// foldSum folds a region's ones-complement sum to 16 bits WITHOUT complementing
// (test helper). norm treats the two representations of zero (0x0000 / 0xffff) as
// equal, as one's-complement arithmetic does.
func foldSum(b []byte) uint16 {
	s := dataplane.ChecksumSum(b)
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return uint16(s)
}
func norm(x uint16) uint16 {
	if x == 0 {
		return 0xffff
	}
	return x
}

// buildUDP4 builds an Ethernet/IPv4/UDP frame with the UDP checksum field
// pre-seeded with the L4 pseudo-header partial sum — what a guest offloading the
// checksum (NEEDS_CSUM) puts on the wire — and independently computes the correct
// final UDP checksum (the canonical zeroed-field way) as `want`. csumStart is the
// UDP header offset, csumOffset the checksum field within it.
func buildUDP4(payload []byte) (frame []byte, csumStart, csumOffset uint16, want uint16) {
	const (
		eth = 14
		ip  = 20
		udp = 8
	)
	f := make([]byte, eth+ip+udp+len(payload))
	copy(f[0:6], []byte{0x02, 0, 0, 0, 0, 0x11})
	copy(f[6:12], []byte{0x02, 0, 0, 0, 0, 0x99})
	binary.BigEndian.PutUint16(f[12:14], 0x0800)
	ipb := f[eth : eth+ip]
	ipb[0] = 0x45
	binary.BigEndian.PutUint16(ipb[2:4], uint16(ip+udp+len(payload)))
	ipb[8] = 64
	ipb[9] = 17
	src := []byte{10, 0, 1, 5}
	dst := []byte{10, 0, 2, 7}
	copy(ipb[12:16], src)
	copy(ipb[16:20], dst)
	binary.BigEndian.PutUint16(ipb[10:12], dataplane.ChecksumFold(dataplane.ChecksumSum(ipb)))
	udpb := f[eth+ip:]
	binary.BigEndian.PutUint16(udpb[0:2], 4000)
	binary.BigEndian.PutUint16(udpb[2:4], 5000)
	binary.BigEndian.PutUint16(udpb[4:6], uint16(udp+len(payload)))
	copy(udpb[8:], payload)

	// pseudo-header ones-complement sum (unfolded), used both to seed the field
	// and to compute the canonical checksum.
	pseudo := dataplane.ChecksumSum(src) + dataplane.ChecksumSum(dst) +
		uint32(17) + uint32(udp+len(payload))

	// canonical want: pseudo + UDP(header with field=0)+payload, folded/complemented.
	full := pseudo + dataplane.ChecksumSum(udpb) // field is currently 0 here
	want = dataplane.ChecksumFold(full)
	if want == 0 {
		want = 0xffff
	}
	// seed the field with the folded pseudo partial (the guest's contribution).
	binary.BigEndian.PutUint16(udpb[6:8], foldSum4(pseudo))
	return f, eth + ip, 6, want
}

func foldSum4(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

func TestCompleteL4ChecksumUDP(t *testing.T) {
	frame, start, off, want := buildUDP4([]byte("hello vhost-user checksum offload"))
	if !completeL4Checksum(frame, int(start), int(off)) {
		t.Fatal("completeL4Checksum returned false on a valid frame")
	}
	got := binary.BigEndian.Uint16(frame[start+6:])
	if got != want {
		t.Fatalf("UDP checksum = %#04x, want %#04x", got, want)
	}
	// and it must verify when the pseudo-header is included (the real receiver check).
	pseudo := dataplane.ChecksumSum([]byte{10, 0, 1, 5}) + dataplane.ChecksumSum([]byte{10, 0, 2, 7}) +
		17 + uint32(len(frame)-int(start))
	if norm(foldSum4(pseudo+dataplane.ChecksumSum(frame[start:]))) != 0xffff {
		t.Fatal("completed UDP checksum does not verify with the pseudo-header")
	}
}

// TestCompleteL4ChecksumInvariant checks the universal property: after
// completion, the checksummed region folds to the complement of the field's
// prior value (mangle-safe). Holds for any content when the checksum field is
// 16-bit aligned to the summation start — even csum_offset, as every real L4
// protocol uses (TCP=16, UDP=6). An odd offset straddles word boundaries and is
// only bounds-safe, not checksum-meaningful.
func TestCompleteL4ChecksumInvariant(t *testing.T) {
	for n := 2; n < 64; n++ {
		for off := 0; off+2 <= n; off += 2 {
			pkt := make([]byte, n)
			for i := range pkt {
				pkt[i] = byte(i*7 + 3)
			}
			old := binary.BigEndian.Uint16(pkt[off:])
			if !completeL4Checksum(pkt, 0, off) {
				t.Fatalf("n=%d off=%d: unexpected false", n, off)
			}
			if norm(foldSum(pkt)) != norm(^old) {
				t.Fatalf("n=%d off=%d: fold=%#04x want ^old=%#04x", n, off, foldSum(pkt), ^old)
			}
		}
	}
}

// TestCompleteL4ChecksumZeroedField is the classic case: with the field zeroed
// first, the region itself verifies to all-ones.
func TestCompleteL4ChecksumZeroedField(t *testing.T) {
	pkt := make([]byte, 40)
	for i := range pkt {
		pkt[i] = byte(i * 3)
	}
	binary.BigEndian.PutUint16(pkt[38:], 0) // zero the field
	if !completeL4Checksum(pkt, 0, 38) {
		t.Fatal("false")
	}
	if !csumValid(pkt) {
		t.Fatal("zeroed-field completion does not verify")
	}
}

func TestCompleteL4ChecksumZeroMangled(t *testing.T) {
	pkt := []byte{0x00, 0x00} // sum 0 -> fold 0 -> ^ = 0xffff
	if !completeL4Checksum(pkt, 0, 0) {
		t.Fatal("false on 2-byte region")
	}
	if got := binary.BigEndian.Uint16(pkt); got != 0xffff {
		t.Fatalf("checksum = %#04x, want 0xffff (mangled)", got)
	}
}

func TestCompleteL4ChecksumHostileOffsets(t *testing.T) {
	base := make([]byte, 40)
	for i := range base {
		base[i] = byte(i)
	}
	cases := []struct{ start, off int }{
		{40, 0}, {0, 39}, {100, 0}, {0, 100000}, {38, 4}, {-1, 0}, {0, -1}, {65535, 65535},
	}
	for _, c := range cases {
		cp := append([]byte(nil), base...)
		if completeL4Checksum(cp, c.start, c.off) {
			t.Fatalf("start=%d off=%d: accepted an out-of-range field", c.start, c.off)
		}
		if !bytes.Equal(cp, base) {
			t.Fatalf("start=%d off=%d: modified the packet on rejection", c.start, c.off)
		}
	}
}

// FuzzCompleteChecksum hammers the OOB-critical function with arbitrary packets
// and arbitrary u16-range offsets. Oracle: no panic / no OOB write, and on
// success the region folds to the complement of the field's prior value.
func FuzzCompleteChecksum(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0}, uint16(0), uint16(2))
	f.Add(make([]byte, 60), uint16(34), uint16(6))
	f.Fuzz(func(t *testing.T, pkt []byte, start, off uint16) {
		cp := append([]byte(nil), pkt...)
		var old uint16
		field := int(start) + int(off)
		if field+2 <= len(cp) && field >= 0 {
			old = binary.BigEndian.Uint16(cp[field:])
		}
		if completeL4Checksum(cp, int(start), int(off)) {
			// The fold=^old invariant holds for aligned (even-offset) fields, the
			// real-world case; for odd offsets we only require bounds safety (no
			// panic — implicit). Either way the write stayed in range.
			if off%2 == 0 && norm(foldSum(cp[start:])) != norm(^old) {
				t.Fatalf("invariant broken: len=%d start=%d off=%d", len(pkt), start, off)
			}
		}
	})
}

// TestChecksumOffloadRoundTrip proves the full backend path: a guest injects a
// UDP frame with NEEDS_CSUM and only the pseudo-header partial in the checksum
// field; the backend delivers a frame whose UDP checksum is complete and correct.
// Negotiation is real (Connect advertises backendFeatures, now including CSUM).
func TestChecksumOffloadRoundTrip(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	d := waitReady(t, s)

	frame, start, off, want := buildUDP4([]byte("offloaded"))
	if err := f.InjectQCsum(0, frame, start, off); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1)
	if len(got) != 1 {
		t.Fatalf("backend received %d frames, want 1", len(got))
	}
	out := got[0]
	if len(out) != len(frame) {
		t.Fatalf("delivered %d bytes, want %d", len(out), len(frame))
	}
	if csum := binary.BigEndian.Uint16(out[start+6:]); csum != want {
		t.Fatalf("delivered UDP checksum = %#04x, want %#04x", csum, want)
	}
	// bytes outside the 2-byte checksum field are untouched.
	if !bytes.Equal(out[:start+6], frame[:start+6]) || !bytes.Equal(out[start+8:], frame[start+8:]) {
		t.Fatal("backend altered bytes outside the checksum field")
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}

// TestChecksumOffloadRejectsGSO proves a frame claiming a GSO type (never
// negotiated) is dropped, not delivered as an oversized pseudo-frame, and the
// ring keeps flowing afterward.
func TestChecksumOffloadRejectsGSO(t *testing.T) {
	s := serve(t)
	f := connect(t, s)
	d := waitReady(t, s)

	frame := ethFrame(0x55, 200)
	if err := f.injectHdr(0, frame, func(hdr []byte) { hdr[hdrGSOTypeOff] = 1 /* GSO_TCPV4 */ }); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if got := waitFramesUpTo(func() [][]byte { return drainRx(d, 8) }, 300*time.Millisecond); len(got) != 0 {
		t.Fatalf("GSO-tagged frame delivered (%d frames), want 0 (dropped)", len(got))
	}
	if err := f.Inject(ethFrame(0x66, 100)); err != nil {
		t.Fatalf("inject: %v", err)
	}
	if got := waitFrames(t, func() [][]byte { return drainRx(d, 8) }, 1); len(got) < 1 {
		t.Fatal("backend stopped forwarding after a GSO-tagged frame")
	}
	if s.Panics() != 0 {
		t.Fatalf("panics=%d", s.Panics())
	}
}

func waitFramesUpTo(drain func() [][]byte, d time.Duration) [][]byte {
	var all [][]byte
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		all = append(all, drain()...)
		time.Sleep(time.Millisecond)
	}
	return all
}

// csumValid reports whether b (the checksummed region, checksum field included)
// verifies — the internet-checksum property that the folded sum is all ones.
// Test-only: a correct completeL4Checksum is what makes it true.
func csumValid(b []byte) bool {
	sum := dataplane.ChecksumSum(b)
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum) == 0xffff
}
