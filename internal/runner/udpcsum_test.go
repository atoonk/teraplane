package runner

import (
	"encoding/binary"
	"math/rand"
	"testing"
)

// udpChecksumRef is the two-byte-at-a-time implementation that udpChecksum
// replaced. It is kept here, and only here, as the differential oracle: the
// fast version is only worth having if it is byte-identical, and "byte-
// identical" is a claim that has to be executed rather than asserted.
func udpChecksumRef(src, dst [4]byte, u []byte) uint16 {
	var s uint32
	for _, p := range [][]byte{src[:], dst[:]} {
		s += uint32(binary.BigEndian.Uint16(p[0:]))
		s += uint32(binary.BigEndian.Uint16(p[2:]))
	}
	s += uint32(17)
	s += uint32(len(u))
	for i := 0; i+1 < len(u); i += 2 {
		if i == 6 {
			continue // the checksum field itself
		}
		s += uint32(binary.BigEndian.Uint16(u[i:]))
	}
	if len(u)%2 == 1 {
		s += uint32(u[len(u)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	if c := ^uint16(s); c != 0 {
		return c
	}
	return 0xffff
}

// The interesting lengths are the block boundaries the unrolled loop steps
// over, each +/- 1 so a fencepost cannot hide, plus the short cases below the
// 8-byte UDP header where the checksum-field skip does not apply at all.
func csumLengths() []int {
	var ls []int
	for n := 0; n <= 40; n++ {
		ls = append(ls, n)
	}
	for _, base := range []int{32, 64, 96, 128, 256, 512, 1024, 1280, 1500, 4096} {
		ls = append(ls, base-1, base, base+1, base+7, base+8, base+9)
	}
	return ls
}

func TestUDPChecksumMatchesTheTwoByteReference(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	src := [4]byte{192, 168, 43, 1}
	dst := [4]byte{192, 168, 43, 2}
	for _, n := range csumLengths() {
		for rep := 0; rep < 8; rep++ {
			u := make([]byte, n)
			rng.Read(u)
			if n >= 8 {
				// The caller leaves the checksum field zero when it computes
				// the sum. Set it to noise anyway: both implementations must
				// exclude it, so a fast path that accidentally folded it in
				// would diverge here rather than in production.
				binary.BigEndian.PutUint16(u[6:], uint16(rng.Intn(0x10000)))
			}
			got, want := udpChecksum(src, dst, u), udpChecksumRef(src, dst, u)
			if got != want {
				t.Fatalf("len=%d rep=%d: udpChecksum=%#04x ref=%#04x", n, rep, got, want)
			}
		}
	}
}

// A sum that folds carries in the wrong order is still correct for small
// payloads and only breaks once the accumulator has taken enough carries to
// matter, so drive it with bytes chosen to maximise them.
func TestUDPChecksumAllOnesPayloadCarriesCorrectly(t *testing.T) {
	src := [4]byte{255, 255, 255, 255}
	dst := [4]byte{255, 255, 255, 255}
	for _, n := range []int{8, 9, 15, 16, 31, 32, 33, 63, 64, 65, 1024, 9000, 65535} {
		u := make([]byte, n)
		for i := range u {
			u[i] = 0xff
		}
		if got, want := udpChecksum(src, dst, u), udpChecksumRef(src, dst, u); got != want {
			t.Fatalf("len=%d: udpChecksum=%#04x ref=%#04x", n, got, want)
		}
	}
}

// RFC 768: a computed zero goes on the wire as 0xffff, because zero means "not
// computed". Search for an input that actually produces the zero rather than
// trusting that the branch is reachable.
func TestUDPChecksumComputedZeroBecomesAllOnes(t *testing.T) {
	src := [4]byte{0, 0, 0, 0}
	dst := [4]byte{0, 0, 0, 0}
	u := make([]byte, 12)
	found := false
	for v := 0; v < 0x10000 && !found; v++ {
		binary.BigEndian.PutUint16(u[8:], uint16(v))
		if udpChecksumRef(src, dst, u) == 0xffff {
			if got := udpChecksum(src, dst, u); got != 0xffff {
				t.Fatalf("computed-zero case: got %#04x, want 0xffff", got)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("no input produced the computed-zero case; the test proved nothing")
	}
}

func BenchmarkUDPChecksum(b *testing.B) {
	src := [4]byte{192, 168, 43, 1}
	dst := [4]byte{192, 168, 43, 2}
	for _, n := range []int{64, 128, 256, 1280} {
		u := make([]byte, n)
		rand.New(rand.NewSource(2)).Read(u)
		b.Run("fast-"+itoa(n), func(b *testing.B) {
			b.SetBytes(int64(n))
			for i := 0; i < b.N; i++ {
				sinkCsum = udpChecksum(src, dst, u)
			}
		})
		b.Run("ref-"+itoa(n), func(b *testing.B) {
			b.SetBytes(int64(n))
			for i := 0; i < b.N; i++ {
				sinkCsum = udpChecksumRef(src, dst, u)
			}
		})
	}
}

var sinkCsum uint16

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
