package dataplane

import (
	"math/rand/v2"
	"strconv"
	"testing"
)

// checksumBytes is the definition of the internet checksum's sum, two bytes at a
// time.
func checksumBytes(b []byte) (sum uint32) {
	for i, v := range b {
		sum += uint32(v) << (8 * (1 - i&1))
	}
	return sum
}

// TestChecksumSum compares the sum with its definition: for each length, at each
// alignment, with bytes that carry and with none, and added to another sum.
func TestChecksumSum(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	random, ones, zeros := make([]byte, 70000), make([]byte, 70000), make([]byte, 70000)
	for i := range random {
		random[i], ones[i] = byte(rng.Uint32()), 0xff
	}
	check := func(b []byte, what string) {
		t.Helper()
		pseudo := rng.Uint32N(0x40000)
		if got, want := ChecksumFold(pseudo+ChecksumSum(b)), ChecksumFold(pseudo+checksumBytes(b)); got != want {
			t.Fatalf("%s, %d bytes: %#04x, want %#04x", what, len(b), got, want)
		}
		if got, want := ChecksumFold(ChecksumSum(b)), ChecksumFold(checksumBytes(b)); got != want {
			t.Fatalf("%s, %d bytes, alone: %#04x, want %#04x", what, len(b), got, want)
		}
		if sum := ChecksumSum(b); sum > 0xffff {
			t.Fatalf("%s, %d bytes: the sum %#x has carries", what, len(b), sum)
		}
	}
	check([]byte{0, 0, 1, 0, 0xff, 0xff, 0xff, 0xff}, "a carry from a carry")
	for n := range 2101 {
		for off := range 9 {
			check(random[off:off+n], "random")
			check(ones[off:off+n], "ones")
			check(zeros[off:off+n], "zeros")
		}
	}
	for _, n := range []int{9000, 9001, 65535} {
		check(random[1:1+n], "random")
		check(ones[1:1+n], "ones")
	}
	one := make([]byte, 100) // each byte counts, in its place
	for n := range len(one) + 1 {
		for i := range n {
			one[i] = 0x5a
			check(one[:n], "one byte set")
			one[i] = 0
		}
	}
}

func BenchmarkChecksumSum(b *testing.B) {
	for _, n := range []int{20, 64, 1460, 8960} {
		p := make([]byte, n)
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			b.SetBytes(int64(n))
			for b.Loop() {
				ChecksumSum(p)
			}
		})
	}
}
