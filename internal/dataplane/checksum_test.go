package dataplane

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"
)

// refSum is the obvious, obviously-correct one's-complement 16-bit-word sum —
// the reference the fast onesComplementSum must match exactly.
func refSum(b []byte) uint16 {
	var s uint32
	i := 0
	for ; i+2 <= len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if i < len(b) {
		s += uint32(b[i]) << 8
	}
	for s > 0xffff {
		s = (s & 0xffff) + (s >> 16)
	}
	return uint16(s)
}

// TestChecksumDifferential: exhaustive lengths (incl. IPv4 options and odd) and
// many random contents; fast == reference, and validity round-trips.
func TestChecksumDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for length := 0; length <= 128; length++ { // 0..128 covers 20-byte hdr, 60-byte options, odd
		for trial := 0; trial < 300; trial++ {
			b := make([]byte, length)
			for i := range b {
				b[i] = byte(rng.Intn(256))
			}
			if got, want := onesComplementSum(b), refSum(b); got != want {
				t.Fatalf("len=%d: sum=%#x, ref=%#x\n%x", length, got, want, b)
			}
		}
		// edge patterns: all-zero, all-ones, alternating (max carries)
		for _, fill := range []byte{0x00, 0xff, 0xaa, 0x55} {
			b := make([]byte, length)
			for i := range b {
				b[i] = fill
			}
			if got, want := onesComplementSum(b), refSum(b); got != want {
				t.Fatalf("len=%d fill=%#x: sum=%#x ref=%#x", length, fill, got, want)
			}
		}
	}
}

// TestChecksumValidRoundTrip: a header stamped with ChecksumIPv4 validates, and a
// corrupted one does not — across header lengths (IHL 5..15).
func TestChecksumValidRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for ihl := 5; ihl <= 15; ihl++ {
		h := make([]byte, ihl*4)
		for i := range h {
			h[i] = byte(rng.Intn(256))
		}
		h[0] = byte(0x40 | ihl)
		binary.BigEndian.PutUint16(h[10:12], 0) // clear csum field
		binary.BigEndian.PutUint16(h[10:12], ChecksumIPv4(h))
		if !ChecksumValid(h) {
			t.Fatalf("ihl=%d: stamped header not valid", ihl)
		}
		h[6] ^= 0x01 // corrupt one bit
		if ChecksumValid(h) {
			t.Fatalf("ihl=%d: corrupted header validated", ihl)
		}
	}
}

// TestChecksumAlignment: the same content at every slice offset gives the same
// sum (the fast path must not depend on alignment).
func TestChecksumAlignment(t *testing.T) {
	base := make([]byte, 20+16)
	rng := rand.New(rand.NewSource(3))
	for i := range base {
		base[i] = byte(rng.Intn(256))
	}
	want := refSum(base[0:20])
	for off := 0; off <= 16; off++ {
		buf := make([]byte, off+20)
		copy(buf[off:], base[0:20])
		if got := onesComplementSum(buf[off : off+20]); got != want {
			t.Fatalf("offset %d: sum=%#x want %#x", off, got, want)
		}
	}
}

// FuzzChecksum: arbitrary bytes at arbitrary (aligned/unaligned) offsets must
// match the reference and never panic.
func FuzzChecksum(f *testing.F) {
	f.Add([]byte{0x45, 0, 0, 20}, 0)
	f.Add(make([]byte, 60), 3)
	f.Fuzz(func(t *testing.T, b []byte, off int) {
		if off < 0 {
			off = -off
		}
		if len(b) == 0 {
			return
		}
		off %= len(b)
		s := b[off:]
		if got, want := onesComplementSum(s), refSum(s); got != want {
			t.Fatalf("mismatch off=%d len=%d: %#x != %#x", off, len(s), got, want)
		}
	})
}

func BenchmarkChecksum(b *testing.B) {
	for _, n := range []int{20, 24, 40, 60} { // IHL 5, 6, 10, 15
		h := make([]byte, n+8)
		rng := rand.New(rand.NewSource(int64(n)))
		for i := range h {
			h[i] = byte(rng.Intn(256))
		}
		for _, off := range []int{0, 1, 3} { // aligned + unaligned
			s := h[off : off+n]
			b.Run(fmt.Sprintf("len%d/off%d/fast", n, off), func(b *testing.B) {
				var x uint16
				for i := 0; i < b.N; i++ {
					x += onesComplementSum(s)
				}
				sink = x
			})
			b.Run(fmt.Sprintf("len%d/off%d/ref", n, off), func(b *testing.B) {
				var x uint16
				for i := 0; i < b.N; i++ {
					x += refSum(s)
				}
				sink = x
			})
		}
	}
}

var sink uint16
