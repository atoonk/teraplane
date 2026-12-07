package dataplane

import "encoding/binary"

// The Internet checksum (RFC 1071): the one's-complement sum of 16-bit big-endian
// words, folded to 16 bits. It is used to validate and build IPv4 headers on
// every forwarded packet, so it is a hot per-packet primitive.
//
// onesComplementSum processes 8 bytes per iteration (two 32-bit adds into a
// 64-bit accumulator) instead of one 16-bit word at a time — fewer loop
// iterations and fewer bounds checks for the common 20-60 byte IPv4 header, while
// staying pure Go: no `unsafe`, no assembly, no allocation, and correct on any
// alignment and any endianness. It handles IPv4 options (any 4-byte-multiple
// length) and, for generality, a trailing odd byte. Result is the FOLDED sum (not
// yet complemented): the caller complements it (ChecksumIPv4) or compares it to
// 0xffff (ChecksumValid).
func onesComplementSum(b []byte) uint16 {
	if len(b) == IPv4HeaderLen { // the overwhelmingly common case: IHL 5, no options
		w0 := binary.BigEndian.Uint64(b[0:8])
		w1 := binary.BigEndian.Uint64(b[8:16])
		s := (w0 >> 32) + (w0 & 0xffffffff) + (w1 >> 32) + (w1 & 0xffffffff) + uint64(binary.BigEndian.Uint32(b[16:20]))
		s = (s & 0xffff) + (s >> 16)
		s = (s & 0xffff) + (s >> 16)
		s = (s & 0xffff) + (s >> 16)
		return uint16(s)
	}
	var s uint64
	i := 0
	// 8 bytes at a time: one bounds-checked 64-bit load, split into two 32-bit
	// halves. Summing 32-bit big-endian words and folding is equivalent to
	// summing 16-bit words (the fold reduces the carry into the low 16 bits).
	for ; i+8 <= len(b); i += 8 {
		w := binary.BigEndian.Uint64(b[i : i+8])
		s += (w >> 32) + (w & 0xffffffff)
	}
	if i+4 <= len(b) {
		s += uint64(binary.BigEndian.Uint32(b[i : i+4]))
		i += 4
	}
	if i+2 <= len(b) {
		s += uint64(binary.BigEndian.Uint16(b[i : i+2]))
		i += 2
	}
	if i < len(b) { // trailing odd byte: the high byte of the final 16-bit word
		s += uint64(b[i]) << 8
	}
	// fold the accumulated carries down to 16 bits (at most a few iterations).
	s = (s & 0xffffffff) + (s >> 32)
	s = (s & 0xffff) + (s >> 16)
	s = (s & 0xffff) + (s >> 16)
	return uint16(s)
}
