package dataplane

import "net/netip"

// flowcore: the storage primitives shared by every session table in the
// dataplane (M1, docs/DESIGN-DPI.md §4.2).
//
// The CGNAT store earned these the hard way — a packed key with a mixed hash,
// 8-byte hash-only index slots, open addressing with backward-shift deletion,
// chunked pointer-free slabs, and a per-shard lazy timer wheel. They are not
// NAT-specific, and the K8s NetworkPolicy conntrack asked for exactly this
// factoring (DESIGN-K8S-NETPOL.md §4.1: "the sweeper and shard code should be
// factored so a future TCP state machine lands in one place"). Rather than
// writing a third variant for the flow table, the parts that are genuinely
// storage live here and both stores use them.
//
// What is deliberately NOT shared: the record layouts and their lifecycle.
// NAT sessions carry translation state whose lifetime is coupled to a port
// allocator; flow records carry classification state that is not. Merging
// those semantics is how "generic" turns into "wrong for everyone".
//
// This file is the vocabulary — key, hash, slot, and the pure geometry
// functions. flowcore_slab.go and flowcore_index.go build on it.

// The address abstraction that makes one flow architecture serve both IP
// families (the IPv6 completion of M1's foundation). A flowAddr is the packed
// (src, dst) address pair; everything else about a key or a record is
// family-independent. The constraint is F-bounded (swapped returns the
// concrete type) so the generic code never boxes: Go stencils per shape, and
// addr4 (8 bytes) and addr16 (32 bytes) are different shapes, so each table
// compiles to family-specific code with no dictionaries on the probe path —
// BenchmarkFlowLookup* is the proof that stayed true.
//
// The deliberate asymmetry: v4 records stay 64 bytes with everything in one
// cache line; v6 records pay 24 more bytes for real addresses. What was
// REJECTED is the one-key-fits-all alternative (16-byte addresses for
// everyone), which would have grown every v4 record to 88 bytes and added a
// second memory touch to the dominant path for the benefit of none.
type flowAddr[A any] interface {
	comparable
	// hashMix folds the addresses into an FNV-1a accumulator.
	hashMix(h uint32) uint32
	// swapped returns the pair reversed — the reverse-direction key.
	swapped() A
	// srcAddr/dstAddr render for the control plane; make parses back, and
	// reports false when the addresses belong to the other family (which is
	// how one filter serves both tables without a family flag).
	srcAddr() netip.Addr
	dstAddr() netip.Addr
	make(src, dst netip.Addr) (A, bool)
}

// addr4 is an IPv4 (src, dst) pair.
type addr4 struct{ src, dst uint32 }

func (a addr4) hashMix(h uint32) uint32 {
	h = (h ^ a.src) * 16777619
	h = (h ^ a.dst) * 16777619
	return h
}
func (a addr4) swapped() addr4 { return addr4{src: a.dst, dst: a.src} }

// addr16 is an IPv6 (src, dst) pair.
type addr16 struct{ src, dst [16]byte }

func (a addr16) hashMix(h uint32) uint32 {
	for i := 0; i < 16; i += 4 {
		h = (h ^ beWord(a.src[i:])) * 16777619
		h = (h ^ beWord(a.dst[i:])) * 16777619
	}
	return h
}
func (a addr16) swapped() addr16 { return addr16{src: a.dst, dst: a.src} }

// addrsOf renders an address pair as netip values, for the control plane.
func (a addr4) srcAddr() netip.Addr {
	return netip.AddrFrom4([4]byte{byte(a.src >> 24), byte(a.src >> 16), byte(a.src >> 8), byte(a.src)})
}
func (a addr4) dstAddr() netip.Addr {
	return netip.AddrFrom4([4]byte{byte(a.dst >> 24), byte(a.dst >> 16), byte(a.dst >> 8), byte(a.dst)})
}
func (a addr16) srcAddr() netip.Addr { return netip.AddrFrom16(a.src) }
func (a addr16) dstAddr() netip.Addr { return netip.AddrFrom16(a.dst) }

// makeAddr builds a pair from netip values, for control-plane filters. ok is
// false when the addresses do not match this pair type's family.
func (addr4) make(src, dst netip.Addr) (addr4, bool) {
	var out addr4
	if src.IsValid() {
		if !src.Is4() {
			return out, false
		}
		b := src.As4()
		out.src = beWord(b[:])
	}
	if dst.IsValid() {
		if !dst.Is4() {
			return out, false
		}
		b := dst.As4()
		out.dst = beWord(b[:])
	}
	return out, true
}

func (addr16) make(src, dst netip.Addr) (addr16, bool) {
	var out addr16
	if src.IsValid() {
		if src.Is4() {
			return out, false
		}
		out.src = src.As16()
	}
	if dst.IsValid() {
		if dst.Is4() {
			return out, false
		}
		out.dst = dst.As16()
	}
	return out, true
}

func beWord(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// sessKeyG is a lookup key in packed form: the address pair plus one word of
// ports and one of protocol+scope. 16 bytes for IPv4 — the layout the CGNAT
// store proved — and comparable as a value.
//
// Caching the hash in a fourth field was tried and REVERTED: it removed a
// dictionary-mediated hash() call but grew the v4 key to 20 bytes, and the
// tracked node went from 57.5 to 67.9 ns/pkt. The clean 16-byte compare is
// worth more than the call it would have saved.
type sessKeyG[A flowAddr[A]] struct {
	addrs A
	ports uint32
	aux   uint32
}

// sessKey is the IPv4 instantiation — 16 bytes, the layout the CGNAT store
// proved. Kept as the unqualified name because IPv4 remains the dominant
// instantiation in code and in traffic.
type sessKey = sessKeyG[addr4]

type sessKey6 = sessKeyG[addr16]

func makeSessKey(proto uint8, srcA, dstA uint32, srcP, dstP uint16, scope uint32) sessKey {
	return newSessKey(addr4{src: srcA, dst: dstA},
		uint32(srcP)<<16|uint32(dstP), uint32(proto)<<24|(scope&0x00ffffff))
}

func makeSessKey6(proto uint8, srcA, dstA [16]byte, srcP, dstP uint16, scope uint32) sessKey6 {
	return newSessKey(addr16{src: srcA, dst: dstA},
		uint32(srcP)<<16|uint32(dstP), uint32(proto)<<24|(scope&0x00ffffff))
}

// newSessKey is the one place a key is built.
func newSessKey[A flowAddr[A]](addrs A, ports, aux uint32) sessKeyG[A] {
	return sessKeyG[A]{addrs: addrs, ports: ports, aux: aux}
}

// hash is FNV-1a over the packed words, with a final avalanche because FNV's
// low bits are weak and the shard selection takes the high bits while the slot
// index takes the low ones.
func (k sessKeyG[A]) hash() uint32 {
	h := uint32(2166136261)
	h = k.addrs.hashMix(h)
	h = (h ^ k.ports) * 16777619
	h = (h ^ k.aux) * 16777619
	h ^= h >> 16
	return h
}

func (k sessKeyG[A]) proto() uint8    { return uint8(k.aux >> 24) }
func (k sessKeyG[A]) scope() uint32   { return k.aux & 0x00ffffff }
func (k sessKeyG[A]) srcPort() uint16 { return uint16(k.ports >> 16) }
func (k sessKeyG[A]) dstPort() uint16 { return uint16(k.ports) }

// reversed is the key of the same conversation seen from the other side.
func (k sessKeyG[A]) reversed() sessKeyG[A] {
	return newSessKey(k.addrs.swapped(), k.ports<<16|k.ports>>16, k.aux)
}

// idxNil is "no index" for every uint32 handle in the flow machinery. Zero is
// a real index, which is precisely the trap that produced the CGNAT wheel bug
// family (a freed record zeroes to slot 0, meaning "filed in slot zero" rather
// than "filed nowhere"), so nothing here may use zero as a sentinel.
const idxNil = ^uint32(0)

// Slab chunk geometry: 64k records per chunk. A chunk of a 64-byte record is
// 4 MiB, pointer-free, and the GC traces one pointer per 65,536 records.
const (
	chunkBits = 16
	chunkSize = 1 << chunkBits
	chunkMask = chunkSize - 1
)

// idxSlot is one open-addressing slot: 8 bytes, so eight share a cache line
// and a probe sequence is almost always one line.
//
// The slot stores the key's full hash rather than the key. A hit is confirmed
// against the record — which the caller is about to read anyway — so the
// confirmation is free, and a false positive costs one wasted load every four
// billion probes. Deletion can compute any slot's ideal position as
// hash&mask without touching the record, which is what makes backward-shift
// deletion cheap.
type idxSlot struct {
	hash uint32 // full key hash; ideal slot is hash&mask
	rec  uint32 // idxNil = empty; bit31 = reverse entry; bits 30..0 = record index
}

const (
	slotRevBit  = uint32(1) << 31
	slotIdxMask = slotRevBit - 1
)

func (s *idxSlot) empty() bool { return s.rec == idxNil }

// cyclicBetween reports whether x lies in the open-closed interval (lo, hi]
// walking forward with wraparound. Backward-shift deletion moves an entry into
// the hole only when its ideal slot is NOT in that range; otherwise moving it
// would cut some other key's probe sequence.
func cyclicBetween(lo, x, hi uint32) bool {
	if lo <= hi {
		return x > lo && x <= hi
	}
	return x > lo || x <= hi
}

// nextPow2AtLeast rounds up to a power of two, with a floor, for sizing the
// per-shard slot arrays.
func nextPow2AtLeast(want, floor uint32) uint32 {
	n := floor
	for uint64(n) < uint64(want) {
		n <<= 1
	}
	return n
}
