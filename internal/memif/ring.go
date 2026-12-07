package memif

import (
	"sync/atomic"
	"unsafe"
)

// Shared-memory ring ABI (memif_ring_t / memif_desc_t, memif.h). A ring header
// is 128 bytes; the descriptor array follows. head and tail deliberately sit on
// separate 64-byte cachelines to avoid false sharing.
//
//	off 0   cookie   u32   (== Cookie)
//	off 4   flags    u16   (bit0 MEMIF_RING_FLAG_MASK_INT: consumer masks interrupts)
//	off 6   head     u16   (producer cursor)
//	off 64  tail     u16   (consumer cursor)
//	off 128 desc[]         (16 bytes each)
//
// head/tail are free-running uint16 counters; the slot index is always
// counter & (ring_size-1).
const (
	ringCookieOff = 0
	ringFlagsOff  = 4
	ringHeadOff   = 6 // shares the 4-byte-aligned word at offset 4 with flags
	ringTailOff   = 64
	ringDescOff   = 128
	RingHdrSize   = 128
	DescSize      = 16

	ringFlagMaskInt uint16 = 1      // consumer sets this to poll (producer then skips the eventfd)
	descFlagNext    uint16 = 1 << 0 // more descriptors chain into this packet
)

// ringDataSize returns the total bytes of a ring with the given slot count.
func ringDataSize(ringSize int) int { return RingHdrSize + DescSize*ringSize }

// Atomic access strategy — Go has no 16-bit atomics, and memif's head/tail are
// volatile uint16 with acquire/release semantics. We exploit the layout:
//
//   - flags(off4,u16) and head(off6,u16) share the single 4-byte-aligned word
//     at offset 4. The MASTER only ever READS this word (load-acquire) and
//     extracts head from the high 16 bits / flags from the low 16 bits.
//   - tail(off64,u16) is 8-byte aligned and owns its 4-byte word (bytes 66-67
//     are unused header padding), so the MASTER writes it with a clean
//     StoreUint32 (store-release), low 16 = tail.
//
// Because the master never writes head or flags, there is no read-modify-write
// on the shared flags/head word, so no torn-write race with the slave. The
// consequence is that the master does NOT mask its RX interrupt in v1 (it polls
// and drains the eventfd); the slave therefore signals on every RX burst, which
// is harmless. The Go slave peer (peer.go) owns head+flags for its rings and
// writes the whole word atomically via storeHeadFlags.

// ring is a view onto one ring within a mapped region.
type ring struct {
	mem  []byte // the whole mmap'd region backing this ring
	base int    // byte offset of the ring header within mem
	size int    // ring_size (slot count), a power of two
	mask uint16 // size-1
}

func newRing(mem []byte, base, ringSize int) *ring {
	return &ring{mem: mem, base: base, size: ringSize, mask: uint16(ringSize - 1)}
}

func (r *ring) u32ptr(off int) *uint32 {
	return (*uint32)(unsafe.Pointer(&r.mem[r.base+off]))
}

func (r *ring) cookie() uint32 { return le.Uint32(r.mem[r.base : r.base+4]) }

// loadHead reads the producer cursor (load-acquire), extracted from the high 16
// bits of the flags|head word at offset 4.
func (r *ring) loadHead() uint16 {
	return uint16(atomic.LoadUint32(r.u32ptr(ringFlagsOff)) >> 16)
}

// loadFlags reads the consumer flags (low 16 bits of the word at offset 4).
func (r *ring) loadFlags() uint16 {
	return uint16(atomic.LoadUint32(r.u32ptr(ringFlagsOff)))
}

// loadTail reads the consumer cursor.
func (r *ring) loadTail() uint16 {
	return uint16(atomic.LoadUint32(r.u32ptr(ringTailOff)))
}

// storeTail publishes the consumer cursor (store-release). MASTER-side only.
func (r *ring) storeTail(v uint16) {
	atomic.StoreUint32(r.u32ptr(ringTailOff), uint32(v))
}

// storeHeadFlags publishes head+flags as one word (store-release). SLAVE/peer
// side only — the master never calls this.
func (r *ring) storeHeadFlags(head, flags uint16) {
	atomic.StoreUint32(r.u32ptr(ringFlagsOff), uint32(head)<<16|uint32(flags))
}

// initHeader zeroes a fresh ring header and stamps the cookie. Peer side.
func (r *ring) initHeader() {
	for i := r.base; i < r.base+RingHdrSize; i++ {
		r.mem[i] = 0
	}
	le.PutUint32(r.mem[r.base:r.base+4], Cookie)
}

// --- descriptor accessors (no per-desc atomics: ordered by head/tail fences) -

func (r *ring) descBase(slot uint16) int {
	return r.base + ringDescOff + int(slot&r.mask)*DescSize
}

func (r *ring) descFlags(slot uint16) uint16 { o := r.descBase(slot); return le.Uint16(r.mem[o : o+2]) }
func (r *ring) descRegion(slot uint16) uint16 {
	o := r.descBase(slot)
	return le.Uint16(r.mem[o+2 : o+4])
}
func (r *ring) descLength(slot uint16) uint32 {
	o := r.descBase(slot)
	return le.Uint32(r.mem[o+4 : o+8])
}
func (r *ring) descOffset(slot uint16) uint32 {
	o := r.descBase(slot)
	return le.Uint32(r.mem[o+8 : o+12])
}

func (r *ring) setDesc(slot, region uint16, offset, length uint32, flags uint16) {
	o := r.descBase(slot)
	le.PutUint16(r.mem[o:o+2], flags)
	le.PutUint16(r.mem[o+2:o+4], region)
	le.PutUint32(r.mem[o+4:o+8], length)
	le.PutUint32(r.mem[o+8:o+12], offset)
	le.PutUint32(r.mem[o+12:o+16], 0) // metadata unused
}

func (r *ring) setDescLength(slot uint16, length uint32) {
	o := r.descBase(slot)
	le.PutUint32(r.mem[o+4:o+8], length)
}

func (r *ring) setDescFlags(slot uint16, flags uint16) {
	o := r.descBase(slot)
	le.PutUint16(r.mem[o:o+2], flags)
}
