package dataplane

import (
	"fmt"
	"log/slog"
	"math"
	"sync"
	"unsafe"

	"github.com/atoonk/teraplane/internal/envknob"
)

// BufferID is a 32-bit index into a BufferPool: frames carry these
// instead of pointers. Index->memory translation is a multiply+add.
type BufferID uint32

// Headroom is where I/O backends deposit received packets within a buffer: the
// space below lets ip4-rewrite prepend a *longer* L2 header than the one that
// arrived — e.g. untagged ingress, 802.1Q-tagged egress — by writing backwards
// instead of shifting the packet.
//
// It is exactly one cache line so packet data stays line-aligned (as long as
// the stride of the pool is a multiple of one, too): a smaller value makes every minimum-size packet
// straddle two lines and measurably slows every node (~10% on the
// in-memory pipeline).
const Headroom = 64

// PacketBuffer is the per-buffer metadata record. It travels implicitly with
// the BufferID: nodes look it up in the pool's parallel metadata array.
//
// NextHop is the "opaque" field: ip4-lookup writes its conclusion here and
// ip4-rewrite reads it, so no node ever re-does upstream work. It has a
// second meaning for one hop: between InjectLocalInTable and the local
// lookup node it holds the FibID of the table to look the packet up in,
// which that node clears before it writes its own conclusion (localtable.go).
type PacketBuffer struct {
	DataOff  uint16 // start of live packet data within the buffer
	Length   uint16 // live packet bytes IN THIS buffer (the first buffer of a chain)
	InputIf  uint16
	OutputIf uint16 // set by ip4-rewrite
	L3Off    uint16 // offset of the L3 header from DataOff; set by ethernet-input
	Error    uint8  // ErrorCode; set by whichever node routed the packet to drop
	// GSOType is the ONLY GSO/chain field kept in the hot metadata (it reuses the
	// former pad byte, so PacketBuffer does not grow and the MTU-sized fast path is
	// unchanged). It is the discriminator every fast-path node branches on:
	// 0 == ordinary single-buffer packet; nonzero == a GSO super-frame chain whose
	// remaining state lives in the pool's sparse `chain` sidecar (see chainRec).
	GSOType uint8 // VIRTIO_NET_HDR_GSO_* (TCPV4/TCPV6); 0 = not a super-frame
	NextHop uint32
}

// Reset prepares metadata for a freshly received (single-buffer) packet. It
// clears GSOType so a recycled buffer is never mistaken for a super-frame; the
// sidecar chain record is cleared by FreeChain, not here.
func (m *PacketBuffer) Reset(dataOff, length, inputIf uint16) {
	m.DataOff = dataOff
	m.Length = length
	m.InputIf = inputIf
	m.OutputIf = 0
	m.L3Off = 0
	m.Error = 0
	m.NextHop = 0
	m.GSOType = 0
}

// chainRec is the SPARSE per-buffer super-frame state, kept OUT of PacketBuffer so
// the ordinary datapath never pays for it. Populated only for chain buffers; a
// freed buffer's record has next==0 (FreeChain clears it). Next is +1-biased so 0
// means "none" without aliasing BufferID 0.
type chainRec struct {
	next  BufferID // (next buffer id + 1), 0 = end-of-chain
	total uint32   // total live bytes across the whole chain (head only)
	// virtio GSO descriptor (head only; validated at ingress by planTSO):
	flags     uint8  // virtio-net header flags (NEEDS_CSUM, ...)
	gsoSize   uint16 // MSS
	hdrLen    uint16 // L2+L3+L4 header length
	csumStart uint16 // L4 header offset within the frame
	csumOff   uint16 // checksum field offset within the L4 header
}

// BufferPool is a preallocated arena of equal packet buffers plus a
// parallel metadata array and a LIFO free stack. Everything is allocated
// once at startup; steady-state alloc/free is a stack push/pop and the Go GC
// never sees per-packet objects.
type BufferPool struct {
	meta []PacketBuffer
	data []byte // one arena: buffer i is data[i*stride : i*stride+capacity]
	free []BufferID
	// How much a buffer holds, and how far it is from one buffer to the next.
	// Whatever finds a buffer needs the stride, whatever fills one the capacity.
	// What lies between two buffers is not the pool's.
	capacity, stride int
	chain            []chainRec // sparse super-frame sidecar (touched only for GSO chains)
	// steered is a second sparse sidecar: for a packet whose FIB lookup NAT has
	// sent through another interface's table, the (+1-biased) interface it
	// really arrived on; 0 for every other packet. Written by steerLookup,
	// read by rxIf, cleared when the buffer is freed. steeredLive counts the
	// nonzero entries so that the free paths skip the clearing with one
	// compare while no packet is steered — the common case — and PacketBuffer
	// keeps its 16-byte stride (growing it cost 5-7% on the forwarding
	// benchmarks; clearing unconditionally in FreeN cost 2.5%).
	steered     []uint16
	steeredLive int
	// local marks a packet the router itself originated (InjectLocal): the
	// forwarding rewrite must not decrement its TTL / hop limit, since a
	// protocol such as BFD sends with 255 and the peer checks for it. Same
	// sparse-sidecar shape as steered, for the same reason: localLive lets the
	// free paths and the rewrite nodes pay one compare in the common case.
	local     []bool
	localLive int
	// waits marks a packet that an input permitted and whose conversation is
	// not admitted yet (flow_admit.go): waitsNone, or the family of its flow
	// key. For IPv4 the key itself, as the input evaluated it, is in
	// arriveKey: an array of its own, so that a packet that does not wait
	// never touches it. The key is evidence, not a hint, and so its lifetime
	// is the packet's: the mark dies on every path that recycles the buffer,
	// and a fresh arrival overwrites it. waitsLive is what steeredLive is to
	// steered. arriveKey is allocated with the first output filter or
	// translation rule (keepArrivals); there are no marks before that.
	waits     []uint8
	waitsLive int
	arriveKey []sessKey
	dbg       *poolDebug // nil unless EnableDebug: ownership checks + poison-on-free
	// external: the arena is caller-owned I/O memory (UMEM); frames circulate
	// through kernel rings the pool cannot see. Set by NewExternalPool, and by
	// NewSharedPool, whose store does know where they are.
	external bool
	// store has the frames of a pool that shares them with drivers, see NewSharedPool.
	store   FrameStore
	reserve int    // how many free frames the store keeps
	turns   uint32 // how often Settle was called
	tight   bool   // the store had fewer than that when last asked, see short
	left    bool   // the store has ended, and the pool still has its memory, see StoreFailed
}

// poolDebug is the opt-in ownership checker (TERAPLANE_POOL_DEBUG=1, or
// EnableDebug in tests). The free list is a bare LIFO: a double-free puts the
// same id on the stack twice and two packets silently share memory later, at
// an arbitrary distance from the bug. With debug on, every Alloc sets the
// buffer's in-flight bit and every free path checks-and-clears it, so a
// double-free, a free of a never-allocated id, or (for a future external
// arena) handing a dataplane-owned frame back to the NIC panics AT THE BUG.
// Freed buffers are also poisoned, so any use-after-free reads 0xDD instead
// of stale packet bytes that happen to still parse. If the pool's own buffers
// do not lie end to end, what is between them is painted, and looked at whenever
// a buffer next to it is freed: that finds whoever writes past a buffer's end.
// Memory of others has no such guard; what is between its buffers is not ours.
type poolDebug struct {
	inFlight []uint64 // bit per buffer id: set = allocated (dataplane-owned)
	guard    bool     // what is between the buffers is painted
}

// EnableDebug turns on ownership checking and poison-on-free for this pool.
// Call it right after NewBufferPool, before any traffic; it is not safe to
// enable on a pool with buffers in flight. Cost when off: one nil check per
// alloc/free. Cost when on: a bitmap update per alloc/free plus a full
// buffer poison per free — debug and test builds only.
func (p *BufferPool) EnableDebug() {
	p.dbg = &poolDebug{inFlight: make([]uint64, (len(p.meta)+63)/64), guard: !p.external && p.stride > p.capacity}
	if p.dbg.guard {
		for id := range p.meta {
			g := p.guard(BufferID(id))
			for i := range g {
				g[i] = guardByte
			}
		}
	}
}

// guard is the memory between buffer id and the next one.
func (p *BufferPool) guard(id BufferID) []byte {
	off := int(id) * p.stride
	return p.data[off+p.capacity : off+p.stride]
}

func (p *BufferPool) checkGuard(id BufferID) {
	for i, b := range p.guard(id) {
		if b != guardByte {
			panic(fmt.Sprintf("BufferPool: byte %d of the gap behind buffer %d was changed: something wrote past the end of that buffer, or in front of the next one", i, id))
		}
	}
}

// checkPacket panics if a packet does not end inside its buffer, or in a chain one of its
// parts. The graph asks before each node, and Free once more.
func (p *BufferPool) checkPacket(id BufferID, where string) {
	for {
		if m := &p.meta[id]; int(m.DataOff)+int(m.Length) > p.capacity {
			panic(fmt.Sprintf("BufferPool: %s: %d bytes at %d in buffer %d, which holds %d", where, m.Length, m.DataOff, id, p.capacity))
		}
		next := p.chain[id].next
		if next == 0 {
			return
		}
		id = next - 1
	}
}

func (d *poolDebug) set(id BufferID)   { d.inFlight[id>>6] |= 1 << (id & 63) }
func (d *poolDebug) clear(id BufferID) { d.inFlight[id>>6] &^= 1 << (id & 63) }
func (d *poolDebug) held(id BufferID) bool {
	return d.inFlight[id>>6]&(1<<(id&63)) != 0
}

// Owned reports whether id is currently allocated (dataplane-owned). Only
// meaningful with debug enabled; false otherwise. External-arena backends use
// this to assert a frame is not dataplane-owned before refilling the NIC.
func (p *BufferPool) Owned(id BufferID) bool {
	return p.dbg != nil && p.dbg.held(id)
}

const (
	poisonByte = 0xDD
	guardByte  = 0xA5
)

func (p *BufferPool) debugAlloc(id BufferID) {
	if p.dbg.held(id) {
		panic("BufferPool: allocated an id that is already in flight (free-list corruption)")
	}
	p.dbg.set(id)
}

func (p *BufferPool) debugFree(id BufferID) {
	if !p.dbg.held(id) {
		panic("BufferPool: free of a buffer that is not in flight (double-free or foreign id)")
	}
	p.dbg.clear(id)
	p.checkPacket(id, "free")
	if p.dbg.guard {
		p.checkGuard(id)
		if id > 0 {
			p.checkGuard(id - 1)
		}
	}
	b := p.Data(id)
	for i := range b {
		b[i] = poisonByte
	}
}

// NewBufferPool makes a pool of nBuffers that hold capacity bytes each, end to end.
//
// TERAPLANE_POOL_GAP=64 is for tests and slow: it puts as many bytes between them, with the
// checks of EnableDebug. It is read here and not when the program starts, because of go
// test: that shows an earlier result again unless a variable has changed that the tests
// read while they ran. What is read before the first test does not count.
func NewBufferPool(nBuffers, capacity int) *BufferPool {
	if envknob.Get("POOL_GAP") != "64" || checkCapacity(capacity) != nil { // newOwnPool says why
		return newOwnPool(nBuffers, capacity, capacity)
	}
	sayPoolGap()
	p := newOwnPool(nBuffers, capacity, capacity+64)
	p.EnableDebug()
	return p
}

var sayPoolGap = sync.OnceFunc(func() {
	slog.Warn("TERAPLANE_POOL_GAP is set: packet buffers are spaced and checked for testing, which is slow")
})

// newOwnPool is NewBufferPool with buffers that lie stride bytes apart. It panics
// where NewExternalPool returns an error: the numbers are the program's own.
func newOwnPool(nBuffers, capacity, stride int) *BufferPool {
	need, err := arenaSize(nBuffers, capacity, stride)
	if err != nil {
		panic("BufferPool: " + err.Error())
	}
	// All of them have what lies behind a buffer, the last one too (guard).
	if need > math.MaxInt-(stride-capacity) {
		panic(fmt.Sprintf("BufferPool: %d buffers, %d apart, are more memory than there can be", nBuffers, stride))
	}
	p := newPool(make([]byte, need+(stride-capacity)), nBuffers, capacity, stride)
	p.free = p.free[:nBuffers]
	for i := range p.free {
		// LIFO: hand out low IDs first so recently-freed (cache-warm) buffers
		// are reused immediately.
		p.free[i] = BufferID(nBuffers - 1 - i)
	}
	return p
}

// newPool is a pool over data with nothing on its free list.
func newPool(data []byte, n, capacity, stride int) *BufferPool {
	return &BufferPool{
		meta:     make([]PacketBuffer, n),
		data:     data[:len(data):len(data)],
		free:     make([]BufferID, 0, n),
		capacity: capacity,
		stride:   stride,
		chain:    make([]chainRec, n),
		steered:  make([]uint16, n),
		local:    make([]bool, n),
		waits:    make([]uint8, n),
	}
}

// arenaSize is how many bytes n buffers take, up to the end of the last one: nothing
// has to follow it. The error says why there can be no such pool.
func arenaSize(n, capacity, stride int) (int, error) {
	if err := checkCapacity(capacity); err != nil {
		return 0, err
	}
	switch {
	case stride < capacity:
		return 0, fmt.Errorf("buffers of %d bytes, only %d apart", capacity, stride)
	case n < 1 || uint64(n) > maxBuffers:
		return 0, fmt.Errorf("%d buffers, not between 1 and %d", n, uint64(maxBuffers))
	case n-1 > (math.MaxInt-capacity)/stride:
		return 0, fmt.Errorf("%d buffers, %d apart, are more memory than there can be", n, stride)
	}
	return (n-1)*stride + capacity, nil
}

// checkCapacity comes before any arithmetic with a capacity. PacketBuffer has 16 bits for
// an offset and for a length.
func checkCapacity(capacity int) error {
	if capacity <= Headroom || capacity > math.MaxUint16 {
		return fmt.Errorf("a buffer of %d bytes; it must hold more than the headroom of %d, and at most %d", capacity, Headroom, math.MaxUint16)
	}
	return nil
}

// maxBuffers is one less than a BufferID has values: chainRec.next holds an ID plus one,
// and that must fit too.
const maxBuffers = math.MaxUint32

// NewExternalPool wraps caller-owned memory (e.g. an AF_XDP UMEM) as a
// buffer pool: BufferID = frame index into mem, no copy between the wire
// and the graph. The first buffer starts where mem does, each holds capacity
// bytes, and the next one starts stride bytes further on. There are as many as
// fit whole. The pool neither reads nor writes what lies between two of them.
//
// Ownership differs from a normal pool: the free stack starts EMPTY because
// every frame initially belongs to the I/O backend (kernel fill ring). Buffers
// enter the dataplane when the backend wraps a received frame in a BufferID,
// and Free/FreeN park them on the free stack until the backend drains it
// (PopFree) to hand frames back to the kernel. Alloc still works for anything
// the backend has parked, but a source that generates packets should use a
// normal pool.
//
// History: built and reverted in July (docs/RESULTS-UMEM-POOL.md: at 64B on
// 10G the copy acts as a prefetch, so removing it lost). Restored for the
// DESIGN-INUMEM premise gate: 100G profiling showed the copies are 23% of
// the box at 80B, and the July A/B never measured above 64B.
func NewExternalPool(mem []byte, capacity, stride int) (*BufferPool, error) {
	if err := checkCapacity(capacity); err != nil {
		return nil, err
	}
	n := 1 // the last buffer needs only its capacity; every other one a whole stride
	if stride > 0 && len(mem) > capacity {
		n += (len(mem) - capacity) / stride
	}
	need, err := arenaSize(n, capacity, stride)
	if err != nil {
		return nil, err
	}
	if len(mem) < need {
		return nil, fmt.Errorf("%d bytes of memory do not hold a buffer of %d", len(mem), capacity)
	}
	p := newPool(mem[:need], n, capacity, stride)
	p.external = true
	return p, nil
}

// External reports whether this pool wraps caller-owned memory (an I/O
// backend's UMEM) rather than its own arena. Ownership rules differ: frames
// circulate through the kernel's rings, so the pool can never assume it
// knows where every frame is (see ResetToFull).
func (p *BufferPool) External() bool { return p.external }

// PopFree removes and returns one parked buffer (the drain side of an
// external pool's free stack). Unlike Alloc it does NOT mark the frame
// dataplane-owned: the caller is handing it to the I/O backend (fill ring),
// so ownership passes kernel-ward, and the debug checker expects the frame's
// in-flight bit to stay clear until it re-enters the graph via LoanIn.
func (p *BufferPool) PopFree() (id BufferID, ok bool) {
	n := len(p.free)
	if n == 0 {
		return 0, false
	}
	id = p.free[n-1]
	p.free = p.free[:n-1]
	if p.dbg != nil && p.dbg.held(id) {
		panic("BufferPool: PopFree of a dataplane-owned frame (free-list corruption)")
	}
	return id, true
}

// LoanIn marks a frame as entering the dataplane from the I/O backend (an
// external pool's Receive path): the frame was kernel-owned, now the graph
// owns it. With debug on, a frame that is ALREADY dataplane-owned panics —
// that is the kernel delivering a frame the graph still holds, i.e. the
// double-owner corruption an in-place datapath must never allow. No-op
// without debug.
func (p *BufferPool) LoanIn(id BufferID) {
	if p.dbg == nil {
		return
	}
	if p.dbg.held(id) {
		panic("BufferPool: Receive delivered a frame the dataplane still owns (double owner)")
	}
	p.dbg.set(id)
}

// LoanOut marks a dataplane-owned frame as handed to the I/O backend's
// transmit ring: the kernel owns it until completion. With debug on, loaning
// out a frame the dataplane does not own panics (transmitting a freed or
// foreign frame). No-op without debug.
func (p *BufferPool) LoanOut(id BufferID) {
	// The frame leaves the pool's control; a later reuse of the id starts with
	// no sidecar state.
	p.forget(id)
	if p.dbg == nil {
		return
	}
	if !p.dbg.held(id) {
		panic("BufferPool: transmit of a frame the dataplane does not own")
	}
	p.dbg.clear(id)
}

// Park pushes a kernel-side frame onto the free stack WITHOUT it ever having
// been dataplane-owned — the external pool's reserve-replenishment path
// (frames pulled from the backend's own pools for future Alloc). Free would
// panic here under debug because the frame was never loaned in.
func (p *BufferPool) Park(id BufferID) {
	p.forget(id)
	if p.dbg != nil && p.dbg.held(id) {
		panic("BufferPool: Park of a dataplane-owned frame (use Free)")
	}
	p.free = append(p.free, id)
}

func (p *BufferPool) Cap() int     { return len(p.meta) }
func (p *BufferPool) NumFree() int { return len(p.free) }

// Capacity is how many bytes a buffer holds, the headroom among them.
func (p *BufferPool) Capacity() int { return p.capacity }

// Stride is how many bytes lie between the starts of two neighbouring buffers:
// buffer id starts at id*Stride() in the arena.
func (p *BufferPool) Stride() int { return p.stride }

// Meta returns the metadata record for a buffer.
func (p *BufferPool) Meta(id BufferID) *PacketBuffer { return &p.meta[id] }

// Data returns the whole backing buffer for a buffer ID. The slice ends with it: an
// append makes a copy and does not write into what lies behind.
func (p *BufferPool) Data(id BufferID) []byte {
	off := int(id) * p.stride
	return p.data[off : off+p.capacity : off+p.capacity]
}

// Bytes returns the live packet bytes for a buffer. The slice ends with them, as that
// of Data does with the buffer: what is behind a packet is not the packet's.
//
// It does not check that they end inside the buffer. That is up to whoever writes DataOff
// and Length: a driver, which must not give a length its buffer has no room for, and
// whatever changes a header, which moves the start of a packet and not its end. checkPacket
// looks at it in tests.
func (p *BufferPool) Bytes(id BufferID, m *PacketBuffer) []byte {
	off := int(id)*p.stride + int(m.DataOff)
	end := off + int(m.Length)
	return p.data[off:end:end]
}

// Arrival is where a received frame goes in a buffer: behind the headroom, to
// the end. For the loops that copy every packet: it takes one bounds check,
// Data and a slice of it take several.
func (p *BufferPool) Arrival(id BufferID) []byte {
	off := int(id) * p.stride
	return p.data[off+Headroom : off+p.capacity : off+p.capacity]
}

// Arena is the memory of all buffers, Stride apart in the order of their IDs, and
// Metas the metadata in the same order. For the loops that describe a batch to a
// driver, or a driver's batch to the graph.
func (p *BufferPool) Arena() []byte         { return p.data }
func (p *BufferPool) Metas() []PacketBuffer { return p.meta }

// ip4Header is a packet's IPv4 header. For the nodes behind ip4-input, which
// has checked that the header is inside the packet. (A view of constant size
// takes one bounds check; Bytes and Data take several.)
func (p *BufferPool) ip4Header(id BufferID, m *PacketBuffer) *[IPv4HeaderLen]byte {
	off := int(id)*p.stride + int(m.DataOff) + int(m.L3Off)
	return (*[IPv4HeaderLen]byte)(p.data[off : off+IPv4HeaderLen : off+IPv4HeaderLen])
}

// Alloc pops one free buffer. ok is false when the pool is exhausted.
func (p *BufferPool) Alloc() (id BufferID, ok bool) {
	n := len(p.free)
	if n == 0 {
		if p.store == nil {
			return 0, false
		}
		p.restock(stockLow)
		if n = len(p.free); n == 0 {
			return 0, false
		}
	}
	id = p.free[n-1]
	p.free = p.free[:n-1]
	if p.dbg != nil {
		p.debugAlloc(id)
	}
	return id, true
}

// AllocN fills ids with free buffers: the ones that calling Alloc for each would
// give, in the same order. It returns how many there were, fewer than len(ids)
// when the pool runs short.
func (p *BufferPool) AllocN(ids []BufferID) int {
	if p.store != nil && len(p.free) < len(ids) {
		p.restock(max(stockLow, len(ids)))
	}
	free := p.free
	n := min(len(ids), len(free))
	ids = ids[:n]
	k := len(free)
	for i := range ids {
		k--
		ids[i] = free[k]
	}
	p.free = free[:k]
	if p.dbg != nil {
		for _, id := range ids {
			p.debugAlloc(id)
		}
	}
	return n
}

// Unalloc takes back the last of the buffers that AllocN has just given out, which
// nothing has used, with no other call to the pool in between. They still lie above
// the top of the free list, in their order.
//
// With debugging on all of them are poisoned again, written to or not. Receiving is about
// a quarter slower in such a build.
func (p *BufferPool) Unalloc(ids []BufferID) {
	if p.dbg != nil {
		for i := len(ids) - 1; i >= 0; i-- {
			p.debugFree(ids[i])
		}
	}
	p.free = p.free[:len(p.free)+len(ids)]
}

// Free returns one buffer to the pool.
func (p *BufferPool) Free(id BufferID) {
	if p.dbg != nil {
		p.debugFree(id)
	}
	if p.steeredLive != 0 {
		p.unsteer(id)
	}
	if p.localLive != 0 {
		p.unmarkLocal(id)
	}
	if p.waitsLive != 0 {
		p.unwait(id)
	}
	p.free = append(p.free, id)
}

// PlainRun is about a batch to transmit: how many packets at its start are
// single buffers (no super-frame chain) of at most maxLen bytes, and how many
// bytes those are together.
func (p *BufferPool) PlainRun(ids []BufferID, maxLen uint16) (n int, bytes uint64) {
	meta := p.meta
	for _, id := range ids {
		m := &meta[id]
		if m.GSOType != 0 || m.Length > maxLen {
			break
		}
		bytes += uint64(m.Length)
		n++
	}
	return n, bytes
}

// FreeN returns a batch of buffers to the pool. It is the FAST, chain-UNAWARE
// path: it assumes every id is a single buffer (Next==0), which holds for the
// ordinary MTU-sized datapath and the in-memory benchmark. Anything that may
// hold a super-frame chain must use FreeChainN instead.
func (p *BufferPool) FreeN(ids []BufferID) {
	if p.dbg != nil {
		for _, id := range ids {
			p.debugFree(id)
		}
	}
	if p.steeredLive != 0 {
		for _, id := range ids {
			p.unsteer(id)
		}
	}
	if p.localLive != 0 {
		for _, id := range ids {
			p.unmarkLocal(id)
		}
	}
	if p.waitsLive != 0 {
		for _, id := range ids {
			p.unwait(id)
		}
	}
	p.free = append(p.free, ids...)
}

// FreeChain returns a whole buffer chain to the pool, clearing each Next as it
// goes so freed buffers always satisfy the "Next==0 on the free list" invariant.
// For a single buffer (Next==0) it costs one append, same as Free.
func (p *BufferPool) FreeChain(id BufferID) {
	for {
		c := &p.chain[id]
		next := c.next
		c.next = 0 // freed buffers have next==0 (invariant)
		if p.dbg != nil {
			p.debugFree(id)
		}
		if p.steeredLive != 0 {
			p.unsteer(id)
		}
		if p.localLive != 0 {
			p.unmarkLocal(id)
		}
		if p.waitsLive != 0 {
			p.unwait(id)
		}
		p.free = append(p.free, id)
		if next == 0 {
			return
		}
		id = next - 1
	}
}

// hasChain / Total / GSO expose the sparse super-frame sidecar. Callers reach
// them only after checking Meta(id).GSOType != 0 (the hot discriminator).
func (p *BufferPool) hasChain(id BufferID) bool { return p.chain[id].next != 0 }
func (p *BufferPool) Total(id BufferID) int     { return int(p.chain[id].total) }

// LiveLenOf is LiveLen for the deep per-feature code -- NAT, DPI, ACL
// policers, forwarding groups -- which holds only the metadata pointer.
// Every PacketBuffer the graph hands out is an element of p.meta, so the id
// is the pointer's index in that slice, recovered arithmetically rather than
// threaded through a dozen signatures for the sake of byte counters. The
// arithmetic runs only for super-frames; an ordinary packet answers from the
// meta alone.
//
// m MUST point into this pool's meta slice -- what Meta(id) returns, which is
// what the graph passes everywhere. A COPY of a PacketBuffer does not: the
// subtraction then yields a meaningless index, and the result is a wrong byte
// count or, out of range, a panic in the worker. Both operands are live
// pointers into the same allocation and the difference is never turned back
// into a pointer, which is what keeps this legal under Go's unsafe rules and
// its non-moving collector. TERAPLANE_POOL_DEBUG catches a violation at the
// call rather than at the symptom.
func (p *BufferPool) LiveLenOf(m *PacketBuffer) uint64 {
	if m.GSOType == 0 {
		return uint64(m.Length)
	}
	return uint64(p.chain[p.idOf(m)].total)
}

// idOf recovers a buffer's id from its metadata pointer (see LiveLenOf for
// why this is legal and what m must be).
func (p *BufferPool) idOf(m *PacketBuffer) BufferID {
	id := BufferID((uintptr(unsafe.Pointer(m)) -
		uintptr(unsafe.Pointer(&p.meta[0]))) / unsafe.Sizeof(PacketBuffer{}))
	if p.dbg != nil && (int(id) >= len(p.meta) || &p.meta[id] != m) {
		panic("dataplane: idOf on a PacketBuffer that is not this pool's")
	}
	return id
}

// steerLookup sends the packet's FIB lookup through to's table — the
// overlapping-VPC NAT case, where the translated address lives in a table
// other than the arrival interface's — while remembering where the packet
// really arrived, so that a router-generated ICMP error for it still goes
// back the way it came (rxIf). m.InputIf names the table's interface after
// this; every reader that wants the arrival interface must use rxIf.
func (p *BufferPool) steerLookup(m *PacketBuffer, to uint16) {
	id := p.idOf(m)
	if p.steered[id] == 0 {
		p.steered[id] = m.InputIf + 1
		p.steeredLive++
	}
	m.InputIf = to
}

// inheritSteer gives a buffer derived from another (a GSO segment) the same
// arrival record.
func (p *BufferPool) inheritSteer(to, from BufferID) {
	if s := p.steered[from]; s != 0 && p.steered[to] == 0 {
		p.steered[to] = s
		p.steeredLive++
	}
}

// unsteer drops a buffer's arrival record; every free path calls it while
// any record is live.
func (p *BufferPool) unsteer(id BufferID) {
	if p.steered[id] != 0 {
		p.steered[id] = 0
		p.steeredLive--
	}
}

// forget drops all sidecar state of one buffer that leaves the graph by a
// path that is not a free.
func (p *BufferPool) forget(id BufferID) {
	if p.steeredLive != 0 {
		p.unsteer(id)
	}
	if p.localLive != 0 {
		p.unmarkLocal(id)
	}
	if p.waitsLive != 0 {
		p.unwait(id)
	}
}

// The values of BufferPool.waits.
const (
	waitsNone uint8 = iota
	waitsV4         // the flow key it arrived under is in arriveKey
	waitsV6         // nothing translates IPv6: its key is read from the packet

	// waitsOpening is added to either for a packet that opens a TCP connection.
	waitsOpening uint8 = 1 << 7
)

// keepArrivals makes room for the arrival keys. Not on the packet path.
func (p *BufferPool) keepArrivals() {
	if p.arriveKey == nil {
		p.arriveKey = make([]sessKey, len(p.meta))
	}
}

// setWaits marks a packet as waiting for an admission.
func (p *BufferPool) setWaits(id BufferID, kind uint8) {
	if p.waits[id] == waitsNone {
		p.waitsLive++
	}
	p.waits[id] = kind
}

// unwait drops a buffer's mark, and with it the key it vouches for.
func (p *BufferPool) unwait(id BufferID) {
	if p.waits[id] != waitsNone {
		p.waits[id] = waitsNone
		p.waitsLive--
	}
}

// waiting reports whether a packet's conversation waits for an admission; one
// compare when no packet does.
func (p *BufferPool) waiting(id BufferID) bool {
	return p.waitsLive != 0 && p.waits[id] != waitsNone
}

// inheritWaits gives a GSO segment its super-frame's mark and key.
func (p *BufferPool) inheritWaits(to, from BufferID) {
	if !p.waiting(from) {
		return
	}
	p.setWaits(to, p.waits[from])
	p.arriveKey[to] = p.arriveKey[from]
}

// unsteerAll also drops every local mark and every waiting one: it is the bulk
// reset of the sidecars.
func (p *BufferPool) unsteerAll() {
	clear(p.steered)
	p.steeredLive = 0
	clear(p.local)
	p.localLive = 0
	clear(p.waits)
	p.waitsLive = 0
}

// MarkLocal flags a buffer as router-originated: the rewrite nodes leave its
// TTL / hop limit alone. The mark dies with the buffer (every free path).
func (p *BufferPool) MarkLocal(id BufferID) {
	if !p.local[id] {
		p.local[id] = true
		p.localLive++
	}
}

// IsLocal reports whether MarkLocal flagged the buffer; one compare when none is.
func (p *BufferPool) IsLocal(id BufferID) bool {
	return p.localLive != 0 && p.local[id]
}

func (p *BufferPool) unmarkLocal(id BufferID) {
	if p.local[id] {
		p.local[id] = false
		p.localLive--
	}
}

// rxIf is the interface the packet arrived on: InputIf, unless steerLookup
// has moved that to the interface whose table it is being looked up in.
func (p *BufferPool) rxIf(id BufferID, m *PacketBuffer) uint16 {
	if s := p.steered[id]; s != 0 {
		return s - 1
	}
	return m.InputIf
}

// LiveLen is the packet's live byte count for COUNTERS: the chain's total for
// a super-frame, the buffer's own length for everything else. Byte counters
// must use this rather than m.Length -- a chain head's Length is only the
// first buffer's share of what may be a 64 KiB packet, and a counter built on
// it undercounts offloaded traffic by up to ~30x. The retag paths keep the
// chain total honest (adjustChainTotal), so this is safe at egress too.
func (p *BufferPool) LiveLen(id BufferID, m *PacketBuffer) uint64 {
	if m.GSOType != 0 {
		return uint64(p.chain[id].total)
	}
	return uint64(m.Length)
}
func (p *BufferPool) chainNext(id BufferID) BufferID { return p.chain[id].next - 1 }

// chainLen is how many buffers a packet has.
func (p *BufferPool) chainLen(id BufferID) int {
	n := 1
	for next := p.chain[id].next; next != 0; next = p.chain[next-1].next {
		n++
	}
	return n
}

// adjustChainTotal adds delta to a chain head's total live-byte count — used
// when an in-place L2 retag grows or shrinks the head buffer (the tails are
// untouched, so the whole-chain total moves by exactly the head's delta).
func (p *BufferPool) adjustChainTotal(id BufferID, delta int) {
	p.chain[id].total = uint32(int(p.chain[id].total) + delta)
}

// GSO returns the head buffer's virtio GSO descriptor (egress rebuilds the
// virtio-net header from it).
func (p *BufferPool) GSO(id BufferID) (flags uint8, gsoSize, hdrLen, csumStart, csumOff int) {
	c := &p.chain[id]
	return c.flags, int(c.gsoSize), int(c.hdrLen), int(c.csumStart), int(c.csumOff)
}

// SetGSO stores the head's virtio GSO descriptor (ingress, after AllocChainFrom).
func (p *BufferPool) SetGSO(id BufferID, flags uint8, gsoSize, hdrLen, csumStart, csumOff int) {
	c := &p.chain[id]
	c.flags, c.gsoSize, c.hdrLen = flags, uint16(gsoSize), uint16(hdrLen)
	c.csumStart, c.csumOff = uint16(csumStart), uint16(csumOff)
}

// FreeChainN frees a batch of chain HEADS (each with its tail). Used by every
// free/drop site a super-frame can reach (drop node, vhost-user sink, flood
// fallback); the ordinary datapath keeps using FreeN.
func (p *BufferPool) FreeChainN(ids []BufferID) {
	for _, id := range ids {
		p.FreeChain(id)
	}
}

// ChainCapacity returns how many buffers a frame of frameLen live bytes needs:
// the head holds capacity-Headroom bytes (it reserves headroom like an RX
// buffer), each tail holds capacity.
func (p *BufferPool) ChainCapacity(frameLen int) int {
	headCap := p.capacity - Headroom
	if frameLen <= headCap {
		return 1
	}
	return 1 + (frameLen-headCap+p.capacity-1)/p.capacity
}

// AllocChainFrom builds a buffer chain holding src, head data starting at
// Headroom, and returns the head BufferID. It is ALL-OR-NOTHING: if the pool
// cannot satisfy the whole chain it frees any partial allocation and returns
// ok=false (the caller drops or segments). Every buffer's Next is set explicitly
// (last == 0), so it never depends on a recycled buffer's prior link. The head's
// chain/GSO metadata (Total, GSOType, ...) is the caller's to fill after.
func (p *BufferPool) AllocChainFrom(src []byte) (BufferID, bool) {
	headCap := p.capacity - Headroom
	head, ok := p.Alloc()
	if !ok {
		return 0, false
	}
	// head chunk at Headroom.
	n := len(src)
	c := n
	if c > headCap {
		c = headCap
	}
	hm := &p.meta[head]
	copy(p.Data(head)[Headroom:], src[:c])
	*hm = PacketBuffer{DataOff: Headroom, Length: uint16(c)} // routing/GSO scratch cleared
	p.chain[head] = chainRec{total: uint32(n)}               // next=0; caller fills GSO desc
	off := c
	prev := head
	for off < n {
		tail, ok := p.Alloc()
		if !ok {
			p.FreeChain(head) // walks the links set so far
			return 0, false
		}
		c := n - off
		if c > p.capacity {
			c = p.capacity
		}
		copy(p.Data(tail), src[off:off+c])
		tm := &p.meta[tail]
		tm.DataOff, tm.Length, tm.GSOType = 0, uint16(c), 0
		p.chain[tail].next = 0
		p.chain[prev].next = tail + 1 // +1-biased link
		prev = tail
		off += c
	}
	return head, true
}

// AllocChainFromSegs builds a buffer chain from a SEQUENCE of source segments —
// the validated guest-descriptor views of a super-frame — skipping the first
// `skip` bytes (the virtio-net header) and copying exactly `total` payload bytes.
// This is the single-copy ingress path: guest memory -> chain, no intermediate
// scratch. ALL-OR-NOTHING like AllocChainFrom: any failure (pool pressure, or a
// segment stream that doesn't provide `total` bytes) frees the partial chain and
// returns ok=false, so the caller drops and nothing leaks. That includes a
// panic: the segments are memory the guest owns, and a copy from it can fault
// (internal/shmguard) with the head known to nobody but this function.
func (p *BufferPool) AllocChainFromSegs(segs [][]byte, skip, total int) (BufferID, bool) {
	if total <= 0 {
		return 0, false
	}
	head, ok := p.Alloc()
	if !ok {
		return 0, false
	}
	p.meta[head] = PacketBuffer{DataOff: Headroom}
	p.chain[head] = chainRec{total: uint32(total)}
	// The one place that frees a chain that was not finished. A tail is linked
	// before anything is copied into it, so the walk reaches all of them.
	done := false
	defer func() {
		if !done {
			p.FreeChain(head)
		}
	}()
	cur := head
	curCap := p.capacity - Headroom
	curLen := 0
	dst := p.Data(head)[Headroom:]
	remaining := total
	for _, seg := range segs {
		if skip > 0 { // skip the virtio-net header bytes wherever they fall
			if skip >= len(seg) {
				skip -= len(seg)
				continue
			}
			seg = seg[skip:]
			skip = 0
		}
		for len(seg) > 0 && remaining > 0 {
			if curLen == curCap { // seal this buffer, chain a fresh tail
				p.meta[cur].Length = uint16(curLen)
				tail, ok := p.Alloc()
				if !ok {
					return 0, false
				}
				p.meta[tail] = PacketBuffer{}
				p.chain[tail] = chainRec{}
				p.chain[cur].next = tail + 1 // +1-biased link
				cur, curCap, curLen = tail, p.capacity, 0
				dst = p.Data(tail)
			}
			room := curCap - curLen
			if room > remaining {
				room = remaining
			}
			n := copy(dst[curLen:curLen+room], seg)
			curLen += n
			remaining -= n
			seg = seg[n:]
		}
	}
	p.meta[cur].Length = uint16(curLen)
	if remaining != 0 { // segments didn't provide the promised bytes: hostile/bug
		return 0, false
	}
	done = true
	return head, true
}

// NextInChain returns the buffer following id in its chain (ok=false at the end).
// Used by egress to stream a chain's buffers without materializing them.
func (p *BufferPool) NextInChain(id BufferID) (BufferID, bool) {
	n := p.chain[id].next
	if n == 0 {
		return 0, false
	}
	return n - 1, true
}

// ChainInto copies a chain's live bytes contiguously into dst (which must be at
// least Total long) and returns the number copied. Used by egress to gather a
// super-frame for a peer or to segment it.
func (p *BufferPool) ChainInto(head BufferID, dst []byte) int {
	off := 0
	for id := head; ; {
		off += copy(dst[off:], p.Bytes(id, &p.meta[id]))
		next := p.chain[id].next
		if next == 0 {
			return off
		}
		id = next - 1
	}
}

// ResetToFull returns every buffer to the free list. It is only safe when no
// buffer is legitimately in flight — used by the panic-recovery reclaim, which
// runs between batches (the aborted batch's buffers are the only ones out).
func (p *BufferPool) ResetToFull() {
	if p.store != nil {
		clear(p.chain)
		p.unsteerAll()
		p.free = p.free[:0]
		if _, err := p.store.Recover(nil); err == nil {
			return
		}
		p.leave()
	}
	if p.left { // the store, see StoreFailed
		p.data, p.meta = make([]byte, len(p.data)), make([]PacketBuffer, len(p.meta))
		p.external, p.left = false, false
	}
	if p.external {
		// The kernel owns an unknowable subset of an external pool's frames
		// (fill ring, RX ring, TX in flight). Rebuilding the free list would
		// hand kernel-owned frames back for reuse: silent corruption. Instead
		// only clear chain metadata; the aborted batch's frames (at most one
		// vector) leak until restart, which a panic already implies.
		for i := range p.chain {
			p.chain[i] = chainRec{}
		}
		p.unsteerAll()
		return
	}
	p.free = p.free[:0]
	p.unsteerAll()
	for i := range p.meta {
		// Clear the chain link too: a freed buffer must satisfy the
		// "next == 0" invariant, or a later FreeChain of a recycled buffer
		// would walk a stale link and free someone else's buffer.
		p.chain[i] = chainRec{}
		p.free = append(p.free, BufferID(i))
	}
	if p.dbg != nil {
		// Everything is free again by definition; drop all in-flight bits.
		for i := range p.dbg.inFlight {
			p.dbg.inFlight[i] = 0
		}
	}
}
