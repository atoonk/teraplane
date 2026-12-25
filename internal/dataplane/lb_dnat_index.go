package dataplane

// How one shard of the DNAT session store (lb_dnat.go) keeps its sessions:
// records in chunks of plain memory, found through a hash index of eight-byte
// slots. Nothing here holds a Go pointer per session, so a table of a million
// sessions is a few thousand objects to the garbage collector and not a
// million, and admitting a session allocates nothing most of the time.
//
// # Records
//
// A session is a dnatRec, 56 bytes without a pointer, in a chunk of
// dnatChunkRecs of them. A record is named by its number: chunk and place in
// the chunk, counted from 1, with 0 for "none". The list links, the cursors
// of the walks and the index slots are such numbers.
//
// A number is reused: a removed session's record goes back to its chunk's
// free list and is given to a later session. So a number alone does not name
// a session across an unlock. A record also carries an incarnation, taken
// from a counter of the shard that only ever goes up, each time the record
// is given out; number and incarnation together name one session for good.
// Whoever keeps a session across an unlock keeps both and compares both, and
// the key, when it has the lock again.
//
// New sessions take the lowest chunk with a free record, so that when the
// population shrinks or moves away the high chunks empty out; an empty chunk
// is let go of, except for one kept spare, and its place in the chunk list
// is used again by the next chunk that is needed.
//
// # Index
//
// A slot is the low 32 bits of the key's hash and the record's number. The
// hash is computed once per packet: its top eight bits choose the shard, its
// low 32 bits are what the index works with. A slot whose hash matches is
// confirmed against the record's full key, always.
//
// The index is a directory of segments. A segment is an open-addressing
// table probed linearly from the hash's low bits, kept at most 70% full; a
// removal closes the gap it leaves by moving the following entries back, so
// there are no tombstones. A segment doubles until it has dnatSegMaxSlots
// slots, and a full segment of that size is split in two by the next bit
// from the top of the hash, the directory doubling when it has to. So an
// insertion rehashes one segment and no more, however many sessions the
// shard holds, and that is dnatSegMaxSlots slots in the ordinary case. Two
// things are larger. When the directory doubles, its pointers are copied,
// one per segment's worth of directory. And a segment whose entries nearly
// all agree in the next bit is not split, because the split would separate
// nothing: it doubles past dnatSegMaxSlots instead, as it does at
// dnatSegMaxDepth, and rehashing it is then in proportion to it. Under the
// store's seeded hash that takes keys that collide in the hash itself.
// Segments that have emptied are halved, and joined with their other half,
// a little at a time by the expiry walk (maintain).

import "math/bits"

const (
	// dnatChunkBits is log2 of dnatChunkRecs, the records in a chunk. 256
	// records are 14336 bytes, a size the allocator hands out as it is: 128
	// would be rounded up from 7168 to 8192, an eighth of every chunk unused.
	dnatChunkBits = 8
	dnatChunkRecs = 1 << dnatChunkBits

	// A segment has between dnatSegMinSlots and dnatSegMaxSlots slots: it
	// starts at the first, doubles as it fills, and at the second splits
	// instead (see Index, above, for when it grows past it).
	dnatSegMinSlots = 16
	dnatSegMaxSlots = 2048
	// dnatSegMaxDepth is how many of the hash's top bits a directory may use.
	// Past it a segment grows beyond dnatSegMaxSlots instead of splitting:
	// only keys whose hashes agree in that many bits get there.
	dnatSegMaxDepth = 20

	// dnatSpareChunks is how many empty chunks a shard keeps for the next
	// sessions before it lets empty chunks go.
	dnatSpareChunks = 1
)

// Flags of a record: bit 0 says it is a session, and the three bits above it
// hold which of the shard's lists it is on (sessList*, 0 to 5).
const (
	dnatLive      uint8 = 1 // the record is a session, in the index and on a list
	dnatListShift       = 1
	dnatListMask  uint8 = 7
)

// dnatRec is one session, or a free record. Everything in it is guarded by
// the shard lock.
type dnatRec struct {
	ka, kb  uint64 // the reverse key, packed (dnatPack)
	vip     uint32 // the source address to restore on the return path (the VIP)
	vipPort uint16 // the source port to restore (0 = no port remap)
	facts   uint8  // sess* facts: what the connection's packets have shown (sess_class.go)
	flags   uint8  // dnatLive and the list
	// stamp is when the session was last put at the tail of its list: the
	// time it entered its class, or for a datagram flow that talks, its last
	// refresh. It decides age under pressure for the three ordered classes
	// only; a datagram flow's eligibility is its lastSeen.
	stamp    int64
	lastSeen int64
	prev     uint32 // list links; next also links a chunk's free records
	next     uint32
	inc      uint64 // which session this record is: unique in the shard, for good
}

// dnatPack packs a reverse key into two words. The keys the load balancer's
// nodes build have no scope (a backend's packet cannot say which VRF its
// connection came from), and none is kept.
func dnatPack(k natSessKey) (ka, kb uint64) {
	return uint64(k.srcA)<<32 | uint64(k.dstA),
		uint64(k.srcP)<<48 | uint64(k.dstP)<<32 | uint64(k.proto)
}

// dnatHash is the hash of a packed key: its top eight bits choose the shard,
// its low 32 the place in the shard's index. Every bit of the key reaches
// every bit of the result, so clients and ports that count up, and many
// clients to one backend port, spread evenly over both.
//
// seed is the store's own, drawn when it is made. The keys are chosen by
// whoever sends the packets: with a hash anyone can compute, they could be
// chosen to share a hash, and every lookup of them would walk the same long
// run of the index.
//
// The second word is turned by half before it is multiplied. Multiplied as
// it is, its top bit would move the product's top bit and nothing else, as
// the first word's top bit does, and two keys that differ in exactly those
// two bits would hash alike under every seed.
func dnatHash(seed, ka, kb uint64) uint64 {
	h := (ka^seed)*0x9e3779b97f4a7c15 ^ bits.RotateLeft64(kb, 32)*0xc2b2ae3d27d4eb4f
	h ^= h >> 32
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 29
	h *= 0x94d049bb133111eb
	return h ^ h>>32
}

func (r *dnatRec) proto() uint8 { return uint8(r.kb) }
func (r *dnatRec) list() uint8  { return r.flags >> dnatListShift & dnatListMask }
func (r *dnatRec) setList(tag uint8) {
	r.flags = r.flags&^(dnatListMask<<dnatListShift) | tag<<dnatListShift
}

type dnatSlot struct {
	hash uint32
	rec  uint32 // 0 = empty
}

type dnatSeg struct {
	slots []dnatSlot // a power of two long
	n     int
	depth uint8 // how many top bits of the hash select this segment
}

// dnatChunkMeta is what a shard keeps about one chunk besides its records.
type dnatChunkMeta struct {
	free  uint32 // its free list (record numbers, through next); 0 = none
	nfree uint16 // records on it
}

// dnatTable is one shard's records and index. What a new session touches
// comes first, together: a shard is used by whichever worker has the packet,
// and each cache line of it has to be fetched from the core that had it last.
type dnatTable struct {
	dir []*dnatSeg // 1<<gdepth long
	n   int32      // sessions
	// cur is the chunk whose records are still being given out for the first
	// time, in order, fresh of them left; -1 when there is none. Every other
	// chunk has been given out whole.
	cur    int32
	fresh  uint16
	gdepth uint8
	inc    uint64
	nfree  int32                     // records on the chunks' free lists
	chunks []*[dnatChunkRecs]dnatRec // nil where a chunk has been let go of

	meta []dnatChunkMeta
	// room has a bit for every chunk with a record on its free list.
	room    []uint64
	nilled  int // places in chunks that hold no chunk
	empties int // chunks that exist and hold no session

	// scan is where maintain looks next in the directory.
	scan int
}

func (t *dnatTable) init() {
	t.dir = []*dnatSeg{{slots: make([]dnatSlot, dnatSegMinSlots)}}
	t.cur = -1
}

// live returns the sessions in chunk c, which exists.
func (t *dnatTable) live(c int) int {
	n := dnatChunkRecs - int(t.meta[c].nfree)
	if int32(c) == t.cur {
		n -= int(t.fresh)
	}
	return n
}

// rec returns record number i. The caller knows the number is of a chunk
// that exists: it came from the index or a list under the lock held now.
func (t *dnatTable) rec(i uint32) *dnatRec {
	i--
	return &t.chunks[i>>dnatChunkBits][i&(dnatChunkRecs-1)]
}

// dnatNum is the number of the record at place o of chunk c.
func dnatNum(c, o int) uint32 { return uint32(c<<dnatChunkBits+o) + 1 }

// dnatChunkOf is the chunk record number i is in.
func dnatChunkOf(i uint32) int { return int((i - 1) >> dnatChunkBits) }

// recIf returns record number i if its chunk exists, for a caller that kept
// the number across an unlock.
func (t *dnatTable) recIf(i uint32) *dnatRec {
	i--
	c := int(i >> dnatChunkBits)
	if c >= len(t.chunks) || t.chunks[c] == nil {
		return nil
	}
	return &t.chunks[c][i&(dnatChunkRecs-1)]
}

func (t *dnatTable) seg(h uint32) *dnatSeg {
	return t.dir[uint64(h)>>(32-t.gdepth)]
}

// find looks a key up. rec is its record's number, 0 when the key is not
// there.
func (t *dnatTable) find(h uint32, ka, kb uint64) (rec uint32) {
	rec, _, _ = t.findAt(h, ka, kb)
	return rec
}

// findAt is find that also says, when the key is not there, where the probe
// ended: the empty slot of the segment a new entry for the key goes into
// (putAt), for as long as the shard's lock is held and the index untouched.
func (t *dnatTable) findAt(h uint32, ka, kb uint64) (rec uint32, sg *dnatSeg, pos uint32) {
	sg = t.seg(h)
	mask := uint32(len(sg.slots) - 1)
	for pos = h & mask; ; pos = (pos + 1) & mask {
		sl := sg.slots[pos]
		if sl.rec == 0 {
			return 0, sg, pos
		}
		if sl.hash == h {
			if r := t.rec(sl.rec); r.ka == ka && r.kb == kb {
				return sl.rec, sg, pos
			}
		}
	}
}

// alloc gives out a record for a new session, with its incarnation set and
// everything else zero, and returns its number. A record that has been used
// and given back goes first, from the lowest chunk that has one, so that
// sessions gather in the low chunks and the high ones empty; then the next
// record of the chunk being filled for the first time; then a new chunk.
func (t *dnatTable) alloc() (uint32, *dnatRec) {
	var i uint32
	switch {
	case t.nfree > 0:
		c := 0
		for w, room := range t.room {
			if room != 0 {
				c = w*64 + bits.TrailingZeros64(room)
				break
			}
		}
		if t.live(c) == 0 {
			t.empties--
		}
		m := &t.meta[c]
		i = m.free
		m.free = t.rec(i).next
		m.nfree--
		t.nfree--
		if m.nfree == 0 {
			t.room[c/64] &^= 1 << (c % 64)
		}
	case t.cur >= 0:
		i = dnatNum(int(t.cur), dnatChunkRecs-int(t.fresh))
		if t.fresh--; t.fresh == 0 {
			t.cur = -1
		}
	default:
		c := t.addChunk()
		t.cur, t.fresh = int32(c), dnatChunkRecs-1
		i = dnatNum(c, 0)
	}
	t.inc++
	r := t.rec(i)
	*r = dnatRec{inc: t.inc}
	return i, r
}

// addChunk makes a chunk, in the lowest place that holds none, and returns
// its place.
func (t *dnatTable) addChunk() int {
	c := len(t.chunks)
	if t.nilled > 0 {
		for i, ch := range t.chunks {
			if ch == nil {
				c = i
				break
			}
		}
		t.nilled--
	} else {
		t.chunks = append(t.chunks, nil)
		t.meta = append(t.meta, dnatChunkMeta{})
		if c/64 >= len(t.room) {
			t.room = append(t.room, 0)
		}
	}
	t.chunks[c] = new([dnatChunkRecs]dnatRec)
	t.meta[c] = dnatChunkMeta{}
	return c
}

// release takes back the record of a session that is out of the index and
// off its list, with no cursor resting on it.
func (t *dnatTable) release(i uint32) {
	c := dnatChunkOf(i)
	m := &t.meta[c]
	r := t.rec(i)
	*r = dnatRec{next: m.free}
	m.free = i
	m.nfree++
	t.nfree++
	t.room[c/64] |= 1 << (c % 64)
	if t.live(c) == 0 {
		t.empties++
		if t.empties > dnatSpareChunks {
			t.dropChunk(c)
		}
	}
}

// dropChunk lets go of an empty chunk.
func (t *dnatTable) dropChunk(c int) {
	t.nfree -= int32(t.meta[c].nfree)
	if int32(c) == t.cur {
		t.cur, t.fresh = -1, 0
	}
	t.chunks[c] = nil
	t.meta[c] = dnatChunkMeta{}
	t.room[c/64] &^= 1 << (c % 64)
	t.empties--
	t.nilled++
	// Places at the end that hold nothing are given up too.
	for n := len(t.chunks); n > 0 && t.chunks[n-1] == nil; n-- {
		t.chunks, t.meta = t.chunks[:n-1], t.meta[:n-1]
		t.nilled--
	}
	if w := (len(t.chunks) + 63) / 64; w < len(t.room) {
		t.room = t.room[:w]
	}
}

// put files a record's number under its hash. The key is not in the index.
func (t *dnatTable) put(h uint32, rec uint32) {
	sg := t.seg(h)
	for (sg.n+1)*10 > len(sg.slots)*7 {
		sg = t.makeRoom(sg, h)
	}
	sg.put(h, rec)
	t.n++
}

// putAt is put for a key whose lookup has just ended at the empty slot pos
// of sg: unless the segment has to grow first, the entry goes there and the
// segment is not probed a second time.
func (t *dnatTable) putAt(sg *dnatSeg, pos, h, rec uint32) {
	if (sg.n+1)*10 > len(sg.slots)*7 {
		t.put(h, rec)
		return
	}
	sg.slots[pos] = dnatSlot{hash: h, rec: rec}
	sg.n++
	t.n++
}

func (sg *dnatSeg) put(h uint32, rec uint32) {
	mask := uint32(len(sg.slots) - 1)
	pos := h & mask
	for sg.slots[pos].rec != 0 {
		pos = (pos + 1) & mask
	}
	sg.slots[pos] = dnatSlot{hash: h, rec: rec}
	sg.n++
}

// makeRoom gives a full segment more room, by doubling it or by splitting
// it, and returns the segment hash h belongs to afterwards. Either way it
// moves the entries of this one segment and no others.
func (t *dnatTable) makeRoom(sg *dnatSeg, h uint32) *dnatSeg {
	if len(sg.slots) < dnatSegMaxSlots || sg.depth >= dnatSegMaxDepth {
		sg.resize(2 * len(sg.slots))
		return sg
	}
	// A split that would leave nearly everything in one half gains nothing,
	// and repeated it doubles the directory each time: entries that agree
	// in the next bit as well stay together, in a segment that doubles.
	depth := sg.depth + 1
	ones := 0
	for _, sl := range sg.slots {
		if sl.rec != 0 && sl.hash>>(32-depth)&1 == 1 {
			ones++
		}
	}
	if ones*8 < sg.n || (sg.n-ones)*8 < sg.n {
		sg.resize(2 * len(sg.slots))
		return sg
	}
	if sg.depth == t.gdepth {
		dir := make([]*dnatSeg, 2*len(t.dir))
		for i, s := range t.dir {
			dir[2*i], dir[2*i+1] = s, s
		}
		t.dir = dir
		t.gdepth++
		t.scan *= 2
	}
	// The halves are as large as the segment, so an entry's place in its
	// half is its place here. One half takes the segment's own slots: its
	// entries are taken out and put back one run at a time, from the slot
	// after an empty one round to that empty one. An entry put back lands at
	// or before the slot it came from, among slots already done, so it never
	// meets one that is still waiting.
	other := &dnatSeg{slots: make([]dnatSlot, len(sg.slots)), depth: depth}
	mask := uint32(len(sg.slots) - 1)
	start := uint32(0)
	for sg.slots[start].rec != 0 {
		start++
	}
	sg.n, sg.depth = 0, depth
	for k := uint32(1); k <= mask; k++ {
		pos := (start + k) & mask
		sl := sg.slots[pos]
		if sl.rec == 0 {
			continue
		}
		sg.slots[pos] = dnatSlot{}
		if sl.hash>>(32-depth)&1 == 1 {
			other.put(sl.hash, sl.rec)
		} else {
			sg.put(sl.hash, sl.rec)
		}
	}
	half := [2]*dnatSeg{sg, other}
	// The directory entries that named sg: those whose top sg.depth bits are
	// its prefix. The next bit says which half.
	first := int(uint64(h)>>(32-(depth-1))) << (t.gdepth - (depth - 1))
	span := 1 << (t.gdepth - (depth - 1))
	for i := 0; i < span; i++ {
		t.dir[first+i] = half[i/(span/2)]
	}
	return t.seg(h)
}

// resize moves a segment's entries into a table of n slots.
func (sg *dnatSeg) resize(n int) {
	old := sg.slots
	sg.slots = make([]dnatSlot, n)
	sg.n = 0
	for _, sl := range old {
		if sl.rec != 0 {
			sg.put(sl.hash, sl.rec)
		}
	}
}

// del takes a record's number out of the index. The record is there.
func (t *dnatTable) del(h uint32, rec uint32) {
	sg := t.seg(h)
	mask := uint32(len(sg.slots) - 1)
	pos := h & mask
	for sg.slots[pos].rec != rec {
		pos = (pos + 1) & mask
	}
	// Close the gap: an entry further along the run moves back into it when
	// its own place is at or before the gap, so that a probe for it still
	// meets it before an empty slot.
	for next := (pos + 1) & mask; sg.slots[next].rec != 0; next = (next + 1) & mask {
		home := sg.slots[next].hash & mask
		if (next-home)&mask >= (next-pos)&mask {
			sg.slots[pos] = sg.slots[next]
			pos = next
		}
	}
	sg.slots[pos] = dnatSlot{}
	sg.n--
	t.n--
}

// maintain does a bounded piece of tidying: it looks at one segment and
// halves it if it is nearly empty, or joins it with its other half if the
// two would fit in one with room to spare, and gives up the upper half of
// the directory when no segment needs it. The thresholds are well below
// those that make a segment grow or split, so a population that hovers
// around a size does not make the index breathe.
func (t *dnatTable) maintain() {
	if t.scan >= len(t.dir) {
		t.scan = 0
	}
	i := t.scan
	sg := t.dir[i]
	// Skip the other directory entries of this segment next time.
	t.scan = (i | (1<<(t.gdepth-sg.depth) - 1)) + 1
	if sg.depth > 0 {
		span := 1 << (t.gdepth - sg.depth)
		first := i &^ (span - 1)
		buddy := t.dir[first^span]
		if buddy.depth == sg.depth && (sg.n+buddy.n)*4 <= dnatSegMaxSlots {
			size := dnatSegMinSlots
			for (sg.n+buddy.n)*2 > size {
				size *= 2
			}
			one := &dnatSeg{slots: make([]dnatSlot, size), depth: sg.depth - 1}
			for _, s := range [2]*dnatSeg{sg, buddy} {
				for _, sl := range s.slots {
					if sl.rec != 0 {
						one.put(sl.hash, sl.rec)
					}
				}
			}
			lo := first &^ (2*span - 1)
			for j := 0; j < 2*span; j++ {
				t.dir[lo+j] = one
			}
			t.shrinkDir()
			return
		}
	}
	if len(sg.slots) > dnatSegMinSlots && sg.n*8 < len(sg.slots) {
		size := len(sg.slots) / 2
		for size > dnatSegMinSlots && sg.n*4 < size {
			size /= 2
		}
		sg.resize(size)
	}
}

// shrinkDir halves the directory while no segment uses its last bit.
func (t *dnatTable) shrinkDir() {
	for t.gdepth > 0 {
		for i := 0; i < len(t.dir); i += 2 {
			if t.dir[i] != t.dir[i+1] {
				return
			}
		}
		dir := make([]*dnatSeg, len(t.dir)/2)
		for i := range dir {
			dir[i] = t.dir[2*i]
		}
		t.dir = dir
		t.gdepth--
		t.scan /= 2
	}
}
