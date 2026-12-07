package dataplane

import (
	"sync"
	"sync/atomic"
)

// recSlab is a two-level array of records: a fixed spine of chunk pointers,
// each chunk a flat array. Growth appends a chunk; it never copies, so a
// concurrent reader holding an index is never chasing a moved record. Indices
// stay valid for the life of the store.
//
// The spine is guarded by mu for growth and read without it during lookup —
// safe because a chunk pointer is only ever written once (nil -> chunk) and is
// published with an atomic store before any index inside it is handed out.
//
// Generic over the record type: Go monomorphizes this, so at() is the same two
// loads the hand-written CGNAT slab compiles to (BenchmarkFlowLookup keeps that
// honest). The free list lives in its own parallel array rather than being
// threaded through a record field. That costs 4 bytes per record and buys the
// end of an entire bug family: CGNAT overloads wheelNext for the free list, so
// a freed record's zeroed fields mean "slot 0" unless every free path
// remembers to re-stamp the sentinel — which is exactly what commit be4aec0
// was about.
type recSlab[T any] struct {
	mu     sync.Mutex
	chunks []atomic.Pointer[[chunkSize]T]
	next   uint32 // next never-used index
	limit  uint32 // hard cap

	freeMu   sync.Mutex
	freeLink []uint32 // free-list threading, indexed by record index
	freeHead uint32
	freeN    uint32
}

func newRecSlab[T any](limit uint32) *recSlab[T] {
	nchunks := (limit + chunkMask) >> chunkBits
	return &recSlab[T]{
		chunks:   make([]atomic.Pointer[[chunkSize]T], nchunks),
		freeLink: make([]uint32, limit),
		limit:    limit,
		freeHead: idxNil,
	}
}

// at resolves an index to its record. Hot path: two loads.
func (s *recSlab[T]) at(idx uint32) *T {
	c := s.chunks[idx>>chunkBits].Load()
	return &c[idx&chunkMask]
}

// alloc takes an index from the free list, or grows into fresh slab space.
// Returns idxNil when the slab is at its configured limit. The returned
// record is zeroed.
func (s *recSlab[T]) alloc() uint32 {
	s.freeMu.Lock()
	if h := s.freeHead; h != idxNil {
		s.freeHead = s.freeLink[h]
		s.freeN--
		s.freeMu.Unlock()
		var zero T
		*s.at(h) = zero
		return h
	}
	s.freeMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.next >= s.limit {
		return idxNil
	}
	idx := s.next
	ci := idx >> chunkBits
	if s.chunks[ci].Load() == nil {
		s.chunks[ci].Store(new([chunkSize]T))
	}
	s.next++
	return idx
}

// free returns an index to the free list. The caller must already have removed
// the record's index entries, so no reader can still reach it.
func (s *recSlab[T]) free(idx uint32) {
	var zero T
	*s.at(idx) = zero
	s.freeMu.Lock()
	s.freeLink[idx] = s.freeHead
	s.freeHead = idx
	s.freeN++
	s.freeMu.Unlock()
}

// live reports how many indices are handed out.
func (s *recSlab[T]) live() int {
	s.mu.Lock()
	next := s.next
	s.mu.Unlock()
	s.freeMu.Lock()
	free := s.freeN
	s.freeMu.Unlock()
	return int(next - free)
}

// highWater is the highest index ever handed out — the bound a full walk
// (Verify, Clear) must cover.
func (s *recSlab[T]) highWater() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.next
}

// freeListLen walks the free list under its lock, returning its length and
// whether it is well-formed (no cycle, no out-of-range index). Verify-only:
// this is O(free list) and takes the free lock, so it never runs on a packet
// path.
func (s *recSlab[T]) freeListLen() (n int, ok bool) {
	s.freeMu.Lock()
	defer s.freeMu.Unlock()
	seen := 0
	for h := s.freeHead; h != idxNil; h = s.freeLink[h] {
		if h >= s.limit {
			return seen, false
		}
		seen++
		if seen > int(s.freeN)+1 { // a cycle, or a count that disagrees
			return seen, false
		}
	}
	return seen, seen == int(s.freeN)
}
