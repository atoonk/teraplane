package dataplane

import (
	"fmt"
	"unsafe"
)

// A FrameStore is memory that the graph shares with the drivers of several ports. A packet
// then stays where one card put it until another one has sent it.
type FrameStore interface {
	// Alloc takes free frames, and returns how many it got.
	Alloc(ids []uint32) (int, error)
	Release(ids []uint32) error
	// Recover frees every frame the graph has, but for those in kept.
	Recover(kept []uint32) (int, error)
	// NumFree is how many frames are free now.
	NumFree() int
	// Err is why the store has ended, or nil. A card may still have any of its frames then.
	Err() error
}

// A pool over a FrameStore keeps some free buffers at hand, so that a worker does not ask the store for each one.
// It fetches some when it has fewer than stockLow, and gives back what is above stockHigh: the store's own free
// frames are what the cards receive into.
const (
	stockLow  = MaxFrame
	stockFull = 2 * MaxFrame
	stockHigh = 3 * MaxFrame
	// stockShort is what it keeps while the store has fewer than its reserve.
	stockShort = MaxFrame / 4
)

// NewSharedPool is a pool over the frames of a store: metas has their records, which the drivers read and write too,
// and frame n is capacity bytes from n*stride on. The graph leaves reserve of them to the store, for the cards to receive
// into whatever the graph is busy with.
func NewSharedPool(metas []PacketBuffer, mem []byte, capacity, stride int, store FrameStore, reserve int) (*BufferPool, error) {
	need, err := arenaSize(len(metas), capacity, stride)
	if err != nil {
		return nil, err
	}
	if len(mem) < need {
		return nil, fmt.Errorf("%d buffers, %d apart, need %d bytes, and there are %d", len(metas), stride, need, len(mem))
	}
	p := newPool(mem[:need], len(metas), capacity, stride)
	p.meta, p.store, p.external, p.reserve = metas, store, true, reserve
	if err := store.Err(); err != nil {
		return nil, err
	}
	p.restock(stockFull)
	return p, nil
}

// Settle fetches buffers from the store or gives some back. A port that shares its memory calls it once a turn.
func (p *BufferPool) Settle() {
	if p.store == nil {
		return // it has ended
	}
	p.turns++
	switch n := len(p.free); {
	case n > stockShort && (p.tight || p.turns%256 == 0) && p.short(): // to ask each time would cost too much
		p.giveBack(stockShort)
	case n < stockLow:
		p.restock(stockFull)
	case n > stockHigh:
		p.giveBack(stockFull)
	}
}

func (p *BufferPool) giveBack(keep int) {
	if p.store.Release(StoreIDs(p.free[keep:])) != nil {
		p.StoreFailed()
		return // not reached: a Release fails only when the store has ended
	}
	p.free = p.free[:keep]
}

// restock fetches buffers until there are want of them, if the store can do without as many.
func (p *BufferPool) restock(want int) {
	have := len(p.free)
	if want = min(want, cap(p.free), have+p.store.NumFree()-p.reserve); have >= want {
		return
	}
	n, err := p.store.Alloc(StoreIDs(p.free[have:want]))
	if err != nil {
		p.StoreFailed()
		return // not reached, as above
	}
	p.free = p.free[:have+n]
}

// StoreEnded is what StoreFailed panics with.
type StoreEnded struct{ Err error }

// StoreFailed is called after an error of a driver or of the store, wherever the worker is. If the store has ended, a card may still read or
// write any of its frames, also those of the Send that failed. So nothing in the graph may go on: this panics, and the worker
// drops all it has as after any other panic (ResetAfterPanic), which gives the pool memory that no card knows. After that the
// ports that copy their packets work on.
func (p *BufferPool) StoreFailed() {
	if p.store != nil && p.store.Err() != nil {
		err := p.store.Err()
		p.leave()
		panic(StoreEnded{err})
	}
}

// leave gives up a store that has ended. The pool has no buffers and may not be used until ResetToFull.
func (p *BufferPool) leave() { p.free, p.store, p.left = p.free[:0], nil, true }

// short says that the store has fewer free frames than it is to keep. The cards take from the store without asking the
// pool, so a packet that would wait in the graph for long is better dropped then.
func (p *BufferPool) short() bool {
	p.tight = p.store != nil && p.store.NumFree() < p.reserve
	return p.tight
}

// Left forgets what is noted beside packets that a driver has taken, frame and all.
func (p *BufferPool) Left(ids []BufferID) {
	if p.steeredLive|p.localLive|p.waitsLive != 0 {
		for _, id := range ids {
			p.forget(id)
		}
	}
}

// StoreIDs are the same numbers as a store has them.
func StoreIDs(ids []BufferID) []uint32 {
	return unsafe.Slice((*uint32)(unsafe.Pointer(unsafe.SliceData(ids))), len(ids))
}
