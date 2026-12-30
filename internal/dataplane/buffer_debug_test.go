package dataplane

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The debug facility exists because the free list is a bare LIFO: a
// double-free puts the same id on the stack twice and two packets later share
// memory at an arbitrary distance from the bug. These tests pin the contract:
// with debug on, the bug panics AT the bad free/alloc, and freed buffers are
// poisoned so use-after-free reads garbage instead of plausible stale bytes.

func mustPanic(t *testing.T, name string, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatalf("%s: expected panic, got none", name)
		}
	}()
	fn()
}

func TestPoolDebugDoubleFreePanics(t *testing.T) {
	p := NewBufferPool(8, 256)
	p.EnableDebug()
	id, ok := p.Alloc()
	if !ok {
		t.Fatal("alloc failed")
	}
	p.Free(id)
	mustPanic(t, "double Free", func() { p.Free(id) })
}

func TestPoolDebugForeignFreePanics(t *testing.T) {
	p := NewBufferPool(8, 256)
	p.EnableDebug()
	// id 3 was never allocated: freeing it is a foreign-id bug.
	mustPanic(t, "foreign Free", func() { p.Free(3) })
}

func TestPoolDebugFreeNCatchesDoubleFree(t *testing.T) {
	p := NewBufferPool(8, 256)
	p.EnableDebug()
	a, _ := p.Alloc()
	b, _ := p.Alloc()
	mustPanic(t, "FreeN with duplicate", func() { p.FreeN([]BufferID{a, b, a}) })
}

func TestPoolDebugFreeChainCatchesDoubleFree(t *testing.T) {
	p := NewBufferPool(8, 256)
	p.EnableDebug()
	head, ok := p.AllocChainFrom(make([]byte, 400)) // head + one tail at 256B bufs
	if !ok {
		t.Fatal("chain alloc failed")
	}
	p.FreeChain(head)
	mustPanic(t, "double FreeChain", func() { p.FreeChain(head) })
}

func TestPoolDebugPoisonOnFree(t *testing.T) {
	p := NewBufferPool(8, 256)
	p.EnableDebug()
	id, _ := p.Alloc()
	copy(p.Data(id), []byte("live packet bytes"))
	p.Free(id)
	for i, c := range p.Data(id) {
		if c != poisonByte {
			t.Fatalf("byte %d not poisoned after Free: 0x%02x", i, c)
		}
	}
}

func TestPoolDebugAllocFreeCycleClean(t *testing.T) {
	p := NewBufferPool(4, 256)
	p.EnableDebug()
	// Exhaust, free, exhaust again: normal churn must not trip anything.
	for round := 0; round < 3; round++ {
		var ids []BufferID
		for {
			id, ok := p.Alloc()
			if !ok {
				break
			}
			ids = append(ids, id)
		}
		if len(ids) != 4 {
			t.Fatalf("round %d: allocated %d, want 4", round, len(ids))
		}
		p.FreeN(ids)
		if p.NumFree() != p.Cap() {
			t.Fatalf("round %d: NumFree %d != Cap %d", round, p.NumFree(), p.Cap())
		}
	}
}

func TestPoolDebugResetToFullClearsOwnership(t *testing.T) {
	p := NewBufferPool(8, 256)
	p.EnableDebug()
	id, _ := p.Alloc()
	if !p.Owned(id) {
		t.Fatal("allocated buffer not marked owned")
	}
	p.ResetToFull() // panic-recovery path: everything is free again
	if p.Owned(id) {
		t.Fatal("ResetToFull left a buffer marked owned")
	}
	// The id can be allocated and freed again without tripping the checker.
	got, ok := p.Alloc()
	if !ok {
		t.Fatal("alloc after reset failed")
	}
	p.Free(got)
}

func TestPoolDebugOffHasNoChecks(t *testing.T) {
	p := newOwnPool(8, 256, 256)
	// Debug off: a double free is (dangerously) silent, exactly today's
	// behavior. This pins that the facility changes nothing when disabled.
	id, _ := p.Alloc()
	p.Free(id)
	p.Free(id) // no panic
	if p.Owned(id) {
		t.Fatal("Owned must be false with debug off")
	}
}

// TestUnallocUndoesAllocN: whatever part of a batch comes back unused, the free list
// is as if those buffers had never been given out.
func TestUnallocUndoesAllocN(t *testing.T) {
	for _, debug := range []bool{false, true} {
		for used := 0; used <= 6; used++ {
			a, b := NewBufferPool(9, 256), NewBufferPool(9, 256)
			if debug {
				a.EnableDebug()
				b.EnableDebug()
			}
			ids, want := make([]BufferID, 6), make([]BufferID, used)
			a.AllocN(ids)
			a.Unalloc(ids[used:])
			b.AllocN(want)
			if !slices.Equal(a.free, b.free) || !slices.Equal(ids[:used], want) {
				t.Errorf("%d of 6 used: free %v, want %v", used, a.free, b.free)
			}
			a.FreeN(ids[:used]) // debug mode panics here if a buffer is not in use
			rest := make([]BufferID, 9)
			if n := a.AllocN(rest); n != 9 {
				t.Errorf("%d buffers, want 9", n)
			}
		}
	}
}

// TestDebugFindsPacketsLongerThanTheirBuffer: every node is asked with what it gets, and
// Free with what comes back, in a chain each part.
func TestDebugFindsPacketsLongerThanTheirBuffer(t *testing.T) {
	said := func(f func()) (s string) {
		defer func() {
			if r := recover(); r != nil {
				s = fmt.Sprint(r) // a string of ours, or an error of Go's
			}
		}()
		f()
		return ""
	}
	for _, off := range []int{0, Headroom, 2047, 2048} {
		for _, over := range []int{0, 1} {
			dp := NewForwarder(Config{Routes: -1, Outputs: 1, PoolSize: 8})
			dp.Pool.EnableDebug()
			id, _ := dp.Pool.Alloc()
			dp.Pool.Meta(id).Reset(uint16(off), uint16(2048-off+over), 0)
			f := dp.GetFrame()
			f.Buffers[0], f.N = id, 1
			dp.SendFrame(dp.EthernetInput, f)
			if got := said(dp.RunPending); (got != "") != (over != 0) || over != 0 && !strings.Contains(got, "ethernet-input:") {
				t.Errorf("%d bytes too many at %d, given to a node: %q", over, off, got)
			}
			if id, _ = dp.Pool.Alloc(); over == 0 {
				continue
			}
			dp.Pool.Meta(id).Reset(uint16(off), uint16(2048-off+over), 0)
			if got := said(func() { dp.Pool.Free(id) }); !strings.Contains(got, "free:") {
				t.Errorf("%d bytes too many at %d, freed: %q", over, off, got)
			}
		}
	}
	// Also one that is neither the first nor the last of a vector.
	dp := NewForwarder(Config{Routes: -1, Outputs: 1, PoolSize: 8})
	dp.Pool.EnableDebug()
	f := dp.GetFrame()
	f.N = 3
	dp.Pool.AllocN(f.Buffers[:3])
	for i, long := range []uint16{0, 1, 0} {
		dp.Pool.Meta(f.Buffers[i]).Reset(Headroom, 2048-Headroom+long, 0)
	}
	dp.SendFrame(dp.EthernetInput, f)
	if got := said(dp.RunPending); !strings.Contains(got, "ethernet-input:") {
		t.Errorf("the second packet of three is too long: %q", got)
	}

	p := newOwnPool(8, 2048, 2048)
	p.EnableDebug()
	id, _ := p.AllocChainFrom(make([]byte, 5000))
	p.checkPacket(id, "whole")
	p.meta[p.chain[p.chain[id].next-1].next-1].Length = 2049
	if got := said(func() { p.checkPacket(id, "last part") }); !strings.Contains(got, "last part:") {
		t.Errorf("the last part of a chain is too long: %q", got)
	}
}
