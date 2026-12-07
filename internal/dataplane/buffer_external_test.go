package dataplane

import "testing"

// External (UMEM) pool ownership lifecycle, with the debug checker armed.
// The in-place datapath moves frames kernel -> graph -> kernel without the
// free stack ever seeing a forwarded frame, so ownership is tracked at the
// boundaries instead: LoanIn on Receive, LoanOut on Transmit, Park for
// kernel-side frames entering the Alloc reserve. These tests pin that the
// checker (a) allows every legal transition and (b) panics on each class of
// corruption an in-place datapath can suffer.

func extPool(t *testing.T) *BufferPool {
	t.Helper()
	p := NewExternalPool(make([]byte, 8*256), 256)
	p.EnableDebug()
	if p.NumFree() != 0 {
		t.Fatal("external pool free stack must start empty")
	}
	return p
}

func TestExternalLifecycleForwardInPlace(t *testing.T) {
	p := extPool(t)
	// kernel delivers frame 3 -> graph owns it -> transmitted in place ->
	// kernel owns it again -> redelivered later. The full hairpin cycle.
	p.LoanIn(3)
	if !p.Owned(3) {
		t.Fatal("LoanIn must mark owned")
	}
	p.LoanOut(3)
	if p.Owned(3) {
		t.Fatal("LoanOut must clear owned")
	}
	p.LoanIn(3) // next delivery of the recycled frame is legal
	p.LoanOut(3)
}

func TestExternalLifecycleDropPath(t *testing.T) {
	p := extPool(t)
	p.LoanIn(5)
	p.Free(5) // drop node parks it
	if p.NumFree() != 1 {
		t.Fatal("dropped frame should be parked")
	}
	id, ok := p.PopFree() // recycle drain hands it toward the fill ring
	if !ok || id != 5 {
		t.Fatalf("PopFree got (%d,%v)", id, ok)
	}
	if p.Owned(5) {
		t.Fatal("PopFree must not mark owned (frame goes kernel-ward)")
	}
	p.LoanIn(5) // and the kernel delivers it again
}

func TestExternalLifecycleGeneratedPacket(t *testing.T) {
	p := extPool(t)
	// Reserve replenishment: a kernel-side (never-owned) frame is Parked,
	// later Alloc'd for a generated packet, transmitted in place.
	p.Park(7)
	id, ok := p.Alloc()
	if !ok || id != 7 {
		t.Fatalf("Alloc got (%d,%v)", id, ok)
	}
	if !p.Owned(7) {
		t.Fatal("Alloc must mark owned")
	}
	p.LoanOut(7)
}

func TestExternalDoubleDeliveryPanics(t *testing.T) {
	p := extPool(t)
	p.LoanIn(2)
	// Kernel delivering a frame the graph still holds = double owner.
	mustPanic(t, "double LoanIn", func() { p.LoanIn(2) })
}

func TestExternalTransmitUnownedPanics(t *testing.T) {
	p := extPool(t)
	mustPanic(t, "LoanOut without LoanIn", func() { p.LoanOut(4) })
	p.LoanIn(4)
	p.Free(4) // freed to the stack...
	mustPanic(t, "LoanOut after Free", func() { p.LoanOut(4) })
}

func TestExternalFreeAfterTransmitPanics(t *testing.T) {
	p := extPool(t)
	p.LoanIn(6)
	p.LoanOut(6) // kernel owns it now
	// Freeing a frame the kernel owns would put it on the free stack while
	// it is still on the tx ring: the classic use-after-recycle.
	mustPanic(t, "Free after LoanOut", func() { p.Free(6) })
}

func TestExternalParkOwnedPanics(t *testing.T) {
	p := extPool(t)
	p.LoanIn(1)
	mustPanic(t, "Park of owned frame", func() { p.Park(1) })
}

func TestExternalPopFreeConservation(t *testing.T) {
	p := extPool(t)
	// Park N kernel frames, drain them all: stack empties, none owned.
	for i := BufferID(0); i < 4; i++ {
		p.Park(i)
	}
	for i := 0; i < 4; i++ {
		if _, ok := p.PopFree(); !ok {
			t.Fatal("drain came up short")
		}
	}
	if _, ok := p.PopFree(); ok {
		t.Fatal("drain past empty")
	}
	for i := BufferID(0); i < 4; i++ {
		if p.Owned(i) {
			t.Fatalf("frame %d owned after park/drain cycle", i)
		}
	}
}
