package dataplane

import (
	"os"
	"runtime/debug"
	"testing"

	"golang.org/x/sys/unix"
)

// TestAllocChainFromSegsFault: a guest segment that faults part way through
// the copy leaves nothing allocated, at whatever point of the chain it does:
// in the head, in a tail, or on the first byte.
func TestAllocChainFromSegsFault(t *testing.T) {
	const total = 9000
	// The segment lies over the end of the file, with keep bytes before it.
	page := os.Getpagesize()
	end := (total + page) &^ (page - 1)
	for _, keep := range []int{0, 1000, 8000} {
		fd, err := unix.MemfdCreate("seg", unix.MFD_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Ftruncate(fd, int64(2*end)); err != nil {
			t.Fatal(err)
		}
		m, err := unix.Mmap(fd, 0, 2*end, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Ftruncate(fd, int64(end)); err != nil {
			t.Fatal(err)
		}
		p := NewBufferPool(16, 2048)
		p.EnableDebug() // a buffer freed twice panics
		func() {
			defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
			defer func() {
				if recover() == nil {
					t.Errorf("keep %d: no fault", keep)
				}
			}()
			p.AllocChainFromSegs([][]byte{m[end-keep : end-keep+12+total]}, 12, total)
		}()
		if n := p.NumFree(); n != p.Cap() {
			t.Errorf("keep %d: %d of %d buffers free", keep, n, p.Cap())
		}
		// Whole chains again, over buffers the partial one had linked.
		src := make([]byte, 16*1000)
		if head, ok := p.AllocChainFromSegs([][]byte{src}, 0, len(src)); !ok {
			t.Errorf("keep %d: no chain after the fault", keep)
		} else {
			p.FreeChain(head)
		}
		if n := p.NumFree(); n != p.Cap() {
			t.Errorf("keep %d: %d of %d buffers free after a whole chain", keep, n, p.Cap())
		}
		_ = unix.Munmap(m)
		unix.Close(fd)
	}
}
