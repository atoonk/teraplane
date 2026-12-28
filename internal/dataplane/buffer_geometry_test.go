package dataplane

import (
	"bytes"
	"math"
	"math/bits"
	"strings"
	"testing"
)

// newExternal is a pool over memory of its own test: n buffers of capacity bytes,
// stride apart, and nothing behind the last one.
func newExternal(t testing.TB, n, capacity, stride int) *BufferPool {
	t.Helper()
	p, err := NewExternalPool(make([]byte, (n-1)*stride+capacity), capacity, stride)
	if err != nil {
		t.Fatal(err)
	}
	if p.Cap() != n {
		t.Fatalf("%d buffers, want %d", p.Cap(), n)
	}
	return p
}

// TestExternalPoolGeometry: how many buffers there are in a piece of memory. One counts
// if all that it holds is there, whether anything follows it or not.
func TestExternalPoolGeometry(t *testing.T) {
	for _, c := range []struct{ mem, capacity, stride, n int }{
		{2048, 2048, 2048, 1},
		{2048, 2048, 4160, 1},
		{4095, 2048, 2048, 1},
		{4096, 2048, 2048, 2},
		{4160 + 2047, 2048, 4160, 1},
		{4160 + 2048, 2048, 4160, 2}, // ends with its last buffer
		{2 * 4160, 2048, 4160, 2},    // the same, and what lies behind it
		{2*4160 + 2047, 2048, 4160, 2},
		{2*4160 + 2048, 2048, 4160, 3},
		{3*16448 + 9344, 9344, 16448, 4},
		{65535 * 3, 65535, 65535, 3},
		{Headroom + 1, Headroom + 1, Headroom + 1, 1},
	} {
		mem := make([]byte, c.mem)
		p, err := NewExternalPool(mem, c.capacity, c.stride)
		if err != nil {
			t.Errorf("%+v: %v", c, err)
			continue
		}
		if p.Cap() != c.n || p.Capacity() != c.capacity || p.Stride() != c.stride || p.NumFree() != 0 || !p.External() {
			t.Errorf("%+v: %d buffers of %d, %d apart, %d free", c, p.Cap(), p.Capacity(), p.Stride(), p.NumFree())
			continue
		}
		// Both ends of the first and of the last one are where they belong.
		for _, id := range []BufferID{0, BufferID(c.n - 1)} {
			b, at := p.Data(id), int(id)*c.stride
			if len(b) != c.capacity || &b[0] != &mem[at] || &b[len(b)-1] != &mem[at+c.capacity-1] {
				t.Errorf("%+v: buffer %d is not at %d", c, id, at)
			}
		}
	}
}

func TestPoolRefusesAGeometry(t *testing.T) {
	for _, c := range []struct {
		mem, capacity, stride int
		want                  string
	}{
		{0, 2048, 2048, "do not hold"},
		{2047, 2048, 2048, "do not hold"},
		{8192, 2048, 2047, "only 2047 apart"},
		{8192, 2048, 0, "only 0 apart"},
		{8192, 2048, -2048, "only -2048 apart"},
		{8192, Headroom, 2048, "headroom"},
		{8192, 0, 2048, "headroom"},
		{8192, -1, 2048, "headroom"},
		{1 << 20, 65536, 65536, "at most 65535"}, // PacketBuffer.Length has 16 bits
		{0, math.MinInt, 1, "headroom"},          // would wrap around when subtracted
		{0, math.MaxInt, math.MaxInt, "at most 65535"},
	} {
		if p, err := NewExternalPool(make([]byte, c.mem), c.capacity, c.stride); err == nil {
			t.Errorf("%+v: made with %d buffers", c, p.Cap())
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	// Numbers for which there is no memory to try with.
	if bits.UintSize < 64 {
		t.Skip("the rest needs 64 bits")
	}
	most := uint64(math.MaxUint32)
	for _, c := range []struct {
		n, stride int
		want      string // "" for a geometry that is possible
	}{
		{1, math.MaxInt, ""},
		{2, math.MaxInt, "more memory"},
		{2, math.MaxInt - 2048, ""}, // up to the last byte
		{2, math.MaxInt - 2047, "more memory"},
		{int(most), 4160, ""},
		{int(most + 1), 4160, "not between"}, // the ID of the last would do, but not that plus one
		{0, 4160, "not between"},
		{-1, 4160, "not between"},
		{math.MaxInt, 4160, "not between"},
	} {
		need, err := arenaSize(c.n, 2048, c.stride)
		if c.want == "" {
			if err != nil || need != (c.n-1)*c.stride+2048 || need < 0 {
				t.Errorf("%+v: %d, %v", c, need, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %d, %v", c, need, err)
		}
	}
	mustPanic(t, "a pool without buffers", func() { NewBufferPool(0, 2048) })
	mustPanic(t, "a buffer that is all headroom", func() { NewBufferPool(4, Headroom) })
}

// TestSlicesEndWithTheirBytes: whoever appends to what the pool hands out, or slices
// beyond its end, does not reach the memory behind it.
func TestSlicesEndWithTheirBytes(t *testing.T) {
	for _, stride := range []int{2048, 4160} {
		mem := bytes.Repeat([]byte{0xa5}, 2*stride+2048)
		p, err := NewExternalPool(mem, 2048, stride)
		if err != nil {
			t.Fatal(err)
		}
		m := p.Meta(1)
		m.Reset(Headroom, 100, 0)
		for _, c := range []struct {
			name     string
			b        []byte
			at, size int
		}{
			{"Data", p.Data(1), stride, 2048},
			{"Bytes", p.Bytes(1, m), stride + Headroom, 100},
			{"Arrival", p.Arrival(1), stride + Headroom, 2048 - Headroom},
			{"Data of the last", p.Data(2), 2 * stride, 2048},
		} {
			if &c.b[0] != &mem[c.at] || len(c.b) != c.size || cap(c.b) != c.size {
				t.Errorf("stride %d, %s: %d bytes, room for %d, want %d at %d", stride, c.name, len(c.b), cap(c.b), c.size, c.at)
			}
			_ = append(c.b, 1, 2, 3)
		}
		if n := bytes.Count(mem, []byte{0xa5}); n != len(mem) {
			t.Errorf("stride %d: %d bytes were written", stride, len(mem)-n)
		}
	}
}
