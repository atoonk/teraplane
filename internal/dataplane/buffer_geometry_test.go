package dataplane

import (
	"bytes"
	"math"
	"math/bits"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
		// The drivers that copy get the arena: the buffers and nothing behind them.
		if a, want := p.Arena(), (c.n-1)*c.stride+c.capacity; &a[0] != &mem[0] || len(a) != want || cap(a) != want {
			t.Errorf("%+v: an arena of %d bytes, with room for %d; want %d", c, len(a), cap(a), want)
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
	// One's own pool has the memory behind the last buffer too, and that is counted.
	func() {
		defer func() {
			if s, _ := recover().(string); !strings.Contains(s, "more memory") {
				t.Errorf("a pool that is too large only with its last gap: %q", s)
			}
		}()
		newOwnPool(2, 2048, math.MaxInt-2048)
	}()
	// A capacity that nothing may be added to, with and without a gap.
	for _, gap := range []string{"", "64"} {
		t.Setenv("TERAPLANE_POOL_GAP", gap)
		func() {
			defer func() {
				if s, _ := recover().(string); !strings.Contains(s, "at most 65535") {
					t.Errorf("a buffer of all memory, gap %q: %q", gap, s)
				}
			}()
			NewBufferPool(1, math.MaxInt)
		}()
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

// TestPoolGuard: with debugging on, a write past the end of a buffer is found when that
// buffer or the next one is freed. The memory of others is left alone.
func TestPoolGuard(t *testing.T) {
	const capacity, stride = 256, 320
	for _, c := range []struct {
		name  string
		at    int // where the write goes
		freed BufferID
		quiet bool // nothing is wrong
	}{
		{name: "the first byte behind it", at: 2*stride + capacity, freed: 2},
		{name: "the last byte in front of the next one", at: 3*stride - 1, freed: 2},
		{name: "the next one is freed", at: 3*stride - 1, freed: 3},
		{name: "behind the last one", at: 8*stride - 1, freed: 7},
		{name: "in the buffer", at: 2*stride + capacity - 1, freed: 2, quiet: true},
	} {
		p := newOwnPool(8, capacity, stride)
		p.EnableDebug()
		p.AllocN(make([]BufferID, 8))
		p.data[c.at]++
		if c.quiet {
			p.Free(c.freed)
			continue
		}
		mustPanic(t, c.name, func() { p.Free(c.freed) })
	}

	mem := make([]byte, 8*stride)
	p, err := NewExternalPool(mem, capacity, stride)
	if err != nil {
		t.Fatal(err)
	}
	p.EnableDebug()
	p.LoanIn(2)
	mem[2*stride+capacity] = 1 // a card's memory has something of its own there
	p.Free(2)
	for id := range 8 {
		want := make([]byte, stride-capacity)
		if id == 2 {
			want[0] = 1
		}
		if !bytes.Equal(mem[id*stride+capacity:(id+1)*stride], want) {
			t.Errorf("the memory behind buffer %d was written to", id)
		}
	}
}

// TestPoolGapKnob: what the second run of make test counts on.
func TestPoolGapKnob(t *testing.T) {
	for knob, want := range map[string]int{"": 2048, "0": 2048, "64": 2112, "1": 2048, "no": 2048, "-64": 2048} {
		t.Setenv("TERAPLANE_POOL_GAP", knob)
		p := NewBufferPool(4, 2048)
		if p.Capacity() != 2048 || p.Stride() != want || (p.dbg != nil) != (want != 2048) {
			t.Errorf("%q: %d bytes, %d apart, checked %v", knob, p.Capacity(), p.Stride(), p.dbg != nil)
		}
	}
}

// TestMakefileSetsTheGap: a second run with a name or a value that the pool does not know
// would be the first one again, and pass.
func TestMakefileSetsTheGap(t *testing.T) {
	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	runs := regexp.MustCompile(`(?m)^\t(?:.*(TERAPLANE_POOL_\w*)=(\w*) .*\$\(GO\) test|\$\(GO\) test.*\$\(GAPPED\))`).FindAllStringSubmatch(string(makefile), -1)
	if len(runs) != 2 {
		t.Fatalf("%d runs with a gap in the Makefile, want one of make test and one of make test-dpdk: %q", len(runs), runs)
	}
	for _, r := range runs {
		t.Setenv("TERAPLANE_POOL_GAP", "")
		if r[1] == "" {
			t.Fatalf("no gap: %s", r[0])
		}
		t.Setenv(r[1], r[2])
		if p := NewBufferPool(4, 2048); p.Stride() == p.Capacity() {
			t.Errorf("%s: the buffers lie end to end", r[0])
		}
	}
}

// TestGappedNamesItsPackages: GAPPED in the Makefile is every package under internal with a
// test file that calls one of the functions that make a pool. A package whose tests get one
// some other way is not found here.
func TestGappedNamesItsPackages(t *testing.T) {
	makefile, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	list := regexp.MustCompile(`(?m)^GAPPED := \$\(addprefix \./internal/,(.*)\)$`).FindStringSubmatch(string(makefile))
	if list == nil {
		t.Fatal("no list GAPPED in the Makefile")
	}
	files, err := filepath.Glob("../*/*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	makes := regexp.MustCompile(`\b(NewForwarder|NewBufferPool|NewExternalPool)\(`)
	for _, file := range files {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if pkg := filepath.Base(filepath.Dir(file)); makes.Match(src) && !slices.Contains(want, pkg) {
			want = append(want, pkg)
		}
	}
	got := strings.Fields(list[1])
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("GAPPED is %v, and the packages with pools in their tests are %v", got, want)
	}
}

// TestChainsFillTheirBuffers: a frame of any length around the borders fills the buffers of
// its chain to the last byte, and no more, however far apart they lie.
func TestChainsFillTheirBuffers(t *testing.T) {
	for _, capacity := range poolTiers {
		for _, stride := range []int{capacity, capacity + 64, 2*capacity + 64} {
			head := capacity - Headroom
			for _, n := range []int{1, head - 1, head, head + 1, head + capacity - 1, head + capacity, head + capacity + 1, head + 3*capacity} {
				frame := make([]byte, n)
				for i := range frame {
					frame[i] = byte(i ^ i>>8)
				}
				want := 1 + (max(0, n-head)+capacity-1)/capacity
				p := newOwnPool(8, capacity, stride)
				p.EnableDebug()
				if got := p.ChainCapacity(n); got != want {
					t.Errorf("%d bytes, buffers of %d, %d apart: ChainCapacity %d, want %d", n, capacity, stride, got, want)
				}
				for name, build := range map[string]func() (BufferID, bool){
					"AllocChainFrom":     func() (BufferID, bool) { return p.AllocChainFrom(frame) },
					"AllocChainFromSegs": func() (BufferID, bool) { return p.AllocChainFromSegs([][]byte{frame[:n/3], frame[n/3:]}, 0, n) },
				} {
					id, ok := build()
					if !ok {
						t.Fatalf("%s: no buffers", name)
					}
					if used := p.Cap() - p.NumFree(); used != want {
						t.Errorf("%s, %d bytes, buffers of %d, %d apart: %d buffers, want %d", name, n, capacity, stride, used, want)
					}
					var got []byte
					for at := id; ; at = p.chainNext(at) {
						got = append(got, p.Bytes(at, p.Meta(at))...)
						if !p.hasChain(at) {
							break
						}
					}
					if !bytes.Equal(got, frame) {
						t.Errorf("%s, %d bytes, buffers of %d, %d apart: other bytes", name, n, capacity, stride)
					}
					p.FreeChain(id)
				}
			}
		}
	}
}

// TestSegmentMTUIsWhatABufferHolds: however far apart the buffers lie.
func TestSegmentMTUIsWhatABufferHolds(t *testing.T) {
	for _, stride := range []int{2048, 4160, 70016} {
		if got := newExternal(t, 2, 2048, stride).segmentMTU(); got != 2048-Headroom-EthHeaderLen {
			t.Errorf("buffers %d apart: %d", stride, got)
		}
	}
}
