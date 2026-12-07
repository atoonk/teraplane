//go:build ndpi

package ndpi

import "testing"

// The three costs the DESIGN-DPI.md performance model rests on: what one
// classification packet costs through cgo, what a whole flow's classification
// costs end-to-end (alloc + ClientHello parse + free), and what the C-heap
// flow allocation alone costs. G6 exists because the first number, small as it
// is, must never appear on the established path.

func BenchmarkProcessSteadyState(b *testing.B) {
	d, err := NewDetector("")
	if err != nil {
		b.Fatal(err)
	}
	defer d.Close()
	f := NewFlow()
	defer f.Free()
	ch := mkIPTCP(clientHello("www.github.com"), cli, srv, 44321, 443, 0x18)
	d.Process(f, ch, 1000, DirC2S, true)
	data := mkIPTCP(append([]byte{0x17, 3, 3, 0, 0x40}, make([]byte, 64)...), cli, srv, 44321, 443, 0x18)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.Process(f, data, uint64(2000+i), DirC2S, true)
	}
}

func BenchmarkClassifyTLSFlow(b *testing.B) {
	d, err := NewDetector("")
	if err != nil {
		b.Fatal(err)
	}
	defer d.Close()
	syn := mkIPTCP(nil, cli, srv, 44321, 443, 0x02)
	ch := mkIPTCP(clientHello("www.github.com"), cli, srv, 44321, 443, 0x18)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f := NewFlow()
		d.Process(f, syn, 1000, DirC2S, true)
		r := d.Process(f, ch, 1001, DirC2S, true)
		if r.Unknown() {
			b.Fatal("not classified")
		}
		f.Free()
	}
}

func BenchmarkFlowAllocFree(b *testing.B) {
	for i := 0; i < b.N; i++ {
		f := NewFlow()
		f.Free()
	}
}
