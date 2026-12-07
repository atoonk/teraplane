package dataplane

import (
	"fmt"
	"testing"
	"time"
)

// FIB insert/delete cost must not grow with the size of the table. A delete
// once scanned every installed route, so withdrawing a 200k transit table was
// quadratic and took minutes (see TestFibWithdrawFullTable). A wall-clock bound
// only catches that kind of regression when it is catastrophic; this test
// compares the per-route cost at two table sizes, which holds on any machine.

// A transit-like table: route i is a /24 (or /48), all under one cover. The
// IPv6 index sits in bytes 2-4, inside the /48: an index placed past byte 5
// is masked off, and thousands of "routes" collapse into a few hundred.
func fibScaleV4(i int) uint32 { return uint32(60)<<24 + uint32(i)<<8 }
func fibScaleV6(i int) IP6    { return ip6(0x2a, 0x0b, byte(i>>16), byte(i>>8), byte(i)) }

// fibChurnPerRoute fills a table of n routes, then withdraws all of it, and
// returns the cost per route of each phase.
func fibChurnPerRoute(n int, v6 bool) (ins, del time.Duration) {
	var t0, t1, t2 time.Time
	if v6 {
		f := newV6Fib(0)
		f.Insert(ip6(0x2a, 0x0b), 16, 3) // a cover above all of them
		t0 = time.Now()
		for i := 0; i < n; i++ {
			f.Insert(fibScaleV6(i), 48, 2)
		}
		t1 = time.Now()
		if f.Routes() != n+1 {
			panic(fmt.Sprintf("v6 table holds %d routes, want %d", f.Routes(), n+1))
		}
		for i := 0; i < n; i++ {
			f.Delete(fibScaleV6(i), 48)
		}
		t2 = time.Now()
	} else {
		f := newV4Fib(0)
		f.Insert(uint32(60)<<24, 8, 3)
		t0 = time.Now()
		for i := 0; i < n; i++ {
			f.Insert(fibScaleV4(i), 24, 2)
		}
		t1 = time.Now()
		if f.Routes() != n+1 {
			panic(fmt.Sprintf("v4 table holds %d routes, want %d", f.Routes(), n+1))
		}
		for i := 0; i < n; i++ {
			f.Delete(fibScaleV4(i), 24)
		}
		t2 = time.Now()
	}
	return t1.Sub(t0) / time.Duration(n), t2.Sub(t1) / time.Duration(n)
}

// TestFibChurnScalesLinearly: going from 5k to 40k routes (8x) must leave the
// cost per insert and per delete roughly flat. Linear code stays near 1x (map
// growth and cache misses push it a little higher); quadratic code grows ~8x.
// The bound of 4x sits between the two. A failing measurement is retried
// twice, so one GC pause or noisy neighbour cannot fail it alone, and the
// sizes are small enough that quadratic code fails in seconds, not by
// timeout.
func TestFibChurnScalesLinearly(t *testing.T) {
	if testing.Short() {
		t.Skip("times FIB churn at two table sizes")
	}
	const small, large, bound = 5000, 40000, 4.0
	// Floor the small figure so timer resolution cannot turn a near-zero
	// denominator into a false failure.
	ratio := func(sm, lg time.Duration) float64 {
		return float64(lg) / float64(max(int(sm), 50))
	}
	for _, fam := range []struct {
		name string
		v6   bool
	}{{"ipv4", false}, {"ipv6", true}} {
		t.Run(fam.name, func(t *testing.T) {
			var si, sd, li, ld time.Duration
			for try := 1; try <= 3; try++ {
				si, sd = fibChurnPerRoute(small, fam.v6)
				li, ld = fibChurnPerRoute(large, fam.v6)
				t.Logf("try %d, per route: insert %v at %d, %v at %d; delete %v at %d, %v at %d",
					try, si, small, li, large, sd, small, ld, large)
				if ratio(si, li) <= bound && ratio(sd, ld) <= bound {
					return
				}
			}
			for _, c := range []struct {
				op     string
				sm, lg time.Duration
			}{{"insert", si, li}, {"delete", sd, ld}} {
				if r := ratio(c.sm, c.lg); r > bound {
					t.Errorf("FIB %s cost per route grew %.1fx from %d to %d routes (%v -> %v): "+
						"it scales with the table size, not with the change", c.op, r, small, large, c.sm, c.lg)
				}
			}
		})
	}
}

// BenchmarkFibChurn measures one insert plus one delete against a table that
// already holds `size` routes, so ns/op is the cost a single BGP update pays
// at that table size. Compare sizes: the figures should be close.
//
//	go test ./internal/dataplane -run '^$' -bench FibChurn
func BenchmarkFibChurn(b *testing.B) {
	for _, size := range []int{10000, 200000, 1000000} {
		b.Run(fmt.Sprintf("ipv4/%d", size), func(b *testing.B) {
			f := newV4Fib(0)
			f.Insert(uint32(32)<<24, 3, 3)
			for i := 0; i < size; i++ {
				f.Insert(uint32(32)<<24+uint32(i)<<8, 24, 2)
			}
			if f.Routes() != size+1 {
				b.Fatalf("table holds %d routes, want %d", f.Routes(), size+1)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				p := uint32(32)<<24 + uint32(size+i%size)<<8 // outside the preloaded set
				f.Insert(p, 24, 2)
				f.Delete(p, 24)
			}
		})
		b.Run(fmt.Sprintf("ipv6/%d", size), func(b *testing.B) {
			f := newV6Fib(0)
			f.Insert(ip6(0x2a, 0x0b), 16, 3)
			for i := 0; i < size; i++ {
				f.Insert(fibScaleV6(i), 48, 2)
			}
			if f.Routes() != size+1 {
				b.Fatalf("table holds %d routes, want %d", f.Routes(), size+1)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				p := fibScaleV6(size + i%size)
				f.Insert(p, 48, 2)
				f.Delete(p, 48)
			}
		})
	}
}
