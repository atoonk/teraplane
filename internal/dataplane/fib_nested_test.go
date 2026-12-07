package dataplane

import (
	"math/rand"
	"testing"
	"time"
)

// The differential tests in fib_test.go and fib6_test.go draw prefixes from
// the whole address space, so a deleted route almost never has a
// more-specific under it or a cover above it. These draw every prefix from
// inside one /8 (one /16 for IPv6), so most deletes happen in the middle of
// a stack of nested routes, and every lookup is checked against the
// brute-force reference.

func TestFibDifferentialNested(t *testing.T) {
	for seed := int64(1); seed <= 6; seed++ {
		rng := rand.New(rand.NewSource(seed))
		f := newV4Fib(0)
		ref := &refFib{routes: map[v4key]uint32{}}
		type route struct {
			p uint32
			l uint8
		}
		var installed []route
		const base = uint32(10) << 24
		for op := 0; op < 6000; op++ {
			if len(installed) == 0 || rng.Intn(2) == 0 {
				l := uint8(8 + rng.Intn(25)) // /8../32, all inside 10/8
				p := (base | rng.Uint32()&0x00ffffff) & plenMask(l)
				// cluster: most prefixes in a few /16s so they nest deeply
				if rng.Intn(4) > 0 {
					p = (base | uint32(rng.Intn(4))<<16 | rng.Uint32()&0xffff) & plenMask(l)
				}
				adj := uint32(rng.Intn(1000) + 1)
				f.Insert(p, l, adj)
				ref.insert(p, l, adj)
				installed = append(installed, route{p, l})
			} else {
				i := rng.Intn(len(installed))
				r := installed[i]
				f.Delete(r.p, r.l)
				ref.delete(r.p, r.l)
				installed = append(installed[:i], installed[i+1:]...)
			}
			for k := 0; k < 8; k++ {
				dst := base | uint32(rng.Intn(4))<<16 | rng.Uint32()&0xffff
				if len(installed) > 0 && k%2 == 0 {
					r := installed[rng.Intn(len(installed))]
					dst = r.p | (rng.Uint32() &^ plenMask(r.l))
				}
				if got, want := f.Lookup(dst), ref.lookup(dst); got != want {
					t.Fatalf("seed %d op %d: lookup %08x = %d, want %d", seed, op, dst, got, want)
				}
			}
		}
	}
}

func TestFib6DifferentialNested(t *testing.T) {
	for seed := int64(1); seed <= 6; seed++ {
		rng := rand.New(rand.NewSource(seed))
		f := newV6Fib(0)
		ref := map[v6key]uint32{}
		reflookup := func(dst IP6) uint32 {
			for l := 128; l >= 0; l-- {
				if adj, ok := ref[v6key{mask6(dst, uint8(l)), uint8(l)}]; ok {
					return adj
				}
			}
			return 0
		}
		type route struct {
			p IP6
			l uint8
		}
		var installed []route
		addr := func() IP6 { // inside 2a0b::/16, mostly within four /32s
			var a IP6
			rng.Read(a[:])
			a[0], a[1] = 0x2a, 0x0b
			if rng.Intn(4) > 0 {
				a[2], a[3] = 0, byte(rng.Intn(4))
			}
			return a
		}
		lens := []int{16, 20, 24, 28, 32, 36, 40, 44, 48, 56, 64, 96, 128}
		for op := 0; op < 4000; op++ {
			if len(installed) == 0 || rng.Intn(2) == 0 {
				l := uint8(lens[rng.Intn(len(lens))])
				p := mask6(addr(), l)
				adj := uint32(rng.Intn(500) + 1)
				f.Insert(p, l, adj)
				ref[v6key{p, l}] = adj
				installed = append(installed, route{p, l})
			} else {
				i := rng.Intn(len(installed))
				r := installed[i]
				f.Delete(r.p, r.l)
				delete(ref, v6key{r.p, r.l})
				installed = append(installed[:i], installed[i+1:]...)
			}
			for k := 0; k < 6; k++ {
				dst := addr()
				if len(installed) > 0 && k%2 == 0 {
					r := installed[rng.Intn(len(installed))]
					dst = r.p
					for b := int(r.l+7) / 8; b < 16; b++ {
						dst[b] = byte(rng.Intn(256))
					}
				}
				if got, want := f.Lookup(&dst), reflookup(dst); got != want {
					t.Fatalf("seed %d op %d: lookup %x = %d, want %d", seed, op, dst, got, want)
				}
			}
		}
	}
}

// TestFibWithdrawFullTable: withdrawing a transit table must cost time
// proportional to the table, not to its square. A delete used to scan every
// installed route to re-push the more-specifics under it, so withdrawing
// 200,000 routes took minutes, on a worker, with the engine lock held: no
// forwarding on that worker, and BGP sessions whose packets it carried ran
// out their hold timers.
func TestFibWithdrawFullTable(t *testing.T) {
	const n = 200000
	f4 := newV4Fib(0)
	f6 := newV6Fib(0)
	for i := 0; i < n; i++ {
		f4.Insert(uint32(60)<<24+uint32(i)<<8, 24, 2)
		f6.Insert(fibScaleV6(i), 48, 2)
	}
	f4.Insert(uint32(60)<<24, 8, 3) // a cover under all of them
	if f4.Routes() != n+1 || f6.Routes() != n {
		t.Fatalf("tables hold v4 %d, v6 %d routes; want %d and %d", f4.Routes(), f6.Routes(), n+1, n)
	}
	start := time.Now()
	for i := 0; i < n; i++ {
		f4.Delete(uint32(60)<<24+uint32(i)<<8, 24)
		f6.Delete(fibScaleV6(i), 48)
	}
	if el := time.Since(start); el > 20*time.Second {
		t.Fatalf("withdrawing %d IPv4 + %d IPv6 routes took %v", n, n, el)
	} else {
		t.Logf("withdrew %d IPv4 + %d IPv6 routes in %v", n, n, el)
	}
	if got := f4.Lookup(uint32(60)<<24 + 5<<8 + 1); got != 3 {
		t.Fatalf("after the withdrawal 60.0.5.1 resolves to %d, want the /8 cover (3)", got)
	}
	if f4.Routes() != 1 || f6.Routes() != 0 {
		t.Fatalf("routes left: v4 %d, v6 %d", f4.Routes(), f6.Routes())
	}
}
