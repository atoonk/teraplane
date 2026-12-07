package dataplane

import (
	"math/rand"
	"testing"
)

func ip6(bytes ...byte) IP6 {
	var a IP6
	copy(a[:], bytes)
	return a
}

// TestFib6LPMBasics: overlapping v6 prefixes, default route, delete cover.
func TestFib6LPMBasics(t *testing.T) {
	f := newV6Fib(0)
	def := ip6()
	p8 := ip6(0x20)                    // 2000::/8
	p32 := ip6(0x20, 0x01, 0x0d, 0xb8) // 2001:db8::/32
	p64 := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	p64[6] = 0xaa
	host := p64
	host[15] = 0x07
	f.Insert(def, 0, 1)
	f.Insert(p8, 8, 2)
	f.Insert(p32, 32, 3)
	f.Insert(p64, 64, 4)
	f.Insert(host, 128, 5)

	probe := func(a IP6, want uint32) {
		t.Helper()
		if got := f.Lookup(&a); got != want {
			t.Fatalf("lookup %x = %d, want %d", a, got, want)
		}
	}
	probe(ip6(0x20, 0xaa), 2) // 20aa:: -> 2000::/8
	probe(ip6(0x40), 1)       // 4000:: -> default (0x40 outside 2000::/8)
	probe(p32, 3)             // 2001:db8:: -> /32
	probe(p64, 4)             // .../64
	probe(host, 5)            // exact host
	other := p64
	other[15] = 0x09
	probe(other, 4) // sibling of host -> /64

	f.Delete(host, 128)
	probe(host, 4) // falls back to /64
	f.Delete(p64, 64)
	probe(p64, 3) // -> /32
	f.Delete(p32, 32)
	probe(p32, 2) // -> /8
}

// TestFib6Differential: random ops vs a brute-force reference.
func TestFib6Differential(t *testing.T) {
	rng := rand.New(rand.NewSource(13))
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
	randIP := func() IP6 {
		var a IP6
		rng.Read(a[:])
		return a
	}
	for op := 0; op < 3000; op++ {
		if len(installed) == 0 || rng.Intn(3) > 0 {
			// bias toward shorter prefixes so plies stay shallow-ish
			l := uint8([]int{0, 8, 16, 24, 32, 48, 64, 96, 128}[rng.Intn(9)])
			p := mask6(randIP(), l)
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
			var dst IP6
			if len(installed) > 0 && k%2 == 0 {
				r := installed[rng.Intn(len(installed))]
				dst = r.p
				if r.l < 128 {
					dst[15] ^= byte(rng.Intn(256)) // perturb host bits
				}
			} else {
				dst = randIP()
			}
			if got, want := f.Lookup(&dst), reflookup(dst); got != want {
				t.Fatalf("op %d: lookup %x = %d, want %d", op, dst, got, want)
			}
		}
	}
}
