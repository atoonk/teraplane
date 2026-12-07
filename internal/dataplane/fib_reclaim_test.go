package dataplane

import (
	"math/rand"
	"testing"
)

// A route's plies are given back when the route goes. They used not to be: a
// delete emptied the slots and left the plies standing, so a table kept the
// memory of every route it had ever held (see plyPool).

// auditPlies checks the structure of a trie's ply pool:
//
//   - every ply a leaf points at exists, and is pointed at once;
//   - the plies in use are exactly the ones reachable from the root;
//   - a free index holds no ply;
//   - no ply in use is one its parent slot could replace (ply.inherited): that
//     is a ply reclaim should have folded away.
func auditPlies(t testing.TB, what string, pp *plyPool, root []uint32) {
	t.Helper()
	seen := make(map[uint32]bool)
	var walk func(leaves []uint32, parentMax uint8)
	walk = func(leaves []uint32, parentMax uint8) {
		for i, l := range leaves {
			if l&1 == 0 {
				continue
			}
			idx := l >> 1
			if int(idx) >= len(pp.plies) || pp.plies[idx] == nil {
				t.Fatalf("%s: slot %d points at ply %d, which is not there", what, i, idx)
			}
			if seen[idx] {
				t.Fatalf("%s: ply %d is pointed at twice", what, idx)
			}
			seen[idx] = true
			p := pp.plies[idx]
			if _, _, ok := p.inherited(parentMax); ok {
				t.Fatalf("%s: ply %d (under a /%d-level slot) holds no route of its own and was not reclaimed", what, idx, parentMax)
			}
			walk(p.leaves[:], parentMax+8)
		}
	}
	walk(root, 16)
	if len(seen) != pp.livePlies() {
		t.Fatalf("%s: %d plies reachable, %d in use", what, len(seen), pp.livePlies())
	}
	for _, idx := range pp.freePlies {
		if pp.plies[idx] != nil {
			t.Fatalf("%s: free index %d still holds a ply", what, idx)
		}
	}
}

func rootEmpty(leaves []uint32, plens []uint8) (int, bool) {
	for i := range leaves {
		if leaves[i] != leafEmpty || plens[i] != 0 {
			return i, false
		}
	}
	return 0, true
}

// TestFibGivesPliesBack: load a table, withdraw it, and the trie is the empty
// trie again. The orders differ on purpose: most-specific first empties plies
// from the bottom, covers first leaves them full of nothing until their last
// route goes.
func TestFibGivesPliesBack(t *testing.T) {
	type r4 struct {
		p uint32
		l uint8
	}
	var routes []r4
	routes = append(routes, r4{0, 0}, r4{uint32(60) << 24, 8}, r4{uint32(60)<<24 | 3<<16, 16})
	for i := 0; i < 3000; i++ {
		base := uint32(60)<<24 | uint32(i)<<8
		routes = append(routes, r4{base, 24})
		if i%3 == 0 {
			routes = append(routes, r4{base | 0x80, 25}, r4{base | 7, 32})
		}
		if i%7 == 0 {
			routes = append(routes, r4{base &^ 0xfff, 20})
		}
	}
	orders := map[string]func(rng *rand.Rand, n int) []int{
		"as loaded": func(_ *rand.Rand, n int) []int { return seqOrder(n, false) },
		"reversed":  func(_ *rand.Rand, n int) []int { return seqOrder(n, true) },
		"shuffled":  func(rng *rand.Rand, n int) []int { return rng.Perm(n) },
	}
	for name, order := range orders {
		t.Run("ipv4 "+name, func(t *testing.T) {
			f := newV4Fib(0)
			for _, r := range routes {
				f.Insert(r.p, r.l, 2)
			}
			auditPlies(t, "loaded", &f.plyPool, f.rootLeaves)
			if f.livePlies() == 0 {
				t.Fatal("the loaded table uses no plies: the test proves nothing")
			}
			for _, i := range order(rand.New(rand.NewSource(1)), len(routes)) {
				f.Delete(routes[i].p, routes[i].l)
			}
			if f.Routes() != 0 {
				t.Fatalf("%d routes left", f.Routes())
			}
			if n := f.livePlies(); n != 0 || f.plies != nil {
				t.Fatalf("an empty table holds %d plies in use, %d allocated", n, len(f.plies))
			}
			if i, ok := rootEmpty(f.rootLeaves, f.rootPlens); !ok {
				t.Fatalf("root slot %d is not empty: leaf %#x plen %d", i, f.rootLeaves[i], f.rootPlens[i])
			}
		})
	}

	type r6 struct {
		p IP6
		l uint8
	}
	var routes6 []r6
	routes6 = append(routes6, r6{IP6{}, 0}, r6{ip6(0x2a, 0x0b), 16}, r6{ip6(0x2a, 0x0b, 0, 1), 32})
	for i := 0; i < 2000; i++ {
		p := fibScaleV6(i)
		routes6 = append(routes6, r6{p, 48})
		if i%3 == 0 {
			h := p
			h[6], h[15] = 1, byte(i)
			routes6 = append(routes6, r6{mask6(h, 64), 64}, r6{h, 128})
		}
		if i%7 == 0 {
			routes6 = append(routes6, r6{mask6(p, 44), 44})
		}
	}
	for name, order := range orders {
		t.Run("ipv6 "+name, func(t *testing.T) {
			f := newV6Fib(0)
			for _, r := range routes6 {
				f.Insert(r.p, r.l, 2)
			}
			auditPlies(t, "loaded", &f.plyPool, f.rootLeaves)
			if f.livePlies() == 0 {
				t.Fatal("the loaded table uses no plies: the test proves nothing")
			}
			for _, i := range order(rand.New(rand.NewSource(1)), len(routes6)) {
				f.Delete(routes6[i].p, routes6[i].l)
			}
			if f.Routes() != 0 {
				t.Fatalf("%d routes left", f.Routes())
			}
			if n := f.livePlies(); n != 0 || f.plies != nil {
				t.Fatalf("an empty table holds %d plies in use, %d allocated", n, len(f.plies))
			}
			if i, ok := rootEmpty(f.rootLeaves, f.rootPlens); !ok {
				t.Fatalf("root slot %d is not empty: leaf %#x plen %d", i, f.rootLeaves[i], f.rootPlens[i])
			}
		})
	}
}

func seqOrder(n int, reverse bool) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
		if reverse {
			out[i] = n - 1 - i
		}
	}
	return out
}

// TestFibHostRouteChurnHoldsLivePliesOnly: host routes come and go (ARP and ND
// entries, /32s from a peer), each in a different /24 or with a different
// interface ID. The trie holds plies for the ones that are there, however many
// have been through it.
func TestFibHostRouteChurnHoldsLivePliesOnly(t *testing.T) {
	const live, churned = 200, 20000
	t.Run("ipv4", func(t *testing.T) {
		f := newV4Fib(0)
		f.Insert(uint32(100)<<24, 8, 9) // the connected route the hosts sit under
		host := func(i int) uint32 { return uint32(100)<<24 | uint32(i)<<8 | 1 }
		for i := 0; i < churned; i++ {
			f.Insert(host(i), 32, 2)
			if i >= live {
				f.Delete(host(i-live), 32)
			}
		}
		auditPlies(t, "after churn", &f.plyPool, f.rootLeaves)
		// a /32 owns at most two plies
		if n := f.livePlies(); n > 2*live {
			t.Fatalf("%d host routes live after %d churned, and the trie holds %d plies (at most %d are theirs)", live, churned, n, 2*live)
		}
		if n := len(f.plies); n > 2*live+2 {
			t.Fatalf("the ply index grew to %d for %d live host routes", n, live)
		}
		if got := f.Lookup(host(3)); got != 9 {
			t.Fatalf("a departed host resolves to %d, want its cover (9)", got)
		}
		if got := f.Lookup(host(churned - 1)); got != 2 {
			t.Fatalf("a live host resolves to %d, want 2", got)
		}
	})
	t.Run("ipv6", func(t *testing.T) {
		f := newV6Fib(0)
		net := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 1)
		f.Insert(net, 64, 9)
		host := func(i int) IP6 {
			x := uint64(i+1) * 0x9E3779B97F4A7C15
			a := net
			for b := 0; b < 8; b++ {
				a[8+b] = byte(x >> (8 * b))
			}
			return a
		}
		for i := 0; i < churned; i++ {
			f.Insert(host(i), 128, 2)
			if i >= live {
				f.Delete(host(i-live), 128)
			}
		}
		auditPlies(t, "after churn", &f.plyPool, f.rootLeaves)
		// a /128 owns at most fourteen plies
		if n := f.livePlies(); n > 14*live {
			t.Fatalf("%d host routes live after %d churned, and the trie holds %d plies (at most %d are theirs)", live, churned, n, 14*live)
		}
		if n := len(f.plies); n > 14*live+14 {
			t.Fatalf("the ply index grew to %d for %d live host routes", n, live)
		}
		gone, here := host(3), host(churned-1)
		if got := f.Lookup(&gone); got != 9 {
			t.Fatalf("a departed host resolves to %d, want its cover (9)", got)
		}
		if got := f.Lookup(&here); got != 2 {
			t.Fatalf("a live host resolves to %d, want 2", got)
		}
	})
}

// TestFibReclaimDifferential is the nested differential test (fib_nested_test.go)
// leaning on deletes, with the ply structure audited as it goes: reclaim folds
// plies back into their parents, and a fold that kept the wrong leaf or the
// wrong owner length would show up as a wrong lookup now or after a later
// insert under it.
func TestFibReclaimDifferential(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		for seed := int64(1); seed <= 8; seed++ {
			rng := rand.New(rand.NewSource(seed))
			f := newV4Fib(0)
			ref := &refFib{routes: map[v4key]uint32{}}
			type route struct {
				p uint32
				l uint8
			}
			var installed []route
			const base = uint32(10) << 24
			probe := func(op int) {
				for k := 0; k < 8; k++ {
					dst := base | uint32(rng.Intn(3))<<16 | rng.Uint32()&0xffff
					if len(installed) > 0 && k%2 == 0 {
						r := installed[rng.Intn(len(installed))]
						dst = r.p | (rng.Uint32() &^ plenMask(r.l))
					}
					if got, want := f.Lookup(dst), ref.lookup(dst); got != want {
						t.Fatalf("seed %d op %d: lookup %08x = %d, want %d", seed, op, dst, got, want)
					}
				}
			}
			for op := 0; op < 8000; op++ {
				// phases: grow, then shrink to nothing, and again
				grow := (op/1000)%2 == 0
				if len(installed) == 0 || (grow && rng.Intn(4) > 0) || (!grow && rng.Intn(4) == 0) {
					l := uint8(6 + rng.Intn(27)) // /6../32
					// few adjacencies and few /16s: neighbours with one next hop,
					// which is what a fold must not mistake for one route
					p := (base | uint32(rng.Intn(3))<<16 | rng.Uint32()&0xffff) & plenMask(l)
					adj := uint32(rng.Intn(3) + 1)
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
				probe(op)
				if op%50 == 0 {
					auditPlies(t, "ipv4", &f.plyPool, f.rootLeaves)
				}
			}
			for _, r := range installed {
				f.Delete(r.p, r.l)
			}
			if f.Routes() != 0 || f.livePlies() != 0 {
				t.Fatalf("seed %d: emptied table holds %d routes, %d plies", seed, f.Routes(), f.livePlies())
			}
			if i, ok := rootEmpty(f.rootLeaves, f.rootPlens); !ok {
				t.Fatalf("seed %d: root slot %d is not empty", seed, i)
			}
		}
	})
	t.Run("ipv6", func(t *testing.T) {
		for seed := int64(1); seed <= 8; seed++ {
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
			addr := func() IP6 { // inside 2a0b::/16, mostly sharing long stems so plies stack deep
				var a IP6
				a[0], a[1] = 0x2a, 0x0b
				for b := 2; b < 16; b++ {
					if rng.Intn(3) == 0 {
						a[b] = byte(rng.Intn(3))
					}
				}
				return a
			}
			lens := []int{12, 16, 17, 20, 24, 25, 32, 33, 40, 47, 48, 56, 64, 65, 96, 120, 127, 128}
			for op := 0; op < 6000; op++ {
				grow := (op/1000)%2 == 0
				if len(installed) == 0 || (grow && rng.Intn(4) > 0) || (!grow && rng.Intn(4) == 0) {
					l := uint8(lens[rng.Intn(len(lens))])
					p := mask6(addr(), l)
					adj := uint32(rng.Intn(3) + 1)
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
					if adj, plen := f.LookupPlen(&dst); adj != reflookup(dst) || (adj != 0 && ref[v6key{mask6(dst, plen), plen}] != adj) {
						t.Fatalf("seed %d op %d: LookupPlen %x = adj %d /%d, which is not the route that matches", seed, op, dst, adj, plen)
					}
				}
				if op%50 == 0 {
					auditPlies(t, "ipv6", &f.plyPool, f.rootLeaves)
				}
			}
			for _, r := range installed {
				f.Delete(r.p, r.l)
			}
			if f.Routes() != 0 || f.livePlies() != 0 {
				t.Fatalf("seed %d: emptied table holds %d routes, %d plies", seed, f.Routes(), f.livePlies())
			}
			if i, ok := rootEmpty(f.rootLeaves, f.rootPlens); !ok {
				t.Fatalf("seed %d: root slot %d is not empty", seed, i)
			}
		}
	})
}
