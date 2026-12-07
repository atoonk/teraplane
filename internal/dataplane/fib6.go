package dataplane

// IPv6 forwarding tables: the second family in the model established in
// fib.go / docs/DESIGN-FIB.md. Same conventions — instances, external
// FibID vs dense internal index, per-interface binding array, results in
// the shared adjacency pool — different key and stride.
//
// The trie is 16-8-8-...-8: a 65536-slot root ply on the first two bytes,
// then one 256-slot ply per subsequent byte (max depth 15 levels for a
// /128). Real IPv6 tables are /48../64-heavy, costing 5-7 loads; host
// routes (/128, from ND glean) cost up to 15 — acceptable for a rare-path
// result that is then cached in the FIB itself. Leaf encoding, leaf-push
// insert, and exact-plen delete/re-cover match the IPv4 trie.

type IP6 = [16]byte

type v6key struct {
	prefix IP6 // masked
	plen   uint8
}

// V6Fib is one IPv6 forwarding table instance.
type V6Fib struct {
	ID FibID

	rootLeaves []uint32 // 65536 slots on bytes 0-1
	rootPlens  []uint8
	plyPool    // 256-slot plies for bytes 2..15

	routes map[v6key]uint32 // control-plane store

	gleaned       map[IP6]struct{} // the /128s the glean path installed; see V4Fib.gleaned
	maxHostRoutes int
}

// hostRoutes is the number of glean host routes in the table.
func (f *V6Fib) hostRoutes() int { return len(f.gleaned) }

func newV6Fib(id FibID) *V6Fib {
	return &V6Fib{
		ID:            id,
		rootLeaves:    make([]uint32, 1<<16),
		rootPlens:     make([]uint8, 1<<16),
		routes:        make(map[v6key]uint32),
		gleaned:       make(map[IP6]struct{}),
		maxHostRoutes: 16384,
	}
}

// Lookup: longest-prefix match, 1 + ceil((plen-16)/8) loads.
func (f *V6Fib) Lookup(dst *IP6) uint32 {
	l := f.rootLeaves[uint32(dst[0])<<8|uint32(dst[1])]
	if l&1 == 0 {
		return l >> 1
	}
	return f.lookupPlies(dst, l)
}

// LookupPlen is Lookup plus the length of the prefix that matched (see the
// IPv4 twin). plen is meaningless when adj is 0.
func (f *V6Fib) LookupPlen(dst *IP6) (adj uint32, plen uint8) {
	i := uint32(dst[0])<<8 | uint32(dst[1])
	l := f.rootLeaves[i]
	if l&1 == 0 {
		return l >> 1, f.rootPlens[i]
	}
	for lvl := 2; lvl < 16; lvl++ {
		p := f.plies[l>>1]
		l = p.leaves[dst[lvl]]
		if l&1 == 0 {
			return l >> 1, p.plens[dst[lvl]]
		}
	}
	return l >> 1, 128
}

func (f *V6Fib) lookupPlies(dst *IP6, l uint32) uint32 {
	for lvl := 2; lvl < 16; lvl++ {
		l = f.plies[l>>1].leaves[dst[lvl]]
		if l&1 == 0 {
			return l >> 1
		}
	}
	return l >> 1
}

func mask6(prefix IP6, plen uint8) IP6 {
	var out IP6
	full := int(plen) / 8
	copy(out[:full], prefix[:full])
	if full < 16 && plen%8 != 0 {
		out[full] = prefix[full] & (0xff << (8 - plen%8))
	}
	return out
}

// Insert installs prefix/plen -> adjacency (replacing an exact match).
func (f *V6Fib) Insert(prefix IP6, plen uint8, adj uint32) {
	prefix = mask6(prefix, plen)
	if plen == 128 {
		delete(f.gleaned, prefix)
	}
	f.routes[v6key{prefix, plen}] = adj
	f.set(prefix, plen, adj)
}

// Delete removes the exact route; its range falls back to the best cover.
func (f *V6Fib) Delete(prefix IP6, plen uint8) {
	prefix = mask6(prefix, plen)
	k := v6key{prefix, plen}
	if _, ok := f.routes[k]; !ok {
		return
	}
	delete(f.routes, k)
	if plen == 128 {
		delete(f.gleaned, prefix)
	}
	if len(f.routes) == 0 {
		f.routes = make(map[v6key]uint32) // an emptied map keeps its buckets; see V4Fib.Delete
	}
	coverAdj, coverPlen := uint32(0), uint8(0)
	for l := int(plen) - 1; l >= 0; l-- {
		if adj, ok := f.routes[v6key{mask6(prefix, uint8(l)), uint8(l)}]; ok {
			coverAdj, coverPlen = adj, uint8(l)
			break
		}
	}
	// As in V4Fib.Delete: clear and pushRange never touch a more-specific
	// route's slots, so there is nothing under the range to re-push.
	f.clear(prefix, plen)
	if coverAdj != 0 {
		f.pushRange(prefix, plen, coverAdj, coverPlen)
	}
	if plen > 16 {
		f.reclaim(prefix, plen)
	}
}

// reclaim is V4Fib.reclaim for the deeper trie: it records the slots that lead
// down to the deleted prefix's own level, then folds each ply back into the
// slot above it, deepest first, until one still holds something of its own.
// A /128 host route owns up to fourteen plies; without this every ND entry
// that ever resolved left them behind.
func (f *V6Fib) reclaim(prefix IP6, plen uint8) {
	type hop struct {
		leaves []uint32 // the parent level's slots
		plens  []uint8
		i      int   // the slot in it that points at the ply
		max    uint8 // the longest prefix the parent level resolves
	}
	var path [14]hop
	n := 0
	leaves, plens := f.rootLeaves, f.rootPlens
	idx := int(prefix[0])<<8 | int(prefix[1])
	parentMax := uint8(16)
	for lvl := 2; lvl < 16; lvl++ {
		if leaves[idx]&1 == 0 {
			break
		}
		path[n] = hop{leaves, plens, idx, parentMax}
		n++
		p := f.plies[leaves[idx]>>1]
		leaves, plens = p.leaves[:], p.plens[:]
		levelMax := uint8(16 + 8*(lvl-1))
		if plen <= levelMax {
			break
		}
		idx, parentMax = int(prefix[lvl]), levelMax
	}
	for n--; n >= 0; n-- {
		h := path[n]
		pi := h.leaves[h.i] >> 1
		leaf, pl, ok := f.plies[pi].inherited(h.max)
		if !ok {
			return
		}
		h.leaves[h.i], h.plens[h.i] = leaf, pl
		f.freePly(pi)
	}
}

// walk6 visits the slots covered by prefix/plen at its natural level.
// Levels: root covers bytes 0-1 (plen <= 16); level n (2..15) covers byte
// n (plen <= 16+8*(n-1)).
func (f *V6Fib) walk6(prefix IP6, plen uint8, fn func(leaves []uint32, plens []uint8, i int)) {
	if plen <= 16 {
		base := int(prefix[0])<<8 | int(prefix[1])
		n := 1 << (16 - plen)
		for i := 0; i < n; i++ {
			fn(f.rootLeaves, f.rootPlens, base+i)
		}
		return
	}
	// descend to the ply that holds this prefix's final level
	leaves, plens := f.rootLeaves, f.rootPlens
	idx := int(prefix[0])<<8 | int(prefix[1])
	lvl := 2
	for {
		levelMax := uint8(16 + 8*(lvl-1)) // deepest plen this level resolves
		p := f.child6(leaves, plens, idx)
		leaves, plens = p.leaves[:], p.plens[:]
		if plen <= levelMax {
			base := int(prefix[lvl] >> (levelMax - plen))
			base <<= (levelMax - plen)
			n := 1 << (levelMax - plen)
			for i := 0; i < n; i++ {
				fn(leaves, plens, base+i)
			}
			return
		}
		idx = int(prefix[lvl])
		lvl++
	}
}

// child6 mirrors childPly for the v6 ply set.
func (f *V6Fib) child6(leaves []uint32, plens []uint8, i int) *ply {
	if leaves[i]&1 == 1 {
		return f.plies[leaves[i]>>1]
	}
	idx, p := f.allocPly()
	if leaves[i] != leafEmpty {
		for j := 0; j < 256; j++ {
			p.leaves[j] = leaves[i]
			p.plens[j] = plens[i]
		}
	}
	leaves[i] = leafPly(idx)
	plens[i] = 0
	return p
}

func (f *V6Fib) set(prefix IP6, plen uint8, adj uint32) {
	f.walk6(prefix, plen, func(leaves []uint32, plens []uint8, i int) {
		if plens[i] <= plen || leaves[i] == leafEmpty {
			if leaves[i]&1 == 1 {
				f.cover6(leaves[i]>>1, adj, plen)
			} else {
				leaves[i] = leafAdj(adj)
				plens[i] = plen
			}
		}
	})
}

func (f *V6Fib) clear(prefix IP6, plen uint8) {
	f.walk6(prefix, plen, func(leaves []uint32, plens []uint8, i int) {
		if leaves[i]&1 == 1 {
			f.clearExact6(leaves[i]>>1, plen)
		} else if plens[i] == plen {
			leaves[i] = leafEmpty
			plens[i] = 0
		}
	})
}

func (f *V6Fib) clearExact6(plyIdx uint32, plen uint8) {
	p := f.plies[plyIdx]
	for i := 0; i < 256; i++ {
		if p.leaves[i]&1 == 1 {
			f.clearExact6(p.leaves[i]>>1, plen)
		} else if p.plens[i] == plen {
			p.leaves[i] = leafEmpty
			p.plens[i] = 0
		}
	}
}

func (f *V6Fib) pushRange(prefix IP6, plen uint8, adj uint32, coverPlen uint8) {
	f.walk6(prefix, plen, func(leaves []uint32, plens []uint8, i int) {
		if plens[i] <= coverPlen || leaves[i] == leafEmpty {
			if leaves[i]&1 == 1 {
				f.cover6(leaves[i]>>1, adj, coverPlen)
			} else {
				leaves[i] = leafAdj(adj)
				plens[i] = coverPlen
			}
		}
	})
}

func (f *V6Fib) cover6(plyIdx uint32, adj uint32, plen uint8) {
	p := f.plies[plyIdx]
	for i := 0; i < 256; i++ {
		if p.plens[i] <= plen || p.leaves[i] == leafEmpty {
			if p.leaves[i]&1 == 1 {
				f.cover6(p.leaves[i]>>1, adj, plen)
			} else if adj == 0 {
				p.leaves[i] = leafEmpty
				p.plens[i] = 0
			} else {
				p.leaves[i] = leafAdj(adj)
				p.plens[i] = plen
			}
		}
	}
}

// Routes returns the installed route count.
func (f *V6Fib) Routes() int { return len(f.routes) }
