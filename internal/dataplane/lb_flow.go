package dataplane

// Per-worker flow-affinity cache for the L4 load balancer (docs/DESIGN-LB.md,
// P1). It pins an established flow to the backend it first chose, so that flow
// keeps landing on the same backend even after the Maglev table is rebuilt
// (a backend added, removed, or reweighted). New flows are not in the cache and
// spread via the table; the residual ~1/N of established flows that Maglev would
// otherwise move are held in place here.
//
// Structure: a direct-mapped hash table, indexed by the flow hash modulo a
// power-of-two capacity, one entry per slot. The full 5-tuple key is stored so
// a slot collision is a clean miss (re-resolve via the table), never a wrong
// pin. Collisions simply overwrite — an approximate LRU by recency, bounded and
// lock-free (each flow's packets land on one worker via RSS, so no cross-worker
// sharing is needed).
//
// The cached value is the backend's ADDRESS (a stable identity), not its slice
// index (which shifts when the set changes). On a hit the address is re-checked
// against the VIP's current live backends (check-on-use): still present -> serve
// it (a drained weight-0 backend stays present, so its pins survive); gone
// (removed/failed) -> treat as a miss and migrate to a table-chosen backend.

// lbFlowCacheSize is the per-worker cache capacity (a power of two). ~64K entries
// at ~24 B each is ~1.5 MB per worker.
const lbFlowCacheSize = 1 << 16

// lbFlowKey is a flow's 5-tuple as the client-to-VIP packet presents it.
type lbFlowKey struct {
	srcA  uint32
	dstA  uint32
	srcP  uint16
	dstP  uint16
	proto uint8
}

type lbFlowEntry struct {
	key     lbFlowKey
	backend uint32 // backend ADDRESS (stable identity); valid only when set != means occupied
	valid   bool
}

// flowCache is a fixed-size direct-mapped flow-affinity table.
type flowCache struct {
	mask uint32
	ents []lbFlowEntry
}

// newFlowCache allocates a cache of size slots (rounded to a power of two).
func newFlowCache(size uint32) *flowCache {
	n := uint32(1)
	for n < size {
		n <<= 1
	}
	return &flowCache{mask: n - 1, ents: make([]lbFlowEntry, n)}
}

// lookup returns the pinned backend address for a flow, or ok=false on a miss.
// h is the flow hash (the same one used to index the Maglev table).
func (c *flowCache) lookup(k lbFlowKey, h uint32) (uint32, bool) {
	e := &c.ents[h&c.mask]
	if e.valid && e.key == k {
		return e.backend, true
	}
	return 0, false
}

// insert pins a flow to a backend address, overwriting whatever shared the slot.
func (c *flowCache) insert(k lbFlowKey, h uint32, backend uint32) {
	e := &c.ents[h&c.mask]
	e.key = k
	e.backend = backend
	e.valid = true
}

// --- IPv6 twin --------------------------------------------------------------

type lbFlowKey6 struct {
	srcA  IP6
	dstA  IP6
	srcP  uint16
	dstP  uint16
	proto uint8
}

type lbFlowEntry6 struct {
	key     lbFlowKey6
	backend IP6
	valid   bool
}

type flowCache6 struct {
	mask uint32
	ents []lbFlowEntry6
}

func newFlowCache6(size uint32) *flowCache6 {
	n := uint32(1)
	for n < size {
		n <<= 1
	}
	return &flowCache6{mask: n - 1, ents: make([]lbFlowEntry6, n)}
}

func (c *flowCache6) lookup(k lbFlowKey6, h uint32) (IP6, bool) {
	e := &c.ents[h&c.mask]
	if e.valid && e.key == k {
		return e.backend, true
	}
	return IP6{}, false
}

func (c *flowCache6) insert(k lbFlowKey6, h uint32, backend IP6) {
	e := &c.ents[h&c.mask]
	e.key = k
	e.backend = backend
	e.valid = true
}
