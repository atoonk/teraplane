package dataplane

// The external port space (M1, docs/DESIGN-CGNAT.md §4.5).
//
// The NAT-4 allocator is a `map[uint16]bool` per external address behind ONE
// global mutex, scanned linearly from a rotating cursor. Every session
// creation on every worker serializes on that mutex, and an exhaustion check
// is a 64512-iteration map walk while holding it.
//
// This replaces it with a bitmap per external address, each under its own
// lock. Allocation is a word scan (`bits.TrailingZeros64`, 8 words per 512-port
// block), so exhaustion costs 1008 word loads instead of 64512 map lookups,
// and two workers allocating on different addresses never meet.
//
// The structure is deliberately shaped for the port-block allocation that M3
// adds on top: ports are already grouped into blocks, and a block's bitmap is
// contiguous, so handing a block to a subscriber is a bookkeeping change
// rather than a rewrite.

import (
	"math/bits"
	"sync"
	"sync/atomic"
)

const (
	// cgPortMin is the floor of the dynamic range. Well-known ports are never
	// handed out.
	cgPortMin = 1024
	// cgPortsPerAddr is how many ports one external address contributes.
	cgPortsPerAddr = 65536 - cgPortMin
	// cgPortWords is the bitmap size, in 64-bit words, for one address.
	cgPortWords = (cgPortsPerAddr + 63) / 64

	// cgBlockGrain is the granularity port blocks are allocated on, and it is
	// exactly one word of the port bitmap — 64512 ports is 1008 words, so a
	// grid slot IS a word. A block of S ports is S/64 consecutive words, and
	// "are these ports all free" is a word comparison rather than a bit scan.
	cgBlockGrain = 64
	// cgBlockSlots is the number of grid slots on one external address.
	cgBlockSlots = cgPortsPerAddr / cgBlockGrain
	// cgBlockWords is the bitmap size, in 64-bit words, for the grid.
	cgBlockWords = (cgBlockSlots + 63) / 64
)

// cgAddrPorts is one external address's port bitmap. A set bit means the port
// is in use. Ports are indexed from cgPortMin, so bit 0 is port 1024.
//
// A pool may narrow the usable range (`pool { port-range 20000-40000; }`), most
// often to leave the low ports for something else or to make the arithmetic of
// a fixed ports-per-subscriber allocation come out even. Ports outside the
// configured range are PINNED — their bits are set at construction and never
// counted or released — so the allocator enforces the range without testing it
// on every allocation, and `next` skips them for free.
type cgAddrPorts struct {
	mu     sync.Mutex
	addr   uint32
	used   [cgPortWords]uint64
	n      int    // in-range ports in use (pinned ports are not counted)
	capN   int    // usable ports: hi-lo+1
	lo, hi uint16 // configured range, inclusive
	cursor uint32 // rotating start, so a freed port is not immediately reissued

	// blkUsed marks grid slots owned by some subscriber's port block, under
	// dynamic port-block allocation (nat_block.go). It is separate from `used`
	// because the two answer different questions: `used` is "is this port
	// handed out", blkUsed is "is this 64-port slot spoken for". A block's
	// slots stay claimed while the block is held, even when every port in it
	// is momentarily free.
	//
	// Zero when PBA is off, which is the only cost the feature imposes on
	// deployments that do not use it.
	blkUsed [cgBlockWords]uint64
	blkN    int // slots claimed
	// noBlocks exempts this address from block allocation entirely — see
	// CGPoolSpec.NoBlocks. Immutable after construction, so it is read without
	// the mutex on the allocation path.
	noBlocks bool
	// blkCursor rotates block placement. It cannot share the port cursor:
	// under PBA every allocation goes through nextIn, which never advances
	// that one, so it stays frozen at its construction value and allocBlock
	// would hand a just-released block straight back to the next requester —
	// making block placement predictable and maximising the damage from any
	// release/allocate race.
	blkCursor int
	// group is the pool this address belongs to: the index of the CGPoolSpec
	// that first named it. A rule that lets the port space choose is confined
	// to its own group (cgDetPlan.groups). Immutable after construction.
	group int
	// resv holds the ports a static rule owns on this address (a port-forward,
	// or a UDP port the dataplane itself listens on), by who holds the `used`
	// bit: cgResvOwned when the reservation does, cgResvShared while a mapping
	// that had the port before the reservation was made still does. nil when
	// the address has none, which is what the release path tests.
	resv map[uint16]uint8
}

const (
	cgResvOwned  uint8 = 1 // the `used` bit belongs to the reservation
	cgResvShared uint8 = 2 // a live mapping holds the bit; the reservation inherits it
)

func newCGAddrPorts(addr uint32, lo, hi uint16) *cgAddrPorts {
	if lo < cgPortMin {
		lo = cgPortMin
	}
	if hi < lo {
		hi = lo
	}
	a := &cgAddrPorts{addr: addr, lo: lo, hi: hi, capN: int(hi) - int(lo) + 1}
	a.cursor = uint32(lo) - cgPortMin
	a.pin(cgPortMin, int(lo)-1)
	a.pin(int(hi)+1, 65535)
	return a
}

// pin marks the inclusive port range [from,to] permanently unavailable.
func (a *cgAddrPorts) pin(from, to int) {
	if from < cgPortMin {
		from = cgPortMin
	}
	if to > 65535 {
		to = 65535
	}
	if to < from {
		return
	}
	i0, i1 := from-cgPortMin, to-cgPortMin
	for w := i0 / 64; w <= i1/64; w++ {
		lo, hi := 0, 63
		if w == i0/64 {
			lo = i0 % 64
		}
		if w == i1/64 {
			hi = i1 % 64
		}
		a.used[w] |= (^uint64(0) >> uint(63-(hi-lo))) << uint(lo)
	}
}

// take claims a specific port if free. Used for port preservation (trying to
// keep the subscriber's own source port) and for reserving port-forward ports.
// A port outside the configured range is pinned, so this refuses it without
// needing a bounds test of its own.
func (a *cgAddrPorts) take(port uint16) bool {
	if port < cgPortMin {
		return false
	}
	i := uint32(port) - cgPortMin
	w, b := i/64, uint64(1)<<(i%64)
	if a.used[w]&b != 0 {
		return false
	}
	a.used[w] |= b
	a.n++
	return true
}

// reserve keeps a port out of dynamic allocation for a static rule. Unlike take
// it cannot fail: a port some mapping already holds is reserved all the same,
// and the reservation inherits the bit when that mapping lets go (release). A
// port outside the configured range is pinned already and needs nothing.
//
// The caller holds a.mu, or is the constructor.
func (a *cgAddrPorts) reserve(port uint16) {
	if port < a.lo || port > a.hi {
		return
	}
	if _, ok := a.resv[port]; ok {
		return
	}
	if a.resv == nil {
		a.resv = map[uint16]uint8{}
	}
	if a.take(port) {
		a.resv[port] = cgResvOwned
	} else {
		a.resv[port] = cgResvShared
	}
}

// unreserve gives a reserved port back to dynamic allocation. A port a mapping
// still holds stays with that mapping and is freed by its release as usual.
//
// The caller holds a.mu.
func (a *cgAddrPorts) unreserve(port uint16) {
	state, ok := a.resv[port]
	if !ok {
		return
	}
	delete(a.resv, port)
	if len(a.resv) == 0 {
		a.resv = nil
	}
	if state == cgResvOwned {
		i := uint32(port) - cgPortMin
		a.used[i/64] &^= uint64(1) << (i % 64)
		a.n--
	}
}

// reservedPorts lists the ports reserved on this address. The caller holds a.mu.
func (a *cgAddrPorts) reservedPorts() []uint16 {
	out := make([]uint16, 0, len(a.resv))
	for p := range a.resv {
		out = append(out, p)
	}
	return out
}

// next claims any free port, starting from the rotating cursor. Returns false
// only when the address is genuinely full.
func (a *cgAddrPorts) next() (uint16, bool) {
	if a.n >= a.capN {
		return 0, false
	}
	startWord := a.cursor / 64
	for off := uint32(0); off < cgPortWords; off++ {
		w := (startWord + off) % cgPortWords
		free := ^a.used[w]
		if free == 0 {
			continue
		}
		b := uint32(bits.TrailingZeros64(free))
		i := w*64 + b
		if i >= cgPortsPerAddr {
			continue // the tail of the last word is past the range
		}
		a.used[w] |= 1 << b
		a.n++
		a.cursor = (i + 1) % cgPortsPerAddr
		return uint16(i + cgPortMin), true
	}
	return 0, false
}

// nextIn claims a free port within the inclusive range [lo,hi] — one
// subscriber's deterministic block. Word-at-a-time like next(), masked to the
// block, so a 512-port block is eight word loads at worst.
func (a *cgAddrPorts) nextIn(lo, hi uint16) (uint16, bool) {
	if lo < cgPortMin || hi < lo {
		return 0, false
	}
	i0, i1 := uint32(lo)-cgPortMin, uint32(hi)-cgPortMin
	if i1 >= cgPortsPerAddr {
		i1 = cgPortsPerAddr - 1
	}
	for w := i0 / 64; w <= i1/64; w++ {
		free := ^a.used[w]
		if w == i0/64 {
			free &^= (uint64(1) << (i0 % 64)) - 1
		}
		if w == i1/64 && i1%64 != 63 {
			free &= (uint64(1) << (i1%64 + 1)) - 1
		}
		if free == 0 {
			continue
		}
		b := uint32(bits.TrailingZeros64(free))
		a.used[w] |= 1 << b
		a.n++
		return uint16(w*64 + b + cgPortMin), true
	}
	return 0, false
}

// sealBlocks permanently withdraws every grid slot that holds a pinned or
// reserved port, so a port block can never be handed out overlapping the
// configured port-range boundary or a port-forward's static port.
//
// It is called once, after construction and after port-forward reservations are
// taken, when `used` holds exactly those two things and nothing dynamic yet.
// A slot is all-or-nothing: one reserved port costs its whole 64-port slot.
// That is a few hundred ports lost to a handful of port-forwards, and it buys
// an allocator that never has to test a block against two exception lists.
func (a *cgAddrPorts) sealBlocks() {
	a.mu.Lock()
	defer a.mu.Unlock()
	for w := 0; w < cgBlockSlots; w++ {
		if a.used[w] == 0 {
			continue
		}
		a.blkUsed[w/64] |= 1 << uint(w%64)
		a.blkN++
	}
}

// allocBlock claims `slots` consecutive free grid slots and returns the port
// range they cover. Blocks are placed from a rotating start so a released block
// is not immediately reissued to the next subscriber — the same reasoning as
// the port cursor, one level up.
//
// The caller holds a.mu.
func (a *cgAddrPorts) allocBlock(slots int) (uint16, uint16, bool) {
	if slots <= 0 || slots > cgBlockSlots {
		return 0, 0, false
	}
	start := a.blkCursor % cgBlockSlots
	for off := 0; off < cgBlockSlots; off++ {
		s := (start + off) % cgBlockSlots
		if s+slots > cgBlockSlots {
			continue // a block never wraps the end of the address
		}
		free := true
		for i := s; i < s+slots; i++ {
			if a.blkUsed[i/64]&(1<<uint(i%64)) != 0 {
				free = false
				break
			}
		}
		if !free {
			continue
		}
		for i := s; i < s+slots; i++ {
			a.blkUsed[i/64] |= 1 << uint(i%64)
		}
		a.blkN += slots
		a.blkCursor = (s + slots) % cgBlockSlots
		lo := uint16(s*cgBlockGrain + cgPortMin)
		hi := lo + uint16(slots*cgBlockGrain) - 1
		return lo, hi, true
	}
	return 0, 0, false
}

// freeBlock returns a block's grid slots. Any ports still marked in `used`
// within the range are released with it: the block is only freed when its
// owner has finished, so a lingering bit would otherwise strand the port for
// the lifetime of the process.
//
// The caller holds a.mu.
func (a *cgAddrPorts) freeBlock(lo, hi uint16) {
	if hi < lo || lo < cgPortMin {
		return
	}
	s0 := (int(lo) - cgPortMin) / cgBlockGrain
	s1 := (int(hi) - cgPortMin) / cgBlockGrain
	if s1 >= cgBlockSlots {
		s1 = cgBlockSlots - 1
	}
	for i := s0; i <= s1; i++ {
		if a.blkUsed[i/64]&(1<<uint(i%64)) == 0 {
			continue // already free: a double free is a bug elsewhere
		}
		a.blkUsed[i/64] &^= 1 << uint(i%64)
		a.blkN--
		// The PORT bits are deliberately left alone. Clearing them here looked
		// like tidying up after a block whose ports should already be free, and
		// it is that for a drained subscriber — every bit in the range is
		// already zero, so the clause never fired. It fired only when the block
		// belonged to a subscriber that was still USING it, which is exactly
		// where it must not: it marks live ports free, the per-port allocator
		// hands one out again, and two mappings end up sharing an external
		// address and port. Return traffic goes to the wrong subscriber and the
		// log names the wrong customer.
		//
		// Leaving them set is safe in the other direction. A slot reissued to a
		// new subscriber while an old port in it is still marked used simply
		// looks taken to nextIn, and becomes available when the old mapping dies
		// and releases it normally. A port is never owned twice.
	}
}

func (a *cgAddrPorts) release(port uint16) {
	if port < a.lo || port > a.hi {
		return // pinned: never handed out, and must not be un-pinned
	}
	i := uint32(port) - cgPortMin
	w, b := i/64, uint64(1)<<(i%64)
	if a.used[w]&b == 0 {
		return // already free: a double free is a bug elsewhere, not a panic here
	}
	if a.resv != nil {
		if state, ok := a.resv[port]; ok {
			// The port is reserved. The mapping that held it from before the
			// reservation is gone, so the bit passes to the reservation; a
			// release of a port the reservation already owns is a double free.
			if state == cgResvShared {
				a.resv[port] = cgResvOwned
			}
			return
		}
	}
	a.used[w] &^= b
	a.n--
}

// cgPortSpace is the set of external addresses a NAT program can translate
// behind, and the allocation policy across them.
type cgPortSpace struct {
	addrs []*cgAddrPorts
	byIP  map[uint32]*cgAddrPorts
	// plan is the deterministic policy in force, never nil. It is replaced
	// wholesale by setPlan under the store lock and read without one on the
	// packet path — see cgDetPlan.
	plan atomic.Pointer[cgDetPlan]
	// detRefused counts allocations refused because the external they named is
	// deterministic ground. Counted apart from port exhaustion because the
	// remedy is a config edit, not more addresses.
	detRefused atomic.Uint64
	ngroups    int // pools the space was built from; see cgAddrPorts.group
}

// cgDetPlan is the deterministic assignment and the addresses left over for
// dynamic allocation, as ONE immutable value.
//
// The two have to be published together. A reader that saw a new map with an
// old address list could place a dynamic port inside some subscriber's
// computed block — the one thing deterministic mode promises cannot happen —
// and a reader that saw them the other way round would refuse work it could do.
// One atomic pointer to a value that is never mutated after construction makes
// every reader see a self-consistent pair, and it is also what safely publishes
// the cgDetMap's own fields to a datapath that holds no lock: the store's mutex
// is explicitly not on the packet path (nat_cgstore.go), so the release/acquire
// pair here is the only ordering there is.
type cgDetPlan struct {
	det *cgDetMap      // nil when deterministic mode is off
	dyn []*cgAddrPorts // the addresses dynamic allocation may draw from
	// groups is dyn split by pool (cgAddrPorts.group). A rule that lets the
	// port space choose draws from its own pool's entry and no other: one
	// store hosts every source-NAT rule on the box, and a cgnat rule spread
	// over all of dyn translated half its subscribers behind the address of a
	// masquerade rule, or of another rule's pool, that merely shared the store.
	groups [][]*cgAddrPorts
}

// candidates is the address list a new mapping may be spread over. poolAddr is
// any address of the asking rule's pool, 0 when the caller names none (a
// standalone store with one pool, where the whole space is the pool).
func (ps *cgPortSpace) candidates(p *cgDetPlan, poolAddr uint32) []*cgAddrPorts {
	if poolAddr == 0 {
		return p.dyn
	}
	ap := ps.byIP[poolAddr]
	if ap == nil || ap.group >= len(p.groups) {
		return nil
	}
	return p.groups[ap.group]
}

// owns reports whether the deterministic assignment claims every port on an
// external address. Dynamic allocation must not touch one: a port handed out
// there is a port `show nat reverse` attributes to a subscriber that never sent
// the packet, which is the whole promise of the mode.
func (p *cgDetPlan) owns(addr uint32) bool {
	return p.det != nil && p.det.hasAddr(addr)
}

// setPlan installs a deterministic map (nil clears it) and recomputes the
// dynamic address list to match. The caller holds the store lock; readers take
// nothing.
//
// Recomputing `dyn` rather than filtering during allocation is not an
// optimisation. pick() hashes the inside address over the candidate list to
// keep one subscriber on one external (RFC 4787 REQ-2) and falls forward when
// that one is full; filtering inside the loop means every subscriber that
// hashes into a deterministic run walks forward to the same first eligible
// address. With a /24 pool that is 99.6% of subscribers on one external, which
// exhausts it while its neighbour sits idle — spurious port exhaustion, and the
// pool utilisation gauge that would explain it reads near zero.
func (ps *cgPortSpace) setPlan(m *cgDetMap) {
	p := &cgDetPlan{det: m, groups: make([][]*cgAddrPorts, ps.ngroups)}
	for _, ap := range ps.addrs {
		if !p.owns(ap.addr) {
			p.dyn = append(p.dyn, ap)
			p.groups[ap.group] = append(p.groups[ap.group], ap)
		}
	}
	ps.plan.Store(p)
}

// CGPoolSpec is one pool's contribution to the port space: the addresses it
// contributes and the port range handed out on each of them. A plain
// masquerade external is a one-address spec over the whole dynamic range.
type CGPoolSpec struct {
	Addrs  []uint32
	PortLo uint16 // 0 → cgPortMin
	PortHi uint16 // 0 → 65535
	// NoBlocks exempts these addresses from dynamic port-block allocation.
	//
	// Set for plain masquerade externals. PBA is a store-wide policy, but a box
	// running both a cgnat rule and a masquerade shares one port space, and
	// block-managing a masquerade external collapses it from 64512 ports to
	// cgBlockSlots grid slots — 126 subscribers at a 512-port block where there
	// were tens of thousands of sessions. The operator asked for blocks for
	// their CGNAT subscribers, not for the office LAN behind the same box, and
	// nothing in the config says otherwise.
	NoBlocks bool
}

func newCGPortSpace(pools []CGPoolSpec, reserved map[uint32][]uint16) *cgPortSpace {
	ps := &cgPortSpace{byIP: map[uint32]*cgAddrPorts{}, ngroups: len(pools)}
	add := func(a uint32, lo, hi uint16, noBlocks bool, group int) *cgAddrPorts {
		if ap := ps.byIP[a]; ap != nil {
			// An address named by both a masquerade rule and a cgnat pool is
			// block-managed: the cgnat subscribers on it need their blocks, and
			// the alternative is handing the same range out twice.
			if !noBlocks {
				ap.noBlocks = false
			}
			return ap
		}
		if lo == 0 {
			lo = cgPortMin
		}
		if hi == 0 {
			hi = 65535
		}
		ap := newCGAddrPorts(a, lo, hi)
		ap.noBlocks = noBlocks
		ap.group = group
		ps.byIP[a] = ap
		ps.addrs = append(ps.addrs, ap)
		return ap
	}
	for g, p := range pools {
		for _, a := range p.Addrs {
			add(a, p.PortLo, p.PortHi, p.NoBlocks, g)
		}
	}
	// Port-forward ports are claimed up front so a dynamic allocation can
	// never collide with a static inbound mapping.
	//
	// Only on addresses some pool contributed. A reservation is a hole in an
	// address's dynamic range, so on an address nothing allocates from there is
	// nothing to reserve, and it must not CREATE the address: this loop used to,
	// and the address then joined the set pooled subscribers are spread over,
	// so a port-forward on its own address beside a cgnat rule translated half
	// the subscribers behind the port-forward's address. Nor does a reservation
	// say anything about blocks: creating-or-finding the address here with
	// noBlocks=false made every masquerade external that also carried a
	// port-forward block-managed.
	for a, ports := range reserved {
		ap := ps.byIP[a]
		if ap == nil {
			continue
		}
		for _, p := range ports {
			ap.reserve(p)
		}
	}
	// Seal the block grid only now: `used` holds exactly the pinned range ends
	// and the port-forward reservations, which are precisely the slots a
	// dynamic block must never be placed over.
	for _, ap := range ps.addrs {
		ap.sealBlocks()
	}
	ps.setPlan(nil) // no deterministic rule yet: every address is dynamic
	return ps
}

// alloc hands out an external (address, port). When want is a configured
// address the allocation is confined to it; when want is 0 the least-loaded
// address is chosen, which is the pooling policy until M3 replaces it with
// subscriber pairing.
//
// hasPort is false for protocols with no port field (GRE, ESP): they consume
// no port, and the reverse key is keyed on addresses alone.
func (ps *cgPortSpace) alloc(want, inAddr uint32, preferred uint16, hasPort bool) (uint32, uint16, bool) {
	addr, port, why := ps.allocFrom(want, 0, inAddr, preferred, hasPort)
	return addr, port, why == cgSessNew
}

// allocFrom is alloc for a rule that draws from a pool: poolAddr is any address
// of that pool, and confines the choice to it (see candidates). With no port the last
// result says why, as that of allocPortFrom.
func (ps *cgPortSpace) allocFrom(want, poolAddr, inAddr uint32, preferred uint16, hasPort bool) (uint32, uint16, cgPublished) {
	// Load the plan ONCE. Reading ps.plan again further down would let a
	// reconfiguration land between the two reads, so covers() could answer
	// about one map and forward() about the next — a port placed in the wrong
	// subscriber's block, or a nil dereference on the packet path.
	pl := ps.plan.Load()
	// Deterministic assignment is the policy for the subscribers it was
	// configured over, not for every flow that happens to share the store. One
	// box commonly runs a deterministic cgnat rule for its subscriber space and
	// a plain masquerade for something else entirely — a branch behind a GRE
	// tunnel, the office LAN — and those two rules have nothing to do with each
	// other beyond the port space they are both hosted in.
	//
	// Routing that masquerade's flows through det.forward() asks the map about
	// an inside address it has never heard of, so every one of them is refused
	// and counted as port exhaustion, with the pool reporting 0/64512 used. The
	// deterministic rule silently disables every other source-NAT rule on the
	// box. Confine it to its own population.
	if pl.det != nil && pl.det.covers(inAddr) {
		return ps.allocDet(pl.det, inAddr, preferred, hasPort)
	}
	ap := ps.pickIn(pl, want, poolAddr, inAddr, 0)
	if ap == nil {
		if want != 0 && pl.owns(want) {
			return 0, 0, cgSessRefused // counted by pickIn
		}
		return 0, 0, cgSessNoPort
	}
	if !hasPort {
		return ap.addr, 0, cgSessNew
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	// Port preservation: a flow keeps its own source port when that port is
	// free on the chosen address. Applications that assume their source port
	// survives NAT (and protocols that carry it in-band) are much happier, and
	// it costs one bitmap test.
	if preferred >= cgPortMin && ap.take(preferred) {
		return ap.addr, preferred, cgSessNew
	}
	p, ok := ap.next()
	if !ok {
		return 0, 0, cgSessNoPort
	}
	return ap.addr, p, cgSessNew
}

// allocDet is allocation under deterministic mode: the subscriber's address and
// port range are computed, never chosen, so the assignment is reproducible from
// the configuration alone. A subscriber that fills its own block is refused —
// that is the deterministic bargain, and it is refused visibly (counted as port
// exhaustion) rather than by quietly borrowing a neighbour's ports, which would
// make the arithmetic a lie.
func (ps *cgPortSpace) allocDet(det *cgDetMap, inAddr uint32, preferred uint16, hasPort bool) (uint32, uint16, cgPublished) {
	extAddr, lo, hi, ok := det.forward(inAddr)
	if !ok {
		return 0, 0, cgSessNoPort // an inside address outside the configured subscriber space
	}
	ap := ps.byIP[extAddr]
	if ap == nil {
		return 0, 0, cgSessNoPort
	}
	if !hasPort {
		return ap.addr, 0, cgSessNew
	}
	ap.mu.Lock()
	defer ap.mu.Unlock()
	if preferred >= lo && preferred <= hi && ap.take(preferred) {
		return ap.addr, preferred, cgSessNew
	}
	p, ok := ap.nextIn(lo, hi)
	if !ok {
		return 0, 0, cgSessNoPort
	}
	return ap.addr, p, cgSessNew
}

// pick chooses the external address for a new session, against the plan in
// force. Callers already holding a plan use pickIn and keep their own.
func (ps *cgPortSpace) pick(want, inAddr uint32, blockSlots int) *cgAddrPorts {
	return ps.pickIn(ps.plan.Load(), want, 0, inAddr, blockSlots)
}

// pickIn is pick against a plan the caller already holds. poolAddr is any
// address of the asking rule's pool (see candidates); a wanted address that
// cannot seat the subscriber falls forward within that address's own pool.
func (ps *cgPortSpace) pickIn(p *cgDetPlan, want, poolAddr, inAddr uint32, blockSlots int) *cgAddrPorts {
	if want != 0 {
		if p.owns(want) {
			// A masquerade or port-forward external inside a deterministic
			// pool. Config validation refuses this composition; if one reaches
			// here anyway, refusing is the only safe answer — but it is a total
			// outage for that rule, so it is counted under its own name rather
			// than disappearing into port exhaustion.
			ps.detRefused.Add(1)
			return nil
		}
		ap := ps.byIP[want]
		// Without block allocation `want` is a pin, not a preference: a
		// masquerade external and a port-forward's address must be honoured
		// exactly. Unchanged.
		if blockSlots == 0 || ap == nil {
			return ap
		}
		// With blocks it can only be a PREFERENCE, because the address may have
		// run out of grid. The caller reaches here holding no blocks — a
		// subscriber that holds some is pinned to their address by allocPort
		// before pick is consulted — so nothing of its is anchored here and
		// re-pairing costs nothing.
		//
		// Honouring it blindly is how a subscriber gets refused FOREVER while
		// the rest of the pool sits idle: releaseBlocks clears blkAddr but
		// leaves pairAddr set, so every subscriber that idles out and comes
		// back asks for an address whose grid may have filled meanwhile.
		//
		// The RFC 4787 REQ-2 trade is deliberate and one-directional: a
		// subscriber keeps one identity for as long as its address can seat it,
		// and only moves when the alternative is no service at all.
		ap.mu.Lock()
		room := ap.n < ap.capN && ap.blkN+blockSlots <= cgBlockSlots
		ap.mu.Unlock()
		if room {
			return ap
		}
		// Fall through to the hash-and-fall-forward search below, over the
		// pool the wanted address is in.
		poolAddr = want
	}
	// p.dyn, not ps.addrs: deterministic addresses are absent from the
	// candidate list rather than skipped inside the loop, so the hash below
	// spreads subscribers evenly over the addresses that can actually serve
	// them. See setPlan.
	dyn := ps.candidates(p, poolAddr)
	switch len(dyn) {
	case 0:
		return nil
	case 1:
		return dyn[0]
	}
	// Hash the inside address so one subscriber lands consistently on one
	// external address (RFC 4787 REQ-2 paired pooling), then fall forward if
	// that address is full.
	start := int(mix32(inAddr) % uint32(len(dyn)))
	for i := 0; i < len(dyn); i++ {
		ap := dyn[(start+i)%len(dyn)]
		ap.mu.Lock()
		// Port occupancy alone is the wrong test under block allocation. An
		// address whose grid is fully claimed but whose ports are mostly free
		// reports "not full", so pick returns it, allocBlock fails, and the
		// whole allocation hard-fails — with plenty of room on the next address.
		full := ap.n >= ap.capN || (blockSlots > 0 && ap.blkN+blockSlots > cgBlockSlots)
		ap.mu.Unlock()
		if !full {
			return ap
		}
	}
	return nil
}

// setReserved moves the reserved ports towards `want` on a port space that is
// in use, so a port-forward can come and go without a new space (and without
// the sessions a new space costs). It runs in two steps around the push of the
// rules themselves, because the order matters in both directions:
//
//   - before the rules reach the workers (drop=false), ports `want` adds are
//     reserved, so no new mapping can be placed where a static rule is about
//     to start taking the inbound traffic;
//   - after (drop=true), ports `want` no longer names are given back, so no
//     mapping is placed on a port while some worker still runs the static rule
//     that would take its replies.
//
// It reports false, having changed nothing, when an addition lands on a
// block-managed address: the grid slots a reservation must keep blocks off are
// sealed once, at construction (sealBlocks), and a slot some subscriber's block
// already covers cannot be taken back from it. The caller then builds a new
// space. A reservation no longer wanted on such an address is simply kept: its
// slot is sealed either way, and one idle port is a better price than every
// session on the box. Addresses the space does not have are ignored, as the
// constructor ignores them.
//
// The second result lists the newly reserved (address, port) pairs a live
// mapping still holds, for the caller to close: a static rule on that port
// takes the mapping's return traffic from now on, and a mapping that keeps
// being used would otherwise keep its inside host talking into the void.
func (ps *cgPortSpace) setReserved(want map[uint32][]uint16, drop bool) (bool, [][2]uint32) {
	type edit struct {
		ap       *cgAddrPorts
		add, del []uint16
	}
	var edits []edit
	for _, ap := range ps.addrs {
		wantSet := map[uint16]bool{}
		for _, p := range want[ap.addr] {
			if p >= ap.lo && p <= ap.hi {
				wantSet[p] = true
			}
		}
		e := edit{ap: ap}
		ap.mu.Lock()
		for _, p := range ap.reservedPorts() {
			if !wantSet[p] && drop && ap.noBlocks {
				e.del = append(e.del, p)
			}
			delete(wantSet, p)
		}
		ap.mu.Unlock()
		for p := range wantSet {
			e.add = append(e.add, p)
		}
		if len(e.add) == 0 && len(e.del) == 0 {
			continue
		}
		if len(e.add) != 0 && !ap.noBlocks {
			return false, nil
		}
		edits = append(edits, e)
	}
	var held [][2]uint32
	for _, e := range edits {
		e.ap.mu.Lock()
		for _, p := range e.del {
			e.ap.unreserve(p)
		}
		for _, p := range e.add {
			e.ap.reserve(p)
			if e.ap.resv[p] == cgResvShared {
				held = append(held, [2]uint32{e.ap.addr, uint32(p)})
			}
		}
		e.ap.mu.Unlock()
	}
	return true, held
}

func (ps *cgPortSpace) free(addr uint32, port uint16, hasPort bool) {
	if !hasPort {
		return
	}
	ap := ps.byIP[addr]
	if ap == nil {
		return
	}
	ap.mu.Lock()
	ap.release(port)
	ap.mu.Unlock()
}

// used reports per-address occupancy and capacity, for `show nat` and the pool
// metrics. Capacity is per address because a pool can narrow the port range.
func (ps *cgPortSpace) used() map[uint32]NATPortStat {
	p := ps.plan.Load()
	out := make(map[uint32]NATPortStat, len(ps.addrs))
	for _, ap := range ps.addrs {
		ap.mu.Lock()
		st := NATPortStat{Used: ap.n, Cap: ap.capN}
		// The grid is reported only where it can bind. A masquerade external is
		// exempt from blocks (CGPoolSpec.NoBlocks), so a zero there means "does
		// not apply" rather than "empty", and reporting a capacity would invite
		// an alert on a number that can never move. A deterministic pool address
		// is the same case for the same reason: allocPort routes past the block
		// path entirely while a map is installed, so its grid can never move.
		if !ap.noBlocks && !p.owns(ap.addr) {
			st.BlocksUsed, st.BlocksCap = ap.blkN, cgBlockSlots
		}
		out[ap.addr] = st
		ap.mu.Unlock()
	}
	return out
}

// mix32 is a finalizer-quality integer hash (splitmix-style), used to spread
// subscribers across external addresses. FNV's low bits are too weak for a
// modulo.
func mix32(x uint32) uint32 {
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return x
}
