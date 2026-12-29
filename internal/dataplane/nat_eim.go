package dataplane

// Endpoint-independent mapping (M2, docs/DESIGN-CGNAT.md §4.2).
//
// Today's masquerade allocates an external port per SESSION, and the session
// key includes the remote. That makes it a symmetric NAT: one inside socket
// talking to two servers gets two different external ports, and an application
// that tells one peer the address it learned from another — every STUN-based
// protocol, most peer-to-peer, a lot of gaming and conferencing — is broken by
// construction. RFC 4787 REQ-1 requires the opposite, and every carrier NAT
// implements it.
//
// Endpoint-independent mapping splits the state in two:
//
//	mapping   (vrf, proto, inAddr, inPort) -> (extAddr, extPort)
//	session   one per (mapping, remote peer)
//
// The mapping owns the port. Every session created from the same inside socket
// reuses it, whoever the remote is. The port is returned when the last session
// on the mapping goes away, so nothing needs a second timer.
//
// The efficiency consequence is as large as the correctness one. Port
// consumption becomes proportional to the number of inside SOCKETS rather than
// the number of CONNECTIONS: a subscriber with 40 tabs open to the same CDN
// holds one port per socket instead of one per connection, and a public
// address serves far more subscribers before it runs out.

import (
	"sync"
	"sync/atomic"
)

// cgMapping is one endpoint-independent mapping. It owns the external port for
// as long as any session references it.
type cgMapping struct {
	inAddr  uint32
	vrf     uint32
	extAddr uint32
	inPort  uint16
	extPort uint16
	proto   uint8
	_       byte
	// retIf is the interface the mapping's first session arrived on: the
	// inside interface whose table the subscriber lives in. A session that
	// endpoint-independent filtering creates for a NEW remote has no packet
	// of its own to learn it from, so it inherits this. Leaving it zero made
	// return steering treat interface 0 as the origin, and the translated
	// packet was looked up in the wrong table (no-route) whenever the inside
	// host lived in a table other than interface 0's.
	retIf uint16

	// sessions is the reference count. The mapping — and its port — is
	// released when it reaches zero. RFC 4787 REQ-6 (outbound traffic refreshes
	// a mapping) then falls out of session lifetime: while any conversation is
	// alive the mapping is, and when the last one ages out so does the port.
	sessions atomic.Int32
	freeNext uint32
	// pin is the PCP lease that holds this mapping, as subscriber index + 1
	// (0 = not pinned). A pinned mapping carries one sessions reference that
	// belongs to no cgSession, which is how it outlives its last conversation;
	// Verify reads this to account for that reference. Atomic because the
	// control plane writes it while Verify, on another goroutine, reads it.
	pin atomic.Uint32
}

// mapSlab is the mapping arena: same chunked pointer-free shape as the session
// slab, so mappings cost the GC nothing either.
type mapSlab struct {
	mu     sync.Mutex
	chunks []atomic.Pointer[[cgChunkSize]cgMapping]
	next   uint32
	limit  uint32

	freeMu   sync.Mutex
	freeHead uint32
	freeN    uint32
}

func newMapSlab(limit uint32) *mapSlab {
	return &mapSlab{
		chunks:   make([]atomic.Pointer[[cgChunkSize]cgMapping], (limit+cgChunkMask)>>cgChunkBits),
		limit:    limit,
		freeHead: cgNil,
	}
}

func (s *mapSlab) at(idx uint32) *cgMapping {
	return &s.chunks[idx>>cgChunkBits].Load()[idx&cgChunkMask]
}

func (s *mapSlab) alloc() uint32 {
	s.freeMu.Lock()
	if h := s.freeHead; h != cgNil {
		s.freeHead = s.at(h).freeNext
		s.freeN--
		s.freeMu.Unlock()
		return h
	}
	s.freeMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.next >= s.limit {
		return cgNil
	}
	idx := s.next
	ci := idx >> cgChunkBits
	if s.chunks[ci].Load() == nil {
		s.chunks[ci].Store(new([cgChunkSize]cgMapping))
	}
	s.next++
	return idx
}

func (s *mapSlab) free(idx uint32) {
	m := s.at(idx)
	// Clear the record field by field rather than with `*m = cgMapping{}`.
	//
	// The count is an atomic and is cleared as one. A whole-struct assignment
	// would be a plain write to it, which is a data race against any atomic
	// load however unlikely the reader, and the race detector fails the build
	// on it.
	//
	// No reader is left by now: both index entries are removed before this runs,
	// and whoever finds a mapping in an index copies it (mappingByExternal,
	// mappingByInside) or takes a reference (mapLookupRef) under the shard lock that
	// the removal takes. mapLookup gives only the number, which may be another
	// mapping's by the time it returns: do not read the record with it. mappingFor
	// once did, so it could be inside tryRef here, and if the slot had been handed
	// out again its reference landed on the new owner. Should a path like that
	// reappear, zero is what makes tryRef walk away from a slot that is still free.
	m.sessions.Store(0)
	m.pin.Store(0)
	m.inAddr, m.vrf, m.extAddr = 0, 0, 0
	m.inPort, m.extPort, m.proto, m.retIf = 0, 0, 0, 0

	s.freeMu.Lock()
	m.freeNext = s.freeHead
	s.freeHead = idx
	s.freeN++
	s.freeMu.Unlock()
}

// tryRef takes a reference to a LIVE mapping, or reports that it is already
// dying. The count and the liveness test have to be one step: releaseMapping
// commits to freeing the moment its decrement reaches zero, so a plain
// Add(1) after a separate lookup can resurrect a mapping that is already on
// its way to the free list. The session then points at a slab index that is
// handed out again, and the second release puts the same index on the free
// list twice -- which is how a certification run finished with a mapping count
// of -3 (reported as 4294967293) and four stranded ports.
//
// The same shape as the session table's cgStateDying protocol: once an object
// has been claimed for reclamation, nothing may bring it back.
func (m *cgMapping) tryRef() bool {
	for {
		n := m.sessions.Load()
		if n <= 0 {
			return false
		}
		if m.sessions.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// live reports how many indices are handed out (see sessSlab.live).
func (s *mapSlab) live() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.freeMu.Lock()
	defer s.freeMu.Unlock()
	return int(s.next - s.freeN)
}

// --- the mapping index ------------------------------------------------------
//
// Two tables over the same slab: forward, for an outbound packet finding its
// own mapping, and reverse, for an inbound packet finding the mapping an
// external port belongs to (endpoint-independent filtering, and hairpinning).

// cgMapSlot is a slot of these two tables and of the subscribers' one: a cgSlot
// without the atomic word. Nothing looks at them without the shard's lock.
type cgMapSlot struct {
	hash uint32 // full key hash; ideal slot is hash&mask
	idx  uint32 // the record; cgNil = empty
}

type cgMapShard struct {
	mu    sync.RWMutex
	slots []cgMapSlot
	mask  uint32
	used  int
	_     [24]byte // as cgIndexShard
}

type cgMapIndex struct {
	shards [cgIndexShards]cgMapShard
}

func newCGMapIndex(capacity uint32) *cgMapIndex {
	perShard := uint32(64)
	want := uint64(capacity) * 2 / cgIndexShards
	for uint64(perShard) < want {
		perShard <<= 1
	}
	ix := &cgMapIndex{}
	for i := range ix.shards {
		sh := &ix.shards[i]
		sh.slots = make([]cgMapSlot, perShard)
		sh.mask = perShard - 1
		for j := range sh.slots {
			sh.slots[j].idx = cgNil
		}
	}
	return ix
}

func (ix *cgMapIndex) shardFor(h uint32) *cgMapShard {
	return &ix.shards[(h>>24)&(cgIndexShards-1)]
}

// mapFwdKey identifies an inside socket: everything except the remote.
func mapFwdKey(proto uint8, inAddr uint32, inPort uint16, vrf uint32) cgKey {
	return cgMakeKey(proto, inAddr, 0, inPort, 0, vrf)
}

// mapRevKey identifies an external socket.
func mapRevKey(proto uint8, extAddr uint32, extPort uint16) cgKey {
	return cgMakeKey(proto, 0, extAddr, 0, extPort, 0)
}

func (m *cgMapping) fwdKey() cgKey { return mapFwdKey(m.proto, m.inAddr, m.inPort, m.vrf) }
func (m *cgMapping) revKey() cgKey { return mapRevKey(m.proto, m.extAddr, m.extPort) }

// mapLookup resolves a key to a mapping index. Like the session index, a hash
// match is confirmed against the record, so the key is never stored twice. The lock is
// gone when it returns, so without a reference the caller may not read the record.
func (st *cgStore) mapLookup(ix *cgMapIndex, k cgKey, dir cgDir) (uint32, bool) {
	h := k.hash()
	sh := ix.shardFor(h)
	sh.mu.RLock()
	idx, ok := st.mapProbe(sh, k, h, dir)
	sh.mu.RUnlock()
	return idx, ok
}

// mapLookupRef resolves a mapping and takes a reference to it in the same
// locked section. A plain mapLookup followed by tryRef leaves a window in
// which releaseMapping can free the slot and a new mapping can be installed
// there; the caller would then take a reference to the wrong record. Holding
// the shard read lock across both the probe and tryRef closes that window,
// because releaseMapping removes the index entries under the shard's write
// lock before it frees the slot.
//
// The snapshot is the caller's view of the mapping after the lock is gone:
// values, not a pointer into a slab entry that can be freed and reused.
func (st *cgStore) mapLookupRef(ix *cgMapIndex, k cgKey, dir cgDir) (mappingSnapshot, uint32, bool) {
	h := k.hash()
	sh := ix.shardFor(h)
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	idx, ok := st.mapProbe(sh, k, h, dir)
	if !ok {
		return mappingSnapshot{}, 0, false
	}
	m := st.mappings.at(idx)
	if !m.tryRef() {
		return mappingSnapshot{}, 0, false
	}
	return m.snapshot(), idx, true
}

func (st *cgStore) mapProbe(sh *cgMapShard, k cgKey, h uint32, dir cgDir) (uint32, bool) {
	i := h & sh.mask
	for {
		s := &sh.slots[i]
		if s.idx == cgNil {
			return 0, false
		}
		if s.hash == h {
			idx := s.idx
			m := st.mappings.at(idx)
			mk := m.fwdKey()
			if dir != cgFwd {
				mk = m.revKey()
			}
			if mk == k {
				return idx, true
			}
		}
		i = (i + 1) & sh.mask
	}
}

// cgMapPublished is what became of a new mapping.
type cgMapPublished uint8

const (
	cgMapNew   cgMapPublished = iota
	cgMapTaken                // another mapping has the external socket
	cgMapFull                 // no slot is left
)

// mapPublish puts a mapping in both indexes, or in neither: a mapping that another
// worker finds is one that stays. An entry belongs to the mapping it names, and nobody
// else's is ever replaced.
//
// The caller holds the lock of the inside socket (mapLocks) and has found no mapping for
// it. Mappings are published and removed only under that lock, so the forward key is free;
// the reverse key has to be looked for here.
//
// This is the only place that holds two of these locks, the forward index's first.
func (st *cgStore) mapPublish(idx uint32) cgMapPublished {
	m := st.mappings.at(idx)
	rk := m.revKey()
	fh, rh := m.fwdKey().hash(), rk.hash()
	fsh, rsh := st.mapFwd.shardFor(fh), st.mapRev.shardFor(rh)
	fsh.mu.Lock()
	defer fsh.mu.Unlock()
	rsh.mu.Lock()
	defer rsh.mu.Unlock()
	if _, taken := st.mapProbe(rsh, rk, rh, cgRev); taken {
		return cgMapTaken
	}
	if fsh.full() || rsh.full() {
		return cgMapFull
	}
	fsh.put(fh, idx)
	rsh.put(rh, idx)
	return cgMapNew
}

// full reports whether only the empty slot is left that ends every search.
func (sh *cgMapShard) full() bool { return sh.used >= len(sh.slots)-1 }

// put fills the first empty slot for h. The caller holds the lock and has made sure that
// there is one.
func (sh *cgMapShard) put(h, idx uint32) {
	i := h & sh.mask
	for sh.slots[i].idx != cgNil {
		i = (i + 1) & sh.mask
	}
	sh.slots[i] = cgMapSlot{hash: h, idx: idx}
	sh.used++
}

// remove takes out the entry that names the record idx under the hash h, and no other
// one. The record must not be freed before this has returned for its last entry: until
// then its number cannot be another's.
func (ix *cgMapIndex) remove(h, idx uint32) bool {
	sh := ix.shardFor(h)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	i := h & sh.mask
	for sh.slots[i] != (cgMapSlot{hash: h, idx: idx}) {
		if sh.slots[i].idx == cgNil {
			return false
		}
		i = (i + 1) & sh.mask
	}
	hole := i
	for j := (i + 1) & sh.mask; ; j = (j + 1) & sh.mask {
		s := &sh.slots[j]
		if s.idx == cgNil {
			break
		}
		if !cyclicBetween(hole, s.hash&sh.mask, j) {
			sh.slots[hole] = *s
			hole = j
		}
	}
	sh.slots[hole].idx = cgNil
	sh.used--
	return true
}

// --- mapping lifecycle ------------------------------------------------------

// mappingFor returns the mapping for an inside socket, creating one (and
// allocating its external port) if this is the socket's first conversation.
// It reports the mapping index, whether it CREATED a new mapping (vs reused an
// existing one), and what the caller is to say if there is none (cgNil): cgSessRefused,
// also when the mapping table is full, cgSessCollide, or cgSessTaken for a fault. With a
// mapping, new or not, that is cgSessNew.
//
// The lock is per inside socket rather than global: two workers opening
// different sockets never meet, and two workers opening the SAME socket at the
// same instant — which is what a browser opening ten connections at once looks
// like — must agree on one port, or the peer sees two identities.
//
// The created flag is what the caller's port accounting keys off: a reused
// mapping consumed no new port even when the caller thought it was making one
// (another worker created it in the race window), so counting it would slowly
// over-charge a subscriber's port quota.
func (st *cgStore) mappingFor(req cgCreateReq, sub *cgSubscriber) (uint32, bool, cgPublished) {
	// req.ExtAddr is the external address wanted for a NEW mapping: 0 for
	// "let the pool choose", already resolved through pairedAddr by the caller.
	proto, inAddr, inPort, vrf := req.Proto, req.InAddr, req.InPort, req.VRF
	wantExt, retIf, nowSec := req.ExtAddr, req.RetIf, req.NowSec
	fk := mapFwdKey(proto, inAddr, inPort, vrf)
	// The probe and the reference are one locked step. As two steps, with no
	// lock held here, the slot could be freed and handed to another socket's
	// mapping in between, and the reference would land on that mapping: this
	// subscriber's session translated to another subscriber's port.
	if _, idx, ok := st.mapLookupRef(st.mapFwd, fk, cgFwd); ok {
		return idx, false, cgSessNew
	}
	// Absent, or found with its last session already gone and releaseMapping
	// owning it now. The locked path tells the two apart.

	lk := &st.mapLocks[mix32(inAddr^uint32(inPort))&(cgMapLockShards-1)]
	lk.Lock()
	defer lk.Unlock()
	// Re-check under the lock: another worker may have created it between the
	// probe above and here. Two steps are safe on this side of the lock: a
	// mapping for this socket is unindexed and freed only under it.
	if idx, ok := st.mapLookup(st.mapFwd, fk, cgFwd); ok {
		if st.mappings.at(idx).tryRef() {
			return idx, false, cgSessNew
		}
		// Still indexed, still dying. releaseMapping takes THIS shard lock to
		// finish, so it cannot make progress while we hold it -- creating a
		// replacement here would collide with the entry it is about to remove.
		// So this packet is refused, and a later one finds the lock free.
		return cgNil, false, cgSessRefused
	}

	hasPort := proto == protoTCP || proto == protoUDP || proto == protoICMP
	// Port preservation is offered for TCP and UDP only. It exists for
	// applications and protocols that assume their SOURCE PORT survives NAT;
	// an ICMP echo Identifier is not a port and nothing depends on it, so
	// preserving it buys nothing — and it costs something. An echo request the
	// router forwards to a private destination comes back masqueraded, and with
	// the Identifier preserved the sender's ping matches the reply and reads it
	// as the private host answering. e2e 121 is that case.
	preferred := inPort
	if proto == protoICMP {
		preferred = 0
	}
	if req.PreferPort != 0 {
		preferred = req.PreferPort // a PCP suggestion outranks source preservation
	}
	gridBefore, detBefore := st.gridFull.Load(), st.ports.detRefused.Load()
	extAddr, extPort, ok := st.allocPortFrom(sub, wantExt, req.PoolAddr, inAddr, preferred, hasPort, nowSec)
	if !ok {
		// Charged to noPort only when neither the GRID nor deterministic ground
		// was the reason. Counting either as a port refusal makes them report
		// identical numbers and sends the investigation to pool utilization,
		// which reads near zero in both cases — the same misdirection that
		// TableFull was split out of OutOfPorts to end.
		charged := st.gridFull.Load() != gridBefore ||
			st.ports.detRefused.Load() != detBefore
		if !charged {
			st.noPort.Add(1)
		}
		st.notifyAllocFailure(sub, inAddr, wantExt, nowSec)
		return cgNil, false, cgSessRefused
	}
	if !hasPort {
		// Looked for again under the lock (mapPublish). Here it is for the count: if no
		// record is left either, it is still the other host that is in the way.
		if _, taken := st.mapLookup(st.mapRev, mapRevKey(proto, extAddr, extPort), cgRev); taken {
			st.collide.Add(1)
			return cgNil, false, cgSessCollide
		}
	}
	idx := st.mappings.alloc()
	if idx == cgNil {
		st.ports.free(extAddr, extPort, hasPort)
		st.full.Add(1)
		return cgNil, false, cgSessRefused
	}
	m := st.mappings.at(idx)
	m.inAddr, m.vrf, m.extAddr = inAddr, vrf, extAddr
	m.inPort, m.extPort, m.proto, m.retIf = inPort, extPort, proto, retIf
	m.freeNext = cgNil
	m.pin.Store(0)
	// One reference for the session being created, stored BEFORE the mapping is
	// published to either index. A mapping visible at zero would be a mapping
	// another worker could find and correctly refuse to reference.
	m.sessions.Store(1)

	if got := st.mapPublish(idx); got != cgMapNew {
		why, giveBack := cgSessRefused, true
		switch {
		case got == cgMapFull:
			st.full.Add(1)
		case hasPort:
			// The port space gives a port to one mapping only, so this is a fault. The
			// port stays reserved: it is the other mapping's, which gives it back when
			// it goes.
			st.taken.Add(1)
			why, giveBack = cgSessTaken, false
		default:
			// Portless protocols (GRE, ESP) carry no port to demux by, so their
			// reverse key is (proto, extAddr) alone: there is no field left for a
			// return packet to tell two inside hosts apart. So there is one inside
			// host per (proto, external), and one address in two tables is two
			// hosts. The second one is refused, counted so an operator sizing a pool
			// for GRE/ESP subscribers can see it. A same-host second flow never
			// reaches here: its forward key hit the reuse path above.
			st.collide.Add(1)
			why = cgSessCollide
		}
		st.mappings.free(idx)
		if giveBack {
			st.ports.free(extAddr, extPort, hasPort)
		}
		return cgNil, false, why
	}
	st.mapCreated.Add(1)
	return idx, true, cgSessNew
}

// releaseMapping drops one session's reference; it reports whether that was
// the last one, so the caller can return the subscriber's port allowance.
func (st *cgStore) releaseMapping(idx uint32) bool {
	if idx == cgNil {
		return false
	}
	m := st.mappings.at(idx)
	if m.sessions.Add(-1) > 0 {
		return false
	}
	lk := &st.mapLocks[mix32(m.inAddr^uint32(m.inPort))&(cgMapLockShards-1)]
	lk.Lock()
	defer lk.Unlock()
	// Another worker may have re-referenced it while we waited for the lock.
	if m.sessions.Load() > 0 {
		return false
	}
	// Still ours to free? A freed mapping is zeroed, so its forward key no
	// longer resolves to this index. Without this, two releasers that both got
	// past the check above would each push the same slab index onto the free
	// list, and the free list would hand one slot to two mappings.
	if cur, ok := st.mapLookup(st.mapFwd, m.fwdKey(), cgFwd); !ok || cur != idx {
		return false
	}
	hasPort := m.proto == protoTCP || m.proto == protoUDP || m.proto == protoICMP
	extAddr, extPort := m.extAddr, m.extPort
	st.mapFwd.remove(m.fwdKey().hash(), idx)
	st.mapRev.remove(m.revKey().hash(), idx)
	st.mappings.free(idx)
	st.ports.free(extAddr, extPort, hasPort)
	st.mapFreed.Add(1)
	return true
}

// mappingSnapshot is what a caller may keep after the index lock is gone:
// values, not a pointer into a slab entry that can be freed and reused
// underneath it.
type mappingSnapshot struct {
	inAddr, extAddr uint32
	vrf             uint32
	inPort, extPort uint16
	proto           uint8
	retIf           uint16
}

// snapshot is for a caller that holds a reference or the lock of one of the entries.
func (m *cgMapping) snapshot() mappingSnapshot {
	return mappingSnapshot{
		inAddr: m.inAddr, extAddr: m.extAddr, vrf: m.vrf,
		inPort: m.inPort, extPort: m.extPort,
		proto: m.proto, retIf: m.retIf,
	}
}

// mappingByExternal resolves an external socket to its mapping — the inbound
// half of endpoint-independent filtering, and how a hairpinned packet finds
// the inside host it is really addressed to.
//
// It returns a COPY taken while the index shard is still locked. Returning the
// *cgMapping instead let the hairpin path read inAddr and inPort after the
// lock was gone, and a mapping whose last session ended in that window is
// freed and cleared: the packet would then be rewritten to inside address
// 0.0.0.0. Both index entries are removed before a mapping is freed, and
// removal takes this shard's write lock, so copying under the read lock closes
// the window rather than narrowing it.
func (st *cgStore) mappingByExternal(proto uint8, extAddr uint32, extPort uint16) (mappingSnapshot, bool) {
	k := mapRevKey(proto, extAddr, extPort)
	h := k.hash()
	sh := st.mapRev.shardFor(h)
	sh.mu.RLock()
	idx, ok := st.mapProbe(sh, k, h, cgRev)
	if !ok {
		sh.mu.RUnlock()
		return mappingSnapshot{}, false
	}
	out := st.mappings.at(idx).snapshot()
	sh.mu.RUnlock()
	return out, true
}

// mappingByInside is the same for an inside socket, for `show nat lookup`.
func (st *cgStore) mappingByInside(proto uint8, inAddr uint32, inPort uint16, vrf uint32) (mappingSnapshot, bool) {
	k := mapFwdKey(proto, inAddr, inPort, vrf)
	h := k.hash()
	sh := st.mapFwd.shardFor(h)
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	idx, ok := st.mapProbe(sh, k, h, cgFwd)
	if !ok {
		return mappingSnapshot{}, false
	}
	return st.mappings.at(idx).snapshot(), true
}

// cgMapLockShards stripes the mapping-creation lock. 256 stripes over up to 48
// workers means two workers contend only when their inside sockets collide.
const cgMapLockShards = 256

// acceptInbound is endpoint-independent filtering: an inbound packet with no
// session of its own is delivered if the external socket it names has a live
// mapping. A new session is created for this remote so the conversation gets
// its own state, counters, and timer.
//
// The port is NOT allocated here — it already belongs to the mapping — so an
// unsolicited flood can consume session slots but can never consume ports or
// create mappings. Under address-dependent filtering this returns false and
// the packet is passed through untranslated, which is the stricter behavior an
// operator can ask for.
//
// ok means that there is a mapping and a session was asked for on it. What came of that
// is for findMade.
func (st *cgStore) acceptInbound(proto uint8, remAddr uint32, remPort uint16,
	extAddr uint32, extPort uint16, nowSec uint32) (m mappingSnapshot, got cgPublished, ok bool) {

	if !st.eif.Load() {
		return m, cgSessRefused, false
	}
	// The reference to the mapping is taken before the session is reserved. So the
	// bookkeeping begins here, and subscriberAcquire counts it a second time, as each is
	// counted as done by itself.
	st.bookBegun.Add(1)
	defer st.bookDone.Add(1)
	m, mapIdx, ok := st.mapLookupRef(st.mapRev, mapRevKey(proto, extAddr, extPort), cgRev)
	if !ok {
		return m, cgSessRefused, false
	}
	if _, got = st.createOnMapping(mapIdx, m, remAddr, remPort, nowSec); got == cgSessNew {
		st.eifAccept.Add(1)
	}
	return m, got, true
}

// createOnMapping installs a session for a new remote on an existing mapping.
// m is a snapshot of the mapping, and its reference is already held by
// mapLookupRef: this call owns that reference and either transfers it to the
// new session or releases it on the failure paths.
func (st *cgStore) createOnMapping(mapIdx uint32, m mappingSnapshot,
	remAddr uint32, remPort uint16, nowSec uint32) (uint32, cgPublished) {

	// The inbound path is subject to the same session quota as the outbound
	// one. It creates no mapping and consumes no port, but it does consume
	// session slots — so without admission here, anyone on the internet could
	// spend a subscriber's whole session allowance by spraying a live external
	// port from a few thousand source addresses, and the subscriber's own
	// outbound connections would then be the ones refused.
	subIdx, _, ok := st.subscriberAcquire(m.inAddr, m.vrf, nowSec)
	if !ok {
		// Give back the reference mapLookupRef took. It can be the mapping's
		// last one (its final session ended after the lookup): then the port
		// has gone back to the pool, and the subscriber's count goes with it.
		// No session is held on the subscriber here, so it is found by key.
		if st.releaseMapping(mapIdx) {
			st.subscriberPortGone(m.inAddr, m.vrf)
		}
		return cgNil, cgSessRefused
	}
	// The flow started outside, so its answers are steered like those of the mapping's
	// origin (m.retIf).
	return st.install(mapIdx, subIdx, m, remAddr, remPort, nowSec)
}

// SetFiltering chooses endpoint-independent (the default, RFC 4787 REQ-8) or
// address-dependent filtering.
func (st *cgStore) SetFiltering(endpointIndependent bool) { st.eif.Store(endpointIndependent) }

// Mappings reports the live mapping count, the number of inbound packets
// admitted onto a mapping by endpoint-independent filtering, and the number of
// hairpinned packets.
//
// Hairpins are counted in the store rather than in the per-worker NatStats
// because the store is what detects them (the mapping lookup that finds the
// other inside host lives there), and reporting them from the worker counter
// alone showed zero on every CGNAT deployment.
func (h *CGStoreHandle) Mappings() (int, uint64, uint64) {
	return h.st.mappings.live(), h.st.eifAccept.Load(), h.st.hairpin.Load()
}
