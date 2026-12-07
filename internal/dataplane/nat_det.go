package dataplane

// Deterministic port-block assignment (M5).
//
// A CGN's hardest operational problem is not throughput, it is answering "who
// was behind 198.51.100.70:41000 at 14:32 last Tuesday". The usual answer is to
// log every session to a collector, which means a log pipeline sized for the
// session rate, retention policy, storage, and — the part that bites — a stream
// whose gaps are exactly the records somebody eventually needs.
//
// Deterministic mode removes the question. Each subscriber is assigned a fixed
// block of ports on a fixed public address by arithmetic, so the mapping is
// computable in both directions from the configuration alone. No log, no
// collector, no retention, nothing to lose. The trade is that the assignment is
// static: a subscriber gets its block whether it is using it or not, so the
// pool serves a fixed number of subscribers rather than a fluctuating one.
//
// Only the assignment is arithmetic. Sessions live in the ordinary store,
// and only the port allocator is constrained, so there is no per-subscriber
// session vector to preallocate or scan.

import "sort"

// cgDetMap is the fixed subscriber → (address, port block) assignment.
//
// Both index spaces are ordered lists, so a non-contiguous pool (a prefix minus
// its network, broadcast, and a few exclusions) and several `from` prefixes work
// without special cases: subscriber i maps to a block, and the block maps back
// to subscriber i.
type cgDetMap struct {
	subs   []cgDetRange // subscriber address ranges, ascending, no overlap
	addrs  []uint32     // pool addresses, ascending
	portLo uint16       // first usable port on every address
	// blocksPerAddr is how many subscribers share one public address (det44
	// calls this the sharing ratio); portsPerSub is the block size.
	blocksPerAddr uint32
	portsPerSub   uint32
	nSubs         uint64 // total addressable subscribers, for validation
}

// cgDetRange is one `from` prefix flattened to an inclusive address range plus
// the index its first address occupies in the subscriber space.
type cgDetRange struct {
	lo, hi uint32
	base   uint64 // subscriber index of lo
}

// DetSpec is a resolved deterministic assignment. The SIZING — how many blocks
// per address, how many ports per block — is decided in package config
// (`DetPlanFor`), because "does this configuration work" is a question the
// operator asks at commit time and the answer has to be one number, not two
// implementations of the same division that can drift apart.
type DetSpec struct {
	From           []NATExtRange // subscriber prefixes, as inclusive address runs
	Addrs          []uint32      // pool addresses
	PortLo, PortHi uint16        // the pool's usable range

	BlocksPerAddr uint32 // subscribers sharing one public address
	PortsPerSub   uint32 // block size
}

// newDetMap resolves a spec into the mapping.
//
// It refuses rather than truncating: a spec whose blocks do not seat its
// subscribers would silently leave the last ones with no public address, which
// is a NAT that works for most customers.
func newDetMap(s DetSpec) (*cgDetMap, error) {
	m := &cgDetMap{portLo: s.PortLo, blocksPerAddr: s.BlocksPerAddr, portsPerSub: s.PortsPerSub}

	for _, r := range s.From {
		if r.Hi < r.Lo {
			continue
		}
		m.subs = append(m.subs, cgDetRange{lo: r.Lo, hi: r.Hi})
	}
	sort.Slice(m.subs, func(i, j int) bool { return m.subs[i].lo < m.subs[j].lo })
	for i := range m.subs {
		m.subs[i].base = m.nSubs
		m.nSubs += uint64(m.subs[i].hi-m.subs[i].lo) + 1
	}

	m.addrs = append(m.addrs, s.Addrs...)
	sort.Slice(m.addrs, func(i, j int) bool { return m.addrs[i] < m.addrs[j] })

	switch {
	case m.nSubs == 0 || len(m.addrs) == 0:
		return nil, errDetEmpty
	case m.blocksPerAddr == 0 || m.portsPerSub == 0:
		return nil, errDetTooSmall
	case uint64(m.blocksPerAddr)*uint64(len(m.addrs)) < m.nSubs:
		return nil, errDetTooSmall
	case s.PortHi >= s.PortLo &&
		uint64(m.blocksPerAddr)*uint64(m.portsPerSub) > uint64(s.PortHi)-uint64(s.PortLo)+1:
		// The blocks do not fit the range they are cut from. Nothing in the
		// tree passes this today, but the alternative to checking is handing
		// out ports past the end of the pool, which is the class of bug where
		// two subscribers quietly share one.
		return nil, errDetOverrun
	}
	return m, nil
}

// detError is a distinct type so a caller can tell a sizing refusal from an I/O
// error without matching on strings.
type detError string

func (e detError) Error() string { return string(e) }

const (
	errDetEmpty    = detError("deterministic mode needs at least one subscriber prefix and one pool address")
	errDetTooSmall = detError("the pool cannot seat the subscriber space")
	errDetOverrun  = detError("the port blocks do not fit the pool's port range")
)

// --- store surface ----------------------------------------------------------

// SetDeterministic installs (or clears, with an empty spec) deterministic port
// assignment on a live store.
//
// Existing sessions are NOT torn down. A subscriber whose block moved keeps its
// current ports until those flows end and is placed deterministically from then
// on, which is the same "retune without an outage" rule the timeouts follow.
// The consequence is that `show nat reverse` can disagree with a session that
// predates the change, which is why the answer it gives says so.
func (h *CGStoreHandle) SetDeterministic(s DetSpec) error {
	if len(s.From) == 0 || len(s.Addrs) == 0 {
		h.st.mu.Lock()
		h.st.ports.setPlan(nil)
		h.st.mu.Unlock()
		return nil
	}
	m, err := newDetMap(s)
	if err != nil {
		return err
	}
	h.st.mu.Lock()
	h.st.ports.setPlan(m)
	h.st.mu.Unlock()
	return nil
}

// DetForward reports where a subscriber appears on the internet: its public
// address and the inclusive port range it owns. ok is false when the store is
// not deterministic, or the address is outside the configured subscriber space.
func (h *CGStoreHandle) DetForward(inAddr uint32) (extAddr uint32, lo, hi uint16, ok bool) {
	m := h.st.ports.plan.Load().det
	if m == nil {
		return 0, 0, 0, false
	}
	return m.forward(inAddr)
}

// DetReverse answers the abuse desk: which subscriber owned this public
// address and port. No logs, no collector, no retention window.
func (h *CGStoreHandle) DetReverse(extAddr uint32, port uint16) (uint32, bool) {
	m := h.st.ports.plan.Load().det
	if m == nil {
		return 0, false
	}
	return m.reverse(extAddr, port)
}

// DetLive reports the plan actually in force, for `show nat`. Nonzero only when
// the store is deterministic.
func (h *CGStoreHandle) DetLive() (subscribers uint64, addresses int, blocksPerAddr, portsPerSub uint32, ok bool) {
	m := h.st.ports.plan.Load().det
	if m == nil {
		return 0, 0, 0, 0, false
	}
	return m.nSubs, len(m.addrs), m.blocksPerAddr, m.portsPerSub, true
}

// index resolves an inside address to its subscriber index.
func (m *cgDetMap) index(inAddr uint32) (uint64, bool) {
	for i := range m.subs {
		r := &m.subs[i]
		if inAddr >= r.lo && inAddr <= r.hi {
			return r.base + uint64(inAddr-r.lo), true
		}
	}
	return 0, false
}

// covers reports whether an inside address belongs to the deterministic
// subscriber space at all.
//
// It asks a different question from `forward(inAddr) ok`, and the distinction
// is what keeps an unattributable port from being handed out. covers is about
// the POPULATION — did the operator write a deterministic rule about this
// address; forward is about the BLOCK — does that address have a seat.
//
// For every map newDetMap will build, the two answers are the same: the
// constructor refuses a spec whose blocks do not seat its subscribers
// (errDetTooSmall), so forward's "beyond the seated capacity" return is
// unreachable today. The distinction is therefore defence in depth, not a case
// anyone has hit — but it is the cheap half of a bad trade. If a future
// constructor ever admits an oversubscribed map, `forward`-ok would send those
// subscribers down the DYNAMIC path, where they would be translated on their
// own pool's addresses with nothing able to attribute them. covers refuses them
// instead, which is the answer deterministic mode owes an operator.
// TestDeterministicOverflowIsStillRefused fabricates that map to hold the line.
func (m *cgDetMap) covers(inAddr uint32) bool {
	_, ok := m.index(inAddr)
	return ok
}

// hasAddr reports whether an external address is part of the deterministic
// pool — the outside half of the NAT, where covers asks about the inside.
// addrs is sorted at construction, so this is a binary search.
func (m *cgDetMap) hasAddr(extAddr uint32) bool {
	i := sort.Search(len(m.addrs), func(i int) bool { return m.addrs[i] >= extAddr })
	return i < len(m.addrs) && m.addrs[i] == extAddr
}

// addrOf resolves a subscriber index back to its inside address.
func (m *cgDetMap) addrOf(idx uint64) (uint32, bool) {
	for i := range m.subs {
		r := &m.subs[i]
		size := uint64(r.hi-r.lo) + 1
		if idx < r.base+size {
			return r.lo + uint32(idx-r.base), true
		}
	}
	return 0, false
}

// forward answers "where does this subscriber appear on the internet" — the
// public address and the inclusive port range it owns there.
func (m *cgDetMap) forward(inAddr uint32) (extAddr uint32, lo, hi uint16, ok bool) {
	i, ok := m.index(inAddr)
	if !ok {
		return 0, 0, 0, false
	}
	ai := i / uint64(m.blocksPerAddr)
	if ai >= uint64(len(m.addrs)) {
		return 0, 0, 0, false // beyond the seated capacity; validation refuses this
	}
	bi := uint32(i % uint64(m.blocksPerAddr))
	lo = m.portLo + uint16(bi*m.portsPerSub)
	return m.addrs[ai], lo, lo + uint16(m.portsPerSub-1), true
}

// reverse answers the abuse desk's question: which subscriber owned this
// public address and port. A zero port names the address's whole block set,
// which is ambiguous, so it is refused rather than guessed at.
func (m *cgDetMap) reverse(extAddr uint32, port uint16) (inAddr uint32, ok bool) {
	ai := sort.Search(len(m.addrs), func(i int) bool { return m.addrs[i] >= extAddr })
	if ai >= len(m.addrs) || m.addrs[ai] != extAddr || port < m.portLo {
		return 0, false
	}
	bi := uint32(port-m.portLo) / m.portsPerSub
	if bi >= m.blocksPerAddr {
		return 0, false
	}
	return m.addrOf(uint64(ai)*uint64(m.blocksPerAddr) + uint64(bi))
}
