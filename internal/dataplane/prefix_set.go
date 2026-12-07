package dataplane

// Prefix sets: GENERIC, reusable dataplane objects — a named collection of
// IPv4 prefixes that match-time consumers reference by ID. The first consumer
// is the NetworkPolicy program (pol_node.go), whose peer matches point at
// sets instead of inlining prefixes; nothing in here is Kubernetes-specific,
// and future consumers (operator ACL address-sets, classifier groups) use the
// same object.
//
// The representation splits members by shape:
//   - HOST addresses (/32) live in a map — membership add/remove is O(1),
//     which is what makes endpoint churn cheap (a pod appearing or leaving a
//     label set is one map write, no matcher rebuild);
//   - broader PREFIXES live in a small slice, linearly scanned — these come
//     from CIDR-shaped members (ipBlocks, node subnets) which are few and
//     structural, not churny.
//
// Concurrency contract: sets are PER-WORKER state (each worker's Dataplane
// holds its own copies) and are mutated IN PLACE only from worker-mailbox
// closures, which run on the worker's own goroutine between packet batches.
// The fast path therefore reads without locks, and mutation is race-free by
// construction. Because consumers resolve an ID to the set POINTER at
// program-install time, membership updates never touch a program: the
// pointed-to set changes, every referencing rule sees it immediately, and no
// recompile happens anywhere.
//
// Lifecycle: getOrCreatePrefixSet auto-creates an empty set on first
// reference, so install order (program before set, or set before program)
// does not matter — an empty set simply matches nothing. DeletePrefixSet
// removes the table entry; a program still referencing the object keeps it
// alive (and frozen) until that program is replaced. The control plane owns
// ordering; deleting a set still referenced by live programs is a compiler
// bug, not a dataplane crash.

// maskedPfx is one non-host member.
type maskedPfx struct {
	net, mask uint32
}

// prefixSet is the matcher object rules point at.
type prefixSet struct {
	hosts    map[uint32]struct{}
	prefixes []maskedPfx
}

// contains is the fast path: one map probe, then the (short) prefix list.
func (s *prefixSet) contains(addr uint32) bool {
	if _, ok := s.hosts[addr]; ok {
		return true
	}
	for i := range s.prefixes {
		if addr&s.prefixes[i].mask == s.prefixes[i].net {
			return true
		}
	}
	return false
}

// PrefixSetEntry is one member in the wire spec. Mask 0xffffffff = a host
// (map side); anything else = a prefix (list side). Host byte order, like
// PolRuleSpec.
type PrefixSetEntry struct {
	Net, Mask uint32
}

func (s *prefixSet) add(e PrefixSetEntry) {
	if e.Mask == ^uint32(0) {
		s.hosts[e.Net] = struct{}{}
		return
	}
	net := e.Net & e.Mask
	for _, p := range s.prefixes {
		if p.net == net && p.mask == e.Mask {
			return // already present
		}
	}
	s.prefixes = append(s.prefixes, maskedPfx{net: net, mask: e.Mask})
}

func (s *prefixSet) remove(e PrefixSetEntry) {
	if e.Mask == ^uint32(0) {
		delete(s.hosts, e.Net)
		return
	}
	net := e.Net & e.Mask
	for i, p := range s.prefixes {
		if p.net == net && p.mask == e.Mask {
			s.prefixes = append(s.prefixes[:i], s.prefixes[i+1:]...)
			return
		}
	}
}

// getOrCreatePrefixSet resolves an ID to its set, creating an empty one on
// first reference (install-order independence). Mailbox context only.
func (dp *Dataplane) getOrCreatePrefixSet(id uint32) *prefixSet {
	if dp.pfxSets == nil {
		dp.pfxSets = map[uint32]*prefixSet{}
	}
	s := dp.pfxSets[id]
	if s == nil {
		s = &prefixSet{hosts: map[uint32]struct{}{}}
		dp.pfxSets[id] = s
	}
	return s
}

// SetPrefixSet replaces a set's whole membership (mailbox context). The set
// OBJECT is preserved — members are swapped in place — so every program rule
// pointing at it keeps working with the new membership and nothing recompiles.
func (dp *Dataplane) SetPrefixSet(id uint32, entries []PrefixSetEntry) {
	s := dp.getOrCreatePrefixSet(id)
	clear(s.hosts)
	s.prefixes = s.prefixes[:0]
	for _, e := range entries {
		s.add(e)
	}
}

// UpdatePrefixSet applies a membership delta (mailbox context) — the pod
// churn path: adds then removes, each O(1) for hosts.
func (dp *Dataplane) UpdatePrefixSet(id uint32, add, remove []PrefixSetEntry) {
	s := dp.getOrCreatePrefixSet(id)
	for _, e := range add {
		s.add(e)
	}
	for _, e := range remove {
		s.remove(e)
	}
}

// DeletePrefixSet drops the table entry (mailbox context). Programs still
// holding the pointer keep matching the set's final membership until replaced.
func (dp *Dataplane) DeletePrefixSet(id uint32) {
	delete(dp.pfxSets, id)
}

// PrefixSetInfo is one set's observable state.
type PrefixSetInfo struct {
	ID       uint32
	Hosts    int
	Prefixes int
}

// PrefixSets snapshots the table (mailbox context; runner aggregates).
func (dp *Dataplane) PrefixSets() []PrefixSetInfo {
	out := make([]PrefixSetInfo, 0, len(dp.pfxSets))
	for id, s := range dp.pfxSets {
		out = append(out, PrefixSetInfo{ID: id, Hosts: len(s.hosts), Prefixes: len(s.prefixes)})
	}
	return out
}
