package dataplane

// Ephemeral-port primitives (hot-plug, docs/DESIGN-K8S-CNI.md M0). A running
// dataplane gains/loses a physical port + its untagged interface WITHOUT a
// restart. Every function here MUST run on the worker (via the runner's
// command mailbox) so it interleaves with packet batches, never with one.
//
// Two invariants this file exists to protect:
//
//  1. The per-PORT counter slices (TxPerIf, TxBytesPerIf, RxPerPort,
//     RxBytesPerPort) are sized once in NewForwarder and indexed UNCHECKED on
//     the hot path. EnsurePortCounters must grow them before any adjacency or
//     classified packet can name the new port.
//  2. Logical interface IDs are uint16 and pods churn forever: ephemeral
//     removal RECYCLES ids through a free list. Reuse is safe because removal
//     provably drops every adjacency that references the id (routes are
//     withdrawn by the caller first; neighbor purge frees the rest), and an
//     ephemeral port's interface is always a plain routed port (never a
//     BVI/loopback/tunnel), so the rewrite-arc class of a reused id never
//     changes. Config-owned interfaces keep the tombstone-only behavior of
//     RemoveInterface.

// EnsurePortCounters grows the port-indexed counter slices so `port` is a
// valid unchecked subscript on the hot path.
func (dp *Dataplane) EnsurePortCounters(port uint16) {
	for int(port) >= len(dp.TxPerIf) {
		dp.TxPerIf = append(dp.TxPerIf, 0)
		dp.TxBytesPerIf = append(dp.TxBytesPerIf, 0)
		dp.RxPerPort = append(dp.RxPerPort, 0)
		dp.RxBytesPerPort = append(dp.RxBytesPerPort, 0)
	}
	// reused slot: zero the counters so the next tenant starts clean
	dp.TxPerIf[port] = 0
	dp.TxBytesPerIf[port] = 0
	dp.RxPerPort[port] = 0
	dp.RxBytesPerPort[port] = 0
}

// AddEphemeralInterface is AddInterface honoring the ephemeral free list:
// a recycled id is reused (its slot re-initialized) instead of growing the
// entries slice. vlan is always 0 (ephemeral ports are untagged).
func (dp *Dataplane) AddEphemeralInterface(port uint16) uint16 {
	if n := len(dp.ifFree); n > 0 {
		id := dp.ifFree[n-1]
		dp.ifFree = dp.ifFree[:n-1]
		it := &dp.ifs
		it.ensurePort(port)
		it.entries[id] = ifEntry{port: port, vlan: 0}
		dp.forgetRxMACs()
		dp.resetIfSlot(id)
		it.untaggedIf[port] = id + 1
		return id
	}
	return dp.AddInterface(port, 0)
}

// RemoveEphemeralInterface tears down an ephemeral port's interface and
// recycles its id. The caller must have withdrawn all routes pointing at the
// interface first (the /32s an agent installed); connected/local routes from
// interface addresses are removed here.
func (dp *Dataplane) RemoveEphemeralInterface(ifID uint16) {
	e := &dp.ifs.entries[ifID]
	port := e.port
	for len(e.addrs) > 0 {
		dp.RemoveInterfaceAddr(ifID, e.addrs[0], 32)
	}
	for len(e.addrs6) > 0 {
		dp.RemoveInterfaceAddr6(ifID, e.addrs6[0], 128)
	}
	// The drain removes host addresses, which name no connected prefix. An
	// address-mode port's subnet route and its claim would stay behind and
	// point at this id's next tenant.
	dp.dropConnectedClaims(ifID)
	for k, nb := range dp.neighbors {
		if k.ifID == ifID {
			for _, ai := range nb.adjs {
				dp.Adj[ai] = Adjacency{}
				dp.adjFree = append(dp.adjFree, ai)
			}
			dp.dropNeighbor(k)
		}
	}
	for k, nb := range dp.neighbors6 {
		if k.ifID == ifID {
			for _, ai := range nb.adjs {
				dp.Adj[ai] = Adjacency{}
				dp.adjFree = append(dp.adjFree, ai)
			}
			dp.dropNeighbor6(k)
		}
	}
	// stop demux into the dead interface, clear NAT role, zero the entry
	if int(port) < len(dp.ifs.untaggedIf) && dp.ifs.untaggedIf[port] == ifID+1 {
		dp.ifs.untaggedIf[port] = 0
	}
	if int(ifID) < len(dp.natRole) {
		dp.natRole[ifID] = 0
	}
	*e = ifEntry{port: 0xffff}
	dp.ifFree = append(dp.ifFree, ifID)
}

// SetInterfaceNATRole sets one interface's NAT role directly (ephemeral
// ports are unknown to the config-driven SetNAT role table). Grows the role
// slice if NAT was configured with a smaller interface universe.
func (dp *Dataplane) SetInterfaceNATRole(ifID uint16, role uint8) {
	for int(ifID) >= len(dp.natRole) {
		dp.natRole = append(dp.natRole, 0)
	}
	dp.natRole[ifID] = role
}
