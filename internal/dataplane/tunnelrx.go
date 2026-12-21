package dataplane

// Externally-decapsulated tunnel RX: the seam a userspace tunnel terminator
// (WireGuard/Tailscale, package tundev) uses to hand a decrypted INNER IP packet
// to the forwarding graph as if it had arrived on that tunnel's interface.
//
//	peer -> wireguard decrypt -> TunnelRxBatch.Add(innerIP) -> ip4-input -> ...
//
// This is the GRE decap path (gre.go: strip outer, set L3Off=0 + InputIf=tunnel
// ifID, hand to ip4-input) with the decapsulation done outside the dataplane.
// Entering at ip4-input, not ip4-lookup, is deliberate: tunnel traffic is
// UNTRUSTED, so it gets the same header validation, checksum verify, TTL
// decrement, ingress ACL and VRF selection as traffic off a wire. That is what
// makes "the whole router is in the tunnel path" true.
//
// Contrast InjectLocal (localstack.go), which enters at ip4-lookup because the
// host stack originates its packets locally (trusted, and they must not have
// their TTL decremented).

// AddTunnelInterface creates a first-class VIRTUAL interface for a userspace
// tunnel terminator (WireGuard/Tailscale): its own ifID, MAC, MTU, VRF binding
// and tx counters, participating in the graph like any interface, but with no
// kernel netdev behind it. As with a loopback, its virtual port equals its ifID
// so per-interface counters stay coherent. Egress is claimed by the runner's
// splitter sink, which hands frames to the terminator instead of a wire.
//
// The MAC exists only so ip4-rewrite has an adjacency to build; the terminator
// strips the Ethernet header before encrypting (the peer receives bare IP).
func (dp *Dataplane) AddTunnelInterface(mac [6]byte) uint16 {
	ifID := uint16(len(dp.ifs.entries)) // port == ifID, like a loopback
	dp.AddInterface(ifID, 0)
	dp.SetPortMAC(ifID, mac)
	dp.ifs.entries[ifID].userTun = true // never GSO-chain-capable (see gsoEntryOK)
	for int(ifID) >= len(dp.TxPerIf) {  // virtual ports need tx counters too
		dp.TxPerIf = append(dp.TxPerIf, 0)
		dp.TxBytesPerIf = append(dp.TxBytesPerIf, 0)
	}
	return ifID
}

// AddConnectedViaTunnel4 installs the connected route of a userspace tunnel's
// address: the subnet is reached through the tunnel (there is no L2 to glean
// on). It forwards as a route into the tunnel does, through an adjacency of its
// own, so the slot says the route belongs to the interface's address and not
// to the RIB or to a configured tunnel route (lifecycleRoute).
func (dp *Dataplane) AddConnectedViaTunnel4(prefix uint32, plen uint8, ifID uint16) {
	if plen < 32 {
		dp.addConnected(connected4(dp.ifFib(ifID).ID, prefix, plen), ifID, true)
	}
}

// AddConnectedViaTunnel6 is the IPv6 counterpart.
func (dp *Dataplane) AddConnectedViaTunnel6(prefix IP6, plen uint8, ifID uint16) {
	if plen < 128 {
		dp.addConnected(connected6(dp.ifFib6(ifID).ID, prefix, plen), ifID, true)
	}
}

// tunnelAdj returns (creating once per interface+family) the shared complete
// adjacency of the routes into a userspace tunnel interface (Tailscale,
// WireGuard), which AddRouteViaTunnelIn4/6 installs.
//
// A tunnel has no L2 and no next-hop to resolve: the terminator picks the peer
// from the packet's own destination address (WireGuard's allowed-IPs), so any
// complete adjacency will do. There is ONE complete rewrite adjacency per
// tunnel interface -- the interface's own MAC as both source and destination,
// which the terminator strips before encrypting -- shared by every route
// pointing at the interface and counted per route (fibInsert4). No ARP, no
// glean, no synthetic addresses or fake neighbors.
func (dp *Dataplane) tunnelAdj(ifID uint16, v6 bool) uint32 {
	return dp.tunnelAdjFor(ifID, v6, false)
}

// tunnelConnAdj is the adjacency of the tunnel's connected routes: the same
// rewrite as tunnelAdj, marked as the interface lifecycle's.
func (dp *Dataplane) tunnelConnAdj(ifID uint16, v6 bool) uint32 {
	return dp.tunnelAdjFor(ifID, v6, true)
}

func (dp *Dataplane) tunnelAdjFor(ifID uint16, v6, connected bool) uint32 {
	if dp.tunAdjs == nil {
		dp.tunAdjs = map[uint32]uint32{}
	}
	key := uint32(ifID) << 2
	if v6 {
		key |= 1
	}
	if connected {
		key |= 2
	}
	if ai, ok := dp.tunAdjs[key]; ok {
		return ai
	}
	e := dp.ifs.entries[ifID]
	adj := Adjacency{Kind: AdjNexthop, Port: e.port, IfID: ifID, V6: v6, connected: connected}
	// A placeholder Ethernet header so the adjacency is COMPLETE (L2Len != 0) and
	// the rewrite node forwards instead of triggering resolution. The terminator
	// strips it: the peer receives bare IP.
	mac := e.mac
	copy(adj.L2[0:6], mac[:])
	copy(adj.L2[6:12], mac[:])
	et := uint16(EtherTypeIPv4)
	if v6 {
		et = EtherTypeIPv6
	}
	adj.L2[12] = byte(et >> 8)
	adj.L2[13] = byte(et)
	adj.L2Len = EthHeaderLen
	ai := dp.allocAdj(adj)
	dp.adjRetain(ai) // the interface holds a reference for its lifetime
	dp.tunAdjs[key] = ai
	return ai
}

// TunnelRxBatch accumulates decrypted inner packets into FULL frames before
// dispatching them, so the graph runs its normal 256-wide vector instead of one
// frame per packet. Created per drain on the worker goroutine.
type TunnelRxBatch struct {
	dp   *Dataplane
	ifID uint16
	f4   *Frame
	f6   *Frame
	n    int
	gro  tunnelMerge // in-progress TCP train (tunnelgro.go); flushed with the batch
}

// BeginTunnelRx starts a batch for packets arriving on a tunnel interface.
func (dp *Dataplane) BeginTunnelRx(ifID uint16) *TunnelRxBatch {
	return &TunnelRxBatch{dp: dp, ifID: ifID}
}

// Add copies one bare inner IP packet into the batch. Ingress enters at
// ip4-input, not ip4-lookup, deliberately: see the package comment above.
func (b *TunnelRxBatch) Add(ip []byte) {
	if len(ip) < 20 {
		return
	}
	v6 := ip[0]>>4 == 6
	if !v6 && ip[0]>>4 != 4 {
		return
	}
	dp := b.dp
	if dp.tunnelGRO {
		if !v6 && b.groAdd(ip) {
			return // merged into (or opened) a TCP train; tunnelgro.go
		}
		// Anything that will not extend the active train must close it first,
		// or a non-TCP packet added now would overtake TCP packets held there.
		b.groFinalize()
	}
	id, ok := dp.Pool.Alloc()
	if !ok {
		dp.Drops[ErrNoBuffer]++ // pool exhausted: drop, the peer retransmits
		return
	}
	buf := dp.Pool.Data(id)
	off := Headroom
	if off+len(ip) > len(buf) {
		dp.Pool.Free(id)
		dp.Drops[ErrBadLength]++ // decrypted past the pool's ceiling: drop whole
		return
	}
	n := copy(buf[off:], ip)
	m := dp.Pool.Meta(id)
	m.Reset(uint16(off), uint16(n), b.ifID)
	m.L3Off = 0
	if dp.capturing {
		dp.captureTunIn(b.ifID, dp.Pool.Bytes(id, m))
	}
	f := &b.f4
	if v6 {
		f = &b.f6
	}
	if *f == nil {
		*f = dp.GetFrame()
	}
	fr := *f
	fr.Buffers[fr.N] = id
	fr.N++
	b.n++
	if fr.N == MaxFrame {
		b.dispatch(fr, v6)
		*f = nil
	}
}

// Flush dispatches any partial frames and returns how many packets the batch
// injected.
func (b *TunnelRxBatch) Flush() int {
	b.groFinalize() // an open TCP train flushes with its batch, never later
	if b.f4 != nil {
		b.dispatch(b.f4, false)
		b.f4 = nil
	}
	if b.f6 != nil {
		b.dispatch(b.f6, true)
		b.f6 = nil
	}
	return b.n
}

func (b *TunnelRxBatch) dispatch(f *Frame, v6 bool) {
	to := b.dp.ip4InputNode
	if v6 {
		to = b.dp.ip6InputNode
	}
	b.dp.SendFrame(to, f)
}

// DirectTunnelAdd copies one decrypted inner packet straight into this
// worker's pending tunnel-RX batch. It is the on-core fastpath's direct sink:
// the decrypting worker IS the forwarding worker, so parking the packet in the
// tundev inbound queue it would drain itself is pure overhead. Only ever
// called on this dataplane's own worker goroutine (mid-graph is fine: Add
// copies into the pool, Flush only queues a pending frame).
func (dp *Dataplane) DirectTunnelAdd(ifID uint16, pt []byte) {
	if dp.directRx == nil || dp.directRxIf != ifID {
		if dp.directRx != nil {
			dp.directRx.Flush() // ifID changed mid-batch: rare, keep order per if
		}
		dp.directRx = dp.BeginTunnelRx(ifID)
		dp.directRxIf = ifID
	}
	dp.directRx.Add(pt)
}

// FlushDirectTunnel dispatches the direct batch accumulated since the last
// flush; returns how many packets it queued. Called once per worker iteration
// from the tunnel source's drain step.
func (dp *Dataplane) FlushDirectTunnel() int {
	if dp.directRx == nil {
		return 0
	}
	n := dp.directRx.Flush()
	dp.directRx = nil
	return n
}
