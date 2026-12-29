package dataplane

import "time"

// PCP (RFC 6887) support for the CGNAT store: a client asks for an external
// port to be held open for a lifetime, and the store answers by PINNING an
// endpoint-independent mapping.
//
// A pin is one extra reference on a cgMapping that belongs to no session. The
// mapping is created through the same sequence the datapath uses on a miss
// (subscriber admission, port reservation, paired pooling, the configured
// allocation policy), so a PCP mapping is charged like any other: one session
// against max-sessions-per-subscriber, one port against
// max-ports-per-subscriber, a slot inside the subscriber's port block or
// deterministic range. Outbound packets from the pinned inside socket reuse it
// through the forward index, inbound packets reach it through acceptInbound's
// reverse lookup. Nothing on the packet path knows the mapping is pinned; the
// reference alone is what keeps it past its last conversation's idle expiry.
//
// The PCP server (internal/pcp) owns the lease table, the nonces and the
// lifetimes. This file is only the store side: pin, unpin, and the accounting
// that Verify needs to keep agreeing with itself.

// CGPinReq describes the mapping a PCP request wants.
type CGPinReq struct {
	Proto  uint8
	InAddr uint32
	InPort uint16
	VRF    uint32
	RetIf  uint16 // inside interface the request arrived on (inherits into EIF sessions)
	// ExtAddr is the rule's external address for a plain masquerade rule, or 0
	// for a cgnat rule (the pool and paired pooling decide).
	ExtAddr uint32
	// PoolAddr is any address of a cgnat rule's pool (NATMasqRule.PoolAddr),
	// so the pin is granted from that pool and not from another rule's.
	PoolAddr uint32
	// PreferPort is the client's suggested external port, 0 for none. Honoured
	// when free; the store never fails a request because of a suggestion, the
	// server decides that (PREFER_FAILURE).
	PreferPort uint16
}

// CGPinResult is a granted pin. MapIdx and SubIdx are what UnpinMapping needs
// back; they are opaque to the caller.
type CGPinResult struct {
	ExtAddr uint32
	ExtPort uint16
	MapIdx  uint32
	SubIdx  uint32
	// Created is true when this pin made the mapping, false when it pinned one
	// the subscriber's own traffic had already created.
	Created bool
}

// CGPinStatus is why a pin was refused, in terms the PCP server maps onto
// result codes.
type CGPinStatus uint8

const (
	CGPinOK            CGPinStatus = iota
	CGPinSessionQuota              // max-sessions-per-subscriber reached (USER_EX_QUOTA)
	CGPinPortQuota                 // max-ports-per-subscriber reached (USER_EX_QUOTA)
	CGPinNoResources               // no free port, slab full, grid full (NO_RESOURCES)
	CGPinAlreadyPinned             // another lease holds this mapping
	CGPinRetry                     // the mapping is mid-release on another worker; try again
	CGPinNoStore                   // no CGNAT store (no cgnat rule configured)
)

func (s CGPinStatus) String() string {
	switch s {
	case CGPinOK:
		return "ok"
	case CGPinSessionQuota:
		return "session-quota"
	case CGPinPortQuota:
		return "port-quota"
	case CGPinNoResources:
		return "no-resources"
	case CGPinAlreadyPinned:
		return "already-pinned"
	case CGPinRetry:
		return "retry"
	case CGPinNoStore:
		return "no-store"
	}
	return "unknown"
}

// PinMapping creates or adopts the mapping for an inside socket and holds one
// reference on it until UnpinMapping. Control plane only.
func (h *CGStoreHandle) PinMapping(req CGPinReq) (CGPinResult, CGPinStatus) {
	if h == nil || h.st == nil {
		return CGPinResult{}, CGPinNoStore
	}
	st := h.st
	nowSec := st.nowSec(time.Now().UnixNano())

	// The same steps, in the same order, as cgStore.newSession: admission, then a
	// port reservation when the socket has no mapping yet, then the mapping.
	// The reservation-versus-created reconciliation below is copied from there
	// too, because the races it settles (a mapping freed or created by a worker
	// between the pre-check and mappingFor) are just as real for a control-
	// plane caller running beside 48 workers.
	slabFull := st.full.Load()
	subIdx, sub, ok := st.subscriberAcquire(req.InAddr, req.VRF, nowSec)
	if !ok {
		if st.full.Load() == slabFull && st.limits.maxSessions.Load() > 0 {
			return CGPinResult{}, CGPinSessionQuota
		}
		// The subscriber slab is full: the box's problem, not the client's.
		return CGPinResult{}, CGPinNoResources
	}
	reserved := false
	if _, exists := st.mapLookup(st.mapFwd, mapFwdKey(req.Proto, req.InAddr, req.InPort, req.VRF), cgFwd); !exists {
		if !st.reservePort(sub, nowSec) {
			st.giveUp(subIdx)
			return CGPinResult{}, CGPinPortQuota
		}
		reserved = true
	}
	want := cgCreateReq{
		Proto: req.Proto, InAddr: req.InAddr, InPort: req.InPort, VRF: req.VRF,
		RetIf: req.RetIf, NowSec: nowSec, PreferPort: req.PreferPort,
		PoolAddr: req.PoolAddr,
	}
	want.ExtAddr = st.pairedAddr(sub, req.ExtAddr)
	charged := st.full.Load() + st.noPort.Load() + st.gridFull.Load() +
		st.ports.detRefused.Load() + st.collide.Load()
	mapIdx, created, why := st.mappingFor(want, sub)
	if mapIdx == cgNil {
		if reserved && sub != nil {
			sub.ports.Add(-1)
		}
		st.giveUp(subIdx)
		if why == cgSessRefused && st.full.Load()+st.noPort.Load()+st.gridFull.Load()+
			st.ports.detRefused.Load()+st.collide.Load() == charged {
			// Nothing was counted: the one silent refusal mappingFor has is
			// "still indexed, still dying", which a moment later is not.
			return CGPinResult{}, CGPinRetry
		}
		return CGPinResult{}, CGPinNoResources
	}
	if reserved && !created && sub != nil {
		sub.ports.Add(-1)
	}
	if !reserved && created && sub != nil {
		sub.ports.Add(1) // see cgStore.newSession for why this is charged, not refused
	}
	if created && sub != nil {
		sub.pairAddr.CompareAndSwap(0, st.mappings.at(mapIdx).extAddr)
	}
	m := st.mappings.at(mapIdx)
	// One lease per mapping. The reference mappingFor took is ours to hand
	// back; a second lease on the same socket would otherwise leave the first
	// one's UnpinMapping counting against a reference it never held.
	if !m.pin.CompareAndSwap(0, subIdx+1) {
		if st.releaseMapping(mapIdx) && subIdx != cgNil {
			st.subs.at(subIdx).ports.Add(-1)
		}
		st.giveUp(subIdx)
		return CGPinResult{}, CGPinAlreadyPinned
	}
	st.pcpPinned.Add(1)
	st.bookDone.Add(1) // of subscriberAcquire: the lease keeps the reservation
	return CGPinResult{
		ExtAddr: m.extAddr, ExtPort: m.extPort,
		MapIdx: mapIdx, SubIdx: subIdx, Created: created,
	}, CGPinOK
}

// UnpinMapping releases a pin. The port comes back when the pin was the
// mapping's last reference, exactly as a session's reclaim would return it.
func (h *CGStoreHandle) UnpinMapping(mapIdx, subIdx uint32) {
	if h == nil || h.st == nil || mapIdx == cgNil {
		return
	}
	st := h.st
	st.bookBegun.Add(1)
	defer st.bookDone.Add(1)
	m := st.mappings.at(mapIdx)
	// Only the lease that set the pin may clear it. This catches a stale (mapIdx,
	// subIdx) if the mapping has no pin or another subscriber's. It cannot catch one if a
	// new lease has got the same two indices again. So the caller must use a token
	// once, and never one from before a store rebuild; the PCP server forgets a lease when it
	// ends it, and all of them on a rebuild.
	if !m.pin.CompareAndSwap(subIdx+1, 0) {
		return
	}
	st.pcpPinned.Add(-1)
	if st.releaseMapping(mapIdx) && subIdx != cgNil {
		st.subs.at(subIdx).ports.Add(-1)
	}
	st.subscriberRelease(subIdx)
}

// PinnedMappings is the number of mappings currently held by a PCP lease.
func (h *CGStoreHandle) PinnedMappings() int64 {
	if h == nil || h.st == nil {
		return 0
	}
	return h.st.pcpPinned.Load()
}

// MasqRuleFor returns the first rule whose source prefix contains src and
// whose scope admits the ingress table: the control-plane twin of
// natTable.masqFor, over the config rules rather than the compiled table. The
// two walk the same rules in the same order, so a PCP request is admitted for
// exactly the subscribers whose packets would be translated.
func MasqRuleFor(rules []NATMasqRule, src uint32, scope FibID) *NATMasqRule {
	for i := range rules {
		m := &rules[i]
		if src&m.Mask == m.Prefix && (!m.Scoped || m.Table == scope) {
			return m
		}
	}
	return nil
}
