package memif

import "github.com/atoonk/teraplane/internal/dataplane"

// Slave-side dataplane interface. A Peer (memif SLAVE) can be a forwarding
// interface just like a master Port — needed to build an in-process memif "cable"
// (master egress of VRF k connected to slave ingress of VRF k+1) so a single
// worker can forward across REAL memif interfaces between VRFs, the way VPP does
// with a master+slave pair on one socket. Ring roles are the slave's: it RECEIVES
// on M2S (from the master) and SENDS on S2M (toward the master).

// SetPort sets the peer's logical port index (InputIf on Read, matched by
// OutputIf on Write).
func (p *Peer) SetPort(port uint16) { p.port = port }

// Connected reports whether the slave handshake completed (the region is mapped).
func (p *Peer) Connected() bool { return p.region != nil }

// RxDrops returns received packets dropped because they fit neither the ring's buffers
// nor the pool's.
func (p *Peer) RxDrops() uint64 { return p.rxDrops }

// Read implements dataplane.Source for a slave: drain M2S frames the master
// forwarded to us into pool buffers, tagged with this interface's port. Mirrors
// RxBurst but copies into the pool (the packet then re-enters the graph).
func (p *Peer) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	n, room := 0, min(p.bufSize, dp.Pool.Capacity()-dataplane.Headroom)
	for i := range p.q {
		q := &p.q[i]
		tail := q.m2s.loadTail()
		k := 0
		for q.m2sTailSeen != tail && n < max {
			slot := q.m2sTailSeen
			ln := int(q.m2s.descLength(slot))
			off := int(q.m2s.descOffset(slot))
			if ln > room {
				// Not cut to fit: a part of a packet would be forwarded as if it were all.
				// (A packet in several slots is not put together here, dropped or not.)
				p.rxDrops++
				q.m2sTailSeen++
				q.m2sHead++
				k++
				continue
			}
			id, ok := dp.Pool.Alloc()
			if !ok {
				break
			}
			copy(dp.Pool.Data(id)[dataplane.Headroom:], p.region[off:off+ln])
			dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), p.port)
			f.Buffers[f.N] = id
			f.N++
			q.m2sTailSeen++
			q.m2sHead++
			k++
			n++
		}
		if k > 0 {
			q.m2s.storeHeadFlags(q.m2sHead, ringFlagMaskInt) // re-donate the consumed M2S buffers
		}
	}
	return n
}

// WriteIDs implements the slave TX: copy each pool buffer's live bytes into a free
// S2M slot of the first ring (toward the master), publish once, and free the
// pool buffers. Overflow (S2M full) is dropped and counted, matching
// Port.writeIDs.
func (p *Peer) WriteIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	// GSO chains cannot cross memif: drop whole, never truncate (see Port.writeIDs).
	w := 0
	for _, id := range ids {
		if dp.Pool.Meta(id).GSOType != 0 {
			p.txDrops++
			dp.Pool.FreeChain(id)
			continue
		}
		ids[w] = id
		w++
	}
	ids = ids[:w]
	q := &p.q[0]
	free := p.ringSize - int(q.s2mHead-q.s2m.loadTail())
	filled := 0
	for _, id := range ids {
		if filled >= free {
			p.txDrops += uint64(len(ids) - filled)
			break
		}
		m := dp.Pool.Meta(id)
		src := dp.Pool.Bytes(id, m)
		slot := q.s2mHead
		off := int(q.s2m.descOffset(slot))
		ln := len(src)
		if ln > p.bufSize {
			ln = p.bufSize
		}
		copy(p.region[off:off+ln], src[:ln])
		q.s2m.setDescLength(slot, uint32(ln))
		q.s2m.setDescFlags(slot, 0)
		q.s2mHead++
		filled++
	}
	if filled > 0 {
		q.s2m.storeHeadFlags(q.s2mHead, 0)
	}
	dp.Pool.FreeN(ids)
}

// Write implements dataplane.Sink for a slave.
func (p *Peer) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	p.WriteIDs(dp, f.Buffers[:f.N])
}
