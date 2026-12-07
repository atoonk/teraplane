package pktio

import (
	"github.com/atoonk/packetio"
	"github.com/atoonk/teraplane/internal/txretry"

	"github.com/atoonk/teraplane/internal/afpacket"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// The offload path: segmentation-offloaded traffic carried whole.
//
// A GRO-coalesced super-frame is one packet to the kernel and up to 64 KiB of
// bytes, and cutting it into MTU-sized segments in software costs about three
// times the CPU of handing it back to the kernel intact -- measured on this
// tree's own iperf rig at 14.5 Gbit/s and half a core against 5.1 Gbit/s and a
// whole one. So the graph carries such a frame as a CHAIN of pool buffers with
// a virtio descriptor beside it, and the egress port hands both to the kernel.
//
// The two sides of this file bridge that chain to packetio's model, which is
// one contiguous region frame per packet with an Offload struct beside it.
// Each direction therefore costs one copy of the super-frame that the native
// backend does not pay: on receive the frame is scattered into the chain, on
// transmit the chain is gathered back. Amortised over the ~44 segments a 64 KiB
// frame becomes, that is around 140 ns per segment per direction.

// maxOffloadFrame is the largest super-frame this port will accept or emit.
//
// On a one-frame-per-packet device it is the BACKEND's limit, not this
// tree's: with WithGSO a packetio frame is 64 KiB and its usable span is that
// less the receive headroom, so 65472 -- while dataplane's own ceiling is
// 65553. Frames in the 81-byte band between them are legal to the graph and
// refused by the backend, which is a drop with no counter unless it is
// caught here. On a multi-buffer device the per-frame limit bounds a
// SEGMENT, not a packet -- a super-frame arrives across many frames and
// leaves as gathered caller memory -- so only the plane's own ceiling
// applies, and using the frame size here would silently refuse every
// super-frame the small-frame configuration exists to carry.
func (p *Port) maxOffloadFrame() int {
	if p.multiBuf {
		return afpacket.MaxSuperFrame
	}
	if p.maxFrame > 0 {
		return p.maxFrame
	}
	return afpacket.MaxSuperFrame
}

// readBatchOffload is readBatch for a port whose backend reports offload
// support. Ordinary frames take the same copy path as before; a segmented one
// becomes a chain.
func (p *Port) readBatchOffload(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	p.Sweeps++
	if p.offRx == nil {
		return 0 // a transmit-only port: its receive queue belongs to another worker
	}
	if room := dataplane.MaxFrame - f.N; max > room {
		max = room
	}
	if max <= 0 {
		return 0
	}
	// Ask for at most as many DESCRIPTORS as the frame has room for packets.
	// A packet is one descriptor or several, so descriptors >= packets and a
	// batch of max descriptors can never yield more packets than there is
	// room for.
	//
	// Asking for more -- which this did, max*maxChainDescs, to be certain a
	// super-frame's whole run fit in one call -- overshoots badly on
	// single-descriptor traffic: 512 descriptors of small packets is 512
	// PACKETS, the frame takes 256, and the rest are already out of the ring
	// with nowhere to go. Recycling them is a silent drop that no counter
	// records. Unread descriptors left in the kernel's ring are backpressure
	// the kernel counts; packets pulled out and discarded are just gone.
	if p.multiBuf && max < maxChainDescs {
		// Not enough room to be sure one super-frame's run fits, and packetio
		// drops a chain too big for the batch it was handed. Leave the ring
		// alone: the next sweep starts on an empty frame with full room.
		return 0
	}
	descs, offs := p.offRx.ReceiveOffload(max)
	if len(descs) == 0 {
		p.fillRx() // see readBatch: an unfilled queue never receives
		return 0
	}
	pool := dp.Pool
	n := 0
	p.rxSegs = p.rxSegs[:0]
	total := 0
	var first packetio.Offload
	for i := range descs {
		src := p.reg.Frame(descs[i])
		if len(p.rxSegs) == 0 {
			first = offs[i]
		}
		p.rxSegs = append(p.rxSegs, src)
		total += len(src)
		if descs[i].Options&packetio.OptContinued != 0 {
			continue // the packet carries on into the next descriptor
		}
		// A whole packet: one descriptor, or the run just closed.
		if !p.emit(pool, f, first, total, &n) {
			p.RxNoBuffer += packetsIn(descs[i:])
			break
		}
		p.rxSegs = p.rxSegs[:0]
		total = 0
		// Cannot trigger -- packets <= descriptors <= max <= room -- but the
		// frame's buffer array is fixed-size and emit indexes it directly, so
		// the invariant is worth one compare per packet.
		if f.N >= dataplane.MaxFrame {
			break
		}
	}
	// Every descriptor goes home, including ones no buffer was found for.
	p.rxq.Recycle(descs)
	p.fillRx()
	p.RxPackets += uint64(n)
	return n
}

// packetsIn counts whole packets in a descriptor run: a descriptor that does
// not continue into the next one ends a packet. The receive counters mean
// packets on both paths, and on a multi-buffer device a descriptor count is
// several times the packet count it stands for.
func packetsIn(descs []packetio.Desc) uint64 {
	var n uint64
	for i := range descs {
		if descs[i].Options&packetio.OptContinued == 0 {
			n++
		}
	}
	return n
}

// emit turns the accumulated segments into one graph buffer or chain.
func (p *Port) emit(pool *dataplane.BufferPool, f *dataplane.Frame,
	o packetio.Offload, total int, n *int) bool {
	gsoType := o.GSOType &^ packetio.OffloadGSOECN
	if gsoType == 0 && len(p.rxSegs) == 1 {
		// Not segmented and it fit one frame: the ordinary path, one buffer.
		// packetio has already completed any partial checksum and cleared the
		// flag, so there is nothing left to finish.
		if !p.copyOne(pool, f, p.rxSegs[0]) {
			return false
		}
		*n++
		return true
	}
	if gsoType == 0 {
		// Several frames, no GSO type: a packet too big for one region frame
		// that the kernel did not segment -- a jumbo frame on a link whose MTU
		// exceeds the frame size. It cannot be carried as a chain, because
		// GSOType is the graph's ONLY chain discriminator: a chain whose head
		// says zero is transmitted head-only (truncated on the wire), never
		// has its partial checksum completed, and is freed as a single
		// buffer, which leaks its tails until the pool runs dry. So it is
		// LINEARIZED: gathered into one pool buffer when it fits, dropped and
		// counted when it does not (the pool tier is chosen from the largest
		// configured MTU, so a frame the port is allowed to carry fits).
		return p.copyGathered(pool, f, total)
	}
	if total > p.maxOffloadFrame() {
		p.RxOversize++
		return true // counted, not a buffer shortage: keep going
	}
	if total <= 0 {
		// A run of empty segments. AllocChainFromSegs refuses it, and that
		// refusal is indistinguishable from pool exhaustion at the call site,
		// which would abandon the good packets queued behind it.
		p.RxMalformed++
		return true
	}
	head, ok := pool.AllocChainFromSegs(p.rxSegs, 0, total)
	if !ok {
		return false
	}
	if gsoType != 0 {
		p.RxSegmented++
		p.RxSegBytes += uint64(total)
		// Parse for the offsets rather than trusting the kernel's: GRO does
		// not fill hdr_len/csum_start reliably. Only the first segment is
		// needed, and the headers are always inside it. The frame is parsed as
		// packetio delivers it, with a VLAN tag the NIC stripped already back
		// in place.
		hdrLen, csumStart, csumOff, parsed := afpacket.L4HeaderBounds(p.rxSegs[0])
		if !parsed {
			// The kernel's offsets, except hdr_len: on receive that is how much
			// of the packet the driver kept in one piece, 1518 on an X550 for
			// 70 bytes of headers. The graph reads it as the header length (to
			// decide whether the segments fit the egress MTU, and to segment),
			// so it is worked out from csum_start where that is possible.
			hdrLen, csumStart, csumOff = int(o.HdrLen), int(o.CsumStart), int(o.CsumOff)
			tcp := gsoType == dataplane.GSOTypeTCPv4 || gsoType == dataplane.GSOTypeTCPv6
			if o.Flags&packetio.OffloadNeedsCsum != 0 && (tcp || gsoType == dataplane.GSOTypeUDPL4) {
				if n, ok := afpacket.L4HeaderEnd(p.rxSegs[0], csumStart, !tcp); ok {
					hdrLen = n
				}
			}
		}
		pool.SetGSO(head, o.Flags, int(o.GSOSize), hdrLen, csumStart, csumOff)
	}
	// After AllocChainFromSegs, which zeroes the head's meta.
	m := pool.Meta(head)
	m.InputIf = p.Port
	m.GSOType = gsoType
	f.Buffers[f.N] = head
	f.N++
	*n++
	p.RxBytes += uint64(total)
	return true
}

// copyGathered is copyOne for a packet the backend delivered in several
// descriptors: the segments are laid end to end in one pool buffer.
func (p *Port) copyGathered(pool *dataplane.BufferPool, f *dataplane.Frame, total int) bool {
	id, ok := pool.Alloc()
	if !ok {
		return false
	}
	buf := pool.Data(id)[dataplane.Headroom:]
	if total > len(buf) || total <= 0 {
		p.RxOversize++
		pool.Free(id)
		return true
	}
	off := 0
	for _, seg := range p.rxSegs {
		off += copy(buf[off:], seg)
	}
	pool.Meta(id).Reset(dataplane.Headroom, uint16(off), p.Port)
	f.Buffers[f.N] = id
	f.N++
	p.RxBytes += uint64(off)
	return true
}

// copyOne is the ordinary single-frame receive, shared with the plain path.
func (p *Port) copyOne(pool *dataplane.BufferPool, f *dataplane.Frame, src []byte) bool {
	id, ok := pool.Alloc()
	if !ok {
		return false
	}
	buf := pool.Data(id)[dataplane.Headroom:]
	ln := len(src)
	if ln > len(buf) {
		// Consumed and dropped whole (see readBatch): true, because the
		// descriptor was dealt with, and false means the pool is empty.
		p.RxOversize++
		pool.Free(id)
		return true
	}
	copy(buf[:ln], src)
	pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), p.Port)
	f.Buffers[f.N] = id
	f.N++
	p.RxBytes += uint64(ln)
	return true
}

// writeIDsOffload transmits a run of buffers, any of which may be a chain.
//
// When the backend can transmit from caller memory, a chain goes out AS the
// chain it already is: one segment per buffer, pointed straight at pool
// bytes. Otherwise the whole chain is gathered into a single region frame,
// which costs a copy of the packet.
func (p *Port) writeIDsOffload(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	pool := dp.Pool
	if p.gatherTx != nil {
		p.writeGather(pool, ids)
		return
	}
	// Reclaim first, or the pending list fills and Transmit starts refusing.
	// Completion is per buffer, so this returns frames, not packets.
	// This gate only ever sees afpacket: it is the offload path, and the
	// backends whose NumCompleted does not poke the PMD (mlx5, dpdk) are
	// Offload=false and take SendFunc, which reclaims itself.
	if n := p.txq.NumCompleted(); n > 0 {
		p.txq.Complete(n)
	}
	p.writeGathered(pool, ids)
}

// maxChainDescs is the most descriptors one received packet can span, and so
// the smallest descriptor batch that is certain to carry any packet whole: a
// receive batch smaller than this is not taken at all, because packetio drops
// a chain that does not fit the batch it was given.
//
// The real worst case is 17 -- a 65553-byte super-frame across the 4032 usable
// bytes of the 4096-byte frames openPktioAFPDevice opens -- and this is more
// than double that, so a smaller frame size stays inside it.
const maxChainDescs = 40

// writeGather is the zero-copy transmit path: one segment per chain buffer,
// aimed at pool memory. The packets accepted are a prefix; anything past it
// is counted dropped, never half-sent, because the backend takes a packet's
// segments whole or not at all.
func (p *Port) writeGather(pool *dataplane.BufferPool, ids []dataplane.BufferID) {
	p.txSegs, p.txCnts, p.offs = p.txSegs[:0], p.txCnts[:0], p.offs[:0]
	pkts := 0
	for _, id := range ids {
		m := pool.Meta(id)
		if m.GSOType == 0 {
			p.txSegs = append(p.txSegs, pool.Bytes(id, m))
			p.txCnts = append(p.txCnts, 1)
			p.offs = append(p.offs, packetio.Offload{})
			p.TxBytes += uint64(m.Length)
			pkts++
			continue
		}
		total := pool.Total(id)
		flags, gsoSize, hdrLen, csumStart, csumOff := pool.GSO(id)
		// Validate before it can reach the device: a refused packet must cost
		// that packet, not the batch behind it.
		if gsoSize == 0 || hdrLen == 0 || hdrLen > total ||
			csumStart+csumOff+2 > total || total > afpacket.MaxSuperFrame {
			p.TxDropped++
			p.TxBadDescriptor++
			continue
		}
		n := 0
		for cur, ok := id, true; ok; cur, ok = pool.NextInChain(cur) {
			cm := pool.Meta(cur)
			if cm.Length == 0 {
				continue
			}
			p.txSegs = append(p.txSegs, pool.Bytes(cur, cm))
			n++
		}
		if n == 0 {
			p.TxDropped++
			continue
		}
		p.txCnts = append(p.txCnts, n)
		p.offs = append(p.offs, packetio.Offload{
			Flags: flags, GSOType: m.GSOType,
			HdrLen: uint16(hdrLen), GSOSize: uint16(gsoSize),
			CsumStart: uint16(csumStart), CsumOff: uint16(csumOff),
		})
		p.TxBytes += uint64(total)
		pkts++
	}
	// A short transmit is retried for the remainder (internal/txretry): the
	// segments of the first sent packets are skipped by their counts.
	sent, segOff := 0, 0
	for try := 0; sent < pkts && try < txretry.Attempts; try++ {
		if try > 0 && !txretry.Again(p.txq) {
			break
		}
		n, err := p.gatherTx.TransmitGather(p.txSegs[segOff:], p.txCnts[sent:], p.offs[sent:])
		if err != nil {
			p.TxErrors++
		}
		if n < pkts-sent {
			p.TxRingFull += uint64(pkts - sent - n)
		}
		for _, c := range p.txCnts[sent : sent+n] {
			segOff += c
		}
		sent += n
	}
	p.TxPackets += uint64(sent)
	p.TxDropped += uint64(pkts - sent)
	// Synchronous transmit: the pool owns every byte again already.
	pool.FreeChainN(ids)
}

// writeGathered is the single-frame path: the chain is copied into one frame.
func (p *Port) writeGathered(pool *dataplane.BufferPool, ids []dataplane.BufferID) {
	descs := p.txq.Alloc(len(ids))
	if len(descs) == 0 {
		p.TxDropped += uint64(len(ids))
		pool.FreeChainN(ids)
		return
	}
	p.offs = p.offs[:0]
	k := 0
	for _, id := range ids {
		if k == len(descs) {
			break
		}
		m := pool.Meta(id)
		w := p.reg.Writable(descs[k])
		total := pool.Total(id)
		if m.GSOType == 0 {
			total = int(m.Length)
		}
		if total > len(w) {
			// Counted in TxDropped below: this id never entered descs, so it
			// is already inside the len(ids)-sent difference. Named here too,
			// because it is size and not congestion.
			p.TxOversize++
			continue
		}
		var wrote int
		if m.GSOType != 0 {
			wrote = pool.ChainInto(id, w)
		} else {
			wrote = copy(w, pool.Bytes(id, m))
		}
		descs[k].Len = uint32(wrote)
		var o packetio.Offload
		if m.GSOType != 0 {
			flags, gsoSize, hdrLen, csumStart, csumOff := pool.GSO(id)
			o = packetio.Offload{
				Flags: flags, GSOType: m.GSOType,
				HdrLen: uint16(hdrLen), GSOSize: uint16(gsoSize),
				CsumStart: uint16(csumStart), CsumOff: uint16(csumOff),
			}
		}
		p.offs = append(p.offs, o)
		p.TxBytes += uint64(wrote)
		k++
	}
	// A short transmit is retried for the remainder (internal/txretry); the
	// descriptors stay ours until freed, so the unsent tail is offered again.
	sent := 0
	for try := 0; sent < k && try < txretry.Attempts; try++ {
		if try > 0 && !txretry.Again(p.txq) {
			break
		}
		n, err := p.offTx.TransmitOffload(descs[sent:k], p.offs[sent:k])
		if err != nil {
			p.TxErrors++
		}
		if n < k-sent {
			p.TxRingFull += uint64(k - sent - n)
		}
		sent += n
	}
	if k > sent {
		p.txq.Free(descs[sent:k])
	}
	if len(descs) > k {
		p.txq.Free(descs[k:])
	}
	p.TxPackets += uint64(sent)
	p.TxDropped += uint64(len(ids) - sent)
	pool.FreeChainN(ids)
}
