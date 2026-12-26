package vhostuser

import (
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// vring is one split virtqueue: a descriptor table plus an available ring
// (driver→device) and a used ring (device→driver), all in guest memory. For a
// single-queue-pair net device there are two: queue 0 is the guest's RECEIVE
// queue (we write frames into it — "transmit" from the backend's view), queue 1
// is the guest's TRANSMIT queue (we read frames from it — "receive").
//
// Everything the guest controls — the ring size, the ring addresses, the
// descriptor addr/len/flags/next, and the avail/used indices — is untrusted.
// Buffer access goes through memTable.translateGPA; the chain walks are bounded
// by the ring size so a looping or over-long chain cannot hang or over-read; and
// the available count is clamped to the ring size so a bogus avail.idx cannot
// make us process more slots than exist.
type vring struct {
	num  uint16 // ring size (power of two)
	mask uint16 // num-1

	desc  []byte // descriptor table view (num*16 bytes)
	avail []byte // avail ring view
	used  []byte // used ring view

	lastAvail uint16 // our cursor into the avail ring
	usedIdx   uint16 // our producer index into the used ring
	lastPub   uint16 // usedIdx at the previous publish (EVENT_IDX kick window)
	eventIdx  bool   // VIRTIO_RING_F_EVENT_IDX negotiated (set before active; see refreshActive)

	// placed is how many frames this transmit has put in used entries, visible
	// how many of them the guest has been shown. They differ only between
	// putUsed and publishUsed, and matter when guest memory faults in between.
	placed, visible int

	kickfd atomic.Int32 // guest→backend notify; the ADAPTIVE-POLL sleep waits on it
	callfd atomic.Int32 // backend→guest notify; both atomic so they can be swapped
	//                     safely during setup while the worker reads them

	scratch []byte   // per-ring RX gather buffer (so concurrent workers don't share)
	segbuf  []byte   // per-ring GSO segment build buffer (one segment at a time)
	segs    [][]byte // per-ring scratch of validated guest-descriptor views (direct RX)

	txHdr  [netHdrLenMerge]byte // per-ring header for a merged plain frame (num_buffers is patched)
	txSrcs [2][]byte            // per-ring [header, frame] for the merged path

	// active is the WORKER-VISIBLE readiness gate. The control goroutine fully
	// populates the ring (desc/avail/used/scratch/cursors) and only THEN stores
	// true (a release); the worker's ready() Load is the matching acquire, so
	// every field write is visible before the worker touches the ring. This is
	// what makes incremental multiqueue bring-up race-free: higher queue pairs
	// are set up AFTER queue pair 0 has published the device, so a plain field
	// read/write between control and worker would race — the atomic orders them.
	active atomic.Bool

	// staged setup from the per-field messages; the ring is usable once both
	// the size and the addresses have arrived. These are control-goroutine-only
	// (read before active is set); the worker never touches them.
	descHVA, availHVA, usedHVA uint64
	haveNum, haveAddr, enabled bool

	// stopped: GET_VRING_BASE stopped the ring, and per the vhost-user spec
	// only a new SET_VRING_KICK starts it again. Enabling is separate: QEMU
	// resetting a guest's device sends GET_VRING_BASE on every ring, then
	// SET_VRING_ENABLE 1 on every ring, then the new driver's features and
	// addresses. Without this the enable revived each ring at the OLD driver's
	// addresses, and a worker wrote received packets into descriptors the
	// guest had already freed. Control-goroutine-only, like the fields above.
	stopped bool
}

func newVring() *vring {
	v := &vring{}
	v.kickfd.Store(-1)
	v.callfd.Store(-1)
	return v
}

// ready reports whether the ring has been fully set up and enabled. Called on
// the worker hot path every batch; the atomic Load is the acquire that pairs
// with setVringEnable's release (see the active field).
func (v *vring) ready() bool { return v.active.Load() }

// resolve computes the desc/avail/used byte-slice views from the staged guest
// addresses, bounds-checking each against the memory table. Returns false (and
// leaves the ring unusable) on any out-of-range address or bad size.
func (v *vring) resolve(t *memTable) bool {
	if !v.haveNum || !v.haveAddr || v.num == 0 || v.num > maxRingSize || v.num&(v.num-1) != 0 {
		return false
	}
	descLen := uint64(v.num) * 16
	availLen := uint64(4) + uint64(v.num)*2 + 2 // flags, idx, ring[num], used_event
	usedLen := uint64(4) + uint64(v.num)*8 + 2  // flags, idx, ring[num]*8, avail_event
	d, ok1 := t.translateHVA(v.descHVA, descLen)
	a, ok2 := t.translateHVA(v.availHVA, availLen)
	u, ok3 := t.translateHVA(v.usedHVA, usedLen)
	if !ok1 || !ok2 || !ok3 {
		return false
	}
	v.desc, v.avail, v.used = d, a, u
	v.mask = v.num - 1
	if v.scratch == nil {
		v.scratch = make([]byte, maxPayload)
	}
	if v.segbuf == nil {
		v.segbuf = make([]byte, gsoSegCap)
	}
	return true
}

// --- untrusted field accessors (all bounds-guaranteed by resolve's sizing) ---

func (v *vring) descAddr(i uint16) uint64  { return le.Uint64(v.desc[int(i)*16:]) }
func (v *vring) descLen(i uint16) uint32   { return le.Uint32(v.desc[int(i)*16+8:]) }
func (v *vring) descFlags(i uint16) uint16 { return le.Uint16(v.desc[int(i)*16+12:]) }
func (v *vring) descNext(i uint16) uint16  { return le.Uint16(v.desc[int(i)*16+14:]) }

func (v *vring) availRing(slot uint16) uint16 { return le.Uint16(v.avail[4+int(slot)*2:]) }

// availIdx / availFlags read the guest's producer index and interrupt flag.
// loadU16 is //go:noinline so the shared-memory read is not hoisted out of the
// poll loop. On x86 (TSO) the aligned 16-bit load is atomic and correctly
// ordered against the guest's ring writes; a weakly-ordered port would need an
// explicit acquire barrier here (documented limitation).
func (v *vring) availIdx() uint16   { return loadU16(v.avail[2:]) }
func (v *vring) availFlags() uint16 { return loadU16(v.avail[0:]) }

// putUsed records a completed descriptor chain and advances our used index.
func (v *vring) putUsed(head uint16, ln uint32) {
	slot := v.usedIdx & v.mask
	u := v.used[4+int(slot)*8:]
	le.PutUint32(u[0:4], uint32(head))
	le.PutUint32(u[4:8], ln)
	v.usedIdx++
}

// publishUsed makes our used-ring additions visible to the guest (release) and
// kicks the guest's callfd if it needs one.
//
// Without EVENT_IDX the guest can only suppress via the avail NO_INTERRUPT flag,
// so we kick once per publish — an eventfd write(2) per batch, which profiling
// showed at ~20% of the worker core. With VIRTIO_RING_F_EVENT_IDX the guest
// publishes `used_event` (the trailing u16 of the avail ring): "interrupt me only
// when used.idx passes this". We kick only when this publish crosses it, which
// under streaming load suppresses nearly all kicks.
//
// MISSED-WAKEUP ORDERING: the guest writes used_event and then re-checks
// used.idx (with its own barrier); we must make our used.idx store visible
// BEFORE reading used_event, or both sides can pass each other and the guest
// sleeps forever. That is a StoreLoad ordering, which x86-TSO does NOT give
// plain code — hence the fullFence() between the store and the load.
//
// used_event is guest-controlled (untrusted): any value only changes WHETHER we
// kick. A hostile guest can force a kick per publish (today's cost) or suppress
// its own wakeups — self-harm only.
func (v *vring) publishUsed(added bool) {
	storeU16(v.used[2:], v.usedIdx) // release on x86-TSO; see availIdx note
	v.visible = v.placed
	if !added {
		return
	}
	cf := v.callfd.Load()
	if cf < 0 {
		v.lastPub = v.usedIdx
		return
	}
	kick := false
	if v.eventIdx {
		fullFence() // StoreLoad: publish used.idx before reading used_event
		usedEvent := loadU16(v.avail[4+int(v.num)*2:])
		kick = vringNeedEvent(usedEvent, v.usedIdx, v.lastPub)
	} else {
		kick = v.availFlags()&availNoInterrupt == 0
	}
	v.lastPub = v.usedIdx
	if kick {
		var one [8]byte
		one[0] = 1
		_, _ = unix.Write(int(cf), one[:])
	}
}

// vringNeedEvent is the virtio spec's vring_need_event: does the move from old
// to new (mod 2^16) cross event+1? Written exactly as the spec's unsigned-wrap
// formula so index wraparound behaves.
func vringNeedEvent(event, new, old uint16) bool {
	return uint16(new-event-1) < uint16(new-old)
}

// armGuestKick prepares this (guest-transmit) ring for the ADAPTIVE-POLL sleep:
// ask the guest to kick on its next avail publish, then report whether it is
// safe to sleep (true = no work is already pending).
//
// The lost-wakeup discipline is the mirror image of publishUsed's: we store
// avail_event = lastAvail ("kick me on the next add"), FENCE (a StoreLoad
// ordering plain x86-TSO code does not give), then RE-CHECK the avail index. A
// guest that published before seeing our arm is caught by the re-check; a guest
// that publishes after will see the armed avail_event (its own publish->fence->
// check discipline) and kick the eventfd we are about to poll. The stale-kick
// drain sits between arm and re-check so history can't cause a spurious wake,
// while a kick racing the drain still lands after it (poll sees it readable).
//
// Non-EVENT_IDX peers kick unconditionally (we never set VRING_USED_F_NO_NOTIFY),
// so for them arming is just drain + re-check. A ring that isn't ready has no
// producer — sleeping is safe; the runner's safety timeout bounds reconnects.
func (v *vring) armGuestKick() bool {
	if !v.ready() {
		return true
	}
	if v.eventIdx {
		storeU16(v.used[4+int(v.num)*8:], v.lastAvail) // avail_event: next add kicks
	}
	if fd := v.kickfd.Load(); fd >= 0 {
		drainEventFD(int(fd)) // pre-sleep only: fd freshly loaded, device alive
	}
	fullFence()
	return v.availIdx() == v.lastAvail
}

// drainEventFD empties a nonblocking eventfd counter.
func drainEventFD(fd int) {
	var buf [8]byte
	_, _ = unix.Read(fd, buf[:])
}

// suppressGuestKicks advances avail_event (the trailing u16 of the used ring) so
// the guest skips ITS kicks — we poll, so guest->device notifications are pure
// overhead (a vmexit per guest batch). Called from the poll loop when EVENT_IDX
// is on. Correctness does not depend on this value: we never wait for kicks.
func (v *vring) suppressGuestKicks() {
	storeU16(v.used[4+int(v.num)*8:], v.lastAvail+0x8000)
}

// receive drains the descriptor chains the guest has made available on THIS
// (guest-transmit) ring, decodes and strips each virtio-net header, and calls
// deliver with every resulting Ethernet frame — one for a plain frame, N for a
// GSO super-frame (segmented in place; see deliverGathered). scratch gathers
// chained buffers. Returns the number of frames delivered. Malformed/dropped
// chains are still marked used so the ring never stalls; a GSO frame that would
// overflow the caller's remaining room is left in the ring for the next batch so
// it is segmented atomically.
func (v *vring) receive(t *memTable, hdrLen int, csumRX, gsoRX bool, c *gsoCounters, max int, deliver func([]byte, gsoMeta) bool, deliverSegs func([][]byte, int, int, gsoMeta) bool) int {
	if !v.ready() {
		return 0
	}
	if v.eventIdx {
		v.suppressGuestKicks() // we poll: spare the guest its notify vmexits
	}
	avail := v.availIdx()
	inFlight := int(uint16(avail - v.lastAvail))
	if inFlight > int(v.num) { // hostile avail.idx: never more in flight than the ring
		inFlight = int(v.num)
	}
	delivered, added := 0, false
	for p := 0; p < inFlight && delivered < max; p++ {
		head := v.availRing(v.lastAvail & v.mask)

		// DIRECT GSO PASSTHROUGH RX: hand the validated guest-descriptor segments
		// straight to the chain builder — one copy (guest -> chain) instead of two
		// (guest -> scratch -> chain). Handles only the well-formed common case; any
		// other shape (fragmented header, malformed chain, non-GSO, invalid GSO
		// metadata) returns handled=false and falls through to the battle-tested
		// gather path below, which validates and consumes it exactly as before.
		if passthroughEnabled.Load() && gsoRX && deliverSegs != nil {
			n, total, handled, stop := v.receiveDirect(t, head, hdrLen, c, deliverSegs)
			if handled {
				v.lastAvail++
				added = true
				delivered += n
				v.putUsed(head, total)
				if stop {
					break // chain-alloc backpressure
				}
				continue
			}
		}

		frame, total, ok := v.gather(t, head, v.scratch)
		if !ok { // malformed chain: consume and skip so the ring never stalls
			v.lastAvail++
			added = true
			v.putUsed(head, uint32(total))
			continue
		}
		n, deferFrame, stop := v.deliverGathered(frame, hdrLen, csumRX, gsoRX, c, delivered, max, deliver)
		if deferFrame {
			break // a GSO frame that needs more room than is left this batch
		}
		v.lastAvail++
		added = true
		delivered += n
		v.putUsed(head, uint32(total))
		if stop {
			break // backpressure: pool exhausted mid-delivery
		}
	}
	v.publishUsed(added)
	return delivered
}

// receiveDirect attempts the single-copy passthrough delivery of the descriptor
// chain at head: collect bounds-checked views of the guest segments (no copy),
// validate the virtio-net header and GSO metadata IN PLACE, and hand the segments
// to deliverSegs (which copies them straight into a pool buffer chain).
//
// It handles ONLY the well-formed case: a valid descriptor chain whose first
// segment contains the whole virtio-net header plus the replicated L2/L3/L4
// headers contiguously (what real guests produce). Everything else — fragmented
// headers, malformed chains, non-GSO frames, bad GSO metadata — returns
// handled=false so the caller's gather path deals with it; this path never
// consumes or drops hostile input itself.
func (v *vring) receiveDirect(t *memTable, head uint16, hdrLen int, c *gsoCounters, deliverSegs func([][]byte, int, int, gsoMeta) bool) (delivered int, total uint32, handled, stop bool) {
	segs, tot, ok := v.collectSegs(t, head)
	if !ok || len(segs) == 0 || len(segs[0]) < hdrLen {
		return 0, 0, false, false // malformed or fragmented header: gather path
	}
	hdr := segs[0][:hdrLen]
	gsoType := hdr[hdrGSOTypeOff] &^ virtioNetHdrGSOECN
	if gsoType != virtioNetHdrGSOTCPV4 && gsoType != virtioNetHdrGSOTCPV6 {
		return 0, 0, false, false // ordinary frame (or UFO): gather path, unchanged
	}
	h := rxHdr{
		gsoType:   gsoType,
		mss:       int(le.Uint16(hdr[hdrGSOSizeOff:])),
		hdrLen:    int(le.Uint16(hdr[hdrHdrLenOff:])),
		csumStart: int(le.Uint16(hdr[hdrCsumStart:])),
		csumOff:   int(le.Uint16(hdr[hdrCsumOffset:])),
		needsCsum: hdr[hdrFlagsOff]&virtioNetHdrFNeedsCsum != 0,
	}
	ethTotal := int(tot) - hdrLen
	ethHdr := segs[0][hdrLen:]
	// The replicated headers must be contiguous in the first segment for in-place
	// validation; a (hostile) guest that fragments them goes to the gather path.
	if h.hdrLen < 0 || h.hdrLen > len(ethHdr) {
		return 0, 0, false, false
	}
	plan, ok := planTSOHdr(h, ethHdr, ethTotal)
	if !ok {
		return 0, 0, false, false // invalid GSO metadata: gather path rejects it
	}
	if c != nil {
		c.rxObjects.Add(1)
		c.rxSegments.Add(uint64(plan.Count))
	}
	g := gsoMeta{
		gsoType: h.gsoType, mss: uint16(h.mss), hdrLen: uint16(h.hdrLen),
		csumStart: uint16(h.csumStart), csumOff: uint16(h.csumOff),
	}
	if h.needsCsum {
		g.flags = virtioNetHdrFNeedsCsum
	}
	if !deliverSegs(segs, hdrLen, ethTotal, g) {
		return 0, tot, true, true // chain alloc failed: consume + drop + backpressure
	}
	return 1, tot, true, false
}

// collectSegs walks the (readable) descriptor chain at head collecting
// bounds-checked views of every segment into the per-ring segs scratch — the
// no-copy analogue of gather, with identical hostile-input bounds: hops capped at
// the ring size, every address through the translator, total capped at maxPayload.
func (v *vring) collectSegs(t *memTable, head uint16) ([][]byte, uint32, bool) {
	v.segs = v.segs[:0]
	idx := head
	total := 0
	for hops := 0; hops < int(v.num); hops++ {
		if idx >= v.num {
			return nil, uint32(total), false
		}
		flags := v.descFlags(idx)
		if flags&descIndirect != 0 { // negotiated off; refuse
			return nil, uint32(total), false
		}
		ln := v.descLen(idx)
		buf, valid := t.translateGPA(v.descAddr(idx), uint64(ln))
		if !valid || total+int(ln) > maxPayload {
			return nil, uint32(total), false
		}
		v.segs = append(v.segs, buf)
		total += int(ln)
		if flags&descNext == 0 {
			return v.segs, uint32(total), true
		}
		idx = v.descNext(idx)
	}
	return nil, uint32(total), false // chain too long / loops
}

// deliverGathered turns one gathered super-frame into deliver() calls. It returns
// the number of frames delivered, whether the frame should be DEFERRED (left in
// the ring untouched because a GSO frame's segments don't all fit the caller's
// remaining room), and whether the caller signalled backpressure (stop).
func (v *vring) deliverGathered(frame []byte, hdrLen int, csumRX, gsoRX bool, c *gsoCounters, delivered, max int, deliver func([]byte, gsoMeta) bool) (n int, deferFrame, stop bool) {
	h, ok := parseRxHdr(frame, hdrLen)
	if !ok {
		return 0, false, false // shorter than the virtio header: drop
	}
	if h.gsoType == virtioNetHdrGSONone {
		if csumRX && h.needsCsum {
			if !completeL4Checksum(h.eth, h.csumStart, h.csumOff) {
				return 0, false, false // out-of-range csum offsets: drop
			}
		}
		if !deliver(h.eth, gsoMeta{}) {
			return 0, false, true
		}
		return 1, false, false
	}
	if !gsoRX {
		return 0, false, false // GSO not negotiated but frame tagged: drop
	}
	plan, ok := planTSO(h)
	if !ok {
		return 0, false, false // malformed/unsupported super-frame: drop
	}
	if c != nil { // a valid GSO super-frame arrived (whether we pass it or segment it)
		c.rxObjects.Add(1)
		c.rxSegments.Add(uint64(plan.Count))
	}
	// PASSTHROUGH: deliver the whole validated super-frame with its GSO descriptor
	// (one call); the egress port decides pass-through vs drop. planTSO has already
	// enforced that every header the graph needs is within the frame (hdr_len <
	// gsoSegCap < a head buffer), so the "headers in buffer 0" invariant holds.
	if passthroughEnabled.Load() {
		g := gsoMeta{
			gsoType: h.gsoType, mss: uint16(h.mss), hdrLen: uint16(h.hdrLen),
			csumStart: uint16(h.csumStart), csumOff: uint16(h.csumOff),
		}
		if h.needsCsum {
			g.flags = virtioNetHdrFNeedsCsum
		}
		if !deliver(h.eth, g) {
			return 0, false, true // chain alloc failed: backpressure/drop
		}
		return 1, false, false
	}
	// Otherwise segment (the default). Atomic: if the whole set won't fit the
	// remaining room and we've already delivered something, defer to the next
	// batch; nothing delivered yet means the count (bounded by PlanGSO) always fits.
	if plan.Count > max-delivered && delivered > 0 {
		return 0, true, false
	}
	if c != nil {
		c.segmented.Add(1)
	}
	for i := 0; i < plan.Count; i++ {
		segLen := buildSeg(h.eth, &plan, i, v.segbuf)
		if !deliver(v.segbuf[:segLen], gsoMeta{}) {
			return i, false, true // pool exhausted partway (lossy; TCP recovers)
		}
	}
	return plan.Count, false, false
}

// gather walks a (readable) descriptor chain from head, copying every segment
// into scratch, and returns the contiguous bytes. Bounded to v.num descriptors
// so a chain that loops or is over-long is rejected, not followed forever.
func (v *vring) gather(t *memTable, head uint16, scratch []byte) (frame []byte, total int, ok bool) {
	idx := head
	for hops := 0; hops < int(v.num); hops++ {
		if idx >= v.num {
			return nil, total, false
		}
		flags := v.descFlags(idx)
		if flags&descIndirect != 0 { // negotiated off; refuse
			return nil, total, false
		}
		ln := v.descLen(idx)
		buf, valid := t.translateGPA(v.descAddr(idx), uint64(ln))
		if !valid || total+int(ln) > len(scratch) {
			return nil, total, false
		}
		copy(scratch[total:], buf)
		total += int(ln)
		if flags&descNext == 0 {
			return scratch[:total], total, true
		}
		idx = v.descNext(idx)
	}
	return nil, total, false // chain too long / loops
}

// transmit writes frames into the (guest-receive) ring: for each frame pulled
// from next, it takes the next available writable descriptor chain, prepends an
// hdrLen-byte zeroed virtio-net header, and scatters the bytes across the chain.
// Returns the number of frames enqueued (bounded by available guest buffers)
// and the number refused because no guest buffer holds them.
//
// A frame larger than the descriptor chain at the head of the avail ring --
// a jumbo to a mergeable guest, which posts buffers of a page or so -- goes
// out across several RX buffers with MRG_RXBUF (transmitMergedSrcs), exactly
// as a GSO super-frame does. Without MRG_RXBUF there is nothing to spread it
// over: the frame is dropped and counted as oversize, and the guest buffer
// is returned empty so the ring does not stall.
func (v *vring) transmit(t *memTable, hdrLen int, hdr []byte, next func() ([]byte, bool)) (sent, oversize int) {
	if !v.ready() {
		return 0, 0
	}
	added := false
	// Bounded by the guest's posted entries, re-read per frame: a merged
	// frame consumes several at once (against the live index, so the guest
	// posting more mid-batch cannot leave lastAvail past a snapshot), so a
	// frame count is not a bound.
	for v.lastAvail != v.availIdx() {
		frame, ok := next()
		if !ok {
			break
		}
		head := v.availRing(v.lastAvail & v.mask)
		// header (hdrLen bytes, zeroed with num_buffers=1) then the frame.
		total := hdrLen + len(frame)
		if total > int(v.descLen(head)) && total > v.writableCapValidated(t, head) {
			// Too big for this guest buffer. Merge across several when the
			// guest can take that; the merged path consumes its own avail
			// entries, so lastAvail is left where it is.
			if hdrLen == netHdrLenMerge {
				copy(v.txHdr[:], hdr[:hdrLen])
				v.txSrcs[0], v.txSrcs[1] = v.txHdr[:hdrLen], frame
				if v.transmitMergedSrcs(t, v.txSrcs[:]) {
					sent++
					continue
				}
				break // not enough posted right now: ring full, the caller counts the rest
			}
			v.lastAvail++
			added = true
			v.putUsed(head, 0)
			oversize++
			continue
		}
		v.lastAvail++
		added = true
		wrote := v.scatter(t, head, hdr[:hdrLen], frame)
		if wrote == total {
			v.putUsed(head, uint32(total))
			sent++
			v.placed++
		} else {
			v.putUsed(head, 0) // descriptor went bad under us: return it empty, don't stall
		}
	}
	v.publishUsed(added)
	return sent, oversize
}

// scatter writes hdr then frame across the writable descriptor chain at head,
// returning how many bytes were placed. Bounded to v.num descriptors; every
// descriptor must be device-writable and in range.
func (v *vring) scatter(t *memTable, head uint16, hdr, frame []byte) int {
	idx := head
	written := 0
	srcs := [2][]byte{hdr, frame}
	si, so := 0, 0
	for hops := 0; hops < int(v.num) && si < len(srcs); hops++ {
		if idx >= v.num {
			return written
		}
		flags := v.descFlags(idx)
		if flags&descWrite == 0 { // guest must have offered a writable buffer
			return written
		}
		buf, valid := t.translateGPA(v.descAddr(idx), uint64(v.descLen(idx)))
		if !valid {
			return written
		}
		pos := 0
		for si < len(srcs) && pos < len(buf) {
			n := copy(buf[pos:], srcs[si][so:])
			pos += n
			so += n
			written += n
			if so == len(srcs[si]) {
				si++
				so = 0
			}
		}
		if flags&descNext == 0 {
			break
		}
		idx = v.descNext(idx)
	}
	return written
}

// transmitMergedSrcs writes one large frame — srcs[0] is the virtio-net header
// (num_buffers patched in place), the rest are the payload pieces (a buffer
// chain's buffers) — into the guest-receive ring across as many RX buffers as it
// takes, using MRG_RXBUF. This is the single-copy egress path: chain -> guest,
// no contiguous staging buffer. It adds to placed and visible, which
// device.transmitMergedSrcs and device.transmitQueue set to zero per call.
//
// ALL-OR-NOTHING: the peek pass validates BOTH the capacity and the translation
// of every descriptor it will use before anything is consumed; if the guest has
// not posted enough valid writable buffers the call returns false having touched
// nothing, so a partial frame is never delivered and the ring never stalls. (A
// guest that mutates its own descriptors between our peek and write can only
// truncate a frame delivered to itself — memory-safe, self-harm only.)
func (v *vring) transmitMergedSrcs(t *memTable, srcs [][]byte) bool {
	if !v.ready() || len(srcs) == 0 || len(srcs[0]) < numBuffersOff+2 {
		return false
	}
	need := 0
	for _, s := range srcs {
		need += len(s)
	}
	avail := v.availIdx()
	room := int(uint16(avail - v.lastAvail))
	if room > int(v.num) {
		room = int(v.num)
	}
	// Peek: count the RX buffers required, validating capacity AND translations.
	// Reads the avail ring without consuming (lastAvail untouched until write).
	nbuf, have := 0, 0
	for have < need {
		if nbuf >= room {
			return false // not enough RX buffers posted: drop, consume nothing
		}
		c := v.writableCapValidated(t, v.availRing((v.lastAvail+uint16(nbuf))&v.mask))
		if c == 0 {
			return false // unwritable/untranslatable buffer: refuse, consume nothing
		}
		have += c
		nbuf++
	}
	le.PutUint16(srcs[0][numBuffersOff:], uint16(nbuf)) // num_buffers = N (MRG_RXBUF)
	si, so := 0, 0                                      // source cursor: srcs[si][so:]
	added := false
	for i := 0; i < nbuf; i++ {
		head := v.availRing(v.lastAvail & v.mask)
		w := v.writeIntoSrcs(t, head, srcs, &si, &so)
		v.putUsed(head, uint32(w))
		v.lastAvail++
		added = true
	}
	v.placed++
	v.publishUsed(added)
	return true
}

// writableCapValidated returns the device-writable capacity of the RX descriptor
// chain at head, counting ONLY descriptors that translate cleanly — so a peek
// that passes guarantees the write pass cannot hit an untranslatable descriptor
// (short of the guest racing its own ring). 0 if the first descriptor is bad.
func (v *vring) writableCapValidated(t *memTable, head uint16) int {
	total, idx := 0, head
	for hops := 0; hops < int(v.num); hops++ {
		if idx >= v.num {
			return total
		}
		flags := v.descFlags(idx)
		if flags&descWrite == 0 {
			return total
		}
		ln := v.descLen(idx)
		if _, valid := t.translateGPA(v.descAddr(idx), uint64(ln)); !valid {
			return total
		}
		total += int(ln)
		if flags&descNext == 0 {
			return total
		}
		idx = v.descNext(idx)
	}
	return total
}

// writeIntoSrcs streams the source pieces into the writable descriptor chain at
// head, advancing the shared (si, so) cursor across calls, and returns the bytes
// written into THIS chain. Bounds identical to writableCapValidated.
func (v *vring) writeIntoSrcs(t *memTable, head uint16, srcs [][]byte, si *int, so *int) int {
	written, idx := 0, head
	for hops := 0; hops < int(v.num) && *si < len(srcs); hops++ {
		if idx >= v.num {
			return written
		}
		flags := v.descFlags(idx)
		if flags&descWrite == 0 {
			return written
		}
		buf, valid := t.translateGPA(v.descAddr(idx), uint64(v.descLen(idx)))
		if !valid {
			return written
		}
		pos := 0
		for *si < len(srcs) && pos < len(buf) {
			n := copy(buf[pos:], srcs[*si][*so:])
			pos += n
			*so += n
			written += n
			if *so == len(srcs[*si]) {
				*si++
				*so = 0
			}
		}
		if flags&descNext == 0 {
			return written
		}
		idx = v.descNext(idx)
	}
	return written
}

// close releases the ring's eventfds.
func (v *vring) close() {
	if kf := v.kickfd.Swap(-1); kf >= 0 {
		unix.Close(int(kf))
	}
	if cf := v.callfd.Swap(-1); cf >= 0 {
		unix.Close(int(cf))
	}
}

// loadU16 / storeU16 are //go:noinline so shared-memory index accesses are not
// hoisted or elided by the compiler. See availIdx for the memory-ordering note.
//
//go:noinline
func loadU16(b []byte) uint16 { return le.Uint16(b) }

//go:noinline
func storeU16(b []byte, v uint16) { le.PutUint16(b, v) }

// fullFence is a full memory barrier (StoreLoad included). Go guarantees
// sequential consistency for sync/atomic operations, and on x86 a LOCK'd RMW is
// a full fence — exactly what the used.idx-store / used_event-load ordering in
// publishUsed needs. One atomic add per publish is noise next to the eventfd
// write(2) it lets us skip.
var fenceWord uint32

func fullFence() { atomic.AddUint32(&fenceWord, 0) }
