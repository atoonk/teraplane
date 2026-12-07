package vhostuser

import (
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// A net device has N queue pairs; queue pair qp uses vring index 2*qp for the
// guest's receive queue (the backend WRITES frames here) and 2*qp+1 for the
// guest's transmit queue (the backend READS frames here).
func rxVring(qp int) int { return 2 * qp }   // guest receives; backend transmits into it
func txVring(qp int) int { return 2*qp + 1 } // guest transmits; backend receives from it

// device is the per-connection state built by the handshake: the negotiated
// features, the mapped guest memory, and up to maxVrings virtqueues. Once
// ready() it is published to the dataplane via the server's atomic pointer.
//
// MULTIQUEUE: one connection carries N queue pairs. Each queue pair is driven by
// its OWN worker goroutine (receiveQueue/transmitQueue on distinct queue
// indices), so no mutable per-queue state is shared: the vring cursors and RX
// gather scratch are per-vring, and the shared device state (mem table, txHdr) is
// set once before queue pair 0 publishes and read-only thereafter. Higher queue
// pairs come up AFTER publish, so the control goroutine DOES keep building the
// device — but each ring's worker-visible state is handed off through that ring's
// atomic `active` gate (release on SET_VRING_ENABLE / acquire in the worker's
// ready() check), so a worker never reads a field the control goroutine is still
// writing. This is memif's immutability contract applied per queue pair.
//
// POST-PUBLISH SAFETY: once published is set (queue pair 0 has gone live to a
// worker), worker-visible configuration must not CHANGE. The rule is "reject
// changes, accept idempotent re-sends" — because real QEMU re-sends the same
// SET_FEATURES / SET_MEM_TABLE (unchanged) as it initializes each queue pair's
// vhost_dev over the one connection. So SET_FEATURES/SET_PROTOCOL_FEATURES are
// applied only if the value is unchanged (a differing value → reject), and
// SET_MEM_TABLE is a no-op if the region layout is identical (a different layout,
// which would unmap guest RAM under a worker → reject). A per-ring setter that
// re-resolves or re-cursors a ring (NUM/ADDR/BASE) is rejected while that ring is
// frozen() — published AND active; to reconfigure a live ring the frontend first
// quiesces it (GET_VRING_BASE clears active atomically), exactly how QEMU drives
// it. KICK/CALL are always allowed: the kickfd is never read on the hot path and
// the callfd is an atomic swapped safely (QEMU sends these after the ring is
// live). Bringing up a fresh (never-active) queue pair and disabling a ring are
// the only true mutations that survive publish, both race-free via the atomic
// gate. Rejection drops the connection; the frontend reconnects for a clean
// re-handshake. This closes the unmap-under-worker and torn-slice races a hostile
// frontend could trigger while interoperating with real QEMU's handshake.
type device struct {
	mc        *msgConn
	features  uint64        // negotiated virtio features (after SET_FEATURES)
	protocol  uint64        // negotiated vhost-user protocol features
	hdrLen    int           // virtio-net header size implied by features
	owned     bool          // SET_OWNER received
	csumRX    bool          // VIRTIO_NET_F_CSUM negotiated: complete guest-offloaded L4 checksums on RX
	gsoRX     bool          // HOST_TSO4/6 negotiated: guest may send us large TSO super-frames
	eventIdx  bool          // VIRTIO_RING_F_EVENT_IDX negotiated: precise kick suppression
	guestMTU  atomic.Uint32 // the MTU the frontend named in NET_SET_MTU (0: never sent); reporting only
	published bool          // qp0 has gone live to a worker: global config is frozen (set by server)
	rejects   *atomic.Uint64
	mem       *memTable
	vrings    [maxVrings]*vring
	staleFds  []int                // superseded callfds, closed at teardown (see setVringFd)
	txHdr     [netHdrLenMerge]byte // zeroed TX net header template (num_buffers=1); read-only

	// Teardown interlock. A worker loads the device pointer once per batch
	// and then works inside it; the control goroutine retires devices and
	// unmaps them a cycle later. That cycle used to be the whole argument
	// for safety ("any worker that held one finished its batch long before")
	// -- a statement about time, not about ordering, and the race detector
	// caught close() nilling mem while receiveQueue was reading it. Now a
	// worker holds a reference for the batch and close waits for it.
	refs    [maxRefSlots]refSlot
	closing atomic.Bool
}

// maxRefSlots bounds the per-worker striping. Workers are numbered from 0;
// anything at or above this shares slot 0, which is correct, only contended.
const maxRefSlots = 64

// refSlot is one worker's reference count, padded to a cache line. A single
// shared counter measurably cost throughput on the shared-queue shape (see
// memif's copy of this comment and RESULTS-MLX5.md): every worker wrote the
// same line every batch.
type refSlot struct {
	n atomic.Int32
	_ [60]byte
}

// acquire takes a reference for the duration of one batch, reporting false if
// the device is being torn down (the caller must then behave as if no guest
// were connected). release drops it.
//
// The two atomics are sequentially consistent, which is what makes the
// handshake with close correct: a worker increments and THEN reads closing,
// close stores closing and THEN reads the count, so at least one of the two
// sees the other and the device is never unmapped under a live reader.
func (d *device) acquire(worker int) bool {
	s := &d.refs[refIndex(worker)]
	s.n.Add(1)
	if d.closing.Load() {
		s.n.Add(-1)
		return false
	}
	return true
}

func (d *device) release(worker int) { d.refs[refIndex(worker)].n.Add(-1) }

func refIndex(worker int) int {
	if worker < 0 || worker >= maxRefSlots {
		return 0
	}
	return worker
}

// refsHeld sums the stripes. Only the control goroutine calls it.
func (d *device) refsHeld() int32 {
	var n int32
	for i := range d.refs {
		n += d.refs[i].n.Load()
	}
	return n
}

func newDevice(mc *msgConn) *device {
	d := &device{mc: mc, hdrLen: netHdrLen, rejects: new(atomic.Uint64)}
	for i := range d.vrings {
		d.vrings[i] = newVring()
	}
	d.txHdr[numBuffersOff] = 1 // num_buffers = 1 (we never span buffers)
	return d
}

// ready reports whether queue pair 0 is set up and enabled — the publish
// threshold. Higher queue pairs come up incrementally; their workers check
// queuePairReady per call.
func (d *device) ready() bool { return d.mem != nil && d.queuePairReady(0) }

func (d *device) queuePairReady(qp int) bool {
	if qp < 0 || 2*qp+1 >= maxVrings {
		return false
	}
	return d.mem != nil && d.vrings[rxVring(qp)].ready() && d.vrings[txVring(qp)].ready()
}

// acceptsGSO reports whether this device's guest negotiated the receive offload
// required to accept a super-frame of the given GSO type intact (GSO passthrough
// egress). MRG_RXBUF is always negotiated, so a multi-buffer frame is deliverable.
func (d *device) acceptsGSO(g gsoMeta) bool {
	f := g.requiredGuestFeature()
	if f < 0 {
		return false
	}
	return d.features&(1<<uint(f)) != 0
}

// receiveQueue drains frames the guest transmitted on queue pair qp, stripping
// the virtio-net header. Runs on that queue pair's worker goroutine.
func (d *device) receiveQueue(qp, max int, c *gsoCounters, deliver func([]byte, gsoMeta) bool, deliverSegs func([][]byte, int, int, gsoMeta) bool) int {
	return d.vrings[txVring(qp)].receive(d.mem, d.hdrLen, d.csumRX, d.gsoRX, c, max, deliver, deliverSegs)
}

// transmitMergedSrcs writes one super-frame (srcs[0]=virtio-net header, rest =
// chain buffers) to the guest on queue pair qp across N mergeable RX buffers,
// copying straight from the chain. Returns false (nothing written) if the guest
// ring can't hold it — the caller drops.
func (d *device) transmitMergedSrcs(qp int, srcs [][]byte) bool {
	return d.vrings[rxVring(qp)].transmitMergedSrcs(d.mem, srcs)
}

// armQueueKick arms wake-on-work for queue pair qp's guest-transmit ring and
// reports whether sleeping is safe (see vring.armGuestKick). Worker goroutine.
func (d *device) armQueueKick(qp int) bool { return d.vrings[txVring(qp)].armGuestKick() }

// queueKickFD returns the eventfd the guest kicks for queue pair qp's transmit
// ring, or -1. The fd stays open at least until this device retires (staleFds
// discipline), so a worker polling it within a batch never sees it reused.
func (d *device) queueKickFD(qp int) int { return int(d.vrings[txVring(qp)].kickfd.Load()) }

// transmitQueue enqueues frames to the guest on queue pair qp, prepending the
// virtio-net header. Runs on that queue pair's worker goroutine. The header stays
// all-zero (num_buffers=1): we never set DATA_VALID, because teraplane does not
// verify inbound L4 checksums and must not vouch for one — a fully-checksummed
// frame with flags=0 is verified by the guest and is always safe.
func (d *device) transmitQueue(qp int, next func() ([]byte, bool)) (sent, oversize int) {
	return d.vrings[rxVring(qp)].transmit(d.mem, d.hdrLen, d.txHdr[:], next)
}

// close unmaps guest memory and closes all eventfds. It waits for any worker
// still inside a batch on this device to leave first: retiring the device
// makes new batches skip it, and the reference count covers the ones already
// in flight. Runs on the control goroutine, so a brief wait costs the
// datapath nothing.
func (d *device) close() {
	d.closing.Store(true)
	if !d.waitIdle(2 * time.Second) {
		// A worker has been inside a batch for two seconds: it is wedged,
		// not slow. Leaking this mapping is the safe end of that trade --
		// unmapping memory a live reader still holds is a SIGSEGV, and the
		// leak is bounded by how often a guest can reconnect.
		slog.Warn("vhost-user: a worker is still inside a retired device; leaving its memory mapped",
			"refs", d.refsHeld())
		return
	}
	for _, v := range d.vrings {
		v.close()
	}
	for _, fd := range d.staleFds {
		unix.Close(fd)
	}
	d.staleFds = nil
	d.mem.unmap()
	d.mem = nil
}

// waitIdle waits for every in-flight batch to leave the device. Spins briefly
// (a batch is microseconds) before parking, so the common case costs one poll.
func (d *device) waitIdle(limit time.Duration) bool {
	for i := 0; d.refsHeld() != 0; i++ {
		if i < 1000 {
			runtime.Gosched()
			continue
		}
		if limit <= 0 {
			return false
		}
		time.Sleep(time.Millisecond)
		limit -= time.Millisecond
	}
	return true
}

// handle dispatches one control message, mutating device state. It returns an
// error to drop the connection. This is the vhost-user handshake state machine;
// the frontend drives it, we reply to queries and apply setters. Every payload
// length is validated before use — a short/oversized message is a hostile input.
func (d *device) handle(h header, payload []byte, fds []int) error {
	// Any message that isn't a memory/ring fd carrier must not smuggle fds.
	needFd := h.req == reqSetMemTable || h.req == reqSetVringKick ||
		h.req == reqSetVringCall || h.req == reqSetVringErr || h.req == reqSetLogFd ||
		h.req == reqSetLogBase || h.req == reqSetBackendReqFd
	if !needFd {
		closeAll(fds)
		fds = nil
	}
	needReply := h.flags&flagNeedReply != 0

	// Post-publish, global configuration is frozen: a message that would CHANGE it
	// races or unmaps state a worker is using. But real QEMU RE-SENDS the same
	// SET_FEATURES / SET_MEM_TABLE (unchanged) as it initializes each queue pair's
	// vhost_dev — those are benign no-ops and must be accepted. So each handler
	// below rejects only an actual CHANGE once published; an identical re-send is
	// applied as a no-op. (reqGet* are pure reads; SET_OWNER/RESET_OWNER touch only
	// `owned`, which no worker reads, so they are always safe.)
	switch h.req {
	case reqGetFeatures:
		return d.replyU64(reqGetFeatures, backendFeatures)
	case reqSetFeatures:
		v, err := u64(payload)
		if err != nil {
			return err
		}
		if d.published && v != d.features {
			if d.anyActive() {
				return d.rejectLive(h.req) // changing negotiated features under a worker
			}
			// Every ring is stopped: the guest reset the device (its kernel
			// driver handing over to a DPDK one, or testpmd restarting) and is
			// negotiating afresh. The server starts a new device for it.
			return errRenegotiate
		}
		d.features = v
		d.hdrLen = hdrLenFor(v)
		d.csumRX = v&(1<<featVirtioNetCsum) != 0
		d.gsoRX = v&((1<<featVirtioNetHostTSO4)|(1<<featVirtioNetHostTSO6)) != 0
		d.eventIdx = v&(1<<featRingEventIdx) != 0
		return d.maybeAck(h, needReply, true)
	case reqGetProtocolFeatures:
		return d.replyU64(reqGetProtocolFeatures, backendProtocolFeatures)
	case reqSetProtocolFeatures:
		v, err := u64(payload)
		if err != nil {
			return err
		}
		if d.published && v != d.protocol {
			return d.rejectLive(h.req)
		}
		d.protocol = v
		return d.maybeAck(h, needReply, true)
	case reqSetOwner:
		d.owned = true
		return d.maybeAck(h, needReply, true)
	case reqResetOwner:
		d.owned = false
		return d.maybeAck(h, needReply, true)
	case reqGetQueueNum:
		return d.replyU64(reqGetQueueNum, maxQueuePairs)
	case reqSetMemTable:
		return d.setMemTable(h, payload, fds, needReply)
	case reqSetVringNum:
		return d.setVringNum(h, payload, needReply)
	case reqSetVringAddr:
		return d.setVringAddr(h, payload, needReply)
	case reqSetVringBase:
		return d.setVringBase(h, payload, needReply)
	case reqGetVringBase:
		return d.getVringBase(payload)
	case reqSetVringKick:
		return d.setVringFd(h, payload, fds, needReply, true)
	case reqSetVringCall:
		return d.setVringFd(h, payload, fds, needReply, false)
	case reqSetVringErr:
		closeAll(fds) // we don't use the err fd
		return d.maybeAck(h, needReply, true)
	case reqSetVringEnable:
		return d.setVringEnable(h, payload, needReply)
	case reqNetSetMTU:
		// The frontend passing its host_mtu through. Informational: the
		// frame size we carry is the interface's configured mtu, and a guest
		// that sets a larger one simply has its oversize frames counted at
		// RX. Recorded so `show interfaces` can show the two disagreeing.
		v, err := u64(payload)
		if err != nil {
			return err
		}
		d.guestMTU.Store(uint32(min(v, 0xffff)))
		slog.Info("vhost-user: frontend set the guest MTU", "mtu", v)
		return d.maybeAck(h, needReply, true)
	case reqSetBackendReqFd, reqSetLogBase, reqSetLogFd:
		closeAll(fds) // migration / backend-channel: not supported
		return d.maybeAck(h, needReply, true)
	default:
		// Unknown or out-of-range request: refuse rather than guess.
		return fmt.Errorf("vhost-user: unexpected request %d", h.req)
	}
}

func (d *device) setMemTable(h header, payload []byte, fds []int, needReply bool) error {
	if d.published {
		// Post-publish: accept only an identical re-send (QEMU's per-queue-pair
		// vhost_dev init re-sends the same table). A DIFFERENT table would unmap
		// guest RAM under a running worker — reject. Either way, don't remap.
		defer closeAll(fds)
		if d.mem.sameLayout(payload) {
			return d.maybeAck(h, needReply, true)
		}
		return d.rejectLive(h.req)
	}
	if d.mem != nil {
		d.mem.unmap() // a re-sent table replaces the old mapping
		d.mem = nil
	}
	t, err := newMemTable(payload, fds) // consumes fds (closes them)
	if err != nil {
		return err
	}
	d.mem = t
	// re-resolve any rings whose addresses already arrived, and refresh their
	// readiness (a ring enabled before the mem table arrived goes live here).
	for _, v := range d.vrings {
		if v.haveNum && v.haveAddr {
			v.resolve(d.mem)
			d.refreshActive(v)
		}
	}
	return d.maybeAck(h, needReply, true)
}

func (d *device) qindex(payload []byte) (int, error) {
	if len(payload) < 4 {
		return 0, fmt.Errorf("vhost-user: short vring message")
	}
	idx := int(le.Uint32(payload[0:4]))
	if idx < 0 || idx >= maxVrings {
		return 0, fmt.Errorf("vhost-user: vring index %d out of range", idx)
	}
	return idx, nil
}

// fdIndex is the ring index of a KICK/CALL/ERR message: a u64 whose low 8
// bits are the index and whose bit 8 says "no fd". Read as qindex reads the
// other ring messages (the whole low u32), a polling guest's SET_VRING_CALL
// for ring 3 named ring 259, was refused as out of range, and the connection
// dropped: a DPDK guest could not attach without QEMU's reconnect.
func fdIndex(payload []byte) (int, error) {
	if len(payload) < 8 {
		return 0, fmt.Errorf("vhost-user: bad vring fd message")
	}
	idx := int(le.Uint64(payload[0:8]) & 0xff)
	if idx >= maxVrings {
		return 0, fmt.Errorf("vhost-user: vring index %d out of range", idx)
	}
	return idx, nil
}

// errRenegotiate asks the server to retire this device and continue the same
// connection on a fresh one: the frontend changed global configuration
// (SET_FEATURES) after go-live, but with every ring stopped, which is a
// device reset, not a change under a worker.
var errRenegotiate = errors.New("vhost-user: device reset, renegotiating")

// anyActive reports whether a worker may be inside any ring.
func (d *device) anyActive() bool {
	for _, v := range d.vrings {
		if v.active.Load() {
			return true
		}
	}
	return false
}

// successor is the fresh device that continues this connection after a reset:
// connection-level state (protocol features, owner, the guest's MTU, the
// shared reject counter) carries over; everything the reset re-sends starts
// empty.
func (d *device) successor() *device {
	n := newDevice(d.mc)
	n.protocol = d.protocol
	n.owned = d.owned
	n.rejects = d.rejects
	n.guestMTU.Store(d.guestMTU.Load())
	// Enable state is per connection, not per negotiation: QEMU enables the
	// rings BEFORE it re-sends features (see vring.stopped), and does not
	// enable them again for the new device.
	// Each ring then starts on its new SET_VRING_KICK, which QEMU sends after
	// the ring's size, addresses and base: inherited enable alone would make it
	// live at SET_VRING_ADDR and refuse the SET_VRING_BASE that follows.
	for i, v := range d.vrings {
		n.vrings[i].enabled = v.enabled
		n.vrings[i].stopped = true
	}
	return n
}

func (d *device) setVringNum(h header, payload []byte, needReply bool) error {
	// struct vhost_vring_state: u32 index, u32 num
	idx, err := d.qindex(payload)
	if err != nil || len(payload) < 8 {
		return fmt.Errorf("vhost-user: bad SET_VRING_NUM")
	}
	num := le.Uint32(payload[4:8])
	if num == 0 || num > maxRingSize || num&(num-1) != 0 {
		return fmt.Errorf("vhost-user: vring num %d invalid", num)
	}
	v := d.vrings[idx]
	if d.frozen(v) {
		return d.rejectLive(h.req) // resizing a live ring: quiesce (GET_VRING_BASE) first
	}
	v.num, v.haveNum = uint16(num), true
	if v.haveAddr && d.mem != nil {
		v.resolve(d.mem)
	}
	d.refreshActive(v)
	return d.maybeAck(h, needReply, true)
}

func (d *device) setVringAddr(h header, payload []byte, needReply bool) error {
	// struct vhost_vring_addr: u32 index, u32 flags, u64 desc, u64 used, u64 avail, u64 log
	if len(payload) < 40 {
		return fmt.Errorf("vhost-user: bad SET_VRING_ADDR")
	}
	idx, err := d.qindex(payload)
	if err != nil {
		return err
	}
	v := d.vrings[idx]
	if d.frozen(v) {
		return d.rejectLive(h.req) // re-pointing a live ring's memory: quiesce first
	}
	v.descHVA = le.Uint64(payload[8:16])
	v.usedHVA = le.Uint64(payload[16:24])
	v.availHVA = le.Uint64(payload[24:32])
	v.haveAddr = true
	if v.haveNum && d.mem != nil {
		if !v.resolve(d.mem) {
			return fmt.Errorf("vhost-user: vring %d addresses out of range", idx)
		}
	}
	d.refreshActive(v)
	return d.maybeAck(h, needReply, true)
}

func (d *device) setVringBase(h header, payload []byte, needReply bool) error {
	idx, err := d.qindex(payload)
	if err != nil || len(payload) < 8 {
		return fmt.Errorf("vhost-user: bad SET_VRING_BASE")
	}
	base := uint16(le.Uint32(payload[4:8]))
	v := d.vrings[idx]
	if d.frozen(v) {
		return d.rejectLive(h.req) // rewriting a live ring's cursors would race the worker
	}
	v.lastAvail = base
	v.usedIdx = base
	v.lastPub = base // EVENT_IDX kick window starts here
	return d.maybeAck(h, needReply, true)
}

func (d *device) getVringBase(payload []byte) error {
	idx, err := d.qindex(payload)
	if err != nil {
		return err
	}
	v := d.vrings[idx]
	v.enabled = false     // GET_VRING_BASE stops the ring
	v.stopped = true      // until a new SET_VRING_KICK (see vring.stopped)
	v.active.Store(false) // retract the worker-visible gate; worker stops next batch
	out := make([]byte, 8)
	le.PutUint32(out[0:4], uint32(idx))
	le.PutUint32(out[4:8], uint32(v.lastAvail))
	return d.mc.reply(reqGetVringBase, out)
}

func (d *device) setVringFd(h header, payload []byte, fds []int, needReply, kick bool) error {
	idx, err := fdIndex(payload)
	if err != nil {
		closeAll(fds)
		return fmt.Errorf("vhost-user: bad vring fd message")
	}
	// KICK/CALL are safe to (re)set at any time: the kickfd is never read on the
	// hot path (we poll, not wait), and the callfd is an atomic swapped without
	// racing the worker. QEMU legitimately sends these AFTER SET_VRING_ADDR (i.e.
	// after the ring may already be live), so they are NOT frozen post-publish.
	// payload u64: low 8 bits = index, bit 8 (0x100) = "no fd".
	noFd := le.Uint64(payload[0:8])&0x100 != 0
	var fd int = -1
	if !noFd {
		if len(fds) < 1 {
			return fmt.Errorf("vhost-user: vring fd message without fd")
		}
		fd = fds[0]
		closeAll(fds[1:])
	} else {
		closeAll(fds)
	}
	v := d.vrings[idx]
	// Don't close a superseded kick/call fd inline: a worker may be polling
	// (kickfd, adaptive sleep) or notifying (callfd) on it. Stash and close at
	// device teardown, when no worker can hold it — this also prevents an
	// fd-number reuse from redirecting a stray read or notify write.
	var old int32
	if kick {
		old = v.kickfd.Swap(int32(fd))
	} else {
		old = v.callfd.Swap(int32(fd))
	}
	if old >= 0 {
		d.staleFds = append(d.staleFds, int(old))
	}
	if kick {
		v.stopped = false // a kick is what starts a ring (vhost-user spec)
		d.refreshActive(v)
	}
	return d.maybeAck(h, needReply, true)
}

// frozen reports whether a ring may no longer have its memory/size/cursors
// mutated: true once the device is published (workers exist) AND this ring is
// active (its worker is polling it). A not-yet-enabled ring of a higher queue
// pair is still mutable (multiqueue bring-up); a quiesced ring (GET_VRING_BASE
// cleared active) becomes mutable again, enabling the standard stop-reconfig-
// resume flow. Control-goroutine call; the worker only writes active via enable.
func (d *device) frozen(v *vring) bool { return d.published && v.active.Load() }

func (d *device) setVringEnable(h header, payload []byte, needReply bool) error {
	idx, err := d.qindex(payload)
	if err != nil || len(payload) < 8 {
		return fmt.Errorf("vhost-user: bad SET_VRING_ENABLE")
	}
	enable := le.Uint32(payload[4:8]) != 0
	v := d.vrings[idx]
	if enable && d.mem != nil && v.haveNum && v.haveAddr {
		v.resolve(d.mem)
	}
	v.enabled = enable
	d.refreshActive(v)
	return d.maybeAck(h, needReply, true)
}

// refreshActive recomputes a ring's worker-visible readiness gate. A ring is
// live once it is both enabled and resolved — and QEMU sends those in EITHER
// order (it enables early, then configures), so this is called on every
// transition (enable AND resolve), not just SET_VRING_ENABLE. The atomic Store is
// the release that pairs with the worker's ready() acquire — every field written
// before it (including eventIdx here) is visible to the worker.
func (d *device) refreshActive(v *vring) {
	v.eventIdx = d.eventIdx
	v.active.Store(v.enabled && v.desc != nil && !v.stopped)
}

// rejectLive counts and reports a control message that arrived after the device
// (or the target ring) went live and would race worker state. The caller returns
// the error, which drops the connection; the frontend must reconnect.
func (d *device) rejectLive(req request) error {
	d.rejects.Add(1)
	return fmt.Errorf("vhost-user: %v after go-live (reconnect required)", req)
}

// --- reply helpers ---

func (d *device) replyU64(req request, v uint64) error {
	p := make([]byte, 8)
	le.PutUint64(p, v)
	return d.mc.reply(req, p)
}

func (d *device) maybeAck(h header, needReply, ok bool) error {
	if needReply {
		return d.mc.ack(h.req, ok)
	}
	return nil
}

func u64(payload []byte) (uint64, error) {
	if len(payload) < 8 {
		return 0, fmt.Errorf("vhost-user: expected u64 payload, got %d bytes", len(payload))
	}
	return le.Uint64(payload[0:8]), nil
}
