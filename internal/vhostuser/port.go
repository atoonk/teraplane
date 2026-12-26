package vhostuser

import (
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/shmguard"
)

// Port adapts a vhost-user Server to the router's dataplane Source/Sink contract:
// Read pulls frames the guest transmitted into pool buffers, Write pushes the
// graph's outbound frames to the guest. It is the thin bridge between the
// protocol core (which speaks frames as byte slices) and the pool-buffer world;
// the security-critical vring/memory work all lives below in the Server/device.
//
// Exactly one worker goroutine drives a Port's Read/Write. For multiqueue, one
// Server has N Ports (one per queue pair), each driven by its own worker.
type Port struct {
	srv        *Server
	cfg        Config
	qp         int           // queue-pair index this Port drives (0 for single-queue)
	txDrops    atomic.Uint64 // frames dropped because no guest was connected / no ring room
	txOversize atomic.Uint64 // frames no guest RX buffer could hold (a jumbo to a guest without MRG_RXBUF)
	// rxOversize counts guest frames larger than one packet buffer. The
	// guest's MTU, not ours, sizes what it hands us: a frame that does not
	// fit is dropped whole rather than delivered short, so a truncated
	// packet never enters the graph looking like a valid one.
	rxOversize atomic.Uint64
	gso        gsoCounters // GSO passthrough observability (per queue pair)

	// worker-local scratch for passthrough egress (one worker drives a Port):
	hdrBuf [netHdrLenMerge]byte // the virtio-net header we prepend
	srcs   [][]byte             // header + chain-buffer views for the scatter TX
	plain  []dataplane.BufferID // the ordinary frames of a batch that has super-frames too
}

var (
	_ dataplane.Source = (*Port)(nil)
	_ dataplane.Sink   = (*Port)(nil)
)

// Open starts a vhost-user backend server for one interface and returns its Port.
func Open(cfg Config) (*Port, error) {
	srv, err := Listen(cfg)
	if err != nil {
		return nil, err
	}
	return &Port{srv: srv, cfg: cfg}, nil
}

// Server returns the underlying server (for the multiqueue path, which drives
// N Ports over one server).
func (p *Port) Server() *Server { return p.srv }

// QueuePort returns a Port driving queue pair qp of this server; used by the
// multiqueue runner path to give each worker one queue pair. All share the
// server (one socket, one control goroutine, one guest-memory mapping).
func (s *Server) QueuePort(qp int) *Port {
	return &Port{srv: s, cfg: s.cfg, qp: qp}
}

// Read drains frames the guest has transmitted into up to max pool buffers,
// depositing each at Headroom and stamping metadata for classification. Returns
// the count. Allocation-free beyond the pool; returns 0 when no guest is
// connected. The frame delivered by the device is copied out before the device
// reuses its gather buffer, so a plain copy is safe.
func (p *Port) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	d := p.srv.Device()
	if d == nil {
		return 0
	}
	// Held for the batch: the control goroutine may retire and unmap this
	// device at any moment (device.acquire).
	if !d.acquire(dp.WorkerID()) {
		return 0
	}
	defer d.release(dp.WorkerID())
	if room := dataplane.MaxFrame - f.N; max > room {
		max = room
	}
	if max <= 0 {
		return 0
	}
	start := f.N
	p.receive(dp, d, f, max)
	return f.N - start
}

// receive drains the guest's transmit ring into f, up to max frames. The
// caller holds a reference on d.
//
// What was delivered is what f has gained: when guest memory goes away in the
// middle, the frames already in f stay and are forwarded. An ordinary frame is
// copied from the ring's own scratch, so a fault finds no buffer allocated for
// it; a super-frame's chain is copied from guest memory by AllocChainFromSegs,
// which frees what it did not finish.
func (p *Port) receive(dp *dataplane.Dataplane, d *device, f *dataplane.Frame, max int) {
	defer p.srv.contain(d, shmguard.Arm())
	// stampGSO finishes a freshly built super-frame chain: metadata + counters.
	stampGSO := func(head dataplane.BufferID, gso gsoMeta, frameLen int) {
		p.gso.bumpHWM(uint64(dp.Pool.ChainCapacity(frameLen)))
		m := dp.Pool.Meta(head)
		m.InputIf = p.cfg.Port
		m.GSOType = gso.gsoType
		dp.Pool.SetGSO(head, gso.flags, int(gso.mss), int(gso.hdrLen), int(gso.csumStart), int(gso.csumOff))
		f.Buffers[f.N] = head
		f.N++
	}
	d.receiveQueue(p.qp, max, &p.gso,
		// contiguous delivery: ordinary frames, plus GSO frames the direct path
		// declined (fragmented headers etc. — the gathered fallback).
		func(frame []byte, gso gsoMeta) bool {
			if gso.isGSO() {
				head, ok := dp.Pool.AllocChainFrom(frame) // all-or-nothing
				if !ok {
					p.gso.allocFail.Add(1)
					return false
				}
				stampGSO(head, gso, len(frame))
				return true
			}
			id, ok := dp.Pool.Alloc()
			if !ok {
				return false // pool exhausted: stop, leave the rest available
			}
			buf := dp.Pool.Data(id)[dataplane.Headroom:]
			ln := len(frame)
			if ln > len(buf) {
				p.rxOversize.Add(1)
				dp.Pool.Free(id)
				return true // consumed: the guest's descriptor is returned, the frame is not ours
			}
			copy(buf, frame[:ln])
			dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(ln), p.cfg.Port)
			f.Buffers[f.N] = id
			f.N++
			return true
		},
		// direct delivery: validated guest segments copied straight into a chain
		// (single copy). skip = virtio-net header bytes; total = frame bytes.
		func(segs [][]byte, skip, total int, gso gsoMeta) bool {
			head, ok := dp.Pool.AllocChainFromSegs(segs, skip, total) // all-or-nothing
			if !ok {
				p.gso.allocFail.Add(1)
				return false
			}
			stampGSO(head, gso, total)
			return true
		})
}

// Write pushes every buffer in the frame to the guest and frees them.
func (p *Port) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	p.writeIDs(dp, f.Buffers[:f.N])
}

// writeIDs pushes a run of buffers to the guest's receive ring (used by the
// MultiPort demux). It takes ownership of ids and frees them all. GSO super-frame
// chains (GSOType != 0, present only when passthrough is enabled) are handled one
// at a time via multi-buffer TX; ordinary frames are batched.
func (p *Port) writeIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	d := p.srv.Device()
	if d != nil && !d.acquire(dp.WorkerID()) {
		d = nil // being torn down: same handling as no guest at all
	} else if d != nil {
		defer d.release(dp.WorkerID())
	}
	if d == nil {
		for _, id := range ids { // no peer: a super-frame is a disconnected-peer drop
			if dp.Pool.Meta(id).GSOType != 0 {
				p.gso.dropPeer.Add(1)
			} else {
				p.txDrops.Add(1)
			}
		}
		dp.Pool.FreeChainN(ids) // ids may be super-frame heads: chain-aware free
		return
	}
	if left := p.transmit(dp, d, ids); left > 0 {
		p.txDrops.Add(uint64(left)) // guest memory went away before the guest was shown them
	}
}

// transmit sends ids to the guest: the super-frames one at a time, then the
// ordinary frames as one batch. It owns ids and frees every head once, with
// its chain, however it ends; nothing under it frees a buffer. The caller
// holds a reference on d.
//
// It returns how many frames nobody has counted, which is zero unless guest
// memory went away. The named result is what makes that work: left counts down
// as frames are counted, and when a fault ends the function in the middle, the
// caller gets the value it has then, less the frames the guest was shown.
//
// A frame is shown to the guest when the used index is published. One that is
// only copied into guest memory is not sent, and one that is published is,
// even if the notification after it faults.
func (p *Port) transmit(dp *dataplane.Dataplane, d *device, ids []dataplane.BufferID) (left int) {
	first := 0 // the first super-frame
	for first < len(ids) && dp.Pool.Meta(ids[first]).GSOType == 0 {
		first++
	}
	plain := ids
	if first == len(ids) {
		defer dp.Pool.FreeN(ids) // ordinary single buffers: bulk free
	} else {
		defer dp.Pool.FreeChainN(ids)
	}
	left = len(ids)
	sending, super := false, false
	var head dataplane.BufferID // the super-frame being sent, while super
	defer func() {
		if sending { // interrupted: the guest may have been shown some
			n := d.framesVisible(p.qp)
			left -= n
			if super && n > 0 {
				p.countPassed(dp, head)
			}
		}
	}()
	defer p.srv.contain(d, shmguard.Arm())
	if first < len(ids) {
		// The ordinary frames are gathered aside: ids stays as it is, for the
		// one free above.
		plain = append(p.plain[:0], ids[:first]...)
		for _, id := range ids[first:] {
			if dp.Pool.Meta(id).GSOType == 0 {
				plain = append(plain, id)
				continue
			}
			head, super, sending = id, true, true
			p.transmitSuperFrame(dp, d, id)
			sending = false
			left--
		}
		super = false
		p.plain = plain
	}
	if len(plain) == 0 {
		return left
	}
	i := 0
	sending = true
	sent, oversize := d.transmitQueue(p.qp, func() ([]byte, bool) {
		if i >= len(plain) {
			return nil, false
		}
		id := plain[i]
		i++
		return dp.Pool.Bytes(id, dp.Pool.Meta(id)), true
	})
	sending = false
	if oversize > 0 {
		p.txOversize.Add(uint64(oversize)) // no guest buffer holds the frame (no MRG_RXBUF)
	}
	if sent+oversize < len(plain) {
		p.txDrops.Add(uint64(len(plain) - sent - oversize)) // guest ring full: backpressure drop
	}
	return 0
}

// transmitSuperFrame emits one GSO super-frame chain to the guest, or drops
// it, and counts which. The chain stays the caller's. It passes through
// only if the connected peer negotiated the matching receive offload; otherwise
// (no GUEST_TSO, disconnected mid-flow) it drops — the documented phase-3a
// fallback — and TCP recovers.
func (p *Port) transmitSuperFrame(dp *dataplane.Dataplane, d *device, head dataplane.BufferID) {
	flags, mss, hdrLen, csumStart, csumOff := dp.Pool.GSO(head)
	g := gsoMeta{gsoType: dp.Pool.Meta(head).GSOType, flags: flags, mss: uint16(mss),
		hdrLen: uint16(hdrLen), csumStart: uint16(csumStart), csumOff: uint16(csumOff)}

	if !d.acceptsGSO(g) {
		p.gso.dropPeer.Add(1)
		return
	}
	// Zero-staging egress: scatter [virtio-net header | chain buffers] straight
	// into the guest's RX descriptors — no contiguous copy.
	hdr := p.hdrBuf[:]
	for i := range hdr {
		hdr[i] = 0
	}
	hdr[hdrFlagsOff] = g.flags // NEEDS_CSUM: the peer completes the offloaded checksum
	hdr[hdrGSOTypeOff] = g.gsoType
	le.PutUint16(hdr[hdrHdrLenOff:], g.hdrLen)
	le.PutUint16(hdr[hdrGSOSizeOff:], g.mss)
	le.PutUint16(hdr[hdrCsumStart:], g.csumStart)
	le.PutUint16(hdr[hdrCsumOffset:], g.csumOff)
	p.srcs = append(p.srcs[:0], hdr)
	for id, ok := head, true; ok; id, ok = dp.Pool.NextInChain(id) {
		p.srcs = append(p.srcs, dp.Pool.Bytes(id, dp.Pool.Meta(id)))
	}

	if d.transmitMergedSrcs(p.qp, p.srcs) {
		p.countPassed(dp, head)
	} else {
		p.txDrops.Add(1) // guest RX ring couldn't hold it (all-or-nothing)
	}
}

// countPassed counts one super-frame the guest was given.
func (p *Port) countPassed(dp *dataplane.Dataplane, head dataplane.BufferID) {
	p.gso.passObj.Add(1)
	p.gso.passBytes.Add(uint64(dp.Pool.Total(head)))
}

// Connected reports whether a guest has completed the handshake.
func (p *Port) Connected() bool { return p.srv.Connected() }

// LinkState reports the interface's link: queue pair 0 ready, and the
// generation it came up in (see Server.LinkState). The same for every
// queue port of one interface.
func (p *Port) LinkState() (up bool, gen uint64) { return p.srv.LinkState() }

// Socket returns the listen path.
func (p *Port) Socket() string { return p.cfg.Socket }

// Queue returns the queue-pair index this Port drives (0 for single-queue).
func (p *Port) Queue() int { return p.qp }

// ArmWait arms wake-on-work for this port's RX direction (adaptive polling) and
// reports whether it is safe to sleep. A disconnected port has no producer, so
// sleeping is safe (the runner's safety timeout bounds reconnect latency).
func (p *Port) ArmWait() bool {
	d := p.srv.Device()
	if d == nil {
		return true
	}
	// No Dataplane in hand here; slot 0 is correct, and this runs once per
	// idle poll rather than per batch.
	if !d.acquire(0) {
		return true // going away; the runner's safety timeout bounds the sleep
	}
	defer d.release(0)
	return p.armWait(d)
}

// armWait arms the ring of a device the caller holds. On memory that is gone
// it is safe to sleep: the port is about to have no guest.
func (p *Port) armWait(d *device) (idle bool) {
	idle = true // what stands when the ring faults
	defer p.srv.contain(d, shmguard.Arm())
	return d.armQueueKick(p.qp)
}

// WaitFDs appends the eventfd(s) a sleeping worker should poll for this port.
// The worker polls them with no reference on the device, which can be released
// meanwhile and the number closed or used again. That costs it one wakeup: it
// only polls, with a timeout and its own wake descriptor in the set.
func (p *Port) WaitFDs(dst []int32) []int32 {
	if d := p.srv.Device(); d != nil && d.acquire(0) {
		defer d.release(0)
		if fd := d.queueKickFD(p.qp); fd >= 0 {
			dst = append(dst, int32(fd))
		}
	}
	return dst
}

// TxDrops returns frames dropped for lack of a connected/ready guest.
func (p *Port) TxDrops() uint64 { return p.txDrops.Load() }

// TxOversize returns frames dropped because no guest receive buffer could
// hold them: the guest did not negotiate mergeable buffers and posted buffers
// smaller than the frame.
func (p *Port) TxOversize() uint64 { return p.txOversize.Load() }

// RxOversize returns guest frames dropped because they did not fit one
// packet buffer.
func (p *Port) RxOversize() uint64 { return p.rxOversize.Load() }

// Port is the dataplane physical-port index this Port feeds.
func (p *Port) Port() uint16 { return p.cfg.Port }

// GSOStats returns a snapshot of this port/queue's GSO passthrough counters.
// All zero unless GSO passthrough is enabled.
func (p *Port) GSOStats() GSOStats { return p.gso.snapshot() }

// Panics returns recovered control-goroutine panics (hostile frontend). 0 in
// normal operation.
func (p *Port) Panics() uint64 { return p.srv.Panics() }

// PeerFaults returns how many times the interface lost its guest because guest
// memory became inaccessible. The same for every queue port of one interface.
func (p *Port) PeerFaults() uint64 { return p.srv.PeerFaults() }

// Close stops the server (the caller must stop the worker first).
func (p *Port) Close() error { return p.srv.Close() }
