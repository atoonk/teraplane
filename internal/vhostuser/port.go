package vhostuser

import (
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/dataplane"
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
	n := 0
	// stampGSO finishes a freshly built super-frame chain: metadata + counters.
	stampGSO := func(head dataplane.BufferID, gso gsoMeta, frameLen int) {
		p.gso.bumpHWM(uint64(dp.Pool.ChainCapacity(frameLen)))
		m := dp.Pool.Meta(head)
		m.InputIf = p.cfg.Port
		m.GSOType = gso.gsoType
		dp.Pool.SetGSO(head, gso.flags, int(gso.mss), int(gso.hdrLen), int(gso.csumStart), int(gso.csumOff))
		f.Buffers[f.N] = head
		f.N++
		n++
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
			n++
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
	return n
}

// Write pushes every buffer in the frame to the guest and frees them.
func (p *Port) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	p.writeIDs(dp, f.Buffers[:f.N])
}

// writeIDs pushes a run of buffers to the guest's receive ring (used by the
// MultiPort demux). It takes ownership of ids and frees them all. GSO super-frame
// chains (GSOType != 0, present only when passthrough is enabled) are handled one
// at a time via multi-buffer TX; ordinary frames are batched exactly as before.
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
	// Separate super-frames from ordinary frames. plain reuses the ids backing
	// array in place: it only ever writes indices already consumed by the range,
	// so it never clobbers an id still to be read.
	plain := ids[:0]
	for _, id := range ids {
		if dp.Pool.Meta(id).GSOType != 0 {
			p.transmitSuperFrame(dp, d, id)
			continue
		}
		plain = append(plain, id)
	}
	if len(plain) == 0 {
		return
	}
	i := 0
	sent, oversize := d.transmitQueue(p.qp, func() ([]byte, bool) {
		if i >= len(plain) {
			return nil, false
		}
		id := plain[i]
		i++
		return dp.Pool.Bytes(id, dp.Pool.Meta(id)), true
	})
	if oversize > 0 {
		p.txOversize.Add(uint64(oversize)) // no guest buffer holds the frame (no MRG_RXBUF)
	}
	if sent+oversize < len(plain) {
		p.txDrops.Add(uint64(len(plain) - sent - oversize)) // guest ring full: backpressure drop
	}
	dp.Pool.FreeN(plain) // ordinary single buffers: bulk free
}

// transmitSuperFrame emits one GSO super-frame chain to the guest, or drops it,
// then FREES THE CHAIN either way (this method owns `head`). It passes through
// only if the connected peer negotiated the matching receive offload; otherwise
// (no GUEST_TSO, disconnected mid-flow) it drops — the documented phase-3a
// fallback — and TCP recovers.
func (p *Port) transmitSuperFrame(dp *dataplane.Dataplane, d *device, head dataplane.BufferID) {
	flags, mss, hdrLen, csumStart, csumOff := dp.Pool.GSO(head)
	g := gsoMeta{gsoType: dp.Pool.Meta(head).GSOType, flags: flags, mss: uint16(mss),
		hdrLen: uint16(hdrLen), csumStart: uint16(csumStart), csumOff: uint16(csumOff)}
	frameBytes := dp.Pool.Total(head)
	defer dp.Pool.FreeChain(head)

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
		p.gso.passObj.Add(1)
		p.gso.passBytes.Add(uint64(frameBytes))
	} else {
		p.txDrops.Add(1) // guest RX ring couldn't hold it (all-or-nothing)
	}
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
	return d.armQueueKick(p.qp)
}

// WaitFDs appends the eventfd(s) a sleeping worker should poll for this port.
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

// Close stops the server (the caller must stop the worker first).
func (p *Port) Close() error { return p.srv.Close() }
