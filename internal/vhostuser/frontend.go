package vhostuser

import (
	"fmt"
	"time"
	"unsafe"

	"github.com/atoonk/teraplane/internal/shmguard"
	"golang.org/x/sys/unix"
)

// Frontend is an in-process vhost-user CLIENT — the QEMU/guest side — used to
// drive and test the backend without a VM. It allocates a memfd as "guest RAM",
// lays out N queue pairs (2N split virtqueues) in it, runs the frontend half of
// the handshake, and offers InjectQ/RecvQ per queue pair (Inject/Recv default to
// queue pair 0). It is deliberately minimal and well-behaved; the hostile
// variants live in the tests.
type Frontend struct {
	mc     *msgConn
	region []byte
	memfd  int
	base   uint64 // HVA of region[0] in this process

	num       uint16
	hdrLen    int
	features  uint64 // the virtio features this frontend negotiates
	hostMTU   int    // NET_SET_MTU value sent during the handshake (0: none)
	bufSize   int
	rxBufSize int // guest-RX descriptor size (may be < bufSize to force multi-buffer)
	pairs     int

	lay []qlayout // one per vring (2*pairs)
	cur []vcur    // one per vring

	keepCall bool
	callFDs  []int // per-vring callfd (only when keepCall; else closed after handshake)
	kickFDs  []int // per-vring kickfd (always kept: Inject kicks like a real guest)
}

type qlayout struct {
	descOff, availOff, usedOff, bufOff int
}

// vcur is the frontend's cursor state for one vring: avail is our producer index
// (we post on every vring — frames on guest-TX vrings, empty buffers on guest-RX
// vrings), used/slot are the consumer index and buffer rotation.
type vcur struct {
	avail, used, slot uint16
}

// FrontendConfig tunes the harness. Zero values pick sensible defaults.
type FrontendConfig struct {
	QueuePairs  int  // number of virtio-net queue pairs; default 1
	RingSize    int  // vring entries (power of two); default 256
	BufSize     int  // per-buffer bytes; default 2048
	RxBufSize   int  // guest-RX buffer bytes; default BufSize (set smaller to force MRG_RXBUF)
	KeepCallFDs bool // keep the callfd eventfds open so tests can count device kicks
	NoMrgRxBuf  bool // negotiate without MRG_RXBUF (10-byte header, one RX buffer per frame)
	HostMTU     int  // when > 0, send NET_SET_MTU with this value after the features (QEMU host_mtu=)
	// Unsealed leaves the guest memory without the seal against shrinking, as
	// QEMU does with seal=off. For tests of what the backend makes of such a
	// frontend (see Truncate).
	Unsealed bool

	// backing, when set, opens the file the guest memory is made in, in place
	// of a memfd, and leaves it unsealed. Tests only.
	backing func() (int, error)
}

// Connect dials the backend and completes the full frontend handshake, leaving
// all queue pairs enabled and each guest-RX ring pre-posted with empty buffers.
func Connect(socket string, cfg FrontendConfig) (*Frontend, error) {
	if cfg.QueuePairs == 0 {
		cfg.QueuePairs = 1
	}
	if cfg.QueuePairs > maxQueuePairs {
		return nil, fmt.Errorf("vhost-user frontend: %d queue pairs exceeds max %d", cfg.QueuePairs, maxQueuePairs)
	}
	if cfg.RingSize == 0 {
		cfg.RingSize = 256
	}
	if cfg.BufSize == 0 {
		cfg.BufSize = 2048
	}
	if cfg.RxBufSize == 0 || cfg.RxBufSize > cfg.BufSize {
		cfg.RxBufSize = cfg.BufSize
	}
	fd, err := dialStream(socket)
	if err != nil {
		return nil, err
	}
	features := uint64(backendFeatures)
	if cfg.NoMrgRxBuf {
		features &^= 1 << featVirtioNetMrgRxbuf
	}
	f := &Frontend{mc: &msgConn{fd: fd}, num: uint16(cfg.RingSize), hdrLen: hdrLenFor(features), features: features, pairs: cfg.QueuePairs, keepCall: cfg.KeepCallFDs, hostMTU: cfg.HostMTU}
	if err := f.alloc(cfg); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.handshake(); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (f *Frontend) nv() int { return 2 * f.pairs }

func (f *Frontend) alloc(cfg FrontendConfig) error {
	n := int(f.num)
	descSz := align(n*16, 16)
	availSz := align(4+n*2+2, 16)
	usedSz := align(4+n*8+2, 16)
	bufsSz := align(n*cfg.BufSize, 16)
	per := descSz + availSz + usedSz + bufsSz
	total := align(per*f.nv(), 4096)

	open := cfg.backing
	if open == nil {
		open = func() (int, error) {
			return unix.MemfdCreate("vhostuser-guest", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		}
	}
	memfd, err := open()
	if err != nil {
		return fmt.Errorf("memfd: %w", err)
	}
	f.memfd = memfd
	if cfg.backing != nil { // a hugepage file has whole pages only
		var st unix.Stat_t
		if err := unix.Fstat(memfd, &st); err != nil {
			return err
		}
		total = align(total, int(st.Blksize))
	}
	if err := unix.Ftruncate(memfd, int64(total)); err != nil {
		return err
	}
	if !cfg.Unsealed && cfg.backing == nil {
		if err := shmguard.Seal(memfd); err != nil {
			return err
		}
	}
	mem, err := unix.Mmap(memfd, 0, total, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	f.region = mem
	f.base = uint64(uintptr(unsafe.Pointer(&mem[0])))
	f.bufSize = cfg.BufSize
	f.rxBufSize = cfg.RxBufSize
	f.lay = make([]qlayout, f.nv())
	f.cur = make([]vcur, f.nv())
	for v := 0; v < f.nv(); v++ {
		o := v * per
		f.lay[v] = qlayout{descOff: o, availOff: o + descSz, usedOff: o + descSz + availSz, bufOff: o + descSz + availSz + usedSz}
	}
	return nil
}

func (f *Frontend) handshake() error {
	f.send(reqSetOwner, nil, nil)
	if _, err := f.call(reqGetFeatures, nil); err != nil {
		return err
	}
	if _, err := f.call(reqGetProtocolFeatures, nil); err != nil {
		return err
	}
	f.send(reqSetProtocolFeatures, u64le(backendProtocolFeatures), nil)
	f.send(reqSetFeatures, u64le(f.features), nil)
	if f.hostMTU > 0 {
		// QEMU sends this only when the backend offered F_MTU and NET_MTU,
		// which it just did; mirror its order (features, then MTU, then rings).
		f.send(reqNetSetMTU, u64le(uint64(f.hostMTU)), nil)
	}

	if err := f.sendMemTable(); err != nil {
		return err
	}
	for v := 0; v < f.nv(); v++ {
		if err := f.setupVring(v); err != nil {
			return err
		}
	}
	for qp := 0; qp < f.pairs; qp++ {
		f.prepostRX(rxVring(qp))
	}
	return nil
}

func (f *Frontend) sendMemTable() error {
	p := make([]byte, 8+32)
	le.PutUint32(p[0:4], 1)
	le.PutUint64(p[8:16], 0)
	le.PutUint64(p[16:24], uint64(len(f.region)))
	le.PutUint64(p[24:32], f.base)
	le.PutUint64(p[32:40], 0)
	return f.send(reqSetMemTable, p, []int{f.memfd})
}

func (f *Frontend) setupVring(v int) error {
	l := f.lay[v]
	f.send(reqSetVringNum, vringState(v, int(f.num)), nil)

	addr := make([]byte, 40)
	le.PutUint32(addr[0:4], uint32(v))
	le.PutUint64(addr[8:16], f.base+uint64(l.descOff))
	le.PutUint64(addr[16:24], f.base+uint64(l.usedOff))
	le.PutUint64(addr[24:32], f.base+uint64(l.availOff))
	f.send(reqSetVringAddr, addr, nil)
	f.send(reqSetVringBase, vringState(v, 0), nil)

	kick, _ := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	call, _ := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	f.send(reqSetVringKick, u64le(uint64(v)), []int{kick})
	f.send(reqSetVringCall, u64le(uint64(v)), []int{call})
	for len(f.kickFDs) <= v {
		f.kickFDs = append(f.kickFDs, -1)
	}
	closeAll([]int{f.kickFDs[v]}) // set up before: a reset
	f.kickFDs[v] = kick           // our copy; the backend holds its own dup from SCM_RIGHTS
	if f.keepCall {
		for len(f.callFDs) <= v {
			f.callFDs = append(f.callFDs, -1)
		}
		closeAll([]int{f.callFDs[v]})
		f.callFDs[v] = call // our copy; the backend holds its own dup from SCM_RIGHTS
	} else {
		unix.Close(call)
	}
	f.send(reqSetVringEnable, vringState(v, 1), nil)
	return nil
}

// prepostRX fills a guest-receive vring with empty writable buffers.
func (f *Frontend) prepostRX(v int) {
	l := f.lay[v]
	for slot := 0; slot < int(f.num); slot++ {
		f.setDesc(l, slot, f.bufGPA(v, slot), uint32(f.rxBufSize), descWrite, 0)
		le.PutUint16(f.region[l.availOff+4+slot*2:], uint16(slot))
	}
	f.cur[v].avail = f.num
	storeU16(f.region[l.availOff+2:], f.cur[v].avail)
}

// Inject makes the guest transmit one frame on queue pair 0.
func (f *Frontend) Inject(frame []byte) error { return f.InjectQ(0, frame) }

// InjectQ makes the guest transmit one Ethernet frame to the backend on queue
// pair qp's transmit ring, with a zeroed virtio-net header (no offloads).
func (f *Frontend) InjectQ(qp int, frame []byte) error {
	return f.injectHdr(qp, frame, nil)
}

// InjectQCsum injects a frame with VIRTIO_NET_HDR_F_NEEDS_CSUM and the given
// csum_start/csum_offset — a guest that has offloaded its L4 checksum to the
// backend. The frame's checksum field should hold the L4 pseudo-header partial
// sum; the backend completes it.
func (f *Frontend) InjectQCsum(qp int, frame []byte, csumStart, csumOffset uint16) error {
	return f.injectHdr(qp, frame, func(hdr []byte) {
		hdr[hdrFlagsOff] = virtioNetHdrFNeedsCsum
		le.PutUint16(hdr[hdrCsumStart:], csumStart)
		le.PutUint16(hdr[hdrCsumOffset:], csumOffset)
	})
}

// InjectQGSO injects a TCP super-frame with the given GSO type and metadata — a
// guest that offloaded segmentation. NEEDS_CSUM is set (TSO implies checksum
// offload); csum_offset is the TCP checksum offset (16). The backend segments it.
func (f *Frontend) InjectQGSO(qp int, frame []byte, gsoType byte, mss, hdrLen, csumStart int) error {
	return f.injectHdr(qp, frame, func(hdr []byte) {
		hdr[hdrFlagsOff] = virtioNetHdrFNeedsCsum
		hdr[hdrGSOTypeOff] = gsoType
		le.PutUint16(hdr[hdrGSOSizeOff:], uint16(mss))
		le.PutUint16(hdr[hdrHdrLenOff:], uint16(hdrLen))
		le.PutUint16(hdr[hdrCsumStart:], uint16(csumStart))
		le.PutUint16(hdr[hdrCsumOffset:], 16)
	})
}

// injectHdr posts one frame with a virtio-net header built by setup (nil = zeroed).
func (f *Frontend) injectHdr(qp int, frame []byte, setup func(hdr []byte)) error {
	if qp < 0 || qp >= f.pairs {
		return fmt.Errorf("queue pair %d out of range", qp)
	}
	if len(frame) > f.bufSize-f.hdrLen {
		return fmt.Errorf("frame too big for buffer")
	}
	v := txVring(qp)
	l := f.lay[v]
	c := &f.cur[v]
	slot := int(c.slot % f.num)
	c.slot++
	buf := f.bufBytes(v, slot)
	for i := 0; i < f.hdrLen; i++ {
		buf[i] = 0
	}
	if setup != nil {
		setup(buf[:f.hdrLen])
	}
	copy(buf[f.hdrLen:], frame)
	f.setDesc(l, slot, f.bufGPA(v, slot), uint32(f.hdrLen+len(frame)), 0, 0)
	le.PutUint16(f.region[l.availOff+4+int(c.avail%f.num)*2:], uint16(slot))
	c.avail++
	storeU16(f.region[l.availOff+2:], c.avail)
	f.kick(v) // notify like a real guest (the backend drains or waits on this)
	return nil
}

// kick writes the vring's kick eventfd (guest->device notify).
func (f *Frontend) kick(v int) {
	if v < len(f.kickFDs) && f.kickFDs[v] >= 0 {
		var one [8]byte
		one[0] = 1
		_, _ = unix.Write(f.kickFDs[v], one[:])
	}
}

// Recv collects frames the backend delivered on queue pair 0.
func (f *Frontend) Recv(deadline time.Time) [][]byte { return f.RecvQ(0, deadline) }

// RecvQ collects frames the backend delivered to the guest on queue pair qp's
// receive ring, polling until at least one arrives or the deadline passes.
func (f *Frontend) RecvQ(qp int, deadline time.Time) [][]byte {
	if qp < 0 || qp >= f.pairs {
		return nil
	}
	v := rxVring(qp)
	l := f.lay[v]
	c := &f.cur[v]
	recycle := func(id uint32) { // re-post a consumed RX buffer to the avail ring
		le.PutUint16(f.region[l.availOff+4+int(c.avail%f.num)*2:], uint16(id))
		c.avail++
		c.used++
	}
	var out [][]byte
	for {
		used := loadU16(f.region[l.usedOff+2:])
		for c.used != used {
			// first buffer of a frame: carries the virtio-net header, whose
			// num_buffers (MRG_RXBUF) says how many buffers the frame spans.
			slot := int(c.used % f.num)
			e := f.region[l.usedOff+4+slot*8:]
			id := le.Uint32(e[0:4])
			ln := int(le.Uint32(e[4:8]))
			var pkt []byte
			nbuf := 1
			if int(id) < int(f.num) && ln >= f.hdrLen {
				hdr := f.bufBytes(v, int(id))
				if n := int(le.Uint16(hdr[numBuffersOff:])); n > 1 {
					nbuf = n
				}
				pkt = append(pkt, hdr[f.hdrLen:ln]...)
			}
			recycle(id)
			// continuation buffers hold raw payload (no header).
			for k := 1; k < nbuf && c.used != used; k++ {
				s2 := int(c.used % f.num)
				e2 := f.region[l.usedOff+4+s2*8:]
				id2 := le.Uint32(e2[0:4])
				ln2 := int(le.Uint32(e2[4:8]))
				if int(id2) < int(f.num) {
					pkt = append(pkt, f.bufBytes(v, int(id2))[:ln2]...)
				}
				recycle(id2)
			}
			if pkt != nil {
				out = append(out, pkt)
			}
		}
		if len(out) > 0 {
			storeU16(f.region[l.availOff+2:], c.avail)
			return out
		}
		if time.Now().After(deadline) {
			return out
		}
		time.Sleep(200 * time.Microsecond)
	}
}

// Truncate sets the size of the file behind the guest memory, leaving the
// mappings of both sides as they are: with a smaller size, an access past it
// faults. It takes a frontend connected with Unsealed; the seal refuses it
// otherwise. After it, only Close is safe to call on the frontend.
func (f *Frontend) Truncate(size int64) error { return unix.Ftruncate(f.memfd, size) }

// Close tears down the connection and frees guest memory.
func (f *Frontend) Close() {
	if f.mc != nil {
		f.mc.close()
		f.mc = nil
	}
	if f.region != nil {
		_ = unix.Munmap(f.region)
		f.region = nil
	}
	for _, fd := range f.callFDs {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	f.callFDs = nil
	for _, fd := range f.kickFDs {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	f.kickFDs = nil
	if f.memfd > 0 {
		unix.Close(f.memfd)
		f.memfd = 0
	}
}

// --- helpers ---

func (f *Frontend) setDesc(l qlayout, slot int, gpa uint64, ln uint32, flags, next uint16) {
	d := f.region[l.descOff+slot*16:]
	le.PutUint64(d[0:8], gpa)
	le.PutUint32(d[8:12], ln)
	le.PutUint16(d[12:14], flags)
	le.PutUint16(d[14:16], next)
}

func (f *Frontend) bufGPA(v, slot int) uint64 {
	return uint64(f.lay[v].bufOff + slot*f.bufSize)
}
func (f *Frontend) bufBytes(v, slot int) []byte {
	off := f.lay[v].bufOff + slot*f.bufSize
	return f.region[off : off+f.bufSize]
}

func (f *Frontend) send(req request, payload []byte, fds []int) error {
	h := encodeHeader(header{req: req, flags: flagVersion1, size: uint32(len(payload))})
	return f.mc.sendRaw(append(h, payload...), fds)
}

func (f *Frontend) call(req request, payload []byte) (uint64, error) {
	if err := f.send(req, payload, nil); err != nil {
		return 0, err
	}
	h, p, fds, err := f.mc.recv()
	closeAll(fds)
	if err != nil {
		return 0, err
	}
	if h.req != req || len(p) < 8 {
		return 0, fmt.Errorf("vhost-user frontend: bad reply to %v", req)
	}
	return le.Uint64(p), nil
}

func u64le(v uint64) []byte { b := make([]byte, 8); le.PutUint64(b, v); return b }
func u32le(v uint32) []byte { b := make([]byte, 4); le.PutUint32(b, v); return b }

func vringState(idx, val int) []byte {
	b := make([]byte, 8)
	le.PutUint32(b[0:4], uint32(idx))
	le.PutUint32(b[4:8], uint32(val))
	return b
}

func align(n, a int) int { return (n + a - 1) &^ (a - 1) }
