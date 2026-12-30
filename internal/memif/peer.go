package memif

import (
	"fmt"
	"time"

	"github.com/atoonk/teraplane/internal/shmguard"
	"golang.org/x/sys/unix"
)

// PeerConfig configures a slave (peer) that connects to a master memif.
type PeerConfig struct {
	Socket       string
	ID           uint32
	Mode         Mode
	Log2RingSize uint8  // 0 => DefaultLog2Ring (1024 slots)
	BufferSize   uint32 // 0 => 2048
	Secret       string
	Name         string
	// Queues is how many ring pairs to open (0 => 1), clamped to what the
	// master's HELLO allows. Received frames are drained from every M2S
	// ring; a generator's bursts rotate over the S2M rings.
	Queues int
	// Unsealed leaves the shared memory without the seal against shrinking,
	// as a peer that does not seal does. For tests of what the master makes
	// of such a peer (see Truncate).
	Unsealed bool

	// backing, when set, opens the file the shared memory is made in, in
	// place of a memfd, and leaves it unsealed. Tests only.
	backing func() (int, error)
}

// Peer is a minimal but wire-accurate memif SLAVE, used as a test/injection
// utility. It allocates the shared memory (memfd), runs the slave handshake
// against a master, then injects Ethernet frames (S2M) and receives forwarded
// ones (M2S). One S2M + one M2S ring per queue, Ethernet mode.
type Peer struct {
	mc       *msgConn
	region   []byte
	regionFd int
	q        []peerRing // ring pair per queue; q[0] is the single-queue peer's

	ringSize int
	bufSize  int
	txNext   int    // TxBurst's next S2M ring
	touched  []bool // TxBurstSteered's scratch: rings written this burst

	port    uint16 // logical port index when used as a dataplane interface (peer_dp.go)
	txDrops uint64 // S2M-full drops when forwarding (peer_dp.go)
	rxDrops uint64 // see RxDrops
}

// peerRing is one queue's ring pair and the peer's cursors on it.
type peerRing struct {
	s2m      *ring // peer produces (toward master)
	m2s      *ring // peer consumes (from master)
	s2mIntFd int
	m2sIntFd int

	s2mHead     uint16 // our producer cursor on S2M
	m2sHead     uint16 // our donation cursor on M2S
	m2sTailSeen uint16 // our consumption cursor on M2S
}

// Connect performs the full slave handshake and returns a ready Peer.
func Connect(cfg PeerConfig) (*Peer, error) {
	if cfg.Log2RingSize == 0 {
		cfg.Log2RingSize = DefaultLog2Ring
	}
	if cfg.BufferSize == 0 {
		cfg.BufferSize = DefaultBufferLen
	}
	fd, err := dialSeqpacket(cfg.Socket)
	if err != nil {
		return nil, err
	}
	mc := &msgConn{fd: fd}

	// 1. HELLO from the master, clamp ring size to its advertised max.
	buf, _, err := mc.recv()
	if err != nil {
		mc.close()
		return nil, fmt.Errorf("await hello: %w", err)
	}
	if msgTypeOf(buf) != MsgHello {
		mc.close()
		return nil, fmt.Errorf("expected hello, got %v", msgTypeOf(buf))
	}
	hello := decodeHello(buf)
	if Version < hello.MinVersion || Version > hello.MaxVersion {
		mc.close()
		return nil, fmt.Errorf("version 0x%04x unsupported by master", Version)
	}
	log2 := cfg.Log2RingSize
	if log2 > hello.MaxLog2RingSize {
		log2 = hello.MaxLog2RingSize
	}
	queues := max(cfg.Queues, 1)
	queues = min(queues, int(hello.MaxS2MRing)+1, int(hello.MaxM2SRing)+1)

	p := &Peer{mc: mc, ringSize: 1 << log2, bufSize: int(cfg.BufferSize), q: make([]peerRing, queues)}
	if err := p.allocRegion(cfg, log2); err != nil {
		mc.close()
		return nil, err
	}

	// 2. INIT
	in := &Init{Version: Version, ID: cfg.ID, Mode: cfg.Mode}
	copy(in.Secret[:], cfg.Secret)
	name := cfg.Name
	if name == "" {
		name = "teraplane-memif-peer"
	}
	copy(in.Name[:], name)
	if err := p.step(in.encode(), -1); err != nil {
		return nil, p.fail("init", err)
	}
	// 3. ADD_REGION (region 0 carries the memfd)
	if err := p.step((&AddRegion{Index: 0, Size: uint64(len(p.region))}).encode(), p.regionFd); err != nil {
		return nil, p.fail("add_region", err)
	}
	// 4. ADD_RING: every S2M ring, then every M2S ring (layout in allocRegion)
	for i := range p.q {
		ar := AddRing{S2M: true, Index: uint16(i), Region: 0, Offset: uint32(p.q[i].s2m.base), Log2RingSize: log2}
		if err := p.step(ar.encode(), p.q[i].s2mIntFd); err != nil {
			return nil, p.fail("add_ring s2m", err)
		}
	}
	for i := range p.q {
		ar := AddRing{S2M: false, Index: uint16(i), Region: 0, Offset: uint32(p.q[i].m2s.base), Log2RingSize: log2}
		if err := p.step(ar.encode(), p.q[i].m2sIntFd); err != nil {
			return nil, p.fail("add_ring m2s", err)
		}
	}
	// 5. CONNECT / CONNECTED
	var ifName [IfNameSize]byte
	copy(ifName[:], name)
	if err := p.mc.send(encodeConnect(MsgConnect, ifName), -1); err != nil {
		return nil, p.fail("connect", err)
	}
	buf, _, err = p.mc.recv()
	if err != nil {
		return nil, p.fail("await connected", err)
	}
	if msgTypeOf(buf) == MsgDisconnect {
		return nil, p.fail("connect", fmt.Errorf("%s", decodeDisconnect(buf).Reason))
	}
	if msgTypeOf(buf) != MsgConnected {
		return nil, p.fail("connect", fmt.Errorf("expected connected, got %v", msgTypeOf(buf)))
	}
	return p, nil
}

// allocRegion creates the shared memory (memfd) and lays out the rings and
// their buffers using the simple fixed-slot scheme (memif_init_regions_and_queues):
// the S2M rings, then the M2S rings, then one buffer per slot of each ring in
// the same order.
func (p *Peer) allocRegion(cfg PeerConfig, log2 uint8) error {
	n := len(p.q)
	stride := ringDataSize(p.ringSize)
	bufOffset := 2 * n * stride
	regionSize := bufOffset + p.bufSize*p.ringSize*2*n

	open := cfg.backing
	if open == nil {
		open = func() (int, error) {
			return unix.MemfdCreate("teraplane-memif", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		}
	}
	fd, err := open()
	if err != nil {
		return fmt.Errorf("memfd_create: %w", err)
	}
	if cfg.backing != nil { // a hugepage file has whole pages only
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return fmt.Errorf("fstat: %w", err)
		}
		regionSize = (regionSize + int(st.Blksize) - 1) &^ (int(st.Blksize) - 1)
	}
	if err := unix.Ftruncate(fd, int64(regionSize)); err != nil {
		unix.Close(fd)
		return fmt.Errorf("ftruncate: %w", err)
	}
	if !cfg.Unsealed && cfg.backing == nil {
		if err := shmguard.Seal(fd); err != nil {
			unix.Close(fd)
			return err
		}
	}
	mem, err := unix.Mmap(fd, 0, regionSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		unix.Close(fd)
		return fmt.Errorf("mmap: %w", err)
	}
	p.region = mem
	p.regionFd = fd

	// Prefill descriptors with fixed per-slot buffers: ring g (S2M rings
	// first) owns global buffers g*ringSize .. (g+1)*ringSize-1.
	prefill := func(r *ring, ringGlobalIndex int) {
		for j := 0; j < p.ringSize; j++ {
			g := ringGlobalIndex*p.ringSize + j
			off := uint32(bufOffset + g*p.bufSize)
			r.setDesc(uint16(j), 0, off, uint32(p.bufSize), 0)
		}
	}
	for i := range p.q {
		q := &p.q[i]
		q.s2m = newRing(mem, i*stride, p.ringSize)
		q.m2s = newRing(mem, (n+i)*stride, p.ringSize)
		q.s2m.initHeader()
		q.m2s.initHeader()
		prefill(q.s2m, i)
		prefill(q.m2s, n+i)
		// Donate every M2S buffer to the master (head = ringSize, tail = 0).
		// The peer polls, so it masks the master's interrupt: without the
		// flag the master writes the eventfd on every burst, a syscall per
		// batch that nothing here reads (libmemif sets it in polling mode).
		q.m2sHead = uint16(p.ringSize)
		q.m2s.storeHeadFlags(q.m2sHead, ringFlagMaskInt)
		if q.s2mIntFd, err = unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC); err != nil {
			return fmt.Errorf("eventfd s2m: %w", err)
		}
		if q.m2sIntFd, err = unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC); err != nil {
			return fmt.Errorf("eventfd m2s: %w", err)
		}
	}
	return nil
}

// step sends one message and awaits the master's ACK.
func (p *Peer) step(msg []byte, fd int) error {
	if err := p.mc.send(msg, fd); err != nil {
		return err
	}
	buf, _, err := p.mc.recv()
	if err != nil {
		return err
	}
	switch msgTypeOf(buf) {
	case MsgAck:
		return nil
	case MsgDisconnect:
		return fmt.Errorf("master disconnect: %s", decodeDisconnect(buf).Reason)
	default:
		return fmt.Errorf("expected ack, got %v", msgTypeOf(buf))
	}
}

func (p *Peer) fail(stage string, err error) error {
	p.Close()
	return fmt.Errorf("memif peer %s: %w", stage, err)
}

// Inject enqueues one Ethernet frame toward the master on the first S2M ring.
func (p *Peer) Inject(frame []byte) error {
	q := &p.q[0]
	if inflight := q.s2mHead - q.s2m.loadTail(); int(inflight) >= p.ringSize {
		return fmt.Errorf("s2m ring full")
	}
	slot := q.s2mHead
	off := int(q.s2m.descOffset(slot))
	n := len(frame)
	if n > p.bufSize {
		n = p.bufSize
	}
	copy(p.region[off:off+n], frame[:n])
	q.s2m.setDescLength(slot, uint32(n))
	q.s2m.setDescFlags(slot, 0)
	q.s2mHead++
	q.s2m.storeHeadFlags(q.s2mHead, 0) // release: publish to the polling master
	return nil
}

// Recv collects frames the master forwarded on the M2S rings, polling until at
// least one arrives or the deadline passes.
func (p *Peer) Recv(deadline time.Time) [][]byte {
	var out [][]byte
	for {
		p.RxBurst(func(b []byte) { out = append(out, append([]byte(nil), b...)) })
		if len(out) > 0 {
			return out
		}
		if time.Now().After(deadline) {
			return nil
		}
		time.Sleep(200 * time.Microsecond)
	}
}

// RecvAll waits up to timeout for exactly want frames (returns what it got).
func (p *Peer) RecvAll(want int, timeout time.Duration) [][]byte {
	deadline := time.Now().Add(timeout)
	var all [][]byte
	for len(all) < want && time.Now().Before(deadline) {
		all = append(all, p.Recv(deadline)...)
	}
	return all
}

// DrainCount consumes and re-donates every available M2S frame without copying
// it out, returning how many were drained. Keeps the ring flowing in
// benchmarks without per-frame allocation.
func (p *Peer) DrainCount() int {
	return p.RxBurst(func([]byte) {})
}

// Close disconnects and releases the peer's resources.
func (p *Peer) Close() error {
	if p.mc != nil {
		_ = p.mc.send((&Disconnect{Reason: "peer closing"}).encode(), -1)
		p.mc.close()
		p.mc = nil
	}
	if p.region != nil {
		_ = unix.Munmap(p.region)
		p.region = nil
	}
	if p.regionFd > 0 {
		unix.Close(p.regionFd)
		p.regionFd = 0
	}
	for i := range p.q {
		q := &p.q[i]
		if q.s2mIntFd > 0 {
			unix.Close(q.s2mIntFd)
		}
		if q.m2sIntFd > 0 {
			unix.Close(q.m2sIntFd)
		}
		q.s2mIntFd, q.m2sIntFd = 0, 0
	}
	return nil
}

// TxBurst fills up to max free slots of one S2M ring, calling fill(i, buf) to
// write each frame in place into the shared-memory buffer (returning its
// length), then publishes the ring head ONCE. Returns the number of slots
// filled. This is the generator fast path: no per-frame allocation and one
// release store per burst. Successive bursts rotate over the rings, so a
// master with one worker per ring sees the load spread across them.
func (p *Peer) TxBurst(max int, fill func(i int, buf []byte) int) int {
	q := &p.q[p.txNext]
	p.txNext++
	if p.txNext == len(p.q) {
		p.txNext = 0
	}
	free := p.ringSize - int(q.s2mHead-q.s2m.loadTail())
	if max > free {
		max = free
	}
	for i := 0; i < max; i++ {
		slot := q.s2mHead
		off := int(q.s2m.descOffset(slot))
		n := fill(i, p.region[off:off+p.bufSize])
		if n > p.bufSize {
			n = p.bufSize
		}
		q.s2m.setDescLength(slot, uint32(n))
		q.s2m.setDescFlags(slot, 0)
		q.s2mHead++
	}
	if max > 0 {
		q.s2m.storeHeadFlags(q.s2mHead, 0)
	}
	return max
}

// TxBurstSteered sends up to max frames in order, frame i on S2M ring
// ringOf(i) mod the ring count, written in place by fill as TxBurst does. It
// stops at the first frame whose ring is full, so what it returns is a count
// of the leading frames sent, and publishes each ring it wrote once. A
// generator steers by flow, keeping every flow on one ring and so on one
// master worker, the way a multi-queue peer such as VPP does (a flow stays
// on its thread's queue); rotating bursts over the rings instead would hand
// one flow's packets to several workers and reorder it.
func (p *Peer) TxBurstSteered(max int, ringOf func(i int) int, fill func(i int, buf []byte) int) int {
	if len(p.touched) != len(p.q) {
		p.touched = make([]bool, len(p.q))
	}
	sent := 0
	for ; sent < max; sent++ {
		r := ringOf(sent) % len(p.q)
		if r < 0 {
			r = -r
		}
		q := &p.q[r]
		if int(q.s2mHead-q.s2m.loadTail()) >= p.ringSize {
			break
		}
		slot := q.s2mHead
		off := int(q.s2m.descOffset(slot))
		n := fill(sent, p.region[off:off+p.bufSize])
		if n > p.bufSize {
			n = p.bufSize
		}
		q.s2m.setDescLength(slot, uint32(n))
		q.s2m.setDescFlags(slot, 0)
		q.s2mHead++
		p.touched[r] = true
	}
	for r, t := range p.touched {
		if t {
			p.q[r].s2m.storeHeadFlags(p.q[r].s2mHead, 0)
			p.touched[r] = false
		}
	}
	return sent
}

// RxBurst drains every available M2S slot of every ring, calling fn(payload)
// in place (no copy) for each, then re-donates each ring's buffers with one
// release store. Returns the count. This is the sink fast path: zero-copy
// validation at line rate.
func (p *Peer) RxBurst(fn func(payload []byte)) int {
	n := 0
	for i := range p.q {
		q := &p.q[i]
		tail := q.m2s.loadTail() // acquire: published by the master
		k := 0
		for q.m2sTailSeen != tail {
			slot := q.m2sTailSeen
			ln := int(q.m2s.descLength(slot))
			off := int(q.m2s.descOffset(slot))
			if ln > p.bufSize {
				ln = p.bufSize
			}
			fn(p.region[off : off+ln])
			// Restore the descriptor to a full-capacity buffer before
			// re-donating (the master rewrote length to the frame size; per
			// the memif contract the slave resets it -- libmemif
			// memif_refill_queue does the same).
			q.m2s.setDescLength(slot, uint32(p.bufSize))
			q.m2s.setDescFlags(slot, 0)
			q.m2sTailSeen++
			q.m2sHead++
			k++
		}
		if k > 0 {
			q.m2s.storeHeadFlags(q.m2sHead, ringFlagMaskInt)
			n += k
		}
	}
	return n
}

// Truncate sets the size of the file behind the shared memory, leaving the
// mappings of both sides as they are: with a smaller size, an access past it
// faults. It takes a peer connected with Unsealed; the seal refuses it
// otherwise. After it, only Close is safe to call on the peer.
func (p *Peer) Truncate(size int64) error { return unix.Ftruncate(p.regionFd, size) }

// Queues returns how many ring pairs the peer opened.
func (p *Peer) Queues() int { return len(p.q) }
