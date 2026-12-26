package memif

import (
	"fmt"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/shmguard"
	"github.com/atoonk/teraplane/internal/sockpath"
	"golang.org/x/sys/unix"
)

// Config configures one master memif interface.
type Config struct {
	Name       string // logical interface name (if_name in CONNECTED, for logs)
	Socket     string // UNIX socket path the master listens on
	ID         uint32 // interface id the slave must present in INIT
	Mode       Mode   // v1: ModeEthernet
	BufferSize uint32 // per-buffer capacity; 0 => 2048
	Secret     string // optional; empty => no secret required
	Port       uint16 // dataplane physical port index (tags InputIf/OutputIf)
	// Queues is how many ring pairs the interface offers, one per worker
	// that drives it through Queue. 0 or 1 is the single-queue interface
	// Port drives itself. Above 1 it is what HELLO advertises as the ring
	// ceiling in each direction, and the peer chooses how many of them it
	// opens; a peer that opens fewer gets its rings shared between queues
	// under a lock (see Queue.writeIDs).
	Queues int
	// HandshakeTimeout bounds how long the master waits for EACH message of a
	// handshake; 0 => DefaultHandshakeTimeout. See that constant for why it is
	// as large as it is.
	HandshakeTimeout time.Duration

	// onParked, when set, runs on the control goroutine right after a
	// connection is published, before it parks. Tests only: it is how a
	// test makes the control goroutine panic with a peer attached.
	onParked func()
}

// conn is the live, connected state of a memif master. It is published to the
// hot path via Port.conn (an atomic pointer) and, once published, its cursor
// slices are mutated only by the worker goroutine (Read/Write). The control
// goroutine builds it, publishes it, and on disconnect retracts the pointer —
// it never mutates a published conn, so Read/Write need no locks.
type conn struct {
	regions [][]byte // mmap'd shared regions, by index
	rxRings []*ring  // S2M rings: the slave produces, we (master) consume
	txRings []*ring  // M2S rings: we produce, the slave consumes
	rxInt   []int    // S2M interrupt eventfds (we poll, so we ignore these)
	txInt   []int    // M2S interrupt eventfds (we kick the slave)
	rxCur   []uint16 // per S2M ring: next slot to consume (our tail)
	txTail  []uint16 // per M2S ring: next slot to fill (our tail)
	bufSize int

	// maxRings is the ring ceiling per direction this handshake advertised.
	maxRings int
	// txLocks has one lock per M2S ring, taken only when txShared: the peer
	// opened fewer M2S rings than the interface has queues, so queue q
	// writes ring q mod len(txRings) and some rings have two writers.
	txLocks  []spinLock
	txShared bool

	// Teardown interlock, the same one vhostuser's device carries and for
	// the same reason: a worker loads this pointer once per batch and then
	// works inside the mapped regions, while the control goroutine retires
	// conns and unmaps them a cycle later. One cycle is a statement about
	// time, not about ordering; a worker descheduled across two reconnects
	// would have its regions munmapped underneath it.
	refs    [maxRefSlots]refSlot
	closing atomic.Bool
}

// maxRefSlots bounds the striping below. Workers are numbered from 0 by the
// runner and capped well under this; anything above it shares slot 0, which
// is correct, only contended.
const maxRefSlots = 64

// refSlot is one worker's reference count, padded to a cache line. A single
// shared counter here cost 2% of the shared-ring rate on the 100G rig (16
// workers, 63.3 vs 64.6 Mpps): every worker wrote the same line on every
// batch, so it ping-ponged exactly like the lock it sits next to. Striped,
// each worker owns its line and the atomics are uncontended.
type refSlot struct {
	n atomic.Int32
	_ [60]byte
}

// acquire takes a reference for one batch, false if the conn is being torn
// down. Sequentially consistent atomics are what make the handshake with
// unmap correct: a worker increments then reads closing, unmap stores closing
// then reads the counts, so at least one of the two sees the other.
func (c *conn) acquire(worker int) bool {
	s := &c.refs[refIndex(worker)]
	s.n.Add(1)
	if c.closing.Load() {
		s.n.Add(-1)
		return false
	}
	return true
}

func (c *conn) release(worker int) { c.refs[refIndex(worker)].n.Add(-1) }

func refIndex(worker int) int {
	if worker < 0 || worker >= maxRefSlots {
		return 0
	}
	return worker
}

// refsHeld sums the stripes. Only the control goroutine calls it.
func (c *conn) refsHeld() int32 {
	var n int32
	for i := range c.refs {
		n += c.refs[i].n.Load()
	}
	return n
}

// waitIdle waits for in-flight batches to leave. A batch is microseconds, so
// the spin almost always wins; the sleep is for a wedged worker.
func (c *conn) waitIdle(limit time.Duration) bool {
	for i := 0; c.refsHeld() != 0; i++ {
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

func (c *conn) unmap() {
	c.closing.Store(true)
	if !c.waitIdle(2 * time.Second) {
		// Leaking the mapping beats unmapping memory a live worker still
		// holds: that is a SIGSEGV, and no recover() catches it.
		slog.Warn("memif: a worker is still inside a retired connection; leaving its memory mapped",
			"refs", c.refsHeld())
		return
	}
	for _, m := range c.regions {
		_ = unix.Munmap(m)
	}
	for _, fd := range c.rxInt {
		unix.Close(fd)
	}
	for _, fd := range c.txInt {
		unix.Close(fd)
	}
	c.regions = nil
}

// Port is a master memif interface. It implements dataplane.Source and
// dataplane.Sink, so it plugs into the worker like any other backend. Opening a
// Port starts a listener and returns immediately; with no peer connected, Read
// returns 0 (idle) and Write drops — the daemon boots and runs regardless.
type Port struct {
	cfg  Config
	lfd  int // listener fd
	conn atomic.Pointer[conn]

	closed atomic.Bool
	ctr    counters      // drops counted by Port's own Read/Write
	queues []*Queue      // the per-queue views, cfg.Queues of them when above 1
	panics atomic.Uint64 // recovered panics in the control goroutine (hostile peer); should be 0

	// link is the operational state LinkState reports, gen<<1 | up, in one
	// word so a reader sees an up bit and the generation it belongs to
	// together. Written only through setLink.
	link atomic.Uint64

	mu      sync.Mutex // guards retired; control-goroutine + Close only (never hot path)
	retired []*conn    // disconnected conns kept mapped until Close (avoids worker use-after-munmap)

	// Shutdown handshake. Close must not close lfd while the accept
	// goroutine is blocked on it: the number is reusable the moment it is
	// closed, so the next socket the process opens can be handed the same
	// one and the blocked Accept then wakes on somebody else's listener.
	// Observed, not theorised -- under a saturated `go test` a peer dialling
	// a freshly opened master was served by a CLOSED port's goroutine and
	// refused with that dead port's interface id. Close wakes the goroutine
	// with shutdown(2) instead and waits for it to leave before closing.
	ctlFd      atomic.Int32  // active control connection, -1 when parked in Accept
	acceptDone chan struct{} // closed when the accept goroutine has returned
}

var (
	_ dataplane.Source = (*Port)(nil)
	_ dataplane.Sink   = (*Port)(nil)
)

// Open starts the master listener for cfg and begins accepting peers in the
// background. It never blocks on a peer; a missing peer is not an error.
func Open(cfg Config) (*Port, error) {
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if cfg.BufferSize == 0 {
		cfg.BufferSize = DefaultBufferLen
	}
	fd, err := listenSeqpacket(cfg.Socket)
	if err != nil {
		return nil, err
	}
	p := &Port{cfg: cfg, lfd: fd, acceptDone: make(chan struct{})}
	p.ctlFd.Store(-1)
	if cfg.Queues > 1 {
		p.queues = make([]*Queue, cfg.Queues)
		for q := range p.queues {
			p.queues[q] = &Queue{p: p, q: q}
		}
	}
	go p.acceptLoop()
	return p, nil
}

// Connected reports whether a peer is currently connected (operational state).
func (p *Port) Connected() bool { return p.conn.Load() != nil }

// LinkState reports the interface's link for the link poller: up while a
// peer has completed the handshake and its connection is live, down before
// the first one, after it disconnects, after a recovered panic in the
// control goroutine, and from the moment Close starts.
//
// gen counts the handshakes that brought the link up: it is 0 until the
// first peer connects and increments each time a connection is published,
// never on a disconnect. Two polls that both read up with different gen
// values straddle a disconnect and a reconnect the poller did not see.
//
// One atomic load, no pointer chase: safe from any goroutine, concurrently
// with Close and after it.
func (p *Port) LinkState() (up bool, gen uint64) {
	v := p.link.Load()
	if p.closed.Load() {
		return false, v >> 1
	}
	return v&1 != 0, v >> 1
}

// setLink publishes a link transition. A down-to-up edge starts a new
// generation; repeating the current state changes nothing. A CAS loop rather
// than a store because a recovered panic and Close can write it too.
func (p *Port) setLink(up bool) {
	for {
		old := p.link.Load()
		if (old&1 != 0) == up {
			return
		}
		next := old &^ 1 // down: keep the generation
		if up {
			next = (old>>1+1)<<1 | 1
		}
		if p.link.CompareAndSwap(old, next) {
			return
		}
	}
}

// Pending reports whether a peer has produced frames Read has not consumed.
// For the worker that polls this port rather than sleeping on a descriptor:
// the S2M interrupt eventfds are not armed, so there is nothing to wait on.
func (p *Port) Pending() bool {
	c := p.conn.Load()
	if c == nil {
		return false
	}
	// Pending has no Dataplane in hand; slot 0 is correct, and this runs
	// once per idle poll rather than per batch.
	if !c.acquire(0) {
		return false
	}
	defer c.release(0)
	for ri, r := range c.rxRings {
		if r.loadHead() != c.rxCur[ri] {
			return true
		}
	}
	return false
}

// Socket returns the listener path (for operational state).
func (p *Port) Socket() string { return p.cfg.Socket }

func (p *Port) acceptLoop() {
	// Close waits on this: after it is closed, no goroutine is inside a
	// syscall on lfd and the fd can safely be released.
	defer close(p.acceptDone)
	for {
		nfd, _, err := unix.Accept(p.lfd)
		if err != nil {
			if p.closed.Load() {
				return
			}
			if err == unix.EINTR {
				continue
			}
			return // listener closed or broken
		}
		p.serveGuarded(&msgConn{fd: nfd})
		if p.closed.Load() {
			return
		}
	}
}

// serveGuarded wraps serve with a recover backstop: the peer is an untrusted
// separate process, so a malformed control message that trips an unguarded
// decode (a bug we also fix at the root) must drop the connection and be
// counted, never crash the router. acceptLoop then continues to the next peer.
func (p *Port) serveGuarded(mc *msgConn) {
	defer func() {
		if r := recover(); r != nil {
			// The link first: whoever sees the panic counted sees it down.
			p.setLink(false)
			p.panics.Add(1)
			p.conn.Store(nil)
			mc.close()
		}
	}()
	p.serve(mc)
}

// Panics returns the number of recovered control-goroutine panics (hostile or
// buggy peer). Always 0 in normal operation.
func (p *Port) Panics() uint64 { return p.panics.Load() }

// DefaultHandshakeTimeout bounds how long the master waits for EACH message of
// a handshake (SO_RCVTIMEO is per-receive, so a peer making progress never
// trips it; one that stalls does).
//
// The accept loop runs each handshake inline, and the control socket blocks,
// so a peer that connected and then said nothing held the listener forever:
// no other peer could connect, including the real one retrying after a crash.
// It needs no malice -- a peer that hangs during start-up does it too.
//
// Generous on purpose. A local handshake completes in microseconds, but this
// is not a measure of the protocol, it is a measure of how long a legitimate
// peer's goroutine might go unscheduled: five seconds looked far past generous
// and still cut off a real handshake under a saturated `go test ./...`. The
// value only has to be small enough to bound the stall, and 30 seconds is.
// It lives in Config rather than in a package variable so a test can shorten
// it on its own Port without writing something another Port's accept goroutine
// is reading.
const DefaultHandshakeTimeout = 30 * time.Second

// serve runs the master handshake, publishes the connection, then parks until
// the peer goes away.
func (p *Port) serve(mc *msgConn) {
	// Published so Close can shut this connection down: the accept goroutine
	// parks here for as long as the peer stays, and Close must not wait for
	// a peer to leave of its own accord.
	p.ctlFd.Store(int32(mc.fd))
	defer p.ctlFd.Store(-1)
	// Bounded only for the handshake. The parked phase below waits for a peer
	// that is legitimately silent -- it has nothing to say until it leaves --
	// so a timeout there would spin instead of blocking.
	if err := mc.setReadTimeout(p.cfg.HandshakeTimeout); err != nil {
		mc.close()
		return
	}
	c, err := p.handshake(mc)
	if err == nil {
		err = mc.setReadTimeout(0) // back to blocking for the parked phase
	}
	if err != nil {
		_ = mc.send((&Disconnect{Reason: err.Error()}).encode(), -1)
		mc.close()
		return
	}
	p.conn.Store(c)
	p.setLink(true)
	if p.cfg.onParked != nil {
		p.cfg.onParked()
	}
	// Park on the control socket until the peer disconnects or closes it.
	for {
		buf, fd, e := mc.recv()
		if fd >= 0 {
			unix.Close(fd)
		}
		if e != nil {
			break
		}
		if len(buf) < 2 || msgTypeOf(buf) == MsgDisconnect { // short/hostile → disconnect
			break
		}
	}
	p.setLink(false)
	p.conn.Store(nil)
	// Keep THIS just-retired conn mapped: a worker Read/Write in flight may still
	// hold its pointer (a microsecond window). But conns retired in earlier
	// cycles are now provably unreferenced — any worker that held one finished
	// its batch long before this connection even began — so reclaim them here.
	// This bounds retired conns to one, closing the per-reconnect mmap/eventfd
	// leak while preserving worker safety.
	p.mu.Lock()
	old := p.retired
	p.retired = []*conn{c}
	p.mu.Unlock()
	for _, oc := range old {
		oc.unmap()
	}
	mc.close()
}

// A peer may disconnect at any point. Only a validated INIT authorizes
// resource setup and CONNECT, even when the interface has no secret.
func allowedAfterHello(msg MsgType, initialized bool) bool {
	if !initialized {
		return msg == MsgInit || msg == MsgDisconnect
	}
	return msg != MsgInit
}

// handshake runs the master side of the connection setup (memif socket.c).
func (p *Port) handshake(mc *msgConn) (*conn, error) {
	maxIdx := MaxS2MRingIndex
	if p.cfg.Queues > 1 {
		// A ring beyond the last queue would have no worker reading it:
		// whatever the peer put there would never be received.
		maxIdx = uint16(p.cfg.Queues - 1)
	}
	hello := &Hello{MinVersion: Version, MaxVersion: Version, MaxRegion: MaxRegionIndex,
		MaxM2SRing: maxIdx, MaxS2MRing: maxIdx, MaxLog2RingSize: MaxLog2RingSize}
	copy(hello.Name[:], "teraplane")
	if err := mc.send(hello.encode(), -1); err != nil {
		return nil, err
	}
	c := &conn{bufSize: int(p.cfg.BufferSize), maxRings: int(maxIdx) + 1}
	// On any error, free whatever this partial connection already mapped
	// (regions) or opened (interrupt eventfds) — an aborted handshake must not
	// leak. Only a successful MsgConnect clears the flag (and hands c back).
	success := false
	initialized := false
	defer func() {
		if !success {
			c.unmap()
		}
	}()
	for {
		buf, fd, err := mc.recv()
		if err != nil {
			return nil, err
		}
		// Control datagrams are exactly MsgSize bytes; a short one from a hostile
		// peer would make the fixed-offset decoders below read out of bounds.
		if len(buf) < MsgSize {
			if fd >= 0 {
				unix.Close(fd)
			}
			return nil, fmt.Errorf("short control message: %d bytes (want %d)", len(buf), MsgSize)
		}
		msg := msgTypeOf(buf)
		if !allowedAfterHello(msg, initialized) {
			if fd >= 0 {
				unix.Close(fd)
			}
			return nil, fmt.Errorf("out-of-order memif message %v: expected one INIT before setup", msg)
		}
		switch msg {
		case MsgInit:
			if fd >= 0 {
				unix.Close(fd) // INIT carries no fd; a hostile one would leak
			}
			in := decodeInit(buf)
			if in.Version != Version {
				return nil, fmt.Errorf("unsupported memif version 0x%04x", in.Version)
			}
			if in.ID != p.cfg.ID {
				return nil, fmt.Errorf("interface id %d does not match configured %d", in.ID, p.cfg.ID)
			}
			if in.Mode != p.cfg.Mode {
				return nil, fmt.Errorf("mode %d mismatch (want %d)", in.Mode, p.cfg.Mode)
			}
			if p.cfg.Secret != "" && cstr(in.Secret[:]) != p.cfg.Secret {
				return nil, fmt.Errorf("secret mismatch")
			}
			if err := mc.send(encodeAck(), -1); err != nil {
				return nil, err
			}
			initialized = true
		case MsgAddRegion:
			reg := decodeAddRegion(buf)
			if fd < 0 {
				return nil, fmt.Errorf("add_region without fd")
			}
			if int(reg.Index) != len(c.regions) {
				unix.Close(fd)
				return nil, fmt.Errorf("non-sequential region index %d", reg.Index)
			}
			// Enforce the limit HELLO advertised. Without this the count was
			// unbounded while only the size of each was capped, so one peer
			// could keep the master mapping memory for as long as it liked --
			// and we had told it the ceiling was 255.
			if int(reg.Index) > int(MaxRegionIndex) {
				unix.Close(fd)
				return nil, fmt.Errorf("region index %d exceeds the advertised maximum %d",
					reg.Index, MaxRegionIndex)
			}
			// The peer supplies both the fd and the claimed size. Cap the size,
			// and cross-check it against the fd's real length: mmapping past the
			// backing file succeeds lazily and then faults with SIGBUS on access
			// — unrecoverable, so it must be rejected here.
			if reg.Size == 0 || reg.Size > MaxRegionSize {
				unix.Close(fd)
				return nil, fmt.Errorf("region %d size %d out of range (1..%d)", reg.Index, reg.Size, MaxRegionSize)
			}
			var st unix.Stat_t
			if err := shmguard.Stat(fd, &st); err != nil {
				unix.Close(fd)
				return nil, fmt.Errorf("fstat region %d: %w", reg.Index, err)
			}
			if st.Size < 0 || reg.Size > uint64(st.Size) {
				unix.Close(fd)
				return nil, fmt.Errorf("region %d claims %d bytes but the fd is %d (would SIGBUS)", reg.Index, reg.Size, st.Size)
			}
			mem, err := unix.Mmap(fd, 0, int(reg.Size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
			unix.Close(fd)
			if err != nil {
				return nil, fmt.Errorf("mmap region %d: %w", reg.Index, err)
			}
			c.regions = append(c.regions, mem)
			if err := mc.send(encodeAck(), -1); err != nil {
				return nil, err
			}
		case MsgAddRing:
			ar := decodeAddRing(buf)
			if fd < 0 {
				return nil, fmt.Errorf("add_ring without fd")
			}
			if ar.PrivateHdrSize != 0 {
				unix.Close(fd)
				return nil, fmt.Errorf("private headers not supported")
			}
			if err := c.addRing(ar, fd); err != nil {
				unix.Close(fd)
				return nil, err
			}
			if err := mc.send(encodeAck(), -1); err != nil {
				return nil, err
			}
		case MsgConnect:
			if fd >= 0 {
				unix.Close(fd)
			}
			if err := c.finalize(p.cfg.Queues); err != nil {
				return nil, err
			}
			var name [IfNameSize]byte
			copy(name[:], p.cfg.Name)
			if err := mc.send(encodeConnect(MsgConnected, name), -1); err != nil {
				return nil, err
			}
			success = true
			return c, nil
		case MsgDisconnect:
			if fd >= 0 {
				unix.Close(fd)
			}
			return nil, fmt.Errorf("peer disconnected: %s", decodeDisconnect(buf).Reason)
		default:
			if fd >= 0 {
				unix.Close(fd)
			}
			return nil, fmt.Errorf("unexpected %v during handshake", msgTypeOf(buf))
		}
	}
}

func (c *conn) addRing(ar AddRing, evfd int) error {
	if int(ar.Region) >= len(c.regions) {
		return fmt.Errorf("ring references unmapped region %d", ar.Region)
	}
	// Every ring costs an eventfd held for the life of the connection, and the
	// count was unbounded: a peer that never sent CONNECT could walk the daemon
	// into its descriptor limit, measured at +400 fds from one handshake. A
	// router that cannot open a descriptor cannot accept a management
	// connection or bring up a port. This is the ceiling HELLO advertised:
	// one ring per queue on a multi-queue interface.
	have := len(c.rxRings)
	if !ar.S2M {
		have = len(c.txRings)
	}
	if have >= c.maxRings {
		return fmt.Errorf("more than %d rings in one direction (advertised maximum)", c.maxRings)
	}
	if ar.Log2RingSize > MaxLog2RingSize {
		return fmt.Errorf("log2_ring_size %d too large", ar.Log2RingSize)
	}
	// The peer chooses the ring's offset within the region; verify the whole
	// ring (header + descriptor array) fits, or every later descriptor access —
	// and finalize's cookie read — would be out of bounds.
	size := 1 << ar.Log2RingSize
	reg := c.regions[ar.Region]
	if int(ar.Offset) < 0 || ringDataSize(size) > len(reg)-int(ar.Offset) {
		return fmt.Errorf("ring at offset %d (size %d) overflows region %d of %d bytes",
			ar.Offset, size, ar.Region, len(reg))
	}
	r := newRing(reg, int(ar.Offset), size)
	if ar.S2M {
		c.rxRings = append(c.rxRings, r)
		c.rxInt = append(c.rxInt, evfd)
		c.rxCur = append(c.rxCur, 0)
	} else {
		c.txRings = append(c.txRings, r)
		c.txInt = append(c.txInt, evfd)
		c.txTail = append(c.txTail, 0)
	}
	return nil
}

func (c *conn) finalize(queues int) error {
	if len(c.rxRings) == 0 || len(c.txRings) == 0 {
		return fmt.Errorf("need at least one S2M and one M2S ring")
	}
	c.txLocks = make([]spinLock, len(c.txRings))
	c.txShared = queues > len(c.txRings)
	for _, r := range append(append([]*ring{}, c.rxRings...), c.txRings...) {
		if r.cookie() != Cookie {
			return fmt.Errorf("bad ring cookie 0x%08x", r.cookie())
		}
	}
	for i, r := range c.rxRings {
		c.rxCur[i] = r.loadTail() // master owns tail; start where we left off (0 for a fresh ring)
	}
	for i, r := range c.txRings {
		c.txTail[i] = r.loadTail()
	}
	return nil
}

// Read implements dataplane.Source: drain the S2M rings the peer produced into
// pool buffers. Returns 0 when no peer is connected (idle). Allocation-free and
// lock-free — one atomic load of the connection, then ring/pool/memcpy work.
// region returns c.regions[reg][off:off+ln] if that span lies wholly within a
// mapped region, else nil,false. EVERY access the untrusted peer's descriptors
// point at goes through this one choke point: a hostile region index, offset, or
// length becomes a skipped buffer, not an out-of-bounds read or write. (memif
// descriptors are peer-owned shared memory — the master must trust nothing in
// them.)
func (c *conn) region(reg uint16, off, ln int) ([]byte, bool) {
	if int(reg) >= len(c.regions) {
		return nil, false
	}
	m := c.regions[reg]
	if off < 0 || ln < 0 || off > len(m) || ln > len(m)-off {
		return nil, false
	}
	return m[off : off+ln], true
}

func (p *Port) Read(dp *dataplane.Dataplane, f *dataplane.Frame, max int) int {
	c := p.conn.Load()
	if c == nil {
		return 0
	}
	// Held for the batch: the control goroutine may retire and unmap this
	// connection at any moment (conn.acquire).
	if !c.acquire(dp.WorkerID()) {
		return 0
	}
	defer c.release(dp.WorkerID())
	n := 0
	for ri := range c.rxRings {
		n = p.readRing(dp, c, ri, f, n, max, &p.ctr)
	}
	return n
}

// readRing drains S2M ring ri into f until n reaches max, and returns n. The
// caller holds a reference on c and is the ring's only reader.
func (p *Port) readRing(dp *dataplane.Dataplane, c *conn, ri int, f *dataplane.Frame, n, max int, ctr *counters) int {
	r := c.rxRings[ri]
	head := r.loadHead() // acquire: published by the peer after writing the descriptors
	cur := c.rxCur[ri]
	if cur == head {
		return n
	}
	for cur != head && n < max {
		id, ok := dp.Pool.Alloc()
		if !ok {
			break
		}
		dst := dp.Pool.Data(id)[dataplane.Headroom:]
		total := 0
		short := false
		// Follow the NEXT chain (a peer splits anything larger than one
		// buffer across descriptors; VPP does this for jumbo frames).
		// slot MUST advance with cur: reading a fixed slot re-read the
		// first descriptor for every link, so a chain came back as its
		// own head repeated, and the loop ran to the ring head eating the
		// packets queued behind it.
		for slot := cur; ; slot = cur {
			reg := r.descRegion(slot)
			off := int(r.descOffset(slot))
			ln := int(r.descLength(slot))
			flags := r.descFlags(slot)
			if src, ok := c.region(reg, off, ln); ok && total+ln <= len(dst) {
				copy(dst[total:total+ln], src)
				total += ln
			} else {
				// Either the descriptor is unusable or the chain is longer
				// than a dataplane buffer. Keep walking to consume the
				// whole chain -- stopping here would hand its remaining
				// links to the next packet -- but deliver nothing.
				short = true
			}
			cur++
			if flags&descFlagNext == 0 || cur == head {
				break
			}
		}
		if short {
			// A partial packet is worse than no packet: it would be
			// forwarded as if whole. Drop it, and say so.
			ctr.rxDrops.Add(1)
			dp.Pool.Free(id)
			continue
		}
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(total), p.cfg.Port)
		f.Buffers[f.N] = id
		f.N++
		n++
	}
	c.rxCur[ri] = cur
	r.storeTail(cur) // release the consumed buffers back to the peer
	return n
}

// Write implements dataplane.Sink: copy the frame's packets into M2S buffers the
// peer donated, publish, and kick the peer. Frees the pool buffers.
func (p *Port) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	p.writeIDs(dp, f.Buffers[:f.N])
}

func (p *Port) writeIDs(dp *dataplane.Dataplane, ids []dataplane.BufferID) {
	ids = dropChains(dp, ids, &p.ctr)
	c := p.acquireTx(dp, ids, &p.ctr)
	if c == nil {
		return
	}
	defer c.release(dp.WorkerID())
	p.writeRing(dp, c, 0, ids, &p.ctr) // a single-queue interface writes the first M2S ring
}

// dropChains removes and frees GSO super-frames, which cannot cross memif (no
// TX chaining): dropped whole rather than truncated. The graph
// software-segments super-frames at any chain-incapable egress before they
// get here; this is the backstop that guarantees no truncated packet ever
// hits the ring.
func dropChains(dp *dataplane.Dataplane, ids []dataplane.BufferID, ctr *counters) []dataplane.BufferID {
	w := 0
	for _, id := range ids {
		if dp.Pool.Meta(id).GSOType != 0 {
			ctr.txDrops.Add(1)
			dp.Pool.FreeChain(id)
			continue
		}
		ids[w] = id
		w++
	}
	return ids[:w]
}

// acquireTx takes a reference on the live connection for one write, or drops
// and frees ids and returns nil when there is no peer (or it is being torn
// down). The caller releases a non-nil result.
func (p *Port) acquireTx(dp *dataplane.Dataplane, ids []dataplane.BufferID, ctr *counters) *conn {
	c := p.conn.Load()
	if c != nil && c.acquire(dp.WorkerID()) {
		return c
	}
	ctr.txDrops.Add(uint64(len(ids)))
	dp.Pool.FreeN(ids)
	return nil
}

// writeRing copies ids into M2S ring ri, publishes them and kicks the peer if
// it asked for interrupts, then frees ids. The caller holds a reference on c
// and is the ring's only writer (or holds its lock).
func (p *Port) writeRing(dp *dataplane.Dataplane, c *conn, ri int, ids []dataplane.BufferID, ctr *counters) {
	r := c.txRings[ri]
	tail := c.txTail[ri]
	head := r.loadHead() // acquire: donated-buffer cursor, published by the peer
	avail := head - tail // uint16 free-running arithmetic = donated, unfilled slots
	signal := false
	var drops uint64
	for _, id := range ids {
		if avail == 0 {
			drops++
			continue
		}
		m := dp.Pool.Meta(id)
		src := dp.Pool.Bytes(id, m)
		ln := len(src)
		if ln > c.bufSize {
			// v1 does not chain on TX, so this packet cannot be sent whole.
			// It used to be clamped and sent anyway, which put a cut-off frame
			// on the wire and counted nothing: the peer receives what looks
			// like a complete packet. Reachable from configuration, because
			// the memif buffer-size and the interface MTU are independent.
			// Drop it and count it -- a counter is something an operator can
			// see, a truncation is not.
			drops++
			continue
		}
		reg := r.descRegion(tail)
		off := int(r.descOffset(tail))
		if dstBuf, ok := c.region(reg, off, ln); ok { // hostile off/reg → skip, never OOB write
			copy(dstBuf, src[:ln])
			r.setDescLength(tail, uint32(ln))
			r.setDescFlags(tail, 0)
			signal = true
		} else {
			drops++ // the peer's descriptor points nowhere usable
		}
		tail++
		avail--
	}
	if drops > 0 {
		ctr.txDrops.Add(drops)
	}
	c.txTail[ri] = tail
	r.storeTail(tail) // release: publish the filled buffers to the peer
	if signal && r.loadFlags()&ringFlagMaskInt == 0 {
		kick(c.txInt[ri])
	}
	dp.Pool.FreeN(ids)
}

// kick signals a ring's interrupt eventfd (best-effort; the fd is non-blocking).
func kick(fd int) {
	var one = [8]byte{1}
	_, _ = unix.Write(fd, one[:])
}

// counters are drop counts, one set per writer so that workers on different
// queues do not share a cache line on the overload path, where every batch
// counts.
type counters struct {
	txDrops atomic.Uint64
	rxDrops atomic.Uint64
	_       [48]byte
}

// TxDrops returns packets dropped on egress: no peer connected, a packet
// larger than the negotiated buffer, or a descriptor the peer made unusable.
// It includes the M2S ring being full: the peer did not keep up.
func (p *Port) TxDrops() uint64 {
	n := p.ctr.txDrops.Load()
	for _, q := range p.queues {
		n += q.ctr.txDrops.Load()
	}
	return n
}

// RxDrops returns received packets dropped because they could not be
// reassembled whole -- a descriptor chain longer than one dataplane buffer, or
// a link the peer pointed somewhere unusable.
func (p *Port) RxDrops() uint64 {
	n := p.ctr.rxDrops.Load()
	for _, q := range p.queues {
		n += q.ctr.rxDrops.Load()
	}
	return n
}

// Close stops the listener and reclaims all mappings. The caller MUST have
// stopped the worker (no concurrent Read/Write) before calling Close.
func (p *Port) Close() error {
	p.closed.Store(true)
	// Wake the accept goroutine without freeing the fd number: shutdown(2)
	// makes a blocked Accept return EINVAL and a blocked control recv return
	// EOF, while the descriptor stays ours until we close it below.
	_ = unix.Shutdown(p.lfd, unix.SHUT_RDWR)
	if fd := p.ctlFd.Load(); fd >= 0 {
		_ = unix.Shutdown(int(fd), unix.SHUT_RDWR)
	}
	select {
	case <-p.acceptDone:
	case <-time.After(5 * time.Second):
		// Never seen; leaking one fd beats closing one another goroutine is
		// still using, which is the bug this whole dance exists to avoid.
		p.lfd = -1
	}
	if p.lfd >= 0 {
		unix.Close(p.lfd)
	}
	// Normally already down: the control goroutine took it down on its way
	// out. Not when it failed to leave in time above.
	p.setLink(false)
	if c := p.conn.Load(); c != nil {
		c.unmap()
	}
	p.conn.Store(nil)
	p.mu.Lock()
	for _, c := range p.retired {
		c.unmap()
	}
	p.retired = nil
	p.mu.Unlock()
	sockpath.RemoveOwn(p.cfg.Socket) // only if still a socket
	return nil
}
