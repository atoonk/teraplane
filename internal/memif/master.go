package memif

import (
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/peerconn"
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

	// onAccept, when set, runs on the control goroutine between accepting a
	// peer and registering its socket, and onPublish while a connection is
	// published, before its link comes up. Tests only: they are how a test
	// puts a Close or a fault at those points.
	onAccept  func()
	onPublish func(*conn)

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
	// the connection. Its regions are unmapped when closing is set and no
	// reference is left, however long a worker is descheduled in its batch.
	refs    [maxRefSlots]refSlot
	closing atomic.Bool

	// faulted: the peer's memory went away under an operation on this
	// connection (Port.connFaulted). said: that has been logged. Both are
	// guarded by Port.ctlMu.
	faulted, said bool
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
// Port.retire correct: a worker increments then reads closing, retire stores
// closing then reads the counts, so at least one of the two sees the other.
// Once closing is set and the counts read zero no worker is inside c or will
// be.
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

// refsHeld sums the stripes.
func (c *conn) refsHeld() int32 {
	var n int32
	for i := range c.refs {
		n += c.refs[i].n.Load()
	}
	return n
}

// unmap releases what c holds. No worker may be inside it: Port.retire sees to
// that.
func (c *conn) unmap() {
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

	acceptor *peerconn.Acceptor
	retired  peerconn.Retirer // ended connections a worker is still inside

	// Shutdown handshake. Close must not close lfd while the accept
	// goroutine is blocked on it: the number is reusable the moment it is
	// closed, so the next socket the process opens can be handed the same
	// one and the blocked Accept then wakes on somebody else's listener.
	// Observed, not theorised -- under a saturated `go test` a peer dialling
	// a freshly opened master was served by a CLOSED port's goroutine and
	// refused with that dead port's interface id. Close wakes the goroutine
	// with shutdown(2) instead and waits for it to leave before closing.
	acceptDone chan struct{} // closed when the accept goroutine has returned

	// ctlMu guards which control socket is open and which connection it
	// controls, so that whoever shuts the socket down (Close, or a worker
	// whose connection faulted) never does it to a number that has been
	// closed and reused, nor to the next peer's. It also guards what a
	// connection records about its fault. Held for a few instructions and
	// never while waiting for workers. The control goroutine, Close and the
	// goroutine that releases a connection take it. A worker takes it only on
	// a fault, and finds a connection published with its link up or not at all.
	ctlMu   sync.Mutex
	ctlFd   int   // active control connection, -1 when parked in Accept
	ctlConn *conn // the published connection ctlFd controls, nil before CONNECTED

	faults   atomic.Uint64 // connections given up because the peer's memory went away
	faultLog peerconn.LogLimit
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
	p := &Port{cfg: cfg, lfd: fd, ctlFd: -1, acceptDone: make(chan struct{}),
		acceptor: peerconn.NewAcceptor(fd, "memif", cfg.Name, cfg.Socket)}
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
// than a store because Close can write it too, when the control goroutine has
// not ended in time.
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
	return p.pending(c, 0, len(c.rxRings))
}

// pending reports whether an S2M ring in [first, last) holds frames not yet
// consumed. The caller holds a reference on c.
func (p *Port) pending(c *conn, first, last int) bool {
	defer p.contain(c, shmguard.Arm())
	for ri := first; ri < last; ri++ {
		if c.rxRings[ri].loadHead() != c.rxCur[ri] {
			return true
		}
	}
	return false // also what a fault returns: Read finds c given up
}

// Socket returns the listener path (for operational state).
func (p *Port) Socket() string { return p.cfg.Socket }

func (p *Port) acceptLoop() {
	// Close waits on this: after it is closed, no goroutine is inside a
	// syscall on lfd and the fd can safely be released.
	defer close(p.acceptDone)
	for {
		nfd, ok := p.acceptor.Next()
		if !ok {
			return // closing, or the listener is broken
		}
		if p.cfg.onAccept != nil {
			p.cfg.onAccept()
		}
		mc := &msgConn{fd: nfd}
		if !p.openCtl(mc) {
			mc.close() // accepted just before Close, which waits for us
			return
		}
		p.serveGuarded(mc)
		if p.closed.Load() {
			return
		}
	}
}

// serveGuarded wraps serve with a recover backstop: the peer is an untrusted
// separate process, so a malformed control message that trips an unguarded
// decode (a bug we also fix at the root) must drop the connection and be
// counted, never crash the router. serve has cleaned up by then, as after any
// other end of a connection, so whoever sees the panic counted sees the link
// down. acceptLoop then continues to the next peer.
func (p *Port) serveGuarded(mc *msgConn) {
	defer func() {
		if r := recover(); r != nil {
			p.panics.Add(1)
		}
	}()
	p.serve(mc)
}

// openCtl makes mc the open control socket, so that Close can shut it down:
// the accept goroutine is in it for as long as the peer stays, and Close must
// not wait for a peer to leave of its own accord. It refuses once Close has
// started. Close sets closed before it takes the lock to look for a socket,
// so either it finds this one or this finds closed set.
func (p *Port) openCtl(mc *msgConn) bool {
	p.ctlMu.Lock()
	defer p.ctlMu.Unlock()
	if p.closed.Load() {
		return false
	}
	p.ctlFd, p.ctlConn = mc.fd, nil
	return true
}

// publish makes c the live connection, the one the open control socket
// controls, and brings the link up. It is one step for connFaulted: a worker
// that sees c and faults in it at once gives up a connection whose link is
// up, and the link does not come up for one already given up.
func (p *Port) publish(c *conn) {
	p.ctlMu.Lock()
	defer p.ctlMu.Unlock()
	p.ctlConn = c
	p.conn.Store(c)
	if p.cfg.onPublish != nil {
		p.cfg.onPublish(c)
	}
	p.setLink(true)
}

// closeCtl closes the control socket, after making sure nobody can still
// shut its number down.
func (p *Port) closeCtl(mc *msgConn) {
	p.ctlMu.Lock()
	p.ctlFd, p.ctlConn = -1, nil
	p.ctlMu.Unlock()
	mc.close()
}

// connFaulted gives up c because the peer's memory went away under it. The
// worker that found out calls it, holding its reference, and goes on with its
// other ports: from here on no batch enters c, and the control goroutine,
// woken by the shutdown, retires it as it does any peer that left. A worker
// never unmaps, closes a descriptor or waits for another worker.
//
// Several workers can find out at once, and one can find out late, when c is
// long retired and another peer connected. The first of them counts it, and
// only the socket that controls c is shut down.
func (p *Port) connFaulted(c *conn) {
	p.ctlMu.Lock()
	defer p.ctlMu.Unlock()
	if c.faulted {
		return
	}
	c.faulted = true
	c.closing.Store(true)
	p.faults.Add(1)
	if p.ctlConn == c {
		_ = unix.Shutdown(p.ctlFd, unix.SHUT_RDWR)
	}
}

// contain ends one operation on c's memory, and is deferred with it:
//
//	defer p.contain(c, shmguard.Arm())
//
// A fault in c's memory gives c up and the operation returns; any other panic
// goes on. What the operation owned (a buffer being filled, the packets being
// sent) is freed by a cleanup deferred before this one, which therefore runs
// after it, in both cases.
func (p *Port) contain(c *conn, old bool) {
	shmguard.Restore(old)
	if r := recover(); r != nil {
		if addr, ok := shmguard.FaultAddr(r); !ok || !c.maps(addr) {
			panic(r)
		}
		p.connFaulted(c)
	}
}

// logFault says that c was given up on a fault: once for a connection, and for
// the interface at most once a minute, so that a peer which keeps coming back
// without its memory does not fill the log. The control goroutine and the
// goroutine that releases c call it, so that no worker writes a log line.
func (p *Port) logFault(c *conn) {
	p.ctlMu.Lock()
	say := c.faulted && !c.said
	c.said = c.said || say
	p.ctlMu.Unlock()
	if !say {
		return
	}
	if suppressed, ok := p.faultLog.Allow(); ok {
		slog.Warn("memif: peer shared memory became inaccessible; the connection is dropped and the interface waits for a new peer",
			"interface", p.cfg.Name, "socket", p.cfg.Socket, "suppressed", suppressed, "total", p.faults.Load())
	}
}

// retire ends c and its control socket mc, whatever state they are in: the one
// way a connection goes, whether the peer left, broke the protocol or lost its
// memory, the handshake failed, or the control goroutine panicked.
//
// First nobody can enter c or shut the socket down any more. Then c's memory
// and descriptors are released, at once unless a worker is inside. Nothing
// waits for that worker here: the next peer can connect.
func (p *Port) retire(c *conn, mc *msgConn) {
	p.conn.Store(nil)
	c.closing.Store(true)
	p.setLink(false)
	p.closeCtl(mc)
	p.logFault(c)
	p.retired.Retire(func() bool { return c.refsHeld() != 0 },
		func() {
			c.unmap()
			p.logFault(c) // a worker may have found the fault on its way out
		},
		func() {
			slog.Warn("memif: a worker is still inside a connection that ended; its memory stays mapped until it leaves",
				"interface", p.cfg.Name, "socket", p.cfg.Socket, "refs", c.refsHeld())
		})
}

// PeerFaults returns how many connections were given up because the peer's
// shared memory became inaccessible.
func (p *Port) PeerFaults() uint64 { return p.faults.Load() }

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
// the peer goes away. However it ends, a panic included, retire cleans up.
func (p *Port) serve(mc *msgConn) {
	c := &conn{bufSize: int(p.cfg.BufferSize)}
	defer func() { p.retire(c, mc) }()
	// Bounded only for the handshake. The parked phase below waits for a peer
	// that is legitimately silent -- it has nothing to say until it leaves --
	// so a timeout there would spin instead of blocking.
	if err := mc.setReadTimeout(p.cfg.HandshakeTimeout); err != nil {
		return
	}
	err := p.handshake(mc, c)
	if err == nil {
		err = mc.setReadTimeout(0) // back to blocking for the parked phase
	}
	if err != nil {
		_ = mc.send((&Disconnect{Reason: err.Error()}).encode(), -1)
		return
	}
	p.publish(c)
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
}

// A peer may disconnect at any point. Only a validated INIT authorizes
// resource setup and CONNECT, even when the interface has no secret.
func allowedAfterHello(msg MsgType, initialized bool) bool {
	if !initialized {
		return msg == MsgInit || msg == MsgDisconnect
	}
	return msg != MsgInit
}

// handshake runs the master side of the connection setup (memif socket.c). It
// builds c, which stays the caller's: what a handshake that fails has already
// mapped or opened is in c.
func (p *Port) handshake(mc *msgConn, c *conn) error {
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
		return err
	}
	c.maxRings = int(maxIdx) + 1
	initialized := false
	for {
		buf, fd, err := mc.recv()
		if err != nil {
			return err
		}
		// Control datagrams are exactly MsgSize bytes; a short one from a hostile
		// peer would make the fixed-offset decoders below read out of bounds.
		if len(buf) < MsgSize {
			if fd >= 0 {
				unix.Close(fd)
			}
			return fmt.Errorf("short control message: %d bytes (want %d)", len(buf), MsgSize)
		}
		msg := msgTypeOf(buf)
		if !allowedAfterHello(msg, initialized) {
			if fd >= 0 {
				unix.Close(fd)
			}
			return fmt.Errorf("out-of-order memif message %v: expected one INIT before setup", msg)
		}
		switch msg {
		case MsgInit:
			if fd >= 0 {
				unix.Close(fd) // INIT carries no fd; a hostile one would leak
			}
			in := decodeInit(buf)
			if in.Version != Version {
				return fmt.Errorf("unsupported memif version 0x%04x", in.Version)
			}
			if in.ID != p.cfg.ID {
				return fmt.Errorf("interface id %d does not match configured %d", in.ID, p.cfg.ID)
			}
			if in.Mode != p.cfg.Mode {
				return fmt.Errorf("mode %d mismatch (want %d)", in.Mode, p.cfg.Mode)
			}
			if p.cfg.Secret != "" && cstr(in.Secret[:]) != p.cfg.Secret {
				return fmt.Errorf("secret mismatch")
			}
			if err := mc.send(encodeAck(), -1); err != nil {
				return err
			}
			initialized = true
		case MsgAddRegion:
			reg := decodeAddRegion(buf)
			if fd < 0 {
				return fmt.Errorf("add_region without fd")
			}
			if int(reg.Index) != len(c.regions) {
				unix.Close(fd)
				return fmt.Errorf("non-sequential region index %d", reg.Index)
			}
			// Enforce the limit HELLO advertised. Without this the count was
			// unbounded while only the size of each was capped, so one peer
			// could keep the master mapping memory for as long as it liked --
			// and we had told it the ceiling was 255.
			if int(reg.Index) > int(MaxRegionIndex) {
				unix.Close(fd)
				return fmt.Errorf("region index %d exceeds the advertised maximum %d",
					reg.Index, MaxRegionIndex)
			}
			// The peer supplies both the fd and the claimed size. Cap the size,
			// and cross-check it against the fd's real length: mmapping past the
			// backing file succeeds lazily and then faults with SIGBUS on access,
			// so it is rejected here. A file that shrinks later is contain's.
			if reg.Size == 0 || reg.Size > MaxRegionSize {
				unix.Close(fd)
				return fmt.Errorf("region %d size %d out of range (1..%d)", reg.Index, reg.Size, MaxRegionSize)
			}
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				unix.Close(fd)
				return fmt.Errorf("fstat region %d: %w", reg.Index, err)
			}
			if st.Size < 0 || reg.Size > uint64(st.Size) {
				unix.Close(fd)
				return fmt.Errorf("region %d claims %d bytes but the fd is %d (would SIGBUS)", reg.Index, reg.Size, st.Size)
			}
			mem, err := unix.Mmap(fd, 0, int(reg.Size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
			unix.Close(fd)
			if err != nil {
				return fmt.Errorf("mmap region %d: %w", reg.Index, err)
			}
			c.regions = append(c.regions, mem)
			if err := mc.send(encodeAck(), -1); err != nil {
				return err
			}
		case MsgAddRing:
			ar := decodeAddRing(buf)
			if fd < 0 {
				return fmt.Errorf("add_ring without fd")
			}
			if ar.PrivateHdrSize != 0 {
				unix.Close(fd)
				return fmt.Errorf("private headers not supported")
			}
			if err := c.addRing(ar, fd); err != nil {
				unix.Close(fd)
				return err
			}
			if err := mc.send(encodeAck(), -1); err != nil {
				return err
			}
		case MsgConnect:
			if fd >= 0 {
				unix.Close(fd)
			}
			if err := p.finalize(c); err != nil {
				return err
			}
			var name [IfNameSize]byte
			copy(name[:], p.cfg.Name)
			if err := mc.send(encodeConnect(MsgConnected, name), -1); err != nil {
				return err
			}
			return nil
		case MsgDisconnect:
			if fd >= 0 {
				unix.Close(fd)
			}
			return fmt.Errorf("peer disconnected: %s", decodeDisconnect(buf).Reason)
		default:
			if fd >= 0 {
				unix.Close(fd)
			}
			return fmt.Errorf("unexpected %v during handshake", msgTypeOf(buf))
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

// finalize runs c.finalize, the handshake's first access to the memory the
// peer passed.
func (p *Port) finalize(c *conn) (err error) {
	err = errRegionGone // what stands when finalize faults
	defer p.contain(c, shmguard.Arm())
	return c.finalize(p.cfg.Queues)
}

var errRegionGone = errors.New("shared memory became inaccessible")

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

// maps reports whether addr is in one of c's regions. It reads the regions'
// bounds and none of their contents.
func (c *conn) maps(addr uintptr) bool {
	for _, m := range c.regions {
		if shmguard.Within(m, addr) {
			return true
		}
	}
	return false
}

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

// Read implements dataplane.Source: drain the S2M rings the peer produced into
// pool buffers. Returns 0 when no peer is connected (idle). It allocates nothing
// and takes no lock: one atomic load of the connection, then ring, pool and
// memcpy work.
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
	start := f.N
	p.readRings(dp, c, 0, len(c.rxRings), f, max, &p.ctr)
	return f.N - start
}

// readRings drains S2M rings [first, last) into f, up to max packets. The
// caller holds a reference on c and is those rings' only reader.
//
// What was delivered is what f has gained: when the peer's memory goes away
// in the middle, the packets already copied stay in f and are forwarded, and
// the buffer being filled is freed.
func (p *Port) readRings(dp *dataplane.Dataplane, c *conn, first, last int, f *dataplane.Frame, max int, ctr *counters) {
	filling := false
	defer func() {
		if filling {
			dp.Pool.Free(f.Buffers[f.N])
		}
	}()
	defer p.contain(c, shmguard.Arm())
	n := 0
	for ri := first; ri < last && n < max; ri++ {
		n = p.readRing(dp, c, ri, f, n, max, ctr, &filling)
	}
}

// readRing drains S2M ring ri into f until n reaches max, and returns n. It
// reads memory the peer owns: see readRings.
//
// The buffer a packet is copied into is in the frame's next free slot from
// its allocation on, and the frame's once f.N counts it. filling says that
// slot f.N holds a buffer. It is set at the allocation and stays true after
// f.N++, when the slot it speaks of is the next one and holds none, until the
// next allocation or the end of the loop: it need not change for each packet,
// because nothing in between touches the peer's memory. No access to that
// memory may be added there.
func (p *Port) readRing(dp *dataplane.Dataplane, c *conn, ri int, f *dataplane.Frame, n, max int, ctr *counters, filling *bool) int {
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
		f.Buffers[f.N] = id
		*filling = true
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
			*filling = false
			dp.Pool.Free(id)
			continue
		}
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(total), p.cfg.Port)
		f.N++
		n++
	}
	*filling = false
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
// it asked for interrupts. It owns ids and frees them once, however it ends.
// The caller holds a reference on c and is the ring's only writer (or holds
// its lock).
//
// A packet copied into a buffer of the peer's has not been sent until the
// tail is published. When the peer's memory goes away before that, every
// packet of the batch is a drop; after it, only the ones that did not fit.
func (p *Port) writeRing(dp *dataplane.Dataplane, c *conn, ri int, ids []dataplane.BufferID, ctr *counters) {
	lost := uint64(len(ids))
	defer func() {
		if lost > 0 {
			ctr.txDrops.Add(lost)
		}
		dp.Pool.FreeN(ids)
	}()
	defer p.contain(c, shmguard.Arm())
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
	c.txTail[ri] = tail
	r.storeTail(tail) // release: publish the filled buffers to the peer
	lost = drops
	if signal && r.loadFlags()&ringFlagMaskInt == 0 {
		kick(c.txInt[ri])
	}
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

// Close stops accepting, ends the connection and releases it. The caller
// stops the workers first. One that is still inside a connection keeps that
// connection's memory mapped, and Close does not wait for it for long: the
// memory is released when the worker leaves.
func (p *Port) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	// Wake the accept goroutine without freeing the fd number: shutdown(2)
	// makes a blocked Accept return EINVAL and a blocked control recv return
	// EOF, while the descriptor stays ours until we close it below.
	p.acceptor.Stop()
	_ = unix.Shutdown(p.lfd, unix.SHUT_RDWR)
	p.ctlMu.Lock()
	if p.ctlFd >= 0 {
		_ = unix.Shutdown(p.ctlFd, unix.SHUT_RDWR)
	}
	p.ctlMu.Unlock()
	select {
	case <-p.acceptDone:
		unix.Close(p.lfd)
	case <-time.After(5 * time.Second):
		// Never seen; leaking one fd beats closing one another goroutine is
		// still using, which is the bug this whole dance exists to avoid.
		p.setLink(false)
	}
	p.retired.Drain(2 * time.Second)
	sockpath.RemoveOwn(p.cfg.Socket) // only if still a socket
	return nil
}
