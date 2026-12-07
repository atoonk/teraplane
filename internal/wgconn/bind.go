package wgconn

// Bind is the wireguard-go conn.Bind served by the dataplane: the static
// WireGuard interface's OUTER transport. It is the third consumer of the same
// Core the Tailscale transport (package tsconn) runs on — sharded receive
// queues fed by dataplane UDP port claims, batched sends through the graph's
// FIB/ARP/egress path — with wireguard-go's Bind contract on top instead of
// magicsock's PacketConn.
//
//	peer -> NIC -> graph -> ip4-local -> claimed UDP port -> shard -> ReceiveFunc
//	wireguard-go -> Send -> IP/UDP built by the runner -> graph FIB/ARP -> NIC
//
// One Bind serves BOTH address families from one shard set (a Dgram carries
// its sender as a netip.AddrPort, family-agnostic), unlike magicsock's
// one-conn-per-family shape. wireguard-go runs one goroutine per ReceiveFunc,
// so returning one func per shard gives the multi-reader fan-out natively
// that the Tailscale path needed a batching.Conn fork patch for.

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"

	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/percpu"
)

// The handshake wire sizes, used by the queue-full admission predicate.
// Taken from the device package so a layout change there fails to compile
// here rather than silently demoting handshakes to bulk.
const (
	msgInitiationSize  = device.MessageInitiationSize
	msgResponseSize    = device.MessageResponseSize
	msgCookieReplySize = device.MessageCookieReplySize
)

// newCore builds this bind's receive core, including the queue-full admission
// decision. queueLen 0 takes the package default.
//
// It is a method rather than inline in Open so a test can observe the REAL
// wiring instead of restating it: the admission decision below is the whole
// point of the kill switch, and a test that re-implements it stays green when
// the decision is deleted.
func (b *Bind) newCore(queueLen int) *Core {
	// The queue-full handshake admission is an operational behaviour, so it
	// gets an operational off switch -- the same one disco has had since the
	// eviction was introduced (tsconn's TERAPLANE_DISCO_ADMIT). Read HERE,
	// once per bind, rather than once per process: a process-global would make
	// on/off tests in one binary depend on which ran first.
	admit := handshakeAdmit
	if !wgAdmitEnabled() {
		admit = nil // pure drop-newest, exactly as before the admission existed
	}
	return NewCore(CoreConfig{DP: b.DP, Shards: b.RxShards, QueueLen: queueLen, Admit: admit})
}

// wgAdmitEnabled gates the queue-full handshake eviction (TERAPLANE_WG_ADMIT,
// default on). Set 0 to restore pure drop-newest if the eviction is ever
// suspected of misbehaving -- the same escape hatch disco has.
//
// Deliberately NOT memoized: it is read once per bind (Open), which is control
// plane, and a sync.OnceValue would freeze the first value for the life of the
// process and make on/off tests unreliable.
func wgAdmitEnabled() bool { return envknob.Get("WG_ADMIT") != "0" }

// handshakeAdmit reports whether a payload is a WireGuard handshake message
// (initiation, response, or cookie reply). These are the control packets a
// session's life depends on: a rekey that cannot get through a queue
// saturated by bulk kills the very session the bulk belongs to, so a full
// shard queue evicts one bulk datagram to admit them (Core.Enqueue).
func handshakeAdmit(p []byte) bool {
	if len(p) < 4 || p[1] != 0 || p[2] != 0 || p[3] != 0 {
		return false
	}
	switch p[0] {
	case device.MessageInitiationType:
		return len(p) == msgInitiationSize
	case device.MessageResponseType:
		return len(p) == msgResponseSize
	case device.MessageCookieReplyType:
		return len(p) == msgCookieReplySize
	}
	return false
}

// Endpoint is one peer address as this Bind sees it: the destination a
// datagram is sent to, and the source it arrived from. It is a plain
// conn.Endpoint, NOT a conn.PeerAwareEndpoint, and this wireguard-go (the
// Tailscale fork) has no classic endpoint roaming: the address a packet
// arrives from is never adopted as the peer's endpoint, on this bind or any
// other. A static peer's endpoint is configuration, full stop (the config
// validator requires one for that reason).
type Endpoint struct {
	AP netip.AddrPort
}

var _ conn.Endpoint = (*Endpoint)(nil)

func (e *Endpoint) ClearSrc()           {}
func (e *Endpoint) SrcToString() string { return "" }
func (e *Endpoint) DstToString() string { return e.AP.String() }
func (e *Endpoint) DstIP() netip.Addr   { return e.AP.Addr() }
func (e *Endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// DstToBytes feeds the mac2 cookie machinery. Only local consistency matters
// (both cookie generation and validation happen on this node), so the
// canonical binary form of the AddrPort is fine.
func (e *Endpoint) DstToBytes() []byte {
	b, _ := e.AP.MarshalBinary()
	return b
}

// Bind sentinels, mirroring tsconn's naming so a log line names the reason.
var (
	errEphemeralPort = errors.New("wgconn: a dataplane transport needs a fixed listen-port (peers cache the endpoint)")
	errNoAddress     = errors.New("wgconn: bind needs a listen address (v4 and/or v6)")
	errFamily        = errors.New("wgconn: no listen address configured for the destination's family")
	errBindClosed    = errors.New("wgconn: bind is closed")
)

// Bind is a conn.Bind over the dataplane. Configure the public fields before
// handing it to device.NewDevice; wireguard-go drives Open/Close through the
// device lifecycle (Up/Down re-run Open, so a Bind must be reopenable).
type Bind struct {
	// DP is the dataplane the transport claims its port on and sends through
	// (*runner.Runner in production). Set it before Open and read it back
	// through the Core after: a port-restart commit swaps it under a device
	// that is still transmitting, and the Core holds it atomically. See
	// Rebind.
	DP Dataplane
	// Addr4 is the router IPv4 address the transport is served from and
	// sourced to; invalid = no IPv4 transport.
	Addr4 netip.Addr
	// Addr6, when valid, additionally serves the transport over IPv6.
	Addr6 netip.Addr
	// RxShards is the receive fan-out (one wireguard receive goroutine per
	// shard). 0 or 1 = single queue. Rounded down to a power of two, capped
	// at MaxRxShards.
	RxShards int

	mu   sync.Mutex
	core *Core
	// fp is the inline-decrypt fast path, installed once by the engine and
	// re-attached to every fresh core (Open runs again on device Down/Up
	// cycles, so the fast path must survive a reopen).
	fp *FastPath
	// portv is the claimed listen port (0 when closed), read lock-free by
	// Send when it builds the outer source address.
	portv atomic.Uint32

	// TX counters, per destination-port slot like tsconn's: the writers are
	// wireguard-go's per-peer send goroutines (and, later, forwarding
	// workers via the encrypt fastpath), and a peer sits on one outer port.
	txPackets, txErrs        percpu.Counter
	txRefClosed, txRefFamily percpu.Counter
}

var _ conn.Bind = (*Bind)(nil)

// Open claims the configured address families' UDP port on the dataplane and
// returns one ReceiveFunc per receive shard.
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.core != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if port == 0 {
		// wireguard-go asks for "any port" when no listen_port was set. A
		// tunnel transport wants a STABLE port; config validation requires
		// one, so reaching this is a programming error worth failing loudly.
		return nil, 0, errEphemeralPort
	}
	if !b.Addr4.IsValid() && !b.Addr6.IsValid() {
		return nil, 0, errNoAddress
	}
	core := b.newCore(0)
	if b.fp != nil {
		core.SetFastPath(b.fp)
	}
	if b.Addr4.IsValid() {
		core.ClaimV4(port)
	}
	if b.Addr6.IsValid() {
		core.ClaimV6(port)
	}
	b.core = core
	b.portv.Store(uint32(port))

	fns := make([]conn.ReceiveFunc, core.NumShards())
	for i := range fns {
		shard := i
		fns[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			// Block for the first datagram, then drain what is queued without
			// blocking — the read half of the batching this transport lives on.
			d, err := core.RecvShard(shard, nil)
			if err != nil {
				return 0, err // net.ErrClosed after Close, per the Bind contract
			}
			n := 0
			for {
				sizes[n] = copy(packets[n], d.Buf[:d.N])
				eps[n] = &Endpoint{AP: d.From}
				core.Recycle(shard, d)
				n++
				if n == len(packets) {
					return n, nil
				}
				if d = core.TryRecvShard(shard); d == nil {
					return n, nil
				}
			}
		}
	}
	return fns, port, nil
}

// Close releases the port claims and unblocks every ReceiveFunc with
// net.ErrClosed. The Bind may be reopened (device Down/Up cycles do).
func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.core != nil {
		b.core.Close()
		b.core = nil
		b.portv.Store(0)
	}
	return nil
}

// SetMark implements conn.Bind as a no-op: SO_MARK is a kernel-socket
// concept, and this transport has no kernel socket.
func (b *Bind) SetMark(mark uint32) error { return nil }

// BatchSize implements conn.Bind.
func (b *Bind) BatchSize() int { return conn.IdealBatchSize }

// ParseEndpoint implements conn.Bind: a literal ip:port ([v6]:port) only.
// Hostnames are rejected in v1 — resolving one is a policy question (when,
// how often, with which resolver) that a static transport should not answer
// silently; config validation refuses them long before this runs.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &Endpoint{AP: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

// Send hands a batch of built datagrams to the dataplane under one queue lock
// and one worker wakeup. bufs carry offset bytes of free space (the fork's
// MessageEncapsulatingTransportSize) that the kernel path would use for GSO
// bookkeeping; this path just skips it.
func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	dst := ep.(*Endpoint).AP
	slot := int(dst.Port())
	b.mu.Lock()
	core := b.core
	b.mu.Unlock()
	if core == nil {
		b.txRefClosed.Add(slot, uint64(len(bufs)))
		return errBindClosed
	}
	var src netip.AddrPort
	// Source from the listen address of the destination's family; peers see
	// the ciphertext come from the address they were told to dial.
	switch {
	case dst.Addr().Is4() || dst.Addr().Is4In6():
		if !b.Addr4.IsValid() {
			b.txRefFamily.Add(slot, uint64(len(bufs)))
			return errFamily
		}
		src = netip.AddrPortFrom(b.Addr4, b.port())
	default:
		if !b.Addr6.IsValid() {
			b.txRefFamily.Add(slot, uint64(len(bufs)))
			return errFamily
		}
		src = netip.AddrPortFrom(b.Addr6, b.port())
	}
	// Pooled slice-header array: QueueUDPBatch has copied what it needs by
	// the time it returns (same rationale as tsconn.WriteBatchTo).
	pp := payloadsPoolWG.Get().(*[][]byte)
	payloads := (*pp)[:0]
	for _, buf := range bufs {
		payloads = append(payloads, buf[offset:])
	}
	// Through the Core, not b.DP: Rebind replaces the dataplane under a
	// running device (that is what it is for), and reading the plain field
	// here raced that write -- an interface value is two words, so a half-seen
	// swap pairs one dataplane's type with another's pointer. The Core already
	// holds it in an atomic and Rebind already updates it, so this reads the
	// one copy that is safe to read.
	dp := core.DP()
	if dp == nil {
		*pp = payloads[:0]
		payloadsPoolWG.Put(pp)
		b.txRefClosed.Add(slot, uint64(len(bufs)))
		return errBindClosed
	}
	err := dp.QueueUDPBatch(src, netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()), payloads)
	*pp = payloads[:0]
	payloadsPoolWG.Put(pp)
	if err != nil {
		b.txErrs.Add(slot, uint64(len(bufs)))
		return err
	}
	b.txPackets.Add(slot, uint64(len(bufs)))
	return nil
}

var payloadsPoolWG = sync.Pool{New: func() any { s := make([][]byte, 0, 256); return &s }}

// port reports the claimed listen port (0 when closed).
func (b *Bind) port() uint16 { return uint16(b.portv.Load()) }

// SetFastPath installs the inline transport-decrypt node on this bind's
// current and future cores. Call before traffic (the engine wires it between
// device construction and Up).
func (b *Bind) SetFastPath(fp *FastPath) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fp = fp
	if b.core != nil {
		b.core.SetFastPath(fp)
	}
}

// FastPath returns the installed inline-decrypt node (nil when off).
func (b *Bind) FastPath() *FastPath {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.fp
}

// Rebind moves the transport to a fresh dataplane after a port-restart
// commit: sends go through it and the port claims move to its workers.
// Rebind re-attaches the transport to a new dataplane after a port-restart
// commit rebuilds the runner. The device keeps running across it: that is the
// point -- peers do not re-handshake because the router changed queues.
func (b *Bind) Rebind(dp Dataplane) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.DP = dp // for a later Open (Up/Down re-runs it) to build its Core from
	if b.core != nil {
		b.core.Rebind(dp) // what Send actually reads, stored atomically
	}
}

// Stats reports the transport counters (outer rx/tx).
func (b *Bind) Stats() (rx, rxDrops, tx, txErrs uint64) {
	b.mu.Lock()
	core := b.core
	b.mu.Unlock()
	if core != nil {
		rx, rxDrops = core.Stats()
	}
	return rx, rxDrops, b.txPackets.Load(), b.txErrs.Load()
}

// EvictCount reports datagrams evicted from a full receive queue to admit a
// handshake. It is normally zero: eviction only happens on a saturated queue,
// and the admission predicate looks at public bytes, so a climbing count means
// either real congestion or someone spraying handshake-shaped packets. Either
// way it is the operator's cue, and TERAPLANE_WG_ADMIT=0 turns the behaviour
// off. Zero when closed.
func (b *Bind) EvictCount() uint64 {
	b.mu.Lock()
	core := b.core
	b.mu.Unlock()
	if core == nil {
		return 0
	}
	return core.EvictCount()
}

// RxShardCount reports the live receive fan-out (0 when closed).
func (b *Bind) RxShardCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.core == nil {
		return 0
	}
	return b.core.NumShards()
}
