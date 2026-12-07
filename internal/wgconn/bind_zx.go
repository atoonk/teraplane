package wgconn

// BindZX is Bind for the static driver's zx2c4 wireguard-go: the same Core
// (sharded receive queues fed by dataplane UDP port claims, batched sends
// through the graph) behind that fork's conn.Bind.
//
// The two Bind interfaces differ in one method: zx2c4's Send has no offset
// argument, because upstream never reserves headroom in front of the
// datagram. Everything else -- Open, Close, endpoints, Rebind, counters -- is
// Bind's, and Endpoint satisfies both forks' conn.Endpoint unchanged (the
// method sets are identical).
//
// Unlike the Tailscale fork, this wireguard-go roams: a peer's endpoint moves
// to the source of its last authenticated packet. The endpoint a ReceiveFunc
// reports is therefore what a peer can move to, which is why it is the
// datagram's real source (d.From) and nothing else.

import (
	"net/netip"
	"sync"
	"sync/atomic"

	zxconn "golang.zx2c4.com/wireguard/conn"
	zxdevice "golang.zx2c4.com/wireguard/device"

	"github.com/atoonk/teraplane/internal/percpu"
)

var _ zxconn.Endpoint = (*Endpoint)(nil)

// The handshake sizes on this fork, for the queue-full admission predicate.
// They are the same values Bind uses; taken from this fork's device package so
// a layout change here fails to compile rather than demoting handshakes.
const (
	zxMsgInitiationSize  = zxdevice.MessageInitiationSize
	zxMsgResponseSize    = zxdevice.MessageResponseSize
	zxMsgCookieReplySize = zxdevice.MessageCookieReplySize
)

// handshakeAdmitZX is handshakeAdmit against this fork's wire constants.
func handshakeAdmitZX(p []byte) bool {
	if len(p) < 4 || p[1] != 0 || p[2] != 0 || p[3] != 0 {
		return false
	}
	switch p[0] {
	case zxdevice.MessageInitiationType:
		return len(p) == zxMsgInitiationSize
	case zxdevice.MessageResponseType:
		return len(p) == zxMsgResponseSize
	case zxdevice.MessageCookieReplyType:
		return len(p) == zxMsgCookieReplySize
	}
	return false
}

// BindZX is a zx2c4 conn.Bind over the dataplane. Configure the public fields
// before device.NewDevice; wireguard-go drives Open/Close (Up/Down re-run
// Open, so it must be reopenable).
type BindZX struct {
	DP       Dataplane
	Addr4    netip.Addr
	Addr6    netip.Addr
	RxShards int

	mu    sync.Mutex
	core  *Core
	fp    *FastPathZX
	portv atomic.Uint32

	txPackets, txErrs        percpu.Counter
	txRefClosed, txRefFamily percpu.Counter
}

var _ zxconn.Bind = (*BindZX)(nil)

func (b *BindZX) newCore(queueLen int) *Core {
	admit := handshakeAdmitZX
	if !wgAdmitEnabled() {
		admit = nil
	}
	return NewCore(CoreConfig{DP: b.DP, Shards: b.RxShards, QueueLen: queueLen, Admit: admit})
}

// Open claims the configured families' UDP port and returns one ReceiveFunc
// per receive shard.
func (b *BindZX) Open(port uint16) ([]zxconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.core != nil {
		return nil, 0, zxconn.ErrBindAlreadyOpen
	}
	if port == 0 {
		return nil, 0, errEphemeralPort
	}
	if !b.Addr4.IsValid() && !b.Addr6.IsValid() {
		return nil, 0, errNoAddress
	}
	core := b.newCore(0)
	if b.fp != nil {
		core.SetFastPathZX(b.fp)
	}
	if b.Addr4.IsValid() {
		core.ClaimV4(port)
	}
	if b.Addr6.IsValid() {
		core.ClaimV6(port)
	}
	b.core = core
	b.portv.Store(uint32(port))

	fns := make([]zxconn.ReceiveFunc, core.NumShards())
	for i := range fns {
		shard := i
		fns[i] = func(packets [][]byte, sizes []int, eps []zxconn.Endpoint) (int, error) {
			d, err := core.RecvShard(shard, nil)
			if err != nil {
				return 0, err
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

// Close releases the port claims and unblocks every ReceiveFunc.
func (b *BindZX) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.core != nil {
		b.core.Close()
		b.core = nil
		b.portv.Store(0)
	}
	return nil
}

// SetMark is a no-op: there is no kernel socket.
func (b *BindZX) SetMark(mark uint32) error { return nil }

// BatchSize implements conn.Bind.
func (b *BindZX) BatchSize() int { return zxconn.IdealBatchSize }

// ParseEndpoint accepts a literal ip:port ([v6]:port) only.
func (b *BindZX) ParseEndpoint(s string) (zxconn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &Endpoint{AP: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}, nil
}

// Send hands a batch of datagrams to the dataplane. Each buffer is exactly
// one datagram: this fork reserves no headroom in front of it.
func (b *BindZX) Send(bufs [][]byte, ep zxconn.Endpoint) error {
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
	dp := core.DP()
	if dp == nil {
		b.txRefClosed.Add(slot, uint64(len(bufs)))
		return errBindClosed
	}
	// QueueUDPBatch copies what it needs before returning, so bufs (owned by
	// wireguard-go or the fast path's arena) can go straight through.
	if err := dp.QueueUDPBatch(src, netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port()), bufs); err != nil {
		b.txErrs.Add(slot, uint64(len(bufs)))
		return err
	}
	b.txPackets.Add(slot, uint64(len(bufs)))
	return nil
}

func (b *BindZX) port() uint16 { return uint16(b.portv.Load()) }

// SetFastPath installs the inline-decrypt node on the current and future
// cores. Call before traffic.
func (b *BindZX) SetFastPath(fp *FastPathZX) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.fp = fp
	if b.core != nil {
		b.core.SetFastPathZX(fp)
	}
}

// Rebind re-attaches the transport to a new dataplane after a port-restart
// commit. The device keeps running; sessions survive.
func (b *BindZX) Rebind(dp Dataplane) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.DP = dp
	if b.core != nil {
		b.core.Rebind(dp)
	}
}

// Stats reports the outer transport counters.
func (b *BindZX) Stats() (rx, rxDrops, tx, txErrs uint64) {
	b.mu.Lock()
	core := b.core
	b.mu.Unlock()
	if core != nil {
		rx, rxDrops = core.Stats()
	}
	return rx, rxDrops, b.txPackets.Load(), b.txErrs.Load()
}

// EvictCount reports datagrams evicted from a full queue to admit a handshake.
func (b *BindZX) EvictCount() uint64 {
	b.mu.Lock()
	core := b.core
	b.mu.Unlock()
	if core == nil {
		return 0
	}
	return core.EvictCount()
}

// RxShardCount reports the live receive fan-out (0 when closed).
func (b *BindZX) RxShardCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.core == nil {
		return 0
	}
	return b.core.NumShards()
}
