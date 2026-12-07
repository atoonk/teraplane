// Package wgconn is the generic WireGuard/UDP transport core over the
// Teraplane dataplane: sharded receive queues fed by dataplane UDP port
// claims, batched sends through the graph's FIB/egress path, and the inline
// transport crypto fast paths (fastpath.go, fastpath_tx.go).
//
// It is deliberately Tailscale-free. Package tsconn adapts this core to
// magicsock's nettype.PacketConn / batching.Conn contracts (Tailscale's
// transport), and the static WireGuard interface drives it through a
// wireguard-go conn.Bind. Both share the queue semantics measured and tuned
// on the 100G rigs; neither duplicates them.
package wgconn

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/percpu"
)

// Dataplane is the slice of the forwarding plane this package needs, kept as
// an interface so the dataplane does not depend on the tunnel packages (and so
// alternative planes -- internal/xdpudp -- can serve the same transports).
type Dataplane interface {
	// ClaimUDPPort routes IPv4 datagrams for port to deliver (nil releases). The
	// worker arg is the dataplane worker that received the datagram, so the
	// inline-decrypt fastpath can forward on the same core it decrypted on.
	ClaimUDPPort(port uint16, deliver func(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int))
	// ClaimUDPPort6 routes IPv6 datagrams for port to deliver (nil releases).
	ClaimUDPPort6(port uint16, deliver func(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int))
	// QueueUDP transmits one datagram from the router, through the normal FIB,
	// neighbour resolution and egress path. IPv4 or IPv6 (src/dst one family).
	QueueUDP(src netip.AddrPort, dst netip.AddrPort, payload []byte) error
	// QueueUDPBatch transmits a burst under one queue lock and one wakeup.
	QueueUDPBatch(src netip.AddrPort, dst netip.AddrPort, payloads [][]byte) error
}

// MaxDatagram is the largest outer datagram the transport carries.
const MaxDatagram = 2048

// maxScratchWorkers bounds the per-worker decrypt scratch array (128KB per
// Core at 64 x 2KB). Must be >= the dataplane worker count, which clampShards
// caps at 64 everywhere; the fast path falls to the slow path for any worker
// id at or above the cap, never an OOB.
const maxScratchWorkers = 64

// Dgram is one queued inbound datagram. Fields are exported because the
// consuming adapter copies out of Buf[:N] and then hands the Dgram back via
// Recycle.
type Dgram struct {
	Buf  [MaxDatagram]byte
	N    int
	From netip.AddrPort
}

// shard is one independently drainable receive queue.
//
// Sharding exists because wireguard-go runs exactly ONE goroutine per
// conn.ReceiveFunc. A single queue therefore caps the whole tunnel at what one
// goroutine can pull and hand to the decrypt workers, no matter how many peers
// or cores there are. The per-hop ledger on the 100G rig measured that wall:
// with 100 peers the dataplane delivered 30.4M packets to the tunnel,
// wireguard accepted 8.8M, and 21.6M (58.8% of everything) were dropped right
// here on a full queue.
//
// A datagram's shard is chosen from its SOURCE address and port, so every
// packet of a given peer always lands in the same shard and is drained by the
// same goroutine. Per-peer ordering is exactly what it was with one queue,
// which matters: reordering inside a peer's flow burns WireGuard's replay
// window instead of buying throughput.
type shard struct {
	q    chan *Dgram
	free chan *Dgram

	// worker identifies this shard for the inline-decrypt fast path: a
	// keypair is claimed by one shard so its replay window stays
	// single-writer (fastpath.go). Shards partition by source addr:port and a
	// peer's ciphertext hashes to one shard, so the claim is stable.
	worker int32
}

// MaxRxShards caps the fan-out. Past a handful of shards the receive
// goroutines stop being the constraint (decrypt workers and the peers' own
// sequential receivers take over), and every shard costs a queue's worth of
// buffers.
const MaxRxShards = 16

// NormalizeRxShards rounds a requested shard count down to a power of two in
// [1, MaxRxShards]. Power of two so the hash can mask instead of divide.
func NormalizeRxShards(n int) int {
	if n <= 1 {
		return 1
	}
	if n > MaxRxShards {
		n = MaxRxShards
	}
	p := 1
	for p*2 <= n {
		p *= 2
	}
	return p
}

// ErrBadShard is returned by the per-shard receives for an out-of-range index.
var ErrBadShard = errors.New("wgconn: receive shard out of range")

// CoreConfig configures a Core.
type CoreConfig struct {
	// DP is the dataplane the core claims ports on and sends through. May be
	// nil for a core that is only enqueued into directly (tests); Claim and
	// send paths require it.
	DP Dataplane
	// Shards is the receive queue fan-out; rounded by NormalizeRxShards.
	Shards int
	// QueueLen is the total queue depth SPLIT across shards (a shard is
	// another reader, not more memory). 0 means the production default.
	QueueLen int
	// Admit reports whether a payload is precious enough to evict one queued
	// datagram when its shard queue is full (control traffic that must
	// survive congestion: disco for Tailscale, handshakes for WireGuard).
	// Nil means plain drop-newest.
	Admit func(payload []byte) bool
	// Note observes every enqueued payload at the earliest touchpoint
	// (debug freshness probes). Nil disables it.
	Note func(payload []byte)
}

// Core is the sharded inbound queue set plus the dataplane claim/send seam a
// transport adapter builds on.
type Core struct {
	// dp is the dataplane the core sends through and is claimed on. Atomic
	// because a port-restart commit swaps it (Rebind) while the consumer's
	// goroutines are mid-write; it always holds the same concrete type
	// (*runner.Runner in production, a test fake in tests).
	dp atomic.Value

	// shards are the receive queues, one per reader goroutine. Always at
	// least one; len is a power of two so shardIndexFor can mask.
	shards    []*shard
	shardMask uint32

	// wScratch is the inline-decrypt destination, one buffer per CALLING
	// dataplane worker. It must be keyed by the worker executing tryDecrypt,
	// NOT by the rx shard: the shard is picked by hashing the OUTER source, so
	// two peers arriving on different NIC queues can hash to one shard and
	// decrypt concurrently -- with a per-shard scratch they interleave writes
	// into the same buffer and forward corrupted plaintext (surfaced as a
	// steady `fastpath failed` trickle on the 32-queue SAO rig).
	wScratch *[maxScratchWorkers][MaxDatagram]byte

	closed chan struct{}
	once   sync.Once

	admit func([]byte) bool
	note  func([]byte)

	// mu guards the claim bookkeeping (control-plane rate: setup and rebind).
	mu    sync.Mutex
	port4 uint16 // claimed IPv4 port; 0 = none
	port6 uint16 // claimed IPv6 port; 0 = none

	// rxPackets/rxDrops are percpu: every forwarding worker increments them
	// per packet, and a shared atomic serialized the fleet (internal/percpu).
	rxPackets, rxDrops percpu.Counter
	// rxEvict counts dgrams evicted from a full shard queue to admit a
	// payload the Admit hook vouched for (see the queue-full branch in
	// Enqueue). The FIFO head is popped blind; in production admitted control
	// traffic is ~tens/s against thousands/s of bulk, so the victim is bulk
	// with overwhelming probability.
	rxEvict percpu.Counter

	// fp is the inline-decrypt fast path (fastpath.go); nil when disabled.
	// Read on the hot path, set once before the core is used.
	fp atomic.Pointer[FastPath]
	// fpz is the same node for the static WireGuard driver, built on the
	// zx2c4 wireguard-go fork (fastpath_zx.go). A core carries at most one of
	// the two: the Tailscale transport installs fp, the static driver fpz. It
	// is a second slot rather than an interface over both so the Tailscale
	// hot path below stays exactly what it was.
	fpz atomic.Pointer[FastPathZX]
}

// defaultQueueLen absorbs ciphertext bursts at multi-Gbit/s (see the tundev
// inbound queue for the measured rationale).
const defaultQueueLen = 16384

// NewCore builds the shard set. Ports are claimed separately (ClaimV4/ClaimV6)
// so one core can serve both address families.
func NewCore(cfg CoreConfig) *Core {
	queueLen := cfg.QueueLen
	if queueLen == 0 {
		queueLen = defaultQueueLen
	}
	shards := NormalizeRxShards(cfg.Shards)
	c := &Core{
		closed:    make(chan struct{}),
		shardMask: uint32(shards - 1),
		shards:    make([]*shard, shards),
		wScratch:  new([maxScratchWorkers][MaxDatagram]byte),
		admit:     cfg.Admit,
		note:      cfg.Note,
	}
	// The free list matches the queue depth rather than being a fraction of it.
	// A shard that can hold N datagrams needs to be able to recycle N: with a
	// shorter free list the steady state cannot return buffers fast enough and
	// allocates a fresh 2KB dgram per packet instead. That was invisible while
	// one reader capped the tunnel at ~400 kpps, and became a 25x jump in
	// resident memory (417MB -> 10.3GB) the moment sharding let the queues run
	// deep at ~1.2M pps.
	per := queueLen / shards
	if per < 1 {
		per = 1
	}
	for i := range c.shards {
		c.shards[i] = &shard{
			q:      make(chan *Dgram, per),
			free:   make(chan *Dgram, per),
			worker: int32(i),
		}
	}
	if cfg.DP != nil {
		c.dp.Store(cfg.DP)
	}
	return c
}

// NumShards reports how many independently drainable receive queues this core
// has, which is how many reader goroutines its consumer should run.
func (c *Core) NumShards() int { return len(c.shards) }

// ShardIndexFor picks a datagram's queue from its sender, so a peer's packets
// always take the same one.
func (c *Core) ShardIndexFor(from netip.AddrPort) int {
	if c.shardMask == 0 {
		return 0
	}
	a := from.Addr().As16()
	h := binary.BigEndian.Uint32(a[12:16]) // the v4 address, or the v6 low word
	// The port has to carry real weight: a whole client fleet behind one NAT
	// (or generated from one load box, which is how this gets tested) shares a
	// source ADDRESS and differs only by port. Hashing the address alone puts
	// all hundred peers in one shard and changes nothing.
	h = (h ^ uint32(from.Port())*2654435761) * 2654435761
	return int((h >> 16) & c.shardMask)
}

// SetFastPath installs (or clears, with nil) the inline-decrypt fast path.
func (c *Core) SetFastPath(fp *FastPath) { c.fp.Store(fp) }

// FastPath returns the installed inline-decrypt fast path, or nil.
func (c *Core) FastPath() *FastPath { return c.fp.Load() }

// SetFastPathZX installs (or clears, with nil) the static driver's
// inline-decrypt fast path. See the fpz field.
func (c *Core) SetFastPathZX(fp *FastPathZX) { c.fpz.Store(fp) }

// DP returns the current dataplane (nil when the core was built without one).
func (c *Core) DP() Dataplane {
	if v := c.dp.Load(); v != nil {
		return v.(Dataplane)
	}
	return nil
}

// ClaimV4 registers the core's IPv4 delivery callback for port on the
// dataplane, and remembers the claim so Rebind can repeat it.
func (c *Core) ClaimV4(port uint16) {
	c.mu.Lock()
	c.port4 = port
	c.mu.Unlock()
	c.DP().ClaimUDPPort(port, c.deliver4)
}

// ClaimV6 is the IPv6 twin of ClaimV4.
func (c *Core) ClaimV6(port uint16) {
	c.mu.Lock()
	c.port6 = port
	c.mu.Unlock()
	c.DP().ClaimUDPPort6(port, c.deliver6)
}

// Rebind moves the core to a fresh dataplane: sends go through it, and its
// workers deliver the claimed ports' ciphertext here. The old dataplane is
// assumed dead (a port-restart commit replaced it), so nothing is released
// there.
func (c *Core) Rebind(dp Dataplane) {
	c.dp.Store(dp)
	c.mu.Lock()
	p4, p6 := c.port4, c.port6
	c.mu.Unlock()
	if p4 != 0 {
		dp.ClaimUDPPort(p4, c.deliver4)
	}
	if p6 != 0 {
		dp.ClaimUDPPort6(p6, c.deliver6)
	}
}

// Close releases the dataplane port claims and unblocks any reader with
// net.ErrClosed. Idempotent.
func (c *Core) Close() {
	c.once.Do(func() {
		c.mu.Lock()
		p4, p6 := c.port4, c.port6
		c.mu.Unlock()
		if dp := c.DP(); dp != nil {
			if p4 != 0 {
				dp.ClaimUDPPort(p4, nil)
			}
			if p6 != 0 {
				dp.ClaimUDPPort6(p6, nil)
			}
		}
		close(c.closed)
	})
}

// Closed reports the close signal channel (for adapters' own select loops).
func (c *Core) Closed() <-chan struct{} { return c.closed }

// deliver4 is called on a forwarding worker: copy and queue, never block.
// worker is the dataplane worker that received the datagram (see the fastpath
// on-core path in Enqueue).
func (c *Core) deliver4(payload []byte, srcIP uint32, srcPort uint16, dstIP uint32, worker int) {
	var a [4]byte
	binary.BigEndian.PutUint32(a[:], srcIP)
	c.Enqueue(payload, netip.AddrPortFrom(netip.AddrFrom4(a), srcPort), worker)
}

// deliver6 is the IPv6 twin of deliver4.
func (c *Core) deliver6(payload []byte, src [16]byte, srcPort uint16, dst [16]byte, worker int) {
	c.Enqueue(payload, netip.AddrPortFrom(netip.AddrFrom16(src), srcPort), worker)
}

// Enqueue accepts one inbound datagram on a forwarding worker: try the inline
// decrypt, else copy into the sender's shard queue. Never blocks.
func (c *Core) Enqueue(payload []byte, from netip.AddrPort, worker int) {
	select {
	case <-c.closed:
		// A closed core can still be claimed for a moment (Close racing a
		// Rebind): drop instead of filling a queue nobody will ever read.
		c.rxDrops.Inc(worker)
		return
	default:
	}
	if len(payload) > MaxDatagram {
		c.rxDrops.Inc(worker)
		return
	}
	if c.note != nil {
		c.note(payload)
	}
	// Fast path (fastpath.go): decrypt inline on this forwarding worker and
	// hand the plaintext straight to the dataplane, so the packet never makes
	// the goroutine round trip through wireguard-go. Falls through to the
	// unchanged slow path below on any doubt.
	// uint(worker) < maxScratchWorkers fails SAFE: the scratch is per calling
	// worker, and a worker id at or above the cap (or negative) must fall to the
	// slow path rather than index the buffer. Masking it instead would alias
	// another worker's scratch, and two peers decrypting into one buffer forward
	// each other's plaintext -- the exact cross-peer corruption the per-worker
	// scratch exists to prevent. Config caps queues below the cap today, but
	// that invariant lives in another package; this keeps the safety local.
	if fp := c.fp.Load(); fp != nil && uint(worker) < maxScratchWorkers {
		sh := c.shards[c.ShardIndexFor(from)]
		scr := c.wScratch[worker][:]
		if fp.tryDecrypt(payload, from, sh.worker, int32(worker), scr) {
			c.rxPackets.Inc(worker)
			return
		}
		fp.Punted.Inc(worker)
	} else if fz := c.fpz.Load(); fz != nil && uint(worker) < maxScratchWorkers {
		// The static driver's twin of the block above, with the same per-worker
		// scratch rule. Reached only when no Tailscale fast path is installed.
		sh := c.shards[c.ShardIndexFor(from)]
		scr := c.wScratch[worker][:]
		if fz.tryDecrypt(payload, from, sh.worker, int32(worker), scr) {
			c.rxPackets.Inc(worker)
			return
		}
		fz.Punted.Inc(worker)
	}
	sh := c.shards[c.ShardIndexFor(from)]
	var d *Dgram
	select {
	case d = <-sh.free:
	default:
		d = new(Dgram)
	}
	d.N = copy(d.Buf[:], payload)
	d.From = from
	select {
	case sh.q <- d:
		c.rxPackets.Inc(worker)
	default:
		// Queue full. Bulk keeps the original behavior: drop the NEWCOMER (a
		// congested tunnel must never block the forwarding worker). Payloads
		// the Admit hook vouches for are admitted by EVICTING one queued dgram
		// instead: round 109 measured Tailscale's trust lapses to be exactly
		// these packets -- ~20/s of disco pings that trust depends on, dying
		// at ~50% behind bulk the receiver could not decrypt in time anyway,
		// which put peers on DERP 20.6% of peer-time while the direct path was
		// provably healthy. Shedding one extra bulk packet from a queue that
		// is already shedding thousands per second costs nothing; losing the
		// control packet costs the tunnel its liveness. The WireGuard bind
		// admits handshake messages for the same reason: a rekey that cannot
		// get through a saturated queue kills the session bulk is saturating.
		if c.admit != nil && c.admit(payload) {
			// Evict one queued dgram to make room, then retry the send once.
			// If a concurrent producer refills the freed slot first (a rare
			// race between the two selects), the admitted packet falls through
			// to the normal drop below, same as any other lost packet -- no
			// retry loop is warranted for a ~tens/s control packet.
			select {
			case old := <-sh.q:
				c.rxDrops.Inc(worker) // the evicted dgram is a dropped packet
				c.rxEvict.Inc(worker)
				select {
				case sh.free <- old:
				default:
				}
			default:
			}
			select {
			case sh.q <- d:
				c.rxPackets.Inc(worker)
				return
			default:
			}
		}
		c.rxDrops.Inc(worker)
		select {
		case sh.free <- d:
		default:
		}
	}
}

// RecvAny blocks for one datagram from ANY shard, and reports which shard it
// came from so the buffer goes back to the right free list (Recycle). Used by
// whole-transport reads; a consumer that runs one goroutine per shard uses
// RecvShard and never comes through here.
func (c *Core) RecvAny(timer <-chan time.Time) (int, *Dgram, error) {
	if len(c.shards) == 1 {
		sh := c.shards[0]
		select {
		case d := <-sh.q:
			return 0, d, nil
		case <-c.closed:
			return 0, nil, net.ErrClosed
		case <-timer:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
	cases := make([]reflect.SelectCase, 0, len(c.shards)+2)
	for _, sh := range c.shards {
		cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(sh.q)})
	}
	closedCase := len(cases)
	cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(c.closed)})
	if timer != nil {
		cases = append(cases, reflect.SelectCase{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(timer)})
	}
	i, v, _ := reflect.Select(cases)
	switch {
	case i < closedCase:
		return i, v.Interface().(*Dgram), nil
	case i == closedCase:
		return 0, nil, net.ErrClosed
	default:
		return 0, nil, os.ErrDeadlineExceeded
	}
}

// RecvShard blocks for one datagram from a single shard. Exactly one goroutine
// may be in RecvShard for a given shard at a time, which is what a consumer
// running one goroutine per shard guarantees.
func (c *Core) RecvShard(shard int, timer <-chan time.Time) (*Dgram, error) {
	if shard < 0 || shard >= len(c.shards) {
		return nil, ErrBadShard
	}
	sh := c.shards[shard]
	select {
	case d := <-sh.q:
		return d, nil
	case <-c.closed:
		return nil, net.ErrClosed
	case <-timer:
		return nil, os.ErrDeadlineExceeded
	}
}

// TryRecvShard takes one already-queued datagram from a shard without
// blocking, or returns nil. Same single-reader-per-shard contract as
// RecvShard. An out-of-range shard returns nil.
func (c *Core) TryRecvShard(shard int) *Dgram {
	if shard < 0 || shard >= len(c.shards) {
		return nil
	}
	select {
	case d := <-c.shards[shard].q:
		return d
	default:
		return nil
	}
}

// Recycle hands a received Dgram back to its shard's free list once the
// consumer has copied what it needs.
func (c *Core) Recycle(shard int, d *Dgram) {
	if shard < 0 || shard >= len(c.shards) {
		return
	}
	d.N = 0
	select {
	case c.shards[shard].free <- d:
	default:
	}
}

// Stats reports the receive counters.
func (c *Core) Stats() (rx, rxDrops uint64) {
	return c.rxPackets.Load(), c.rxDrops.Load()
}

// EvictCount reports dgrams evicted from full queues to admit control traffic.
func (c *Core) EvictCount() uint64 { return c.rxEvict.Load() }

// ShardDepth reports one shard queue's current depth and capacity (debug).
func (c *Core) ShardDepth(i int) (depth, capacity int) {
	if i < 0 || i >= len(c.shards) {
		return 0, 0
	}
	return len(c.shards[i].q), cap(c.shards[i].q)
}
