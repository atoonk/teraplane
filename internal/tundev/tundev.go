//go:build linux

// Package tundev is the no-TUN seam: it implements wireguard-go's tun.Device
// backed by the Teraplane forwarding graph instead of a kernel TUN, so a
// tunnel node's (today: Tailscale's) decrypted traffic is forwarded by our
// dataplane (with its FIB, ACLs, NAT and load balancing) and never touches the
// kernel network stack.
//
// Tailscale hands us the only packet-plane seam it exposes. We give the device
// to tsnet.Server.Tun (or wgengine.Config.Tun); Tailscale keeps the whole
// control plane (registration, netmap, route approval, DERP, key rotation) and
// terminates WireGuard/DERP/disco itself, then exchanges PLAINTEXT inner IP
// packets with us across this interface:
//
//	Device.Write  wireguard -> us:  decrypted inner packets, injected into the
//	                                graph at ip4-input with InputIf = our ifID
//	                                (see dataplane.TunnelRxBatch)
//	Device.Read   us -> wireguard:  packets the graph routed out the tailscale
//	                                interface; wireguard encrypts them to the
//	                                right peer
//
// The dataplane side of Read is the Sink (Write(dp, f) below): the graph's tx
// node hands us a frame of outbound packets, we copy them into a bounded queue
// and free the dataplane buffers immediately. Copying (rather than blocking the
// worker until wireguard drains) is deliberate: a stalled tunnel must never
// stall the forwarding worker. Same decoupling as the host stack's egress pump.
package tundev

import (
	"net"
	"os"
	"sync"
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/eventfd"
	"github.com/atoonk/teraplane/internal/percpu"
	"github.com/tailscale/wireguard-go/tun"
)

// DefaultMTU is the inner MTU we advertise. Tailscale's own default TUN MTU;
// leaves room for the WireGuard + UDP + IP outer headers inside a 1500 path.
const DefaultMTU = 1280

// WireguardDefaultMTU is the default inner MTU for a static wireguard
// interface: 1420 = 1500 − 80, the kernel/wg-quick convention (large enough
// overhead margin for an IPv6 underlay; IPv4 needs only 60). Matching the
// convention matters for interop: a kernel peer at defaults and this router
// then agree, so neither side needs PMTUD to converse at full size.
const WireguardDefaultMTU = 1420

// maxFrame bounds one queued outbound packet (MTU plus slack for options).
const maxFrame = 2048

// freeListCap bounds how many recycled OUTBOUND packet buffers are RETAINED.
// The queue may be deeper (bursts allocate), but when load drops, anything
// beyond this is released to the garbage collector instead of pinning
// queue-depth x 2KB of idle memory per device.
//
// The INBOUND free lists are sized to their shard's queue depth instead
// (rxPerShard). A free list shorter than the queue it serves cannot return
// buffers fast enough in the steady state, so the producer falls back to
// new(pkt) for every packet past the list: a 2KB per-packet allocation at line
// rate. Recycling happens only at the stash swap, which makes the gap worse the
// deeper the queue is.
const freeListCap = 4096

// rxQueueBudget caps the inbound (wireguard -> dataplane) queue for the WHOLE
// device, and is divided across the shards (see rxPerShard). Deep enough to
// absorb a full TCP burst window of decrypted packets: at 4-5 Gbit/s a few
// hundred arrive inside one worker scheduling gap, and an overflow here becomes
// ~0.5% loss that caps TCP well below the path's capacity (measured on the
// hardware pair). A CAP, not a reservation: pkt buffers are allocated on demand.
//
// It is a DEVICE budget rather than a per-shard constant because each shard
// carries roughly 1/N of the traffic, so per-shard depth should shrink as
// shards are added. Applied per shard it was a hidden multiplier: 48 shards x
// (16384 pending + 16384 stash + 4096 free) x ~2KB is 3.85 GB of live packet
// buffers that the backing arrays never release. internal/tsconn learned the
// same lesson the expensive way (see the note on its own budget split).
const rxQueueBudget = 16384

// rxShardFloor is the smallest per-shard queue depth. Sharding must not make an
// individual shard too shallow to absorb one scheduling gap's burst, so the
// budget divides only until this floor and then stops shrinking.
const rxShardFloor = 1024

// rxPerShard is the inbound queue depth for one shard of an n-shard device.
// n == 1 yields exactly the old whole-device depth, so an unsharded device
// behaves as it always did.
func rxPerShard(n int) int {
	if n <= 1 {
		return rxQueueBudget
	}
	return max(rxQueueBudget/n, rxShardFloor)
}

// batchSize is how many packets wireguard-go may hand us (or take from us) per
// Read/Write call. Matches wireguard-go's conn.IdealBatchSize.
const batchSize = 128

// Config describes one tailscale device.
type Config struct {
	// Name is the interface name reported to wireguard/Tailscale (e.g. "ts0").
	Name string
	// MTU is the inner MTU; 0 = DefaultMTU.
	MTU int
	// QueueLen bounds the outbound (dataplane -> wireguard) queue in packets;
	// 0 = a sensible default. When it is full the newest packet is dropped,
	// which is correct for a congested tunnel: never block the worker.
	// Test seam: production always passes 0 (tests shrink it to force the
	// queue-full path).
	QueueLen int
	// Inject, when set, delivers decrypted inner packets immediately instead of
	// queueing them for DrainInbound. Test seam only: the production path
	// queues, so wireguard's goroutine never blocks on the forwarding worker.
	Inject func(pkts [][]byte)
	// InboundShards is how many parallel inbound queues (and therefore how many
	// forwarding workers) the tunnel ingress fans out across. 0 or 1 keeps the
	// single-drainer behaviour. Rounded down to a power of two.
	InboundShards int
}

// Device implements tun.Device (toward wireguard-go) and dataplane.Sink
// (toward the forwarding graph).
type Device struct {
	name   string
	mtu    int
	inject func(pkts [][]byte)

	events chan tun.Event

	outQ chan *pkt // dataplane -> wireguard
	free chan *pkt // recycled buffers, so steady state does not allocate

	// The inbound (wireguard -> dataplane) queue is a mutex double-buffer, not
	// a channel (see inShard). It is SHARDED: with >1 shard, an inner packet is
	// routed to a shard by its (src,dst) IP pair, and a different forwarding
	// worker drains each shard. That parallelizes the tunnel-ingress FORWARDING,
	// which was pinned to one worker (worker 0) and capped the tunnel at what one
	// core can forward (~4M pps, round 58). Sharding by IP pair keeps every flow
	// (and its fragments) on one shard, so per-flow order is preserved exactly as
	// the single-drainer did. With one shard the behaviour is byte-identical to
	// the pre-sharding code.
	inShards []*inShard
	// nShards is len(inShards). NOT constrained to a power of two: it must be
	// able to equal the WORKER count, because worker i drains shard i. Rounding
	// down to a pow2 (the old shardMask) left workers with no shard at all --
	// at 24 workers it gave 16 shards, so 8 cores idled while the other 16
	// overflowed: 3.75M pps dropped at the NIC and 5.3M inside, with the box
	// 70% idle (SAO ledger, 2026-07-31). A mask is one cycle cheaper than the
	// reduction below; a third of the machine is not worth one cycle.
	nShards uint32

	// direct holds each shard's optional direct-drain hook (SetDirectDrain):
	// the on-core fastpath's bypass of the inbound queue. Atomic because the
	// runner registers hooks from worker goroutines while traffic flows.
	direct []atomic.Pointer[func(pt []byte) bool]

	closed chan struct{}
	once   sync.Once

	// Counters. Atomic because the two sides run on different goroutines: the
	// dataplane worker fills the queue (enqueue) while wireguard's own
	// goroutines drain it (Read) and hand us inner packets (Write); drops are
	// recorded from both.
	// The rx-side four are percpu: they are incremented once per packet by
	// EVERY forwarding worker (InjectDirect and friends), and as shared atomics
	// their cache lines serialized the whole fleet (see internal/percpu).
	rxPackets, rxBytes percpu.Counter // wireguard -> dataplane
	rxDrops            percpu.Counter // inbound queue full (worker not keeping up)
	fastPathRx         percpu.Counter // packets injected by the inline-decrypt fast path
	txPackets, txBytes atomic.Uint64  // dataplane -> wireguard
	txDrops            atomic.Uint64  // outbound queue full
	// txFast is the optional inline-encrypt hook (SetOutboundFastPath).
	txFast atomic.Pointer[func(pkts [][]byte, leftover [][]byte, worker int) [][]byte]
	// scratch holds Sink.Write's reusable slices, ONE ENTRY PER WORKER.
	//
	// It must not be a single pair of slices on the Device. runner.wrapSink
	// builds one tunnelSplitSink per worker, but SetTunnelSink installs the SAME
	// *Sink (this one *Device) into every one of them, so with multi-queue
	// AF_XDP all N workers run Sink.Write concurrently. A shared batch slice is
	// then a data race whose failure mode is not a torn word but a CLOBBERED
	// PACKET LIST: two workers append into one backing array, and the fast path
	// reads that list to decide which peer each packet is encrypted for.
	scratch         []sinkScratch
	txUndeliverable atomic.Uint64 // wireguard's buffer too small for the packet
}

// ovfl indexes the percpu overflow slot for paths with no cheap worker id
// (wireguard's own goroutines): correctness is unaffected, only locality.
const ovfl = 63

// Stats is a snapshot of one device's counters. TxDrops and TxUndeliverable
// are reported separately because they imply different fixes: TxDrops means
// the outbound queue overflowed (the tunnel is congested), TxUndeliverable
// means wireguard's read buffer was too small for a packet (an MTU mismatch).
type Stats struct {
	RxPackets, RxBytes uint64 // from the tailnet, injected into the graph
	TxPackets, TxBytes uint64 // from the graph, handed to wireguard
	TxDrops            uint64 // outbound queue full
	TxUndeliverable    uint64 // wireguard's buffer too small for the packet
	RxDrops            uint64 // inbound queue full (worker not keeping up)
	TxQueued           int
	RxQueued           int
}

// Stats snapshots the counters (safe from any goroutine).
func (d *Device) Stats() Stats {
	return Stats{
		RxPackets: d.rxPackets.Load(), RxBytes: d.rxBytes.Load(),
		TxPackets: d.txPackets.Load(), TxBytes: d.txBytes.Load(),
		TxDrops:         d.txDrops.Load(),
		TxUndeliverable: d.txUndeliverable.Load(),
		RxDrops:         d.rxDrops.Load(),
		TxQueued:        len(d.outQ), RxQueued: d.inboundQueued(),
	}
}

type pkt struct {
	buf [maxFrame]byte
	n   int
}

// inShard is one independently drainable inbound queue. The mutex double-buffer
// is exactly the pre-sharding single queue; sharding is N of these, each with
// its own wake eventfd and its own draining worker. Rationale for the
// double-buffer (not a channel): the producer takes the lock once per wireguard
// WRITE BATCH and the consumer once per drain, so per-packet cost is a slice
// append, not two lock pairs + an eventfd signal per packet (round 29 profile:
// the channel machinery was ~16% of the saturated worker).
type inShard struct {
	// idx is this shard's own index, used as the percpu counter slot so the
	// queue-overflow counters spread across cache lines instead of all workers
	// contending on one. That contention matters most exactly when the router
	// is overloaded, which is when these counters are being incremented.
	idx int
	// qLen is this shard's slice of the device queue budget (rxPerShard), and
	// doubles as the free-list cap so recycling can keep up with the queue.
	qLen    int
	mu      sync.Mutex
	pending []*pkt       // producer appends; capacity-bounded by qLen
	freeL   []*pkt       // recycled buffers, bounded by qLen
	count   atomic.Int32 // len(pending) mirror for the lock-free HasInbound
	// Consumer-side stash: the swapped-out batch being delivered. Touched only
	// on this shard's drain goroutine, so unlocked.
	stash  []*pkt
	stashI int
	wake   *eventfd.Wakeup // wakes the worker draining this shard
}

var (
	_ tun.Device     = (*Device)(nil)
	_ dataplane.Sink = (*Sink)(nil)
)

// New builds a device. It is up (Events immediately yields EventUp) so
// wireguard/Tailscale can bring the node online right away.
func New(cfg Config) (*Device, error) {
	if cfg.MTU <= 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.QueueLen <= 0 {
		cfg.QueueLen = 4096
	}
	if cfg.Name == "" {
		cfg.Name = "ts0"
	}
	nShards := clampShards(cfg.InboundShards)
	d := &Device{
		scratch: make([]sinkScratch, maxSinkWorkers),
		name:    cfg.Name,
		mtu:     cfg.MTU,
		inject:  cfg.Inject,
		events:  make(chan tun.Event, 2),
		outQ:    make(chan *pkt, cfg.QueueLen),
		free:    make(chan *pkt, min(cfg.QueueLen, freeListCap)),
		closed:  make(chan struct{}),
		nShards: uint32(nShards),
	}
	d.direct = make([]atomic.Pointer[func(pt []byte) bool], nShards)
	perShard := rxPerShard(nShards)
	for i := 0; i < nShards; i++ {
		s := &inShard{idx: i, qLen: perShard}
		if w, err := eventfd.New(); err == nil {
			s.wake = w // best effort: without it the worker just polls as before
		}
		d.inShards = append(d.inShards, s)
	}
	d.events <- tun.EventUp
	return d, nil
}

// InboundShards reports how many inbound forwarding shards this device runs.
// Feeds the startup datapath-switches log, so a shard count that silently
// failed to take effect is visible.
func (d *Device) InboundShards() int { return int(d.nShards) }

// clampShards bounds the shard count to [1, 64]. NO power-of-two rounding: the
// count must be able to equal the worker count (see Device.nShards).
func clampShards(n int) int {
	if n <= 1 {
		return 1
	}
	if n > 64 {
		return 64
	}
	return n
}

// reduce maps a hash into [0, nShards) without a division.
func (d *Device) reduce(h uint32) uint32 {
	return uint32((uint64(h) * uint64(d.nShards)) >> 32)
}

// NumShards is how many inbound shards (forwarding workers) this device fans out
// across.
func (d *Device) NumShards() int { return len(d.inShards) }

// shardOf routes an inner packet to a shard by its (src,dst) IPv4 pair, so a
// flow AND its fragments always land in the same shard (per-flow order kept).
// Malformed/too-short packets go to shard 0.
func (d *Device) shardOf(p []byte) uint32 {
	if d.nShards <= 1 || len(p) < 20 || p[0]>>4 != 4 {
		return 0
	}
	// src (12:16) and dst (16:20); a cheap multiplicative hash of the 8 bytes.
	h := uint32(p[12])<<24 | uint32(p[13])<<16 | uint32(p[14])<<8 | uint32(p[15])
	h ^= uint32(p[16])<<24 | uint32(p[17])<<16 | uint32(p[18])<<8 | uint32(p[19])
	h *= 2654435761
	h ^= h >> 15
	// Multiply-shift reduction into [0, nShards): one multiply, no division,
	// and unlike a mask it does not require a power of two.
	return uint32((uint64(h) * uint64(d.nShards)) >> 32)
}

// WakeFD is the descriptor a forwarding worker should include in its idle wait
// so inbound tunnel packets for the given shard wake it immediately. -1 when
// unavailable or the shard index is out of range.
func (d *Device) WakeFD(shard int) int {
	if shard < 0 || shard >= len(d.inShards) || d.inShards[shard].wake == nil {
		return -1
	}
	return d.inShards[shard].wake.FD()
}

// ClearWake consumes any pending wake signal for a shard. A worker woken but
// finding its shard empty calls this to disarm a STALE signal (a packet that
// arrived mid-drain and was consumed by that same drain leaves the descriptor
// readable with nothing queued; a level-triggered poll would then spin).
func (d *Device) ClearWake(shard int) {
	if shard >= 0 && shard < len(d.inShards) && d.inShards[shard].wake != nil {
		d.inShards[shard].wake.Clear()
	}
}

// --- tun.Device (toward wireguard-go) ---------------------------------------

// File has no meaning here: there is no kernel device. wireguard-go only uses
// it for platform-specific paths we never take.
func (d *Device) File() *os.File { return nil }

// MTU implements tun.Device.
func (d *Device) MTU() (int, error) { return d.mtu, nil }

// Name implements tun.Device.
func (d *Device) Name() (string, error) { return d.name, nil }

// Events implements tun.Device.
func (d *Device) Events() <-chan tun.Event { return d.events }

// BatchSize implements tun.Device.
func (d *Device) BatchSize() int { return batchSize }

// Write takes decrypted inner packets from wireguard and injects them into the
// forwarding graph. wireguard reuses bufs after this returns, so Inject must
// copy (the dataplane batch injector does).
func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-d.closed:
		return 0, net.ErrClosed
	default:
	}
	var direct [][]byte
	if d.inject != nil {
		direct = make([][]byte, 0, len(bufs))
	}
	// First pass, no lock: filter to routable payloads. The views into bufs
	// stay valid for the whole call, which is all the batch enqueue needs.
	var valid [][]byte
	for _, b := range bufs {
		if offset >= len(b) {
			continue
		}
		p := b[offset:]
		if len(p) < 20 { // shorter than an IPv4 header: not a packet we can route
			continue
		}
		d.rxPackets.Inc(ovfl)
		d.rxBytes.Add(ovfl, uint64(len(p)))
		if direct != nil {
			direct = append(direct, p)
			continue
		}
		if len(p) > maxFrame {
			d.rxDrops.Inc(ovfl)
			continue
		}
		valid = append(valid, p)
	}
	if len(valid) > 0 {
		// Queue copies and return: wireguard's goroutine must NEVER block on
		// the forwarding worker. (Handing packets over synchronously costs a
		// mailbox round-trip gated on the worker's RX poll cycle, which caps
		// throughput at roughly one packet per poll timeout.) The worker drains
		// the queue itself via DrainInbound.
		d.enqueueInBatch(valid)
	}
	if len(direct) > 0 {
		d.inject(direct)
	}
	return len(bufs), nil
}

// enqueueInBatch copies decrypted inner packets into the inbound queue: one
// lock to take buffers, copies outside it (so concurrent wireguard writers
// overlap their memcpy), one lock to publish, ONE wake signal for the batch.
func (d *Device) enqueueInBatch(pkts [][]byte) {
	if d.nShards <= 1 {
		d.enqueueToShard(d.inShards[0], pkts)
		return
	}
	// Route each packet to its shard by (src,dst) IP, then enqueue per shard
	// under one lock each (preserving the one-lock-per-batch efficiency). The
	// per-shard grouping slices are worst-case len(pkts) but this only runs when
	// sharding is enabled.
	var buckets [64][][]byte // sized to clampShards's cap of 64
	for _, p := range pkts {
		s := d.shardOf(p)
		buckets[s] = append(buckets[s], p)
	}
	for i := range d.inShards {
		if len(buckets[i]) > 0 {
			d.enqueueToShard(d.inShards[i], buckets[i])
		}
	}
}

// enqueueToShard is the original single-queue enqueue, now per shard.
func (d *Device) enqueueToShard(s *inShard, pkts [][]byte) {
	s.mu.Lock()
	// The cap is SOFT: room is judged here but the append happens in the
	// second lock section, so N concurrent writers racing at the cap can
	// overshoot it by up to N-1 batches. That is a bounded few hundred KB of
	// transient queue, which is fine for a drop threshold; what is NOT fine is
	// letting the resulting negative room reach make() - at the cap under
	// concurrent load it did, and the whole daemon died on
	// "makeslice: cap out of range". Found by the 100G rig's 8-peer UDP flood;
	// the unit tests filled the cap single-threaded and raced far below it.
	room := s.qLen - len(s.pending)
	if room < 0 {
		room = 0
	}
	take := len(pkts)
	if take > room {
		take = room
	}
	got := make([]*pkt, 0, take)
	for i := 0; i < take; i++ {
		if n := len(s.freeL); n > 0 {
			got = append(got, s.freeL[n-1])
			s.freeL = s.freeL[:n-1]
		} else {
			got = append(got, new(pkt))
		}
	}
	s.mu.Unlock()

	if take < len(pkts) { // worker behind: drop the overflow (peers retransmit)
		d.rxDrops.Add(s.idx, uint64(len(pkts)-take))
	}
	if take == 0 {
		return
	}
	for i := 0; i < take; i++ {
		got[i].n = copy(got[i].buf[:], pkts[i])
	}

	s.mu.Lock()
	s.pending = append(s.pending, got...)
	s.count.Store(int32(len(s.pending)))
	s.mu.Unlock()
	if s.wake != nil {
		s.wake.Signal()
	}
}

// HasInbound reports whether DrainInbound would deliver anything for a shard,
// letting an idle worker iteration skip the drain (and its batch setup) entirely.
// The stash remainder is consumer-local state, so reading it here is only valid
// on that shard's drain goroutine, which is the only caller.
// An out-of-range shard reports empty rather than panicking: a device outlives
// a runner restart (engine replayTailscale re-registers the SAME device on the
// new runner), so a commit that RAISES the queue count hands this a shard index
// the device was never built with. WakeFD and ClearWake already return quietly
// in that case; this used to take down the forwarding worker instead.
func (d *Device) HasInbound(shard int) bool {
	if shard < 0 || shard >= len(d.inShards) {
		return false
	}
	s := d.inShards[shard]
	return s.stashI < len(s.stash) || s.count.Load() > 0
}

// DrainInbound hands up to max queued inner packets to fn, which must copy them
// (the buffers are recycled on return). Called on ONE forwarding worker
// goroutine (the runner pins tunnel ingress to worker 0), so injection needs
// no mailbox and a peer's packets stay in the order wireguard delivered them.
// Returns the count.
//
// The whole pending queue is swapped out under one lock and delivered from the
// local stash; buffers recycle at the next swap. A max-bounded call leaves the
// remainder in the stash for the next call.
// An out-of-range shard drains nothing rather than panicking (see HasInbound).
func (d *Device) DrainInbound(shard, max int, fn func(pkt []byte)) int {
	if shard < 0 || shard >= len(d.inShards) {
		return 0
	}
	s := d.inShards[shard]
	n := 0
	for n < max {
		if s.stashI >= len(s.stash) {
			// Re-arm before checking, so a packet racing the swap re-signals
			// and is picked up next iteration rather than stranded.
			if s.wake != nil {
				s.wake.Clear()
			}
			consumed := s.stash
			s.mu.Lock()
			for _, p := range consumed {
				// Bounded by this shard's queue depth, not a smaller global
				// constant: a free list shorter than the queue cannot return
				// buffers fast enough, and the producer allocates a fresh 2KB
				// pkt for every packet past the list.
				if len(s.freeL) < s.qLen {
					p.n = 0
					s.freeL = append(s.freeL, p)
				}
			}
			s.stash = s.pending
			// Reuse consumed's storage as the new pending. Its capacity still
			// aliases the recycled pkt pointers, but append overwrites a slot
			// before the slice ever exposes it, so nothing reads them stale.
			s.pending = consumed[:0]
			s.count.Store(0)
			s.mu.Unlock()
			s.stashI = 0
			if len(s.stash) == 0 {
				return n
			}
		}
		p := s.stash[s.stashI]
		s.stashI++
		fn(p.buf[:p.n])
		n++
	}
	return n
}

// Read hands wireguard the packets the graph routed out this interface. It
// blocks until at least one packet is available (wireguard calls it from a
// dedicated goroutine), then drains up to len(bufs) without waiting further.
func (d *Device) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	var first *pkt
	select {
	case first = <-d.outQ:
	case <-d.closed:
		return 0, net.ErrClosed
	}
	n := 0
	for p := first; p != nil; {
		if n >= len(bufs) || n >= len(sizes) {
			// no room left: put it back at the head of the line
			d.requeue(p)
			break
		}
		dst := bufs[n]
		if offset+p.n <= len(dst) {
			copy(dst[offset:], p.buf[:p.n])
			sizes[n] = p.n
			d.txPackets.Add(1)
			d.txBytes.Add(uint64(p.n))
			n++
		} else {
			// The caller's buffer cannot hold this packet. Counted, never
			// silent: an uncounted drop here is indistinguishable from loss
			// on the wire and sends any investigation in the wrong direction.
			d.txUndeliverable.Add(1)
		}
		d.recycle(p)

		p = nil
		if n < len(bufs) {
			select { // opportunistic drain, never block again
			case q := <-d.outQ:
				p = q
			default:
			}
		}
	}
	if n == 0 {
		// Every packet we pulled was undeliverable. Report a benign zero-read
		// rather than an error so wireguard just calls us again.
		return 0, nil
	}
	return n, nil
}

// Close stops the device. Read returns net.ErrClosed afterwards and the Events
// channel is closed, as tun.Device requires.
func (d *Device) Close() error {
	d.once.Do(func() {
		close(d.closed)
		close(d.events)
		for _, s := range d.inShards {
			if s.wake != nil {
				s.wake.Close()
			}
		}
	})
	return nil
}

// inboundQueued sums the pending inner packets across all shards (for Stats).
func (d *Device) inboundQueued() int {
	n := 0
	for _, s := range d.inShards {
		n += int(s.count.Load())
	}
	return n
}

// --- dataplane.Sink (toward the forwarding graph) ---------------------------

// Sink is the dataplane-facing half of a Device: the graph's tx node writes
// frames here and they become packets for wireguard to encrypt. It is a
// separate type only because tun.Device and dataplane.Sink both spell their
// method Write.
type Sink struct{ d *Device }

// Sink returns the dataplane.Sink to attach to the tailscale interface.
func (d *Device) Sink() *Sink { return &Sink{d: d} }

// Write implements dataplane.Sink: the graph's tx node hands us a frame of
// packets destined out the tailscale interface. We copy each into the outbound
// queue for wireguard to encrypt, and free the dataplane buffers. Real ports
// carry a full L2 frame; on this virtual interface the peer must receive bare
// IP, so we ship from L3Off.
func (s *Sink) Write(dp *dataplane.Dataplane, f *dataplane.Frame) {
	d := s.d
	// Per-worker scratch: see Device.scratch. Two workers sharing one batch
	// slice corrupts the packet list, so an out-of-range worker index takes
	// fresh slices rather than aliasing onto someone else's.
	w := dp.WorkerID()
	var sc *sinkScratch
	if uint(w) < uint(len(d.scratch)) {
		sc = &d.scratch[w]
	} else {
		sc = &sinkScratch{}
	}
	pkts := sc.wbuf[:0]
	var offeredBytes uint64
	for i := 0; i < f.N; i++ {
		id := f.Buffers[i]
		m := dp.Pool.Meta(id)
		if m.GSOType != 0 {
			// A GSO super-frame chain must never reach this sink (the graph
			// segments them for tunnel interfaces); enqueuing would truncate
			// to the head buffer. Drop whole, never as a half-packet.
			d.txDrops.Add(1)
			continue
		}
		b := dp.Pool.Bytes(id, m)
		if l3 := int(m.L3Off); l3 > 0 && l3 < len(b) {
			b = b[l3:] // strip the L2 header the rewrite added
		}
		pkts = append(pkts, b)
		offeredBytes += uint64(len(b))
	}
	sc.wbuf = pkts[:0] // keep the backing array for the next frame

	// EXPERIMENT (internal/tsconn/fastpath_tx.go): encrypt the WHOLE FRAME
	// inline, grouped by peer. Splicing here rather than in enqueue is the
	// point: the graph hands us up to 256 packets at once, and the per-packet
	// version spent 56% of the router's CPU taking the same contended locks
	// once per packet. Anything the fast path declines comes back in leftover
	// and takes the untouched slow path below.
	if fn := d.txFast.Load(); fn != nil && len(pkts) > 0 {
		sent := len(pkts)
		// Pass the REAL worker index: the hook's percpu counters select their
		// slot from it, so a hardcoded 0 put all workers on one cache line.
		leftover := (*fn)(pkts, sc.lbuf[:0], w)
		sc.lbuf = leftover[:0]
		// Count what the fast path took as transmitted HERE: txPackets is
		// otherwise incremented in Read, where wireguard-go drains the queue --
		// a point the fast path never reaches. Without this the interface
		// under-reports its own throughput by the whole fast-path share.
		if handled := sent - len(leftover); handled > 0 {
			d.txPackets.Add(uint64(handled))
			// leftover is an arbitrary subset (a mid-frame packet can punt), so
			// charging the first `handled` pkts would misattribute bytes. The
			// bytes actually handled are all offered minus those handed back.
			var declined uint64
			for _, b := range leftover {
				declined += uint64(len(b))
			}
			d.txBytes.Add(offeredBytes - declined)
		}
		for _, b := range leftover {
			d.enqueue(b)
		}
	} else {
		for _, b := range pkts {
			d.enqueue(b)
		}
	}
	dp.Pool.FreeChainN(f.Buffers[:f.N]) // chain-safe for the guarded drop above
	f.N = 0
}

// Close implements dataplane.Sink; the Device owns the lifecycle.
func (s *Sink) Close() error { return nil }

// maxSinkWorkers bounds the per-worker scratch table. Workers are one per RX
// queue and the rig runs 48; 256 costs 32KB once and removes any need to know
// the worker count when the Device is built. A worker index at or above it
// falls back to per-call slices, which is slower but never shared.
const maxSinkWorkers = 256

// sinkScratch is one worker's reusable batch slices, padded so two workers'
// scratch can never land on one cache line: these are written on every frame by
// every worker, which is exactly the sharing that made the shared version cost
// as well as race.
type sinkScratch struct {
	wbuf [][]byte
	lbuf [][]byte
	_    [128 - 48]byte // 2 slice headers = 48B; pad past a 64B line pair
}

// SetOutboundFastPath installs an inline-encrypt hook, called at the top of
// enqueue on the forwarding worker's own goroutine. Returning true means the
// hook fully handled the packet; false falls through to the queue below, which
// is the untouched slow path. nil removes the hook.
//
// This is the mirror of the receive side intercepting at the top of
// tsconn.Conn.enqueue: taking the packet here elides the copy into a pkt, the
// outQ hop, and the three goroutine handoffs through wireguard-go, which is
// where the measured cost lives (see internal/tsconn/fastpath_tx.go).
func (d *Device) SetOutboundFastPath(fn func(pkts [][]byte, leftover [][]byte, worker int) [][]byte) {
	if fn == nil {
		d.txFast.Store(nil)
		return
	}
	d.txFast.Store(&fn)
}

// enqueue copies one outbound packet into the queue (drop-newest when full).
func (d *Device) enqueue(b []byte) {
	if len(b) == 0 || len(b) > maxFrame {
		d.txDrops.Add(1)
		return
	}
	var p *pkt
	select {
	case p = <-d.free:
	default:
		p = new(pkt)
	}
	p.n = copy(p.buf[:], b)
	select {
	case d.outQ <- p:
	default:
		d.txDrops.Add(1) // tunnel congested: drop rather than stall the worker
		d.recycle(p)
	}
}

func (d *Device) recycle(p *pkt) {
	p.n = 0
	select {
	case d.free <- p:
	default: // free list full: let it be collected
	}
}

// requeue returns an undrained packet to the queue, preferring order
// preservation; if the queue is full it is dropped (it was already at capacity).
func (d *Device) requeue(p *pkt) {
	select {
	case d.outQ <- p:
	default:
		d.txDrops.Add(1)
		d.recycle(p)
	}
}

// InjectInnerOne hands one decrypted inner IP packet straight to the
// dataplane, bypassing wireguard-go's Write path. It is the sink for the
// inline-decrypt experiment (internal/tsconn/fastpath.go,
// docs/DESIGN-INLINE-WG-CRYPTO.md): the fast path decrypts on the forwarding
// worker and calls this instead of letting the packet round-trip through
// wireguard-go's goroutines. The packet is copied into the device's own
// buffers, so the caller may reuse it immediately, and several producers may
// append concurrently (per-peer order holds because one outer source hashes to
// one shard). The eventfd is signalled only on the empty->non-empty transition
// (a parked drainer needs a wake; a busy one does not).
func (d *Device) InjectInnerOne(srcHash uint32, b []byte) {
	d.rxBytes.Add(int(srcHash), uint64(len(b)))
	d.rxPackets.Inc(int(srcHash))
	d.fastPathRx.Inc(int(srcHash))
	d.enqueueOne(d.inShards[d.reduce(srcHash)], b)
}

// InjectDirect is InjectInnerOne for the on-core fastpath: worker is the
// dataplane worker EXECUTING this call, and worker i drains shard i. If that
// worker registered a direct drain (SetDirectDrain), the packet goes straight
// into its pending tunnel batch: no queue, no second copy, no eventfd. The
// self-queue round trip this skips measured ~23% of a saturated worker core
// on the SAO rig. Falls back to the queue when no direct drain is registered
// (that worker doesn't flush, so queueing is the only safe route).
func (d *Device) InjectDirect(worker uint32, b []byte) {
	d.rxBytes.Add(int(worker), uint64(len(b)))
	d.rxPackets.Inc(int(worker))
	d.fastPathRx.Inc(int(worker))
	// worker is this dataplane worker's index and worker i drains shard i, so
	// index directly: masking/reducing it here is what aliased worker 20 onto
	// shard 4 and made the on-core path bounce again.
	if worker >= d.nShards {
		// This worker has no shard of its own, so it has no direct drain
		// either. It must NOT borrow another worker's: a drain hook closes over
		// its own worker's dataplane and mutates that worker's buffer pool with
		// no synchronization, so calling it from here hands two workers the same
		// buffer and one peer's plaintext lands in another peer's packet.
		// (reduce() of a worker index is 0, so "spread" meant "everyone onto
		// shard 0's hook".) The queue below is mutex-protected and safe.
		d.enqueueOne(d.inShards[d.reduce(worker)], b)
		return
	}
	if p := d.direct[worker].Load(); p != nil {
		if (*p)(b) {
			return
		}
	}
	d.enqueueOne(d.inShards[worker], b)
}

// InjectToWorker is InjectDirect without the direct drain: same worker->shard
// mapping, but always through the shard queue. It exists so the on-core fast
// path has a correct non-direct route.
//
// Passing a worker id to InjectInnerOne instead would be silently catastrophic:
// that entry point reduces a HASH, and reduce(w) = (w*nShards)>>32 is 0 for
// every realistic worker id, so all 48 workers' plaintext would funnel into
// shard 0 and one drainer would carry the machine (measured: 82,630 pps against
// 18.4M).
func (d *Device) InjectToWorker(worker uint32, b []byte) {
	d.rxBytes.Add(int(worker), uint64(len(b)))
	d.rxPackets.Inc(int(worker))
	d.fastPathRx.Inc(int(worker))
	if worker >= d.nShards {
		worker = d.reduce(worker)
	}
	d.enqueueOne(d.inShards[worker], b)
}

// SetDirectDrain registers (nil clears) shard's direct-drain hook. fn runs on
// that shard's worker goroutine only (the on-core fastpath guarantees the
// caller of InjectDirect IS that worker); it must consume the packet
// synchronously (copy it) and return true, or return false to fall back.
func (d *Device) SetDirectDrain(shard int, fn func(pt []byte) bool) {
	if shard < 0 || shard >= len(d.direct) {
		return
	}
	if fn == nil {
		d.direct[shard].Store(nil)
		return
	}
	d.direct[shard].Store(&fn)
}

// enqueueOne is the single-packet shard enqueue shared by InjectInnerOne and
// the InjectDirect fallback.
func (d *Device) enqueueOne(s *inShard, b []byte) {
	s.mu.Lock()
	if len(s.pending) >= s.qLen { // worker behind: drop (peers retransmit)
		s.mu.Unlock()
		d.rxDrops.Inc(s.idx)
		return
	}
	var p *pkt
	if n := len(s.freeL); n > 0 {
		p = s.freeL[n-1]
		s.freeL = s.freeL[:n-1]
	} else {
		p = new(pkt)
	}
	p.n = copy(p.buf[:], b)
	wasEmpty := len(s.pending) == 0
	s.pending = append(s.pending, p)
	s.count.Store(int32(len(s.pending)))
	s.mu.Unlock()
	if wasEmpty && s.wake != nil {
		s.wake.Signal()
	}
}

// FastPathRx is how many packets arrived via InjectInnerOne (inline decrypt)
// rather than through wireguard-go.
func (d *Device) FastPathRx() uint64 { return d.fastPathRx.Load() }
