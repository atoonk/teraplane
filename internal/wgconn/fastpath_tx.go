package wgconn

// Inline WireGuard transport ENCRYPT, the send-side twin of fastpath.go.
//
// The slow path sends every outbound packet through wireguard-go's goroutines:
// tundev outQ -> RoutineReadFromTUN -> peer.queue.staged -> RoutineEncryption ->
// peer.queue.outbound -> RoutineSequentialSender -> conn.Bind.Send. Phase 0
// measured what that costs (docs/RESULTS-TAILSCALE-HEAD2HEAD.md, "Phase 0 for TX
// inline encrypt"): the router drops 25-80% of offered load while never
// exceeding ~29% CPU, because peer.queue.staged is 128 elements deep and drops
// the OLDEST when full (device/send.go:400-405). Queue-limited, not
// compute-limited.
//
// This path encrypts on the forwarding worker that produced the packet and
// hands the finished datagram to the peer's OWN SendBuffers.
//
// WHAT THIS DELIBERATELY DOES NOT BYPASS. SendBuffers keeps endpoint selection,
// roaming, DERP fallback and the bind entirely inside wireguard-go and (under
// tailscale) magicsock. We skip the goroutine pipeline and the staged queue,
// which is the measured bottleneck, and nothing else. An earlier design had
// this path read the endpoint and transmit the datagram itself; that would have
// routed around most of Tailscale's path management for no extra throughput.
//
// NONCES. Every nonce comes from Keypair.ReserveNonces. Keeping a private
// counter would collide with the keepalives and priority messages wireguard-go
// still sends on the same keypair, and nonce reuse under ChaCha20-Poly1305
// destroys confidentiality AND authenticity. Reserved-but-unsent nonces are
// harmless (the receiver's window tolerates gaps).
//
// Everything is fail-safe: any doubt (no route, no session, exhausted nonces,
// oversized packet, not IP) returns false and the caller queues the packet
// unchanged for the untouched slow path.

import (
	"encoding/binary"
	"fmt"
	"log"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/percpu"
	"github.com/tailscale/wireguard-go/device"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	// Free space conn.Bind.Send may use, ahead of the transport header. Taken
	// from the fork so a header-layout change there fails to compile here
	// rather than silently producing undecryptable datagrams.
	wgEncapSize = device.MessageEncapsulatingTransportSize
	// Round plaintext up to this before sealing.
	wgPaddingMultiple = device.PaddingMultiple
	// Largest datagram we will build. MTU plus header, padding and tag, with
	// room to spare; anything bigger punts rather than being truncated.
	wgMaxTxDatagram = 2048
)

// FastPathTx holds what the encrypt path needs. The device pointer is learned
// from the keypair observer (fastpath.go OnKeypair receives it), so no extra
// plumbing is needed to reach wireguard-go's routing table.
type FastPathTx struct {
	dev atomic.Pointer[device.Device]
	mtu atomic.Int64

	// Counters. A fast path that silently stops engaging is the failure mode
	// that cost this project the most time, so every reason to punt is counted
	// separately: they imply different fixes.
	Encrypted      percpu.Counter // encrypted inline and handed to SendBuffers
	Punted         percpu.Counter // total handed back to the slow path
	NoRoute        percpu.Counter // no peer owns the destination
	NoSession      percpu.Counter // no keypair that may send (rekey pending)
	NonceExhausted percpu.Counter // ReserveNonces refused; session must rekey
	SendErr        percpu.Counter // SendBuffers failed (no endpoint, closed bind)
	NoDevice       percpu.Counter // the keypair observer has not published a device yet

	// batchMax and pool are PER INSTANCE and immutable after construction.
	// They used to be package globals, which meant the safe batch size could
	// not depend on how many workers this particular device actually has, and
	// mutating the global after the pool had handed out arenas would have left
	// batches sized for the old bound in flight.
	batchMax int
	pool     sync.Pool
}

// newFastPathTx builds an instance whose batch size is safe for maxWorkers
// concurrent encrypters. See txBatchMaxFor for why that bound exists.
func newFastPathTx(maxWorkers int) (*FastPathTx, error) {
	if maxWorkers <= 0 {
		return nil, fmt.Errorf("wgconn: fast-path TX needs a positive worker ceiling, got %d", maxWorkers)
	}
	bm, err := txBatchMaxFor(maxWorkers)
	if err != nil {
		return nil, err
	}
	f := &FastPathTx{batchMax: bm}
	f.mtu.Store(1280)
	f.pool.New = func() any { return newTxBatch(bm) }
	return f, nil
}

// BatchMax reports the effective per-send batch cap (observability + tests).
func (f *FastPathTx) BatchMax() int {
	if f == nil {
		return 0
	}
	return f.effBatchMax()
}

// effBatchMax is BatchMax with a floor, for a zero-value FastPathTx built as
// &FastPathTx{} rather than through NewFastPathTx. A stride of 0 would spin the
// chunk loop forever, which is far worse than a small batch.
//
// The floor is the CEILING-safe batch, not txBatchDefault: falling back to 128
// was safe only up to 63 workers, so the one path that exists to be defensive
// was itself unsafe at the worker count this package supports. Fail closed --
// a conservative batch costs throughput, an optimistic one costs correctness.
func (f *FastPathTx) effBatchMax() int {
	if f.batchMax > 0 {
		return f.batchMax
	}
	return zeroValueBatchMax
}

// zeroValueBatchMax is the batch a zero-value FastPathTx uses: safe at the
// worker ceiling, computed once so it cannot drift from the arithmetic.
var zeroValueBatchMax = func() int {
	n, err := txBatchMaxFor(MaxSupportedWorkers)
	if err != nil || n < 1 {
		return 1 // unreachable; a stride of 1 is slow but always correct
	}
	return n
}()

// newTxBatch allocates one batching scratch sized for cap.
func newTxBatch(cap int) *txBatch {
	return &txBatch{
		arena:   make([]byte, wgMaxTxDatagram*cap),
		bufs:    make([][]byte, 0, cap),
		peers:   make([]*device.Peer, 0, cap),
		handled: make([]bool, 0, cap),
		idx:     make([]int, 0, cap),
	}
}

// SetDevice publishes the wireguard device once the observer has seen it.
func (f *FastPathTx) SetDevice(d *device.Device) {
	if f != nil {
		f.dev.Store(d)
	}
}

// SetMTU records the tunnel MTU used for padding, matching what the slow path
// passes to calculatePaddingSize.
func (f *FastPathTx) SetMTU(mtu int) {
	if f != nil && mtu > 0 {
		f.mtu.Store(int64(mtu))
	}
}

// paddingSize replicates device/send.go calculatePaddingSize. Padding hides the
// plaintext length in 16-byte units; it must match the slow path or peers see
// differently-shaped traffic depending on which path sent it.
func paddingSize(packetSize, mtu int) int {
	lastUnit := packetSize
	if mtu == 0 {
		return ((lastUnit + wgPaddingMultiple - 1) & ^(wgPaddingMultiple - 1)) - lastUnit
	}
	if lastUnit > mtu {
		lastUnit %= mtu
	}
	padded := (lastUnit + wgPaddingMultiple - 1) & ^(wgPaddingMultiple - 1)
	if padded > mtu {
		padded = mtu
	}
	return padded - lastUnit
}

// innerEndpoints reads the source and destination out of a bare inner IP
// packet. Both are needed: the peer lookup forwards them to a registered
// PeerByIPPacketFunc, and tailscale registers one.
func innerEndpoints(pkt []byte) (src, dst netip.Addr, ok bool) {
	if len(pkt) < 1 {
		return src, dst, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < ipv4.HeaderLen {
			return src, dst, false
		}
		return netip.AddrFrom4([4]byte(pkt[12:16])), netip.AddrFrom4([4]byte(pkt[16:20])), true
	case 6:
		if len(pkt) < ipv6.HeaderLen {
			return src, dst, false
		}
		return netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40])), true
	}
	return src, dst, false
}

// TxFastPath is the inline-encrypt node as the engine holds it. Exported
// because the concrete type is not: the engine needs to publish the device once
// the keypair observer hands it one, and to install TryEncryptBatch as tundev's
// outbound hook.
type TxFastPath interface {
	// SetDevice publishes the wireguard device. Idempotent.
	SetDevice(*device.Device)
	// TryEncryptBatch handles a frame of outbound packets, grouped by peer.
	// Whatever it declines is appended to leftover for the slow path.
	TryEncryptBatch(pkts [][]byte, leftover [][]byte, worker int) [][]byte
}

// NewFastPathTx builds the inline transport-encrypt node. The caller gates the
// experiment (TERAPLANE_WG_TX_FASTPATH) and only calls this when it is on, so
// there is a single enablement decision, made there.
//
// The batch is sized for MaxSupportedWorkers, and there is deliberately no way
// for a caller to say otherwise.
//
// It used to take the ceiling as a parameter, which is the same shape as the
// bug it was fixing: a FastPathTx is built once when the tunnel node starts and
// SURVIVES runner replacement, so an instance sized from the live worker count
// goes stale exactly when it matters -- start at 48 workers, commit `queues
// 64`, and the surviving instance keeps a batch whose worst case is outside the
// window. Passing a number at all invited the next caller to pass that same
// live count again. Now they cannot.
func NewFastPathTx(mtu int) (*FastPathTx, error) {
	f, err := newFastPathTx(MaxSupportedWorkers)
	if err != nil {
		return nil, err
	}
	f.SetMTU(mtu)
	return f, nil
}

// Stats reports inline-encrypt activity. Encrypted staying flat while Punted
// climbs means the fast path is not engaging, which is the condition worth
// alerting on; the specific punt reasons say why.
func (f *FastPathTx) Stats() (encrypted, punted, noRoute, noSession, nonceExhausted, sendErr, noDevice uint64) {
	if f == nil {
		return 0, 0, 0, 0, 0, 0, 0
	}
	return f.Encrypted.Load(), f.Punted.Load(), f.NoRoute.Load(),
		f.NoSession.Load(), f.NonceExhausted.Load(), f.SendErr.Load(), f.NoDevice.Load()
}

// buildTransport writes one WireGuard transport message into buf and returns
// the datagram to hand to SendBuffers. The layout is identical to
// RoutineEncryption (device/send.go), and being byte-identical is the whole
// requirement: a peer that cannot parse this drops it silently.
//
//	[0:8]    free space for conn.Bind.Send (MessageEncapsulatingTransportSize)
//	[8:24]   type(4) | receiver(4) | counter(8)
//	[24:..]  Seal(padded plaintext) || 16-byte tag
//
// Kept separate so tests can inspect the bytes without a bind: the
// only way to prove a real peer accepts them is to build one and open it.
// nonceBuf is caller-owned scratch of at least 12 bytes, reused across packets.
// It is a PARAMETER rather than a local because SendCipher() returns the
// cipher.AEAD INTERFACE: a local [12]byte passed to an interface method cannot
// be proven non-escaping, so it was heap-allocated PER PACKET -- ~13M allocs/s,
// 6.7% of worker CPU and 100% of newobject (round 103). Bytes 0:4 are rewritten
// to zero on every call because the buffer is reused; a fresh array was zero.
func buildTransport(buf []byte, kp *device.Keypair, nonce uint64, pkt []byte, pad int, nonceBuf []byte) []byte {
	header := buf[wgEncapSize : wgEncapSize+device.MessageTransportHeaderSize]
	binary.LittleEndian.PutUint32(header[0:4], device.MessageTransportType)
	binary.LittleEndian.PutUint32(header[4:8], kp.RemoteIndex())
	binary.LittleEndian.PutUint64(header[8:16], nonce)

	content := buf[wgEncapSize+device.MessageTransportHeaderSize:][:0]
	content = append(content, pkt...)
	for i := 0; i < pad; i++ {
		content = append(content, 0)
	}

	binary.LittleEndian.PutUint32(nonceBuf[0:4], 0)
	binary.LittleEndian.PutUint64(nonceBuf[4:12], nonce)
	sealed := kp.SendCipher().Seal(header, nonceBuf[:12], content, nil)
	return buf[:wgEncapSize+len(sealed)]
}

// --- batched encrypt ---------------------------------------------------------
//
// Profiling the 48-core rig at 2 Mpps offered found the per-packet path spending
// 56% of all CPU inside per-packet encrypt, and over half the box in lock machinery
// (futex/procyield/lock2/readerCount churn) against 2.6% in the actual AEAD.
// The two dominant lines were the routing lookup (21%) and SendBuffers (23%) --
// both per packet, both taking locks shared across every worker.
//
// The graph already hands the tunnel a FRAME of up to 256 packets; splicing at
// the per-packet enqueue threw that structure away. Batching restores it: group
// a frame by destination peer, then per peer do ONE keypair fetch, ONE
// ReserveNonces(n), ONE SendBuffers, ONE FastPathSent. Everything that was per
// packet and contended becomes per (peer, frame).

// txBatch is one worker's batching scratch: an arena the datagrams are built
// into, plus the slices handed to SendBuffers. Pooled, so a frame costs no
// allocation in steady state.
type txBatch struct {
	arena   []byte
	bufs    [][]byte
	peers   []*device.Peer
	handled []bool
	idx     []int

	// Per-batch memo of the inner-destination lookup. FastPathPeerForPacket
	// was 23.7% of the whole box at 2M pps -- more than the AEAD it feeds --
	// because Tailscale registers a peerByIPPacketFunc, so every packet pays
	// an RWMutex read on the allowedips table, then Tailscale's callback,
	// then device.LookupPeer's second RWMutex.
	//
	// Scoped to ONE batch on purpose. A longer-lived cache would have to be
	// invalidated from every site that can change the address-to-node mapping
	// (nodeByAddr's full repopulate AND its incremental deltas, plus the
	// RouteManager's outbound table), and a site missed there means silently
	// encrypting a packet to the WRONG node, which can then decrypt it. Within
	// a single batch there is no such risk: these packets are sent together,
	// and today they already take their lookups microseconds apart.
	//
	// Linear scan, matching pass 2's assumption that a frame carries only a
	// handful of distinct peers; that beats hashing every packet.
	memoDst  []netip.Addr
	memoPeer []*device.Peer

	// nonce is the reusable AEAD nonce scratch handed to buildTransport, so the
	// 12 bytes are allocated once with the pooled batch instead of once per
	// packet (round 103). The batch is used by one worker at a time and Seal
	// does not retain the nonce, so reuse is safe.
	nonce [12]byte
}

// replayWindow is WireGuard's anti-replay window: the number of counters
// behind the highest seen that a receiver will still accept.
//
// Kept LOCAL on purpose rather than exported from the fork, which exists only
// to enable this datapath. The value is structural in RFC 6479 as wireguard-go
// implements it -- replay/replay.go: windowSize = (ringBlocks-1) * blockBits =
// (1<<7 - 1) * 64 -- and TestReplayWindowMatchesTheRealFilter drives the real
// replay.Filter to prove this constant is still the true edge, so an upstream
// change fails a test here instead of silently invalidating the bound below.
const replayWindow = 8128

// txBatchDefault is the batch cap before the worker-count clamp.
//
// The graph's frame is at most dataplane.MaxFrame; anything beyond the cap is
// handled in a second pass rather than growing the arena without limit.
//
// 128, NOT 256, and the number is load-bearing for correctness, not tuning:
// workers encrypt for the SAME peer concurrently, and each batch reserves its
// nonce block before racing the others to the outer queue, so the peer can
// receive nonces displaced by up to workers x batchMax. On the 48-core rig
// 48 x 256 = 12288 overflowed the window and the far peer silently dropped the
// stragglers AS REPLAYS (measured 25-35% of a single flow at 400k pps, p99
// displacement ~11k, max 12287 = 48*256-1). The other half of that fix is
// outerTxShards.pick keying on destination, so one peer's stream takes ONE
// FIFO queue to the NIC -- note that is the OUTER queue, so it does not reduce
// the number of workers encrypting concurrently, which is why this cap has to
// carry the bound on its own.
//
// A worker descheduled between ReserveNonces and enqueue for longer than the
// fleet sends ~2000 packets can still exceed the window (bounded loss: that
// one batch); eliminating even that needs a per-peer submission sequencer,
// deliberately still not done here.
const txBatchDefault = 128

// slowPathReserve is nonce headroom left for wireguard-go's OWN sender.
//
// The worker bound below is necessary but NOT sufficient, and the earlier
// version of this file overclaimed by implying it was. Both senders draw from
// one counter: our ReserveNonces CAS-increments kp.sendNonce, and the slow path
// does keypair.sendNonce.Add(1) per element (device/send.go). So the peer's
// worst-case displacement is our workers x batch PLUS whatever the slow path
// took and had not yet put on the wire.
//
// Sizing the batch to fill the whole window therefore left no room for the
// other sender at all: 64 x 127 - 1 = 8127 of 8128, so a single concurrent
// slow-path nonce overflows it. That is not hypothetical around session
// establishment and rekey, where FastPathReceived calls SendStagedPackets.
//
// This reserve covers a realistic slow burst -- two IdealBatchSize containers.
// It is deliberately NOT a proof: SendStagedPackets loops draining staged
// containers, so its run has no fixed bound, and no batch size can close that.
// Closing it needs ordering between the two senders (a per-peer submission
// sequencer, or having the fast path stand aside while slow traffic is in
// flight), which needs a seam in the fork and is therefore not done here.
// TestConcurrentSlowAndFastSendersStayInsideTheWindow measures what is left.
const slowPathReserve = 256

// MaxSupportedWorkers is the most forwarding workers that can ever encrypt for
// one peer, and therefore the ceiling a FastPathTx must be sized against.
//
// It is the same 64 the rest of the stack already enforces: config refuses more
// than 64 queues (internal/config/validate.go maxQueues, "bounds the worker
// count"), queues are workers 1:1, and this package's own decrypt scratch is a
// [maxScratchWorkers] array. Raising any of those without raising the others is
// already a bug; TestTxBatchIsSafeAtTheWorkerCeiling ties this one to them.
const MaxSupportedWorkers = maxScratchWorkers

// txBatchMaxFor returns the largest safe batch for maxWorkers concurrent
// encrypters: maxWorkers x batchMax - 1 is the worst-case displacement, and it
// must stay inside replayWindow.
//
// This is the check the old package-global could not make. It hardcoded "48
// workers" in a comment while config accepts `queues 64` (one worker per
// queue), where 64 x 128 = 8192 puts the worst case 63 counters past the
// window -- valid packets rejected by the peer as replays.
func txBatchMaxFor(maxWorkers int) (int, error) {
	if maxWorkers <= 0 {
		return 0, fmt.Errorf("wgconn: worker ceiling must be positive, got %d", maxWorkers)
	}
	// Budget the window between BOTH senders, not workers alone.
	budget := replayWindow - slowPathReserve
	safe := budget / maxWorkers // floor: safe*workers-1 < budget
	if safe < 1 {
		return 0, fmt.Errorf("wgconn: %d workers cannot batch safely inside the %d-packet replay window",
			maxWorkers, replayWindow)
	}
	want, from := txBatchDefault, "default"
	// TERAPLANE_WG_TXBATCH allows A/B of the cap on one binary. Malformed or
	// non-positive values are REJECTED (fall back to the default) rather than
	// quietly treated as zero; a valid-but-unsafe value is clamped below.
	if v := os.Getenv("TERAPLANE_WG_TXBATCH"); v != "" {
		n, err := strconv.Atoi(v)
		switch {
		case err != nil || n <= 0:
			log.Printf("wgconn: TERAPLANE_WG_TXBATCH=%q is not a positive integer; using the default %d", v, txBatchDefault)
		case n > wgMaxTxBatchCeiling:
			log.Printf("wgconn: TERAPLANE_WG_TXBATCH=%d exceeds the %d ceiling; using %d", n, wgMaxTxBatchCeiling, wgMaxTxBatchCeiling)
			want, from = wgMaxTxBatchCeiling, "env"
		default:
			want, from = n, "env"
		}
	}
	if want > safe {
		// Said only for a value the operator asked for. The default being
		// brought down to fit the worker ceiling is this package's own
		// arithmetic, and it was logged by every process start, `-h` and
		// every test binary included.
		if from == "env" {
			log.Printf("wgconn: TX batch %d (%s) would displace nonces up to %d at %d workers, leaving less than the %d-packet slow-path reserve inside the %d-packet replay window; clamped to %d",
				want, from, want*maxWorkers-1, maxWorkers, slowPathReserve, replayWindow, safe)
		}
		want = safe
	}
	return want, nil
}

// wgMaxTxBatchCeiling bounds the env override independently of the worker
// clamp: the arena is wgMaxTxDatagram per slot, so an unbounded value would
// allocate without limit per pooled batch.
const wgMaxTxBatchCeiling = 256

// TryEncryptBatch encrypts a frame's worth of outbound packets, grouped by peer.
// Packets it cannot handle are appended to leftover, which the caller must queue
// for the untouched slow path. Returns the (possibly grown) leftover slice.
// lookupMemo returns the peer already resolved for dst in THIS batch. A nil
// peer is a real, cacheable answer ("no peer owns this destination"), so the
// hit is reported by the bool, never by the peer being non-nil.
func (b *txBatch) lookupMemo(dst netip.Addr) (*device.Peer, bool) {
	for i, d := range b.memoDst {
		if d == dst {
			return b.memoPeer[i], true
		}
	}
	return nil, false
}

func (f *FastPathTx) TryEncryptBatch(pkts [][]byte, leftover [][]byte, worker int) [][]byte {
	if f == nil || len(pkts) == 0 {
		return append(leftover, pkts...)
	}
	dev := f.dev.Load()
	if dev == nil {
		f.NoDevice.Add(worker, uint64(len(pkts)))
		f.Punted.Add(worker, uint64(len(pkts)))
		return append(leftover, pkts...)
	}
	mtu := int(f.mtu.Load())
	// CHUNK, do not punt the tail. The graph hands us frames of up to
	// dataplane.MaxFrame (256) packets while the batch cap is smaller (the nonce
	// window bound, see above), so punting everything past the cap shoved
	// HALF of every full frame into wireguard-go's staged queue -- which is
	// 128 elements deep and drops the oldest when full. Measured at 5M pps
	// offered: only 63% of the offered load ever got sealed, and the wire
	// carried 3.2M pps while the tunnel device was handed 5M.
	//
	// Chunking keeps the displacement bound intact: a worker's chunks are
	// sequential on its own goroutine, so one peer's worst-case nonce spread
	// is still workers x batchMax, not chunks x that.
	bm := f.effBatchMax()
	for off := 0; off < len(pkts); off += bm {
		end := off + bm
		if end > len(pkts) {
			end = len(pkts)
		}
		leftover = f.encryptChunk(pkts[off:end], leftover, worker, dev, mtu)
	}
	return leftover
}

// encryptChunk is TryEncryptBatch for one <= f.batchMax slice of a frame.
func (f *FastPathTx) encryptChunk(pkts [][]byte, leftover [][]byte, worker int, dev *device.Device, mtu int) [][]byte {
	// A zero-value FastPathTx has no pool.New, and sync.Pool.Get returns nil in
	// that case; allocate rather than panic.
	b, _ := f.pool.Get().(*txBatch)
	if b == nil {
		b = newTxBatch(f.effBatchMax())
	}
	defer f.pool.Put(b)
	n := len(pkts)
	b.peers = b.peers[:0]
	b.handled = b.handled[:0]
	b.memoDst = b.memoDst[:0]
	b.memoPeer = b.memoPeer[:0]

	// Pass 1: route every packet. Peers go in an array parallel to pkts; a frame
	// carries a handful of distinct peers, so pass 2's linear scan over it beats
	// hashing every packet into a map. Repeated destinations reuse the memo
	// rather than re-running the peer lookup.
	for i := 0; i < n; i++ {
		b.handled = append(b.handled, false)
		src, dst, ok := innerEndpoints(pkts[i])
		if !ok {
			b.peers = append(b.peers, nil)
			continue
		}
		// Tailscale's callback keys on the DESTINATION only
		// (wgengine/userspace.go: it takes (_, dst, _)), so dst alone is a
		// sound memo key. If that ever stops being true this must go back to
		// a full per-packet lookup -- a memo keyed on less than the callback
		// reads would return another peer's answer. The memo is scoped to this
		// one batch, so it cannot go stale the way a longer-lived cache would.
		if p, ok := b.lookupMemo(dst); ok {
			b.peers = append(b.peers, p)
			continue
		}
		p := dev.FastPathPeerForPacket(src, dst, pkts[i])
		b.memoDst = append(b.memoDst, dst)
		b.memoPeer = append(b.memoPeer, p)
		b.peers = append(b.peers, p)
	}

	// Pass 2: ONE keypair fetch, ONE nonce reservation, ONE SendBuffers and ONE
	// liveness call per distinct peer -- all the contended work, amortized.
	for i := 0; i < n; i++ {
		peer := b.peers[i]
		if peer == nil || b.handled[i] {
			continue
		}
		b.idx = b.idx[:0]
		for j := i; j < n; j++ {
			if b.peers[j] == peer && !b.handled[j] {
				b.idx = append(b.idx, j)
			}
		}
		punt := func(reason *percpu.Counter) {
			for _, j := range b.idx {
				b.handled[j] = true
				leftover = append(leftover, pkts[j])
				reason.Inc(worker)
				f.Punted.Inc(worker)
			}
		}
		kp := peer.FastPathSendKeypair()
		if kp == nil {
			punt(&f.NoSession) // slow path stages these and drives the handshake
			continue
		}
		start, okNonce := kp.ReserveNonces(uint64(len(b.idx)))
		if !okNonce {
			punt(&f.NonceExhausted)
			continue
		}

		b.bufs = b.bufs[:0]
		off := 0
		for k, j := range b.idx {
			p := pkts[j]
			pad := paddingSize(len(p), mtu)
			need := wgEncapSize + device.MessageTransportHeaderSize + len(p) + pad + wgPoly1305TagSize
			if need > wgMaxTxDatagram || off+need > len(b.arena) {
				// Oversized, or the arena is full: the rest of this group takes
				// the slow path. Their nonces are already reserved and simply go
				// unused, which the receiver's window tolerates.
				for _, jj := range b.idx[k:] {
					b.handled[jj] = true
					leftover = append(leftover, pkts[jj])
					f.Punted.Inc(worker)
				}
				break
			}
			b.bufs = append(b.bufs, buildTransport(b.arena[off:off+need], kp, start+uint64(k), p, pad, b.nonce[:]))
			b.handled[j] = true
			off += need
		}
		if len(b.bufs) == 0 {
			continue
		}
		if err := peer.SendBuffers(b.bufs); err != nil {
			f.SendErr.Add(worker, uint64(len(b.bufs)))
			continue
		}
		peer.FastPathSent(kp, len(b.bufs), true)
		f.Encrypted.Add(worker, uint64(len(b.bufs)))
	}

	// Whatever routed nowhere is the slow path's problem, not ours.
	for i := 0; i < n; i++ {
		if !b.handled[i] {
			leftover = append(leftover, pkts[i])
			f.NoRoute.Inc(worker)
			f.Punted.Inc(worker)
		}
	}
	return leftover
}
