package wgconn

// EXPERIMENT: inline WireGuard transport decrypt (docs/DESIGN-INLINE-WG-CRYPTO.md).
//
// The slow path sends every inbound ciphertext datagram on a round trip through
// wireguard-go's goroutines: tsconn shard channel -> magicsock ->
// RoutineReceiveIncoming -> RoutineDecryption -> per-peer
// RoutineSequentialReceiver -> tundev queue -> worker 0 -> graph. That is three
// goroutine handoffs, two queues and 6-7 copies per packet, and it fragments the
// batches the AF_XDP rings depend on: measured ~14x the cycles/packet of plain
// forwarding, ~70% of it kernel softirq (RESULTS-TAILSCALE-HEAD2HEAD r39/r44).
//
// This path decrypts on the forwarding worker that received the packet and
// hands the plaintext straight to the tunnel device, so the packet never leaves
// the worker's read->forward->write loop. wireguard-go keeps the whole control
// plane: handshake, key negotiation, rekey timers, roaming, DERP. We only
// borrow the negotiated transport keys.
//
// WHAT MAKES THE REPLAY WINDOW SAFE. wireguard-go's replay.Filter is documented
// "unsafe for concurrent use" and is per KEYPAIR. Upstream keeps it safe by
// validating a keypair only from that peer's single RoutineSequentialReceiver.
// We removed that goroutine, so the guarantee comes from the fork instead: a
// keypair handed to an observer is marked shared BEFORE it is reachable, and
// from then on BOTH this package and wireguard-go's own path validate under the
// keypair's replayMu (teraplane-wireguard-go device/keypair.go validateCounter).
//
// The owner CAS below is a LOCALITY optimisation, not the safety mechanism, and
// it is important not to confuse the two. It keeps a peer's decrypt, forward
// and drain on the core RSS already chose, which is where the throughput comes
// from. It cannot be the safety mechanism, because at least two things
// legitimately break single-writer: KeypairPromoted installs a FRESH wrapper
// whose owner resets to 0 while an in-flight worker still holds the old one,
// and traffic for the same keypair reaches the slow path concurrently by design
// (DERP, peer relay, every punted packet). If the lock is ever removed on the
// strength of this CAS, replayed packets start being accepted.
//
// Everything is fail-safe: any doubt (unknown index, non-owner, expired
// keypair, rekey in flight, AEAD failure, non-transport message) falls through
// to the untouched slow path.

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/percpu"
	"github.com/tailscale/wireguard-go/device"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// WireGuard transport-message wire layout (device/noise-protocol.go):
//
//	0       type (1 byte, = 4) + 3 reserved zero bytes
//	4       receiver index (LE32) -- our localIndex, the demux key
//	8       counter (LE64)        -- the nonce, and the replay-window input
//	16      ciphertext || 16-byte Poly1305 tag
const (
	wgTransportType   = 4  // device.MessageTransportType
	wgHeaderSize      = 16 // device.MessageTransportHeaderSize
	wgOffsetReceiver  = 4
	wgOffsetCounter   = 8
	wgOffsetContent   = 16
	wgPoly1305TagSize = 16
)

// PlaintextSink receives decrypted inner IP packets. Implemented by
// *tundev.Device (its enqueueInBatch path), so the plaintext enters the graph
// exactly where wireguard-go's tun.Device.Write would have put it.
type PlaintextSink interface {
	// InjectInnerOne hands one bare inner IP packet to the dataplane. The
	// callee must copy: the buffer is reused as soon as this returns.
	//
	// srcHash is a hash of the OUTER source (addr:port), which is what the NIC's
	// RSS hashes on: routing the decrypted packet to a forwarding shard by this
	// hash keeps a flow on the SAME worker RSS gave it (even spread, no
	// cross-worker bounce, per-flow order preserved). The fast path injects one
	// packet per decrypted datagram, so there is no batch form.
	InjectInnerOne(srcHash uint32, pkt []byte)
	// InjectDirect hands one packet to worker's OWN drain, bypassing the
	// inbound queue entirely when that worker registered a direct sink. Only
	// valid when the caller is executing ON that worker (the on-core mode
	// guarantees it); the callee copies synchronously.
	InjectDirect(worker uint32, pkt []byte)
	// InjectToWorker is InjectDirect through the shard queue instead of the
	// direct drain. Takes a WORKER INDEX, not a hash: routing a worker id
	// through InjectInnerOne collapses every worker onto shard 0.
	InjectToWorker(worker uint32, pkt []byte)
}

// hashAddrPort hashes an outer source addr:port to spread flows across the
// tunnel forwarding shards the way RSS spreads them across NIC queues.
func hashAddrPort(a netip.AddrPort) uint32 {
	b := a.Addr().As16()
	var h uint32 = 2166136261
	for i := range b {
		h = (h ^ uint32(b[i])) * 16777619
	}
	h = (h ^ uint32(a.Port())) * 16777619
	return h
}

// fpKeypair is one live transport keypair as the fast path sees it.
//
// owner is the worker that claimed this keypair. It is the ONLY goroutine
// allowed to call kp.ValidateCounter (replay state is unsynchronized by
// contract), so all other state here is read-only after publication.
type fpKeypair struct {
	kp    *device.Keypair
	peer  *device.Peer
	owner atomic.Int32 // claiming worker id + 1; 0 = unclaimed
	dead  atomic.Bool  // retired: stop using immediately
}

// FastPath holds the index->keypair table the decrypt loop demuxes on. Writes
// happen on handshake completion (rare, control plane); reads happen per packet.
type FastPath struct {
	enabled bool
	onCore  bool // keep decrypt+forward on the receiving core (see tryDecrypt)
	direct  bool // on-core: hand plaintext to the worker's own drain, no queue
	sink    PlaintextSink

	// byIdx is copy-on-write: lookup is one atomic load plus a read of an
	// IMMUTABLE map, so 32 workers share it without touching a common cache
	// line. The old sync.RWMutex RLock here was 10.6% of ALL router cycles on
	// the 48-core SAO rig (an RLock is an atomic RMW on the readerCount line,
	// pinged across every worker core per packet). Writers are handshake-rate:
	// they clone the map under wmu and swap the pointer.
	byIdx atomic.Pointer[map[uint32]*fpKeypair]
	wmu   sync.Mutex // serializes the rare clone-and-swap writers

	// counters (observability: a fast path that silently stops engaging is the
	// failure mode that wasted the most time in this campaign)
	Decrypted percpu.Counter // packets decrypted inline
	Punted    percpu.Counter // handed to the slow path
	// OwnerPunt is the subset of Punted rejected by the owner CAS: the packet
	// authenticated but arrived on a worker that does not own the keypair.
	// A climbing rate means delivery-worker affinity is NOT stable (e.g. RSS
	// spreading one peer's tuple across queues), which silently serializes
	// that peer onto the slow path.
	OwnerPunt percpu.Counter
	Failed    percpu.Counter // AEAD rejects: forged or corrupted ciphertext
	Replayed  percpu.Counter // replay-window rejects: duplicated or reordered delivery
	Unallowed percpu.Counter // inner source address not permitted for this peer (cryptokey routing), or malformed inner header
}

func newFastPath(sink PlaintextSink) *FastPath {
	fp := &FastPath{
		enabled: true,
		// On-core is the default: keep decrypt+forward on the receiving core (the
		// 84%-of-the-time cross bounce cost +20% forwarded pps on the 8-worker rig,
		// round 66). Set TERAPLANE_FASTPATH_ONCORE=0 to restore the old outer-hash
		// shard routing, which pipelines a SINGLE flow's decrypt/forward across two
		// cores at the expense of the multi-flow aggregate.
		onCore: os.Getenv("TERAPLANE_FASTPATH_ONCORE") != "0",
		direct: os.Getenv("TERAPLANE_FP_DIRECT") != "0",
		sink:   sink,
	}
	empty := map[uint32]*fpKeypair{}
	fp.byIdx.Store(&empty)
	return fp
}

// swapByIdx applies mutate to a CLONE of the live map and publishes the clone.
// Control-plane rate only (handshakes); never on the packet path.
func (f *FastPath) swapByIdx(mutate func(m map[uint32]*fpKeypair)) {
	f.wmu.Lock()
	old := *f.byIdx.Load()
	next := make(map[uint32]*fpKeypair, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	mutate(next)
	f.byIdx.Store(&next)
	f.wmu.Unlock()
}

// OnKeypair is the device.PeerKeypairFunc observer. Called from wireguard-go's
// control plane (handshake completion, promotion, teardown), never per packet.
func (f *FastPath) OnKeypair(dev *device.Device, kp *device.Keypair, ev device.KeypairEvent) {
	if f == nil || kp == nil {
		return
	}
	idx := kp.LocalIndex()
	switch ev {
	case device.KeypairEstablished, device.KeypairPromoted:
		peer := dev.FastPathPeerForKeypair(kp)
		if peer == nil {
			return // not (yet) in the index table; the slow path will handle it
		}
		e := &fpKeypair{kp: kp, peer: peer}
		f.swapByIdx(func(m map[uint32]*fpKeypair) { m[idx] = e })
	case device.KeypairRetired:
		f.swapByIdx(func(m map[uint32]*fpKeypair) {
			if e, ok := m[idx]; ok {
				e.dead.Store(true) // stop in-flight users before removing
				delete(m, idx)
			}
		})
	}
}

// lookup is per packet on every worker: one atomic load, then a read of an
// immutable map. No shared mutable cache line (see the byIdx field comment).
func (f *FastPath) lookup(idx uint32) *fpKeypair {
	return (*f.byIdx.Load())[idx]
}

// tryDecrypt attempts the inline decrypt of one ciphertext datagram on worker
// `worker`. It returns true if the packet was fully handled (decrypted and
// injected, or authenticated-and-dropped); false means "not ours, use the slow
// path" and the caller must queue the packet unchanged.
//
// plaintext buffer: the caller supplies scratch so this allocates nothing.
func (f *FastPath) tryDecrypt(payload []byte, from netip.AddrPort, worker int32, curWorker int32, scratch []byte) bool {
	if f == nil || !f.enabled || f.sink == nil {
		return false
	}
	// On-core (TERAPLANE_FASTPATH_ONCORE): claim the keypair for, and inject to,
	// the worker that ACTUALLY received this datagram (curWorker), not the shard
	// picked by a software hash of the outer source. RSS pins a flow's ciphertext
	// to one queue, so curWorker is stable per keypair (single-writer holds) and
	// the decrypt, forward and drain all run on one core. Off: legacy behaviour,
	// claim/forward by the outer-source shard (the ~84%-of-the-time cross bounce).
	injWorker := worker
	if f.onCore {
		injWorker = curWorker
	}
	// Triage: only a plain transport message with a full header + tag. Anything
	// else (handshake initiation/response, cookie reply, disco, STUN, or a
	// Geneve-wrapped peer-relay frame) belongs to the control plane.
	if len(payload) < wgOffsetContent+wgPoly1305TagSize ||
		payload[0] != wgTransportType || payload[1] != 0 || payload[2] != 0 || payload[3] != 0 {
		return false
	}
	idx := binary.LittleEndian.Uint32(payload[wgOffsetReceiver:])
	e := f.lookup(idx)
	if e == nil || e.dead.Load() {
		return false // unknown session, or retired mid-flight
	}
	if e.kp.Expired() {
		return false // past RejectAfterTime; let the slow path reject it
	}

	counter := binary.LittleEndian.Uint64(payload[wgOffsetCounter:])
	// Nonce is 4 zero bytes then the LE counter (device/receive.go:261).
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)

	pt, err := e.kp.ReceiveCipher().Open(scratch[:0], nonce[:], payload[wgOffsetContent:], nil)
	if err != nil {
		f.Failed.Inc(int(curWorker))
		return true // authentication failure: drop, exactly as the slow path does
	}

	// Claim the keypair for this worker, or defer to its owner.
	//
	// AFTER the AEAD, never before. Everything above this line is a stateless
	// read, which is the property upstream has structurally: its pre-auth work
	// (device/receive.go RoutineReceiveIncoming) is a size check, an index
	// lookup and an expiry check, and the single-writer guarantee comes from a
	// dedicated per-peer RoutineSequentialReceiver rather than from anything a
	// packet does. We removed that goroutine, so this CAS stands in for it, and
	// it must not be reachable by unauthenticated bytes: the receiver index is
	// cleartext, so claiming before the AEAD let one forged datagram, sourced to
	// land on another RSS queue, pin a peer's session to the wrong worker and
	// punt all of its real traffic to the slow path until the next rekey.
	//
	// Punting here is still free: nothing above consumed a replay counter, so
	// the slow path sees an untouched packet. (The AEAD work is repeated, which
	// only costs the rare non-owner packet.)
	claimed := e.owner.CompareAndSwap(0, injWorker+1)
	if !claimed && e.owner.Load() != injWorker+1 {
		f.OwnerPunt.Inc(int(curWorker))
		return false
	}
	// Replay AFTER authentication, same order as the slow path
	// (device/receive.go:484). Counted apart from Failed: a climbing Failed is
	// forged or corrupted ciphertext (an attack signature), a climbing Replayed
	// is duplicated or reordered delivery (a network signature). An operator
	// must be able to tell those apart.
	if !e.kp.ValidateCounter(counter) {
		if claimed {
			// This call took the unclaimed slot with a packet that turns out to
			// be a replay -- an attacker who captured one genuine datagram and
			// re-sends it from a spoofed source (landing on another worker)
			// could otherwise pin the peer's session to a worker it never uses,
			// punting all its real traffic to the slow path until rekey. Release
			// the slot we just took so the real owner's next packet re-claims.
			// Conditional so a concurrent legitimate claim is never clobbered.
			e.owner.CompareAndSwap(injWorker+1, 0)
		}
		f.Replayed.Inc(int(curWorker))
		return true
	}

	// CRYPTOKEY ROUTING. Authentication proves the packet came from this peer;
	// it does NOT prove the peer is allowed to use the inner source address it
	// claims. Without this check any peer holding a valid session can forge an
	// inner source belonging to a different node, which defeats both WireGuard's
	// own guarantee and any policy keyed on source address.
	//
	// The slow path does exactly this in device/receive.go:512-540 (validate the
	// version, bound the declared length, trim to it, then AllowedPeerSourceIP).
	// It is repeated here rather than shared because the slow path does it on
	// wireguard-go's own element after its queues; this path has no element.
	if len(pt) > 0 {
		var ok bool
		ptLen := uint64(len(pt)) // before the trim below
		if pt, ok = allowedInner(pt, e.peer); !ok {
			f.Unallowed.Inc(int(curWorker))
			// The packet still AUTHENTICATED, and the slow path does ALL of its
			// liveness bookkeeping before the allowed-IPs check: it charges
			// rxBytes and sets dataPacketReceived, then confirms the keypair and
			// runs the timers, and only then reaches the switch that drops on a
			// disallowed source (device/receive.go). Mirror it exactly, byte
			// accounting included: a peer spraying spoofed inner sources must
			// not look idle in per-peer rx bytes, which is the counter an
			// operator would notice it with. Skipping the confirmation entirely
			// also leaves a keypair unpromoted and churns handshakes.
			e.peer.FastPathReceived(e.kp, 1, ptLen, true)
			return true
		}
	}

	// A zero-length payload is a keepalive: authenticated, but nothing to
	// forward. It must still refresh the session's liveness.
	if len(pt) > 0 {
		if f.onCore {
			// We ARE worker injWorker right now, and worker i drains shard i:
			// hand the plaintext straight to our own drain (no self-queue).
			// Falls back to the queue inside the sink when no direct drain is
			// registered. TERAPLANE_FP_DIRECT=0 forces the queue for A/B; it must
			// go through InjectToWorker, because injWorker is a worker index and
			// the hash-taking entry points reduce it to shard 0.
			if f.direct {
				f.sink.InjectDirect(uint32(injWorker), pt)
			} else {
				f.sink.InjectToWorker(uint32(injWorker), pt)
			}
		} else {
			f.sink.InjectInnerOne(hashAddrPort(from), pt)
		}
	}
	e.peer.FastPathReceived(e.kp, 1, uint64(len(pt)), len(pt) > 0)
	f.Decrypted.Inc(int(curWorker))
	return true
}

// --- enabling ---------------------------------------------------------------

// NewFastPath builds the inline transport-decrypt node, delivering plaintext
// to sink. Install it on the transport core(s) with Core.SetFastPath, then
// hand the returned observer to device.SetKeypairFunc so the fast path learns
// the negotiated keys.
//
// Returns nil when sink is nil (nothing to inject into).
func NewFastPath(sink PlaintextSink) *FastPath {
	if sink == nil {
		return nil
	}
	return newFastPath(sink)
}

// Stats reports inline-decrypt activity: decrypted inline, punted to the slow
// path, rejected by AEAD (forged/corrupt), rejected by the replay window
// (duplicated/reordered), and dropped by cryptokey routing (inner source
// address the peer may not use, or a malformed inner header). Decrypted
// staying zero while punted climbs means the fast path is not engaging, which
// is the failure mode worth alerting on.
func (f *FastPath) Stats() (decrypted, punted, failed, replayed, unallowed uint64) {
	if f == nil {
		return 0, 0, 0, 0, 0
	}
	return f.Decrypted.Load(), f.Punted.Load(), f.Failed.Load(), f.Replayed.Load(), f.Unallowed.Load()
}

// OwnerPunts reports packets punted by the keypair owner CAS -- the direct
// measure of whether delivery-worker affinity is stable (it should be ~0 when
// each peer's traffic always arrives on one queue/worker).
func (f *FastPath) OwnerPunts() uint64 {
	if f == nil {
		return 0
	}
	return f.OwnerPunt.Load()
}

// allowedInner applies WireGuard cryptokey routing to a decrypted inner packet:
// it validates the IP header, trims the buffer to the length the header
// declares, and checks the source address against the peer's allowed IPs.
//
// This mirrors device/receive.go:512-540 in wireguard-go. Any packet the slow
// path would have dropped there must be dropped here too, or the fast path is
// an authorization bypass: authentication proves WHICH peer sent the packet,
// not which addresses that peer may speak for.
//
// Returns the trimmed packet and true when the packet may be forwarded.
// Inner IP header offsets, same values wireguard-go uses in device/receive.go.
const (
	ipv4OffsetTotalLen   = 2
	ipv4OffsetSrc        = 12
	ipv6OffsetPayloadLen = 4
	ipv6OffsetSrc        = 8
)

func allowedInner(pt []byte, peer *device.Peer) ([]byte, bool) {
	if peer == nil || len(pt) < 1 {
		return nil, false
	}
	switch pt[0] >> 4 {
	case 4:
		if len(pt) < ipv4.HeaderLen {
			return nil, false
		}
		length := int(binary.BigEndian.Uint16(pt[ipv4OffsetTotalLen : ipv4OffsetTotalLen+2]))
		if length > len(pt) || length < ipv4.HeaderLen {
			return nil, false
		}
		pt = pt[:length]
		src, okAddr := netip.AddrFromSlice(pt[ipv4OffsetSrc : ipv4OffsetSrc+net.IPv4len])
		if !okAddr || !peer.AllowedPeerSourceIP(src) {
			return nil, false
		}
	case 6:
		if len(pt) < ipv6.HeaderLen {
			return nil, false
		}
		length := int(binary.BigEndian.Uint16(pt[ipv6OffsetPayloadLen:ipv6OffsetPayloadLen+2])) + ipv6.HeaderLen
		if length > len(pt) {
			return nil, false
		}
		pt = pt[:length]
		src, okAddr := netip.AddrFromSlice(pt[ipv6OffsetSrc : ipv6OffsetSrc+net.IPv6len])
		if !okAddr || !peer.AllowedPeerSourceIP(src) {
			return nil, false
		}
	default:
		// Not IPv4 or IPv6: the slow path drops it, so do we.
		return nil, false
	}
	return pt, true
}
