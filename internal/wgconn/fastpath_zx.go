package wgconn

// Inline WireGuard transport DECRYPT for the static driver (`driver wireguard`),
// on upstream zx2c4 wireguard-go plus the four packetio fast-path patches
// (github.com/atoonk/packetio-wireguard, docs/CHANGES-TO-WIREGUARD-GO.md).
//
// It is fastpath.go's algorithm on that fork's API, and the comments there
// still explain every step; what follows is only what differs.
//
//   - The keypair observer hands us the *Peer directly, so there is no
//     FastPathPeerForKeypair lookup on establishment.
//   - Cryptokey routing on the inner source is device.LookupPeerByIP(src) ==
//     peer, the comparison upstream's RoutineSequentialReceiver makes
//     (device/receive.go). It is the same check fastpath.go makes through the
//     Tailscale fork's AllowedPeerSourceIP.
//   - Liveness is FastPathReceived(kp, endpoint, packets, bytes, anyData). It
//     runs upstream's SetEndpointFromPacket, so on this fork a peer's endpoint
//     ROAMS to wherever its last authenticated packet came from, as WireGuard
//     specifies. The endpoint reported is always the source of a packet that
//     passed the replay check (it is only called below that check): a replay
//     re-sent from an attacker's address must not move the peer, which is the
//     bug the packetio security review found in that gateway
//     (TestFastPathReplayDoesNotMoveEndpoint there).
//   - The replay window this fork's receiver keeps is 131008 counters wide
//     (replay.ringBlocks = 1<<11), not 8128.
//
// The replay lock is the fork's (Keypair.ValidateCounter takes replayMu
// unconditionally), so the owner CAS below is a locality optimisation exactly
// as in fastpath.go, never the safety mechanism.

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	zxdevice "golang.zx2c4.com/wireguard/device"

	"github.com/atoonk/teraplane/internal/percpu"
)

// fpKeypairZX is one live transport keypair as the static fast path sees it.
type fpKeypairZX struct {
	kp    *zxdevice.Keypair
	peer  *zxdevice.Peer
	owner atomic.Int32 // claiming worker id + 1; 0 = unclaimed
	dead  atomic.Bool  // retired: stop using immediately

	// ep is the last outer source this keypair's packets arrived from, reused
	// while it does not change. FastPathReceived needs an endpoint on every
	// call, and a fresh &Endpoint per packet would be a heap allocation per
	// packet on the hottest path there is. Endpoints are immutable once made,
	// so handing the same one to wireguard-go again is safe.
	ep atomic.Pointer[Endpoint]
}

// endpointFor returns an Endpoint for from, reusing the cached one.
func (e *fpKeypairZX) endpointFor(from netip.AddrPort) *Endpoint {
	if ep := e.ep.Load(); ep != nil && ep.AP == from {
		return ep
	}
	ep := &Endpoint{AP: from}
	e.ep.Store(ep)
	return ep
}

// FastPathZX is the static driver's inline-decrypt node. Same shape and
// counters as FastPath.
type FastPathZX struct {
	enabled bool
	onCore  bool
	direct  bool
	sink    PlaintextSink

	// dev is the wireguard device, for cryptokey routing. Set by the engine
	// before the device has peers; until then every packet punts.
	dev atomic.Pointer[zxdevice.Device]

	byIdx atomic.Pointer[map[uint32]*fpKeypairZX]
	wmu   sync.Mutex

	Decrypted percpu.Counter
	Punted    percpu.Counter
	OwnerPunt percpu.Counter
	Failed    percpu.Counter
	Replayed  percpu.Counter
	Unallowed percpu.Counter
}

// NewFastPathZX builds the static driver's inline-decrypt node, delivering
// plaintext to sink. Install it with Core.SetFastPathZX (BindZX does), give it
// the device with SetDevice, and hand OnKeypair to device.SetKeypairObserver
// BEFORE IpcSet: the observer does not replay existing keypairs. Returns nil
// when sink is nil.
func NewFastPathZX(sink PlaintextSink) *FastPathZX {
	if sink == nil {
		return nil
	}
	fp := &FastPathZX{
		enabled: true,
		onCore:  os.Getenv("TERAPLANE_FASTPATH_ONCORE") != "0",
		direct:  os.Getenv("TERAPLANE_FP_DIRECT") != "0",
		sink:    sink,
	}
	empty := map[uint32]*fpKeypairZX{}
	fp.byIdx.Store(&empty)
	return fp
}

// SetDevice publishes the wireguard device the cryptokey-routing check reads.
func (f *FastPathZX) SetDevice(d *zxdevice.Device) {
	if f != nil {
		f.dev.Store(d)
	}
}

func (f *FastPathZX) swapByIdx(mutate func(m map[uint32]*fpKeypairZX)) {
	f.wmu.Lock()
	old := *f.byIdx.Load()
	next := make(map[uint32]*fpKeypairZX, len(old)+1)
	for k, v := range old {
		next[k] = v
	}
	mutate(next)
	f.byIdx.Store(&next)
	f.wmu.Unlock()
}

// OnKeypair is the device.KeypairObserver. It runs with wireguard-go's keypair
// (and possibly handshake) locks held, so it only touches the Keypair
// accessors, which take no lock, and never a Peer or Device method (the
// observer contract in the fork's device/fastpath.go).
func (f *FastPathZX) OnKeypair(peer *zxdevice.Peer, kp *zxdevice.Keypair, ev zxdevice.KeypairEvent) {
	if f == nil || kp == nil {
		return
	}
	idx := kp.LocalIndex()
	switch ev {
	case zxdevice.KeypairEstablished, zxdevice.KeypairPromoted:
		if peer == nil {
			return
		}
		e := &fpKeypairZX{kp: kp, peer: peer}
		f.swapByIdx(func(m map[uint32]*fpKeypairZX) { m[idx] = e })
	case zxdevice.KeypairRetired:
		// The peer may be nil here (the index already left wireguard-go's
		// table); the receiver index is all that is needed to drop it.
		f.swapByIdx(func(m map[uint32]*fpKeypairZX) {
			if e, ok := m[idx]; ok {
				e.dead.Store(true)
				delete(m, idx)
			}
		})
	}
}

func (f *FastPathZX) lookup(idx uint32) *fpKeypairZX {
	return (*f.byIdx.Load())[idx]
}

// tryDecrypt is fastpath.go's tryDecrypt on this fork. true means handled
// (forwarded, or authenticated and dropped); false means punt the packet
// unchanged to wireguard-go.
func (f *FastPathZX) tryDecrypt(payload []byte, from netip.AddrPort, worker int32, curWorker int32, scratch []byte) bool {
	if f == nil || !f.enabled || f.sink == nil {
		return false
	}
	dev := f.dev.Load()
	if dev == nil {
		return false
	}
	injWorker := worker
	if f.onCore {
		injWorker = curWorker
	}
	if len(payload) < wgOffsetContent+wgPoly1305TagSize ||
		payload[0] != wgTransportType || payload[1] != 0 || payload[2] != 0 || payload[3] != 0 {
		return false
	}
	idx := binary.LittleEndian.Uint32(payload[wgOffsetReceiver:])
	e := f.lookup(idx)
	if e == nil || e.dead.Load() {
		return false
	}
	if e.kp.Expired() {
		return false
	}

	counter := binary.LittleEndian.Uint64(payload[wgOffsetCounter:])
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)

	pt, err := e.kp.ReceiveCipher().Open(scratch[:0], nonce[:], payload[wgOffsetContent:], nil)
	if err != nil {
		f.Failed.Inc(int(curWorker))
		return true
	}

	// Claim after the AEAD, never before (fastpath.go explains why).
	claimed := e.owner.CompareAndSwap(0, injWorker+1)
	if !claimed && e.owner.Load() != injWorker+1 {
		f.OwnerPunt.Inc(int(curWorker))
		return false
	}
	if !e.kp.ValidateCounter(counter) {
		if claimed {
			e.owner.CompareAndSwap(injWorker+1, 0)
		}
		f.Replayed.Inc(int(curWorker))
		return true
	}

	// From here the packet is authenticated AND fresh, so its source is a
	// legitimate endpoint for the peer (the order upstream keeps: replay
	// check, then SetEndpointFromPacket, then the allowed-IPs drop).
	ep := e.endpointFor(from)

	if len(pt) > 0 {
		var ok bool
		ptLen := uint64(len(pt))
		if pt, ok = allowedInnerZX(pt, e.peer, dev); !ok {
			f.Unallowed.Inc(int(curWorker))
			// Upstream does all of its liveness bookkeeping before the
			// allowed-IPs drop; mirror it (fastpath.go has the full argument).
			e.peer.FastPathReceived(e.kp, ep, 1, ptLen, true)
			return true
		}
	}

	if len(pt) > 0 {
		if f.onCore {
			if f.direct {
				f.sink.InjectDirect(uint32(injWorker), pt)
			} else {
				f.sink.InjectToWorker(uint32(injWorker), pt)
			}
		} else {
			f.sink.InjectInnerOne(hashAddrPort(from), pt)
		}
	}
	e.peer.FastPathReceived(e.kp, ep, 1, uint64(len(pt)), len(pt) > 0)
	f.Decrypted.Inc(int(curWorker))
	return true
}

// Stats reports inline-decrypt activity, as FastPath.Stats.
func (f *FastPathZX) Stats() (decrypted, punted, failed, replayed, unallowed uint64) {
	if f == nil {
		return 0, 0, 0, 0, 0
	}
	return f.Decrypted.Load(), f.Punted.Load(), f.Failed.Load(), f.Replayed.Load(), f.Unallowed.Load()
}

// OwnerPunts reports packets punted by the keypair owner CAS.
func (f *FastPathZX) OwnerPunts() uint64 {
	if f == nil {
		return 0
	}
	return f.OwnerPunt.Load()
}

// allowedInnerZX is allowedInner on this fork: validate the inner header, trim
// to its declared length, and require that the peer allowed to use the inner
// source is the peer that authenticated the packet. Anything upstream's
// receive loop would drop is dropped here, or this path is an authorization
// bypass.
func allowedInnerZX(pt []byte, peer *zxdevice.Peer, dev *zxdevice.Device) ([]byte, bool) {
	if peer == nil || dev == nil || len(pt) < 1 {
		return nil, false
	}
	var src netip.Addr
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
		a, ok := netip.AddrFromSlice(pt[ipv4OffsetSrc : ipv4OffsetSrc+net.IPv4len])
		if !ok {
			return nil, false
		}
		src = a
	case 6:
		if len(pt) < ipv6.HeaderLen {
			return nil, false
		}
		length := int(binary.BigEndian.Uint16(pt[ipv6OffsetPayloadLen:ipv6OffsetPayloadLen+2])) + ipv6.HeaderLen
		if length > len(pt) {
			return nil, false
		}
		pt = pt[:length]
		a, ok := netip.AddrFromSlice(pt[ipv6OffsetSrc : ipv6OffsetSrc+net.IPv6len])
		if !ok {
			return nil, false
		}
		src = a
	default:
		return nil, false
	}
	if dev.LookupPeerByIP(src) != peer {
		return nil, false
	}
	return pt, true
}
