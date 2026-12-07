package vhostuser

import (
	"sync/atomic"

	"github.com/atoonk/teraplane/internal/envknob"
)

// GSO PASSTHROUGH (phase 3a). When enabled, a guest TCP super-frame is carried
// through the dataplane as a buffer chain and re-emitted to a GSO-capable peer
// WITHOUT segmenting (see docs/DESIGN-GSO-PASSTHROUGH.md). When disabled — the
// default — the backend segments at ingress exactly as before, so the ordinary
// datapath is byte-for-byte unchanged.
//
// The gate only affects whether INGRESS builds a chain instead of segmenting; the
// EGRESS decision (pass vs drop) still depends on the connected peer's negotiated
// capabilities, so an enabled-but-incompatible topology safely drops super-frames
// rather than corrupting them. It is atomic because worker goroutines read it on
// the hot path (vring.receive) while tests/config flip it concurrently.
var passthroughEnabled atomic.Bool

func init() { passthroughEnabled.Store(envknob.Get("GSO_PASSTHROUGH") == "1") }

// SetGSOPassthrough overrides the gate (tests and, later, config). It affects
// only INGRESS chain-building on subsequently-received frames; egress remains
// capability-gated. Returns the previous value.
func SetGSOPassthrough(on bool) (prev bool) {
	return passthroughEnabled.Swap(on)
}

// GSOPassthroughEnabled reports the current gate.
func GSOPassthroughEnabled() bool { return passthroughEnabled.Load() }

// gsoMeta is the validated virtio GSO descriptor delivered alongside a received
// frame. gsoType == 0 means an ordinary, already-complete frame (the fast path).
// Fields mirror the virtio-net header (all validated by planTSO before use).
type gsoMeta struct {
	gsoType   uint8
	flags     uint8
	mss       uint16
	hdrLen    uint16
	csumStart uint16
	csumOff   uint16
}

func (g gsoMeta) isGSO() bool { return g.gsoType != 0 }

// gsoCounters is the per-Port (== per-queue-pair) GSO observability block. All
// fields are cumulative; a snapshot is taken via GSOStats. Counted at the point
// each event occurs (ingress classification, chain build, egress decision).
type gsoCounters struct {
	rxObjects  atomic.Uint64 // GSO super-frames received from the guest
	rxSegments atomic.Uint64 // represented MTU segments across those objects (would-be count)
	segmented  atomic.Uint64 // super-frames segmented at ingress (passthrough off / not eligible)
	passObj    atomic.Uint64 // super-frames forwarded to the peer INTACT (passthrough)
	passBytes  atomic.Uint64 // frame bytes forwarded intact
	dropPeer   atomic.Uint64 // super-frames dropped: peer can't accept one (no GUEST_TSO / gone)
	allocFail  atomic.Uint64 // chain allocation failures (pool pressure) on ingress
	chainHWM   atomic.Uint64 // high-water mark of chain depth (buffers) built
}

// GSOStats is an immutable snapshot of one interface/queue's GSO counters,
// exposed through the runner / API / CLI.
type GSOStats struct {
	RxObjects, RxSegments, Segmented         uint64
	PassObjects, PassBytes, DropIncompatible uint64
	ChainAllocFail, ChainDepthHWM            uint64
}

func (c *gsoCounters) snapshot() GSOStats {
	return GSOStats{
		RxObjects: c.rxObjects.Load(), RxSegments: c.rxSegments.Load(), Segmented: c.segmented.Load(),
		PassObjects: c.passObj.Load(), PassBytes: c.passBytes.Load(), DropIncompatible: c.dropPeer.Load(),
		ChainAllocFail: c.allocFail.Load(), ChainDepthHWM: c.chainHWM.Load(),
	}
}

// bumpHWM raises the chain-depth high-water mark to at least depth.
func (c *gsoCounters) bumpHWM(depth uint64) {
	for {
		cur := c.chainHWM.Load()
		if depth <= cur || c.chainHWM.CompareAndSwap(cur, depth) {
			return
		}
	}
}

// gsoTCPv4 / gsoTCPv6 name the TSO types a passthrough peer must accept.
func (g gsoMeta) requiredGuestFeature() int {
	switch g.gsoType {
	case virtioNetHdrGSOTCPV4:
		return featVirtioNetGuestTSO4
	case virtioNetHdrGSOTCPV6:
		return featVirtioNetGuestTSO6
	}
	return -1
}
