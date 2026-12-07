package vhostuser

import "github.com/atoonk/teraplane/internal/dataplane"

// GSO segmentation (HOST_TSO4/HOST_TSO6) at INGRESS. A guest that offloaded TCP
// segmentation hands us ONE large super-frame — [Ethernet | IPv4/IPv6 | TCP | up
// to 64 KB of payload] — with a virtio-net header describing it. When
// passthrough is off (or the frame is not eligible) we do in software what a TSO
// NIC does: slice the payload into gso_size chunks and emit one real MTU-sized
// frame per chunk.
//
// The rules for that — which descriptors are valid, and how each segment's IP
// length/id/checksum and TCP sequence/flags/checksum are rewritten — are
// identical to the dataplane's egress segmenter, so they live in exactly one
// place: dataplane.PlanGSO and dataplane.BuildGSOSeg. This file is the adapter
// that supplies the vhost side's inputs (a guest rxHdr, a fixed 1514-byte
// segment cap) and nothing else.
//
// SECURITY unchanged: gso_type, gso_size, hdr_len and csum_start are UNTRUSTED.
// PlanGSO validates every offset and bounds the segment count before any copy;
// BuildGSOSeg only reads within the super-frame and writes within seg.

const gsoSegCap = 1514 // max bytes per emitted segment (classic Ethernet MTU frame)

// planTSO validates a GSO super-frame and returns its segmentation recipe, or
// ok=false to drop.
func planTSO(h rxHdr) (dataplane.GSOPlan, bool) { return planTSOHdr(h, h.eth, len(h.eth)) }

// planTSOHdr is planTSO over a possibly non-contiguous frame: ethHdr holds at
// least the replicated headers (h.hdrLen bytes, contiguous — the caller
// guarantees this), ethTotal is the frame's total length wherever the payload
// lives (a buffer chain or guest segments).
func planTSOHdr(h rxHdr, ethHdr []byte, ethTotal int) (dataplane.GSOPlan, bool) {
	// TCP only: those are the features vhost negotiates with the guest
	// (HOST_TSO4/HOST_TSO6, see backendFeatures), and the direct path filters
	// the same way. The shared planner also understands UDP segmentation, which
	// the afpacket driver uses — a guest that never negotiated USO must not be
	// able to reach it here.
	if h.gsoType != virtioNetHdrGSOTCPV4 && h.gsoType != virtioNetHdrGSOTCPV6 {
		return dataplane.GSOPlan{}, false
	}
	return dataplane.PlanGSO(h.gsoType, h.mss, h.hdrLen, h.csumStart, ethHdr, ethTotal, gsoSegCap)
}

// buildSeg writes segment i of the plan into seg and returns its length. seg
// must be at least gsoSegCap bytes.
func buildSeg(eth []byte, p *dataplane.GSOPlan, i int, seg []byte) int {
	return dataplane.BuildGSOSeg(eth, p, i, seg)
}
