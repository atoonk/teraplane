package dataplane

import (
	"testing"
	"time"
)

// M3 acceptance: classification is observed, bounded, owned by one worker, and
// stops for good once an answer exists (docs/DESIGN-DPI.md §4.4, gate G6).

// dpiRig builds a worker with classification on. The flow table's epoch is
// the REAL clock, because the ACL node stamps the real clock per vector: a
// fake epoch makes every deadline astronomically far away and any test of
// expiry silently vacuous.
func dpiRig(t *testing.T, suffixes map[string]string, cfg DPIConfig) (*Dataplane, *FlowHandle, *dpiWorker) {
	t.Helper()
	if cfg.PacketBudget == 0 {
		cfg.PacketBudget = dpiDefaultPacketBudget
	}
	if cfg.TimeoutSec == 0 {
		cfg.TimeoutSec = dpiDefaultTimeoutSec
	}
	if cfg.MaxClassifying == 0 {
		cfg.MaxClassifying = 64
	}
	cls := NewTestClassifier(suffixes)
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: cfg}
	w := newDPIWorker(cls, sh, cfg.MaxClassifying, 0)

	acl := ingress1([]ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}})
	acl.TrackFlows = true
	dp := aclRig(t, acl)
	h := NewFlowTable(4096, time.Now().Unix())
	dp.InitFlowsFromHandle(h)
	dp.InitDPI(w)
	return dp, h, w
}

// mkTLSPkt builds a TCP packet carrying a ClientHello for the given SNI.
func mkTLSPkt(src, dst uint32, sport uint16, sni string) []byte {
	return mkPayloadPkt(src, dst, sport, 443, clientHelloBytes(sni))
}

// mkPayloadPkt builds an IPv4/TCP frame with the given payload after a
// 20-byte TCP header.
func mkPayloadPkt(src, dst uint32, sport, dport uint16, payload []byte) []byte {
	l3 := EthHeaderLen
	total := IPv4HeaderLen + 20 + len(payload)
	p := make([]byte, l3+total)
	copy(p[0:6], []byte{2, 2, 2, 2, 2, 5})
	copy(p[6:12], []byte{2, 2, 2, 2, 2, 1})
	p[12], p[13] = 0x08, 0x00
	h := p[l3:]
	h[0] = 0x45
	h[2], h[3] = byte(total>>8), byte(total)
	h[8], h[9] = 64, protoTCP
	h[12], h[13], h[14], h[15] = byte(src>>24), byte(src>>16), byte(src>>8), byte(src)
	h[16], h[17], h[18], h[19] = byte(dst>>24), byte(dst>>16), byte(dst>>8), byte(dst)
	ck := ChecksumIPv4(h[:IPv4HeaderLen])
	h[10], h[11] = byte(ck>>8), byte(ck)
	tcp := h[IPv4HeaderLen:]
	tcp[0], tcp[1] = byte(sport>>8), byte(sport)
	tcp[2], tcp[3] = byte(dport>>8), byte(dport)
	tcp[12] = 0x50 // data offset 5 words
	tcp[13] = 0x18 // PSH|ACK
	copy(tcp[20:], payload)
	return p
}

// clientHelloBytes is a minimal TLS 1.2 ClientHello carrying one SNI.
func clientHelloBytes(sni string) []byte {
	s := []byte(sni)
	ext := []byte{0, 0, byte((len(s) + 5) >> 8), byte(len(s) + 5),
		byte((len(s) + 3) >> 8), byte(len(s) + 3), 0, byte(len(s) >> 8), byte(len(s))}
	ext = append(ext, s...)
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = append(body, 0, 2, 0x00, 0x35)
	body = append(body, 1, 0)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func appWordOf(t *testing.T, h *FlowHandle, k sessKey) uint64 {
	t.Helper()
	idx, _, sh, ok := h.ft.lookup(k)
	if !ok {
		t.Fatal("flow not found")
	}
	w := h.ft.at(idx).app.Load()
	h.ft.release(sh)
	return w
}

// A flow carrying a recognizable hostname is classified, and the verdict lands
// on the flow record.
func TestDPIClassifiesAndRecords(t *testing.T) {
	dp, h, w := dpiRig(t, map[string]string{".bench.test": "TeraplaneBench"}, DPIConfig{})
	sendPkt(t, dp, mkTLSPkt(0x0a000001, 0x0a000002, 40000, "flow-1.bench.test"))

	k := makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 40000, 443, 0)
	word := appWordOf(t, h, k)
	if got := cstateOf(word); got != cstClassified {
		t.Fatalf("classification state %d, want classified", got)
	}
	want, _ := w.reg.Lookup("TeraplaneBench")
	if got := appOf(word); got != want {
		t.Fatalf("app %d (%s), want %d", got, w.reg.Name(got), want)
	}
	if got := w.reg.Name(masterOf(word)); got != "TLS" {
		t.Fatalf("master %q, want TLS", got)
	}
	if w.Classified != 1 {
		t.Fatalf("Classified=%d", w.Classified)
	}
	if w.inFlight() != 0 {
		t.Fatalf("%d slots still held after a final verdict", w.inFlight())
	}
}

// Gate G6: once a flow is classified, no further packet reaches the
// classifier. This is the property the whole design exists to protect.
func TestDPIStopsFeedingAfterClassification(t *testing.T) {
	dp, _, w := dpiRig(t, map[string]string{".bench.test": "TeraplaneBench"}, DPIConfig{})
	sendPkt(t, dp, mkTLSPkt(0x0a000001, 0x0a000002, 40000, "x.bench.test"))
	fedAfterClassify := w.Fed
	if fedAfterClassify == 0 {
		t.Fatal("nothing was ever fed")
	}
	for i := 0; i < 500; i++ {
		sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, 40000, 443, []byte("data data data")))
	}
	if w.Fed != fedAfterClassify {
		t.Fatalf("fed %d more packets after classification (G6 violated)", w.Fed-fedAfterClassify)
	}
}

// A flow the classifier cannot name finishes as UNKNOWN and stops being fed —
// unknown is a verdict, not a permanent pending state.
func TestDPIUnknownIsFinal(t *testing.T) {
	dp, h, w := dpiRig(t, map[string]string{".bench.test": "Bench"}, DPIConfig{PacketBudget: 4})
	// Traffic with no hostname anywhere: the budget must end it.
	for i := 0; i < 20; i++ {
		sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, 41000, 9999, []byte("\x00\x01\x02nothing here")))
	}
	k := makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 41000, 9999, 0)
	word := appWordOf(t, h, k)
	if got := cstateOf(word); got != cstUnknown {
		t.Fatalf("state %d, want unknown-final", got)
	}
	if appOf(word) != AppUnknown {
		t.Fatal("an unnamed flow carries an application")
	}
	if w.UnknownFinal != 1 || w.GaveUp != 1 {
		t.Fatalf("UnknownFinal=%d GaveUp=%d", w.UnknownFinal, w.GaveUp)
	}
	if got := int(fedOf(word)); got > 4 {
		t.Fatalf("fed %d packets against a budget of 4", got)
	}
	if w.inFlight() != 0 {
		t.Fatalf("%d slots held after a final unknown", w.inFlight())
	}
	// And it stays finished.
	fed := w.Fed
	for i := 0; i < 50; i++ {
		sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, 41000, 9999, []byte("more")))
	}
	if w.Fed != fed {
		t.Fatal("an unknown-final flow was fed again")
	}
}

// A carrying protocol with an unrecognized hostname yields master-known,
// app-unknown — the graceful degradation M0 measured, not a wrong answer.
func TestDPIMasterKnownAppUnknown(t *testing.T) {
	dp, h, w := dpiRig(t, map[string]string{".bench.test": "Bench"}, DPIConfig{})
	sendPkt(t, dp, mkTLSPkt(0x0a000001, 0x0a000002, 42000, "something.else.invalid"))
	k := makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 42000, 443, 0)
	word := appWordOf(t, h, k)
	if appOf(word) != AppUnknown {
		t.Fatalf("app = %s, want unknown", w.reg.Name(appOf(word)))
	}
	if got := w.reg.Name(masterOf(word)); got != "TLS" {
		t.Fatalf("master = %q, want TLS", got)
	}
	if got := cstateOf(word); got != cstClassified {
		t.Fatalf("state %d — a known master is a classification", got)
	}
}

// Classification state is bounded: past the cap, flows are marked unknown
// immediately and counted, never queued or leaked.
func TestDPICapIsEnforced(t *testing.T) {
	dp, _, w := dpiRig(t, map[string]string{".bench.test": "Bench"},
		DPIConfig{MaxClassifying: 4, PacketBudget: 32})
	// Ten flows that never classify, so each holds its slot.
	for i := 0; i < 10; i++ {
		sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, uint16(43000+i), 9999, []byte("nothing")))
	}
	if w.inFlight() > 4 {
		t.Fatalf("%d slots in flight against a cap of 4", w.inFlight())
	}
	if w.AtCapacity == 0 {
		t.Fatal("the capacity counter never moved")
	}
}

// The deadline ends classification even for a flow that goes quiet, and the
// sweep is what frees the state.
func TestDPIDeadlineReleasesState(t *testing.T) {
	dp, h, w := dpiRig(t, map[string]string{".bench.test": "Bench"}, DPIConfig{TimeoutSec: 2})
	sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, 44000, 9999, []byte("quiet")))
	if w.inFlight() != 1 {
		t.Fatalf("in flight = %d, want 1", w.inFlight())
	}
	// Advance the clock past the deadline and sweep.
	dp.flowSec = h.ft.epoch + 10
	for i := 0; i < len(w.slots)/dpiSweepBudget+2; i++ {
		dp.dpiSweep()
	}
	if w.inFlight() != 0 {
		t.Fatalf("%d slots held after the deadline", w.inFlight())
	}
	k := makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 44000, 9999, 0)
	if got := cstateOf(appWordOf(t, h, k)); got != cstUnknown {
		t.Fatalf("state %d after deadline, want unknown-final", got)
	}
}

// A flow reclaimed mid-classification must not leak its classifier state, and
// must not have a verdict written onto whatever reuses its index. This is the
// lifecycle race the ownership rule exists to make safe.
func TestDPIOrphanedFlowIsReclaimed(t *testing.T) {
	dp, h, w := dpiRig(t, map[string]string{".bench.test": "Bench"}, DPIConfig{})
	sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, 45000, 9999, []byte("start")))
	if w.inFlight() != 1 {
		t.Fatalf("in flight = %d", w.inFlight())
	}
	// The flow disappears under the classifier's feet.
	if n := h.Clear(FlowFilter{}, h.ft.epoch); n != 1 {
		t.Fatalf("cleared %d flows", n)
	}
	for i := 0; i < len(w.slots)/dpiSweepBudget+2; i++ {
		dp.dpiSweep()
	}
	if w.inFlight() != 0 {
		t.Fatalf("%d classifier slots leaked after the flow was cleared", w.inFlight())
	}
	if w.Orphaned != 1 {
		t.Fatalf("Orphaned=%d, want 1", w.Orphaned)
	}
	if v := h.Verify(); len(v) != 0 {
		t.Fatalf("invariants: %s", v[0])
	}
}

// Only the owning worker feeds. A packet of the same flow arriving on another
// worker is accounted but never classified — the initiator-only model M0
// measured at ~99% agreement.
func TestDPIOnlyOwnerFeeds(t *testing.T) {
	dp, h, w := dpiRig(t, map[string]string{".bench.test": "Bench"}, DPIConfig{})
	sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, 46000, 9999, []byte("first")))
	k := makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 46000, 9999, 0)
	word := appWordOf(t, h, k)
	if ownerOf(word) != 0 {
		t.Fatalf("owner = %d, want worker 0", ownerOf(word))
	}
	// A second worker sees the SAME flow — same 5-tuple, so the reverse and
	// forward keys resolve to the record worker 0 owns. It must not feed.
	other, _, ow := dpiRig(t, map[string]string{".bench.test": "Bench"}, DPIConfig{})
	ow.workerID = 1
	other.InitFlowsFromHandle(h) // same shared table, different worker
	fedBefore := ow.Fed
	sendPkt(t, other, mkPayloadPkt(0x0a000001, 0x0a000002, 46000, 9999, clientHelloBytes("x.bench.test")))
	if ow.Fed != fedBefore {
		t.Fatalf("a non-owner worker fed %d packets", ow.Fed-fedBefore)
	}
	if w.inFlight() != 1 {
		t.Fatalf("the owner's slot changed: in flight = %d", w.inFlight())
	}
}

// The registry is the naming contract: names in, AppIDs out, nothing else.
func TestAppRegistry(t *testing.T) {
	r := NewAppRegistry([]AppEntry{
		{ExternalID: 91, Name: "TLS", Category: "Web"},
		{ExternalID: 203, Name: "GitHub", Category: "Collaborative"},
		{ExternalID: 203, Name: "GitHub", Category: "Collaborative"}, // duplicate
	})
	if r.Name(AppUnknown) != "unknown" {
		t.Fatal("AppUnknown must be named")
	}
	gh, ok := r.Lookup("GitHub")
	if !ok || gh == AppUnknown {
		t.Fatal("GitHub not registered")
	}
	if lower, ok := r.Lookup("github"); !ok || lower != gh {
		t.Fatal("lookup is not case-insensitive")
	}
	if _, ok := r.Lookup("nope"); ok {
		t.Fatal("unknown name resolved")
	}
	if r.FromExternal(203) != gh {
		t.Fatal("external translation wrong")
	}
	if r.FromExternal(60000) != AppUnknown {
		t.Fatal("out-of-range external id must be unknown")
	}
	if r.Category(gh) != "Collaborative" {
		t.Fatalf("category = %q", r.Category(gh))
	}
	// AppIDs are assigned in name order, so they are reproducible.
	if r.Name(1) != "GitHub" || r.Name(2) != "TLS" {
		t.Fatalf("ids not name-ordered: %q %q", r.Name(1), r.Name(2))
	}
}

// Gate G6, measured rather than asserted: what a CLASSIFIED flow costs on the
// packet path versus one still being classified, and versus no DPI at all.
// If these three converge, feeding never stopped.
func benchDPINode(b *testing.B, mode string) {
	cls := NewTestClassifier(map[string]string{".bench.test": "Bench"})
	reg := NewAppRegistry(cls.Catalog())
	cls.Bind(reg)
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: 4096, PacketBudget: 32, TimeoutSec: 3600}}
	w := newDPIWorker(cls, sh, 4096, 0)

	acl := ingress1([]ACLSpec{{Name: "f", HasDefault: true, DefaultPermit: true}})
	acl.TrackFlows = true
	dp := aclRigB(b, acl)
	h := NewFlowTable(8192, time.Now().Unix())
	dp.InitFlowsFromHandle(h)
	if mode != "off" {
		dp.InitDPI(w)
	}

	const n = MaxFrame
	var f Frame
	f.N = n
	pkts := make([][]byte, n)
	for i := range pkts {
		switch mode {
		case "classified":
			// Establish each flow with a ClientHello so it is classified, then
			// measure ordinary data packets on it.
			pkts[i] = mkPayloadPkt(0x0a000001, 0x0a000002, uint16(20000+i), 443, []byte("payload payload"))
		default:
			pkts[i] = mkPayloadPkt(0x0a000001, 0x0a000002, uint16(20000+i), 443, []byte("payload payload"))
		}
		id, ok := dp.Pool.Alloc()
		if !ok {
			b.Fatal("pool exhausted")
		}
		f.Buffers[i] = id
	}
	nid, ok := dp.NodeByName("acl-input")
	if !ok {
		b.Fatal("no acl-input")
	}
	node := &dp.Nodes[nid]

	if mode == "classified" {
		// Prime: one ClientHello per flow, so every flow reaches a verdict.
		for i := 0; i < n; i++ {
			ch := mkPayloadPkt(0x0a000001, 0x0a000002, uint16(20000+i), 443, clientHelloBytes("x.bench.test"))
			id := f.Buffers[i]
			m := &dp.Pool.meta[id]
			copy(dp.Pool.Data(id)[Headroom:], ch)
			m.Reset(Headroom, uint16(len(ch)), 0)
			m.L3Off = EthHeaderLen
		}
		AclInputFn(dp, node, &f)
		if w.Classified == 0 {
			b.Fatal("priming did not classify anything")
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < n; j++ {
			id := f.Buffers[j]
			m := &dp.Pool.meta[id]
			copy(dp.Pool.Data(id)[Headroom:], pkts[j])
			m.Reset(Headroom, uint16(len(pkts[j])), 0)
			m.L3Off = EthHeaderLen
		}
		AclInputFn(dp, node, &f)
	}
	b.StopTimer()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*n), "ns/pkt")
	if mode == "classified" {
		// The number that matters: zero classifier calls during the timed loop.
		b.ReportMetric(float64(w.Fed), "total-fed")
	}
}

func BenchmarkDPIOff(b *testing.B)         { benchDPINode(b, "off") }
func BenchmarkDPIClassifying(b *testing.B) { benchDPINode(b, "classifying") }
func BenchmarkDPIClassified(b *testing.B)  { benchDPINode(b, "classified") }

// G6 as a test, not just a benchmark: after classification, the classifier
// must see exactly zero further packets, forever.
func TestDPIG6NoWorkAfterClassification(t *testing.T) {
	dp, _, w := dpiRig(t, map[string]string{".bench.test": "Bench"}, DPIConfig{})
	sendPkt(t, dp, mkTLSPkt(0x0a000001, 0x0a000002, 40000, "a.bench.test"))
	if w.Classified != 1 {
		t.Fatalf("Classified=%d", w.Classified)
	}
	fed := w.Fed
	// Every shape of subsequent traffic: data, both directions, more handshakes.
	for i := 0; i < 200; i++ {
		sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, 40000, 443, []byte("data")))
		sendPkt(t, dp, mkPayloadPkt(0x0a000002, 0x0a000001, 443, 40000, []byte("reply")))
		sendPkt(t, dp, mkTLSPkt(0x0a000001, 0x0a000002, 40000, "b.bench.test"))
	}
	if w.Fed != fed {
		t.Fatalf("classifier was fed %d packets after the flow was classified", w.Fed-fed)
	}
	// And the slot really is gone, not merely unused.
	if w.inFlight() != 0 {
		t.Fatalf("%d classifier slots still held", w.inFlight())
	}
}

// Packets-to-classification: the distribution the design's budget rests on.
func TestDPIPacketsToClassification(t *testing.T) {
	dp, h, _ := dpiRig(t, map[string]string{".bench.test": "Bench"}, DPIConfig{})
	// A realistic opener: SYN, then the ClientHello.
	syn := mkTCPFlagsPkt(0x0a000001, 0x0a000002, 47000, 443, tcpFlagSYN)
	sendPkt(t, dp, syn)
	sendPkt(t, dp, mkPayloadPkt(0x0a000001, 0x0a000002, 47000, 443, clientHelloBytes("y.bench.test")))
	k := makeSessKey(flowProtoTCP, 0x0a000001, 0x0a000002, 47000, 443, 0)
	word := appWordOf(t, h, k)
	if got := cstateOf(word); got != cstClassified {
		t.Fatalf("state %d after a handshake plus ClientHello", got)
	}
	if got := fedOf(word); got != 2 {
		t.Fatalf("fed %d packets to classify, want 2 (SYN + ClientHello)", got)
	}
}

// A per-worker slab larger than 65536 slots must not truncate slot indices.
// The free list used to be []uint16: with max-classifying up to 1<<20 divided
// across a few workers, a worker's slab exceeds 65536, uint16(65536) wraps to
// 0, and the free list carries duplicate indices — two live flows sharing one
// dpiSlot, so the second dpiBegin overwrites the first's nDPI flow pointer
// (a C-heap leak) and the two flows cross verdicts. This seeds exactly that
// size and asserts every free index is unique and in range.
func TestDPIWorkerLargeSlabNoIndexTruncation(t *testing.T) {
	const slots = 70000 // > 65536, the uint16 ceiling
	cls := NewTestClassifier(nil)
	reg := NewAppRegistry(cls.Catalog())
	sh := &dpiShared{reg: reg, cfg: DPIConfig{MaxClassifying: slots, PacketBudget: 4, TimeoutSec: 3}}
	w := newDPIWorker(cls, sh, slots, 0)

	if len(w.free) != slots {
		t.Fatalf("free list has %d entries, want %d", len(w.free), slots)
	}
	seen := make([]bool, slots)
	for _, si := range w.free {
		if si >= slots {
			t.Fatalf("free index %d is out of range [0,%d)", si, slots)
		}
		if seen[si] {
			t.Fatalf("free index %d appears twice — the list truncated", si)
		}
		seen[si] = true
	}
}
