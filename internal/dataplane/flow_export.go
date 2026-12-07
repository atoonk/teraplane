package dataplane

import "sync"

// Application-aware flow export (M6, docs/DESIGN-DPI.md §8).
//
// A flow record is emitted when a flow ENDS — expiry, clear, or a policy that
// finished with it — and on the active timeout while it runs, never per
// packet. That is the whole reason this is affordable: the datapath's
// contribution is one bounded append per flow death, on a path that already
// holds the record and is already off the per-packet budget.
//
// The pipeline is the CGNAT attribution log's, deliberately (nat_log.go):
// sharded bounded buffers written by whoever reclaims a flow, drained by one
// control-plane goroutine into an encoder and a sink. What that shape bought
// there and buys here: no allocation on the producing side, a hard bound on
// memory when a collector goes away, and drops that are COUNTED rather than
// silent.
//
// A long flow also produces INTERIM records on the active timeout
// (ExportInterim), each carrying the delta since the previous record, so a
// collector's picture of a day-long transfer is not one record at midnight.
// The datapath knows nothing of that: the walk is a control-plane goroutine
// reading the same sidecar the reclaim path reads.

// FlowRecordEvent is one flow record, flattened for export. Fixed-size and
// pointer-free except the application name, which is an interned string from
// the registry rather than a per-record allocation.
//
// Counters are DELTAS since the previous record of the same flow (the whole
// flow when it is the first), per direction: Packets/Bytes are the initiator's
// direction, RevPackets/RevBytes the responder's. The writer turns one event
// into two unidirectional records, which is what every collector understands.
type FlowRecordEvent struct {
	// Addresses are stored as 16 bytes with V6 telling them apart, so one
	// event type serves both families and the buffer stays a flat array.
	Src, Dst   [16]byte
	V6         bool
	SrcPort    uint16
	DstPort    uint16
	Proto      uint8
	Scope      uint32
	StartMilli uint64
	EndMilli   uint64
	Packets    uint64
	Bytes      uint64
	RevPackets uint64
	RevBytes   uint64
	App        AppID
	// InIf is the logical interface the flow's first packet arrived on.
	InIf uint16
	// TCPFlagsFwd/Rev are the OR of the TCP flags seen in each direction over
	// the flow's whole life (tcpControlBits); ToS is the first packet's
	// ToS/traffic-class byte (ipClassOfService). All zero without the export
	// sidecar (a record emitted before an exporter was attached).
	TCPFlagsFwd, TCPFlagsRev, ToS uint8
	// Reason is why the record was emitted, an IANA flowEndReason value:
	// FlowEndActive marks an interim record of a flow that is still alive.
	Reason uint8
	// Denied records that policy denied this flow by application — exported as
	// firewallEvent=3 so a collector can tell "this conversation happened"
	// from "this conversation was stopped".
	Denied bool
}

// IANA flowEndReason values (RFC 5102 §5.10.1).
const (
	FlowEndIdle   = 1 // idle timeout
	FlowEndActive = 2 // active timeout: an interim record, the flow lives on
	FlowEndForced = 4 // forced end — an operator clear
)

const (
	// flowExportShards spreads producer contention. Flow deaths come from any
	// worker and from the control-plane sweeper, so this is the same
	// many-writers problem the NAT log solved the same way.
	flowExportShards = 16
	// flowExportDefaultDepth is the total buffered events. A collector outage
	// must cost bounded memory, not unbounded: at ~96 bytes an event this is
	// about 400 KB.
	flowExportDefaultDepth = 4096
)

type flowExportShard struct {
	mu  sync.Mutex
	buf []FlowRecordEvent
	_   [40]byte // keep shards off each other's cache lines
}

// FlowExporter is the bounded buffer between flow deaths and the drain
// goroutine. nil means export is off, which costs one atomic load per flow
// death.
type FlowExporter struct {
	shards [flowExportShards]flowExportShard
	// Counters. dropped is the number of records lost to a full buffer — an
	// attribution hole, and the number to alert on.
	emitted uint64
	dropped uint64
	mu      sync.Mutex // guards the counters (control-plane read, rare write)
}

// NewFlowExporter builds an exporter buffering depth events in total.
func NewFlowExporter(depth int) *FlowExporter {
	if depth <= 0 {
		depth = flowExportDefaultDepth
	}
	per := depth / flowExportShards
	if per < 8 {
		per = 8
	}
	e := &FlowExporter{}
	for i := range e.shards {
		e.shards[i].buf = make([]FlowRecordEvent, 0, per)
	}
	return e
}

// emit appends one record. Called from a flow's reclaim path, so it must not
// allocate and must not block on anything the datapath cares about.
func (e *FlowExporter) emit(shard uint32, ev FlowRecordEvent) {
	sh := &e.shards[shard%flowExportShards]
	sh.mu.Lock()
	if len(sh.buf) < cap(sh.buf) {
		sh.buf = append(sh.buf, ev)
		sh.mu.Unlock()
		e.mu.Lock()
		e.emitted++
		e.mu.Unlock()
		return
	}
	sh.mu.Unlock()
	e.mu.Lock()
	e.dropped++
	e.mu.Unlock()
}

// EmitForTest buffers a record directly. Test support: the production path is
// a flow's reclaim, which a unit test would have to drive a whole table to
// reach.
func (e *FlowExporter) EmitForTest(ev FlowRecordEvent) { e.emit(uint32(ev.SrcPort), ev) }

// Drain moves every buffered record into out and returns it. Called by the
// export goroutine; the slice is reused across calls so steady state
// allocates nothing.
func (e *FlowExporter) Drain(out []FlowRecordEvent) []FlowRecordEvent {
	out = out[:0]
	for i := range e.shards {
		sh := &e.shards[i]
		sh.mu.Lock()
		out = append(out, sh.buf...)
		sh.buf = sh.buf[:0]
		sh.mu.Unlock()
	}
	return out
}

// FlowExportStats reports the pipeline's health.
type FlowExportStats struct {
	Emitted, Dropped uint64
	Buffered         int
	Capacity         int
}

func (e *FlowExporter) Stats() FlowExportStats {
	var s FlowExportStats
	for i := range e.shards {
		sh := &e.shards[i]
		sh.mu.Lock()
		s.Buffered += len(sh.buf)
		s.Capacity += cap(sh.buf)
		sh.mu.Unlock()
	}
	e.mu.Lock()
	s.Emitted, s.Dropped = e.emitted, e.dropped
	e.mu.Unlock()
	return s
}

// exportOnReclaim builds and buffers a record for a dying flow. Called from
// reclaim, which already holds the record and is already off the per-packet
// path. Family-generic, so one implementation serves both tables.
func exportOnReclaim[A flowAddr[A]](ft *flowTableG[A], f *flowRecG[A], idx uint32, reason uint8) {
	e := ft.exporter
	if e == nil {
		return
	}
	ev := flowRecordOf(ft, f, idx, reason)
	if ev.Packets == 0 && ev.RevPackets == 0 {
		// Everything this flow carried was already in an interim record.
		// A final record with no counters would only confuse a collector
		// into a zero-length row.
		return
	}
	e.emit(f.scope^uint32(f.srcP), ev)
}

// flowRecordOf builds the record for a flow as it stands: the counters since
// the last record (the sidecar snapshot) per direction, and — when the
// sidecar exists — the snapshot advanced to now, so the next record of this
// flow starts where this one ends. Without a sidecar (no exporter attached
// at the flow's birth) the record is the conversation total in the forward
// direction, which is all the record alone knows.
func flowRecordOf[A flowAddr[A]](ft *flowTableG[A], f *flowRecG[A], idx uint32, reason uint8) FlowRecordEvent {
	st := f.state.Load()
	aw := f.app.Load()
	pkts, bytes := uint64(f.pkts.Load()), f.bytes.Load()
	ev := FlowRecordEvent{
		SrcPort: f.srcP, DstPort: f.dstP,
		Proto: uint8(st >> flowStProtoSh),
		Scope: f.scope,
		InIf:  f.inIface(),
		// Times are absolute so a collector can join records across a restart;
		// the record carries store-relative seconds, converted here once.
		StartMilli: uint64(ft.epoch+int64(f.created)) * 1000,
		EndMilli:   uint64(ft.epoch+int64(f.lastSeen.Load())) * 1000,
		Packets:    pkts,
		Bytes:      bytes,
		App:        appOf(aw),
		Reason:     reason,
		Denied:     st&flowStAppDenied != 0,
	}
	if ev.App == AppUnknown {
		ev.App = masterOf(aw) // a bare carrying protocol is still an answer
	}
	src, dst := f.addrs.srcAddr(), f.addrs.dstAddr()
	ev.V6 = src.Is6()
	ev.Src, ev.Dst = src.As16(), dst.As16()
	if x := ft.exp; x != nil {
		side := x.at(idx)
		// Reply counters are read first: a packet landing between the two
		// reads then shows up in the total but not the reply share, and is
		// attributed to the forward direction rather than driving the
		// subtraction below negative.
		revPkts, revBytes := uint64(side.revPkts.Load()), side.revBytes.Load()
		pkts, bytes = uint64(f.pkts.Load()), f.bytes.Load()
		lastPkts, lastRev := uint64(side.expPkts.Load()), uint64(side.expRevPkts.Load())
		lastBytes, lastRevBytes := side.expBytes.Load(), side.expRevBytes.Load()
		ev.RevPackets = sub0(revPkts, lastRev)
		ev.RevBytes = sub0(revBytes, lastRevBytes)
		ev.Packets = sub0(sub0(pkts, revPkts), sub0(lastPkts, lastRev))
		ev.Bytes = sub0(sub0(bytes, revBytes), sub0(lastBytes, lastRevBytes))
		if last := side.lastExport.Load(); last != 0 {
			// A continuation record covers the interval since the previous one.
			ev.StartMilli = uint64(ft.epoch+int64(last)) * 1000
		}
		fl := side.flags.Load()
		ev.TCPFlagsFwd = uint8(fl)
		ev.TCPFlagsRev = uint8(fl >> expFlagsRevSh)
		ev.ToS = uint8(fl >> expFlagsTosSh)
		if reason == FlowEndActive {
			side.expPkts.Store(uint32(pkts))
			side.expRevPkts.Store(uint32(revPkts))
			side.expBytes.Store(bytes)
			side.expRevBytes.Store(revBytes)
			side.lastExport.Store(f.lastSeen.Load())
		}
	}
	return ev
}

// sub0 is a saturating subtraction: a counter that reads below its own
// snapshot (a wrapped 32-bit packet count on a very long flow) yields zero,
// never a 2^64 delta.
func sub0(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

// InterimChunk is how many flows the interim walk should visit between
// drains: the capacity of one buffer shard. A walk emits into the shard of
// each flow's own hash, so a chunk this size cannot overflow even a perfectly
// skewed shard, and the drain between chunks keeps the burst out of the
// buffer the walk exists to feed.
func (e *FlowExporter) InterimChunk() int {
	return cap(e.shards[0].buf)
}
