package runner

// Application-aware IPFIX / NetFlow flow export (M6, docs/DESIGN-DPI.md §8).
//
// The dataplane buffers one record per ended flow (flow_export.go); this file
// drains that buffer, resolves what the FIB and the geo table add, and hands
// each record to every collector's sink (flowexport_sinks.go). Between
// drains it walks the live table so a long flow is reported on the active
// timeout rather than only at its end. Its shape is the CGNAT attribution
// exporter's, and the two share the UDP sender and the drain cadence for the
// same reasons those were chosen: a bounded buffer with counted drops, one
// goroutine owning every sequence number, and templates re-sent on a timer
// so a collector that restarts re-learns them.
//
// The IEs are standard. Nothing here needs a private enterprise number:
// applicationName (96) carries Teraplane's own application NAME rather than
// any classifier's numbering, which is the same boundary the rest of the
// system keeps, and firewallEvent (233) already means what an
// application-denied flow needs it to mean.

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/ipfix"
)

// IANA information elements used by the flow templates. The NAT exporter
// already declares the ones both use (ieSourceIPv4Address, ieProtocolIdentifier,
// ieSourceTransportPort, ieIngressVRFID) — natlog_ipfix.go.
const (
	ieOctetDeltaCount          = 1
	iePacketDeltaCount         = 2
	ieIPClassOfService         = 5
	ieTCPControlBits           = 6
	ieIngressInterface         = 10
	ieDestinationTransportPort = 11
	ieDestinationIPv4Address   = 12
	ieEgressInterface          = 14
	ieIPNextHopIPv4Address     = 15
	ieBGPSourceASNumber        = 16
	ieBGPDestinationASNumber   = 17
	ieSourceIPv6Address        = 27
	ieDestinationIPv6Address   = 28
	ieIPNextHopIPv6Address     = 62
	ieInterfaceName            = 82
	ieApplicationName          = 96
	ieFirewallEvent            = 233
	ieFlowEndReason            = 136
	ieFlowStartMilliseconds    = 152
	ieFlowEndMilliseconds      = 153
)

// Template IDs, pinned: they are part of the interface a collector is
// configured against, so they may not drift between releases. 320/321 were
// the bidirectional records of the first release; the unidirectional record
// with interfaces, next hop, TCP flags and AS numbers is a different layout,
// so it has different IDs rather than a silently changed meaning.
const (
	flowTemplateV4 = 324
	flowTemplateV6 = 325
	// flowTemplateIfNames is the options template mapping our interface
	// index (the value in ingressInterface/egressInterface) to its name, so a
	// collector shows "eth0.100" and not "7".
	flowTemplateIfNames = 326
	// flowAppNameMax bounds the application-name payload a record reserves.
	// Names are short ("BitTorrent", "Office365"); this is slack, not a target.
	flowAppNameMax = 64
	// flowIfNameLen is the fixed width of interfaceName in the options
	// record. Fixed, not variable: NetFlow v9 has no variable-length fields
	// and the two formats share one template list.
	flowIfNameLen = 32
)

// flowTemplates is the record layout, one template per family plus the
// interface-name options template. The field order is what writeRecord
// writes; the two are kept adjacent so they cannot drift.
//
// A record is ONE DIRECTION of a flow (packets from src to dst), the form
// every collector sums and displays correctly; the writer emits the reply
// direction as a second record with the addresses, ports, interfaces and AS
// numbers swapped. tcpControlBits is the 16-bit form (RFC 7125).
func flowTemplates() (v4, v6, ifNames ipfix.Template) {
	common := func(srcIE, dstIE, nhIE uint16, addrLen uint16) []ipfix.Field {
		return []ipfix.Field{
			{ID: ieFlowStartMilliseconds, Length: 8},
			{ID: ieFlowEndMilliseconds, Length: 8},
			{ID: srcIE, Length: addrLen},
			{ID: dstIE, Length: addrLen},
			{ID: ieSourceTransportPort, Length: 2},
			{ID: ieDestinationTransportPort, Length: 2},
			{ID: ieProtocolIdentifier, Length: 1},
			{ID: ieIngressInterface, Length: 4},
			{ID: ieEgressInterface, Length: 4},
			{ID: nhIE, Length: addrLen},
			{ID: ieIngressVRFID, Length: 4},
			{ID: iePacketDeltaCount, Length: 8},
			{ID: ieOctetDeltaCount, Length: 8},
			{ID: ieTCPControlBits, Length: 2},
			{ID: ieIPClassOfService, Length: 1},
			{ID: ieBGPSourceASNumber, Length: 4},
			{ID: ieBGPDestinationASNumber, Length: 4},
			{ID: ieFlowEndReason, Length: 1},
			{ID: ieFirewallEvent, Length: 1},
			{ID: ieApplicationName, Length: ipfix.VarLen},
		}
	}
	v4 = ipfix.Template{ID: flowTemplateV4,
		Fields: common(ieSourceIPv4Address, ieDestinationIPv4Address, ieIPNextHopIPv4Address, 4), MaxVarOctets: flowAppNameMax}
	v6 = ipfix.Template{ID: flowTemplateV6,
		Fields: common(ieSourceIPv6Address, ieDestinationIPv6Address, ieIPNextHopIPv6Address, 16), MaxVarOctets: flowAppNameMax}
	ifNames = ipfix.Template{ID: flowTemplateIfNames,
		Fields: []ipfix.Field{
			{ID: ieIngressInterface, Length: 4},
			{ID: ieInterfaceName, Length: flowIfNameLen},
		},
		ScopeFields: 1,
	}
	return v4, v6, ifNames
}

// flowRecordEgress is what the FIB and the geo table add to an event at
// export time, resolved on the control plane rather than stored per flow:
// the egress interface and next hop in each direction, and the AS of each
// address. Zero where nothing is known (no route, no ASN database).
type flowRecordEgress struct {
	fwd, rev       dataplane.FlowEgress
	srcASN, dstASN uint32
}

// flowResolveChunk bounds the FIB lookups one worker-0 mailbox call does. A
// drain of thousands of records is chunked so no single call keeps the
// worker from its queues for longer than a few microseconds.
const flowResolveChunk = 256

// IANA firewallEvent values (RFC 5102 / IANA registry).
const (
	fwEventFlowDeleted = 2 // the flow ended normally
	fwEventFlowDenied  = 3 // policy denied it
)

// flowExportDrainInterval is the drain cadence; the interim walk's pace is
// derived from it (interimStep).
const flowExportDrainInterval = 250 * time.Millisecond

type flowExporter struct {
	stop chan struct{}
	wg   sync.WaitGroup
	r    *Runner // FIB, geo table, interface names and the flow table

	// exp is the buffer the datapath writes into. It, and the export sidecar
	// behind it, are attached once at build: the workers read both as plain
	// pointers, so a live change keeps them and replaces everything else.
	exp *dataplane.FlowExporter
	reg *dataplane.AppRegistry

	// The configuration-derived part, replaced as a whole by SetFlows. mu
	// guards it against stats() readers; the drain goroutine is stopped
	// across a replacement, so it reads without the lock.
	mu        sync.Mutex
	sinks     []*flowSink
	activeSec int
	tmplEvery time.Duration
	ifKey     string // the export interface list, to notice it changing

	egress []flowRecordEgress // per drained event, reused across drains

	// The interim walk: its cursor, and its unspent credit in slot-ticks
	// (the NAT log's pacing, natlog.go interimStep).
	cur        dataplane.FlowInterimCursor
	interimAcc int

	records atomic.Uint64 // records written to the sinks, both directions
	// teach is set by a test inject: its record is preceded by the templates
	// on every sink, so a collector started after the router decodes it
	// rather than waiting out the template interval.
	teach   atomic.Bool
	interim atomic.Uint64 // interim records the walk emitted
}

// buildFlowExport wires the exporter for this config, or returns nil when no
// collector is configured. The drain loop is started separately (start),
// once the interfaces exist.
func (r *Runner) buildFlowExport(cfg *config.Config) (*flowExporter, error) {
	f := cfg.System.Flows
	if f == nil || f.Export == nil || len(f.Export.Collectors) == 0 {
		return nil, nil
	}
	fe := &flowExporter{
		stop: make(chan struct{}),
		r:    r,
		exp:  dataplane.NewFlowExporter(f.Export.QueueDepth),
		reg:  r.dpi.Registry(),
	}
	fe.configure(f.Export)
	return fe, nil
}

// udpEgress is the dataplane as the senders' second way out, or nil for an
// exporter built without a runner (tests): a nil *Runner in the interface
// would not be nil.
func (e *flowExporter) udpEgress() udpEgress {
	if e.r == nil {
		return nil
	}
	return e.r
}

// configure installs the configuration-derived part, keeping the sinks of
// collectors that did not change. Not for a running drain loop: SetFlows
// stops it first. The sinks it retired are returned for closing.
func (e *flowExporter) configure(x *config.FlowExportConfig) (retired []*flowSink) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sinks, retired = buildFlowSinks(x, e.sinks, e.udpEgress())
	e.activeSec = x.EffectiveActiveTimeout()
	e.tmplEvery = time.Duration(x.EffectiveTemplateInterval()) * time.Second
	e.ifKey = flowIfKey(x)
	return retired
}

// flowIfKey is the export interface list in a comparable form.
func flowIfKey(x *config.FlowExportConfig) string {
	names := append([]string(nil), x.Interfaces...)
	sort.Strings(names)
	return strings.Join(names, ",")
}

// start runs the drain loop.
func (e *flowExporter) start() {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		drain := time.NewTicker(flowExportDrainInterval)
		defer drain.Stop()
		tmpl := time.NewTicker(e.tmplEvery)
		defer tmpl.Stop()
		buf := make([]dataplane.FlowRecordEvent, 0, 512)
		e.sendTemplates()
		for {
			select {
			case <-e.stop:
				e.drainOnce(buf) // a clean shutdown does not discard records
				return
			case <-tmpl.C:
				e.sendTemplates()
			case <-drain.C:
				buf = e.interimStep(buf)
				buf = e.drainOnce(buf)
			}
		}
	}()
}

// stopLoop stops the drain goroutine, which drains what it has first. The
// sinks stay open: this is the first half of both close and a replacement.
func (e *flowExporter) stopLoop() {
	close(e.stop)
	e.wg.Wait()
}

func (e *flowExporter) close() {
	if e == nil {
		return
	}
	e.stopLoop()
	for _, s := range e.sinks {
		s.close()
	}
}

// SetFlows applies a live `system flows` change: tracking switched on or off,
// the idle timeouts, and the export block's collectors, active timeout,
// template interval and interface list. What it does NOT do is attach or
// detach the export buffer and its sidecar, or resize either, or resize the
// table: the workers read those lock-free, so the changes that need them
// (export appearing or disappearing, queue-depth, max-flows on a table in
// use) restart the ports (diffFlows).
//
// `flows { enable; }` is carried by the ACL program (every interface tracks,
// and the classify node is on its arc for it), and the table it needs comes
// and goes with that program, so switching it is an ACL push.
//
// The drain loop is stopped across the swap, so buffered records are sent
// to the collectors as they were before the new set takes over. A collector
// that stays configured keeps its sink: socket, counters and sequence
// numbers carry on, so an edit elsewhere in the block is invisible to it.
func (r *Runner) SetFlows(cfg *config.Config) error {
	if cfg.System.Flows.Tracking() != r.aclTrackFlows ||
		flowShapeOf(cfg).enabled != (r.flows.Load() != nil) {
		if err := r.SetACL(cfg); err != nil {
			return err
		}
	}
	if h := r.flows.Load(); h != nil {
		h.SetTimeouts(flowTimeoutsOf(cfg))
	}
	e := r.flowExport
	f := cfg.System.Flows
	if e == nil || f == nil || f.Export == nil {
		return nil
	}
	e.stopLoop()
	oldKey := e.ifKey
	for _, s := range e.configure(f.Export) {
		s.close()
	}
	e.stop = make(chan struct{})
	e.start()
	if e.ifKey != oldKey {
		// The interface list is the ACL program's track-all set.
		return r.SetACL(cfg)
	}
	return nil
}

// sendTemplates teaches (or re-teaches) every collector the record layouts
// and the interface-name table.
func (e *flowExporter) sendTemplates() {
	names := e.ifNameTable()
	for _, s := range e.sinks {
		s.templates(names)
	}
}

func (e *flowExporter) sendTemplatesTo(s *flowSink) { s.templates(e.ifNameTable()) }

func (e *flowExporter) ifNameTable() []flowIfName {
	byID := e.r.IfNames()
	names := make([]flowIfName, 0, len(byID))
	for id, name := range byID {
		names = append(names, flowIfName{id: id, name: name})
	}
	// A stable wire order, so two exports of one config compare equal.
	sort.Slice(names, func(i, j int) bool { return names[i].id < names[j].id })
	return names
}

// drainOnce moves buffered records to every sink: two unidirectional
// records per event, the reply direction only when it carried anything.
func (e *flowExporter) drainOnce(buf []dataplane.FlowRecordEvent) []dataplane.FlowRecordEvent {
	buf = e.exp.Drain(buf)
	if len(buf) == 0 {
		return buf
	}
	e.resolve(buf)
	// A collector that refused a datagram may be one that restarted, and a
	// restarted collector has no templates: it would drop every record
	// until the next interval. Teach it again before these records. A test
	// inject teaches every collector, whatever its state.
	teach := e.teach.Swap(false)
	for _, s := range e.sinks {
		if teach || s.templatesDue() {
			e.sendTemplatesTo(s)
		}
	}
	var n uint64
	for i := range buf {
		ev := &buf[i]
		eg := &e.egress[i]
		// The application NAME, not any classifier's number: a collector
		// joins on something stable across engine upgrades, and nDPI's
		// numbering never leaves internal/ndpi.
		app := ""
		if e.reg != nil && ev.App != dataplane.AppUnknown {
			app = e.reg.Name(ev.App)
		}
		for _, s := range e.sinks {
			s.record(ev, eg, false, app)
			if ev.RevPackets != 0 {
				s.record(ev, eg, true, app)
			}
		}
		n++
		if ev.RevPackets != 0 {
			n++
		}
	}
	for _, s := range e.sinks {
		s.flush()
	}
	e.records.Add(n)
	return buf
}

// interimStep walks a slice of the flow table, sized so a full pass takes
// half the active timeout: a flow's interim record then lands between one
// and one-and-a-half timeouts after its previous one, never later. The
// unit paced is SLOTS (InterimSlots — the slab's high-water mark, which
// counts free slots and never shrinks), so the walk's cost is bounded by
// the table's size, not by how many flows happen to be old. Over-walking
// costs only checks: a flow emits at most once per active timeout however
// often it is visited.
//
// The credit arithmetic is the NAT log's (natlog.go): ticks are derived
// from the drain interval rather than assumed, and a tick's fractional
// share of the table is banked rather than rounded up, so a small table is
// not walked whole every tick.
func (e *flowExporter) interimStep(buf []dataplane.FlowRecordEvent) []dataplane.FlowRecordEvent {
	h := e.r.flows.Load()
	if h == nil {
		return buf
	}
	budget := interimBudget(&e.interimAcc, h.InterimSlots(), e.activeSec)
	if budget < 1 {
		return buf
	}
	// Chunked with a drain between chunks: a tick's share of a large table
	// can be more records than the buffer holds, and emitting them all
	// before the drain would drop exactly the records the walk exists to
	// produce.
	chunk := e.exp.InterimChunk()
	now := time.Now().Unix()
	for budget > 0 {
		n := min(budget, chunk)
		e.interim.Add(uint64(h.ExportInterim(&e.cur, n, uint32(e.activeSec), now)))
		budget -= n
		if budget > 0 {
			buf = e.drainOnce(buf)
		}
	}
	return buf
}

// interimBudget is how many slots this tick may walk so that a pass over
// `total` slots takes activeSec/2 seconds of drain ticks, carrying the
// fractional remainder in acc. Pure, so the pacing is testable without a
// table.
func interimBudget(acc *int, total, activeSec int) int {
	if total <= 0 {
		return 0
	}
	perSec := int(time.Second / flowExportDrainInterval)
	if perSec < 1 {
		perSec = 1
	}
	ticks := activeSec / 2 * perSec
	if ticks < 1 {
		ticks = 1
	}
	*acc += total
	budget := *acc / ticks
	*acc %= ticks
	return budget
}

// resolve fills e.egress for every event in buf: the FIB's answer for each
// destination, read on worker 0 between its packet batches (the FIB is
// worker-owned and readable nowhere else), in bounded chunks; and the AS of
// each address from the geo table, which is an immutable snapshot readable
// from any goroutine.
func (e *flowExporter) resolve(buf []dataplane.FlowRecordEvent) {
	if cap(e.egress) < len(buf) {
		e.egress = make([]flowRecordEgress, len(buf))
	}
	e.egress = e.egress[:len(buf)]
	for i := range e.egress {
		e.egress[i] = flowRecordEgress{}
	}
	for lo := 0; lo < len(buf); lo += flowResolveChunk {
		hi := min(lo+flowResolveChunk, len(buf))
		e.r.execWorker0(func(dp *dataplane.Dataplane) {
			for i := lo; i < hi; i++ {
				ev, eg := &buf[i], &e.egress[i]
				fib := dataplane.FibID(ev.Scope)
				if ev.V6 {
					eg.fwd = dp.ResolveEgress6(fib, dataplane.IP6(ev.Dst))
					eg.rev = dp.ResolveEgress6(fib, dataplane.IP6(ev.Src))
				} else {
					eg.fwd = dp.ResolveEgress4(fib, be4(ev.Dst))
					eg.rev = dp.ResolveEgress4(fib, be4(ev.Src))
				}
			}
		})
	}
	var geo *dataplane.GeoTable
	if g := e.r.Geo(); g != nil {
		geo = g.table
	}
	if geo == nil {
		return
	}
	for i := range buf {
		ev, eg := &buf[i], &e.egress[i]
		if ev.V6 {
			src, dst := dataplane.IP6(ev.Src), dataplane.IP6(ev.Dst)
			eg.srcASN, eg.dstASN = geo.ASNOf6(&src), geo.ASNOf6(&dst)
		} else {
			eg.srcASN, eg.dstASN = geo.ASNOf4(be4(ev.Src)), geo.ASNOf4(be4(ev.Dst))
		}
	}
}

// writeFlowRecord writes the fixed fields of one direction of ev in
// flowTemplates' field order — everything but the application name, which
// each sink writes in its own format's way. rev selects the reply direction:
// everything directional is swapped, so the reply record reads as a flow
// from the responder to the initiator.
func writeFlowRecord(w flowRecordWriter, ev *dataplane.FlowRecordEvent, eg *flowRecordEgress, rev bool) {
	src, dst := ev.Src, ev.Dst
	sport, dport := ev.SrcPort, ev.DstPort
	inIf, out := uint32(ev.InIf), uint32(eg.fwd.IfID)
	nh := eg.fwd
	pkts, bytes := ev.Packets, ev.Bytes
	flags := uint16(ev.TCPFlagsFwd)
	srcASN, dstASN := eg.srcASN, eg.dstASN
	if rev {
		src, dst = dst, src
		sport, dport = dport, sport
		inIf, out = out, inIf
		nh = eg.rev
		pkts, bytes = ev.RevPackets, ev.RevBytes
		flags = uint16(ev.TCPFlagsRev)
		srcASN, dstASN = dstASN, srcASN
	}
	w.U64(ev.StartMilli)
	w.U64(ev.EndMilli)
	if ev.V6 {
		w.Bytes16(src)
		w.Bytes16(dst)
	} else {
		w.U32(be4(src))
		w.U32(be4(dst))
	}
	w.U16(sport)
	w.U16(dport)
	w.U8(ev.Proto)
	w.U32(inIf)
	w.U32(out)
	if ev.V6 {
		w.Bytes16(nh.NextHop6)
	} else {
		w.U32(nh.NextHop4)
	}
	w.U32(ev.Scope)
	w.U64(pkts)
	w.U64(bytes)
	w.U16(flags)
	w.U8(ev.ToS)
	w.U32(srcASN)
	w.U32(dstASN)
	w.U8(ev.Reason)
	fw := uint8(fwEventFlowDeleted)
	if ev.Denied {
		fw = fwEventFlowDenied
	}
	w.U8(fw)
}

// be4 takes the IPv4 address out of a 16-byte event field.
func be4(a [16]byte) uint32 {
	return uint32(a[12])<<24 | uint32(a[13])<<16 | uint32(a[14])<<8 | uint32(a[15])
}

// InjectFlowExportEvent pushes a synthetic record through the real pipeline,
// for `teractl test flows export`: the operator's way to see a collector
// receive something without waiting for a flow to end. Documentation
// addresses, so it cannot be mistaken for traffic. Returns false when export
// is not configured.
func (r *Runner) InjectFlowExportEvent() bool {
	e := r.flowExport
	if e == nil {
		return false
	}
	now := uint64(time.Now().UnixMilli())
	ev := dataplane.FlowRecordEvent{
		SrcPort: 12345, DstPort: 443, Proto: 6,
		StartMilli: now - 1000, EndMilli: now,
		Packets: 1, Bytes: 64,
		Reason: dataplane.FlowEndForced,
	}
	copy(ev.Src[12:], []byte{192, 0, 2, 1})    // TEST-NET-1
	copy(ev.Dst[12:], []byte{198, 51, 100, 1}) // TEST-NET-2
	e.teach.Store(true)
	e.exp.EmitForTest(ev)
	return true
}

// FlowExportStats is the exporter's health, for `show flows` and metrics.
type FlowExportStats struct {
	Enabled       bool
	Collectors    []flowSinkStats
	ActiveTimeout int
	Records       uint64 // records written, both directions
	Interim       uint64 // of which interim (active-timeout) records
	dataplane.FlowExportStats
}

func (r *Runner) FlowExportStats() FlowExportStats {
	e := r.flowExport
	if e == nil {
		return FlowExportStats{}
	}
	e.mu.Lock()
	cols := make([]flowSinkStats, 0, len(e.sinks))
	for _, s := range e.sinks {
		cols = append(cols, s.stats())
	}
	active := e.activeSec
	e.mu.Unlock()
	return FlowExportStats{
		Enabled: true, Collectors: cols, ActiveTimeout: active,
		Records: e.records.Load(), Interim: e.interim.Load(),
		FlowExportStats: e.exp.Stats(),
	}
}
