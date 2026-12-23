package dataplane

import "net/netip"

// FlowHandle is the control plane's view of flow tracking — the CGStoreHandle
// pattern, so package internals stay unexported while the runner and API own
// the lifecycle.
//
// It carries BOTH families. One handle, one set of operations, one operator
// surface: `show flows` lists v4 and v6 together, `clear flows` clears both,
// and a filter naming an address simply misses the other family's table. The
// two tables are separate instantiations of one implementation, not two
// subsystems.
type FlowHandle struct {
	ft  *flowTable
	ft6 *flowTable6
}

// NewFlowTable builds both families' tables. capacity 0 means the default;
// the v6 table is sized at a quarter of the v4 one (v6 flow counts on real
// edges run well below v4 and its records are 88 bytes rather than 64), with a
// floor so a small configured capacity still leaves v6 usable.
func NewFlowTable(capacity uint32, nowUnix int64) *FlowHandle {
	if capacity == 0 {
		capacity = flowDefaultMax
	}
	cap6 := capacity / 4
	if cap6 < 1024 {
		cap6 = 1024
	}
	return &FlowHandle{
		ft:  newFlowTable(capacity, nowUnix),
		ft6: newFlowTable6(cap6, nowUnix),
	}
}

// FlowTimeoutSpec retunes idle timeouts in seconds; a zero field restores that
// class's built-in default (the NATTimeoutSet convention).
type FlowTimeoutSpec struct {
	TCPEstablished, TCPTransitory, TCPClosed, UDP, ICMP uint32
}

func (h *FlowHandle) SetTimeouts(t FlowTimeoutSpec) {
	h.ft6.setTimeouts(flowTimeouts{
		tcpEstablished: t.TCPEstablished,
		tcpTransitory:  t.TCPTransitory,
		tcpClosed:      t.TCPClosed,
		udp:            t.UDP,
		icmp:           t.ICMP,
	})
	h.ft.setTimeouts(flowTimeouts{
		tcpEstablished: t.TCPEstablished,
		tcpTransitory:  t.TCPTransitory,
		tcpClosed:      t.TCPClosed,
		udp:            t.UDP,
		icmp:           t.ICMP,
	})
}

// SweepBudget advances the datapath's opportunistic cursor for both families
// (test support; the node drives this per vector).
func (h *FlowHandle) SweepBudget(nowUnix int64) int {
	return h.ft.sweepBudget(nowUnix) + h.ft6.sweepBudget(nowUnix)
}

// SweepControlPlane advances the guaranteed-progress expiry cursor, both
// families.
func (h *FlowHandle) SweepControlPlane(nowUnix int64) int {
	return h.ft.sweepControlPlane(nowUnix) + h.ft6.sweepControlPlane(nowUnix)
}

// VerifyLive checks only the invariants provable while traffic runs, both
// families (flow_verify.go).
func (h *FlowHandle) VerifyLive() []FlowViolation {
	out := h.ft.VerifyLive()
	for _, v := range h.ft6.VerifyLive() {
		v.Check = "v6/" + v.Check
		out = append(out, v)
	}
	return out
}

// Verify walks every invariant in both tables (flow_verify.go). Violations
// from the v6 table are tagged so a report names the family.
func (h *FlowHandle) Verify() []FlowViolation {
	out := h.ft.Verify()
	for _, v := range h.ft6.Verify() {
		v.Check = "v6/" + v.Check
		out = append(out, v)
	}
	return out
}

// FlowStats summarizes the table without materializing it — the
// NATStoreStats convention, so `show flows` and /metrics never walk a million
// records to print a count.
type FlowStats struct {
	Active                  int
	Created, Expired        uint64
	Cleared, Full, Collide  uint64
	TCP, UDP, ICMP, Other   int64
	IndexUsed, IndexEntries int
	Capacity                int
	// Per-family live counts, so an operator can see at a glance that IPv6 is
	// actually being tracked rather than silently absent.
	V4Active, V6Active int
}

func (h *FlowHandle) Stats() FlowStats {
	a := tableStats(h.ft)
	b := tableStats(h.ft6)
	return FlowStats{
		Active: a.Active + b.Active, Created: a.Created + b.Created,
		Expired: a.Expired + b.Expired, Cleared: a.Cleared + b.Cleared,
		Full: a.Full + b.Full, Collide: a.Collide + b.Collide,
		TCP: a.TCP + b.TCP, UDP: a.UDP + b.UDP,
		ICMP: a.ICMP + b.ICMP, Other: a.Other + b.Other,
		IndexUsed: a.IndexUsed + b.IndexUsed, IndexEntries: a.IndexEntries + b.IndexEntries,
		Capacity: a.Capacity + b.Capacity,
		V4Active: a.Active, V6Active: b.Active,
	}
}

func tableStats[A flowAddr[A]](ft *flowTableG[A]) FlowStats {
	used, capacity := ft.index.stats()
	return FlowStats{
		Active:       ft.active(),
		Created:      ft.created.Load(),
		Expired:      ft.expired.Load(),
		Cleared:      ft.cleared.Load(),
		Full:         ft.full.Load(),
		Collide:      ft.collide.Load(),
		TCP:          ft.tcpN.Load(),
		UDP:          ft.udpN.Load(),
		ICMP:         ft.icmpN.Load(),
		Other:        ft.otherN.Load(),
		IndexUsed:    used,
		IndexEntries: capacity,
		Capacity:     int(ft.slab.limit),
	}
}

// FlowInfo is one flow, rendered for the CLI and REST.
type FlowInfo struct {
	Proto     uint8
	Src, Dst  netip.Addr
	SrcPort   uint16
	DstPort   uint16
	Scope     uint32
	State     string // how far the transport has come (flowStateName)
	Admission string // what the filters make of it (flowAdmissionName)
	Packets   uint32
	Bytes     uint64
	AgeSec    uint32
	IdleSec   uint32
	SeenReply bool

	// Classification (M3). App is the Teraplane AppID; AppState is one of
	// "", "classifying", "classified", "unknown".
	App      AppID
	Master   AppID
	AppState string
	FedPkts  uint8

	// Path is the flow's Intent-Based Forwarding decision (forwarding.go):
	// "" when the feature is not in play, "fib" for normal routing, "drop", or
	// the member id it was assigned. The runner turns the id into the member's
	// name — this is the answer to "why did this flow go there".
	Path     string
	PathMemb uint16
}

// FlowFilter narrows a listing. Zero fields are wildcards. Limit bounds the
// returned slice; the walk still counts every match, so a truncated page still
// reports an exact total (the NAT sessions convention, server.go:533).
type FlowFilter struct {
	Src, Dst netip.Addr
	Port     uint16
	Proto    uint8
	// Family narrows to one address family: 4, 6, or 0 for both. An address
	// filter already implies its family; this is for "show me IPv6" with no
	// address in hand.
	Family int
	Limit  int
}

// Snapshot walks BOTH families and returns the matching flows plus the total
// that matched. It takes each shard's read lock in turn, never all at once.
// A filter naming an address simply misses the family it does not belong to,
// so one filter serves both tables with no family selector.
func (h *FlowHandle) Snapshot(f FlowFilter, nowUnix int64) (out []FlowInfo, matched int) {
	out, matched = snapshotTable(h.ft, f, nowUnix, out, 0)
	return snapshotTable(h.ft6, f, nowUnix, out, matched)
}

func snapshotTable[A flowAddr[A]](ft *flowTableG[A], f FlowFilter, nowUnix int64,
	out []FlowInfo, matched int) ([]FlowInfo, int) {
	var zero A
	want, famOK := zero.make(f.Src, f.Dst)
	if !famOK {
		return out, matched // the filter names the other family's addresses
	}
	if f.Family != 0 && f.Family != tableFamily(zero) {
		return out, matched
	}
	nowSec := ft.nowSec(nowUnix)
	hw := ft.slab.highWater()
	for idx := uint32(0); idx < hw; idx++ {
		rec := ft.slab.at(idx)
		st := rec.state.Load()
		if st&flowStPublished == 0 || st&flowStDying != 0 {
			continue
		}
		if f.Src.IsValid() && rec.addrs.srcAddr() != want.srcAddr() {
			continue
		}
		if f.Dst.IsValid() && rec.addrs.dstAddr() != want.dstAddr() {
			continue
		}
		if f.Proto != 0 && f.Proto != uint8(st>>flowStProtoSh) {
			continue
		}
		if f.Port != 0 && f.Port != rec.srcP && f.Port != rec.dstP {
			continue
		}
		matched++
		if f.Limit > 0 && len(out) >= f.Limit {
			continue
		}
		last := rec.lastSeen.Load()
		idle := uint32(0)
		if nowSec > last {
			idle = nowSec - last
		}
		age := uint32(0)
		if nowSec > rec.created {
			age = nowSec - rec.created
		}
		aw := rec.app.Load()
		path, pathMemb := "", uint16(0)
		// .decision(): the stored word carries the app-bound flag in its top
		// bit (forwarding.go), and a member id read without stripping it is a
		// member that does not exist. The type makes that unskippable.
		switch d := rec.fwdDecision().decision(); {
		case d == fwdUseFIB || d == fwdUseFallbackFIB:
			path = "fib"
		case d == fwdUseDrop:
			path = "drop"
		case d >= fwdMemberBase:
			path, pathMemb = "member", d
		}
		out = append(out, FlowInfo{
			Path:      path,
			PathMemb:  pathMemb,
			App:       appOf(aw),
			Master:    masterOf(aw),
			AppState:  cstateName(cstateOf(aw)),
			FedPkts:   fedOf(aw),
			Proto:     uint8(st >> flowStProtoSh),
			Src:       rec.addrs.srcAddr(),
			Dst:       rec.addrs.dstAddr(),
			SrcPort:   rec.srcP,
			DstPort:   rec.dstP,
			Scope:     rec.scope,
			State:     flowStateName(st),
			Admission: flowAdmissionName(st),
			Packets:   rec.pkts.Load(),
			Bytes:     rec.bytes.Load(),
			AgeSec:    age,
			IdleSec:   idle,
			SeenReply: st&flowStSeenReply != 0,
		})
	}
	return out, matched
}

// flowStateName renders a record's state for display. TCP reports its coarse
// connection state; everything else reports whether a reply has been seen,
// which is the only state those protocols have.
func flowStateName(st uint32) string {
	if uint8(st>>flowStProtoSh) == flowProtoTCP {
		switch st & 7 {
		case flowTCPSynSent:
			return "syn-sent"
		case flowTCPEstablished:
			return "established"
		case flowTCPClosing:
			return "closing"
		case flowTCPClosed:
			return "closed"
		}
		return "new"
	}
	if st&flowStSeenReply != 0 {
		return "established"
	}
	return "new"
}

// flowAdmissionName renders what a `state` term makes of the conversation's
// packets, from the same state word as flowStateName. "observed": the router has
// a record, and no packet has passed the forwarding filters yet, so each is new
// (or invalid). "admitted": they are established. "pickup": a TCP connection
// that was admitted in its middle; it is established, and a SYN on it is new.
func flowAdmissionName(st uint32) string {
	switch {
	case st&flowStAdmitted == 0:
		return "observed"
	case uint8(st>>flowStProtoSh) == flowProtoTCP && st&flowStSynAdmitted == 0:
		return "pickup"
	}
	return "admitted"
}

// Clear reclaims flows matching the filter in BOTH families, through the
// ordinary sweep path. A zero filter clears everything.
func (h *FlowHandle) Clear(f FlowFilter, nowUnix int64) int {
	return clearTable(h.ft, f, nowUnix) + clearTable(h.ft6, f, nowUnix)
}

func clearTable[A flowAddr[A]](ft *flowTableG[A], f FlowFilter, nowUnix int64) int {
	var zero A
	want, famOK := zero.make(f.Src, f.Dst)
	if !famOK {
		return 0
	}
	if f.Family != 0 && f.Family != tableFamily(zero) {
		return 0
	}
	return ft.clear(nowUnix, func(rec *flowRecG[A]) bool {
		st := rec.state.Load()
		if f.Proto != 0 && f.Proto != uint8(st>>flowStProtoSh) {
			return false
		}
		if f.Src.IsValid() && rec.addrs.srcAddr() != want.srcAddr() {
			return false
		}
		if f.Dst.IsValid() && rec.addrs.dstAddr() != want.dstAddr() {
			return false
		}
		if f.Port != 0 && f.Port != rec.srcP && f.Port != rec.dstP {
			return false
		}
		return true
	})
}

// SetExporter attaches (or clears) the flow-export buffer for both families,
// and with it the export sidecar (flowExpSide) each table needs to produce
// per-direction records. Called only while no worker is forwarding — at
// build and at a port restart — which is what lets the packet path read
// both as plain pointers.
func (h *FlowHandle) SetExporter(e *FlowExporter) {
	setExporter(h.ft, e)
	setExporter(h.ft6, e)
}

func setExporter[A flowAddr[A]](ft *flowTableG[A], e *FlowExporter) {
	ft.exporter = e
	switch {
	case e == nil:
		ft.exp = nil
	case ft.exp == nil:
		x := &flowExpSlab{side: make([]flowExpSide, ft.slab.limit)}
		// The flows that are there already (expFiled).
		ft.index.walkEntries(func(idx uint32, rev bool) {
			if !rev {
				x.at(idx).fwdHash.Store(ft.index.key.keyOf(ft.at(idx), false).hash())
			}
		})
		ft.exp = x
	}
}

// ExportInterim walks up to step slots (both families together) from the
// walk's cursor and emits an interim record (FlowEndActive) for every live
// flow whose last record — or birth — is at least activeSec old.
// Control-plane only, paced by the exporter's drain loop; the return value
// is how many records were emitted. The cursor wraps, so a full pass over the table takes
// InterimSlots()/step calls.
func (h *FlowHandle) ExportInterim(cur *FlowInterimCursor, step int, activeSec uint32, nowUnix int64) int {
	// step is split between the families by slab size, so both complete a
	// pass in the same number of calls; a family with any slots at all gets
	// at least one so a small table beside a huge one is not starved.
	hw4, hw6 := int(h.ft.slab.highWater()), int(h.ft6.slab.highWater())
	step4, step6 := 0, 0
	if hw4+hw6 > 0 {
		step4 = step * hw4 / (hw4 + hw6)
		step6 = step - step4
		if hw4 > 0 && step4 == 0 {
			step4 = 1
		}
		if hw6 > 0 && step6 == 0 {
			step6 = 1
		}
	}
	n := exportInterim(h.ft, &cur.idx4, step4, activeSec, nowUnix)
	return n + exportInterim(h.ft6, &cur.idx6, step6, activeSec, nowUnix)
}

// FlowInterimCursor is the interim walk's position in each table.
type FlowInterimCursor struct{ idx4, idx6 uint32 }

// InterimSlots is the number of slots one full interim pass visits: the
// high-water mark of both families' slabs. It counts free slots too and never
// shrinks, which is what a pacer wants — the cost of a pass, not the number
// of live flows.
func (h *FlowHandle) InterimSlots() int {
	return int(h.ft.slab.highWater()) + int(h.ft6.slab.highWater())
}

func exportInterim[A flowAddr[A]](ft *flowTableG[A], cur *uint32, step int, activeSec uint32, nowUnix int64) int {
	e, x := ft.exporter, ft.exp
	if e == nil || x == nil || step <= 0 {
		return 0
	}
	hw := ft.slab.highWater()
	if hw == 0 {
		return 0
	}
	nowSec := ft.nowSec(nowUnix)
	emitted := 0
	for i := 0; i < step; i++ {
		if *cur >= hw {
			*cur = 0
		}
		idx := *cur
		*cur++
		side := x.at(idx)
		if last := side.lastExport.Load(); last != 0 && (nowSec < last || nowSec-last < activeSec) {
			continue // not due, by the walk's own note: no need to look closer
		}
		// Whose is this slot? The index says so, not the record: it may be
		// free, or a record that its creator is still making and may take
		// back, with a packet counted on it already (createInit). An entry
		// seen under its shard's lock proves that the record is allocated and
		// that no claim has begun, and neither can change while the read lock
		// is held, because a claim takes the entry out first and needs the
		// write lock. A hash that belongs to an earlier record finds nothing.
		// Nor does the 0 of a cleared slot, which is no sentinel: a key can hash
		// to 0, and its record is found by it.
		h := side.fwdHash.Load()
		sh := ft.index.shardFor(h)
		sh.mu.RLock()
		if !ft.index.presentLocked(sh, h, idx, false, h&sh.mask) {
			sh.mu.RUnlock()
			continue
		}
		f := ft.at(idx)
		since := side.lastExport.Load() // of this record, now that it is known to be one
		if since == 0 {
			since = f.created
		}
		last := f.lastSeen.Load()
		if f.wheelSlot == idxNil || // not finished
			nowSec < since || nowSec-since < activeSec ||
			// Only a flow that is actually ACTIVE: one with a packet inside
			// the last activeSec. An idle one is the idle timeout's to report,
			// with a proper end reason, and it will, since whatever it
			// carried is still unreported. Without this every one-packet DNS
			// query became an "active timeout" record at 60 s (its idle
			// timeout is 300) and then died silently, the final having nothing
			// left to say.
			nowSec < last || nowSec-last >= activeSec {
			sh.mu.RUnlock()
			continue
		}
		ev := flowRecordOf(ft, f, idx, FlowEndActive)
		sh.mu.RUnlock()
		if ev.Packets == 0 && ev.RevPackets == 0 {
			continue // idle since the last record: nothing to say yet
		}
		// The buffer is picked by the copy, not by the record: without the lock
		// that slot can be another conversation's.
		e.emit(ev.Scope^uint32(ev.SrcPort), ev)
		emitted++
	}
	return emitted
}

// Table/Table6 are the datapath-side values the workers are programmed with.
func (h *FlowHandle) Table() *flowTable   { return h.ft }
func (h *FlowHandle) Table6() *flowTable6 { return h.ft6 }

// InitFlowsFromHandle programs a worker with the shared table, or with none
// (nil). Called through the mailbox, like every other dataplane programming
// call: at start, and again by a live commit that is the first to need a
// table or the last (the runner's execWithFlows). The packet path reads the
// pointers afresh for every packet and keeps nothing of a table between
// vectors, so the switch is these two writes.
func (dp *Dataplane) InitFlowsFromHandle(h *FlowHandle) {
	// The cached clock belongs to the table it was stamped for.
	dp.flowSec = 0
	if h == nil {
		dp.flows, dp.flows6 = nil, nil
		return
	}
	dp.flows, dp.flows6 = h.ft, h.ft6
}

// tableFamily reports which IP family an address type serves. The type switch
// resolves at stencil time, so each family's code keeps one arm.
func tableFamily[A flowAddr[A]](zero A) int {
	if _, ok := any(zero).(addr16); ok {
		return 6
	}
	return 4
}

// cstateName renders a classification state for the CLI and REST.
func cstateName(c uint8) string {
	switch c {
	case cstClassifying:
		return "classifying"
	case cstClassified:
		return "classified"
	case cstUnknown:
		return "unknown"
	}
	return ""
}

// AppCount is one application's traffic, aggregated across the flow table.
type AppCount struct {
	App     AppID
	Flows   int
	Packets uint64
	Bytes   uint64
}

// Applications aggregates the table by application. It walks every live flow,
// so it is a control-plane operation — but the walk is the only honest way to
// answer "what is flowing right now" without keeping a per-application counter
// on the packet path, which would be a shared write per packet for a number
// nobody reads at that rate.
//
// Flows still being classified, and flows that finished without a name, are
// reported as their own buckets rather than folded into a total: "we do not
// know yet" and "we will never know" are different operational facts.
func (h *FlowHandle) Applications() (byApp map[AppID]*AppCount, classifying, unknown AppCount) {
	byApp = map[AppID]*AppCount{}
	appsOfTable(h.ft, byApp, &classifying, &unknown)
	appsOfTable(h.ft6, byApp, &classifying, &unknown)
	return byApp, classifying, unknown
}

func appsOfTable[A flowAddr[A]](ft *flowTableG[A], byApp map[AppID]*AppCount, classifying, unknown *AppCount) {
	hw := ft.slab.highWater()
	for idx := uint32(0); idx < hw; idx++ {
		rec := ft.slab.at(idx)
		st := rec.state.Load()
		if st&flowStPublished == 0 || st&flowStDying != 0 {
			continue
		}
		pkts, bytes := uint64(rec.pkts.Load()), rec.bytes.Load()
		aw := rec.app.Load()
		switch cstateOf(aw) {
		case cstClassifying:
			// A flow can be named before classification is FINAL (a DNS query
			// before its response, a TLS SNI before the certificate).
			// Reporting those as "classifying" would mean the router knew what
			// the traffic was and declined to say so; bucket by what is KNOWN.
			if appOf(aw) == AppUnknown && masterOf(aw) == AppUnknown {
				classifying.Flows++
				classifying.Packets += pkts
				classifying.Bytes += bytes
				continue
			}
		case cstUnknown:
			unknown.Flows++
			unknown.Packets += pkts
			unknown.Bytes += bytes
			continue
		case cstNone:
			continue // classification is off; not an application question
		}
		id := appOf(aw)
		if id == AppUnknown {
			id = masterOf(aw) // a known carrying protocol is still an answer
		}
		c := byApp[id]
		if c == nil {
			c = &AppCount{App: id}
			byApp[id] = c
		}
		c.Flows++
		c.Packets += pkts
		c.Bytes += bytes
	}
}
