package dataplane

// Application classification (M3, docs/DESIGN-DPI.md §4.4). OBSERVE ONLY:
// this file learns what a flow is and records it. Nothing here decides
// anything — application terms are M4.
//
// The whole design turns on one ownership rule:
//
//	The classifier state for a flow belongs EXCLUSIVELY to the worker that
//	created the flow. Only that worker allocates it, feeds it, and frees it.
//
// That is what makes a C-heap classifier safe behind a Go dataplane without a
// single lock or a reference count. The flow record merely POINTS at the
// state; a sweeper on another worker reclaiming that flow never touches it,
// and the owner discovers the orphan on its next sweep and frees it. There is
// no path on which one thread frees memory another may still be inside — the
// class of bug that would otherwise be waiting for the first production soak.
//
// The second rule is the one the operator feels:
//
//	Feeding STOPS the moment a flow is classified, gives up, or hits its
//	budget, and never resumes.
//
// A classified flow costs a load of one atomic word (gate G6). M0 measured 55
// ns/packet if we ever fed a classified flow against ~1 µs of classification
// per flow — feeding forever would make DPI the most expensive thing in the
// dataplane instead of a rounding error.

// Classifier is the seam nDPI sits behind (docs/DESIGN-DPI.md §4.4). One
// instance per worker: implementations are NOT required to be thread-safe, and
// nDPI's detection module in particular is not.
//
// Teraplane core never sees an engine's numbering — Catalog is translated into
// AppIDs once at startup, and Verdict carries only AppIDs.
type Classifier interface {
	// Catalog lists every application this classifier can report. Called once
	// per process, before any worker starts.
	Catalog() []AppEntry
	// Bind hands the classifier the registry built from its catalog, so it can
	// translate its own ids on the way out.
	Bind(*AppRegistry)
	// NewFlow allocates per-flow classifier state. The handle is opaque and is
	// only ever passed back to this same Classifier instance.
	NewFlow() ClassifierFlow
	// Feed offers one packet (l3 = the IP header onward) and reports progress.
	Feed(cf ClassifierFlow, l3 []byte, tsMillis uint64, toServer bool, seenHandshake bool) Verdict
	// Giveup ends classification early and returns the best available answer.
	Giveup(cf ClassifierFlow) Verdict
	// Free releases per-flow state. Called exactly once per NewFlow, by the
	// owning worker.
	Free(cf ClassifierFlow)
	// Close releases the classifier itself.
	Close()
}

// ClassifierFlow is an opaque per-flow handle (for nDPI, a C-heap pointer).
type ClassifierFlow uintptr

// Verdict is one classification step's result, in Teraplane terms.
type Verdict struct {
	App      AppID // the specific application, or AppUnknown
	Master   AppID // the carrying protocol (TLS under GitHub); may equal App
	Final    bool  // the classifier wants no more packets
	Progress bool  // something was learned, even if not final
	Host     string
}

// Classification lifecycle, stored in the flow record's app word. The states
// are the ones an operator can act on, not the engine's internal ones.
const (
	cstNone        = 0 // not being classified (DPI off, or not eligible)
	cstClassifying = 1 // fed to the classifier, no final answer yet
	cstClassified  = 2 // a specific application is known
	cstUnknown     = 3 // classification finished without naming an application
)

// The app word packs everything the hot path and the CLI need into one atomic
// uint64, written by the owning worker and read by anyone.
//
//	bits  0..15  AppID
//	bits 16..31  master AppID
//	bits 32..39  classification state (cst*)
//	bits 40..47  owning worker
//	bits 48..55  packets fed
const (
	appShAppID  = 0
	appShMaster = 16
	appShState  = 32
	appShOwner  = 40
	appShFed    = 48
)

func packApp(app, master AppID, cst uint8, owner uint8, fed uint8) uint64 {
	return uint64(app)<<appShAppID | uint64(master)<<appShMaster |
		uint64(cst)<<appShState | uint64(owner)<<appShOwner | uint64(fed)<<appShFed
}

func appOf(w uint64) AppID    { return AppID(w >> appShAppID) }
func masterOf(w uint64) AppID { return AppID(w >> appShMaster) }
func cstateOf(w uint64) uint8 { return uint8(w >> appShState) }
func ownerOf(w uint64) uint8  { return uint8(w >> appShOwner) }
func fedOf(w uint64) uint8    { return uint8(w >> appShFed) }

// dpiSlot is one flow's classification state, in the OWNER worker's private
// slab. It is never touched by another worker.
type dpiSlot struct {
	cf ClassifierFlow
	// The flow's forward key, so an orphan is detectable and a verdict is
	// never written onto a recycled index. Tagged rather than abstracted: the
	// two key types are 16 and 40 bytes, and a slot holding both costs ~1.8 MB
	// across a default-sized slab — cheaper than an interface indirection on
	// every write-back, and far simpler than a marshalled union.
	v6      bool
	key4    sessKey
	key6    sessKey6
	flowIdx uint32

	deadline uint32 // store-relative seconds; classification stops here
	fed      uint8
	inUse    bool
	host     string
}

// DPIConfig is the operator-facing sizing for classification.
type DPIConfig struct {
	MaxClassifying int    // concurrent flows under classification, per box
	PacketBudget   int    // packets fed per flow before giving up
	TimeoutSec     int    // seconds before giving up
	ProtocolsFile  string // classifier-specific custom rules overlay
}

// Defaults chosen from M0's corpus: p95 packets-to-identification was 4 and
// the mean fed-per-flow was 2.7, so 32 is a ceiling nothing reaches and 3
// seconds is far beyond any real handshake.
const (
	dpiDefaultMaxClassifying = 32768
	dpiDefaultPacketBudget   = 32
	dpiDefaultTimeoutSec     = 3
	// dpiSweepBudget bounds the per-vector orphan/deadline scan. Classification
	// state is bounded by MaxClassifying, so a full pass at this rate completes
	// in a few thousand vectors — microseconds of wall clock at any real rate.
	dpiSweepBudget = 8
)

// dpiWorker is one worker's classification state: its classifier instance and
// its private slab of in-flight flows. No locks, by construction.
type dpiWorker struct {
	cls      Classifier
	reg      *AppRegistry
	workerID int
	slots    []dpiSlot
	free     []uint32 // free slot indices; uint32 so a large per-worker slab (max-classifying / workers) cannot truncate
	cursor   int
	budget   uint8
	timeout  uint32

	// Counters, worker-local and summed on scrape like every other dataplane
	// counter (no atomics on the hot path).
	Classified   uint64 // finished with a named application
	UnknownFinal uint64 // finished without one
	GaveUp       uint64 // budget or deadline forced the answer
	Orphaned     uint64 // flow vanished mid-classification
	AtCapacity   uint64 // a flow went unclassified because the slab was full
	Fed          uint64 // packets handed to the classifier
	FedBytes     uint64
	// M4 policy accounting. ProvisionalPkts/Bytes is traffic permitted only
	// because classification was still pending when a deny would otherwise
	// have applied. AppDenyFlows/LeakPkts/LeakBytes attribute, once per flow,
	// what escaped before a flow that ended up application-denied was
	// identified — the pre-identification leak, measured not hidden.
	ProvisionalPkts  uint64
	ProvisionalBytes uint64
	AppDenyFlows     uint64
	LeakPkts         uint64
	LeakBytes        uint64
}

// dpiShared is the process-wide part: the registry and the config. The
// classification cap is enforced per worker (each seeds its own slot slab), not
// through a shared counter here — see newDPIWorkers — so there is deliberately
// no cross-worker number on this struct.
type dpiShared struct {
	reg *AppRegistry
	cfg DPIConfig
}

func newDPIWorker(cls Classifier, sh *dpiShared, slots, workerID int) *dpiWorker {
	w := &dpiWorker{
		cls:      cls,
		reg:      sh.reg,
		workerID: workerID,
		slots:    make([]dpiSlot, slots),
		free:     make([]uint32, slots),
		budget:   uint8(sh.cfg.PacketBudget),
		timeout:  uint32(sh.cfg.TimeoutSec),
	}
	for i := range w.free {
		w.free[i] = uint32(slots - 1 - i)
	}
	return w
}

const dpiNoSlot = ^uint32(0)

// dpiBegin allocates classification state for a flow this worker just created.
// Returns the slot index, or dpiNoSlot when the worker is at capacity — in
// which case the flow is marked UNKNOWN immediately rather than left in a
// state that never resolves.
func dpiBegin[A flowAddr[A]](w *dpiWorker, idx uint32, key sessKeyG[A], nowSec uint32) uint32 {
	if len(w.free) == 0 {
		w.AtCapacity++
		return dpiNoSlot
	}
	si := w.free[len(w.free)-1]
	w.free = w.free[:len(w.free)-1]
	s := &w.slots[si]
	s.cf = w.cls.NewFlow()
	s.flowIdx, s.fed, s.inUse, s.host = idx, 0, true, ""
	s.setKey(key)
	s.deadline = nowSec + w.timeout
	return si
}

// setKey stores the family-tagged key. The type switch is on a type PARAMETER
// instantiation, so each stencil keeps one arm and drops the other.
func (s *dpiSlot) setKey(key any) {
	switch k := key.(type) {
	case sessKey:
		s.v6, s.key4 = false, k
	case sessKey6:
		s.v6, s.key6 = true, k
	}
}

// release frees a slot's classifier state and returns it to the free list.
func (w *dpiWorker) release(si uint32) {
	s := &w.slots[si]
	if !s.inUse {
		return
	}
	w.cls.Free(s.cf)
	s.cf, s.inUse, s.host = 0, false, ""
	w.free = append(w.free, si)
}

// dpiFeed offers one packet to the classifier and, when an answer arrives (or
// the budget or deadline runs out), writes the verdict onto the flow and
// releases the classifier state.
//
// Called only by the owning worker, only while the flow is CLASSIFYING, and —
// deliberately — OUTSIDE any shard lock: classification is microseconds of
// work, and holding a shard lock across it would stall every other worker
// touching that shard. The flow record is re-validated by key before the
// verdict is written back, so a flow reclaimed mid-classification cannot have
// a verdict written onto whatever reused its index.
func dpiFeed[A flowAddr[A]](w *dpiWorker, ft *flowTableG[A], si uint32, key sessKeyG[A],
	l3 []byte, nowSec uint32, tsMillis uint64, toServer bool) {
	s := &w.slots[si]
	if !s.inUse {
		return
	}
	v := w.cls.Feed(s.cf, l3, tsMillis, toServer, true)
	s.fed++
	w.Fed++
	w.FedBytes += uint64(len(l3))
	if v.Host != "" {
		s.host = v.Host
	}

	done, gaveUp := v.Final, false
	if !done && (s.fed >= w.budget || nowSec >= s.deadline) {
		v = w.cls.Giveup(s.cf)
		if v.Host != "" {
			s.host = v.Host
		}
		done, gaveUp = true, true
	}
	if !done {
		// Still working: record progress (a provisional master protocol is
		// worth showing) but keep the state CLASSIFYING.
		if v.Progress {
			dpiStamp(w, ft, s, si, key, v, cstClassifying)
		}
		return
	}
	cst := cstClassified
	if v.App == AppUnknown && v.Master == AppUnknown {
		cst = cstUnknown
		w.UnknownFinal++
	} else {
		w.Classified++
	}
	if gaveUp {
		w.GaveUp++
	}
	dpiStamp(w, ft, s, si, key, v, uint8(cst))
	w.release(si)
}

// dpiStamp writes the app word onto the flow, under the shard read lock and
// only if the record still holds the key we started classifying. Clearing aux
// at the same time is what makes the flow stop feeding.
func dpiStamp[A flowAddr[A]](w *dpiWorker, ft *flowTableG[A], s *dpiSlot, si uint32,
	key sessKeyG[A], v Verdict, cst uint8) {
	idx, _, sh, ok := ft.lookup(key)
	if !ok || idx != s.flowIdx {
		return // gone or recycled; the orphan sweep will free the slot
	}
	f := ft.at(idx)
	word := packApp(v.App, v.Master, cst, uint8(w.workerID), s.fed)
	if cst != cstClassifying {
		f.aux = dpiNoSlot
	}
	f.app.Store(word)
	ft.release(sh)
}

// sweep reclaims slots whose flow is gone or whose deadline has passed.
// Bounded and called once per vector, so it is a few pointer compares per
// frame — the same shape as the flow wheel's budgeted sweep.
//
// This is the ONLY place an orphan is freed, and it runs on the owner. A
// sweeper on another worker reclaiming a classifying flow leaves the C state
// alone precisely so this can be true.
func (w *dpiWorker) sweep(dp *Dataplane, nowSec uint32) {
	if len(w.slots) == 0 {
		return
	}
	for n := 0; n < dpiSweepBudget; n++ {
		w.cursor++
		if w.cursor >= len(w.slots) {
			w.cursor = 0
		}
		s := &w.slots[w.cursor]
		if !s.inUse {
			continue
		}
		si := uint32(w.cursor)
		if s.v6 {
			dpiSweepSlot(w, dp.flows6, s, si, s.key6, nowSec)
		} else {
			dpiSweepSlot(w, dp.flows, s, si, s.key4, nowSec)
		}
	}
}

// dpiSweepSlot is one slot's deadline/orphan check, shared by both families.
func dpiSweepSlot[A flowAddr[A]](w *dpiWorker, ft *flowTableG[A], s *dpiSlot, si uint32,
	key sessKeyG[A], nowSec uint32) {
	if ft == nil {
		w.release(si) // the family's table went away under us
		return
	}
	if nowSec >= s.deadline {
		// Out of time: take the classifier's best guess and finish.
		v := w.cls.Giveup(s.cf)
		cst := uint8(cstClassified)
		if v.App == AppUnknown && v.Master == AppUnknown {
			cst, w.UnknownFinal = cstUnknown, w.UnknownFinal+1
		} else {
			w.Classified++
		}
		w.GaveUp++
		dpiStamp(w, ft, s, si, key, v, cst)
		w.release(si)
		return
	}
	// Still in time: is the flow still there?
	idx, _, sh, ok := ft.lookup(key)
	if !ok || idx != s.flowIdx {
		ft.releaseIf(sh, ok)
		w.Orphaned++
		w.release(si)
		return
	}
	ft.release(sh)
}

// inFlight is how many slots this worker has out.
func (w *dpiWorker) inFlight() int { return len(w.slots) - len(w.free) }

// releaseIf is release with a guard, for paths where the lookup may have
// missed (a miss already dropped the lock).
func (ft *flowTableG[A]) releaseIf(sh *idxShard, held bool) {
	if held {
		ft.release(sh)
	}
}

// InitDPI attaches this worker's classifier state. Programmed through the
// mailbox like every other dataplane knob; nil turns classification off.
func (dp *Dataplane) InitDPI(w *dpiWorker) { dp.dpi = w }

// dpiSweep is the per-vector orphan and deadline scan (bounded).
func (dp *Dataplane) dpiSweep() {
	if dp.dpi != nil && dp.flows != nil {
		dp.dpi.sweep(dp, dp.flows.nowSec(dp.flowClockUnix()))
	}
}

// DPISweepFull walks this worker's whole classification slab once, reclaiming
// orphans and expired classifications. Driven from the control plane through
// the worker mailbox, so it runs ON the owning worker and the exclusive
// ownership rule still holds.
//
// It exists for the same reason natsweep.go does: the per-vector sweep only
// advances while packets arrive, so a box that goes quiet — exactly the box
// whose flows have just been cleared — would hold classifier state forever.
// The e2e caught this as "in-flight never drains after clear flows".
//
// It reads the REAL clock, not the datapath's per-vector stamp. That stamp is
// written by the ACL node, so on a quiet box it freezes — and a backstop whose
// clock stops whenever traffic stops is not a backstop. A dual-stack e2e
// caught this as one classifier slot held forever: its flow still existed, so
// it was not an orphan, and its deadline could never arrive because "now" had
// stopped moving. Same shape as the CGNAT sweep depending on packet rate.
func (dp *Dataplane) DPISweepFull() {
	if dp.dpi == nil || dp.flows == nil {
		return
	}
	w := dp.dpi
	nowSec := dp.flows.nowSec(dp.now().Unix())
	for i := 0; i < len(w.slots); i += dpiSweepBudget {
		w.sweep(dp, nowSec)
	}
}

// DPIStats is one worker's classification counters, for aggregation.
type DPIStats struct {
	InFlight                          int
	Capacity                          int
	Classified, UnknownFinal, GaveUp  uint64
	Orphaned, AtCapacity              uint64
	Fed, FedBytes                     uint64
	ProvisionalPkts, ProvisionalBytes uint64
	AppDenyFlows, LeakPkts, LeakBytes uint64
}

// DPIStats snapshots this worker's counters (mailbox-read, like every other
// dataplane counter).
func (dp *Dataplane) DPIStats() DPIStats {
	if dp.dpi == nil {
		return DPIStats{}
	}
	w := dp.dpi
	return DPIStats{
		InFlight: w.inFlight(), Capacity: len(w.slots),
		Classified: w.Classified, UnknownFinal: w.UnknownFinal, GaveUp: w.GaveUp,
		Orphaned: w.Orphaned, AtCapacity: w.AtCapacity,
		Fed: w.Fed, FedBytes: w.FedBytes,
		ProvisionalPkts: w.ProvisionalPkts, ProvisionalBytes: w.ProvisionalBytes,
		AppDenyFlows: w.AppDenyFlows, LeakPkts: w.LeakPkts, LeakBytes: w.LeakBytes,
	}
}

// DPIWorker is the exported handle for one worker's classification state, so
// the runner can own the lifecycle without the internals leaking.
type DPIWorker = dpiWorker

// EffectiveDPIConfig fills a config's zero fields with the defaults the
// workers actually use, so the control plane reports what is in force.
func EffectiveDPIConfig(cfg DPIConfig) DPIConfig {
	if cfg.MaxClassifying <= 0 {
		cfg.MaxClassifying = dpiDefaultMaxClassifying
	}
	if cfg.PacketBudget <= 0 {
		cfg.PacketBudget = dpiDefaultPacketBudget
	}
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = dpiDefaultTimeoutSec
	}
	return cfg
}

// NewDPIWorkers builds one worker's state per classifier instance, sharing the
// registry and splitting the box-wide classification cap between them. The cap
// is split rather than shared because a shared counter would be a contended
// atomic on the create path, and the split is what makes each worker's slab
// its own — the property the whole ownership rule rests on.
func NewDPIWorkers(cls []Classifier, reg *AppRegistry, cfg DPIConfig) []*DPIWorker {
	if len(cls) == 0 {
		return nil
	}
	cfg = EffectiveDPIConfig(cfg)
	sh := &dpiShared{reg: reg, cfg: cfg}
	per := cfg.MaxClassifying / len(cls)
	if per < 1 {
		per = 1
	}
	out := make([]*DPIWorker, len(cls))
	for i, c := range cls {
		out[i] = newDPIWorker(c, sh, per, i)
	}
	return out
}

// AppName resolves an AppID through this worker's registry (control plane).
func (w *dpiWorker) AppName(id AppID) string { return w.reg.Name(id) }

// DPIWorkerStats aggregates a set of workers' counters for the control plane.
func DPIWorkerStats(ws []*DPIWorker) DPIStats {
	var out DPIStats
	for _, w := range ws {
		if w == nil {
			continue
		}
		out.InFlight += w.inFlight()
		out.Capacity += len(w.slots)
		out.Classified += w.Classified
		out.UnknownFinal += w.UnknownFinal
		out.GaveUp += w.GaveUp
		out.Orphaned += w.Orphaned
		out.AtCapacity += w.AtCapacity
		out.Fed += w.Fed
		out.FedBytes += w.FedBytes
		out.ProvisionalPkts += w.ProvisionalPkts
		out.ProvisionalBytes += w.ProvisionalBytes
		out.AppDenyFlows += w.AppDenyFlows
		out.LeakPkts += w.LeakPkts
		out.LeakBytes += w.LeakBytes
	}
	return out
}
