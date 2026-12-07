package runner

// The NAT attribution log pipeline, control-plane half.
//
// The store buffers events (dataplane/nat_log.go); this drains them on a ticker
// and hands them to whatever sinks are configured. Splitting it here rather
// than in the dataplane keeps encoding, sockets and retry policy off the
// forwarding path entirely — the only thing a worker ever does is append a
// fixed-size record to a bounded buffer.
//
// The drain interval is the latency an operator sees between a block being
// allocated and the record reaching a collector. One second
// is far below any timescale that matters for attribution: blocks live
// minutes to hours.

import (
	"log/slog"
	"sync"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// natLogDrainInterval is how often buffered events are collected.
//
// 100ms, not the second it used to be. The buffer is bounded and events are
// produced by the dataplane between drains, so the interval is what decides how
// much headroom `queue-depth` actually buys: at one second, a default 4096-entry
// buffer can absorb 4,096 records/s and everything above that is dropped at the
// source. The soak measured 387,779 records lost that way in six minutes under
// heavy block churn.
//
// Ten times the drain rate is ten times the effective capacity for the same
// memory, and it costs almost nothing: the drain loop already empties the buffer
// each time it runs, so the same records move in more, smaller batches. On an
// idle box it is ten cheap no-ops a second instead of one.
//
// It also tightens export latency from up to a second to up to 100ms, which is
// well inside anything attribution cares about but does no harm.
const natLogDrainInterval = 100 * time.Millisecond

// maxClockSkew bounds how far a record's reconstructed timestamp may sit from
// wall clock before the exporter distrusts it and stamps "now" instead. Ten
// years is deliberately enormous: the only thing it must catch is a corrupted
// relative time (the uint32 wrap rendered as the year 2160), and it must never
// fire on an ordinary NTP correction — a slightly-off timestamp is recoverable,
// a record stamped in the next century poisons the archive.
const maxClockSkew = 10 * 365 * 24 * time.Hour

// natLogBatch is the most events moved per drain. It bounds the work one tick
// can do; whatever does not fit stays buffered and comes out on the next one,
// so a burst costs latency rather than records.
const natLogBatch = 1024

// NATLogSink consumes drained attribution events. The encoders (syslog, IPFIX)
// implement it; a nil sink list means events are drained and counted but not
// sent, which is what the null configuration does.
type NATLogSink interface {
	// Write delivers a batch. It must not retain the slice, and it may block
	// only briefly — it runs on the drain goroutine, so a slow sink delays
	// every other sink and lets the store's buffer fill behind it.
	//
	// Write and Close are called from that one goroutine and never
	// concurrently, so an implementation needs no locking of its own.
	Write(evs []dataplane.NATLogEvent)
	// Close releases the sink's resources.
	Close() error
	// Name identifies the sink in `show nat logging`.
	Name() string
}

// natLogger owns the drain goroutine and the configured sinks.
type natLogger struct {
	mu    sync.Mutex
	sinks []NATLogSink
	plan  config.LogPlan
	// hostname is what the sinks were built with. Held here because it is not
	// part of LogPlan and yet every syslog record carries it.
	hostname string

	stop chan struct{}
	wg   sync.WaitGroup
	log  *slog.Logger

	// drainMu serialises drainOnce.
	//
	// The sinks, the shared batch buffer and the UDP senders are all documented
	// as single-goroutine, and that was true while the ticker was the only
	// caller. It stopped being true when the store's bulk operations were given
	// a flush callback: `clear nat sessions` invokes drainOnce from the API
	// goroutine while the ticker is running one. Two goroutines then drain into
	// the same backing array and hand each other's records to the encoders, and
	// udpSender.send can read a conn the other goroutine has just nil'd.
	//
	// A mutex rather than a channel signal because the callback must not return
	// until the records are OUT — that is the whole point of flushing between
	// batches, and posting to the ticker would let the buffer overflow while the
	// caller carried on filling it.
	drainMu sync.Mutex

	// buf is reused across drains so the pipeline allocates nothing steady-state.
	// Guarded by drainMu.
	buf []dataplane.NATLogEvent

	// Per-class rate limits. Block lifecycle is deliberately absent: those
	// records ARE the attribution, and suppressing one to save bandwidth would
	// defeat the feature.
	exhaustLimit *tokenBucket
	quotaLimit   *tokenBucket

	// interimAcc is the interim walk's unspent credit, in slot-ticks: every tick
	// adds `total` to it and each `ticks` of it buys one slot. It is what lets a
	// pass take a whole interval when the table is too small for a slot a tick.
	//
	// Guarded by mu. In the daemon only run's goroutine reaches interimStep, but
	// this package's scale tests drive interimStep from the test goroutine
	// against a live logger, and an int is not exempt from the race detector.
	// The unguarded version of this field raced under -race within seconds.
	interimAcc int
}

// newNATLogger builds a pipeline for one plan: its sinks, in configuration
// order, and its rate limits.
//
// Split out of startNATLogging so a test builds a logger the way the daemon
// does. The interim-pacing tests used to write a natLogger literal setting
// three of its fields, which worked only because every omission happened to be
// nil-tolerant and because the zero plan's queue depth happened to equal the
// configured one. The first field where that stops being true would either
// panic or — worse — pace differently from production while staying green.
func newNATLogger(plan config.LogPlan, hostname string, epoch time.Time) *natLogger {
	nl := &natLogger{
		plan:     plan,
		hostname: hostname,
		stop:     make(chan struct{}),
		log:      slog.Default(),
		buf:      make([]dataplane.NATLogEvent, natLogBatch),
	}
	nl.sinks = buildNATLogSinks(plan, hostname, epoch)
	nl.exhaustLimit = newTokenBucket(defaultExhaustionRate)
	nl.quotaLimit = newTokenBucket(defaultQuotaRate)
	return nl
}

// attachEgress gives every collector's sender the dataplane as a second way
// out, for collectors the kernel cannot reach (see natlog_udp.go). Called
// before the drain starts; the senders read the field on their own goroutine.
func (nl *natLogger) attachEgress(eg udpEgress) {
	for _, s := range nl.sinks {
		if s, ok := s.(interface{ stats() *udpSender }); ok {
			s.stats().egress = eg
		}
	}
}

// startNATLogging installs the event buffer in the store and starts the drain.
// Called from SetNAT, so it follows configuration the same way everything else
// does.
func (r *Runner) startNATLogging(cfg *config.Config) {
	plan, ok := cfg.LogPlanOf()
	if !ok {
		// Logging was removed from the configuration. The store lives on, so
		// this is not a retirement — do not release its blocks.
		r.stopNATLogging(false)
		return
	}
	if r.natCGStore == nil {
		return
	}

	r.mu.Lock()
	existing := r.natLog
	r.mu.Unlock()

	// A live edit that changes nothing about the pipeline should not disturb it:
	// tearing down and rebuilding would lose whatever is buffered and, once
	// there are real sockets, would reset every collector.
	if existing != nil && existing.samePlan(plan, cfg.System.Hostname) {
		return
	}
	// Rebuilding the pipeline against the SAME store: the blocks it holds are
	// still held, so nothing is released. The new collectors learn the current
	// assignment from the interim walk, which restates every live block within
	// one interim-interval.
	//
	// Every collector's sink is rebuilt, including ones whose configuration did
	// not change, so their IPFIX sequence numbers restart at zero. That is not
	// the phantom-loss report it looks like: the socket is re-dialled and takes
	// a fresh ephemeral source port, so the collector sees a new Transport
	// Session — and RFC 7011 §3.1 scopes the sequence to exactly that. Reusing
	// sinks across a rebuild would be tidier and is worth doing if a collector
	// is ever found that keys on the destination alone.
	r.stopNATLogging(false)

	r.natCGStore.EnableNATLogging(plan.QueueDepth)
	nl := newNATLogger(plan, cfg.System.Hostname, r.natCGStore.Epoch())
	nl.attachEgress(r)
	if existing != nil {
		// Carry the interim walk's part-spent credit across the rebuild.
		//
		// The walk's POSITION already survives one — the cursor lives in the
		// store (dataplane.cgStore.interimCursor), which is why a collector
		// edit does not rewind the pass to slot zero. Its credit was left on
		// the old logger and discarded, and below a whole slot per tick that is
		// the entire pass: two subscribers at the default 900-second interval
		// need 450 seconds to earn their first slot, so a configuration
		// management loop re-rendering the logging stanza every minute reduced
		// the interim walk to nothing at all. Measured: 6 records in 20s
		// quiescent, 0 with a collector edit every 2s.
		//
		// Nothing here races the old drain goroutine: stopNATLogging above
		// closed its stop channel and joined it, so this reads a final value.
		// The lock is for the race detector's benefit and costs nothing once.
		existing.mu.Lock()
		nl.interimAcc = existing.interimAcc
		existing.mu.Unlock()
	}
	r.mu.Lock()
	r.natLog = nl
	r.mu.Unlock()

	nl.wg.Add(1)
	go nl.run(r.natCGStore)
}

// stopNATLogging tears the pipeline down, draining what is buffered first so a
// reconfiguration does not silently swallow records that were already produced.
//
// retiring says whether the STORE is going away too. It must be false for a
// logging-only reconfiguration: DrainForShutdown releases every live block, and
// releasing a block whose sessions are still running frees its ports back to
// the pool, where another subscriber can be handed the same range. Two
// subscribers behind one external address and port means misdelivered return
// traffic and a log that names the wrong customer — which is the one failure
// this feature exists to prevent.
func (r *Runner) stopNATLogging(retiring bool) {
	r.mu.Lock()
	nl := r.natLog
	r.natLog = nil
	r.mu.Unlock()
	if nl == nil {
		if r.natCGStore != nil {
			r.natCGStore.DisableNATLogging()
		}
		return
	}
	close(nl.stop)
	nl.wg.Wait()
	if r.natCGStore != nil {
		if retiring {
			// Every live block gets a release record before the store goes
			// away. Without this a store replacement leaves an allocation
			// record with no matching release, and a collector's view of who
			// holds what diverges from reality permanently.
			//
			// The drain is interleaved, not deferred to the drainOnce below:
			// releases go through the same bounded buffer as everything else,
			// and a box with tens of thousands of live blocks produces more
			// records than the buffer holds, so a single pass would drop most
			// of exactly the records this call exists to emit.
			r.natCGStore.DrainForShutdown(func() { nl.drainOnce(r.natCGStore) })
		}
		// One last pass: those, plus anything produced between the final tick
		// and the stop.
		nl.drainOnce(r.natCGStore)
		r.natCGStore.DisableNATLogging()
	}
	nl.closeSinks()
}

// samePlan reports whether a committed plan is the one already running, so an
// unrelated edit does not tear the pipeline down.
//
// hostname is compared alongside the plan because it is not IN the plan and yet
// it is stamped into the HOSTNAME field of every RFC 5424 record. Without it, a
// `system hostname` change left every record carrying the old name until
// something else happened to rebuild the pipeline — and the hostname is how a
// collector attributes records to a box.
func (nl *natLogger) samePlan(p config.LogPlan, hostname string) bool {
	nl.mu.Lock()
	defer nl.mu.Unlock()
	if nl.hostname != hostname {
		return false
	}
	if nl.plan.QueueDepth != p.QueueDepth ||
		nl.plan.ObservationDomain != p.ObservationDomain ||
		nl.plan.InterimInterval != p.InterimInterval ||
		len(nl.plan.Collectors) != len(p.Collectors) {
		return false
	}
	for i := range p.Collectors {
		a, b := nl.plan.Collectors[i], p.Collectors[i]
		if a.Address != b.Address || a.EffectivePort() != b.EffectivePort() ||
			a.EffectiveFormat() != b.EffectiveFormat() || a.Source != b.Source ||
			a.EffectiveTemplateInterval() != b.EffectiveTemplateInterval() ||
			!sameStrings(a.EffectiveEvents(), b.EffectiveEvents()) {
			return false
		}
	}
	return true
}

func (nl *natLogger) run(store *dataplane.CGStoreHandle) {
	defer nl.wg.Done()
	t := time.NewTicker(natLogDrainInterval)
	defer t.Stop()

	// Interim re-logging shares the drain tick rather than running its own
	// goroutine: it produces events into the same buffer, so doing it just
	// before a drain means they leave on the same pass.
	interim := nl.plan.InterimInterval
	for {
		select {
		case <-nl.stop:
			return
		case <-t.C:
			nl.interimStep(store, interim)
			nl.drainOnce(store)
		}
	}
}

// interimStep re-logs a slice of the live blocks, sized so a full pass over the
// subscriber table takes about the configured interval.
//
// Pacing rather than bursting matters at scale: at a million subscribers a
// single pass would be a million records in one tick, which is exactly the
// spike the whole design avoids. Spread over 900 seconds it is a trickle.
//
// The unit paced is SLOTS, not records and not live subscribers. `total` is the
// slab's high-water mark, so it counts slots that are empty or were freed and
// never shrinks; and one walked slot emits up to config.MaxBlocksPerSubscriber
// records. An operator sizing a collector wants live blocks per interval, which
// is a smaller number than this arithmetic works in.
func (nl *natLogger) interimStep(store *dataplane.CGStoreHandle, intervalSecs int) {
	if intervalSecs <= 0 {
		return
	}
	total := store.InterimSubscribers()
	if total == 0 {
		return
	}
	// Ticks per interval, DERIVED from the drain interval rather than assumed.
	//
	// This used to read `ticks := intervalSecs` with the comment "one drain tick
	// per second", which was true only while natLogDrainInterval happened to be
	// a second. Shortening that to 100ms would have silently made the interim
	// walk ten times faster, completing a full pass in a tenth of the configured
	// interval and multiplying the restatement record rate by ten — on the very
	// buffer the shorter interval exists to protect.
	perSec := int(time.Second / natLogDrainInterval)
	if perSec < 1 {
		perSec = 1
	}
	ticks := intervalSecs * perSec
	// A tick is owed total/ticks slots, which is a fraction for most tables.
	// Bank it and spend whole slots out of the bank, so a pass costs `ticks`
	// ticks — one configured interval — at every population. The bank is below
	// `ticks` after each spend, so it cannot grow with the table.
	//
	// Rounding the fraction UP instead is what this replaced, and it is the
	// trap to avoid re-introducing: a ceiling with a floor of one paces
	// correctly only while the table is bigger than `ticks`, and below that the
	// floor walks a whole slot every tick. Two live blocks at interim-interval
	// 60 completed a full pass in 200ms instead of a minute, 300x over rate.
	nl.mu.Lock()
	nl.interimAcc += total
	budget := nl.interimAcc / ticks
	nl.interimAcc %= ticks
	nl.mu.Unlock()
	if budget < 1 {
		return
	}
	// Walk in chunks with a drain between them. Pacing a tick's budget is not
	// enough on its own: at carrier scale a single tick's share is still tens of
	// thousands of subscribers, and handing all of it to InterimReLog in one
	// call emits every record into the bounded buffer BEFORE the drain that
	// follows can move any of them. The overflow silently discards precisely the
	// records that cover a collector's missed allocations, so the loss insurance
	// becomes the loss.
	//
	// InterimReLog is resumable through the store's cursor, so chunking costs
	// nothing but the extra drains, and the total is still one tick's budget —
	// never more than one pass over the table.
	for budget > 0 {
		n := budget
		if n > nl.interimChunk() {
			n = nl.interimChunk()
		}
		store.InterimReLog(n)
		budget -= n
		if budget > 0 {
			nl.drainOnce(store)
		}
	}
}

// interimChunk is how many subscribers the interim walk restates between
// drains, derived from the configured queue depth.
//
// A subscriber contributes up to config.MaxBlocksPerSubscriber records and the
// buffer shards by subscriber across dataplane.NATLogShards, so a chunk that
// cannot overflow even a perfectly skewed shard is depth/(shards*maxBlocks).
// Real hashing spreads them; four times that is still well inside the
// balanced-case capacity and keeps the number of drains per tick modest.
func (nl *natLogger) interimChunk() int {
	nl.mu.Lock()
	depth := nl.plan.QueueDepth
	nl.mu.Unlock()
	if depth <= 0 {
		depth = config.DefaultLogQueueDepth
	}
	n := depth / (dataplane.NATLogShards * config.MaxBlocksPerSubscriber) * 4
	if n < 1 {
		n = 1
	}
	return n
}

// rateLimit filters a batch in place, dropping records of the bursty classes
// past their configured rate. Returns the prefix that survived.
//
// Suppressed records are COUNTED: a limiter that discards silently makes a pool
// thrashing at ten thousand refusals a second look identical to one refusing
// once.
func (nl *natLogger) rateLimit(evs []dataplane.NATLogEvent) []dataplane.NATLogEvent {
	now := time.Now()
	kept := evs[:0]
	for _, e := range evs {
		switch e.Kind {
		case dataplane.NATLogPoolExhaust:
			if !nl.exhaustLimit.allow(now) {
				continue
			}
		case dataplane.NATLogQuota:
			if !nl.quotaLimit.allow(now) {
				continue
			}
		}
		kept = append(kept, e)
	}
	return kept
}

// drainOnce moves one batch out of the store and into the sinks. It keeps
// draining while the buffer is producing full batches, so a burst is cleared in
// one tick rather than trickling out over several.
func (nl *natLogger) drainOnce(store *dataplane.CGStoreHandle) {
	nl.drainMu.Lock()
	defer nl.drainMu.Unlock()
	for {
		n := store.DrainNATLog(nl.buf)
		if n == 0 {
			// Nothing to send, but a sink may still owe its collector something
			// — IPFIX templates are re-sent on an interval, and an exporter with
			// nothing to say would otherwise stop teaching. A collector that
			// restarts during a quiet period could then never decode again.
			nl.mu.Lock()
			sinks := nl.sinks
			nl.mu.Unlock()
			for _, s := range sinks {
				if t, ok := s.(interface{ Tick() }); ok {
					t.Tick()
				}
			}
			return
		}
		nl.mu.Lock()
		sinks := nl.sinks
		kept := nl.rateLimit(nl.buf[:n])
		nl.mu.Unlock()
		for _, s := range sinks {
			if s != nil {
				s.Write(kept)
			}
		}
		if n < len(nl.buf) {
			return
		}
	}
}

func (nl *natLogger) closeSinks() {
	nl.mu.Lock()
	sinks := nl.sinks
	nl.sinks = nil
	nl.mu.Unlock()
	for _, s := range sinks {
		if s == nil {
			continue
		}
		if err := s.Close(); err != nil && nl.log != nil {
			nl.log.Warn("nat logging: closing collector", "collector", s.Name(), "err", err)
		}
	}
}

// NATLogState is what `show nat logging` reports.
type NATLogState struct {
	Enabled    bool                    `json:"enabled"`
	Buffer     dataplane.NATLogStats   `json:"buffer"`
	Blocks     dataplane.NATBlockStats `json:"blocks"`
	Collectors []NATLogCollectorState  `json:"collectors,omitempty"`
	// InterimInterval and ObservationDomain are echoed back because an operator
	// debugging a collector needs to know what the defaults resolved to without
	// re-deriving them from the config.
	InterimInterval   int `json:"interimInterval"`
	ObservationDomain int `json:"observationDomain"`
	// RateLimited counts records suppressed by a per-class rate limit. Reported
	// because a limit that discards silently is worse than no limit: an
	// operator cannot tell one refusal from ten thousand.
	RateLimited uint64 `json:"rateLimited"`
}

// NATLogCollectorState is one destination's status.
type NATLogCollectorState struct {
	Address string   `json:"address"`
	Port    int      `json:"port"`
	Format  string   `json:"format"`
	Events  []string `json:"events"`
	Sent    uint64   `json:"sent"`
	Failed  uint64   `json:"failed"`
	LastErr string   `json:"lastError,omitempty"`
	// Transport is how the last datagram left: "kernel" (a UDP socket) or
	// "dataplane via <interface>" (injected into the forwarding graph because
	// the kernel has no netdev on the way to the collector). Empty until one
	// has.
	Transport string `json:"transport,omitempty"`
}

// NATLogging reports the pipeline's state for the API and the CLI.
func (r *Runner) NATLogging() NATLogState {
	var st NATLogState
	if r.natCGStore != nil {
		st.Buffer = r.natCGStore.NATLogStats()
		st.Blocks = r.natCGStore.NATBlockStats()
	}
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	if nl == nil {
		return st
	}
	nl.mu.Lock()
	defer nl.mu.Unlock()
	st.Enabled = true
	st.InterimInterval = nl.plan.InterimInterval
	st.ObservationDomain = nl.plan.ObservationDomain
	if nl.exhaustLimit != nil {
		st.RateLimited += nl.exhaustLimit.suppressed
	}
	if nl.quotaLimit != nil {
		st.RateLimited += nl.quotaLimit.suppressed
	}
	for i, col := range nl.plan.Collectors {
		cs := NATLogCollectorState{
			Address: col.Address,
			Port:    col.EffectivePort(),
			Format:  col.EffectiveFormat(),
			Events:  col.EffectiveEvents(),
		}
		if i < len(nl.sinks) {
			if sender, ok := nl.sinks[i].(interface{ stats() *udpSender }); ok {
				cs.Sent, cs.Failed, cs.LastErr = sender.stats().stats()
				cs.Transport = sender.stats().transport()
			}
		}
		st.Collectors = append(st.Collectors, cs)
	}
	return st
}

// buildNATLogSinks constructs one sink per collector, in configuration order so
// NATLogging can line up the stats.
//
// The slice is index-aligned with plan.Collectors so NATLogging can report each
// collector's counters against the configuration that produced it.
func buildNATLogSinks(plan config.LogPlan, hostname string, epoch time.Time) []NATLogSink {
	sinks := make([]NATLogSink, 0, len(plan.Collectors))
	for _, col := range plan.Collectors {
		switch col.EffectiveFormat() {
		case "syslog":
			sinks = append(sinks, newSyslogSink(col, hostname, epoch))
		default:
			sinks = append(sinks, newIPFIXSink(col, plan.ObservationDomain, epoch))
		}
	}
	return sinks
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// InjectNATLogEvent pushes a synthetic record through the real pipeline, for
// `teractl test nat logging`. Reports false when logging is not configured.
//
// The synthetic record is deliberately recognisable at the collector: the
// documentation-reserved subscriber and external addresses (RFC 5737) and a
// zero-length port range, so nobody mistakes it for a real allocation while
// still exercising every encoder and socket a real one would.
func (r *Runner) InjectNATLogEvent() bool {
	if r.natCGStore == nil {
		return false
	}
	return r.natCGStore.InjectNATLogEvent(dataplane.NATLogEvent{
		Kind:    dataplane.NATLogBlockActive,
		InAddr:  0xC0000200, // 192.0.2.0, TEST-NET-1
		ExtAddr: 0xC6336400, // 198.51.100.0, TEST-NET-2
		PortLo:  0,
		PortHi:  0,
	})
}

// natLogFlush returns a function that moves whatever is buffered out to the
// collectors, or nil when no pipeline is running.
//
// Handed to the store's bulk operations, which produce far more records than
// the buffer holds and would otherwise drop most of them between drain ticks.
func (r *Runner) natLogFlush() func() {
	r.mu.Lock()
	nl := r.natLog
	r.mu.Unlock()
	if nl == nil {
		return nil
	}
	return func() { nl.drainOnce(r.natCGStore) }
}
