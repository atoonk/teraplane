package server

// The rate sampler: once a second, one pass over the counters the status
// page shows, kept as an in-memory history and watched for transitions.
//
// Two things come out of it. Rates: per interface and in total, the last ten
// minutes at one-second resolution and the last day at one-minute means
// (GET /v1/rates, the page's sparklines, teractl show rates). The daemon
// never had a rate before: teractl monitor computed one client-side, and a
// page that opened showed nothing until it had polled twice. Events: the
// sampler is the edge detector for runtime state the config plane does not
// publish -- a BGP session changing state, a port's link, the flow table at
// capacity, an export collector refusing datagrams, a NAT pool out of ports.
// It sees each between two ticks and publishes one event per transition
// (engine.Publish), so `teractl events` and the page's event list get them
// without a goroutine per subsystem.
//
// Cost: one Runner.Stats mailbox fan-out per second plus the BGP, NAT,
// flow and export summaries, which /metrics gathers per scrape anyway.
// Memory: bounded -- 2040 samples per interface, a few MB at tens of ports.

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/wire"
)

const (
	sampleInterval = time.Second
	secondSamples  = 600  // ten minutes at 1 s
	minuteSamples  = 1440 // a day at 1 min
)

// ring is a fixed-capacity sample history, oldest first when read.
type ring struct {
	buf   []api.RateSample
	start int // index of the oldest sample
	n     int
}

func newRing(capacity int) *ring { return &ring{buf: make([]api.RateSample, capacity)} }

func (r *ring) push(s api.RateSample) {
	if r.n < len(r.buf) {
		r.buf[(r.start+r.n)%len(r.buf)] = s
		r.n++
		return
	}
	r.buf[r.start] = s
	r.start = (r.start + 1) % len(r.buf)
}

// last returns up to n most recent samples, oldest first.
func (r *ring) last(n int) []api.RateSample {
	if n > r.n {
		n = r.n
	}
	out := make([]api.RateSample, 0, n)
	for i := r.n - n; i < r.n; i++ {
		out = append(out, r.buf[(r.start+i)%len(r.buf)])
	}
	return out
}

// series is one interface's (or the total's) history: the two rings and
// the running mean that becomes the next minute sample.
type series struct {
	seconds, minutes *ring
	acc              api.RateSample // sums of this minute's second samples
	accN             int
	accMinute        int64 // unix minute the accumulator belongs to
	seen             bool  // touched this tick; a row that vanished is dropped
}

func newSeries() *series {
	return &series{seconds: newRing(secondSamples), minutes: newRing(minuteSamples)}
}

func (se *series) add(s api.RateSample) {
	se.seconds.push(s)
	// A sample stamped T covers the second ending at T, so it belongs to the
	// minute holding T-1: the 12:01:00 sample is the last of the 12:00 minute.
	minute := (s.Time - 1) / 60
	if se.accN > 0 && minute != se.accMinute {
		se.flushMinute()
	}
	se.accMinute = minute
	se.acc.RxPps += s.RxPps
	se.acc.RxBps += s.RxBps
	se.acc.TxPps += s.TxPps
	se.acc.TxBps += s.TxBps
	se.acc.DropPps += s.DropPps
	se.acc.Flows, se.acc.NATSessions = s.Flows, s.NATSessions // gauge: last wins
	se.accN++
}

func (se *series) flushMinute() {
	n := float64(se.accN)
	se.minutes.push(api.RateSample{Time: (se.accMinute + 1) * 60,
		RxPps: se.acc.RxPps / n, RxBps: se.acc.RxBps / n, TxPps: se.acc.TxPps / n, TxBps: se.acc.TxBps / n,
		DropPps: se.acc.DropPps / n, Flows: se.acc.Flows, NATSessions: se.acc.NATSessions})
	se.acc, se.accN = api.RateSample{}, 0
}

// counters is what one tick reads off an interface row.
type counters struct {
	rxP, rxB, txP, txB, drop uint64
}

type sampler struct {
	s *Server

	mu    sync.Mutex
	ifs   map[string]*series
	total *series
	prev  map[string]counters
	prevT time.Time

	// Edge-detector state from the previous tick.
	bgp         map[string]string // neighbor address -> session state
	link        map[string]bool   // interface -> operational link
	flowsFull   uint64
	flowsIsFull bool
	natOOP      uint64
	natIsOut    bool
	coll        map[string]*collectorEdge

	cancel context.CancelFunc
	done   chan struct{}
}

// StartSampler begins sampling; Stop ends it. Idempotent.
func (s *Server) StartSampler() {
	if s.sampler != nil {
		return
	}
	sm := newSampler(s)
	ctx, cancel := context.WithCancel(context.Background())
	sm.cancel = cancel
	s.sampler = sm
	go sm.run(ctx)
}

func newSampler(s *Server) *sampler {
	return &sampler{s: s, ifs: map[string]*series{}, total: newSeries(), prev: map[string]counters{},
		bgp: map[string]string{}, link: map[string]bool{}, coll: map[string]*collectorEdge{},
		done: make(chan struct{})}
}

// StopSampler ends the sampling goroutine and waits for it.
func (s *Server) StopSampler() {
	if s.sampler == nil {
		return
	}
	s.sampler.cancel()
	<-s.sampler.done
}

func (sm *sampler) run(ctx context.Context) {
	defer close(sm.done)
	t := time.NewTicker(sampleInterval)
	defer t.Stop()
	sm.tick(time.Now()) // the baseline: no rates yet, but the edge state is primed
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			sm.tick(now)
		}
	}
}

// isPort says whether a row is a physical or shared-memory port -- what the
// total sums. Sub-interfaces ride a port and tunnels ride a port, so
// counting either again would double the total. A subinterface is known by
// its Parent, not by a dot in its name: a port opened on a kernel VLAN device
// is called "vlan.2154" and is a port.
func isPort(i api.Interface) bool {
	if i.Parent != "" {
		return false
	}
	switch i.Driver {
	case "afpacket", "afpacketmmap", "afxdp", "memif", "vhostuser", "mlx5", "dpdk":
		return true
	}
	return false
}

// tick is one pass: read, then observe.
func (sm *sampler) tick(now time.Time) {
	sm.notices(sm.s.engine.Runner())
	sm.observe(now, sm.s.gatherInterfaces(), sm.s.gatherFlows(), sm.s.gatherNAT(),
		sm.s.gatherBGPSessions(), flowExportState(sm.s.engine.Runner()))
}

// observe rates one reading against the previous, stores the samples and
// publishes the transitions. Split from tick so a test can feed counters.
func (sm *sampler) observe(now time.Time, ifs []api.Interface, flows api.FlowState, nat api.NATState,
	bgp api.BGPState, export api.FlowExport) {
	sm.mu.Lock()
	dt := now.Sub(sm.prevT).Seconds()
	first := sm.prevT.IsZero()
	sm.prevT = now
	for _, se := range sm.ifs {
		se.seen = false
	}
	var tot api.RateSample
	for _, i := range ifs {
		cur := counters{i.RxPackets, i.RxBytes, i.TxPackets, i.TxBytes,
			i.RxNicDrops + i.RxKernelDrops + i.TxDrops}
		p, ok := sm.prev[i.Name]
		sm.prev[i.Name] = cur
		se := sm.ifs[i.Name]
		if se == nil {
			se = newSeries()
			sm.ifs[i.Name] = se
		}
		se.seen = true
		if first || !ok || dt <= 0 {
			continue
		}
		// Counters only grow, except across a port restart, when they start
		// again from zero: a step back is one sample lost, not a negative rate.
		if cur.rxP < p.rxP || cur.txP < p.txP || cur.rxB < p.rxB || cur.txB < p.txB || cur.drop < p.drop {
			continue
		}
		smp := api.RateSample{Time: now.Unix(),
			RxPps:   float64(cur.rxP-p.rxP) / dt,
			RxBps:   wire.L1Bits(i.Driver, cur.rxB-p.rxB, cur.rxP-p.rxP) / dt,
			TxPps:   float64(cur.txP-p.txP) / dt,
			TxBps:   wire.L1Bits(i.Driver, cur.txB-p.txB, cur.txP-p.txP) / dt,
			DropPps: float64(cur.drop-p.drop) / dt,
		}
		se.add(smp)
		if isPort(i) {
			tot.RxPps += smp.RxPps
			tot.RxBps += smp.RxBps
			tot.TxPps += smp.TxPps
			tot.TxBps += smp.TxBps
			tot.DropPps += smp.DropPps
		}
	}
	for name, se := range sm.ifs {
		if !se.seen {
			delete(sm.ifs, name)
			delete(sm.prev, name)
		}
	}
	if !first {
		tot.Time = now.Unix()
		tot.Flows = flows.Active
		tot.NATSessions = nat.SessActive
		sm.total.add(tot)
	}
	events := sm.edges(first, ifs, flows, nat, bgp, export)
	sm.mu.Unlock()

	// Published outside the lock: the hub fans out to subscribers and needs
	// nothing of ours.
	for _, ev := range events {
		sm.s.engine.Publish(ev.t, ev.payload)
	}
}

// notices publishes what the runner's own monitors reported since the last
// tick: changes they saw as they happened, which a once-a-second comparison
// would miss when a state comes and goes inside the second.
func (sm *sampler) notices(run *runner.Runner) {
	if run == nil {
		return
	}
	for _, n := range run.DrainNotices() {
		switch n := n.(type) {
		case runner.BondChange:
			sm.s.engine.Publish(api.EventBond, api.BondEvent{Bond: n.Bond, Member: n.Member, From: n.From, To: n.To})
		case runner.VRRPChange:
			sm.s.engine.Publish(api.EventVRRP, api.VRRPEvent{Interface: lifName(n.If), VRID: n.VRID, Family: vrrpFamily(n.V6),
				What: n.What, From: n.From, To: n.To, Detail: n.Detail})
		case runner.BFDChange:
			sm.s.engine.Publish(api.EventBFD, api.BFDEvent{Interface: lifName(n.If), Peer: n.Peer.String(),
				From: n.From.String(), To: n.To.String(), Diag: n.Diag.String()})
		case runner.LinkChange:
			sm.s.engine.Publish(api.EventLink, api.LinkEvent{Interface: n.Interface, Driver: n.Driver, Up: n.Up})
		case runner.DHCPChange:
			ev := api.DHCPEvent{Interface: lifName(n.If), From: string(n.From), To: string(n.To)}
			if n.Addr.IsValid() {
				ev.Address = n.Addr.String()
			}
			if n.Router.IsValid() {
				ev.Router = n.Router.String()
			}
			sm.s.engine.Publish(api.EventDHCP, ev)
		}
	}
}

// collectorEdge is one export collector's failing/recovered state.
type collectorEdge struct {
	fails      uint64 // send failures at the last tick
	sentAtFail uint64 // datagrams sent when the last failure was seen
	failing    bool
}

// collectorRecoverSends is the successful datagrams in a row, since the
// last failure, that mark a collector recovered.
const collectorRecoverSends = 2

type pendingEvent struct {
	t       api.EventType
	payload any
}

// edges compares this tick's state with the last one's and returns the
// transitions. The first tick primes the state and publishes nothing: a
// daemon that starts with a session down did not just lose it.
func (sm *sampler) edges(first bool, ifs []api.Interface, flows api.FlowState, nat api.NATState,
	bgp api.BGPState, export api.FlowExport) []pendingEvent {
	var out []pendingEvent

	seen := map[string]bool{}
	for _, n := range bgp.Neighbors {
		seen[n.Address] = true
		if was, ok := sm.bgp[n.Address]; ok && was != n.SessionState {
			out = append(out, pendingEvent{api.EventBGPNeighbor, api.BGPNeighborEvent{
				Address: n.Address, PeerAS: n.PeerAS, Table: n.Table, From: was, To: n.SessionState}})
		}
		sm.bgp[n.Address] = n.SessionState
	}
	for a := range sm.bgp {
		if !seen[a] {
			delete(sm.bgp, a) // removed from the config: not a transition
		}
	}

	seen = map[string]bool{}
	for _, i := range ifs {
		var up bool
		switch i.Driver {
		case "memif":
			up = i.MemifConnected
		case "vhostuser":
			up = i.VhostConnected
		case "dpdk":
			up = i.DpdkLinkUp
		default:
			continue // carrier not polled here: afpacket and afxdp ports report theirs as runner notices (LinkChange)
		}
		seen[i.Name] = true
		if was, ok := sm.link[i.Name]; ok && was != up {
			out = append(out, pendingEvent{api.EventLink, api.LinkEvent{Interface: i.Name, Driver: i.Driver, Up: up}})
		}
		sm.link[i.Name] = up
	}
	for n := range sm.link {
		if !seen[n] {
			delete(sm.link, n)
		}
	}

	// The counter-backed detectors: a condition holds while its counter
	// grows between ticks and clears when it stops. The first tick only
	// records the counter -- drops before the daemon's own start are history.
	if flows.Enabled {
		full := !first && flows.TableFull > sm.flowsFull
		sm.flowsFull = flows.TableFull
		if full != sm.flowsIsFull {
			out = append(out, pendingEvent{api.EventFlowTable, api.FlowTableEvent{
				Full: full, Active: flows.Active, Capacity: flows.Capacity}})
		}
		sm.flowsIsFull = full
	}

	if nat.Enabled {
		exhausted := !first && nat.OutOfPorts > sm.natOOP
		sm.natOOP = nat.OutOfPorts
		if exhausted != sm.natIsOut {
			out = append(out, pendingEvent{api.EventNATPool, api.NATPoolEvent{Exhausted: exhausted, OutOfPorts: nat.OutOfPorts}})
		}
		sm.natIsOut = exhausted
	}

	seen = map[string]bool{}
	for _, c := range export.Collectors {
		seen[c.Address] = true
		ce := sm.coll[c.Address]
		if ce == nil {
			// A new collector: its first reading is the baseline.
			sm.coll[c.Address] = &collectorEdge{fails: c.SendFails, sentAtFail: c.Messages}
			continue
		}
		if c.SendFails < ce.fails || c.Messages < ce.sentAtFail {
			// A rebuilt sink: a live edit of the collector's format, source
			// or domain keeps its address and starts the counters over.
			// Re-baseline, and keep the verdict until the new socket
			// proves itself the ordinary way.
			ce.fails, ce.sentAtFail = c.SendFails, c.Messages
		}
		var transition, failing bool
		switch {
		case c.SendFails > ce.fails:
			// A failure since the last tick: failing, and any success in the
			// same tick does not count towards recovery.
			failing, transition = true, !ce.failing
			ce.sentAtFail = c.Messages
		case ce.failing && c.Messages >= ce.sentAtFail+collectorRecoverSends:
			// An unreachable collector surfaces ICMP unreachable on the write
			// after the datagram that drew it, so a dead one still takes one
			// datagram per socket before the failure shows: one success
			// proves nothing, two in a row with no failure is a collector
			// back.
			failing, transition = false, true
		default:
			failing = ce.failing
		}
		ce.fails, ce.failing = c.SendFails, failing
		if transition {
			out = append(out, pendingEvent{api.EventExportCollector, api.ExportCollectorEvent{
				Address: c.Address, Format: c.Format, Failing: failing, LastError: c.LastError}})
		}
	}
	for a := range sm.coll {
		if !seen[a] {
			delete(sm.coll, a)
		}
	}
	return out
}

// rates answers GET /v1/rates. window ≤ 10 minutes reads the second ring,
// health is the edge detector's present-tense view, for the state handlers
// whose counters can only say "ever": whether the flow table refused a create
// and a NAT pool ran dry within the last tick, and which collectors are
// failing by the same rule the export-collector event uses.
type samplerHealth struct {
	flowsFull, natOut bool
	failing           map[string]bool // collector address -> failing
}

func (sm *sampler) health() samplerHealth {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	h := samplerHealth{flowsFull: sm.flowsIsFull, natOut: sm.natIsOut, failing: map[string]bool{}}
	for a, ce := range sm.coll {
		h.failing[a] = ce.failing
	}
	return h
}

// annotateFlows and annotateNAT stamp that view onto the states a handler is
// about to return.
// Nil-safe on the sampler, which the tests construct the Server without.
func (s *Server) annotateFlows(f *api.FlowState) {
	if s.sampler == nil || !f.Enabled {
		return
	}
	h := s.sampler.health()
	f.Full = h.flowsFull
	for i := range f.Export.Collectors {
		f.Export.Collectors[i].Failing = h.failing[f.Export.Collectors[i].Address]
	}
}

func (s *Server) annotateNAT(n *api.NATState) {
	if s.sampler == nil || !n.Enabled {
		return
	}
	n.Exhausted = s.sampler.health().natOut
}

// longer the minute ring. iface "" = every interface.
func (sm *sampler) rates(window time.Duration, iface string) api.Rates {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	out := api.Rates{Sampled: true, Window: window.String(), Interfaces: map[string][]api.RateSample{}}
	pick := func(se *series) []api.RateSample {
		if window <= secondSamples*time.Second {
			return se.seconds.last(int(window / time.Second))
		}
		return se.minutes.last(int(window / time.Minute))
	}
	out.Step = 1
	if window > secondSamples*time.Second {
		out.Step = 60
	}
	out.Total = pick(sm.total)
	names := make([]string, 0, len(sm.ifs))
	for n := range sm.ifs {
		if iface == "" || n == iface || strings.HasPrefix(n, iface+".") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	for _, n := range names {
		out.Interfaces[n] = pick(sm.ifs[n])
	}
	return out
}
