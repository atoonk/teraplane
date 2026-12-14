package runner

import (
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/lacp"
)

// LACP for the bonds that ask for it. The protocol is internal/lacp; this is
// the wiring: slow-protocol frames come from the workers through slowSink,
// the monitor (bondsync.go) feeds them and the clock to one Aggregator per
// bond, and syncBond writes the result to the workers and sends the LACPDUs.

// lacpBond is one bond's protocol state. Guarded by bondMu.
type lacpBond struct {
	agg   *lacp.Aggregator
	ports map[uint16]string // member dataplane port -> interface name
	prio  int               // the system priority agg was built with
}

const (
	lacpPortPriority   = 32768 // every member the same: Teraplane has no standby preference
	lacpSystemPriority = 32768 // when the config gives none
)

// lacpConfigOf is the engine's configuration for a bond. The system ID is the
// bond's MAC. The key is the bond's interface ID plus one: unique per bond on
// this router, which is all a key has to be, and never zero.
func lacpConfigOf(ap bondApplied) lacp.Config {
	prio := ap.lacpPrio
	if prio == 0 {
		prio = lacpSystemPriority
	}
	return lacp.Config{
		System:         ap.mac,
		SystemPriority: uint16(prio),
		Key:            ap.ifID + 1,
		Passive:        ap.lacp == config.LACPPassive,
		Fast:           ap.lacpRate != config.LACPSlow,
	}
}

// lacpEnsure brings the set of Aggregators in line with the bonds: one for
// each bond that runs LACP, with that bond's members. A mode or rate change
// is made in place; a new system priority changes the bundle's identity, so
// that one starts over. Caller holds bondMu.
//
// Whatever is given up says so to the partner first (Aggregator.Leave, or
// RemovePort for one member): a bundle that is dropped because the bond no
// longer runs LACP or has a new system priority, and a member that left. The
// LACPDUs go out in the bond's next syncBond, after the workers have been
// told, as every other LACPDU does.
func (r *Runner) lacpEnsure(now time.Time) {
	for _, name := range r.bondNames() {
		ap, ports, _ := r.bondPorts(name)
		lb := r.lacp[name]
		if lb != nil && (ap.lacp == "" || lb.prio != ap.lacpPrio) {
			r.lacpDiscard(name, lb, now)
			lb = nil
		}
		if ap.lacp == "" {
			continue
		}
		cfg := lacpConfigOf(ap)
		if lb == nil {
			lb = &lacpBond{agg: lacp.New(cfg), ports: map[uint16]string{}, prio: ap.lacpPrio}
			if r.lacp == nil {
				r.lacp = map[string]*lacpBond{}
			}
			r.lacp[name] = lb
			delete(r.bondSig, name)
		}
		lb.agg.SetMode(cfg.Passive, cfg.Fast, now)
		lb.agg.SetMinLinks(ap.minLinks, now)
		want := map[uint16]string{}
		for i, m := range ap.members {
			want[ports[i]] = m
		}
		for p := range lb.ports {
			if _, ok := want[p]; !ok {
				lb.agg.RemovePort(p)
				delete(lb.ports, p)
			}
		}
		for i, m := range ap.members { // member order: the engine breaks ties by it
			p := ports[i]
			if _, ok := lb.ports[p]; ok {
				continue
			}
			// A member is a port this runner opened, so it has a MAC; if it
			// ever had none the LACPDUs would leave from 00:00:00:00:00:00,
			// which a partner still reads (it goes by the system ID).
			mac, _ := r.MACBytes(m)
			// The LACP port number is the dataplane port plus one: unique on
			// this router and never zero.
			lb.agg.AddPort(lacp.Port{ID: p, Number: p + 1, Priority: lacpPortPriority, MAC: mac})
			lb.ports[p] = m
		}
	}
	var gone []dataplane.RawFrame
	for name, lb := range r.lacp { // a bond that is gone
		if _, _, ok := r.bondPorts(name); !ok {
			r.lacpDiscard(name, lb, now)
			gone = append(gone, r.lacpBye[name]...)
			delete(r.lacpBye, name)
		}
	}
	r.txSlow(gone)
}

// lacpDiscard gives up a bond's Aggregator and keeps its goodbyes for the
// bond's next syncBond. Caller holds bondMu.
func (r *Runner) lacpDiscard(name string, lb *lacpBond, now time.Time) {
	lb.agg.Drain() // nothing older goes out after the goodbye
	lb.agg.Leave(now)
	for _, f := range lb.agg.Drain() {
		if r.lacpBye == nil {
			r.lacpBye = map[string][]dataplane.RawFrame{}
		}
		r.lacpBye[name] = append(r.lacpBye[name], dataplane.RawFrame{Port: f.Port, Data: f.Data})
	}
	delete(r.lacp, name)
	delete(r.bondSig, name)
}

// lacpReceive hands one slow-protocol frame to the bond its port belongs to.
// Caller holds bondMu.
func (r *Runner) lacpReceive(f slowFrame, now time.Time) {
	for _, lb := range r.lacp {
		if _, ok := lb.ports[f.port]; ok {
			lb.agg.Receive(f.port, f.data, now)
			return
		}
	}
}

// txSlow sends the LACPDUs, each out the member it names.
func (r *Runner) txSlow(frames []dataplane.RawFrame) {
	if len(frames) == 0 {
		return
	}
	if r.slowTx != nil {
		r.slowTx(frames)
		return
	}
	r.ExecOne(func(dp *dataplane.Dataplane) { dp.TxSlow(frames) })
}

// lacpLeave tells every LACP partner that this router is stopping
// (Aggregator.Leave), so the partner takes the links out of use now and not
// when its timeout runs out. Stop calls it once the monitor has ended, so
// nothing else drives the aggregators, and before the workers stop, so there
// is still one to send the LACPDUs. The workers stop sending on the bond
// first: what the partner is told must already be true.
//
// A router that is killed says nothing, and neither does one whose NIC drops
// the link when the process goes: for those the partner has the link state
// or its timeout.
func (r *Runner) lacpLeave() {
	r.bondMu.Lock()
	defer r.bondMu.Unlock()
	now := time.Now()
	if r.clock != nil {
		now = r.clock()
	}
	var out []dataplane.RawFrame
	var ifIDs []uint16
	for _, name := range r.bondNames() {
		lb := r.lacp[name]
		ap, _, ok := r.bondPorts(name)
		if lb == nil || !ok {
			continue
		}
		lb.agg.Drain() // nothing older goes out after the goodbye
		lb.agg.Leave(now)
		for _, f := range lb.agg.Drain() {
			out = append(out, dataplane.RawFrame{Port: f.Port, Data: f.Data})
		}
		ifIDs = append(ifIDs, ap.ifID)
		delete(r.bondSig, name)
	}
	if len(ifIDs) == 0 {
		return
	}
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
		for _, id := range ifIDs {
			dp.SetBondActive(id, nil)
		}
	})
	r.txSlow(out)
}

// ---- from the workers ----

// slowFrame is a slow-protocol frame and the member port it arrived on.
type slowFrame struct {
	port uint16
	data []byte
}

const (
	// slowQueue is how many frames may wait for the monitor. LACP sends at
	// most three a second per link, so this is room for a hundred links.
	slowQueue = 256
	// slowPerPort is how many frames one port may queue per LACP tick. A
	// port that floods slow-protocol frames then costs itself, not the
	// other members, whose LACPDUs would otherwise be crowded out of the
	// queue and time out.
	slowPerPort = 16
	// slowMaxLen is as much of a frame as is kept. No slow-protocol frame is
	// longer than 128 bytes (IEEE 802.3 Annex 57A).
	slowMaxLen = 128
)

// slowSink is the dataplane.SlowSink of every worker. SlowFrame runs in the
// receive path: it takes no lock, never blocks, and copies only what it will
// queue.
type slowSink struct {
	ch      chan slowFrame
	used    [256]atomic.Uint32 // frames queued this tick, by port (mod 256)
	dropped atomic.Uint64      // frames not queued: over the port's budget, or the queue was full
}

func newSlowSink() *slowSink { return &slowSink{ch: make(chan slowFrame, slowQueue)} }

func (s *slowSink) SlowFrame(port uint16, frame []byte) {
	if s.used[port&0xff].Add(1) > slowPerPort {
		s.dropped.Add(1)
		return
	}
	if len(frame) > slowMaxLen {
		frame = frame[:slowMaxLen]
	}
	select {
	case s.ch <- slowFrame{port, append([]byte(nil), frame...)}:
	default:
		s.dropped.Add(1)
	}
}

// refill gives every port its budget back. Called once per LACP tick.
func (s *slowSink) refill() {
	for i := range s.used {
		if s.used[i].Load() != 0 {
			s.used[i].Store(0)
		}
	}
}

// more returns first and whatever else is queued behind it.
func (s *slowSink) more(first slowFrame) []slowFrame {
	out := []slowFrame{first}
	for {
		select {
		case f := <-s.ch:
			out = append(out, f)
		default:
			return out
		}
	}
}

// ---- for show ----

// BondLACPMember is one member's LACP state.
type BondLACPMember struct {
	Name string
	lacp.PortStatus
}

// BondLACP is a bond's LACP state for display.
type BondLACP struct {
	Config  lacp.Config
	Members []BondLACPMember // in member order
	// Dropped counts slow-protocol frames the workers could not hand over,
	// router-wide: a member flooding them, or the monitor not keeping up.
	Dropped uint64
}

// BondLACPState returns a bond's LACP state. ok is false for a static bond.
func (r *Runner) BondLACPState(name string) (st BondLACP, ok bool) {
	r.bondMu.Lock()
	defer r.bondMu.Unlock()
	lb := r.lacp[name]
	if lb == nil {
		return st, false
	}
	st.Config = lb.agg.Config()
	for _, ps := range lb.agg.Status() {
		st.Members = append(st.Members, BondLACPMember{Name: lb.ports[ps.ID], PortStatus: ps})
	}
	if r.slow != nil {
		st.Dropped = r.slow.dropped.Load()
	}
	return st, true
}
