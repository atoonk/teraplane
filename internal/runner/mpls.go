package runner

// MPLS programming: the runner seam between label-route state and the
// per-worker dataplane. Two writers own label routes — the static `mpls {}`
// config block (SetMPLS) and the Linux Control Plane's netlink mirror
// (SetLcpMpls) — reconciled through one merge: STATIC WINS on a label
// collision, the loser is visible in show mpls, and either side's change
// reapplies only the labels whose effective state actually differs
// (fingerprint-diffed) in one mailbox round-trip. Labelled IP routes
// (imposition) are NOT handled here — they ride the RIB like any other
// route (rib.Path.Labels -> ApplyRoutes), so distance selection arbitrates
// them against unlabelled candidates for the same prefix.

import (
	"fmt"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// mplsDesiredLabel is one label route with every name resolved to dataplane
// identifiers, ready to program.
type mplsDesiredLabel struct {
	pop      bool
	payload  dataplane.MplsPayload // dispositions only; Any = read it off the wire
	popFib   dataplane.FibID
	popBound bool   // pop into the ingress interface's table
	popTable string // display only
	paths    []dataplane.MplsPath
}

// fp fingerprints the desired state so reconciles skip unchanged labels.
func (dl mplsDesiredLabel) fp() string { return fmt.Sprintf("%v", dl) }

// mplsDesired is the static block's desired state (interfaces + labels).
type mplsDesired struct {
	ifaces map[uint16]bool
	labels map[uint32]mplsDesiredLabel
}

// LcpMplsLabel is one netlink-learned (FRR/LDP-installed) label route, as
// the Linux Control Plane hands it over. Paths are pre-resolved to
// dataplane identifiers by the engine (it owns the TAP <-> interface map).
// There is no payload-family field on purpose: neither LDP nor the kernel
// route states it, so a learned disposition reads it off the wire.
type LcpMplsLabel struct {
	Pop   bool
	Paths []dataplane.MplsPath
}

// mplsLogicalIf resolves an mpls interface name ("eno1", "eno1.100", or a
// port whose own name holds a dot) the way validation did.
func mplsLogicalIf(cfg *config.Config, name string) config.LogicalIf {
	lif, _ := config.MPLSLogicalIf(cfg, name)
	return lif
}

// mplsDesiredOf computes the static desired state. Unresolvable pieces (an
// interface or next hop that doesn't map) are skipped — the same
// drop-that-path policy as ApplyRoutes — so a partial config programs what
// it can.
func (r *Runner) mplsDesiredOf(cfg *config.Config) mplsDesired {
	d := mplsDesired{
		ifaces: map[uint16]bool{},
		labels: map[uint32]mplsDesiredLabel{},
	}
	m := cfg.MPLS
	if m == nil {
		return d
	}
	for _, name := range m.Interfaces {
		if id, ok := r.IfID(mplsLogicalIf(cfg, name)); ok {
			d.ifaces[id] = true
		}
	}
	for label, lr := range m.Labels {
		dl := mplsDesiredLabel{}
		if lr.Pop {
			dl.pop = true
			// payload is meaningful only for a disposition: a swap/PHP entry
			// never hands the payload to an IP family here, so leaving it set
			// would be state nothing reads (the shape of the PayloadV6 bug).
			if lr.Payload == "ipv6" { // "" means ipv4 (grammar default)
				dl.payload = dataplane.MplsPayloadV6
			}
			dl.popTable = lr.Table
			if lr.Table == "" {
				dl.popBound = true
			} else if fib, ok := r.FibID(lr.Table); ok {
				dl.popFib = fib
			} else {
				continue
			}
			d.labels[label] = dl
			continue
		}
		for i, nh := range lr.NextHops {
			lif, err := config.ResolveNextHop(cfg, "", nh)
			if err != nil {
				continue
			}
			ifID, ok := r.IfID(lif)
			if !ok {
				continue
			}
			p := dataplane.MplsPath{IfID: ifID, Out: lr.Swap}
			if len(lr.Weights) == len(lr.NextHops) {
				p.Weight = lr.Weights[i]
			}
			if nh.Is6() {
				p.V6 = true
				p.NextHop6 = dataplane.IP6(nh.As16())
			} else {
				p.NextHop = be32(nh)
			}
			dl.paths = append(dl.paths, p)
		}
		if len(dl.paths) > 0 {
			d.labels[label] = dl
		}
	}
	return d
}

// mplsApplyLabel programs one label route (replace-in-place semantics).
func mplsApplyLabel(dp *dataplane.Dataplane, label uint32, dl mplsDesiredLabel) {
	if dl.pop {
		dp.AddMplsPop(label, dl.payload, dl.popFib, dl.popBound)
		return
	}
	dp.AddMplsSwap(label, dl.paths)
}

// mplsMergeLocked computes the effective label set (static wins), diffs it
// against the applied fingerprints, updates the bookkeeping, and returns
// what must be (re)programmed and what must be withdrawn. mapMu held.
func (r *Runner) mplsMergeLocked() (apply map[uint32]mplsDesiredLabel, dels []uint32) {
	eff := make(map[uint32]mplsDesiredLabel, len(r.mplsStaticLabels)+len(r.mplsLcpLabels))
	for l, dl := range r.mplsLcpLabels {
		eff[l] = dl
	}
	for l, dl := range r.mplsStaticLabels { // static wins a collision
		eff[l] = dl
	}
	apply = map[uint32]mplsDesiredLabel{}
	for l, dl := range eff {
		if f := dl.fp(); r.mplsLabelApplied[l] != f {
			apply[l] = dl
			r.mplsLabelApplied[l] = f
		}
	}
	for l := range r.mplsLabelApplied {
		if _, want := eff[l]; !want {
			dels = append(dels, l)
			delete(r.mplsLabelApplied, l)
		}
	}
	return apply, dels
}

// programMPLS is the boot path (per fresh worker): program the whole static
// desired set directly AND record it in the bookkeeping — without that, the
// static layer is invisible to the merge until the first commit, and a
// netlink label arriving before then would override a boot-time static one.
// LCP-learned labels are re-synced by the engine after a restart (the
// netlink mirror re-dumps). Idempotent across workers (same cfg).
func (r *Runner) programMPLS(dp *dataplane.Dataplane, cfg *config.Config) {
	r.mplsMu.Lock()
	defer r.mplsMu.Unlock()
	d := r.mplsDesiredOf(cfg)
	for id := range d.ifaces {
		dp.SetInterfaceMpls(id, true)
	}
	for label, dl := range d.labels {
		mplsApplyLabel(dp, label, dl)
	}
	r.mapMu.Lock()
	r.mplsIfApplied = d.ifaces
	r.mplsStaticLabels = d.labels
	for label, dl := range d.labels {
		r.mplsLabelApplied[label] = dl.fp()
	}
	r.mapMu.Unlock()
}

// SetMPLS reconciles the static mpls block (interface enablement + label
// routes) against an effective config, merging with any LCP-learned labels.
func (r *Runner) SetMPLS(cfg *config.Config) {
	r.mplsMu.Lock() // delta + program must be atomic against SetLcpMpls
	defer r.mplsMu.Unlock()
	d := r.mplsDesiredOf(cfg)
	r.mapMu.Lock()
	prevIf := r.mplsIfApplied
	r.mplsIfApplied = d.ifaces
	r.mplsStaticLabels = d.labels
	apply, dels := r.mplsMergeLocked()
	r.mapMu.Unlock()
	if r.testHookMplsReconcile != nil {
		r.testHookMplsReconcile()
	}

	r.Exec(func(dp *dataplane.Dataplane) {
		for id := range d.ifaces {
			dp.SetInterfaceMpls(id, true)
		}
		for id := range prevIf {
			if !d.ifaces[id] {
				dp.SetInterfaceMpls(id, false)
			}
		}
		for label, dl := range apply {
			mplsApplyLabel(dp, label, dl)
		}
		for _, label := range dels {
			dp.DeleteMplsLabel(label)
		}
	})
}

// SetLcpMpls declaratively replaces the LCP-learned label set (the engine's
// netlink mirror sends its complete current view; the merge sweeps stale
// entries and static config keeps priority on collisions).
func (r *Runner) SetLcpMpls(labels map[uint32]LcpMplsLabel) {
	r.mplsMu.Lock() // delta + program must be atomic against SetMPLS
	defer r.mplsMu.Unlock()
	conv := make(map[uint32]mplsDesiredLabel, len(labels))
	for l, v := range labels {
		if l < 16 || l > 0xfffff {
			continue
		}
		dl := mplsDesiredLabel{pop: v.Pop, popBound: v.Pop, paths: v.Paths}
		if v.Pop {
			// LDP does not signal the payload family and the kernel route does
			// not carry it: read it per packet instead of guessing IPv4, which
			// silently dropped every IPv6 packet on an LDP-learned label.
			dl.payload = dataplane.MplsPayloadAny
		}
		if !v.Pop && len(v.Paths) == 0 {
			continue
		}
		conv[l] = dl
	}
	r.mapMu.Lock()
	r.mplsLcpLabels = conv
	apply, dels := r.mplsMergeLocked()
	r.mapMu.Unlock()
	if r.testHookMplsReconcile != nil {
		r.testHookMplsReconcile()
	}
	if len(apply) == 0 && len(dels) == 0 {
		return
	}
	r.Exec(func(dp *dataplane.Dataplane) {
		for label, dl := range apply {
			mplsApplyLabel(dp, label, dl)
		}
		for _, label := range dels {
			dp.DeleteMplsLabel(label)
		}
	})
}

// MplsState is the operator view of the applied MPLS state (show mpls).
type MplsState struct {
	Interfaces []string
	Labels     []MplsLabelState
}

// MplsLabelState describes one label route as programmed.
type MplsLabelState struct {
	Label    uint32
	Op       string // swap | php | pop
	Out      []uint32
	Payload  string
	Table    string
	Source   string // static | linux-cp
	Shadowed bool   // an LCP label hidden by a static one (static wins)
	Pkts     uint64
	Bytes    uint64
}

// MplsSummary reports the applied state plus per-label counters summed
// across workers. Sources: the static config block and the LCP netlink
// mirror; a collision shows both rows, the LCP one marked shadowed.
func (r *Runner) MplsSummary(cfg *config.Config) MplsState {
	var st MplsState
	if cfg.MPLS != nil {
		st.Interfaces = append(st.Interfaces, cfg.MPLS.Interfaces...)
	}
	type row struct {
		dl       mplsDesiredLabel
		src      string
		shadowed bool
	}
	rows := map[uint32][]row{}
	r.mapMu.RLock()
	for l, dl := range r.mplsStaticLabels {
		rows[l] = append(rows[l], row{dl, "static", false})
	}
	for l, dl := range r.mplsLcpLabels {
		_, hidden := r.mplsStaticLabels[l]
		rows[l] = append(rows[l], row{dl, "linux-cp", hidden})
	}
	r.mapMu.RUnlock()
	if len(rows) == 0 {
		return st
	}
	labels := make([]uint32, 0, len(rows))
	for l := range rows {
		labels = append(labels, l)
	}
	for i := 1; i < len(labels); i++ { // insertion sort; label counts are small
		for j := i; j > 0 && labels[j-1] > labels[j]; j-- {
			labels[j-1], labels[j] = labels[j], labels[j-1]
		}
	}
	// ExecEach fans out CONCURRENTLY: every worker runs this on its own
	// goroutine, so each writes only its own slot and the fold happens here.
	// Accumulating into one shared map instead is fatal — a concurrent map
	// write is a runtime throw, which no recover can contain, so a routine
	// /metrics scrape would take the whole router down.
	type ctr struct{ p, b uint64 }
	per := make([][]ctr, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		row := make([]ctr, len(labels))
		for j, l := range labels {
			p, b := dp.MplsLabelCounter(l, true)
			p2, b2 := dp.MplsLabelCounter(l, false)
			row[j] = ctr{p + p2, b + b2}
		}
		per[i] = row
	})
	counters := make(map[uint32]ctr, len(labels))
	for _, row := range per {
		for j, c := range row {
			e := counters[labels[j]]
			counters[labels[j]] = ctr{e.p + c.p, e.b + c.b}
		}
	}
	for _, l := range labels {
		for _, rw := range rows[l] {
			ls := MplsLabelState{Label: l, Table: rw.dl.popTable,
				Source: rw.src, Shadowed: rw.shadowed}
			// Payload is a disposition-only property. A swap/PHP row leaves it
			// empty rather than printing a family it does not act on.
			if rw.dl.pop {
				switch rw.dl.payload {
				case dataplane.MplsPayloadV6:
					ls.Payload = "ipv6"
				case dataplane.MplsPayloadAny:
					ls.Payload = "any" // learned label: read off the wire per packet
				default:
					ls.Payload = "ipv4"
				}
			}
			switch {
			case rw.dl.pop:
				ls.Op = "pop"
			default:
				if len(rw.dl.paths) > 0 {
					ls.Out = rw.dl.paths[0].Out
				}
				if len(ls.Out) == 0 || (len(ls.Out) == 1 && ls.Out[0] == 3) {
					ls.Op = "php"
					ls.Out = nil
				} else {
					ls.Op = "swap"
				}
			}
			if !rw.shadowed { // counters belong to the label, credited to the owner
				ls.Pkts, ls.Bytes = counters[l].p, counters[l].b
			}
			st.Labels = append(st.Labels, ls)
		}
	}
	return st
}

// MplsStats sums the aggregate MPLS counters across workers.
func (r *Runner) MplsStats() dataplane.MplsStats {
	per := make([]dataplane.MplsStats, len(r.Workers)) // per-worker slot; see MplsSummary
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.Mpls })
	var total dataplane.MplsStats
	for _, s := range per {
		total.Switched += s.Switched
		total.SwitchedBytes += s.SwitchedBytes
		total.Imposed += s.Imposed
		total.ImposedBytes += s.ImposedBytes
		total.Disposed4 += s.Disposed4
		total.Disposed6 += s.Disposed6
		total.DisposedBytes += s.DisposedBytes
	}
	return total
}
