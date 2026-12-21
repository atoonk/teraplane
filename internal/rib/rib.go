// Package rib is the routing information base (docs/DESIGN-RIB.md): route
// candidates from many sources, best-path selection by administrative
// distance, and FIB deltas as the only output. It is pure control-plane —
// no goroutines, no locks, no dataplane types — and is owned by the
// engine, which serializes access.
//
// Observability is first-class: every candidate carries a computed Status
// and the reason for it (shadowed by whom, unresolved why), and Lookup
// returns the winning prefix together with the entire competing field —
// the raw material for "show route lookup <ip>" explanations.
package rib

import (
	"fmt"
	"net/netip"
	"sort"
	"time"

	"github.com/google/btree"

	"github.com/atoonk/teraplane/internal/config"
)

// Well-known sources, registered by New. Others (ephemeral agents,
// protocols) register at runtime.
const (
	SourceConnected = "connected" // mirror: programmed by interface lifecycle
	SourceLocal     = "local"     // mirror: our own addresses
	SourceStatic    = "static"    // config statics
)

// Default administrative distances (docs/DESIGN-RIB.md).
const (
	DistanceConnected = 0
	DistanceStatic    = 1
	DistanceEphemeral = 10 // default for registered sources
)

// Status of a candidate, always computed, never set.
type Status string

const (
	StatusActive     Status = "active"     // won selection; in the FIB
	StatusShadowed   Status = "shadowed"   // lost to a lower-distance candidate
	StatusUnresolved Status = "unresolved" // next hop not on a connected subnet
)

// Kind is what a route does with a packet that matches it. Every kind competes
// in the same selection: a discard, a next-table leak or a tunnel route is a
// candidate like any other, and wins or loses its prefix by distance.
type Kind uint8

const (
	KindNextHop   Kind = iota // forward to the route's resolved next hops
	KindDiscard               // drop (Junos discard, Cisco Null0); takes no next hop
	KindNextTable             // look the destination up again in Entry.NextTable (a VRF leak); takes no next hop
	KindTunnel                // send into the tunnel interface Entry.Tunnel (GRE, WireGuard); takes no next hop
)

func (k Kind) String() string {
	switch k {
	case KindDiscard:
		return "discard"
	case KindNextTable:
		return "next-table"
	case KindTunnel:
		return "tunnel"
	}
	return "next-hop"
}

// Path is one resolved on-link forwarding path: an ECMP member, or the sole
// path of an ordinary route. NextHop is the on-link immediate hop programmed
// into the FIB (post-recursion), reached through If.
type Path struct {
	NextHop netip.Addr
	If      config.LogicalIf
	Weight  uint16 // unequal-cost ECMP weight (0/1 = equal); parallel to Entry.NextHops
	// Labels is the MPLS stack imposed on this path, outermost first. When a
	// labelled route resolves recursively, the resolving route's (transport)
	// labels compose OUTSIDE this route's own (service) labels — the wire
	// order for BGP-over-LDP style stacking. nil = unlabelled.
	Labels []uint32
}

// samePath compares two resolved paths field-by-field (Path holds a slice,
// so == is unavailable).
func samePath(a, b Path) bool {
	if a.NextHop != b.NextHop || a.If != b.If || a.Weight != b.Weight ||
		len(a.Labels) != len(b.Labels) {
		return false
	}
	for i := range a.Labels {
		if a.Labels[i] != b.Labels[i] {
			return false
		}
	}
	return true
}

// Entry is one route candidate. Key: (Table, Prefix, Source).
type Entry struct {
	Table    string
	Prefix   netip.Prefix
	NextHop  netip.Addr // single-path next hop; unset for mirror/multipath entries
	Source   string
	Distance uint8
	Metric   uint32

	// NextHops carries an EQUAL-COST MULTIPATH (ECMP) route's next hops. When
	// len > 1 the route is multipath; len <= 1 uses NextHop. Each is resolved
	// independently (recursion collapses in the RIB); the resolvable subset
	// becomes the installed path set.
	NextHops []netip.Addr

	// Weights is an optional per-next-hop weight (parallel to NextHops) for
	// unequal-cost ECMP; nil / all-equal means equal-cost.
	Weights []uint16

	// Labels carries per-next-hop MPLS label stacks to impose (outermost
	// first), parallel to the effective next-hop set (a single-path entry
	// uses Labels[0]). nil = unlabelled route.
	Labels [][]uint32

	// If is set directly on mirror entries; for next-hop entries it is
	// filled by resolution.
	If config.LogicalIf

	// NextHopIf scopes a link-local next-hop to an egress interface. A
	// link-local next-hop (fe80::/10) is not covered by any connected subnet,
	// so it cannot be resolved by longest-prefix match alone; it is only
	// meaningful together with the interface it is reached on (the netlink
	// `via fe80::… dev X`). When set on a single-path link-local next-hop the
	// resolver treats it as directly on-link on this interface, leaving the
	// MAC to the neighbor table. Empty for ordinary routes.
	NextHopIf config.LogicalIf

	// Kind is what the route does: forward to its next hops (the zero value),
	// discard, continue the lookup in another table, or send into a tunnel.
	// Only the first names a next hop; the others are always installable.
	Kind Kind

	// NextTable is the table a KindNextTable route continues the lookup in,
	// and empty for every other kind. The RIB does not look into that table:
	// whether the destination has a route there is the target table's
	// business, decided per packet (and a leak into a table that has no route
	// for the destination drops it as no-route, like any miss).
	NextTable string

	// Tunnel is the tunnel interface a KindTunnel route sends into, and empty
	// for every other kind. It is a point-to-point interface with no next hop
	// to resolve, so the route needs nothing from the rest of the table. The
	// RIB does not know whether the interface exists or is up: the dataplane
	// side programs the route when it has the interface, and the engine asks
	// for the routes of a tunnel again (InstalledVia) when one is created.
	Tunnel string

	// Computed by selection (observability):
	Status     Status
	ShadowedBy string // source that won, when Status == StatusShadowed
	Reason     string // human explanation for non-active states

	// Resolution detail (observability + recursive routes): the on-link
	// next hop actually programmed into the FIB, and the prefix that
	// resolved it. For directly-connected next hops Immediate == NextHop
	// and ViaPrefix is the connected subnet; for recursive routes
	// (docs/DESIGN-RIB.md 5.4) ViaPrefix is the resolving route. For a
	// multipath route these mirror the FIRST resolved path; Paths holds all.
	Immediate netip.Addr
	ViaPrefix netip.Prefix
	Paths     []Path // resolved path set (len >= 1 when Status == active and !Drop)

	// Drop: this candidate, installed, drops what matches it. Its own Kind
	// says so, or none of its next hops has a path and at least one of them
	// lies inside an installed discard route (ViaPrefix names it): the remote
	// triggered blackhole, where a learned route points at a next hop the
	// operator has discarded. Such a route has no Paths.
	Drop bool

	// Static is a floating static route's next hops, grouped by distance
	// (lowest first; configured with two distances or more, BFD may have left
	// one); nil for every other entry, so a route from any other
	// source pays one pointer. A grouped entry has no NextHop, NextHops,
	// Weights or Labels of its own: selection uses the first group with a next
	// hop on a connected subnet, and that group's distance is the entry's
	// (EffectiveDistance). Shared between copies of the entry, never written.
	Static *StaticGroups

	// sel is the group of Static that selection chose (i+1), 0 for none.
	// Computed on every scoring pass, never compared; on the entry, not in
	// Static, which copies share.
	sel int
}

// StaticGroups is the next hops of a floating static route, one group per
// distance, lowest distance first.
type StaticGroups struct {
	Groups []StaticGroup
}

// StaticGroup is the next hops of one distance: ECMP among themselves, with
// optional weights and label stacks parallel to NextHops.
type StaticGroup struct {
	Distance uint8
	NextHops []netip.Addr
	Weights  []uint16
	Labels   [][]uint32
}

// group is the selected group of a grouped entry, nil when there is none.
func (e *Entry) group() *StaticGroup {
	if e.Static == nil || e.sel <= 0 || e.sel > len(e.Static.Groups) {
		return nil
	}
	return &e.Static.Groups[e.sel-1]
}

// EffectiveDistance is the distance the entry competes with: the selected
// group's for a floating static route, its own for every other.
//
// A floating route no group of which is usable shows its first group's: the
// distance it would compete with first.
func (e *Entry) EffectiveDistance() uint8 {
	if g := e.group(); g != nil {
		return g.Distance
	}
	if e.Static != nil && len(e.Static.Groups) > 0 {
		return e.Static.Groups[0].Distance
	}
	return e.Distance
}

// allNextHops is every next hop the entry may resolve through: a floating
// static route's of every group, used or not (the next-hop index must hear
// of a change that makes a standby group usable), else effectiveNextHops.
func (e *Entry) allNextHops() []netip.Addr {
	if e.Static == nil {
		return e.effectiveNextHops()
	}
	var out []netip.Addr
	for _, g := range e.Static.Groups {
		out = append(out, g.NextHops...)
	}
	return out
}

// sameStatic compares two entries' groups by value.
func sameStatic(a, b *StaticGroups) bool {
	if a == nil || b == nil {
		return a == b
	}
	if len(a.Groups) != len(b.Groups) {
		return false
	}
	for i := range a.Groups {
		x, y := a.Groups[i], b.Groups[i]
		if x.Distance != y.Distance || !sameAddrs(x.NextHops, y.NextHops) ||
			!sameWeights(x.Weights, y.Weights) || !sameLabelSets(x.Labels, y.Labels) {
			return false
		}
	}
	return true
}

func (e *Entry) effectiveNextHops() []netip.Addr {
	if e.Static != nil {
		if g := e.group(); g != nil {
			return g.NextHops
		}
		return nil
	}
	if len(e.NextHops) > 0 {
		return e.NextHops
	}
	if e.NextHop.IsValid() {
		return []netip.Addr{e.NextHop}
	}
	return nil
}

// effectiveWeights returns the per-next-hop weight slice parallel to
// effectiveNextHops (weighted ECMP), or nil for equal-cost.
func (e *Entry) effectiveWeights() []uint16 {
	if e.Static != nil {
		if g := e.group(); g != nil && len(g.NextHops) > 1 && len(g.Weights) == len(g.NextHops) {
			return g.Weights
		}
		return nil
	}
	if len(e.NextHops) > 0 && len(e.Weights) == len(e.NextHops) {
		return e.Weights
	}
	return nil
}

// effectiveLabels returns the per-next-hop label-stack slice parallel to
// effectiveNextHops, or nil for an unlabelled entry.
func (e *Entry) effectiveLabels() [][]uint32 {
	if e.Static != nil {
		if g := e.group(); g != nil && len(g.Labels) != 0 {
			return g.Labels
		}
		return nil
	}
	if len(e.Labels) == 0 {
		return nil
	}
	return e.Labels
}

func (e Entry) mirror() bool { return e.Source == SourceConnected || e.Source == SourceLocal }

// Op is one FIB programming operation — the RIB's only output. Mirror
// sources never produce ops (their dataplane programming lives with the
// interface lifecycle).
type Op struct {
	Add     bool // false = delete
	Table   string
	Prefix  netip.Prefix
	NextHop netip.Addr       // = Paths[0].NextHop (single-path convenience/logging)
	If      config.LogicalIf // = Paths[0].If; on a delete that yields, the address's interface
	Paths   []Path           // full path set on adds (len >= 1); >1 = ECMP
	Source  string           // for logging/events
	// Kind is what an add installs. A discard carries no NextHop, If or Paths;
	// a next-table leak carries none either and names its target in NextTable,
	// and a tunnel route names its interface in Tunnel.
	Kind      Kind
	NextTable string
	Tunnel    string
	// Yield marks a delete the RIB makes because the prefix now belongs to an
	// interface address: a connected or local entry exists for it, on If, and
	// outranks everything the RIB could install. The RIB never programs those
	// routes, but it is the only one that knows the slot has just changed
	// hands, so the delete says so and the dataplane side puts the address's
	// own route back when the interface already holds the address.
	//
	// That is the case a failed commit produces. A commit that removes an
	// address tells the RIB first, and a route configured for the same prefix
	// goes in over the connected one while the address is still there. When
	// the commit then fails before the address was removed, nothing re-adds
	// the address (it never left), the resync to the old config withdraws the
	// RIB's route, and without the yield the prefix was left with no route at
	// all on an interface that was up and addressed, until the next restart.
	Yield bool
}

func (o Op) String() string {
	if !o.Add && o.Yield {
		ifn := o.If.Device
		if o.If.VLAN != 0 {
			ifn = fmt.Sprintf("%s.%d", ifn, o.If.VLAN)
		}
		return fmt.Sprintf("del %s %s (yields to %s)", o.Table, o.Prefix, ifn)
	}
	if !o.Add {
		return fmt.Sprintf("del %s %s", o.Table, o.Prefix)
	}
	if o.Kind == KindDiscard {
		return fmt.Sprintf("add %s %s discard (%s)", o.Table, o.Prefix, o.Source)
	}
	if o.Kind == KindNextTable {
		return fmt.Sprintf("add %s %s next-table %s (%s)", o.Table, o.Prefix, o.NextTable, o.Source)
	}
	if o.Kind == KindTunnel {
		return fmt.Sprintf("add %s %s tunnel %s (%s)", o.Table, o.Prefix, o.Tunnel, o.Source)
	}
	if len(o.Paths) > 1 {
		return fmt.Sprintf("add %s %s via %d paths (%s)", o.Table, o.Prefix, len(o.Paths), o.Source)
	}
	return fmt.Sprintf("add %s %s via %s (%s)", o.Table, o.Prefix, o.NextHop, o.Source)
}

type sourceState struct {
	distance uint8
}

type installed struct {
	NextHop netip.Addr       // mirror of Paths[0] (recursion, reinstall, observability)
	If      config.LogicalIf // mirror of Paths[0]
	Source  string
	Paths   []Path // authoritative resolved path set (len >= 1 for a next-hop route, none otherwise)
	Kind    Kind   // what the FIB holds for the prefix
	// NextTable is the leak's target table when Kind is KindNextTable.
	NextTable string
	// Tunnel is the tunnel interface when Kind is KindTunnel.
	Tunnel string
}

// withdraw is the delete for a prefix the RIB had installed (from source src)
// and no longer does. It yields (Op.Yield) when the reason is an interface
// address: a mirror candidate at the prefix always wins, so its presence is the
// whole test. With a connected and a local entry on one prefix (a host address
// has both) either names the same interface.
func (t *table) withdraw(tname string, pfx netip.Prefix, src string) Op {
	op := Op{Add: false, Table: tname, Prefix: pfx, Source: src}
	bySrc := t.cands[pfx]
	m := bySrc.get(SourceLocal)
	if m == nil {
		m = bySrc.get(SourceConnected)
	}
	if m != nil {
		op.Yield, op.If = true, m.If
	}
	return op
}

// installedFor is the FIB entry a winning candidate becomes.
func installedFor(e *Entry) installed {
	in := installed{NextHop: e.Immediate, If: e.If, Source: e.Source, Paths: e.Paths}
	switch {
	case e.Drop: // its own kind, or a next hop inside a discard route
		in.Kind = KindDiscard
	case e.Kind == KindNextTable:
		in.Kind, in.NextTable = KindNextTable, e.NextTable
	case e.Kind == KindTunnel:
		in.Kind, in.Tunnel = KindTunnel, e.Tunnel
	}
	return in
}

// op is the add that programs in at (table, pfx).
func (in installed) op(table string, pfx netip.Prefix) Op {
	return Op{Add: true, Table: table, Prefix: pfx,
		NextHop: in.NextHop, If: in.If, Paths: in.Paths, Source: in.Source,
		Kind: in.Kind, NextTable: in.NextTable, Tunnel: in.Tunnel}
}

func sameInstalled(a, b installed) bool {
	if a.Kind != b.Kind || a.NextTable != b.NextTable || a.Tunnel != b.Tunnel || a.Source != b.Source ||
		len(a.Paths) != len(b.Paths) {
		return false
	}
	for i := range a.Paths {
		if !samePath(a.Paths[i], b.Paths[i]) {
			return false
		}
	}
	return true
}

// bySource is one prefix's candidates, at most one per source. Nearly every
// prefix has one, and a slice of one costs a fraction of what a map does.
//
// Never shrink one in place (no slices.Delete): SyncConnected ranges over a
// prefix's candidates while it deletes some, so a delete builds a new slice
// (deleteEntry) and a replace stores into the existing element (setEntry).
type bySource []*Entry

func (b bySource) get(source string) *Entry {
	for _, e := range b {
		if e.Source == source {
			return e
		}
	}
	return nil
}

type table struct {
	// blocked: the connected prefixes whose every owner is unusable. Such a
	// prefix has no candidate, and still stops recursion (SyncInterfaces).
	blocked map[netip.Prefix]bool
	// scoped: per interface named as the scope of a link-local next hop
	// (Entry.NextHopIf), the prefixes of the candidates that name it, with
	// how many do. A link in here matters to resolution without owning a
	// connected prefix. Kept by refEntry and unrefEntry.
	scoped map[config.LogicalIf]map[netip.Prefix]int32

	// candidates: prefix -> its entries, at most one per source
	cands map[netip.Prefix]bySource
	// mirrored: the prefixes with a connected or local candidate, so a sync
	// of the mirrors finds the ones to remove without a walk of every route.
	mirrored map[netip.Prefix]struct{}
	// what we've told the FIB (non-mirror winners only)
	installed map[netip.Prefix]installed

	// The next-hop index (leaf.go): every distinct next hop the candidates
	// name, and the same addresses in order. A function of cands alone.
	nh      map[netip.Addr]nhRef
	nhOrder *btree.BTreeG[netip.Addr]
	// touched: prefixes whose non-mirror candidates changed since the last
	// settle.
	touched map[netip.Prefix]struct{}
	// based: prefixes whose own selection a change of the base may have
	// changed since the last settle: a mirror candidate of them, their
	// availability, or the link of a scoped next hop of theirs. connChanged:
	// those of them whose connected candidate or availability changed, which
	// moves the resolution of the next hops inside them (scoped.go).
	based       map[netip.Prefix]struct{}
	connChanged map[netip.Prefix]struct{}
}

// RIB holds all tables. Not safe for concurrent use — the engine
// serializes.
type RIB struct {
	links   Links // the last snapshot; includes unnumbered interfaces, for explicitly scoped next hops
	sources map[string]*sourceState
	tables  map[string]*table

	// What changed since the last settle decides what the next one costs
	// (leaf.go, scoped.go). dirty: a source distance changed, so every table
	// is recomputed. based: a connected or local entry, the availability of
	// a connected prefix or the link of a scoped next hop changed, and the
	// tables' based sets name where; what depends on those prefixes is
	// recomputed, and nothing else. Otherwise the tables' touched sets name
	// the prefixes whose candidates changed (ntouched of them), and those
	// are rescored alone when each is a leaf. With none of these there is
	// nothing to compute: the result is a function of the candidates, the
	// distances and those links alone.
	dirty     bool
	based     bool
	connDirty bool // a connected entry or an unavailable prefix changed: the index's conn is stale
	ntouched  int
	settles   int // settles that did the work, fast or full (tests count them)
	// lastRegion: the prefixes the last scoped settle recomputed (verify).
	lastRegion int

	stats  Stats
	verify func(prefixes int, mismatch string) // debug cross-check (SetVerify)
	noFast bool                                // tests: every settle is a full one
}

func New() *RIB {
	return &RIB{
		sources: map[string]*sourceState{
			SourceConnected: {distance: DistanceConnected},
			SourceLocal:     {distance: DistanceConnected},
			SourceStatic:    {distance: DistanceStatic},
		},
		tables: map[string]*table{},
	}
}

func (r *RIB) tbl(name string) *table {
	t := r.tables[name]
	if t == nil {
		t = &table{cands: map[netip.Prefix]bySource{},
			installed: map[netip.Prefix]installed{}}
		r.tables[name] = t
	}
	return t
}

// RegisterSource creates (or re-distances) a dynamic source. Changing the
// distance reselects everything the source touches.
func (r *RIB) RegisterSource(name string, distance uint8) []Op {
	s := r.sources[name]
	if s == nil {
		r.sources[name] = &sourceState{distance: distance}
		return nil
	}
	if s.distance == distance {
		return nil
	}
	s.distance = distance
	r.dirty = true
	for _, t := range r.tables {
		for _, bySrc := range t.cands {
			if e := bySrc.get(name); e != nil {
				e.Distance = distance
			}
		}
	}
	return r.settle(nil)
}

// SourceDistance reports a source's distance (false = unregistered).
func (r *RIB) SourceDistance(name string) (uint8, bool) {
	s := r.sources[name]
	if s == nil {
		return 0, false
	}
	return s.distance, true
}

// Set adds or replaces one candidate (keyed table+prefix+source) and
// returns the FIB delta (settled: recursive dependents included).
func (r *RIB) Set(e Entry) ([]Op, error) {
	ops, err := r.setEntry(e)
	if err != nil {
		return nil, err
	}
	return r.settle(ops), nil
}

// check reports why e cannot be a candidate. It stores nothing, and every
// entry point that takes a list checks the whole list before it stores the
// first entry: a call that returns an error has changed nothing.
func (r *RIB) check(e Entry) error {
	if r.sources[e.Source] == nil {
		return fmt.Errorf("unregistered source %q", e.Source)
	}
	if e.Kind != KindNextHop {
		// A discard with a next hop would be two routes in one entry, and the
		// next-hop index (leaf.go) would track an address nothing resolves.
		if e.mirror() {
			return fmt.Errorf("route %s: a %s entry cannot be a %s route", e.Prefix, e.Source, e.Kind)
		}
		if e.NextHop.IsValid() || len(e.NextHops) != 0 || len(e.Weights) != 0 ||
			len(e.Labels) != 0 || e.NextHopIf != (config.LogicalIf{}) {
			return fmt.Errorf("route %s: a %s route takes no next hop", e.Prefix, e.Kind)
		}
	}
	if e.Static != nil {
		// The groups are the next hops: one place for them, or a change of
		// the other would read as no change.
		if e.Kind != KindNextHop || e.mirror() || e.NextHop.IsValid() || len(e.NextHops) != 0 ||
			len(e.Weights) != 0 || len(e.Labels) != 0 || e.NextHopIf != (config.LogicalIf{}) {
			return fmt.Errorf("route %s: a route with next-hop groups takes no other next hop", e.Prefix)
		}
		// One group is a floating route whose others BFD took away: it keeps
		// the groups' rule (a next hop on a connected subnet, or none).
		if len(e.Static.Groups) == 0 {
			return fmt.Errorf("route %s: a route with next-hop groups has none", e.Prefix)
		}
		for i, g := range e.Static.Groups {
			if len(g.NextHops) == 0 || g.Distance == 0 ||
				(i > 0 && g.Distance <= e.Static.Groups[i-1].Distance) {
				return fmt.Errorf("route %s: next-hop group %d is empty, at distance 0, or out of distance order", e.Prefix, i+1)
			}
		}
	}
	// The target is the whole of a next-table route and means nothing on any
	// other: stored there, a later change of it would read as a changed route.
	switch {
	case e.Kind == KindNextTable && e.NextTable == "":
		return fmt.Errorf("route %s: a next-table route names no table", e.Prefix)
	case e.Kind == KindNextTable && e.NextTable == e.Table:
		return fmt.Errorf("route %s: next-table cannot point at its own table %s", e.Prefix, e.Table)
	case e.Kind != KindNextTable && e.NextTable != "":
		return fmt.Errorf("route %s: a %s route takes no next-table", e.Prefix, e.Kind)
	case e.Kind == KindTunnel && e.Tunnel == "":
		return fmt.Errorf("route %s: a tunnel route names no interface", e.Prefix)
	case e.Kind != KindTunnel && e.Tunnel != "":
		return fmt.Errorf("route %s: a %s route takes no tunnel", e.Prefix, e.Kind)
	}
	return nil
}

func (r *RIB) setEntry(e Entry) ([]Op, error) {
	if err := r.check(e); err != nil {
		return nil, err
	}
	if e.Distance == 0 && !e.mirror() {
		e.Distance = r.sources[e.Source].distance
	}
	e.Prefix = e.Prefix.Masked()
	t := r.tbl(e.Table)
	bySrc := t.cands[e.Prefix]
	if old := bySrc.get(e.Source); old != nil && old.Kind == e.Kind && old.NextTable == e.NextTable &&
		old.Tunnel == e.Tunnel && old.NextHop == e.NextHop && sameAddrs(old.NextHops, e.NextHops) &&
		sameWeights(old.Weights, e.Weights) && sameLabelSets(old.Labels, e.Labels) &&
		old.Metric == e.Metric && old.NextHopIf == e.NextHopIf &&
		old.Distance == e.Distance && sameStatic(old.Static, e.Static) && (!e.mirror() || old.If == e.If) {
		// Idempotent. If on a non-mirror is computed, not input; NextHopIf
		// is input: it is the whole next hop of a link-local route.
		return nil, nil
	}
	ec := e
	replaced := false
	for i, old := range bySrc {
		if old.Source == e.Source {
			t.unrefEntry(old)
			bySrc[i], replaced = &ec, true
			break
		}
	}
	if !replaced {
		// Grown by exactly one: no spare capacity held per prefix.
		grown := make(bySource, len(bySrc)+1)
		copy(grown, bySrc)
		grown[len(bySrc)] = &ec
		t.cands[e.Prefix] = grown
	}
	t.refEntry(&ec)
	if ec.mirror() {
		if t.mirrored == nil {
			t.mirrored = map[netip.Prefix]struct{}{}
		}
		t.mirrored[ec.Prefix] = struct{}{}
	}
	r.changed(t, &ec)
	return nil, nil // settle computes the delta
}

// changed records that a candidate was stored or removed, for the next settle.
func (r *RIB) changed(t *table, e *Entry) {
	if !e.mirror() {
		r.touch(t, e.Prefix)
		return
	}
	r.base(t, e.Prefix, e.Source == SourceConnected)
}

// Delete withdraws one candidate; the next-best takes over.
func (r *RIB) Delete(tableName string, pfx netip.Prefix, source string) []Op {
	return r.settle(r.deleteEntry(tableName, pfx, source))
}

// Change is one edit in an Apply batch: a Set of Entry, or (Delete) the
// withdrawal of the candidate Entry.Table/Prefix/Source names.
type Change struct {
	Delete bool
	Entry  Entry
}

// resolvePaths resolves the next hops the entry uses now into its path set:
// the resolvable subset, recursion flattened, weights composed. firstVia is the
// prefix that resolved the first path; discardVia the first discard route a
// next hop fell into, stopVia the first next-table or tunnel route one stopped
// at. With a group (a floating static route's), its next hops are resolved
// instead of the entry's, and only on-link (onLinkAt): discardVia and stopVia
// stay empty then.
func (r *RIB) resolvePaths(tableName string, t *table, e *Entry, pfx netip.Prefix, g *StaticGroup) (paths []Path, firstVia, discardVia, stopVia netip.Prefix) {
	// resolve every next hop; the resolvable subset is the path set.
	type pathKey struct {
		nh  netip.Addr
		iff config.LogicalIf
		lbl string // label-stack fingerprint: differently-labelled paths never merge
	}
	seen := map[pathKey]int{} // (nexthop,if,labels) -> index in paths
	nhs := e.effectiveNextHops()
	weights := e.effectiveWeights()
	nhLabels := e.effectiveLabels()
	onLink := g != nil
	if onLink {
		nhs, weights, nhLabels = g.NextHops, nil, nil
		if len(g.NextHops) > 1 && len(g.Weights) == len(g.NextHops) {
			weights = g.Weights
		}
		if len(g.Labels) != 0 {
			nhLabels = g.Labels
		}
	}
	for i, nh := range nhs {
		var pp []Path
		var via netip.Prefix
		var drop, ok bool
		if onLink {
			// A group's next hop counts only on a connected subnet of an
			// interface the dataplane has (onLinkAt).
			if pp, via, ok = t.onLinkAt(nh, pfx); !ok {
				continue
			}
		} else {
			pp, via, drop, ok = r.resolveNextHop(tableName, e, nh, pfx)
		}
		if !ok {
			if via.IsValid() && !stopVia.IsValid() {
				stopVia = via // stopped at a next-table or tunnel route
			}
			continue
		}
		if drop {
			// Inside a discard route: this next hop adds no path. The
			// others still carry the route; with none, it discards.
			if !discardVia.IsValid() {
				discardVia = via
			}
			continue
		}
		if len(paths) == 0 {
			firstVia = via
		}
		ow := uint16(1) // outer (this next-hop's) weight, default 1
		if weights != nil && weights[i] != 0 {
			ow = weights[i]
		}
		var own []uint32 // this route's imposed stack for next hop i
		if nhLabels != nil && i < len(nhLabels) {
			own = nhLabels[i]
		}
		for _, p := range pp { // flatten + dedup: the union of inherited paths
			iw := p.Weight // inner (inherited underlay) weight, default 1
			if iw == 0 {
				iw = 1
			}
			eff := ow * iw // recursive weight composition: outer × inner
			if len(own) > 0 || len(p.Labels) > 0 {
				// compose stacks OUTERMOST FIRST: the resolving route's
				// (transport) labels wrap this route's own (service)
				// labels. Copy — inherited slices belong to installed
				// entries and must never be appended to in place.
				lbl := make([]uint32, 0, len(p.Labels)+len(own))
				lbl = append(lbl, p.Labels...)
				lbl = append(lbl, own...)
				p.Labels = lbl
			}
			key := pathKey{p.NextHop, p.If, labelFP(p.Labels)}
			if idx, dup := seen[key]; dup {
				paths[idx].Weight += eff // same on-link labelled path via two next-hops: sum contributions
				continue
			}
			p.Weight = eff
			seen[key] = len(paths)
			paths = append(paths, p)
		}
	}
	canonicalizeWeights(paths) // reduce to lowest terms; all-equal => equal-cost (0)
	return paths, firstVia, discardVia, stopVia
}

// onLinkAt resolves a floating static route's next hop on-link: the longest
// connected subnet that holds it. The connected candidates are those of
// interfaces the dataplane has (the engine's mirrorsLocked filters the
// others out), so an interface that is gone takes its subnet with it. It reads only the candidates as given, never
// what selection made of them, so a group's eligibility cannot depend on the
// floating route itself: a more specific route that forwards towards the
// gateway is looked past (one that went through the floating route would
// otherwise block it, which unblocked it, and so on), and one declared to
// discard, continue in another table or go into a tunnel over the next hop
// blocks it, whether or not it wins its prefix (whether it does can depend on
// the floating route too). A route that only inherits a discard through its
// own next hop is a forwarding route here. self is excluded, as in resolve.
func (t *table) onLinkAt(nh netip.Addr, self netip.Prefix) (paths []Path, via netip.Prefix, ok bool) {
	if nh.Is6() && nh.IsLinkLocalUnicast() {
		return nil, netip.Prefix{}, false // a link-local next hop names no link here
	}
	for l := nh.BitLen(); l >= 0; l-- {
		pfx, err := nh.Prefix(l)
		// An unavailable subnet still binds the next hop, even for a
		// candidate at that very prefix. Only a longer match can bypass it.
		if len(t.blocked) != 0 && t.blocked[pfx] {
			return nil, netip.Prefix{}, false
		}
		if err != nil || pfx == self {
			continue
		}
		bySrc := t.cands[pfx]
		if bySrc == nil {
			continue
		}
		if c := bySrc.get(SourceConnected); c != nil {
			return []Path{{NextHop: nh, If: c.If}}, pfx, true
		}
		for _, c := range bySrc {
			if !c.mirror() && c.Kind != KindNextHop {
				return nil, netip.Prefix{}, false
			}
		}
	}
	return nil, netip.Prefix{}, false
}

// Apply makes a batch of edits in order and settles ONCE, returning the FIB
// delta of the whole batch. errs[i] is changes[i]'s error (nil when applied);
// a failed edit does not stop the rest, as it would not have stopped the next
// of the equivalent sequence of Set and Delete calls.
//
// settle recomputes every table from scratch, so it costs the size of the RIB
// however small the change. Set and Delete pay that per call, and a source
// that feeds routes one at a time is quadratic: linux-cp importing a 200k
// transit table did ~180 routes/s falling to ~3/s, and never finished. Apply
// is the same edits for one settle. The settled result is the one the
// sequence would have reached; only the intermediate states, which nothing
// could act on, are skipped -- and with them their FIB churn.
func (r *RIB) Apply(changes []Change) (ops []Op, errs []error) {
	errs = make([]error, len(changes))
	for i, c := range changes {
		if c.Delete {
			ops = append(ops, r.deleteEntry(c.Entry.Table, c.Entry.Prefix, c.Entry.Source)...)
			continue
		}
		o, err := r.setEntry(c.Entry)
		if err != nil {
			errs[i] = err
			continue
		}
		ops = append(ops, o...)
	}
	return r.settle(ops), errs
}

func (r *RIB) deleteEntry(tableName string, pfx netip.Prefix, source string) []Op {
	pfx = pfx.Masked()
	t := r.tbl(tableName)
	bySrc := t.cands[pfx]
	old := bySrc.get(source)
	if old == nil {
		return nil
	}
	if len(bySrc) == 1 {
		delete(t.cands, pfx)
	} else {
		// A fresh slice, not a delete in place: SyncConnected ranges over a
		// prefix's slice and deletes two sources from it in turn, and must
		// still see the second after the first is gone.
		rest := make(bySource, 0, len(bySrc)-1)
		for _, e := range bySrc {
			if e != old {
				rest = append(rest, e)
			}
		}
		t.cands[pfx] = rest
	}
	t.unrefEntry(old)
	if old.mirror() && t.cands[pfx].get(SourceConnected) == nil && t.cands[pfx].get(SourceLocal) == nil {
		delete(t.mirrored, pfx)
	}
	r.changed(t, old)
	return nil // settle computes the delta
}

// FlushSource withdraws every candidate of a source across all tables
// (agent death, lease expiry, session down).
func (r *RIB) FlushSource(source string) []Op {
	var ops []Op
	for tname, t := range r.tables {
		for pfx, bySrc := range t.cands {
			if bySrc.get(source) != nil {
				ops = append(ops, r.deleteEntry(tname, pfx, source)...)
			}
		}
	}
	return r.settle(ops)
}

// SyncSource declaratively replaces a source's entire candidate set (the
// level-triggered form: agents send their full table, the RIB diffs).
func (r *RIB) SyncSource(source string, entries []Entry) ([]Op, error) {
	if r.sources[source] == nil {
		return nil, fmt.Errorf("unregistered source %q", source)
	}
	// Refuse the whole set before storing any of it. A sync that stopped at
	// its first bad entry left the ones before it stored and unsettled: in
	// show rib with no status, and in the FIB only once some later change
	// settled them; and the routes the sync meant to withdraw stayed.
	for _, e := range entries {
		if e.Source != source {
			return nil, fmt.Errorf("entry %s has source %q, syncing %q", e.Prefix, e.Source, source)
		}
		if err := r.check(e); err != nil {
			return nil, err
		}
	}
	want := map[string]map[netip.Prefix]bool{} // table -> prefixes
	var ops []Op
	for _, e := range entries {
		o, err := r.setEntry(e)
		if err != nil {
			return nil, err
		}
		ops = append(ops, o...)
		if want[e.Table] == nil {
			want[e.Table] = map[netip.Prefix]bool{}
		}
		want[e.Table][e.Prefix.Masked()] = true
	}
	for tname, t := range r.tables {
		for pfx, bySrc := range t.cands {
			if bySrc.get(source) != nil && !want[tname][pfx] {
				ops = append(ops, r.deleteEntry(tname, pfx, source)...)
			}
		}
	}
	return r.settle(ops), nil
}

// SyncSourceTable declaratively replaces a source's candidate set WITHIN ONE
// TABLE only (the per-VRF form of SyncSource): a per-table protocol instance
// sends its full best-path set for its table without disturbing the same
// source's routes in other tables. Every entry must be for `table`.
func (r *RIB) SyncSourceTable(source, table string, entries []Entry) ([]Op, error) {
	if r.sources[source] == nil {
		return nil, fmt.Errorf("unregistered source %q", source)
	}
	for _, e := range entries { // all of it or none: see SyncSource
		if e.Source != source {
			return nil, fmt.Errorf("entry %s has source %q, syncing %q", e.Prefix, e.Source, source)
		}
		if e.Table != table {
			return nil, fmt.Errorf("entry %s has table %q, syncing table %q", e.Prefix, e.Table, table)
		}
		if err := r.check(e); err != nil {
			return nil, err
		}
	}
	want := map[netip.Prefix]bool{}
	var ops []Op
	for _, e := range entries {
		o, err := r.setEntry(e)
		if err != nil {
			return nil, err
		}
		ops = append(ops, o...)
		want[e.Prefix.Masked()] = true
	}
	if t := r.tables[table]; t != nil {
		for pfx, bySrc := range t.cands {
			if bySrc.get(source) != nil && !want[pfx] {
				ops = append(ops, r.deleteEntry(table, pfx, source)...)
			}
		}
	}
	return r.settle(ops), nil
}

// SyncConnected declaratively replaces the connected+local mirror sets
// while retaining the last interface snapshot (initially all up). The
// connected set is also the resolution set, so a change can flip next-hop
// candidates between active and unresolved: the settle recomputes what
// depends on the prefixes that changed (scoped.go).
func (r *RIB) SyncConnected(mirrors []Entry) []Op {
	ops, _ := r.SyncInterfaces(mirrors, r.links)
	return ops
}

func (r *RIB) syncMirrors(mirrors []Entry, ops []Op) []Op {
	seen := map[string]map[netip.Prefix]map[string]bool{}
	for _, e := range mirrors {
		if !e.mirror() {
			continue
		}
		e.Distance = DistanceConnected
		o, _ := r.setEntry(e) // mirror sources are pre-registered
		ops = append(ops, o...)
		if seen[e.Table] == nil {
			seen[e.Table] = map[netip.Prefix]map[string]bool{}
		}
		p := e.Prefix.Masked()
		if seen[e.Table][p] == nil {
			seen[e.Table][p] = map[string]bool{}
		}
		seen[e.Table][p][e.Source] = true
	}
	for tname, t := range r.tables {
		for pfx := range t.mirrored { // deleteEntry may remove pfx: allowed in a range
			for _, src := range []string{SourceConnected, SourceLocal} {
				if t.cands[pfx].get(src) != nil && !seen[tname][pfx][src] {
					ops = append(ops, r.deleteEntry(tname, pfx, src)...)
				}
			}
		}
	}
	// the resolution set changed: settle recomputes what depends on it
	return r.settle(ops)
}

// ReinstallOps returns the ops to program a fresh FIB from the current
// selection (port restart: workers came back empty).
func (r *RIB) ReinstallOps() []Op {
	var ops []Op
	for tname, t := range r.tables {
		for pfx, inst := range t.installed {
			ops = append(ops, inst.op(tname, pfx))
		}
	}
	sortOps(ops)
	return ops
}

// InstalledVia returns the ops that program the installed routes into the
// named tunnel interfaces, in every table. It is ReinstallOps for the routes
// of those tunnels: what the engine asks for when a tunnel interface is
// created, or torn down and created again, after the RIB selected the routes
// into it. The RIB has no delta to report for them (nothing about the routes
// changed), and the dataplane could not program them while the interface was
// missing, or lost them with the old one.
func (r *RIB) InstalledVia(tunnels []string) []Op {
	if len(tunnels) == 0 {
		return nil
	}
	want := make(map[string]bool, len(tunnels))
	for _, n := range tunnels {
		want[n] = true
	}
	var ops []Op
	for tname, t := range r.tables {
		for pfx, inst := range t.installed {
			if inst.Kind == KindTunnel && want[inst.Tunnel] {
				ops = append(ops, inst.op(tname, pfx))
			}
		}
	}
	sortOps(ops)
	return ops
}

// InstalledAt returns install ops for what the RIB has selected at exactly the
// given prefixes, in every table. It is what the engine asks for when the
// workers wrote and removed a route at a prefix by themselves (a virtual
// router that took a subnet and gave it up between two reads): the slot is
// empty there, and the RIB, which was told of neither, has no delta to report.
// Installing again a route that is there changes nothing.
func (r *RIB) InstalledAt(prefixes []netip.Prefix) []Op {
	var ops []Op
	for tname, t := range r.tables {
		for _, pfx := range prefixes {
			if inst, ok := t.installed[pfx]; ok {
				ops = append(ops, inst.op(tname, pfx))
			}
		}
	}
	sortOps(ops)
	return ops
}

// --- selection ---------------------------------------------------------------

// resolve finds how to reach a next hop within a table: the longest covering
// prefix among connected subnets and installed routes. A connected subnet
// resolves the next hop to ITSELF on-link (one path). An installed route
// resolves it to that route's ENTIRE already-resolved path set — so a route
// recursing through an ECMP route inherits the full multipath (recursion
// collapses to one step because installed entries are always fully resolved;
// chains converge in the settle fixpoint, and loops never install). self is
// excluded so a route cannot resolve through itself.
//
// An installed DISCARD route resolves the next hop too, to no path at all:
// the walk stops there (drop reports it) and does not go on to a shorter
// route. A next hop the operator has discarded is not reachable by the
// default route.
//
// An installed NEXT-TABLE route stops the walk as well, and resolves nothing:
// ok is false and via names the leak. A packet to that next hop would be
// looked up in the other table, and the RIB resolves a next hop inside one
// table only. Going on to a shorter route would install a path the next hop's
// own traffic does not take.
//
// An installed TUNNEL route does the same. The tunnel is a point-to-point
// interface with no neighbours, so there is no on-link next hop to hand the
// route above: what it could inherit is the tunnel itself, with the next hop
// dropped. That is a decision for whoever configures the route (a route into
// the tunnel says it directly), so the RIB does not make it by recursion.

// resolveNextHop resolves one of an entry's next hops. It first honors an
// interface-scoped link-local next-hop (Entry.NextHopIf, from a netlink
// `via fe80::… dev X`): such a next-hop is on-link on that interface and
// resolvable by no connected subnet, so it is returned directly on-link with
// the MAC left to the neighbor table. Everything else falls through to the
// ordinary longest-prefix resolve.
func (r *RIB) resolveNextHop(tableName string, e *Entry, nh netip.Addr, self netip.Prefix) (paths []Path, via netip.Prefix, drop, ok bool) {
	if nh.Is6() && nh.IsLinkLocalUnicast() {
		if e.NextHopIf.Device != "" && len(e.effectiveNextHops()) == 1 && r.links.usable(tableName, e.NextHopIf) {
			return []Path{{NextHop: nh, If: e.NextHopIf}}, netip.PrefixFrom(nh, nh.BitLen()), false, true
		}
		// A link-local next hop with no interface names a link nobody has
		// named. Falling through to the ordinary resolve walks it down to
		// whatever covers ::/0, which quietly hands the route the DEFAULT
		// route's next hop -- a prefix the operator scoped to a private link
		// leaves by the internet-facing path instead, and nothing says so.
		// Unresolved is the honest answer; config validation refuses this at
		// commit, and boot tolerates it precisely because it is inert.
		return nil, netip.Prefix{}, false, false
	}
	return r.resolve(tableName, nh, self)
}

func (r *RIB) resolve(tableName string, nh netip.Addr, self netip.Prefix) (paths []Path, via netip.Prefix, drop, ok bool) {
	t := r.tables[tableName]
	if t == nil {
		return nil, netip.Prefix{}, false, false
	}
	// Longest-prefix match by descending mask length: probe nh/L for L from the
	// full address length down to 0 and take the first (longest) covering prefix.
	// This is O(bits) map lookups instead of an O(routes) scan — the difference
	// between a RIB that settles a million routes in seconds and one that never
	// does. A connected subnet resolves the next hop on-link; a longer installed
	// route inherits its full resolved path set. At equal length connected wins
	// (it's checked first), matching the previous scan's ordering.
	for l := nh.BitLen(); l >= 0; l-- {
		pfx, err := nh.Prefix(l)
		if len(t.blocked) != 0 && t.blocked[pfx] {
			return nil, netip.Prefix{}, false, false
		}
		if err != nil || pfx == self {
			continue
		}
		if bySrc := t.cands[pfx]; bySrc != nil {
			if c := bySrc.get(SourceConnected); c != nil {
				return []Path{{NextHop: nh, If: c.If}}, pfx, false, true // on-link
			}
		}
		if inst, ok := t.installed[pfx]; ok {
			switch inst.Kind {
			case KindDiscard:
				return nil, pfx, true, true
			case KindNextTable, KindTunnel:
				return nil, pfx, false, false
			}
			return inst.Paths, pfx, false, true // inherit the full resolved set
		}
	}
	return nil, netip.Prefix{}, false, false
}

// score computes one prefix's winner against the CURRENT (possibly
// partial) installed set, updating candidate statuses. Returns the best
// candidate (nil = none resolvable).
func (r *RIB) score(tableName string, t *table, pfx netip.Prefix, incumbent string) *Entry {
	var best *Entry
	for _, e := range sortedCandidates(t.cands[pfx]) {
		if e.mirror() {
			e.Status, e.Reason, e.ShadowedBy = StatusActive, "", "" // provisional
		} else if e.Kind != KindNextHop {
			// Nothing to resolve: a discard, a leak and a tunnel route are
			// always installable.
			e.If, e.Immediate, e.ViaPrefix, e.Paths = config.LogicalIf{}, netip.Addr{}, netip.Prefix{}, nil
			e.Drop = e.Kind == KindDiscard
			e.Status, e.Reason, e.ShadowedBy = StatusActive, "", ""
		} else {
			var paths []Path
			var firstVia, discardVia, stopVia netip.Prefix
			if e.Static == nil {
				paths, firstVia, discardVia, stopVia = r.resolvePaths(tableName, t, e, pfx, nil)
			} else {
				// A floating static route: the first group (lowest distance)
				// with a next hop on a connected subnet is the route. With
				// none, it is unresolved: a next hop that only resolves
				// through another route (the default) is not one to fail
				// back to.
				e.sel = 0
				for g := range e.Static.Groups {
					if paths, firstVia, _, _ = r.resolvePaths(tableName, t, e, pfx, &e.Static.Groups[g]); len(paths) > 0 {
						e.sel = g + 1 // the group selection chose (EffectiveDistance, effectiveNextHops)
						break
					}
				}
				if len(paths) == 0 {
					e.Status, e.ShadowedBy = StatusUnresolved, ""
					const usable = "a next hop on a connected subnet of an interface in the dataplane, not covered by a discard, next-table or tunnel route"
					if len(e.Static.Groups) == 1 {
						e.Reason = "its next-hop group has no next hop that can be used: none is " + usable[len("a next hop "):]
					} else {
						e.Reason = fmt.Sprintf("none of its %d next-hop groups has %s", len(e.Static.Groups), usable)
					}
					e.Drop = false
					e.If, e.Immediate, e.ViaPrefix, e.Paths = config.LogicalIf{}, netip.Addr{}, netip.Prefix{}, nil
					continue
				}
			}
			e.Drop = false
			if len(paths) == 0 && discardVia.IsValid() {
				e.If, e.Immediate, e.Paths = config.LogicalIf{}, netip.Addr{}, nil
				e.ViaPrefix, e.Drop = discardVia, true
				e.Status, e.Reason, e.ShadowedBy = StatusActive, "", ""
			} else if len(paths) == 0 {
				e.Status = StatusUnresolved
				tunnel := stopVia.IsValid() && t.installed[stopVia].Kind == KindTunnel
				switch {
				case tunnel && len(e.NextHops) > 1:
					e.Reason = fmt.Sprintf("none of %d next hops is resolvable: tunnel route %s covers one of them", len(e.NextHops), stopVia)
				case tunnel:
					e.Reason = fmt.Sprintf("next hop %s lies inside tunnel route %s, and a next hop is not resolved through a tunnel", e.NextHop, stopVia)
				case stopVia.IsValid() && len(e.NextHops) > 1:
					e.Reason = fmt.Sprintf("none of %d next hops is resolvable in this table: next-table route %s covers one of them", len(e.NextHops), stopVia)
				case stopVia.IsValid():
					e.Reason = fmt.Sprintf("next hop %s lies inside next-table route %s, and a next hop is resolved in its own table only", e.NextHop, stopVia)
				case len(e.NextHops) > 1:
					e.Reason = fmt.Sprintf("none of %d next hops is on a connected subnet or resolvable route", len(e.NextHops))
				default:
					e.Reason = fmt.Sprintf("next hop %s is not on any connected subnet or resolvable route", e.NextHop)
				}
				e.ShadowedBy = ""
				e.If, e.Immediate, e.ViaPrefix, e.Paths = config.LogicalIf{}, netip.Addr{}, netip.Prefix{}, nil
				continue
			} else {
				e.Paths = paths
				e.If, e.Immediate, e.ViaPrefix = paths[0].If, paths[0].NextHop, firstVia
				e.Status, e.Reason, e.ShadowedBy = StatusActive, "", ""
			}
		}
		if best == nil || less(e, best, incumbent) {
			best = e
		}
	}
	for _, e := range t.cands[pfx] {
		if e == best || e.Status == StatusUnresolved {
			continue
		}
		e.Status = StatusShadowed
		e.ShadowedBy = best.Source
		e.Reason = fmt.Sprintf("shadowed by %s (distance %d < %d)", best.Source, best.EffectiveDistance(), e.EffectiveDistance())
	}
	return best
}

// settle recomputes every table's installed set as a LEAST FIXPOINT from
// scratch: resolution starts from connected subnets only, and routes join
// as they become resolvable. Recursion chains converge pass by pass. Two
// routes whose next hops lie only inside each other never join: they cannot
// bootstrap from an empty set, and reusing prior installed state here is
// exactly the stale self-sustaining-loop bug this design avoids. Under a
// covering route they do join, both through the covering route's paths,
// which is where the packets would go anyway. Ops = diff vs the previous
// installed set; incumbent stability is judged against it too.
//
// A call with nothing changed since the last one returns at once: every commit
// re-syncs the connected set and the static routes, almost always to what they
// already were, and each of those used to cost the whole table (two full
// settles for a commit that touched no route, 11 s of engine lock at 1M).
//
// A change that can alter no prefix but its own is not settled this way at
// all: see leaf.go. Nor is a change of the base: see scoped.go.
func (r *RIB) settle(prior []Op) []Op {
	switch {
	case r.dirty:
		return r.settleFull(prior, causeBase)
	case r.ntouched == 0 && !r.based:
		return dedupeOps(prior)
	case r.noFast && r.based:
		return r.settleFull(prior, causeBase)
	case r.noFast:
		return r.settleFull(prior, causeResolver)
	case r.verify != nil:
		return r.settleVerified(prior)
	}
	if ops, ok := r.settleIncremental(); ok {
		if len(prior) == 0 {
			return ops
		}
		return dedupeOps(append(prior, ops...))
	}
	return r.settleFull(prior, causeResolver)
}

// Why a full settle ran.
const (
	causeBase     = "base"     // a distance changed (or, with noFast, a connected or local entry)
	causeResolver = "resolver" // a changed prefix covers a next hop
	causeVerify   = "verify"   // SetVerify's cross-check; not counted
)

// settleFull is the settle described above: every table, from empty.
func (r *RIB) settleFull(prior []Op, cause string) []Op {
	start := time.Now()
	defer func() {
		d := time.Since(start)
		r.stats.Full++
		r.stats.FullTime += d
		r.stats.LastFull = d
		if d > r.stats.MaxFull {
			r.stats.MaxFull = d
		}
		switch cause {
		case causeBase:
			r.stats.FullBase++
			r.stats.LastFullCause = "a source distance changed"
		case causeResolver:
			r.stats.FullResolver++ // settleLeaves named the prefix
		}
	}()
	r.dirty = false
	r.clearTouched()
	if r.connDirty {
		r.connDirty = false
		for _, t := range r.tables {
			t.refreshConn()
		}
	}
	r.settles++
	ops := prior
	for tname, t := range r.tables {
		old := t.installed
		t.installed = map[netip.Prefix]installed{}
		for pass := 0; pass < 16; pass++ {
			changed := false
			for pfx := range t.cands {
				incumbent := old[pfx].Source
				best := r.score(tname, t, pfx, incumbent)
				if best == nil || best.mirror() {
					if _, has := t.installed[pfx]; has {
						delete(t.installed, pfx)
						changed = true
					}
					continue
				}
				want := installedFor(best)
				if cur, has := t.installed[pfx]; !has || !sameInstalled(cur, want) {
					t.installed[pfx] = want
					changed = true
				}
			}
			if !changed {
				break
			}
		}
		// one final scoring pass so statuses reflect the converged set
		for pfx := range t.cands {
			r.score(tname, t, pfx, old[pfx].Source)
		}
		// delta vs what the FIB currently has
		for pfx, o := range old {
			if _, has := t.installed[pfx]; !has {
				ops = append(ops, t.withdraw(tname, pfx, o.Source))
			}
		}
		for pfx, n := range t.installed {
			if o, has := old[pfx]; !has || !sameInstalled(o, n) {
				ops = append(ops, n.op(tname, pfx))
			}
		}
	}
	return dedupeOps(ops)
}

// less orders candidates: distance, then metric, then incumbent
// stability (an equal-cost newcomer never displaces the installed
// source), then source name for determinism.
func less(a, b *Entry, incumbent string) bool {
	if da, db := a.EffectiveDistance(), b.EffectiveDistance(); da != db {
		return da < db
	}
	if a.Metric != b.Metric {
		return a.Metric < b.Metric
	}
	if (a.Source == incumbent) != (b.Source == incumbent) {
		return a.Source == incumbent
	}
	return a.Source < b.Source
}

func sortedCandidates(bySrc bySource) []*Entry {
	out := make([]*Entry, 0, len(bySrc))
	for _, e := range bySrc {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Source < out[j].Source })
	return out
}

// --- observability ------------------------------------------------------------

// Match is the result of Lookup: the winning prefix and its full
// candidate field — the substrate of "show route lookup <ip>".
type Match struct {
	Prefix     netip.Prefix
	Best       Entry
	Candidates []Entry // all candidates of Prefix, statuses included
	// Longer prefixes that contain the address but have no active
	// candidate (they exist but can't win — worth explaining).
	InactiveLonger []netip.Prefix
}

// Lookup performs a control-plane longest-prefix match for ip: the
// longest prefix with an active winner. It mirrors what the FIB does,
// with the why attached.
func (r *RIB) Lookup(tableName string, ip netip.Addr) (Match, bool) {
	t := r.tables[tableName]
	if t == nil {
		return Match{}, false
	}
	if !ip.IsValid() || ip.Zone() != "" {
		return Match{}, false // no prefix contains a zoned address
	}
	// Longest first, by probing each length: a scan of every prefix cost
	// 11.5 ms a lookup at a million routes.
	var m Match
	for l := ip.BitLen(); l >= 0; l-- {
		pfx, err := ip.Prefix(l)
		if err != nil || len(t.cands[pfx]) == 0 {
			continue
		}
		best := r.activeBest(t, pfx)
		if best == nil {
			if !m.Prefix.IsValid() {
				m.InactiveLonger = append(m.InactiveLonger, pfx)
			}
			continue
		}
		m.Prefix, m.Best = pfx, *best
		for _, e := range sortedCandidates(t.cands[pfx]) {
			m.Candidates = append(m.Candidates, *e)
		}
		return m, true
	}
	return m, false
}

func (r *RIB) activeBest(t *table, pfx netip.Prefix) *Entry {
	if inst, ok := t.installed[pfx]; ok {
		return t.cands[pfx].get(inst.Source)
	}
	// mirrors are active without being installed
	for _, src := range []string{SourceLocal, SourceConnected} {
		if e := t.cands[pfx].get(src); e != nil && e.Status == StatusActive {
			return e
		}
	}
	return nil
}

// ActiveSources reports, per prefix of a table, the source whose candidate won
// selection: the installed route's, or the mirror's for a connected or local
// prefix. One walk, no copy of the candidates.
func (r *RIB) ActiveSources(tableName string) map[netip.Prefix]string {
	t := r.tables[tableName]
	if t == nil {
		return nil
	}
	out := make(map[netip.Prefix]string, len(t.installed)+16)
	for pfx, bySrc := range t.cands {
		for _, e := range bySrc {
			if e.Status == StatusActive {
				out[pfx] = e.Source
				break
			}
		}
	}
	return out
}

// ActiveSource is ActiveSources for one prefix.
func (r *RIB) ActiveSource(tableName string, pfx netip.Prefix) (string, bool) {
	t := r.tables[tableName]
	if t == nil {
		return "", false
	}
	for _, e := range t.cands[pfx.Masked()] {
		if e.Status == StatusActive {
			return e.Source, true
		}
	}
	return "", false
}

// Candidate returns the entry one source holds for a prefix, if it holds one.
// The slices are the RIB's own: copy them before keeping the entry.
func (r *RIB) Candidate(tableName string, pfx netip.Prefix, source string) (Entry, bool) {
	t := r.tables[tableName]
	if t == nil {
		return Entry{}, false
	}
	e := t.cands[pfx.Masked()].get(source)
	if e == nil {
		return Entry{}, false
	}
	return *e, true
}

// Candidates returns every entry of a table, statuses included, sorted
// (show rib).
func (r *RIB) Candidates(tableName string) []Entry {
	t := r.tables[tableName]
	if t == nil {
		return nil
	}
	var out []Entry
	for _, bySrc := range t.cands {
		for _, e := range sortedCandidates(bySrc) {
			out = append(out, *e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c < 0
		}
		if a.Prefix.Bits() != b.Prefix.Bits() {
			return a.Prefix.Bits() < b.Prefix.Bits()
		}
		return a.Source < b.Source
	})
	return out
}

// --- helpers -------------------------------------------------------------------

// dedupeOps keeps only the LAST op per (table, prefix) — reselect can
// touch a prefix more than once within one Sync; the final state wins.
func dedupeOps(ops []Op) []Op {
	type key struct {
		t string
		p netip.Prefix
	}
	last := map[key]int{}
	for i, o := range ops {
		last[key{o.Table, o.Prefix}] = i
	}
	out := ops[:0]
	for i, o := range ops {
		if last[key{o.Table, o.Prefix}] == i {
			out = append(out, o)
		}
	}
	sortOps(out)
	return out
}

func sameAddrs(a, b []netip.Addr) bool {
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

func sameWeights(a, b []uint16) bool {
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

// sameLabelSets compares two per-next-hop label-stack sets.
func sameLabelSets(a, b [][]uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i]) != len(b[i]) {
			return false
		}
		for j := range a[i] {
			if a[i][j] != b[i][j] {
				return false
			}
		}
	}
	return true
}

// labelFP fingerprints a label stack for path-dedup map keys ("" = unlabelled).
func labelFP(labels []uint32) string {
	if len(labels) == 0 {
		return ""
	}
	b := make([]byte, 0, 4*len(labels))
	for _, l := range labels {
		b = append(b, byte(l>>16), byte(l>>8), byte(l), '.')
	}
	return string(b)
}

func gcd(a, b uint16) uint16 {
	for b != 0 {
		a, b = b, a%b
	}
	if a == 0 {
		return 1
	}
	return a
}

// canonicalizeWeights normalises a resolved path set's weights so a recursively
// composed set forwards IDENTICALLY to the equivalent direct multipath: all-equal
// weights collapse to equal-cost (Weight 0), otherwise weights are divided by their
// GCD (lowest terms — 2:6 and 1:3 become the same). No-op for < 2 paths.
func canonicalizeWeights(paths []Path) {
	if len(paths) < 2 {
		if len(paths) == 1 {
			paths[0].Weight = 0
		}
		return
	}
	allEq := true
	for i := 1; i < len(paths); i++ {
		if paths[i].Weight != paths[0].Weight {
			allEq = false
			break
		}
	}
	if allEq {
		for i := range paths {
			paths[i].Weight = 0
		}
		return
	}
	g := paths[0].Weight
	for _, p := range paths[1:] {
		g = gcd(g, p.Weight)
	}
	if g > 1 {
		for i := range paths {
			paths[i].Weight /= g
		}
	}
}

func sortOps(ops []Op) {
	sort.Slice(ops, func(i, j int) bool {
		a, b := ops[i], ops[j]
		if a.Add != b.Add {
			return !a.Add // deletes first: frees shadow slots before adds
		}
		if a.Table != b.Table {
			return a.Table < b.Table
		}
		if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
			return c < 0
		}
		return a.Prefix.Bits() < b.Prefix.Bits()
	})
}
