package runner

// NAT plumbing: build the `nat44` feature from config, resolve NAT config
// (names/addresses) into the dataplane's identifier space, and push it to
// workers — at boot (in program) and live (SetNAT via the mailbox).

import (
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/dhcp"
)

// natOutsideIfFor returns the ifID of the nat-outside interface (or VLAN
// subinterface) that has ext configured as one of its addresses, so
// masqueraded traffic can be steered into that uplink's table. ok=false when
// no nat-outside interface owns ext (a floating or off-box external address),
// in which case the masquerade still works but the operator must route the
// masqueraded traffic to the uplink themselves.
func (r *Runner) natOutsideIfFor(cfg *config.Config, ext netip.Addr) (uint16, bool) {
	has := func(addrs []netip.Prefix) bool {
		for _, p := range addrs {
			if p.Addr() == ext {
				return true
			}
		}
		return false
	}
	for name, ifc := range cfg.Interfaces {
		if ifc.NAT == "outside" && has(ifc.Addrs) {
			return r.IfID(config.LogicalIf{Device: name})
		}
		for vid, sub := range ifc.VLANs {
			if sub.NAT == "outside" && has(sub.Addrs) {
				return r.IfID(config.LogicalIf{Device: name, VLAN: vid})
			}
		}
	}
	return 0, false
}

// natOn reports whether the config puts nat44 on the input arc: any NAT rule,
// or workload networking (service traffic is translated there). One rule for
// the graph Start builds and for the live switch in SetNAT, so a commit and a
// restart cannot reach different graphs.
func natOn(cfg *config.Config) bool {
	return len(cfg.NAT.Static) != 0 || len(cfg.NAT.PortForward) != 0 || len(cfg.NAT.Masquerade) != 0 ||
		len(cfg.NAT.CGNAT) != 0 || cfg.Workloads
}

// natFeature returns the nat44 feature when the config has NAT rules, so
// the node is on the arc only when needed (the non-NAT path pays nothing).
func natFeature(cfg *config.Config) []dataplane.Feature {
	if !natOn(cfg) {
		return nil
	}
	return []dataplane.Feature{{Name: "nat44", Fn: dataplane.Nat44Fn}}
}

// natConfigFor resolves the config's NAT into the dataplane's NATConfig:
// interface roles → ifIDs, addresses → uint32. Reads r.IfIDs (populated in
// program), so it is valid at boot and for live updates of existing ifs.
func (r *Runner) natConfigFor(cfg *config.Config) dataplane.NATConfig {
	return r.natConfigResolved(r.natResolved(cfg))
}

// natConfigResolved is natConfigFor for a configuration natResolved has
// already seen, so a push builds the store and the rules from one reading of
// the leases.
func (r *Runner) natConfigResolved(cfg *config.Config) dataplane.NATConfig {
	nc := dataplane.NATConfig{Roles: map[uint16]uint8{}}
	role := func(lif config.LogicalIf, s string) {
		if s == "" {
			return
		}
		id, ok := r.IfID(lif)
		if !ok {
			return
		}
		if s == "inside" {
			nc.Roles[id] = dataplane.NATRoleInside
		} else if s == "outside" {
			nc.Roles[id] = dataplane.NATRoleOutside
		}
	}
	for name, ifc := range cfg.Interfaces {
		// the irb interface's units resolve like any interface; their ifIDs
		// point at the BVIs (docs/DESIGN-IRB.md)
		role(config.LogicalIf{Device: name}, ifc.NAT)
		for vid, sub := range ifc.VLANs {
			role(config.LogicalIf{Device: name, VLAN: vid}, sub.NAT)
		}
	}
	for _, name := range sortedRuleNames(cfg.NAT.Static) {
		rl := cfg.NAT.Static[name]
		nc.Static = append(nc.Static, dataplane.NATStaticRule{
			Name: name, Internal: be32(rl.Internal), External: be32(rl.External)})
	}
	for _, name := range sortedRuleNames(cfg.NAT.PortForward) {
		rl := cfg.NAT.PortForward[name]
		nc.PortForward = append(nc.PortForward, dataplane.NATPortForwardRule{
			Name: name, Proto: protoNum(rl.Protocol),
			ExtAddr: be32(rl.External), ExtPort: rl.ExtPort,
			IntAddr: be32(rl.Internal), IntPort: rl.IntPort})
	}
	for _, name := range sortedRuleNames(cfg.NAT.Masquerade) {
		rl := cfg.NAT.Masquerade[name]
		for _, from := range rl.From {
			mr := dataplane.NATMasqRule{
				Name: name, Prefix: be32(from.Addr()), Mask: mask32(from.Bits())}
			if rl.To.IsValid() {
				mr.ExtAddr = be32(rl.To)
			} else {
				// `to interface` and no address on it: the rule stays, so its
				// hosts are neither translated behind another rule's address
				// nor sent out as themselves, and drops what it would open.
				mr.NoExternal = true
			}
			if rl.InTable != "" {
				if id, ok := r.FibID(rl.InTable); ok {
					mr.Table, mr.Scoped = id, true
				}
			}
			// Cross-VRF egress is expressed explicitly with a `next-table` route leak
			// (docs/DESIGN-NEXT-TABLE.md), not implicitly by NAT: a NAT rule must not
			// silently bridge routing tables. The forward-steering dataplane path
			// (NATMasqRule.OutIf) stays available for a future explicit `out-table`
			// clause, but is not auto-enabled from the external's interface.
			nc.Masquerade = append(nc.Masquerade, mr)
		}
	}
	// A cgnat rule is a masquerade rule with a pool behind it: same matcher
	// (source prefix, optional VRF scope), and the dataplane picks the external
	// address from the pool instead of being handed one. ExtAddr 0 means "let
	// the port space choose", which is where paired pooling happens.
	//
	// The pool's addresses ride along as runs so the dataplane can still answer
	// "is this one of mine?" — the question hairpin detection asks of every
	// inside packet's destination, and one it could only answer for a
	// single-address rule before.
	for _, name := range sortedRuleNames(cfg.NAT.CGNAT) {
		rl := cfg.NAT.CGNAT[name]
		pool := natPoolRanges(cfg, rl.Pool)
		for _, from := range rl.From {
			mr := dataplane.NATMasqRule{
				Name: name, Prefix: be32(from.Addr()), Mask: mask32(from.Bits()),
				ExtAddr: 0, Pool: pool}
			if rl.InTable != "" {
				if id, ok := r.FibID(rl.InTable); ok {
					mr.Table, mr.Scoped = id, true
				}
			}
			nc.Masquerade = append(nc.Masquerade, mr)
		}
	}
	nc.SetCGStore(r.natCGStore) // the shared CGNAT store, across all workers
	r.natFragsOnce.Do(func() { r.natFrags = dataplane.NewNATFragTable() })
	nc.Frags = r.natFrags // and the fragment table, for the same reason
	return nc
}

// natPoolRanges expands a named pool and compresses it into inclusive runs of
// addresses. A pool is a prefix (every address in it, ends included) minus any
// exclusions, so the expansion is a sorted list that collapses to one or two
// runs — which is what makes the dataplane's membership test a couple of
// compares rather than a set lookup on the packet path. An unknown or invalid
// pool yields no runs; validation is what reports that, not this.
func natPoolRanges(cfg *config.Config, name string) []dataplane.NATExtRange {
	pool := cfg.NAT.Pools[name]
	if pool == nil {
		return nil
	}
	addrs, err := pool.Expand()
	if err != nil {
		return nil
	}
	var out []dataplane.NATExtRange
	for _, a := range addrs {
		v := be32(a)
		if n := len(out); n > 0 && out[n-1].Hi+1 == v {
			out[n-1].Hi = v
			continue
		}
		out = append(out, dataplane.NATExtRange{Lo: v, Hi: v})
	}
	return out
}

// natStoreShape is everything about a config that the shared session store is
// built from: the pools it allocates ports on (addresses and port range), and
// the ports it must keep out of the dynamic range. Two configs with the same
// key can share one store, so their sessions survive the commit.
//
// The reserved ports are NOT part of the key. They used to be, so publishing a
// service with a port-forward on the masquerade address, or removing one,
// replaced the store and dropped every connection through the box. They are
// applied to the store in place instead (CGStoreHandle.AddReserved before the
// new program goes live, TrimReserved after it), and the store is rebuilt only
// where that cannot be done.
func natStoreShape(cfg *config.Config) (pools []dataplane.CGPoolSpec, reserved map[uint32][]uint16, key string) {
	var b strings.Builder
	var masq dataplane.CGPoolSpec
	// The masquerade externals as a set, in address order: two rules behind
	// one address, a renamed rule, or a second rule added behind an address
	// already in use all leave the port space, and so the sessions, as they are.
	for _, name := range sortedRuleNames(cfg.NAT.Masquerade) {
		if !cfg.NAT.Masquerade[name].To.IsValid() {
			continue // `to interface` with no address: nothing to share ports of
		}
		a := be32(cfg.NAT.Masquerade[name].To)
		if !slices.Contains(masq.Addrs, a) {
			masq.Addrs = append(masq.Addrs, a)
		}
	}
	slices.Sort(masq.Addrs)
	for _, a := range masq.Addrs {
		fmt.Fprintf(&b, "e%d;", a)
	}
	if len(masq.Addrs) > 0 {
		// A plain masquerade external has no pool and therefore no port-range
		// clause: it hands out the whole dynamic range. It is also exempt from
		// dynamic port blocks, which a cgnat rule elsewhere in the same config
		// would otherwise impose on it store-wide and thereby collapse its
		// capacity by two orders of magnitude.
		masq.NoBlocks = true
		pools = append(pools, masq)
	}
	// A cgnat rule contributes its whole pool. Only pools actually referenced
	// by a rule are programmed: an unused pool costs nothing and is not an
	// error, because operators stage them ahead of the rule that uses them.
	for _, name := range sortedRuleNames(cfg.NAT.CGNAT) {
		r := cfg.NAT.CGNAT[name]
		pool := cfg.NAT.Pools[r.Pool]
		if pool == nil {
			continue // validation rejects this; be quiet rather than panic
		}
		addrs, err := pool.Expand()
		if err != nil {
			continue
		}
		lo, hi := pool.PortRange()
		spec := dataplane.CGPoolSpec{PortLo: lo, PortHi: hi}
		fmt.Fprintf(&b, "p%s:", r.Pool)
		for _, a := range addrs {
			spec.Addrs = append(spec.Addrs, be32(a))
			fmt.Fprintf(&b, "%d,", be32(a))
		}
		pools = append(pools, spec)
		fmt.Fprintf(&b, "|%d-%d;", lo, hi)
	}
	// The table size is baked into the slab and index at build, so changing it
	// has to rebuild the store — and therefore has to be part of its identity.
	fmt.Fprintf(&b, "m%d;", cfg.NAT.MaxSessions)
	reserved = map[uint32][]uint16{}
	for _, name := range sortedRuleNames(cfg.NAT.PortForward) {
		pf := cfg.NAT.PortForward[name]
		a := be32(pf.External)
		reserved[a] = append(reserved[a], pf.ExtPort)
	}
	// A UDP port the dataplane itself listens on (WireGuard, tailscale, PCP)
	// is reserved on every external address that is also one of the router's
	// own. The reverse NAT lookup runs before local delivery on the outside
	// path, so a mapping on that address:port, whether allocated by port
	// preservation for a subscriber whose source port happens to match or
	// requested through PCP, would put the subscriber in front of the
	// listener. Reserving it keeps the allocator off it.
	if claimed := cfg.DataplaneUDPPorts(); len(claimed) > 0 {
		local := map[uint32]bool{}
		// An address a masquerade took from its interface (natResolved) is
		// the router's own, whether it is leased or configured.
		for _, rl := range cfg.NAT.Masquerade {
			if rl.ToInterface != "" && rl.To.IsValid() {
				local[be32(rl.To)] = true
			}
		}
		for _, ifc := range cfg.Interfaces {
			for _, pfx := range ifc.Addrs {
				if pfx.Addr().Is4() {
					local[be32(pfx.Addr())] = true
				}
			}
			for _, sub := range ifc.VLANs {
				for _, pfx := range sub.Addrs {
					if pfx.Addr().Is4() {
						local[be32(pfx.Addr())] = true
					}
				}
			}
		}
		for _, p := range pools {
			for _, a := range p.Addrs {
				if !local[a] {
					continue
				}
				reserved[a] = append(reserved[a], claimed...)
			}
		}
	}
	return pools, reserved, b.String()
}

// buildNATStore makes sure r.natCGStore matches the config, REUSING the
// existing store whenever the config's store shape is unchanged.
//
// This is what keeps a commit from dropping every connection on the box.
// Rebuilding the store flushes all PAT sessions, so it must happen only when
// the port space itself changed: a masquerade external or a pool address added
// or removed, a pool's port range, the table size. Editing an unrelated rule,
// adding an ACL term, flipping a role on some other interface, retuning
// timeouts, and adding or removing a port-forward all leave established
// sessions alone. nil when no masquerade is configured.
func (r *Runner) buildNATStore(src *config.Config) {
	r.natSource = src
	cfg := r.natResolved(src)
	r.buildNATStoreFor(cfg)
	r.noteNATExternals(cfg)
}

// buildNATStoreFor is buildNATStore for a configuration natResolved has seen.
func (r *Runner) buildNATStoreFor(cfg *config.Config) {
	r.lastNATConfig = cfg
	if len(cfg.NAT.Masquerade) == 0 && len(cfg.NAT.CGNAT) == 0 {
		r.stopNATLogging(true) // the store is going away
		r.stopNATBlockSweep()
		r.natCGStore, r.natStoreKey, r.natReserved = nil, "", nil
		r.stopPCP()
		return
	}
	pools, reserved, key := natStoreShape(cfg)
	timeouts := natTimeoutSec(cfg)

	r.natReserved = reserved
	// AddReserved last in the condition: it changes the store, so it must run
	// only on a store that is being kept. It only adds; the ports this config
	// no longer reserves are given back by trimNATReservations, once the
	// workers have stopped running the rules that owned them.
	if r.natCGStore != nil && r.natStoreKey == key && r.natCGStore.AddReserved(reserved) {
		r.natCGStore.SetTimeouts(timeouts) // live retune, no flush
		r.applyCGNATPolicy(cfg)            // limits too: no flush
		r.startNATLogging(cfg)
		r.syncPCP(cfg)
		return
	}
	// A new store means the old one is being dropped. Stop logging against it
	// first — retiring, so every live block gets a release record — and re-point
	// the pipeline at the replacement.
	r.stopNATLogging(true)
	r.natCGStore = dataplane.NewCGStore(natMaxSessions(cfg), pools, reserved)
	r.natCGStore.SetTimeouts(timeouts)
	r.applyCGNATPolicy(cfg)
	r.natStoreKey = key
	// The hold-down walk follows the store, not the logging block: port blocks
	// are usable without an exporter, and tying reclaim to a `logging` stanza
	// that may not be present would leave the pool leaking on an ordinary
	// configuration.
	r.startNATBlockSweep()
	// Attribution logging is started HERE rather than from SetNAT because
	// buildNATStore is the one call both entry points share: the boot path
	// programs workers directly and never goes through SetNAT, so wiring this
	// into SetNAT alone left a daemon booted with a logging block exporting
	// nothing until an unrelated commit came along. Attaching a sink to a store
	// no worker has yet is harmless — events cannot be produced until they do.
	r.startNATLogging(cfg)
	// PCP follows the store the same way: its leases pin mappings in THIS
	// store, and a rebuild is what resets the protocol epoch.
	r.syncPCP(cfg)
}

// natMaxSessions is the session ceiling: `nat { max-sessions N; }`. Zero lets
// the store use its default (1M, ~160 MB of slab and index). This is a real
// allocation, not a soft limit, so an operator sizing for five million
// sessions is choosing to spend about 0.8 GB on it.
func natMaxSessions(cfg *config.Config) uint32 {
	if cfg.NAT.MaxSessions > 0 {
		return uint32(cfg.NAT.MaxSessions)
	}
	return 0
}

// natTimeoutSec converts the config's timeouts to the store's set (0 = default).
func natTimeoutSec(cfg *config.Config) dataplane.NATTimeoutSet {
	t := cfg.NAT.Timeouts
	if t == nil {
		return dataplane.NATTimeoutSet{}
	}
	return dataplane.NATTimeoutSet{
		TCPEstablished: uint32(t.TCPEstablished),
		TCPTransitory:  uint32(t.TCPTransitory),
		TCPClosed:      uint32(t.TCPClosed),
		UDP:            uint32(t.UDP),
		ICMP:           uint32(t.ICMP),
	}
}

// SetNAT re-pushes the NAT program to every worker live (mailbox) and puts
// nat44 on the input arc or takes it off. The engine calls it when NAT rules
// or roles change, the first rule and the last included. The node is switched
// in the same worker command as the program: no vector runs nat44 on the
// previous rules, or skips it with the new ones in place.
// The shared store is preserved across the push unless its shape changed
// (see buildNATStore), so ordinary edits do not disturb live sessions.
func (r *Runner) SetNAT(cfg *config.Config) { r.setNATResolved(cfg, r.natResolved(cfg)) }

// setNATResolved is SetNAT with the leases read once: the store and the rules
// the workers get are of the same addresses.
func (r *Runner) setNATResolved(src, cfg *config.Config) {
	r.natSource = src
	r.buildNATStoreFor(cfg)
	nc := r.natConfigResolved(cfg)
	on := natOn(cfg)
	r.Exec(func(dp *dataplane.Dataplane) {
		dp.SetNAT(nc)
		dp.SetFeature("nat44", on)
	})
	// After the workers have it: what `show nat` says an external is must not
	// be ahead of what the packets are translated behind.
	r.noteNATExternals(cfg)
	r.trimNATReservations()
}

// EndUncoveredNAT ends the sessions the NAT rules in force no longer
// translate as they were, ports and all: a range taken out of a rule, a rule
// deleted while another keeps its external, or a range moved to a rule with
// another external. (A host that holds a PCP lease keeps its pinned mapping,
// and its pairing with the old external, until the lease ends.) Until then a return to them is
// only refused (the packet path changes nothing, since a worker can be a
// configuration behind another). For after a commit has SUCCEEDED, with the
// active configuration before it: a commit that fails after its NAT step is
// undone, and the sessions it would have ended belong to the configuration
// that is restored. Walks the store only when coverage shrank.
func (r *Runner) EndUncoveredNAT(before *config.Config) int {
	if before == nil {
		return 0
	}
	return r.endUncovered(r.natResolved(before))
}

// endUncovered is EndUncoveredNAT for a before that natResolved has seen: the
// comparison is of what the rules translate behind, not of how they say it.
func (r *Runner) endUncovered(before *config.Config) int {
	cur := r.lastNATConfig
	if r.natCGStore == nil || before == nil || cur == nil || !natSourcesChanged(before, cur) {
		return 0
	}
	n := r.natCGStore.ClearUncovered(dataplane.NATCovers(r.natConfigResolved(cur)), r.natLogFlush())
	if n > 0 {
		slog.Info("nat: ended the sessions the rules no longer translate as they were (a range removed or moved)", "sessions", n)
	}
	return n
}

// natSourcesChanged reports whether the (prefix, table, rule, external or
// pool) of the masquerade and cgnat rules differ between prev and cur, in
// either direction: a range removed, moved, or ADDED (an added range can win
// the first match for hosts another rule translated), or a rule renamed (the
// first match is in name order). Any such change runs the
// walk, which ends only the sessions the rules in force no longer translate as
// they are; a NAT change that touches no source (a timeout, a role) does not.
func natSourcesChanged(prev, cur *config.Config) bool {
	type src struct {
		p     netip.Prefix
		table string
	}
	// Sets of (source, target) pairs, not a map from source to target: two
	// rules may name one prefix, and a map would keep one of them at random.
	type pair struct {
		s      src
		target string
	}
	pairs := func(c *config.Config) map[pair]bool {
		m := map[pair]bool{}
		// The rule's name is part of the target: rules are matched in name
		// order, so a rename (or two rules swapping externals) changes which
		// one wins for a host without changing any (prefix, external) pair.
		for name, r := range c.NAT.Masquerade {
			for _, p := range r.From {
				m[pair{src{p, r.InTable}, "masquerade " + name + " to " + r.To.String()}] = true
			}
		}
		for name, r := range c.NAT.CGNAT {
			for _, p := range r.From {
				m[pair{src{p, r.InTable}, "cgnat " + name + " pool " + r.Pool}] = true
			}
		}
		return m
	}
	was, now := pairs(prev), pairs(cur)
	if len(was) != len(now) {
		return true
	}
	for p := range was {
		if !now[p] {
			return true
		}
	}
	return false
}

// natFollows reports whether a masquerade of cfg takes its external from an
// interface.
func natFollows(cfg *config.Config) bool {
	for _, r := range cfg.NAT.Masquerade {
		if r.ToInterface != "" {
			return true
		}
	}
	return false
}

// natResolved is cfg with the external of every `to interface` masquerade
// filled in: the address the interface has now. This is the one place that
// answers the question, from the one state that knows it: the leases the DHCP
// client uses (a lease held and not used is no address), and for an interface
// without dhcp its first configured IPv4 address. A rule whose interface has
// none keeps a zero To. A VRRP address is never taken; it is not one of the
// interface's own.
//
// cfg is not changed. A configuration with no such rule is returned as it is,
// so nothing is read or copied for it.
func (r *Runner) natResolved(cfg *config.Config) *config.Config {
	// The configuration the program was built from is already read: a second
	// reading, with the lease of another moment, would give the workers, the
	// store and PCP different addresses for one push.
	if cfg == nil || cfg == r.lastNATConfig || !natFollows(cfg) {
		return cfg
	}
	leases := r.DHCPLeases()
	out := *cfg
	out.NAT.Masquerade = maps.Clone(cfg.NAT.Masquerade)
	for name, rl := range out.NAT.Masquerade {
		if rl.ToInterface == "" {
			continue
		}
		c := *rl
		c.To = natInterfaceAddr(cfg, rl.ToInterface, leases)
		out.NAT.Masquerade[name] = &c
	}
	return &out
}

func natInterfaceAddr(cfg *config.Config, ref string, leases map[config.LogicalIf]dhcp.Lease) netip.Addr {
	lif, addrs, d, ok := config.IfRef(cfg, ref)
	if !ok {
		return netip.Addr{}
	}
	if d != nil {
		if l, has := leases[lif]; has {
			return l.Addr.Addr()
		}
		return netip.Addr{}
	}
	return config.FirstIPv4(addrs)
}

// natExt is what a masquerade rule translates behind now, for `show nat`.
type natExt struct {
	Addr      netip.Addr // zero: none
	Interface string     // the `to interface`, empty for `to <ip>`
}

func (r *Runner) noteNATExternals(cfg *config.Config) {
	m := make(map[string]natExt, len(cfg.NAT.Masquerade))
	for name, rl := range cfg.NAT.Masquerade {
		m[name] = natExt{Addr: rl.To, Interface: rl.ToInterface}
	}
	prev := r.natExts.Swap(&m)
	if r.natFollowing {
		return // RefreshNAT says its own moves, with the sessions they ended
	}
	// A boot or a commit left a rule with no address: new sessions are
	// dropped and counted, and the log is where an operator asks why. Not
	// through the follow's limit, which a lease a second later would meet.
	for _, name := range slices.Sorted(maps.Keys(m)) {
		e := m[name]
		var was natExt
		had := false
		if prev != nil {
			was, had = (*prev)[name]
		}
		if e.Interface == "" || e.Addr.IsValid() || (had && !was.Addr.IsValid()) {
			continue
		}
		slog.Warn("nat: masquerade has no address, new sessions are dropped and counted (noExternal)", "rule", name, "interface", e.Interface)
	}
}

// RefreshNAT makes the NAT program agree with the addresses the interfaces
// named by `to interface` have now: the engine calls it when a lease changes,
// after a commit that stands, and when a runner takes over. It does nothing
// when no rule's external moved (a renewal that keeps the address). Otherwise
// it pushes the program as a commit does, and ends the sessions of the old
// address: with the store when the port space changed (it is rebuilt, as for a
// changed `to`), or by the walk a removed range gets (EndUncoveredNAT) when it
// did not. Returns whether it changed anything, and how many sessions ended.
//
// cur is the configuration in force: a commit that moves only an interface's
// address pushes no NAT program, so the one the runner last got is not it.
// nil keeps the last one given.
func (r *Runner) RefreshNAT(cur *config.Config) (changed bool, ended int) {
	if cur != nil {
		r.natSource = cur
	}
	src, was := r.natSource, r.lastNATConfig
	if src == nil || was == nil || !natFollows(src) {
		return false, 0
	}
	res := r.natResolved(src)
	var moves []natMove
	for name, rl := range res.NAT.Masquerade {
		if old := was.NAT.Masquerade[name]; rl.ToInterface != "" && (old == nil || old.To != rl.To) {
			m := natMove{rule: name, ifc: rl.ToInterface, to: rl.To}
			if old != nil {
				m.from = old.To
			}
			moves = append(moves, m)
		}
	}
	if len(moves) == 0 {
		return false, 0
	}
	store, active := r.natCGStore, 0
	if store != nil {
		active = store.Active()
	}
	r.natFollowing = true
	r.setNATResolved(src, res)
	r.natFollowing = false
	if r.natCGStore != store {
		ended = active
	} else {
		ended = r.endUncovered(was)
	}
	slices.SortFunc(moves, func(a, b natMove) int { return strings.Compare(a.rule, b.rule) })
	for _, m := range moves {
		r.logNATFollow(m, ended)
	}
	return true, ended
}

type natMove struct {
	rule, ifc string
	from, to  netip.Addr
}

// natFollowEvery is how often one rule logs that it moved. A lease that flaps
// moves it as often as the DHCP client can; the lines in between are counted
// in the next.
const natFollowEvery = 10 * time.Second

type natFollowNote struct {
	last       time.Time
	suppressed int
}

func (r *Runner) logNATFollow(m natMove, ended int) {
	if r.natFollowLog == nil {
		r.natFollowLog = map[string]natFollowNote{}
	}
	now := r.vrrpNow()
	n := r.natFollowLog[m.rule]
	if !n.last.IsZero() && now.Sub(n.last) < natFollowEvery {
		n.suppressed++
		r.natFollowLog[m.rule] = n
		return
	}
	addr := func(a netip.Addr) string {
		if !a.IsValid() {
			return "none"
		}
		return a.String()
	}
	slog.Info("nat: masquerade follows its interface", "rule", m.rule, "interface", m.ifc,
		"from", addr(m.from), "to", addr(m.to), "sessions", ended, "earlier-changes-not-logged", n.suppressed)
	r.natFollowLog[m.rule] = natFollowNote{last: now}
}

// trimNATReservations returns to the dynamic range the ports the last config
// stopped reserving (a removed port-forward, a listener that went away). It
// runs after the workers have the new rules: while a worker still held the old
// port-forward, a mapping allocated on its port would have had its replies
// delivered to the port-forward's target.
func (r *Runner) trimNATReservations() {
	if r.natCGStore != nil {
		r.natCGStore.TrimReserved(r.natReserved)
	}
}

// ClearNATSessions drops PAT sessions and frees their ports. With a zero
// inside address it clears everything; otherwise only that inside host's
// sessions. Returns how many were removed.
func (r *Runner) ClearNATSessions(inside uint32) int {
	if r.natCGStore == nil {
		return 0
	}
	// Leases first: a pinned mapping survives Clear (the pin is a reference
	// the session walk cannot see), so the ports would stay held by leases
	// whose sessions are gone. Dropping the leases unpins them, and the store
	// walk then reclaims everything.
	if inside == 0 {
		r.ClearPCP(netip.Addr{})
	} else {
		r.ClearPCP(netip.AddrFrom4(u32be(inside)))
	}
	// The blocks go back with the sessions, and their release records go out on
	// the way — the collector must not be left holding allocations for ranges
	// the operator has just thrown away.
	return r.natCGStore.Clear(inside, r.natLogFlush())
}

// NATRules / NATStats snapshot NAT observability across workers (summed).
type NATRuleSnap struct {
	Name  string
	Kind  string
	Hits  uint64
	Bytes uint64
	// External is the address a masquerade translates behind now, invalid when
	// it has none (`to interface` with no address on the interface). Interface
	// is that `to interface`, empty for `to <ip>`. Zero for the other kinds.
	External  netip.Addr
	Interface string
}

func (r *Runner) NATRules() []NATRuleSnap {
	// ExecEach runs the closure on every worker CONCURRENTLY, so each
	// worker writes only its own slot; merge after (the Neighbors/Graph
	// pattern — a shared map here would be a concurrent write).
	per := make([][]dataplane.NATRuleStat, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.NATRuleStats() })
	sum := map[string]*NATRuleSnap{}
	var order []string
	for _, list := range per {
		for _, rs := range list {
			s := sum[rs.Name]
			if s == nil {
				s = &NATRuleSnap{Name: rs.Name, Kind: rs.Kind}
				sum[rs.Name] = s
				order = append(order, rs.Name)
			}
			s.Hits += rs.Hits
			s.Bytes += rs.Bytes
		}
	}
	out := make([]NATRuleSnap, 0, len(order))
	exts := r.natExts.Load()
	for _, n := range order {
		snap := *sum[n]
		if exts != nil && snap.Kind == "masquerade" {
			x := (*exts)[n]
			snap.External, snap.Interface = x.Addr, x.Interface
		}
		out = append(out, snap)
	}
	return out
}

func (r *Runner) NATStats() dataplane.NatStats {
	per := make([]dataplane.NatStats, len(r.Workers))
	r.ExecEach(func(i int, dp *dataplane.Dataplane) { per[i] = dp.Nat })
	var agg dataplane.NatStats
	for _, s := range per {
		agg.SNAT += s.SNAT
		agg.DNAT += s.DNAT
		agg.Passthrough += s.Passthrough
		agg.SessCreated += s.SessCreated
		agg.OutOfPorts += s.OutOfPorts
		agg.Hairpin += s.Hairpin
		agg.TableFull += s.TableFull
		agg.ICMPErrTranslated += s.ICMPErrTranslated
		agg.ICMPErrNoSession += s.ICMPErrNoSession
		agg.FragNoSession += s.FragNoSession
		agg.StaleReturn += s.StaleReturn
		agg.NoExternal += s.NoExternal
	}
	// Expiry comes from the STORE, not from the per-worker counters.
	//
	// dp.Nat.SessExpired only counts what the datapath's own sweep reclaimed,
	// and since the sweep moved to a control-plane ticker most of the work on a
	// lightly loaded box happens there — the case the move was made for. Summing
	// the workers left the number reading flat zero while sessions expired
	// normally, which reads exactly like a dead timer wheel. The store counts
	// both paths and is the only source that can be right.
	if r.natCGStore != nil {
		_, expired, _, _ := r.natCGStore.Counters()
		agg.SessExpired = expired
	}
	return agg
}

// NATSessions snapshots the live PAT session table. The store is shared
// across workers and concurrent-safe, so we read it once directly — no
// per-worker fan-out, no dedup.
func (r *Runner) NATSessions() []dataplane.NATSessionInfo {
	if r.natCGStore == nil {
		return nil
	}
	out, _ := r.natCGStore.SnapshotFiltered(dataplane.NATSessionFilter{}, r.natExtRuleNamer())
	return out
}

// natExtRuleNamer maps a session to the masquerade rule that owns it. The CGNAT
// store keys sessions on the port space rather than on a rule index, because a
// session outlives an edit of the rule that created it, so the rule has to be
// recovered from what the session does carry.
//
// The external address alone is NOT enough. Several rules may share one
// external IP, which is exactly what a shared NAT gateway is for, and keying on
// the address collapses them: the last rule in sort order wins and every
// session is mislabelled with it. A three-VPC gateway reported every flow as
// the third VPC, including flows from the first, while the per-rule hit
// counters were correct all along.
//
// A rule with `in-table` is scoped to one VRF, and the session records its
// ingress VRF, so the pair identifies the rule exactly. Rules without
// `in-table` match any VRF and stay keyed on the address alone.
func (r *Runner) natExtRuleNamer() func(ext, vrf uint32) string {
	type extVrf struct{ ext, vrf uint32 }
	scoped := map[extVrf]string{}
	anyVrf := map[uint32]string{}
	if cfg := r.lastNATConfig; cfg != nil {
		for _, name := range sortedRuleNames(cfg.NAT.Masquerade) {
			m := cfg.NAT.Masquerade[name]
			if !m.To.IsValid() {
				continue
			}
			ext := be32(m.To)
			if m.InTable != "" {
				if fib, ok := r.FibID(m.InTable); ok {
					scoped[extVrf{ext, uint32(fib)}] = name
					continue
				}
			}
			anyVrf[ext] = name
		}
	}
	return func(ext, vrf uint32) string {
		if n, ok := scoped[extVrf{ext, vrf}]; ok {
			return n
		}
		return anyVrf[ext]
	}
}

// NATSessionsFiltered lists sessions matching f, bounded by f.Limit, plus how
// many matched in total. This is the API's session listing: it never
// materializes the whole table just to show a page of it.
func (r *Runner) NATSessionsFiltered(f dataplane.NATSessionFilter) ([]dataplane.NATSessionInfo, int) {
	if r.natCGStore == nil {
		return nil, 0
	}
	return r.natCGStore.SnapshotFiltered(f, r.natExtRuleNamer())
}

// NATStoreStats summarizes the session table (counts, port occupancy) without
// walking it into a slice — what `show nat` and /metrics read.
func (r *Runner) NATStoreStats() (dataplane.NATStoreStats, bool) {
	if r.natCGStore == nil {
		return dataplane.NATStoreStats{}, false
	}
	return r.natCGStore.Stats(), true
}

// NATTimeouts reports the live session idle timeouts in seconds.
func (r *Runner) NATTimeouts() dataplane.NATTimeoutSet {
	if r.natCGStore == nil {
		return dataplane.NATTimeoutSet{}
	}
	return r.natCGStore.Timeouts()
}

// helpers

func protoNum(s string) uint8 {
	if s == "udp" {
		return 17
	}
	return 6 // tcp
}

func sortedRuleNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// natStoreIdentity returns the active session store as an opaque pointer.
// Tests compare it across a rebuild to assert that sessions survived.
func (r *Runner) natStoreIdentity() any {
	if r.natCGStore != nil {
		return r.natCGStore
	}
	return nil
}

// NATMappings reports the live endpoint-independent mapping count, how many
// inbound packets were admitted onto a mapping by endpoint-independent
// filtering, and how many packets were hairpinned.
// NATSubscriberCount is the live subscriber total without enumerating them.
func (r *Runner) NATSubscriberCount() int {
	if r.natCGStore == nil {
		return 0
	}
	return r.natCGStore.SubscriberCount()
}

func (r *Runner) NATMappings() (int, uint64, uint64) {
	if r.natCGStore == nil {
		return 0, 0, 0
	}
	return r.natCGStore.Mappings()
}

// applyCGNATPolicy pushes the per-subscriber limits and the filtering mode from
// the cgnat rules onto the live store. Both are live changes: tightening a
// limit stops new sessions rather than tearing down established ones.
//
// The limits are store-wide because the store is: a subscriber belongs to one
// rule in practice (rules may not overlap in a table, which validation
// enforces), so the first rule's limits are the policy. Per-rule limits would
// need a per-subscriber rule binding, which is a milestone of its own and buys
// nothing until someone runs two subscriber populations on one box.
func (r *Runner) applyCGNATPolicy(cfg *config.Config) {
	if r.natCGStore == nil {
		return
	}
	maxSessions, maxPorts := int32(0), int32(0)
	eif := true
	if names := sortedRuleNames(cfg.NAT.CGNAT); len(names) > 0 {
		rl := cfg.NAT.CGNAT[names[0]]
		maxSessions, maxPorts = int32(rl.MaxSessions), int32(rl.MaxPorts)
		if maxSessions == 0 {
			maxSessions = dataplane.CGDefaultSubSessions
		}
		// Under deterministic mode the assigned block IS the port limit, and it
		// is the number the operator sized. Layering the 512-port default on top
		// of a 2048-port block would leave three quarters of a deliberately
		// assigned resource unusable, and nothing would say why.
		if maxPorts == 0 && rl.Mode != "deterministic" {
			maxPorts = dataplane.CGDefaultSubPorts
		}
		eif = rl.Filtering != "address-dependent"
	}
	// Plain masquerade has no subscriber concept and must not acquire one just
	// because the engine underneath grew one: no cgnat rule, no limits.
	r.natCGStore.SetLimits(maxSessions, maxPorts)
	r.natCGStore.SetFiltering(eif)
	r.applyCGNATDeterministic(cfg)
	r.applyCGNATBlocks(cfg)
}

// applyCGNATBlocks installs dynamic port-block allocation when a cgnat rule
// asks for it, and turns it off when none does.
//
// This is a live edit and deliberately not part of the store's shape key: a
// block is a [lo,hi] range and nothing requires them to be uniform, so a size
// change applies to blocks allocated from now on while every live subscriber
// keeps what it holds. (Cisco flushes every translation on this edit.)
func (r *Runner) applyCGNATBlocks(cfg *config.Config) {
	if r.natCGStore == nil {
		return
	}
	for _, name := range sortedRuleNames(cfg.NAT.CGNAT) {
		if p, ok := cfg.BlockPlanOfRule(name); ok {
			r.natCGStore.SetPortBlocks(p.Size, p.Idle, p.MaxPorts, r.natLogFlush())
			return
		}
	}
	// Turning PBA off releases every live block, and each release is a record.
	// Without the drain they overflow the buffer and the collector keeps
	// allocations that never close.
	r.natCGStore.SetPortBlocks(0, 0, 0, r.natLogFlush())
}

// applyCGNATDeterministic installs the deterministic port assignment when a
// cgnat rule asks for it, or clears it when none does.
//
// Like the limits it is store-wide, because the store is: rules may not overlap
// in a table, so one deterministic rule is the policy. Two deterministic rules
// over different pools would need per-rule port spaces, which is a milestone of
// its own and buys nothing until someone runs two subscriber populations with
// separate attribution requirements on one box.
func (r *Runner) applyCGNATDeterministic(cfg *config.Config) {
	for _, name := range sortedRuleNames(cfg.NAT.CGNAT) {
		rl := cfg.NAT.CGNAT[name]
		if rl.Mode != "deterministic" {
			continue
		}
		plan, ok := cfg.DetPlanOfRule(name)
		if !ok || !plan.Seats() {
			continue // validation refuses this; do not install a partial map
		}
		pool := cfg.NAT.Pools[rl.Pool]
		addrs, err := pool.Expand()
		if err != nil {
			continue
		}
		spec := dataplane.DetSpec{
			BlocksPerAddr: plan.BlocksPerAddr,
			PortsPerSub:   plan.PortsPerSub,
		}
		spec.PortLo, spec.PortHi = pool.PortRange()
		for _, p := range rl.From {
			lo := be32(p.Masked().Addr())
			spec.From = append(spec.From, dataplane.NATExtRange{
				Lo: lo, Hi: lo | ^mask32(p.Bits())})
		}
		for _, a := range addrs {
			spec.Addrs = append(spec.Addrs, be32(a))
		}
		if err := r.natCGStore.SetDeterministic(spec); err == nil {
			return
		}
	}
	r.natCGStore.SetDeterministic(dataplane.DetSpec{})
}

// NATSubscribers lists subscribers (busiest first, bounded by limit) plus the
// per-subscriber caps in force. A non-zero `only` narrows to one address.
func (r *Runner) NATSubscribers(limit int, only uint32) ([]dataplane.SubscriberInfo, int, int, int) {
	if r.natCGStore == nil {
		return nil, 0, 0, 0
	}
	maxSess, maxPorts := r.natCGStore.Limits()
	if only != 0 {
		if sub, ok := r.natCGStore.Subscriber(only); ok {
			return []dataplane.SubscriberInfo{sub}, 1, int(maxSess), int(maxPorts)
		}
		return nil, 0, int(maxSess), int(maxPorts)
	}
	list, total := r.natCGStore.Subscribers(limit)
	return list, total, int(maxSess), int(maxPorts)
}

// NATRefusals reports session-creation refusals by reason.
func (r *Runner) NATRefusals() dataplane.CGRefusals {
	if r.natCGStore == nil {
		return dataplane.CGRefusals{}
	}
	return r.natCGStore.Refusals()
}

// NATDetForward answers "where does this subscriber appear on the internet":
// its public address and the inclusive port range it owns there. ok is false
// unless a deterministic cgnat rule is in force and the address is inside its
// subscriber space.
func (r *Runner) NATDetForward(inAddr uint32) (extAddr uint32, lo, hi uint16, ok bool) {
	if r.natCGStore == nil {
		return 0, 0, 0, false
	}
	return r.natCGStore.DetForward(inAddr)
}

// NATDetReverse answers the abuse desk: which subscriber held this public
// address and port. Arithmetic, not a log query — there is nothing to have
// lost, and no retention window to have fallen outside of.
func (r *Runner) NATDetReverse(extAddr uint32, port uint16) (uint32, bool) {
	if r.natCGStore == nil {
		return 0, false
	}
	return r.natCGStore.DetReverse(extAddr, port)
}

// NATDeterministic reports the live deterministic plan, if any.
func (r *Runner) NATDeterministic() (subscribers uint64, addresses int, blocksPerAddr, portsPerSub uint32, ok bool) {
	if r.natCGStore == nil {
		return 0, 0, 0, 0, false
	}
	return r.natCGStore.DetLive()
}

// NATLookup explains what the dataplane would do with one tuple. ok is false
// when no stateful NAT is configured at all.
func (r *Runner) NATLookup(proto uint8, src uint32, sport uint16, dst uint32, dport uint16, table string) (dataplane.NATLookupResult, bool) {
	if r.natCGStore == nil {
		return dataplane.NATLookupResult{}, false
	}
	var vrf uint32
	if table != "" && table != "main" {
		if id, ok := r.FibID(table); ok {
			vrf = uint32(id)
		}
	}
	return r.natCGStore.Lookup(proto, src, sport, dst, dport, vrf), true
}

// NATConsistency runs the CGNAT store's invariant walk and returns every
// violation it found. Nil store means NAT is not configured, which is not a
// violation, so the second return distinguishes "nothing wrong" from "nothing
// checked" -- a consistency command that says "ok" when it never ran is the
// same defect class it exists to catch.
func (r *Runner) NATConsistency() ([]dataplane.CGViolation, bool) {
	if r.natCGStore == nil {
		return nil, false
	}
	return r.natCGStore.Verify(), true
}
