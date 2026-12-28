package dataplane

// NAT-1: stateless static NAT (docs/DESIGN-NAT.md) — a single `nat44`
// feature node on the pre-lookup IPv4 arc. It translates in place before
// ip4-lookup, which is mandatory for DNAT (the destination must change
// before routing) and lets a reverse-translated destination route home.
//
// One node handles all four cases via the ingress interface's role:
//
//	inside  → rewrite the SOURCE      (SNAT forward, or DNAT-reverse of a return)
//	outside → rewrite the DESTINATION (DNAT forward, or SNAT-reverse of a return)
//
// Every static rule contributes a forward and a reverse rewrite, indexed
// into per-role lookup maps: two flow records, precomputed and
// stateless (so it is a deterministic function of the packet and therefore
// multi-worker-safe: every worker computes the same result).
//
// NAT-2 adds stateful PAT / masquerade on top: many inside hosts share one
// external address, distinguished on return by a dynamically-allocated
// source port. This needs a per-worker session table (created in the
// datapath on the first packet of a flow) and a port allocator. Because the
// return port is dynamic, PAT is only correct when a flow's forward and
// return packets land on the same worker — so masquerade requires `queues 1`
// (enforced at commit); NAT-4 lifts that with symmetric RSS. Each session
// still uses the two-flow-record model: one forward key and one reverse
// key into a single map, so the datapath does one lookup and applies
// whatever matched — no direction branching in the lookup.

import (
	"encoding/binary"
	"time"
)

// NAT interface roles, shared with the runner (NATConfig.Roles values).
const (
	NATRoleNone    uint8 = 0
	NATRoleInside  uint8 = 1
	NATRoleOutside uint8 = 2

	protoTCP  = 6
	protoUDP  = 17
	protoSCTP = 132 // ports at the TCP/UDP offset (RFC 4960); used by endpoint policy
)

// internal aliases kept for readability in this file
const (
	natNone    = NATRoleNone
	natInside  = NATRoleInside
	natOutside = NATRoleOutside
)

// PAT (masquerade) tunables.
const (
	natMinPort      = 1024         // ephemeral pool floor for allocated ports
	natDefIdleUDPNs = int64(300e9) // UDP session idle timeout (5 min); pol_conntrack default
	natDefIdleTCPNs = int64(600e9) // TCP session idle timeout (10 min); pol_conntrack default
)

// natTranslate outcomes.
const (
	natPass = iota // no rule matched — forward untranslated (Passthrough++)
	natDone        // translated (and counted)
	natDrop        // must drop (e.g. port pool exhausted)
)

// natTarget is a compiled rewrite: the address (and optionally port) to
// write into the packet's source or destination, plus the rule index for
// counters.
type natTarget struct {
	addr    uint32
	port    uint16
	hasPort bool
	rule    int
}

type natL4Key struct {
	addr  uint32
	port  uint16
	proto uint8
}

// NATRuleStat is one rule's counters (per worker).
type NATRuleStat struct {
	Name  string
	Kind  string // static | port-forward
	Hits  uint64
	Bytes uint64
}

// natTable is the compiled, per-worker rule set. nil = no NAT rules.
type natTable struct {
	inAddr  map[uint32]natTarget   // inside src addr → new src (1:1 static)
	inPF    map[natL4Key]natTarget // inside (src addr,port,proto) → new src (port-fwd reverse)
	outAddr map[uint32]natTarget   // outside dst addr → new dst (1:1 static)
	outPF   map[natL4Key]natTarget // outside (dst addr,port,proto) → new dst (port-fwd)
	rules   []NATRuleStat
	// hasStatic says that there is a static rule, so that the four maps above
	// have something in them. With masquerade alone they are empty, and packets
	// do not search them. A new kind of static rule has to be added where SetNAT
	// sets this, in NATConfig.hasRules, in staticMayApply (nat_ahead.go), and in the
	// tests (staticTableConfigs, natCmpConfs).
	hasStatic bool

	// PAT / masquerade. masq is per-worker (immutable rule list); the session
	// table and port allocator live in the shared, concurrent CGNAT store
	// (docs/DESIGN-CGNAT.md) so PAT works across queues. cg is nil for
	// static-only NAT.
	masq []natMasq // inside-source prefixes → external address
	cg   *cgStore
	// exts is the externals of masq, each once: a rule with several `from`
	// is several masq entries with one external, and isExternal runs for
	// every packet from an inside interface.
	exts natExternals

	// frags is where a datagram's later fragments find what its first fragment
	// was translated to (nat_frag.go). Shared by all workers; never nil.
	frags *NATFragTable
}

// oneToOne searches inAddr or outAddr, the maps of the 1:1 rules, unless there is
// no static rule. The maps of the port forwards are asked for under hasStatic too,
// where the packet path searches them.
func (t *natTable) oneToOne(rules map[uint32]natTarget, addr uint32) (natTarget, bool) {
	if !t.hasStatic {
		return natTarget{}, false
	}
	tg, ok := rules[addr]
	return tg, ok
}

// natMasq is one compiled masquerade rule: inside sources matching
// (addr & Mask == Prefix) are PAT'd behind ExtAddr.
type natMasq struct {
	Prefix   uint32
	Mask     uint32
	ExtAddr  uint32
	pool     []NATExtRange // pool runs, for a cgnat rule (ExtAddr is 0)
	poolAddr uint32        // one address of pool, naming it to the port space; 0 without a pool
	table    uint32        // ingress FibID this rule is scoped to (valid iff scoped)
	scoped   bool          // false = matches any ingress table
	outIf    uint16        // nat-outside interface owning ExtAddr (valid iff steerFwd)
	steerFwd bool          // steer masqueraded packets into outIf's table (VPC uplink)
	rule     int           // index into natTable.rules
}

// natSessKey is a session's endpoint-dependent 5-tuple as a packet presents
// it (the packet's own src/dst), so forward and return packets build the
// same key shape and hit one map.
type natSessKey struct {
	proto uint8
	srcA  uint32
	dstA  uint32
	srcP  uint16
	dstP  uint16
	// scope is the ingress VRF (FibID) for FORWARD keys, so two inside hosts
	// with the same address in different VRFs get distinct sessions. Reverse
	// keys leave it 0: an external addr:port is globally unique (the port
	// allocator guarantees it), and a return packet cannot know the origin VRF.
	scope uint32
}

// NatStats are per-worker NAT event counters (ArpStats pattern).
type NatStats struct {
	SNAT        uint64 // source rewrites (inside)
	DNAT        uint64 // destination rewrites (outside)
	Passthrough uint64 // entered NAT (role set) but matched no rule
	SessCreated uint64 // PAT sessions created
	SessExpired uint64 // PAT sessions reaped by the idle sweep
	OutOfPorts  uint64 // no external port was free (the pool is exhausted) → drop
	// TableFull is a session that could not be created because the session
	// table is at its configured maximum. It is a different problem with a
	// different fix — raise nat max-sessions, not the pool — and folding it
	// into OutOfPorts sent a real investigation looking at pool utilization
	// while every address sat at 6%.
	TableFull uint64
	// Hairpin counts packets turned back to an inside host: one sent to a
	// static mapping's public address, and one that a hairpinned session
	// restored (the answer, and every later packet of a conversation between
	// two inside hosts). A packet sent to a dynamic mapping that no session
	// restores is counted in the store (cgStore.hairpin); `show nat` adds
	// the two.
	Hairpin uint64
	// ICMP errors quote the packet that caused them, so both the outer header
	// and the quote have to be translated (RFC 5508). Without it traceroute and
	// path-MTU discovery die at the NAT.
	ICMPErrTranslated uint64
	ICMPErrNoSession  uint64 // an error we could not attribute to a session
	// FragNoSession is a non-first fragment dropped because its subscriber was
	// unknown (its first fragment was lost or reordered after it), so no paired
	// external address was available to translate it behind. A persistently
	// nonzero value means fragment reordering across workers — the case the
	// virtual-reassembly stage is meant to close.
	FragNoSession uint64
	// StaleReturn is a packet refused because the inside host it would reach
	// is covered by no rule any more (its range was taken out of a rule): a
	// return to its session, an ICMP error about it, or a new remote under
	// endpoint-independent filtering. Not translated; the session itself is
	// ended when the commit that uncovered it succeeds.
	StaleReturn uint64
}

// --- configuration (compiled by SetNAT, called via the worker mailbox) ------

// NATStaticRule is a 1:1 address mapping (SNAT + DNAT, all ports).
type NATStaticRule struct {
	Name     string
	Internal uint32
	External uint32
}

// NATPortForwardRule is a DNAT port forward (external addr:port → internal
// addr:port for one protocol).
type NATPortForwardRule struct {
	Name    string
	Proto   uint8 // protoTCP | protoUDP
	ExtAddr uint32
	ExtPort uint16
	IntAddr uint32
	IntPort uint16
}

// NATExtRange is an inclusive run of external addresses a rule may translate
// behind. A cgnat rule draws from a pool rather than from one address, and a
// pool is almost always a handful of contiguous runs (a prefix, minus its
// every address in it, minus a few exclusions), so runs are what the
// dataplane is given: recognising our own external address stays a compare
// against one or two ranges instead of a lookup in a 65k-entry set.
type NATExtRange struct{ Lo, Hi uint32 }

// NATMasqRule is a dynamic PAT rule: inside sources in Prefix/Mask are
// translated behind ExtAddr with an allocated source port.
type NATMasqRule struct {
	Name   string
	Prefix uint32 // already masked
	Mask   uint32
	// ExtAddr is the single external address of a plain masquerade rule. A
	// cgnat rule leaves it zero — the port space picks from Pool, which is
	// where paired pooling happens — and carries the pool's runs in Pool.
	ExtAddr uint32
	Pool    []NATExtRange
	// Table scopes the rule and its sessions to one ingress VRF. Scoped=false
	// matches any table (the default). Scoping lets overlapping private ranges
	// in different VRFs (same-CIDR "VPCs") translate independently.
	Table  FibID
	Scoped bool
	// OutIf is the nat-outside interface that owns ExtAddr, if any. When set,
	// a masqueraded (forward) packet is steered into that interface's table
	// before ip4-lookup, so a VPC in its own VRF reaches the internet through
	// the shared uplink without a loopback stitch. HasOutIf gates it.
	OutIf    uint16
	HasOutIf bool
}

// NATConfig is the resolved (name→ifID, netip→uint32) NAT program the
// runner hands to a worker.
type NATConfig struct {
	Roles       map[uint16]uint8 // ifID → natInside/natOutside
	Static      []NATStaticRule
	PortForward []NATPortForwardRule
	Masquerade  []NATMasqRule
	IdleUDPNs   int64 // 0 → default; PAT session idle timeouts (nanos)
	IdleTCPNs   int64
	// CGStore is the shared CGNAT session store. The runner creates one per NAT
	// generation and passes the same pointer to every worker so masquerade works
	// across queues. If nil (e.g. a standalone Dataplane in tests), SetNAT builds
	// a private one from the masquerade rules — correct, just not shared.
	CGStore *cgStore
	// Frags is the fragment table, shared by every worker for the same reason:
	// the fragments of one datagram can arrive on different queues. If nil,
	// SetNAT builds a private one.
	Frags *NATFragTable
}

// SetCGStore attaches a CGNAT store to a NAT config. Exported through
// NewCGStoreForConfig so the runner can build one without the dataplane's
// internals leaking into package runner.
func (c *NATConfig) SetCGStore(st *CGStoreHandle) {
	if st == nil {
		c.CGStore = nil
		return
	}
	c.CGStore = st.st
}

// CGStoreHandle is an opaque handle to a CGNAT session store, so the runner
// can own one per NAT generation without importing its internals.
type CGStoreHandle struct{ st *cgStore }

// NewCGStore builds a CGNAT session store over the given pools, with
// port-forward ports reserved out of the dynamic range.
func NewCGStore(maxSessions uint32, pools []CGPoolSpec, reserved map[uint32][]uint16) *CGStoreHandle {
	return &CGStoreHandle{st: newCGStore(maxSessions, newCGPortSpace(pools, reserved))}
}

// SetTimeouts retunes idle timeouts (seconds; a zero field restores its
// built-in default).
func (h *CGStoreHandle) SetTimeouts(t NATTimeoutSet) { h.st.SetTimeouts(t) }

// Timeouts reports the live idle timeouts in seconds.
func (h *CGStoreHandle) Timeouts() NATTimeoutSet {
	t := &h.st.timeouts
	return NATTimeoutSet{
		TCPEstablished: t.tcpEstablished.Load(),
		TCPTransitory:  t.tcpTransitory.Load(),
		TCPClosed:      t.tcpClosed.Load(),
		UDP:            t.udp.Load(),
		ICMP:           t.icmp.Load(),
	}
}

// Clear drops sessions (all of them when inside is 0) and returns their ports.
// Clear drops sessions and, with them, the port blocks their subscribers were
// only holding for their sake.
//
// flush moves the release records out between batches; nil is allowed when no
// exporter is attached. Clearing without releasing the blocks was a real leak:
// the hold-down sweep rides the packet path, so on the box an operator has just
// drained, nothing ever advances it, and `show nat` reports zero sessions while
// the grid stays fully claimed and the subscriber records cannot be reaped.
func (h *CGStoreHandle) Clear(inside uint32, flush func()) int {
	if h == nil || h.st == nil {
		return 0
	}
	n := h.st.Clear(inside, h.st.nowSec(time.Now().UnixNano()))
	// After the sessions are gone, not under st.mu: releasing takes the
	// subscriber and address locks, and flush reaches all the way out to the
	// collector sockets.
	if h.st.blocks.on() {
		h.st.releaseClearedBlocks(inside, flush)
	}
	return n
}

// ClearUncovered ends the sessions covered says the rules in force no longer
// cover, and returns their ports, as Clear does: an inside host no rule
// matches (its range was taken out of a rule), or one whose rule now
// translates it behind another external (the range moved to another rule).
// For after the commit that changed the rules has succeeded: the packet path
// only refuses to translate back to a host no rule covers, since a worker can
// be a configuration behind another. The port blocks released with them are
// those of drained subscribers whose block address covered rejects; a
// covered subscriber's block keeps its hold-down.
func (h *CGStoreHandle) ClearUncovered(covered func(inAddr, vrf, ext uint32) bool, flush func()) int {
	if h == nil || h.st == nil {
		return 0
	}
	n := h.st.clearMatching(cgClearSpec{on: true, uncovered: func(in, vrf, ext uint32) bool { return !covered(in, vrf, ext) }},
		h.st.nowSec(time.Now().UnixNano()))
	// Whether or not a session was ended here: a subscriber whose last session
	// expired before the change still holds its block in hold-down, and would
	// take its next one from it, behind an external its rule no longer has.
	if h.st.blocks.on() {
		h.st.releaseClearedBlocksWhere(func(in, vrf, blk uint32) bool { return !covered(in, vrf, blk) }, flush)
	}
	return n
}

// NATCovers reports whether the rules of c translate an inside host in a
// table behind ext: the first rule that matches the host (as the dataplane's
// masqFor finds it) has ext as its external, or in its pool.
func NATCovers(c NATConfig) func(inAddr, vrf, ext uint32) bool {
	return func(in, vrf, ext uint32) bool {
		r := MasqRuleFor(c.Masquerade, in, FibID(vrf))
		if r == nil {
			return false
		}
		if r.ExtAddr == ext {
			return true
		}
		for _, p := range r.Pool {
			if ext >= p.Lo && ext <= p.Hi {
				return true
			}
		}
		return false
	}
}

// AddReserved reserves the ports static rules own on the store's external
// addresses (port-forwards, and UDP ports the dataplane listens on), keeping
// every session. It is called BEFORE the rules reach the workers; ports no
// longer in the set stay reserved until TrimReserved, which is called after.
//
// It reports false, having changed nothing, when the change cannot be made on
// a store in use; the caller builds a new one. That is the case only for a new
// reservation on a block-managed (cgnat pool) address.
//
// A dynamic mapping that already holds a newly reserved port is closed: the
// static rule takes that port's inbound traffic from here on, so the mapping
// can no longer receive its replies. Nothing else is touched.
func (h *CGStoreHandle) AddReserved(reserved map[uint32][]uint16) bool {
	if h == nil || h.st == nil {
		return false
	}
	ok, held := h.st.ports.setReserved(reserved, false)
	if !ok {
		return false
	}
	h.st.clearExternal(held, h.st.nowSec(time.Now().UnixNano()))
	return true
}

// TrimReserved gives back the reserved ports that are not in the set. It is
// called once no worker runs the static rule that owned them.
func (h *CGStoreHandle) TrimReserved(reserved map[uint32][]uint16) {
	if h == nil || h.st == nil {
		return
	}
	// Nothing to add (AddReserved ran with the same set), so nothing to refuse
	// and nothing to close.
	h.st.ports.setReserved(reserved, true)
}

// Active is the live session count.
func (h *CGStoreHandle) Active() int { return h.st.Active() }

func (c NATConfig) hasRules() bool {
	return len(c.Static) != 0 || len(c.PortForward) != 0 || len(c.Masquerade) != 0
}

// Empty reports whether the config programs any NAT at all.
func (c NATConfig) Empty() bool {
	return len(c.Roles) == 0 && !c.hasRules()
}

// SetNAT compiles a NAT program into per-worker state. Runs on the worker
// goroutine (mailbox), so it just replaces the tables between batches.
func (dp *Dataplane) SetNAT(c NATConfig) {
	if dp.natVec != nil {
		clear(dp.natVec.pkts[:]) // it points to the rules and sessions there were
	}
	// role table, sized like the interface arrays
	maxIf := len(dp.RxPerIf)
	for id := range c.Roles {
		if int(id)+1 > maxIf {
			maxIf = int(id) + 1
		}
	}
	roles := make([]uint8, maxIf)
	for id, r := range c.Roles {
		if int(id) < len(roles) {
			roles[id] = r
		}
	}
	dp.natRole = roles

	if !c.hasRules() {
		dp.nat = nil
		return
	}
	t := &natTable{
		inAddr:  map[uint32]natTarget{},
		inPF:    map[natL4Key]natTarget{},
		outAddr: map[uint32]natTarget{},
		outPF:   map[natL4Key]natTarget{},
		frags:   c.Frags,
	}
	if t.frags == nil {
		t.frags = NewNATFragTable()
	}
	for _, r := range c.Static {
		ri := len(t.rules)
		t.rules = append(t.rules, NATRuleStat{Name: r.Name, Kind: "static"})
		// outbound: inside src == internal → src := external
		t.inAddr[r.Internal] = natTarget{addr: r.External, rule: ri}
		// inbound: outside dst == external → dst := internal
		t.outAddr[r.External] = natTarget{addr: r.Internal, rule: ri}
	}
	for _, r := range c.PortForward {
		ri := len(t.rules)
		t.rules = append(t.rules, NATRuleStat{Name: r.Name, Kind: "port-forward"})
		// forward DNAT: outside (extAddr,extPort,proto) → (intAddr,intPort)
		t.outPF[natL4Key{r.ExtAddr, r.ExtPort, r.Proto}] =
			natTarget{addr: r.IntAddr, port: r.IntPort, hasPort: true, rule: ri}
		// reverse: inside (intAddr,intPort,proto) → src (extAddr,extPort)
		t.inPF[natL4Key{r.IntAddr, r.IntPort, r.Proto}] =
			natTarget{addr: r.ExtAddr, port: r.ExtPort, hasPort: true, rule: ri}
	}
	// Masquerade / PAT: compile the per-worker rule list and attach the shared
	// CGNAT store. The store is created by the runner (shared across workers);
	// if none was supplied, build a private one so a standalone Dataplane
	// (tests, examples) still works — correct, just not shared.
	if len(c.Masquerade) > 0 {
		for _, r := range c.Masquerade {
			ri := len(t.rules)
			t.rules = append(t.rules, NATRuleStat{Name: r.Name, Kind: "masquerade"})
			t.masq = append(t.masq, natMasq{Prefix: r.Prefix & r.Mask, Mask: r.Mask, ExtAddr: r.ExtAddr,
				pool: r.Pool, poolAddr: r.PoolAddr(), table: uint32(r.Table), scoped: r.Scoped, outIf: r.OutIf,
				steerFwd: r.HasOutIf, rule: ri})
		}
		t.exts = natExternalsOf(t.masq)
		if c.CGStore != nil {
			t.cg = c.CGStore
		} else {
			t.cg = newCGStore(0, newCGPortSpace(natCGPools(c), natReservedPorts(c)))
			if c.IdleUDPNs != 0 || c.IdleTCPNs != 0 {
				t.cg.SetTimeouts(NATTimeoutSet{
					UDP: uint32(c.IdleUDPNs / 1e9), TCPEstablished: uint32(c.IdleTCPNs / 1e9)})
			}
		}
	}
	if t.cg != nil && dp.natVec == nil {
		dp.natVec = &natVector{}
	}
	t.hasStatic = len(c.Static)+len(c.PortForward) != 0
	dp.nat = t
	dp.Pool.keepArrivals() // for packets whose conversation the input reads through a translation
}

// PoolAddr is one address of a cgnat rule's pool, 0 for a rule that names its
// external. It is how the rule tells the shared port space which pool is its
// own: the space resolves any address of a pool to the whole pool.
func (r *NATMasqRule) PoolAddr() uint32 {
	if len(r.Pool) == 0 {
		return 0
	}
	return r.Pool[0].Lo
}

// natCGPools derives the port space a standalone Dataplane's CGNAT store
// allocates behind: one pool of the single-address masquerade externals, plus
// one pool per cgnat rule, holding every run of that rule. A pool rule
// contributes its expanded runs and no zero address — ExtAddr 0 means "the
// port space picks".
func natCGPools(c NATConfig) []CGPoolSpec {
	var single CGPoolSpec
	var out []CGPoolSpec
	for _, r := range c.Masquerade {
		if r.ExtAddr != 0 {
			single.Addrs = append(single.Addrs, r.ExtAddr)
		}
		spec := CGPoolSpec{}
		for _, rg := range r.Pool {
			for a := rg.Lo; ; a++ {
				spec.Addrs = append(spec.Addrs, a)
				if a == rg.Hi {
					break
				}
			}
		}
		if len(spec.Addrs) > 0 {
			out = append(out, spec)
		}
	}
	if len(single.Addrs) > 0 {
		// Plain masquerade externals (ExtAddr set, no pool) are exempt from
		// dynamic port blocks: PBA is store-wide, and a cgnat rule elsewhere in
		// the same config would otherwise collapse the masquerade address from
		// 64512 ports to a grid of cgBlockSlots. An address named by BOTH stays
		// block-managed — newCGPortSpace resolves that, in either order.
		single.NoBlocks = true
		out = append(out, single)
	}
	return out
}

// natReservedPorts keeps port-forward ports out of the dynamic pool, so a PAT
// port never collides with an inbound DNAT mapping on the same address.
func natReservedPorts(c NATConfig) map[uint32][]uint16 {
	res := map[uint32][]uint16{}
	for _, r := range c.PortForward {
		res[r.ExtAddr] = append(res[r.ExtAddr], r.ExtPort)
	}
	return res
}

// --- the feature node -------------------------------------------------------

// Nat44Fn is the `nat44` feature NodeFn. It runs between ip4-input and
// ip4-lookup only when NAT is configured; the non-NAT graph never contains
// it, so the fast path pays nothing. When present, a packet on a role-less
// interface costs little: a look at its interface's role, and one at its headers
// if its vector looks ahead (natWorthLooking).
func Nat44Fn(dp *Dataplane, n *Node, in *Frame) { dp.nat44(n, in, true) }

// nat44 is the node. Without short every packet takes the long path; the tests
// compare the two (TestNATCompare).
func (dp *Dataplane) nat44(n *Node, in *Frame, short bool) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	t := dp.nat
	roles := dp.natRole
	// Stateful PAT needs a clock for session aging; read it once per vector
	// (not per packet). The idle sweep is CAS-guarded inside the shared store,
	// so calling it from every worker is safe — only one actually sweeps.
	var now int64
	var nowSec uint32
	if t != nil && t.cg != nil {
		// The CGNAT store's expiry is budgeted per call rather than a full-table
		// scan, so every worker doing this every frame is the design rather than
		// a waste (docs/DESIGN-CGNAT.md §4.6).
		now = time.Now().UnixNano()
		nowSec = t.cg.nowSec(now)
		dp.Nat.SessExpired += uint64(t.cg.sweepBudget(nowSec))
	}
	var ahead []natAhead // the packets that may take the short path (nat_ahead.go)
	if short && t != nil && t.cg != nil && dp.natWorthLooking(in, t) {
		ahead = dp.natLookAhead(in, t)
	}
	for i := 0; i < in.N; i++ {
		nexts[i] = NextForward
		id := in.Buffers[i]
		m := &p.meta[id]
		if t == nil || int(m.InputIf) >= len(roles) || roles[m.InputIf] == natNone {
			continue // the cheap path: no NAT on this interface
		}
		role, done := roles[m.InputIf], false
		if len(ahead) > 0 && ahead[0].at == i {
			done = dp.natShort(&ahead[0], m, t, nowSec)
			ahead = ahead[1:]
		}
		if !done {
			switch dp.natTranslate(id, m, role, t, now, nowSec) {
			case natDone: // translated + counted inside natTranslate
			case natDrop:
				nexts[i] = NextDrop
			default:
				dp.Nat.Passthrough++
			}
		}
		if role == natOutside && nexts[i] == NextForward && p.waiting(id) {
			dp.natCheckArrival(id, m)
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// natTuple is one packet's NAT view: the addresses and the demux "ports", where
// ICMP's Identifier counts as a port.
type natTuple struct {
	src, dst     uint32
	sport, dport uint16
	firstFrag    bool
	hasL4        bool
}

// natParseTuple reads a packet's NAT tuple. Both the translation path and the
// read-only inside-view resolver (nat_flowview.go) parse through here, so the
// conventions have ONE home. The ICMP one is the trap worth naming: the query
// Identifier is the demux key, and it rides the SOURCE slot on the way out and
// the DESTINATION slot on the return, so the answer depends on the interface's
// role. Reading the L4 port fields for ICMP instead yields (0, 0) and finds no
// session at all.
//
// ok=false means the packet is too short to have the header it claims; the
// caller must not translate or resolve it.
func natParseTuple(data []byte, l3, ihl int, proto uint8, role uint8) (natTuple, bool) {
	if len(data) < l3+20 {
		return natTuple{}, false
	}
	t := natTuple{firstFrag: ipv4FirstFragment(data, l3)}
	t.hasL4 = (proto == protoTCP || proto == protoUDP) && t.firstFrag
	if t.hasL4 {
		if len(data) < l3+ihl+4 {
			return natTuple{}, false
		}
		t.sport = binary.BigEndian.Uint16(data[l3+ihl:])
		t.dport = binary.BigEndian.Uint16(data[l3+ihl+2:])
	} else if proto == protoICMP && t.firstFrag {
		if qid, ok := icmpQueryID(data, l3, ihl); ok {
			if role == natInside {
				t.sport = qid
			} else {
				t.dport = qid
			}
		}
	}
	t.src = binary.BigEndian.Uint32(data[l3+12:])
	t.dst = binary.BigEndian.Uint32(data[l3+16:])
	return t, true
}

// natTranslate applies the matching rule (if any) to one packet and returns
// a natTranslate outcome (natDone rewritten+counted, natPass no match,
// natDrop pool-exhausted). Static rules are tried first (cheap, stateless);
// masquerade/PAT is the fallback for inside sources and the shared session
// store is the reverse fallback on the outside. now is the batch clock.
// Packets of live sessions mostly do not come here but take the short path
// (natShort), which has to do the same.
func (dp *Dataplane) natTranslate(id BufferID, m *PacketBuffer, role uint8, t *natTable, now int64, nowSec uint32) int {
	data := dp.Pool.Bytes(id, m)
	l3 := int(m.L3Off)
	if len(data) < l3+20 {
		return natPass
	}
	// A fragment follows its datagram's first fragment (nat_frag.go). One load
	// from the header line this function is about to read anyway.
	if binary.BigEndian.Uint16(data[l3+6:])&0x3fff != 0 && !dp.natInFrag {
		return dp.natTranslateFragment(id, m, role, t, now, nowSec)
	}
	ihl := int(data[l3]&0x0f) * 4
	proto := data[l3+9]
	tup, ok := natParseTuple(data, l3, ihl, proto, role)
	if !ok {
		return natPass
	}
	if (proto == protoTCP || proto == protoUDP) && !tup.firstFrag {
		// non-first fragment: no L4 header, so address-only NAT (never key on or
		// rewrite a "port"), keeping it consistent with its first fragment.
		dp.FragNoL4++
	}
	hasL4 := tup.hasL4
	sport, dport := tup.sport, tup.dport
	src, dst := tup.src, tup.dst

	// An ICMP error carries the tuple that matters inside its quote, not in its
	// own header, so every rule below gets a look at the quote first.
	icmpErr := proto == protoICMP && tup.firstFrag && len(data) > l3+ihl && icmpCarriesQuote(data[l3+ihl])

	if role == natInside { // rewrite SOURCE
		errRestored := false
		// hairpin: this packet is half of a hairpinned conversation, so the
		// session it uses or opens is marked as one (cgStateHairpin).
		hairpin := false
		// A hairpinned flow's REPLY comes back on the inside interface,
		// addressed to our external address — the inside server answers the
		// translated source it was given. Only the outside role normally
		// reverse-translates, so without this the reply would be treated as a
		// fresh outbound flow and masqueraded, and the hairpin would half
		// work: the request arrives, the answer never does.
		//
		// Guarded by isExternal, a scan of the externals (each once, usually
		// one or two), so ordinary outbound traffic pays nothing measurable.
		//
		// The destination is restored here but the packet is NOT returned yet:
		// a hairpinned reply needs BOTH halves undone. The session restores the
		// destination (back to the client that dialled); the source still has to
		// become the public address the client dialled, which is what it is
		// expecting an answer from. Returning after one of them delivers a reply
		// from an address nobody contacted, and the client's stack discards it.
		//
		// The replier's public identity is its own dynamic CGNAT mapping — no
		// static rule to use — so the destination restore falls through to the
		// masquerade path at the bottom of this function, which is exactly the
		// code that knows how to find it.
		//
		// All of that is for a hairpinned flow. The same packet shape, an inside
		// host answering our external address, is also the reply to a flow that
		// was sent straight to that host's inside address and masqueraded on the
		// way (NAT runs before routing, so traffic between two inside networks
		// is masqueraded like any other). That client dialled the inside
		// address and expects the answer from it: restoring the destination is
		// the whole job, and translating the source as well (to the port
		// forward's address, the 1:1 external, or the replier's own mapping)
		// hands the client an answer from an address it never contacted. The
		// session says which of the two it is.
		if icmpErr && t.isExternal(dst) && t.cg != nil {
			// An error about a hairpinned flow, from the inside host that was
			// dialled: its session is found in the quote, like any error coming
			// back in (RFC 5508). That restores the client's side. The dialled
			// side is a static rule's to restore, further down.
			if dp.natICMPErrorIn(data, l3, ihl, m, t, nowSec) == natDone {
				if !dp.natHairpinSess {
					return natDone
				}
				dp.Nat.Hairpin++
				dst = binary.BigEndian.Uint32(data[l3+16:])
				errRestored = true
			}
		} else if t.isExternal(dst) && t.cg != nil {
			// The inside role parses an ICMP Identifier as the SOURCE port,
			// which is where an outbound echo carries it. A hairpinned echo
			// REPLY is a return packet: its session is keyed the way the
			// outside role keys one, Identifier as the destination port. Looked
			// up the inside way it was never found, so a ping to a hairpinned
			// address reached its target and the answer was lost. Replies only:
			// an echo request to our external address is not a return packet.
			rs, rd := sport, dport
			icmpReply := proto == protoICMP && sport != 0 && data[l3+ihl] == 0
			if icmpReply {
				rs, rd = 0, sport
			}
			if r := dp.natReturnCg(data, l3, ihl, proto, src, rs, dst, rd, m, t, nowSec, false); r == natDone {
				if !dp.natHairpinSess {
					return natDone
				}
				hairpin = true
				// Counted here, because nothing further down will: the
				// destination is an inside address from now on, so neither the
				// store's mapping probe nor the static rules below see a
				// hairpin. Without this only the packets that found no session
				// to restore them were counted, which in a conversation between
				// two subscribers is the first one.
				dp.Nat.Hairpin++
				// Re-read the tuple: the destination was just rewritten, and
				// everything below keys on what the packet says now.
				dst = binary.BigEndian.Uint32(data[l3+16:])
				if hasL4 {
					dport = binary.BigEndian.Uint16(data[l3+ihl+2:])
				} else if icmpReply {
					sport = binary.BigEndian.Uint16(data[l3+ihl+4:])
				}
			}
		}
		// Port-forward reverse: an inside server's reply carries the public
		// address:port the rule publishes. This also completes a hairpinned
		// reply, whose destination was just restored above — the client dialled
		// the public address and will only accept an answer from it.
		if hasL4 && t.hasStatic {
			if tg, ok := t.inPF[natL4Key{src, sport, proto}]; ok {
				dp.natRewrite(data, l3, ihl, proto, false, tg, m.GSOType != 0)
				dp.natCount(t, tg.rule, m, true)
				return natDone
			}
		}

		// Hairpin onto a STATIC mapping (RFC 4787 REQ-9): an inside host
		// reaching a port-forward or 1:1 external — its own organisation's
		// published service, by its public address. Rewrite the destination
		// here, before the local-address check below, because that external
		// IS one of the router's own addresses and would otherwise be treated
		// as traffic to the box itself. The source is then translated by the
		// rules that follow, so the inside server replies through the NAT
		// rather than straight back to a private address that never asked.
		//
		// A port forward is the more specific rule and is tried first; a 1:1
		// mapping takes whatever is left, TCP and UDP included. (The 1:1 case
		// used to hang off the `else` of "this packet has ports", so only
		// ICMP ever reached it.)
		hairpinned := false
		if hasL4 && t.hasStatic {
			if tg, ok := t.outPF[natL4Key{dst, dport, proto}]; ok {
				dp.natRewrite(data, l3, ihl, proto, true, tg, m.GSOType != 0)
				dp.natCount(t, tg.rule, m, false)
				dst, dport = tg.addr, tg.port
				dp.Nat.Hairpin++
				hairpinned = true
				hairpin = true
			}
		}
		if !hairpinned {
			if tg, ok := t.oneToOne(t.outAddr, dst); ok && tg.addr != src {
				dp.natRewrite(data, l3, ihl, proto, true, tg, m.GSOType != 0)
				dp.natCount(t, tg.rule, m, false)
				dst = tg.addr
				dp.Nat.Hairpin++
				hairpin = true
			}
		}

		// NAT runs pre-routing at the inside interface, so both static SNAT and
		// masquerade must leave traffic destined to the router's own addresses
		// untranslated (e.g. an inside host pinging its gateway): such packets are
		// delivered locally and never transit to the outside, so a rewritten source
		// would only break the reply. Resolve the ingress VRF once and reuse it.
		fib := dp.v4FibForIf(m.InputIf)
		if icmpErr {
			// An inside host's error about a packet that reached it through a
			// port forward or a 1:1 rule (or the hairpinned one restored above).
			if r := dp.natICMPErrorStatic(data, l3, ihl, m, t, natInside, fib); r != natPass {
				if !errRestored {
					dp.Nat.ICMPErrTranslated++
				}
				return r
			}
			if errRestored {
				// Hairpinned onto another host's dynamic mapping: the client's
				// side is restored and that is as far as this goes. It must not
				// fall through to masquerade, which would open a session for the
				// error itself.
				return natDone
			}
		}
		if tg, ok := t.oneToOne(t.inAddr, src); ok {
			if dp.dstIsLocalV4(fib, dst) {
				return natPass
			}
			dp.natRewrite(data, l3, ihl, proto, false, tg, m.GSOType != 0)
			dp.natCount(t, tg.rule, m, true)
			return natDone
		}
		// masquerade PAT: protocol-independent. TCP/UDP keyed by port, ICMP by
		// Query Id, portless (GRE/ESP/...) by address alone (sport=dport=0). The
		// ingress VRF scopes both the rule match and the session, so overlapping
		// private ranges in different tables never collide.
		if t.cg != nil {
			scope := uint32(fib.ID)
			// An inside host answering an error (host or port unreachable) has
			// to have both its outer source and the quoted destination
			// translated, or the remote sees an error about a private address.
			if proto == protoICMP && ipv4FirstFragment(data, l3) {
				if r := dp.natICMPErrorOut(data, l3, ihl, m, t, scope, nowSec); r != natPass {
					return r
				}
			}
			if mr := t.masqFor(src, scope); mr != nil {
				// Traffic to the router itself is not translated, with one
				// exception: the masquerade address is usually the outside
				// interface's own address, and a packet to a port of it that
				// another inside host's mapping holds is for that host (the
				// hairpin in natPATcg), not for us.
				if !dp.dstIsLocalV4(fib, dst) || t.hairpinsOntoMapping(proto, src, dst, dport) {
					return dp.natPATcg(data, l3, ihl, proto, src, sport, dst, dport, scope, m, t, mr, nowSec, hairpin)
				}
			}
		}
		return natPass
	}
	// natOutside → rewrite DESTINATION
	if hasL4 && t.hasStatic {
		if tg, ok := t.outPF[natL4Key{dst, dport, proto}]; ok {
			dp.natRewrite(data, l3, ihl, proto, true, tg, m.GSOType != 0)
			dp.natCount(t, tg.rule, m, false)
			return natDone
		}
	}
	if icmpErr {
		// An error about a packet a 1:1 host or a port-forwarded server sent:
		// the rule is named by the quote, and the quote is translated with it.
		if r := dp.natICMPErrorStatic(data, l3, ihl, m, t, natOutside, nil); r != natPass {
			dp.Nat.ICMPErrTranslated++
			return r
		}
	}
	if tg, ok := t.oneToOne(t.outAddr, dst); ok {
		dp.natRewrite(data, l3, ihl, proto, true, tg, m.GSOType != 0)
		dp.natCount(t, tg.rule, m, false)
		return natDone
	}
	// PAT return: match this packet against an existing session's reverse key
	// (in the shared store) and restore the original inside destination. Works
	// for every protocol; portless flows key on addresses alone.
	if t.cg != nil {
		// An ICMP error is not a flow of its own: it quotes the packet that
		// caused it, and the session it belongs to is found inside that quote
		// (RFC 5508). Handled before the ordinary return lookup, which would
		// look for a session keyed on the error's own tuple and never find one.
		if proto == protoICMP && ipv4FirstFragment(data, l3) {
			if r := dp.natICMPErrorIn(data, l3, ihl, m, t, nowSec); r != natPass {
				return r
			}
		}
		return dp.natReturnCg(data, l3, ihl, proto, src, sport, dst, dport, m, t, nowSec, true)
	}
	return natPass
}

// isExternal reports whether addr is one of this NAT's masquerade externals.
// The externals are kept once each (natExternalsOf), one or two in practice,
// so this is cheaper than any index would be.
//
// A cgnat rule has no single external — its addresses come from a pool — so
// testing ExtAddr alone answered "no" for every packet in the flagship
// configuration, and the hairpin REPLY path below it was dead code there.
func (t *natTable) isExternal(addr uint32) bool {
	for _, a := range t.exts.addrs {
		if a == addr {
			return true
		}
	}
	for _, r := range t.exts.pools {
		if addr >= r.Lo && addr <= r.Hi {
			return true
		}
	}
	return false
}

// natExternals is the addresses NAT translates behind, each once.
type natExternals struct {
	addrs []uint32
	pools []NATExtRange
}

// natExternalsOf collects the externals of rules, each once. Sets while
// collecting: a fragmented pool behind several from is long, and this runs
// in the worker's update.
func natExternalsOf(rules []natMasq) natExternals {
	var e natExternals
	seenA := map[uint32]bool{}
	seenP := map[NATExtRange]bool{}
	for i := range rules {
		m := &rules[i]
		if m.ExtAddr != 0 && !seenA[m.ExtAddr] {
			seenA[m.ExtAddr] = true
			e.addrs = append(e.addrs, m.ExtAddr)
		}
		for _, r := range m.pool {
			if !seenP[r] {
				seenP[r] = true
				e.pools = append(e.pools, r)
			}
		}
	}
	return e
}

// masqFor returns the masquerade rule whose prefix contains src and whose
// scope matches the ingress VRF, or nil. An unscoped rule matches any table.
func (t *natTable) masqFor(src, scope uint32) *natMasq {
	for i := range t.masq {
		m := &t.masq[i]
		if src&m.Mask == m.Prefix && (!m.scoped || m.table == scope) {
			return m
		}
	}
	return nil
}

// hairpinsOntoMapping reports whether a TCP or UDP packet names the external
// socket of another inside host's mapping. Only ports are looked at: a
// protocol without them, or an echo, addressed to one of the router's own
// addresses is the router's.
func (t *natTable) hairpinsOntoMapping(proto uint8, src, dst uint32, dport uint16) bool {
	if dport == 0 || (proto != protoTCP && proto != protoUDP) || !t.isExternal(dst) {
		return false
	}
	hp, ok := t.cg.mappingByExternal(proto, dst, dport)
	return ok && hp.inAddr != src && t.masqFor(hp.inAddr, hp.vrf) != nil // not onto a host no rule covers
}

// dstIsLocalV4 reports whether dst resolves to one of the router's own
// addresses (an AdjLocal adjacency) in fib, following next-table leaks. It is
// consulted only for masquerade candidates, so the extra lookup stays off the
// plain forwarding path.
func (dp *Dataplane) dstIsLocalV4(fib *V4Fib, dst uint32) bool {
	h := fib.Lookup(dst)
	for d := 0; fwdKind(h) == fwdNextTable && d < nextTableMaxDepth; d++ {
		h = dp.v4Fibs[fwdNextTableTarget(h)].Lookup(dst)
	}
	if h == 0 || fwdIsObj(h) {
		return false
	}
	return dp.Adj[h].Kind == AdjLocal
}

// icmpQueryID returns the Identifier of an ICMP echo request (type 8) or echo
// reply (type 0), used as the PAT demux key. ok=false for any other ICMP type
// (errors carry an embedded original datagram, handled by address-only NAT).
func icmpQueryID(data []byte, l3, ihl int) (uint16, bool) {
	icmp := data[l3+ihl:]
	if len(icmp) < 6 {
		return 0, false
	}
	if icmp[0] == 8 || icmp[0] == 0 { // echo request / reply
		return binary.BigEndian.Uint16(icmp[4:]), true
	}
	return 0, false
}

func (dp *Dataplane) natCount(t *natTable, rule int, m *PacketBuffer, snat bool) {
	t.rules[rule].Hits++
	t.rules[rule].Bytes += dp.Pool.LiveLenOf(m)
	// natRuleS/natRuleD: the rule is remembered per side, so the first fragment
	// of a datagram can say which rules its later fragments count against.
	if snat {
		dp.Nat.SNAT++
		dp.natRuleS = int32(rule)
	} else {
		dp.Nat.DNAT++
		dp.natRuleD = int32(rule)
	}
}

// natRewrite rewrites one endpoint of the IPv4 packet (dstSide=false →
// source, true → destination) to tg.addr (and tg.port when hasPort), and
// fixes the IP header and L4 (TCP/UDP) checksums incrementally.
// partialCsum says the L4 checksum field holds only the virtio pseudo-header
// partial sum (a GSO super-frame in offload passthrough), not a finished
// checksum. The pseudo-header covers the addresses but NOT the ports, so the
// address delta still applies and the PORT delta must not: applying it would
// corrupt the seed the segmenting NIC/kernel completes, silently breaking
// every emitted segment. The seed is also stored the other way up: a finished
// checksum is the complement of the sum, the partial is the sum itself, so the
// address delta has the opposite sign (checksumPartialUpdate32).
//
// The short path has its own (natAhead.rewrite), which has to do the same.
func (dp *Dataplane) natRewrite(data []byte, l3, ihl int, proto uint8, dstSide bool, tg natTarget, partialCsum bool) {
	addrOff := l3 + 12
	if dstSide {
		addrOff = l3 + 16
	}
	oldAddr := binary.BigEndian.Uint32(data[addrOff:])
	binary.BigEndian.PutUint32(data[addrOff:], tg.addr)

	// IP header checksum
	ipc := binary.BigEndian.Uint16(data[l3+10:])
	binary.BigEndian.PutUint16(data[l3+10:], ChecksumUpdate32(ipc, oldAddr, tg.addr))

	// ICMP query: rewrite the Identifier (offset 4 of the ICMP header) and fix
	// the ICMP checksum, which covers the Id but not the IP addresses.
	if proto == protoICMP {
		if tg.hasPort && ipv4FirstFragment(data, l3) {
			icmp := data[l3+ihl:]
			if len(icmp) >= 6 && (icmp[0] == 8 || icmp[0] == 0) {
				oldID := binary.BigEndian.Uint16(icmp[4:])
				binary.BigEndian.PutUint16(icmp[4:], tg.port)
				c := binary.BigEndian.Uint16(icmp[2:])
				binary.BigEndian.PutUint16(icmp[2:], ChecksumUpdate16(c, oldID, tg.port))
			}
		}
		return
	}

	if (proto != protoTCP && proto != protoUDP) || !ipv4FirstFragment(data, l3) {
		// Portless protocol (GRE, ESP, ...) or a non-first fragment: the bytes at
		// l3+ihl are not an L4 header we translate, so address + IP checksum
		// (done above) is all this packet needs.
		return
	}
	l4 := data[l3+ihl:]
	portOff := 0
	if dstSide {
		portOff = 2
	}
	var oldPort uint16
	if tg.hasPort && len(l4) >= portOff+2 {
		oldPort = binary.BigEndian.Uint16(l4[portOff:])
		binary.BigEndian.PutUint16(l4[portOff:], tg.port)
	}

	switch proto {
	case protoTCP:
		if len(l4) < 18 {
			return
		}
		c := binary.BigEndian.Uint16(l4[16:])
		if partialCsum {
			c = checksumPartialUpdate32(c, oldAddr, tg.addr)
		} else {
			c = ChecksumUpdate32(c, oldAddr, tg.addr)
			if tg.hasPort {
				c = ChecksumUpdate16(c, oldPort, tg.port)
			}
		}
		binary.BigEndian.PutUint16(l4[16:], c)
	case protoUDP:
		if len(l4) < 8 {
			return
		}
		c := binary.BigEndian.Uint16(l4[6:])
		// A zero field means "sender computed no checksum" only for a finished
		// checksum; a pseudo-header PARTIAL may legitimately be zero and still
		// needs the address delta, or the segmenting kernel completes it from a
		// stale seed. (The 0 -> 0xffff normalization below is harmless for a
		// partial: in one's-complement arithmetic they are the same value.)
		if c != 0 || partialCsum {
			if partialCsum {
				c = checksumPartialUpdate32(c, oldAddr, tg.addr)
			} else {
				c = ChecksumUpdate32(c, oldAddr, tg.addr)
				if tg.hasPort {
					c = ChecksumUpdate16(c, oldPort, tg.port)
				}
			}
			if c == 0 {
				// RFC 768: a *computed* UDP checksum of zero is transmitted as
				// all-ones (0xFFFF). Leaving it 0x0000 would signal "no checksum"
				// and silently disable the receiver's verification of this datagram.
				c = 0xffff
			}
			binary.BigEndian.PutUint16(l4[6:], c)
		}
	}
}

// --- observability ----------------------------------------------------------

// NATRuleStats snapshots per-rule hit/byte counters (for show nat rules).
func (dp *Dataplane) NATRuleStats() []NATRuleStat {
	if dp.nat == nil {
		return nil
	}
	out := make([]NATRuleStat, len(dp.nat.rules))
	copy(out, dp.nat.rules)
	return out
}

// NATMasqueradeFor names the masquerade rule this worker translates src by,
// for a packet that arrives in table (an unscoped rule takes any table).
func (dp *Dataplane) NATMasqueradeFor(src, table uint32) (rule string, ok bool) {
	if dp.nat == nil {
		return "", false
	}
	m := dp.nat.masqFor(src, table)
	if m == nil || m.rule >= len(dp.nat.rules) {
		return "", false
	}
	return dp.nat.rules[m.rule].Name, true
}

// NATSessionInfo is one PAT session, for `show nat sessions`.
type NATSessionInfo struct {
	Proto   uint8
	InAddr  uint32
	InPort  uint16
	RemAddr uint32
	RemPort uint16
	ExtAddr uint32
	ExtPort uint16
	Pkts    uint64
	Bytes   uint64
	AgeNs   int64
	Rule    string
	State   string // TCP connection state, when the store tracks one
}

// cgStoreOf exposes the worker's CGNAT store to same-package tests that build a
// standalone Dataplane and want to inspect the session table directly.
func (dp *Dataplane) cgStoreOf() *cgStore {
	if dp.nat == nil {
		return nil
	}
	return dp.nat.cg
}
