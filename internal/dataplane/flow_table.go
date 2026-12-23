package dataplane

import (
	"sync"
	"sync/atomic"
)

// The generic flow table (M1, docs/DESIGN-DPI.md §4.2).
//
// One bidirectional record per conversation, shared across workers, two index
// entries (forward and reverse) so a packet in either direction is one hash
// probe with no direction branching. RSS is not symmetric on this platform —
// a flow's two directions land on different workers (DESIGN-NAT-4.md §1.1) —
// so this is visibility, not ownership, exactly as the NAT and NetPol tables
// resolved it.
//
// What this is NOT: a NAT table. Nothing here translates, allocates a port, or
// couples a record's lifetime to an allocator. A flow record is the answer to
// "have I seen this conversation, what state is it in, and what is it" — for
// the stateful firewall (M2), classification caching (M3+), observability, and
// eventually flow export. CGNAT keeps its own store because its lifecycle is
// genuinely different; the two now share their storage primitives (flowcore*)
// rather than their semantics.
//
// Orientation: the record stores the tuple as the INITIATOR sent it. The
// forward key is that tuple; the reverse key is its mirror. Both are scoped to
// the ingress VRF, since nothing here rewrites addresses (unlike NAT, whose
// reverse key must be unscoped because the translated address is global).

const (
	// flowDefaultMax is the v4 table's default capacity. 1M flows at 64 bytes
	// plus index and free-list overhead is ~112 MB — the gate G5 budget.
	flowDefaultMax = 1 << 20

	// Protocol encoding in the key's aux word uses the IP protocol number
	// directly. ICMP echo puts the query id in BOTH port fields so request and
	// reply build mirrored keys (the pol_conntrack.go convention).
	flowProtoICMP  = 1
	flowProtoTCP   = 6
	flowProtoUDP   = 17
	flowProtoICMP6 = 58
)

// Flow lifecycle state, packed into flowRec.state. tcpState occupies bits 0..2,
// flags the rest. The published bit is the explicit answer to the trap that
// produced the CGNAT wheel bugs: a zeroed record must be distinguishable from
// a live one without relying on any field's value being an impossible index.
const (
	flowStPublished = uint32(1) << 3 // record is live and reachable through the index
	flowStDying     = uint32(1) << 4 // claimed by a sweeper; nobody else may reclaim or re-file
	flowStSeenReply = uint32(1) << 5 // traffic observed in the reverse direction
	flowStFinFwd    = uint32(1) << 6
	flowStFinRev    = uint32(1) << 7
	flowStRST       = uint32(1) << 8
	// flowStSymmetric marks a flow whose forward and reverse keys are
	// identical — a host talking to itself on one port. It is pathological but
	// expressible, and without the flag it would look like a missing index
	// entry to Verify and be double-removed on reclaim.
	flowStSymmetric = uint32(1) << 9
	// flowStAppDenied marks that this flow's pre-identification leak has been
	// counted (the first packet an application term denied). Accounting only.
	flowStAppDenied = uint32(1) << 10
	// flowStInFwd and flowStInRev mark, per direction, that the ingress
	// evaluation of the interface the direction arrives on is where its
	// packets are counted. A packet can meet the table a second time, at a
	// stateful egress filter on the interface it leaves by, and the record's
	// counters are a packet count, not an evaluation count (flowCommitG).
	flowStInFwd = uint32(1) << 11
	flowStInRev = uint32(1) << 12
	// The original direction has passed a tracked output chain. An
	// ingress observation alone must not satisfy its established term.
	flowStOutFwd  = uint32(1) << 13
	flowStProtoSh = 24 // bits 31..24: IP protocol
)

// Coarse TCP state. Enough to pick a timeout class and to answer "is this
// established", not a TCP implementation: no sequence validation, matching
// CGNAT's cgTCPNone..cgTCPClosed and the deliberate divergence recorded in
// SECURITY-CGNAT.md S4.
const (
	flowTCPNone = iota
	flowTCPSynSent
	flowTCPEstablished
	flowTCPClosing
	flowTCPClosed
)

// flowRecG is one conversation. Every field except the addresses is
// family-independent, and the ADDRESSES COME LAST — deliberately:
//
//	IPv4 (addr4):  64 bytes, one cache line, exactly the M1 layout
//	IPv6 (addr16): 88 bytes, with every hot field still in the first line
//
// Everything the datapath touches per packet (state, lastSeen, counters, the
// app word) lives in the first 48 bytes for both families, so the v6 record's
// extra size costs a second line only when a key is rebuilt — which happens on
// the confirm step of a probe that was going to read the record anyway.
//
// The app word is written exactly once per flow (by the owning worker, when
// classification completes), so readers never see a torn verdict.
type flowRecG[A flowAddr[A]] struct {
	scope      uint32 // ingress FibID; both keys carry it
	srcP, dstP uint16
	// inIfDec packs the ingress interface of the first packet (low 16) with
	// the flow's Intent-Based Forwarding decision (high 16, docs/DESIGN-IBF.md).
	// They share a word because the pad was already there: a flow record that
	// grew for this would have cost more than the feature (an earlier field
	// added the obvious way cost 6.5 ns/pkt). The interface half is written
	// once before publication; the decision half is CAS'd, so no reader of one
	// can tear the other.
	inIfDec atomic.Uint32

	state    atomic.Uint32 // proto | flags | tcpState
	lastSeen atomic.Uint32 // seconds since the store epoch
	created  uint32        // seconds since the store epoch, for age and flowStart

	wheelNext uint32 // next record in this wheel slot's chain
	wheelSlot uint32 // which slot this record is filed in; idxNil = filed nowhere

	pkts atomic.Uint32
	// aux indexes the cold DPI sidecar while classifying; idxNil = none.
	aux uint32

	bytes atomic.Uint64
	// app is M3's classification result: appID | master | state | owner | fed.
	app atomic.Uint64

	// addrs is the initiator-oriented address pair. Last, so the v4 record
	// closes at 64 bytes and the v6 record's extra 24 sit past the hot fields.
	addrs A
}

// flowExpSide is what flow EXPORT needs per flow and the record has no room
// for: the reply direction's counters (the record's are conversation totals),
// the counters as of the last record exported (so an interim record carries a
// delta), the TCP flags seen per direction and the first packet's ToS byte.
//
// It is a parallel slab indexed by record index rather than fields on the
// record because the v4 record is exactly one cache line (flowRecG) and every
// byte added there was measured as a per-packet cost. The sidecar is only
// touched on the reply direction and on TCP flag changes, and only when an
// exporter is attached: a box without export never allocates it. 48 bytes a
// record, so a table of a million flows spends 48 MB on it.
//
// All fields are atomics: workers add to the counters under the shard READ
// lock, and the interim walk (a control-plane goroutine) writes the snapshot
// fields with no lock at all.
type flowExpSide struct {
	revPkts    atomic.Uint32 // packets in the reply direction
	expPkts    atomic.Uint32 // record totals as of the last export
	expRevPkts atomic.Uint32
	// flags packs tcpFwd (bits 0-7) | tcpRev (bits 8-15) | tos (bits 16-23).
	flags       atomic.Uint32
	revBytes    atomic.Uint64
	expBytes    atomic.Uint64
	expRevBytes atomic.Uint64
	lastExport  atomic.Uint32 // store-relative seconds of the last record; 0 = never
}

const (
	expFlagsRevSh = 8
	expFlagsTosSh = 16
)

// flowExpSlab is the sidecar allocation. A pointer to a struct, not a bare
// slice on the table, so a reader can only ever see the whole slab or none.
type flowExpSlab struct {
	side []flowExpSide
}

func (s *flowExpSlab) at(idx uint32) *flowExpSide { return &s.side[idx] }

// flowRec/flowRec6 are the two instantiations. IPv4 keeps the unqualified name
// because it is the dominant path in code and traffic alike.
// inIface / fwdDecision unpack the shared word. fwdDecision returns the STORED
// word -- the decision together with its app-bound flag -- as an fwdWord, whose
// .decision() / .appBound() are the only ways to read it apart (forwarding.go).
func (f *flowRecG[A]) inIface() uint16      { return uint16(f.inIfDec.Load()) }
func (f *flowRecG[A]) fwdDecision() fwdWord { return fwdWord(f.inIfDec.Load() >> 16) }

// setDecisionInit writes the decision before the record is published, from
// createInit's hook. Safe as a plain store only there.
func (f *flowRecG[A]) setDecisionInit(d fwdWord) {
	f.inIfDec.Store(f.inIfDec.Load()&0xffff | uint32(d)<<16)
}

// casDecision moves the decision from want to d, reporting whether this caller
// won. Two workers can race the first packets of one conversation; the loser
// adopts the winner's decision rather than overwriting it, so a flow has one
// path for its whole life even when its opening packets land on different
// workers.
func (f *flowRecG[A]) casDecision(want, d fwdWord) bool {
	for {
		cur := f.inIfDec.Load()
		if fwdWord(cur>>16) != want {
			return false
		}
		if f.inIfDec.CompareAndSwap(cur, cur&0xffff|uint32(d)<<16) {
			return true
		}
	}
}

type flowRec = flowRecG[addr4]
type flowRec6 = flowRecG[addr16]

func (f *flowRecG[A]) proto() uint8 { return uint8(f.state.Load() >> flowStProtoSh) }

// flowKeyerG rebuilds the key a record is indexed under in the given
// direction: the confirmation step for a hash match, and how removal derives
// its keys from the record alone. Both directions are scope-symmetric (nothing
// here translates addresses, unlike NAT).
type flowKeyerG[A flowAddr[A]] struct{}

type flowKeyer = flowKeyerG[addr4]
type flowKeyer6 = flowKeyerG[addr16]

func (flowKeyerG[A]) keyOf(f *flowRecG[A], reverse bool) sessKeyG[A] {
	k := newSessKey(f.addrs,
		uint32(f.srcP)<<16|uint32(f.dstP),
		uint32(f.proto())<<flowStProtoSh|(f.scope&0x00ffffff))
	if reverse {
		return k.reversed()
	}
	return k
}

// flowTableG is the store. One instance per family, shared by every worker —
// and ONE implementation: creation, lookup, reverse lookup, the claim
// protocol, the timer wheel, expiry, clear and Verify are written once here
// and stenciled per family. There is no flow6 subsystem to drift.
type flowTableG[A flowAddr[A]] struct {
	slab  *recSlab[flowRecG[A]]
	index *recIndex[flowRecG[A], sessKeyG[A], flowKeyerG[A]]
	wheel *flowWheelG[A]

	epoch    int64 // unix seconds the store was created; record times are relative
	timeouts flowTimeouts
	// exporter, when set, receives one record per ended flow (flow_export.go).
	// nil = export off, which costs one nil check per flow death.
	exporter *FlowExporter
	// exp is the export sidecar: per-direction counters and the export
	// snapshot for every record, off the record itself (flowExpSide). nil
	// unless an exporter is attached. Both are set only while no worker runs
	// (SetExporter), so a plain pointer read is enough on the packet path.
	exp *flowExpSlab

	// Counters. Control-plane read, datapath incremented; atomics because
	// several workers create and expire concurrently.
	created atomic.Uint64
	expired atomic.Uint64
	cleared atomic.Uint64
	full    atomic.Uint64 // create refused: table at capacity
	collide atomic.Uint64 // create refused: index shard full
	tcpN    atomic.Int64
	udpN    atomic.Int64
	icmpN   atomic.Int64
	otherN  atomic.Int64

	mu sync.Mutex // control-plane only (retune); never taken on a packet path
}

// The two instantiations.
type flowTable = flowTableG[addr4]
type flowTable6 = flowTableG[addr16]

// flowTimeouts are the idle timeouts per protocol and TCP state, in seconds.
// The values are CGNAT's, which were themselves argued down from RFC 5382's
// 7440s established default because a 12x longer hold is a resource
// regression (nat_wheel.go:114).
type flowTimeouts struct {
	tcpEstablished uint32
	tcpTransitory  uint32
	tcpClosed      uint32
	udp            uint32
	icmp           uint32
	other          uint32
}

func defaultFlowTimeouts() flowTimeouts {
	return flowTimeouts{
		tcpEstablished: 600,
		tcpTransitory:  240,
		tcpClosed:      10,
		udp:            300,
		icmp:           60,
		other:          300,
	}
}

// forState picks the idle timeout a record currently lives under.
func (t flowTimeouts) forState(state uint32) uint32 {
	switch uint8(state >> flowStProtoSh) {
	case flowProtoTCP:
		switch state & 7 {
		case flowTCPEstablished:
			return t.tcpEstablished
		case flowTCPClosing, flowTCPClosed:
			if state&7 == flowTCPClosed {
				return t.tcpClosed
			}
			return t.tcpTransitory
		default:
			return t.tcpTransitory
		}
	case flowProtoUDP:
		return t.udp
	case flowProtoICMP, flowProtoICMP6:
		return t.icmp
	}
	return t.other
}

func newFlowTableG[A flowAddr[A]](capacity uint32, nowUnix int64) *flowTableG[A] {
	if capacity == 0 {
		capacity = flowDefaultMax
	}
	slab := newRecSlab[flowRecG[A]](capacity)
	ft := &flowTableG[A]{
		slab:     slab,
		index:    newRecIndex[flowRecG[A], sessKeyG[A], flowKeyerG[A]](slab, capacity, 2),
		epoch:    nowUnix,
		timeouts: defaultFlowTimeouts(),
	}
	ft.wheel = newFlowWheelG[A]()
	return ft
}

func newFlowTable(capacity uint32, nowUnix int64) *flowTable {
	return newFlowTableG[addr4](capacity, nowUnix)
}

func newFlowTable6(capacity uint32, nowUnix int64) *flowTable6 {
	return newFlowTableG[addr16](capacity, nowUnix)
}

// nowSec converts a unix time to store-relative seconds. A clock step backward
// past the epoch clamps to zero rather than producing a wrapped value the
// wheel would file thousands of years out (the CGNAT rebase lesson).
func (ft *flowTableG[A]) nowSec(unix int64) uint32 {
	d := unix - ft.epoch
	if d < 0 {
		return 0
	}
	return uint32(d)
}

// lookup finds a flow in either direction. On a hit the shard read lock is
// held and the caller MUST call release(sh).
func (ft *flowTableG[A]) lookup(k sessKeyG[A]) (idx uint32, rev bool, sh *idxShard, ok bool) {
	return ft.index.lookup(k)
}

// lookupH is lookup, also returning the hash (see recIndex.lookupH).
func (ft *flowTableG[A]) lookupH(k sessKeyG[A]) (idx uint32, rev bool, sh *idxShard, hash, slot uint32, ok bool) {
	return ft.index.lookupH(k)
}

func (ft *flowTableG[A]) release(sh *idxShard) { ft.index.release(sh) }

func (ft *flowTableG[A]) at(idx uint32) *flowRecG[A] { return ft.slab.at(idx) }

// touch records a packet against a flow. Two atomic adds and one atomic store,
// no lock beyond the shard read lock the caller already holds, and no wheel
// movement — the sweeper recomputes the deadline from lastSeen when it visits.
// This is the single most-executed write in the whole subsystem.
//
// With an exporter attached, a reply-direction packet also lands on the
// export sidecar (flowExpSide) — the record's own counters stay conversation
// totals, and forward = total - reply is computed at export time.
func (ft *flowTableG[A]) touch(f *flowRecG[A], idx uint32, nowSec uint32, length uint64, rev bool) {
	f.pkts.Add(1)
	f.bytes.Add(length)
	f.lastSeen.Store(nowSec)
	if rev {
		if s := f.state.Load(); s&flowStSeenReply == 0 {
			f.state.Or(flowStSeenReply)
		}
		if x := ft.exp; x != nil {
			side := x.at(idx)
			side.revPkts.Add(1)
			side.revBytes.Add(length)
		}
	}
}

// noteTCPFlags ORs a packet's TCP flags into the sidecar's per-direction
// set, for tcpControlBits. The load-then-Or shape keeps the common case (a
// flag set already recorded — every data packet after the handshake) a read
// of a line the record's own update just touched, and the atomic write for
// the handful of packets that bring a new flag.
func (ft *flowTableG[A]) noteTCPFlags(idx uint32, flags uint8, rev bool) {
	x := ft.exp
	if x == nil {
		return
	}
	want := uint32(flags)
	if rev {
		want <<= expFlagsRevSh
	}
	side := x.at(idx)
	if side.flags.Load()&want != want {
		side.flags.Or(want)
	}
}

// expReset clears a record's sidecar for reuse and stamps the first packet's
// ToS byte. Called from createInit, before the record is published.
func (ft *flowTableG[A]) expReset(idx uint32, tos uint8) {
	x := ft.exp
	if x == nil {
		return
	}
	side := x.at(idx)
	side.revPkts.Store(0)
	side.revBytes.Store(0)
	side.expPkts.Store(0)
	side.expRevPkts.Store(0)
	side.expBytes.Store(0)
	side.expRevBytes.Store(0)
	side.lastExport.Store(0)
	side.flags.Store(uint32(tos) << expFlagsTosSh)
}

// create inserts a new flow in the initiator's orientation. Returns idxNil if
// the table is at capacity or the index shard is full.
//
// Ordering is load-bearing and mirrors the CGNAT create path: fill the record,
// mark it published, insert the REVERSE entry first and the forward entry
// second. A reply arriving between the two inserts then finds its flow; the
// opposite order would let it miss and create a duplicate.
func (ft *flowTableG[A]) create(k sessKeyG[A], inIf uint16, nowSec uint32, tcpFlags uint8, hasTCP bool) uint32 {
	return ft.createInit(k, inIf, nowSec, tcpFlags, hasTCP, nil)
}

// createInit is create with a hook that runs on the new record BEFORE it is
// filed in the timer wheel.
//
// That ordering is the whole point. Filing in the wheel is what makes a record
// visible to a sweeper, and a sweeper may claim it, reclaim it, and hand the
// slab index straight back to another worker's create. Anything the creator
// writes to the record after that lands in a flow that now belongs to someone
// else. The race soak caught exactly this: an operator `clear flows` running
// against live traffic, freeing a record between create() returning and the
// caller stamping its classification onto it.
//
// So every field a creator wants to set — first-packet counters, the
// classifier slot, the initial application word — is set here, while nothing
// else can reach the record. After create returns, the record is like any
// other established flow: only touched under the shard lock, after
// re-validating that it is still the same flow.
func (ft *flowTableG[A]) createInit(k sessKeyG[A], inIf uint16, nowSec uint32, tcpFlags uint8, hasTCP bool,
	init func(f *flowRecG[A], idx uint32)) uint32 {
	idx := ft.slab.alloc()
	if idx == idxNil {
		ft.full.Add(1)
		return idxNil
	}
	f := ft.slab.at(idx)
	f.addrs = k.addrs
	f.srcP, f.dstP = k.srcPort(), k.dstPort()
	f.scope = k.scope()
	f.inIfDec.Store(uint32(inIf))
	f.created = nowSec
	f.lastSeen.Store(nowSec)
	f.aux = idxNil
	f.wheelSlot = idxNil
	f.wheelNext = idxNil

	st := uint32(k.proto())<<flowStProtoSh | flowStPublished
	if hasTCP && tcpFlags&tcpFlagSYN != 0 && tcpFlags&tcpFlagACK == 0 {
		st |= flowTCPSynSent
	} else if k.proto() == flowProtoTCP {
		// Mid-flow pickup: treat as transitory until a reply proves otherwise.
		st |= flowTCPSynSent
	}
	f.state.Store(st)

	revKey, fwdKey := ft.index.key.keyOf(f, true), ft.index.key.keyOf(f, false)
	if revKey == fwdKey {
		// A symmetric tuple: one entry serves both directions. Inserting twice
		// would replace the first entry and leave the accounting one short.
		f.state.Or(flowStSymmetric)
		if ok, _ := ft.index.insertNew(fwdKey, idx, false); !ok {
			ft.slab.free(idx)
			ft.collide.Add(1)
			return idxNil
		}
	} else {
		// insertNew, never insert: two workers can race this conversation's
		// first packets from opposite directions, and replace semantics would
		// leave the loser's record published but unreachable (see insertNew).
		// Losing the race is an ordinary outcome: back out and report no
		// index — the caller's next packet finds the winner's flow.
		if ok, taken := ft.index.insertNew(revKey, idx, true); !ok {
			ft.slab.free(idx)
			if !taken {
				ft.collide.Add(1)
			}
			return idxNil
		}
		if ok, taken := ft.index.insertNew(fwdKey, idx, false); !ok {
			ft.index.remove(revKey)
			ft.slab.free(idx)
			if !taken {
				ft.collide.Add(1)
			}
			return idxNil
		}
	}
	// Last chance to touch the record privately: the wheel insert below
	// publishes it to every sweeper.
	if init != nil {
		init(f, idx)
	}
	ft.wheel.insert(ft, idx, nowSec)
	ft.created.Add(1)
	ft.countProto(k.proto(), +1)
	return idx
}

func (ft *flowTableG[A]) countProto(proto uint8, d int64) {
	switch proto {
	case flowProtoTCP:
		ft.tcpN.Add(d)
	case flowProtoUDP:
		ft.udpN.Add(d)
	case flowProtoICMP, flowProtoICMP6:
		ft.icmpN.Add(d)
	default:
		ft.otherN.Add(d)
	}
}

// trackTCP advances the coarse TCP state from a packet's flags. It reports
// whether the flow just reached a closed state, so the caller can expedite it
// AFTER releasing the shard lock — doing it inline deadlocks a worker against
// itself on the first RST, which is exactly what the CGNAT version did before
// nat_cgnat.go:233 was written.
//
// The caller holds the shard's READ lock, and so can the worker that carries
// the other direction of the same conversation. The state word is therefore
// updated by compare-and-swap: a plain store would write back a word read a
// moment earlier and drop whatever the other worker put in meanwhile (its
// FIN, the seen-reply mark, a reset). Exactly one caller is told the flow
// closed.
//
// Closed is final. A FIN that arrives after a reset, or a retransmitted one
// after both sides have closed, is still recorded but does not move the flow
// back to closing and onto the longer timeout.
func (ft *flowTableG[A]) trackTCP(f *flowRecG[A], flags uint8, rev bool) (closed bool) {
	for {
		st := f.state.Load()
		if uint8(st>>flowStProtoSh) != flowProtoTCP {
			return false
		}
		next := st
		switch {
		case flags&tcpFlagRST != 0:
			next = (next &^ 7) | flowTCPClosed | flowStRST
		case flags&tcpFlagFIN != 0:
			if rev {
				next |= flowStFinRev
			} else {
				next |= flowStFinFwd
			}
			switch {
			case st&7 == flowTCPClosed:
			case next&flowStFinFwd != 0 && next&flowStFinRev != 0:
				next = (next &^ 7) | flowTCPClosed
			default:
				next = (next &^ 7) | flowTCPClosing
			}
		case st&7 == flowTCPSynSent && rev && flags&tcpFlagACK != 0:
			next = (next &^ 7) | flowTCPEstablished
		}
		if next == st {
			return false
		}
		if f.state.CompareAndSwap(st, next) {
			return next&7 == flowTCPClosed && st&7 != flowTCPClosed
		}
	}
}

// claim marks a record dying and unlinks it from the wheel, under the forward
// shard's write lock. Exactly one caller can win; everyone else sees the dying
// bit and walks away. This is the ownership protocol every CGNAT lifecycle bug
// turned out to be a violation of.
func (ft *flowTableG[A]) claim(idx uint32) bool {
	f := ft.slab.at(idx)
	fk := ft.index.key.keyOf(f, false)
	h := fk.hash()
	sh := ft.index.shardFor(h)
	sh.mu.Lock()
	st := f.state.Load()
	if st&flowStPublished == 0 || st&flowStDying != 0 {
		sh.mu.Unlock()
		return false
	}
	// Re-derive the key under the lock and confirm this record still owns the
	// entry: between the read above and the lock, a reclaim could have freed
	// and a create reused this index.
	if ft.index.key.keyOf(f, false) != fk {
		sh.mu.Unlock()
		return false
	}
	// Unlink FIRST, unbounded, and refuse the claim if it fails: this caller
	// goes on to free the record, and a freed record left in a chain is how
	// that chain acquires a pointer to a slot that later belongs to another
	// flow.
	if !ft.wheel.unlinkLocked(ft, idx, 0) {
		sh.mu.Unlock()
		return false
	}
	f.state.Or(flowStDying)
	ft.index.removeLocked(sh, fk, h)
	sh.mu.Unlock()
	return true
}

// reclaim completes what claim started: drop the reverse entry, uncount, and
// return the record to the slab. Only ever called by the claim winner.
func (ft *flowTableG[A]) reclaim(idx uint32) { ft.reclaimWhy(idx, FlowEndIdle) }

// reclaimWhy is reclaim with the end reason an export record carries.
func (ft *flowTableG[A]) reclaimWhy(idx uint32, reason uint8) {
	f := ft.slab.at(idx)
	proto := f.proto()
	// Export BEFORE the record is torn down: this is the last moment its
	// counters and classification exist.
	exportOnReclaim(ft, f, idx, reason)
	if f.state.Load()&flowStSymmetric == 0 {
		ft.index.remove(ft.index.key.keyOf(f, true))
	}
	ft.countProto(proto, -1)
	ft.slab.free(idx)
}

// active is the number of live flows.
func (ft *flowTableG[A]) active() int { return ft.slab.live() }

// setTimeouts retunes idle timeouts live. Zero means "restore the built-in
// default", not "keep the running value" — the CGNAT convention.
func (ft *flowTableG[A]) setTimeouts(t flowTimeouts) {
	d := defaultFlowTimeouts()
	ft.mu.Lock()
	defer ft.mu.Unlock()
	if t.tcpEstablished == 0 {
		t.tcpEstablished = d.tcpEstablished
	}
	if t.tcpTransitory == 0 {
		t.tcpTransitory = d.tcpTransitory
	}
	if t.tcpClosed == 0 {
		t.tcpClosed = d.tcpClosed
	}
	if t.udp == 0 {
		t.udp = d.udp
	}
	if t.icmp == 0 {
		t.icmp = d.icmp
	}
	if t.other == 0 {
		t.other = d.other
	}
	ft.timeouts = t
}
