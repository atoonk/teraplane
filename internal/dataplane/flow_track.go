package dataplane

// Flow tracking on the ACL feature arc (M1, docs/DESIGN-DPI.md §4.1).
//
// The flow table is consulted from inside the existing ACL nodes rather than
// from a node of its own. Three reasons, all measured or structural:
//
//   - PacketBuffer is 20 bytes with no spare field (buffer.go:25), so a
//     separate node would have to invent a per-packet way to hand the flow
//     handle downstream. Keeping the lookup in the node that needs it keeps
//     the handle on the stack.
//   - Stateless terms run FIRST, including million-entry DDoS blocklists, and
//     flows are created only on a permit. A SYN flood at a deny rule never
//     touches the table.
//   - There is no verdict cache. Term evaluation is ~0.08 ns/term, so caching
//     verdicts on flows would buy almost nothing and cost epochs, invalidation
//     and multi-hook slots. It also makes commit semantics fall out for free:
//     a policy change applies to existing flows on their next packet.
//
// A chain with no state/application terms compiles with needsFlow=false and
// none of this runs — the stateless path stays byte-for-byte what it was.

import "encoding/binary"

// flowTrack is what the ACL node learns about a packet's flow. It is filled
// before term evaluation (so `state` terms can match on it) and consumed after
// (so a permitted packet's flow is created or touched).
// Field order is chosen for size, not readability: this value is built and
// returned on every tracked packet, and at 48 bytes it stays in registers.
// Appending a field in the obvious place pushed it to 56 and cost 6.5 ns/pkt
// in BenchmarkACLNodeTracked1M — the bools go last, in the padding.
type flowTrackG[A flowAddr[A]] struct {
	key sessKeyG[A]
	sh  *idxShard // the shard the record lives in, kept for the commit
	idx uint32    // record index, or idxNil when there is no flow yet
	// hash and slot describe the index entry the lookup found, carried so the
	// commit can re-confirm it without hashing and usually without probing
	// (recIndex.presentLocked).
	hash   uint32
	slot   uint32
	nowSec uint32
	// dpiSlot is this worker's classification slot for the flow, or dpiNoSlot.
	// Read under the shard lock in flowCommit so the feed that follows needs
	// no lock of its own (dpi.go).
	dpiSlot uint32
	rev     bool // the packet is travelling against the flow's orientation
	valid   bool // the packet has a usable 5-tuple at all
	// admitted: the record was admitted when the lookup read it (flow_admit.go).
	admitted bool
	// tos is the packet's ToS/traffic-class byte, kept for the export sidecar
	// on the create path (ipClassOfService). It sits in the padding.
	tos uint8
}

// The two instantiations. The tracking logic below is written once.
type flowTrack = flowTrackG[addr4]
type flowTrack6 = flowTrackG[addr16]

// flowMatch* are the connection states a `state` term matches on: what a packet
// is to the filters, by the admission of its conversation (flow_admit.go). They
// are not the state `show flows` prints, which is how far the transport has come
// (flowStateName): a TCP connection can have answered and be admitted nowhere,
// or be admitted and have no answer. Its ADMISSION column is the one to compare.
const (
	flowMatchNew = iota
	flowMatchEstablished
	flowMatchInvalid
)

// flowKeyFor builds the lookup key for a packet from its already-parsed
// fields. Returns valid=false for anything the table deliberately does not
// track: non-initial fragments (no L4 header to key on), and ICMP that is not
// an echo (errors belong to another flow, and translating that association is
// NAT's job, not the firewall's).
//
// ICMP echo puts the query id in BOTH port slots so a request and its reply
// build mirrored keys — the pol_conntrack.go convention, kept identical so the
// two tables can eventually merge.
// nv carries the inside view of a packet that arrived on a `nat outside`
// interface, or that is leaving by one after source translation
// (nat_flowview.go); its zero value leaves the wire tuple alone, which is
// every packet on every other interface.
// flowOctets is the byte count a flow record accumulates: the IP packet,
// header and payload, without the Ethernet framing. That is what IPFIX
// octetDeltaCount (IE 1) and NetFlow's byte counters mean, so a collector
// sees the same numbers from this router as from any other exporter, and
// what `show flows` prints. Interface counters stay L2 frames.
func flowOctets(dp *Dataplane, m *PacketBuffer) uint64 {
	return dp.Pool.LiveLenOf(m) - uint64(m.L3Off)
}

func flowKeyFor(data []byte, l3, ihl int, proto uint8, scope uint32, pf *pktFields, nv natInsideView) (sessKey, bool) {
	src := binary.BigEndian.Uint32(data[l3+12:])
	dst := binary.BigEndian.Uint32(data[l3+16:])
	if nv.valid {
		if nv.onSrc {
			src = nv.addr
		} else {
			dst = nv.addr
		}
		if nv.hasScope {
			// The conversation belongs to the table its inside half lives in,
			// which is not this interface's when NAT steers the return across
			// VRFs.
			scope = nv.scope
		}
	}
	// TCP/UDP is the overwhelming majority and is built inline: routing it
	// through the shared helper cost a non-inlined call that profiled at ~9%
	// of the tracked node. ICMP — rare, and the only case needing the
	// query-id convention — takes the helper.
	if (proto == flowProtoTCP || proto == flowProtoUDP) && pf.hasL4 {
		sport, dport := pf.sport, pf.dport
		if nv.valid && nv.hasPort {
			if nv.onSrc {
				sport = nv.port
			} else {
				dport = nv.port
			}
		}
		return makeSessKey(proto, src, dst, sport, dport, scope), true
	}
	ports, ok := flowPortsFor(data, l3+ihl, proto, pf, false)
	if !ok {
		return sessKey{}, false
	}
	if nv.valid && nv.hasPort {
		// An ICMP echo keys both halves on the query id (flowPortsFor), and
		// PAT translates that id like a port: substituting one half would
		// build a key that is neither the inside nor the outside tuple.
		ports[0], ports[1] = nv.port, nv.port
	}
	return makeSessKey(proto, src, dst, ports[0], ports[1], scope), true
}

// flowKeyFor6 is the IPv6 twin: same rules, same ICMP-echo convention, with
// the next-header/L4 offset already walked by the caller (ipv6L4). It takes no
// natInsideView because there is no IPv6 NAT to resolve one from (the v6
// pre-lookup chain has no nat44 node; runner/acl.go ipv6PreFeatures).
func flowKeyFor6(data []byte, l3, l4 int, proto uint8, scope uint32, pf *pktFields) (sessKey6, bool) {
	if len(data) < l3+40 {
		return sessKey6{}, false
	}
	var sp, dp uint16
	if (proto == flowProtoTCP || proto == flowProtoUDP) && pf.hasL4 {
		sp, dp = pf.sport, pf.dport
	} else {
		ports, ok := flowPortsFor(data, l4, proto, pf, true)
		if !ok {
			return sessKey6{}, false
		}
		sp, dp = ports[0], ports[1]
	}
	var src, dst [16]byte
	copy(src[:], data[l3+8:l3+24])
	copy(dst[:], data[l3+24:l3+40])
	return makeSessKey6(proto, src, dst, sp, dp, scope), true
}

// flowPortsFor derives the key's two port slots, which is the only part of key
// building that depends on the protocol rather than the family. ICMP echo puts
// the query id in BOTH slots so a request and its reply build mirrored keys
// (the pol_conntrack.go convention); ICMP errors and non-initial fragments are
// deliberately untracked.
func flowPortsFor(data []byte, l4 int, proto uint8, pf *pktFields, v6 bool) ([2]uint16, bool) {
	switch proto {
	case flowProtoTCP, flowProtoUDP:
		if !pf.hasL4 {
			return [2]uint16{}, false
		}
		return [2]uint16{pf.sport, pf.dport}, true
	case flowProtoICMP, flowProtoICMP6:
		if (proto == flowProtoICMP) == v6 {
			return [2]uint16{}, false // ICMPv4 on v6 or ICMPv6 on v4
		}
		if !pf.hasICMP || pf.isFrag {
			return [2]uint16{}, false
		}
		echoReq, echoRep := uint8(8), uint8(0)
		if v6 {
			echoReq, echoRep = 128, 129
		}
		if pf.icmpType != echoReq && pf.icmpType != echoRep {
			return [2]uint16{}, false
		}
		if len(data) < l4+6 {
			return [2]uint16{}, false
		}
		id := binary.BigEndian.Uint16(data[l4+4:])
		return [2]uint16{id, id}, true
	}
	return [2]uint16{}, false
}

// flowLookup resolves a packet's flow before term evaluation and fills the
// match state pktFields carries. It leaves the shard lock RELEASED — holding
// it across term evaluation would put an arbitrary amount of policy work
// inside a lock every other worker contends on, and the record is re-resolved
// in flowCommit if the verdict says to touch it.
//
// Holding the read lock across the term walk was rejected: a 1M-rule DDoS
// filter would then hold a shard lock for microseconds, and the ACL chain runs
// before any of this precisely so huge blocklists stay cheap. So the lock is
// dropped and the record is RE-VALIDATED in flowCommit — but by index, not by
// a second hash probe. Measured: a full second lookup made the tracked node
// 92ns against 17ns untracked (~260 cyc, over gate G2); re-validating the
// known index costs a lock and a key compare on a line the first probe already
// pulled in.
func (dp *Dataplane) flowLookup(ft *flowTable, data []byte, l3, ihl int, proto uint8, scope uint32, pf *pktFields, nv natInsideView) flowTrack {
	k, ok := flowKeyFor(data, l3, ihl, proto, scope, pf, nv)
	tr := flowLookupG(dp, ft, k, ok, proto, pf)
	tr.tos = data[l3+1]
	return tr
}

// flowLookup6 is the IPv6 entry; l4 is the offset ipv6L4 walked to.
func (dp *Dataplane) flowLookup6(ft *flowTable6, data []byte, l3, l4 int, proto uint8, scope uint32, pf *pktFields) flowTrack6 {
	k, ok := flowKeyFor6(data, l3, l4, proto, scope, pf)
	tr := flowLookupG(dp, ft, k, ok, proto, pf)
	tr.tos = data[l3]<<4 | data[l3+1]>>4 // traffic class straddles the first two bytes
	return tr
}

// flowLookupG is the shared body: one implementation of "resolve this packet's
// flow and fill the match state", stenciled per family.
func flowLookupG[A flowAddr[A]](dp *Dataplane, ft *flowTableG[A], k sessKeyG[A], keyOK bool,
	proto uint8, pf *pktFields) flowTrackG[A] {
	tr := flowTrackG[A]{idx: idxNil, dpiSlot: dpiNoSlot, nowSec: ft.nowSec(dp.flowClockUnix())}
	if !keyOK {
		pf.flowState = flowMatchNew // untrackable: never "established"
		return tr
	}
	tr.key, tr.valid = k, true
	idx, rev, sh, h, slot, hit := ft.lookupH(k)
	tr.hash, tr.slot = h, slot
	if !hit {
		pf.flowState = flowUnadmitted(pf)
		// The first packet of a classifiable flow: classification has not
		// started, but a permit will start it — application terms must skip
		// (with the provisional conversion armed) rather than no-match, or an
		// allow-list would deny the very packet that begins identification.
		if dp.dpi != nil && (proto == flowProtoTCP || proto == flowProtoUDP) {
			pf.appPending = true
		}
		return tr
	}
	f := ft.at(idx)
	tr.idx, tr.rev, tr.sh = idx, rev, sh
	// A record is not a permission. Until a packet of the conversation has
	// passed the forwarding filters, a packet of it is judged like one the
	// table knows nothing about, whichever way it travels and whoever's
	// packet made the record. Everything else is still read from the record.
	//
	// Nor is one that was picked up in its middle permission to open it: an
	// opening SYN is only part of a connection that an opening SYN has begun.
	want := flowStAdmitted
	if flowOpens(pf) {
		want = flowStSynAdmitted
	}
	if tr.admitted = f.state.Load()&want != 0; tr.admitted {
		pf.flowState = flowMatchEstablished
	} else {
		pf.flowState = flowUnadmitted(pf)
	}
	// The flow's standing Intent-Based Forwarding decision, read HERE because
	// this is where the record is legitimately readable: the lookup holds the
	// shard lock and the index entry it just found proves the record is still
	// this flow's. Reading it later, between the lookup and the commit, is the
	// window in which a sweeper on another worker can reclaim the record and a
	// creator recycle the index for an unrelated conversation.
	pf.fwdDec = f.fwdDecision()
	aw := f.app.Load()
	switch cstateOf(aw) {
	case cstClassified, cstUnknown:
		pf.appFinal = true
		pf.appID, pf.appMaster = appOf(aw), masterOf(aw)
	case cstClassifying:
		pf.appPending = true
	}
	ft.release(sh)
	return tr
}

// flowCommit is called after the verdict. A permitted packet creates or
// touches its flow; a denied packet does neither, so policy decides what the
// table ever learns about. admit says that this permit is the last word of the
// forwarding filters, so the conversation is established from here on
// (flow_admit.go). A denied packet admits nothing and revokes nothing.
func (dp *Dataplane) flowCommit(ft *flowTable, tr *flowTrack, m *PacketBuffer, pf *pktFields, permitted bool, act fwdAction, dir aclDirection, admit bool) {
	flowCommitG(dp, ft, tr, m, pf, permitted, false, act, dir != aclIngress, admit)
}

// flowCommit6 is the IPv6 entry.
func (dp *Dataplane) flowCommit6(ft *flowTable6, tr *flowTrack6, m *PacketBuffer, pf *pktFields, permitted bool, act fwdAction, dir aclDirection, admit bool) {
	flowCommitG(dp, ft, tr, m, pf, permitted, true, act, dir != aclIngress, admit)
}

// flowCommitG is the shared body: create-or-touch, TCP state, classification
// hand-off, and the application-deny leak snapshot — written once.
//
// act is what the classify node decided to do about forwarding, and it settles
// two things here.
//
// Whether to REPLACE rather than adopt: the adopt branch below exists to settle
// a race between two workers opening one conversation from opposite directions,
// so that it leaves by one member and not two. It must not fire when the caller
// has already judged the standing decision superseded — fwdActRedecide (the
// member is no longer a valid path) or fwdActAppBind (the application is now
// known) — because adopting it back would put the flow straight where it just
// decided not to go.
//
// And WHICH COUNTER moves when a standing decision is replaced. A member that
// stopped being usable is a failure (redecided); an application that became
// known is the feature working (appResteered). Operators act on those
// differently, so they are never added together.
//
// egress says the packet is being evaluated on its way out, by a stateful
// filter on the interface it leaves by. That can be the second time the packet
// meets its flow: the ingress evaluation of the interface it arrived on found
// or created the same record a few nodes earlier. The record's counters are
// what `show flows` prints and flow export reports, and the classifier has a
// budget in packets, so one packet is one count and one feed. The rule:
//
//   - an ingress commit always counts, and marks its direction of the flow as
//     counted at ingress (flowStInFwd, flowStInRev);
//   - an egress commit counts only while that mark is absent, which is the
//     case when nothing evaluates the direction on the way in. Otherwise it
//     refreshes the flow's last-seen time and counts nothing, and it leaves
//     tr.dpiSlot unset so that the feed after it is skipped too.
//
// Admission (admit) is apart from all of that and comes first: a packet that
// was counted at the input is admitted at the output (flow_admit.go).
//
// The mark is per direction because the two directions arrive on different
// interfaces, and one may have an ingress evaluation while the other has not.
// It is set once and stays for the flow's life. Two cases follow from that and
// are accepted: a flow that outlives a commit removing the ingress evaluation
// stops counting that direction (it stays alive and established, which is the
// part that decides what is forwarded), and so do the packets of a direction
// that reach the router over a second interface with no ingress evaluation.
func flowCommitG[A flowAddr[A]](dp *Dataplane, ft *flowTableG[A], tr *flowTrackG[A], m *PacketBuffer, pf *pktFields, permitted bool, v6 bool, act fwdAction, egress, admit bool) {
	if !tr.valid {
		return
	}
	if !permitted {
		// A denied packet leaves no state — with one bookkeeping exception:
		// the FIRST deny of a flow by an application term is the moment the
		// pre-identification leak becomes attributable. Everything the flow
		// carried up to here (its own counters) passed before the application
		// was known; record it once, flagged on the record so churn cannot
		// double-count.
		if pf.appDenied && tr.idx != idxNil && dp.dpi != nil {
			sh := tr.sh
			sh.mu.RLock()
			if !ft.index.presentLocked(sh, tr.hash, tr.idx, tr.rev, tr.slot) {
				sh.mu.RUnlock() // the flow died while the verdict was decided
				return
			}
			f := ft.at(tr.idx)
			st := f.state.Load()
			if st&flowStPublished != 0 && st&flowStDying == 0 &&
				st&flowStAppDenied == 0 &&
				ft.index.key.keyOf(f, tr.rev) == tr.key {
				f.state.Or(flowStAppDenied)
				dp.dpi.AppDenyFlows++
				dp.dpi.LeakPkts += uint64(f.pkts.Load())
				dp.dpi.LeakBytes += f.bytes.Load()
			}
			sh.mu.RUnlock()
		}
		return
	}
	if tr.idx == idxNil {
		si := uint32(dpiNoSlot)
		// The interface the packet arrived on, which is not InputIf's once NAT
		// has sent the lookup to another interface's table.
		inIf := m.InputIf
		if egress {
			inIf = dp.arrivedOn(dp.Pool.idOf(m), m)
		}
		// Everything this worker sets on the new record is set in the two
		// hooks. Writing to it after create() returns is a use-after-free that
		// a concurrent clear will eventually find (createInit).
		idx := ft.createInit(tr.key, inIf, tr.nowSec, pf.tcpFlags, pf.hasTCP,
			// Before anybody else can see it: whoever finds the record finds
			// it with its first packet counted.
			func(f *flowRecG[A], idx uint32) {
				ft.expReset(idx, tr.tos)
				ft.touch(f, idx, tr.nowSec, flowOctets(dp, m), false)
				if !egress {
					f.state.Or(flowStInFwd)
				}
				if admit {
					f.state.Or(flowAdmission(pf))
				}
				if pf.hasTCP {
					ft.noteTCPFlags(idx, pf.tcpFlags, false)
				}
				// The forwarding decision this flow was just given
				// (docs/DESIGN-IBF.md): there from the start, so that nobody
				// decides again.
				if !pf.fwdDec.undecided() {
					f.setDecisionInit(pf.fwdDec)
				}
				// Classification is pending from the first moment too, so an
				// application term on another worker skips rather than misses.
				if dp.dpi != nil {
					f.app.Store(packApp(AppUnknown, AppUnknown, cstClassifying, uint8(dp.dpi.workerID), 0))
				}
			},
			// Now that the conversation is this record's. This worker created
			// the flow, so this worker owns its classification, for its whole
			// life, including the free (dpi.go). Nobody else reads aux.
			func(f *flowRecG[A], idx uint32) {
				if dp.dpi == nil {
					return
				}
				si = dpiBegin(dp.dpi, idx, tr.key, tr.nowSec)
				f.aux = si
				if si == dpiNoSlot {
					// At capacity: finish the flow as unknown now rather than
					// leaving it in a state that never resolves.
					f.app.Store(packApp(AppUnknown, AppUnknown, cstUnknown, uint8(dp.dpi.workerID), 0))
				}
			})
		if idx == idxNil {
			// The create lost, and there is no classifier slot to release:
			// the table is full, or another worker made the record first, for
			// a packet of its own. This packet has passed all the same.
			if admit {
				ft.admit(tr.key, flowAdmission(pf))
			}
			return
		}
		if si != dpiNoSlot {
			tr.idx, tr.dpiSlot = idx, si
		}
		return
	}
	// Re-validate under the shard lock: between flowLookup and here a sweeper
	// on another worker may have claimed this record and a creator recycled
	// the index for a different flow. We know the index, so this is a lock and
	// a key compare rather than a second hash probe — the record's line is
	// already warm from the first lookup.
	sh := tr.sh
	sh.mu.RLock()
	// Confirm the INDEX ENTRY, not the record: an entry seen under its own
	// shard lock proves the record is still allocated, which holding a lock
	// alone does not (presentLocked). Only then is dereferencing it safe.
	if !ft.index.presentLocked(sh, tr.hash, tr.idx, tr.rev, tr.slot) {
		sh.mu.RUnlock()
		// Reclaimed between the lookup and here. Whatever else this packet had
		// for the record is lost with it. But it has passed the filters, and
		// if the conversation has a record again, that one has to know.
		if admit {
			ft.admit(tr.key, flowAdmission(pf))
		}
		return
	}
	f := ft.at(tr.idx)
	st := f.state.Load()
	if st&flowStPublished == 0 || st&flowStDying != 0 ||
		ft.index.key.keyOf(f, tr.rev) != tr.key {
		sh.mu.RUnlock()
		// Going, or the slot belongs to another conversation now: as above.
		if admit {
			ft.admit(tr.key, flowAdmission(pf))
		}
		return
	}
	rev := tr.rev
	inMark := flowStInFwd
	if rev {
		inMark = flowStInRev
	}
	if admit {
		if bits := flowAdmission(pf); st&bits != bits {
			f.state.Or(bits)
		}
	}
	if egress {
		if st&inMark != 0 {
			// Counted, TCP-tracked and fed on the way in. Only the idle clock
			// is this evaluation's to move: where the ingress evaluation has
			// since gone away, this is what keeps a live flow from expiring.
			f.lastSeen.Store(tr.nowSec)
			sh.mu.RUnlock()
			return
		}
	} else if st&inMark == 0 {
		f.state.Or(inMark)
	}
	// The forwarding decision, under the same lock and after the same
	// revalidation as everything else here (forwarding.go). Two workers can
	// race the opening packets of one conversation from opposite directions:
	// whoever finds a live decision already recorded ADOPTS it rather than
	// overwriting, so the flow leaves by one member and not two.
	if dp.fwd != nil {
		replace := act.replaces()
		for {
			cur := f.fwdDecision()
			if cur == pf.fwdDec {
				break // nothing decided this packet, or it already agrees
			}
			if !replace && !cur.undecided() && dp.fwdMemberLive(cur.decision(), v6) {
				pf.fwdDec = cur // someone else decided first
				break
			}
			if act == fwdActAppBind {
				// Every late-binding re-walk, moved or not: this is the term
				// hit that was counted a second time for one flow.
				dp.fwd.appRewalks++
			}
			if f.casDecision(cur, pf.fwdDec) {
				// Counted on the DECISION, not on the flag: binding the
				// application to a flow that stays on the same member is not a
				// re-steer, it is the same answer confirmed.
				switch {
				case cur.decision() == pf.fwdDec.decision():
					// only the app-bound flag moved
				case act == fwdActAppBind:
					dp.fwd.appResteered++
				case !cur.undecided():
					dp.fwd.redecided++ // replaced a decision whose member died
				}
				break
			}
		}
	}
	ft.touch(f, tr.idx, tr.nowSec, flowOctets(dp, m), rev)
	closed := false
	var fwdKey sessKeyG[A]
	if pf.hasTCP {
		closed = ft.trackTCP(f, pf.tcpFlags, rev)
		ft.noteTCPFlags(tr.idx, pf.tcpFlags, rev)
		if closed {
			// The wheel is guarded by the FORWARD key's shard and expedite
			// confirms ownership against that key. tr.key is the packet's
			// own tuple, which for a reply (the server's RST or second FIN,
			// the common close) is the reverse key: handed that, expedite
			// locked the wrong shard, saw a key mismatch and did nothing,
			// and the closed flow kept its established deadline.
			fwdKey = ft.index.key.keyOf(f, false)
		}
	}
	// Read the classification handle under the same lock, so the feed that
	// follows needs none: only this worker may own the slot, and the key check
	// on write-back covers a flow reclaimed in between.
	if dp.dpi != nil {
		if w := f.app.Load(); cstateOf(w) == cstClassifying && int(ownerOf(w)) == dp.dpi.workerID {
			tr.dpiSlot = f.aux
		}
	}
	sh.mu.RUnlock()
	idx := tr.idx
	if closed {
		// Expedite AFTER releasing: taking the write lock while holding the
		// read lock deadlocks the worker against itself, which is exactly what
		// the CGNAT version did on its first RST (nat_cgnat.go:233).
		ft.expedite(idx, tr.nowSec, fwdKey)
	}
}

// InitFlows attaches the shared flow table. Called on every worker through the
// mailbox at program time, with the same *flowTable — this is the NAT store's
// ownership shape, not a per-worker replica.
func (dp *Dataplane) InitFlows(ft *flowTable) { dp.flows = ft }

// Flows exposes the table for the control plane (show flows, clear, metrics).
func (dp *Dataplane) Flows() *flowTable { return dp.flows }

// stampFlowClock caches this vector's wall time for flow work. Called once per
// frame from the ACL node when flow tracking is on; the alternative — reading
// the clock per packet — is a syscall-shaped cost on the hot path and was
// measurable in gate G2's budget. Flow deadlines are second-granular, so a
// value one vector old is not merely acceptable, it is indistinguishable.
func (dp *Dataplane) stampFlowClock() {
	if dp.flows != nil {
		dp.flowSec = dp.now().Unix()
	}
}

// flowClockUnix returns the vector's cached wall time, falling back to a live
// read for callers outside the node (tests, control plane).
func (dp *Dataplane) flowClockUnix() int64 {
	if dp.flowSec != 0 {
		return dp.flowSec
	}
	return dp.now().Unix()
}

// FlowSweep runs the datapath's budgeted expiry pass. Called once per vector
// from the ACL node's owner, the same cadence Nat44Fn uses for the CGNAT
// store's sweepBudget.
func (dp *Dataplane) FlowSweep() {
	if dp.flows != nil {
		now := dp.flowClockUnix()
		dp.flows.sweepBudget(now)
		dp.flows6.sweepBudget(now)
	}
}

// dpiStep offers a packet to the classifier, if this flow is still being
// classified and this worker owns it. Runs OUTSIDE the shard lock (see
// dpiWorker.feed) and is the only place classification work happens.
//
// Gate G6 lives here: a flow that is classified or finally unknown has no slot
// and reaches none of this — the cost of a classified flow is the app-word
// load that already happened in flowLookup.
func (dp *Dataplane) dpiStep(ft *flowTable, tr *flowTrack, data []byte, l3 int, pf *pktFields) {
	if dp.dpi == nil || tr.dpiSlot == dpiNoSlot || !tr.valid {
		return
	}
	dpiFeed(dp.dpi, ft, tr.dpiSlot, tr.key, data[l3:], tr.nowSec, uint64(dp.flowClockUnix())*1000, !tr.rev)
}

// dpiStep6 is the IPv6 entry. The classifier takes the IP header onward and
// does not care which version it is — nDPI dissects both.
func (dp *Dataplane) dpiStep6(ft *flowTable6, tr *flowTrack6, data []byte, l3 int, pf *pktFields) {
	if dp.dpi == nil || tr.dpiSlot == dpiNoSlot || !tr.valid {
		return
	}
	dpiFeed(dp.dpi, ft, tr.dpiSlot, tr.key, data[l3:], tr.nowSec, uint64(dp.flowClockUnix())*1000, !tr.rev)
}
