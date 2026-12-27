package dataplane

// Wiring the CGNAT store into the nat44 node (M1, docs/DESIGN-CGNAT.md §4).
//
// The translation logic in nat.go is unchanged: same node, same position on
// the pre-lookup arc, same role dispatch, same natRewrite (including the GSO
// partial-checksum rule), same VRF steering. What changes is which store holds
// the session — natPAT gets a cgStore-backed twin, selected by the store the
// runner handed the worker.
//
// Both stores are kept during M1 so the change is reversible under load and
// the old one can be compared against the new one on the same traffic. The
// NAT-4 store retires once the CGNAT store has carried the full e2e suite and
// a wire benchmark (M2).

// natPATcg is natPAT against the CGNAT store: find the session, or create one,
// then rewrite the source. Returns natDone, or natDrop when no port or no
// session slot is available (both counted), or when the packet is a hairpin
// that address-dependent filtering refuses (dropped as filtered).
func (dp *Dataplane) natPATcg(data []byte, l3, ihl int, proto uint8, src uint32, sport uint16,
	dst uint32, dport uint16, scope uint32, m *PacketBuffer, t *natTable, mr *natMasq, nowSec uint32, hairpin bool) int {

	st := t.cg
	// A non-first fragment of a TCP, UDP or ICMP datagram carries no L4 header,
	// so it arrives here with sport=dport=0. It must NOT be keyed to a session or
	// allocate a port: doing so created a mapping for a phantom "port-0 socket",
	// burning one external port and one session per remote — a cheap
	// port-exhaustion vector, and it contradicts the address-only intent
	// (nat.go). It rides the mapping its own first fragment created; all it needs
	// is the same source ADDRESS, so the far end reassembles the datagram whose
	// first fragment already carries the translated port.
	if sport == 0 && dport == 0 && (proto == protoTCP || proto == protoUDP || proto == protoICMP) && !ipv4FirstFragment(data, l3) {
		return dp.natFragmentOut(data, l3, ihl, proto, src, scope, m, t, mr)
	}
	// The established path first, and ONLY the established path: one hash
	// probe, then rewrite. Everything else — hairpin detection, mapping
	// creation, port allocation — happens on the miss, which a flow pays once.
	//
	// Putting the hairpin probe ahead of this cost 73 of 95 Mpps on the 100G
	// rig: a second lookup per packet on the hottest path in the system, to
	// answer a question that is "no" for every packet of every ordinary flow.
	fk := cgMakeKey(proto, src, dst, sport, dport, scope)
	se, idx, _, sh, ok := st.find(fk)
	refuse := false // a hairpinned packet the filtering setting does not admit
	if !ok {
		// A rule with no external address (a `to interface` whose interface
		// has none now) opens nothing: the port space would read ExtAddr 0 as
		// "any address it has". Only here, on a miss: a flow in progress pays
		// nothing for it.
		if mr.noExt {
			dp.Nat.NoExternal++
			return natDrop
		}
		// Hairpin (RFC 4787 REQ-9): an inside host addressing another inside
		// host's PUBLIC mapping. Rewrite the destination to the real inside
		// host before routing; the source is still translated below, so the
		// target sees the sender's external address (REQ-12) rather than a
		// private one whose reply would bypass the NAT.
		// (Not onto a host no rule covers any more: the mapping is a leftover
		// of a range taken out of a rule, kept only by a PCP lease or until
		// the commit ends it.)
		if hp, hok := st.mappingByExternal(proto, dst, dport); hok && hp.inAddr != src && t.masqFor(hp.inAddr, hp.vrf) != nil {
			// To the host it is addressed to, this is an inbound packet from
			// the sender's public address, and under address-dependent
			// filtering it is admitted on the same terms as one from the
			// internet: only when that host has itself sent to the sender.
			// If it had, its session would have restored the destination
			// before this function was called (natReturnCg, from the inside
			// role), and this lookup would have missed. Getting here means it
			// has not.
			//
			// The sender's session is opened all the same, as the sender's own
			// NAT would open one: it is what admits the other host's packet
			// when that host sends to this one's public address, so two
			// subscribers can still reach each other the way two hosts behind
			// two such NATs do.
			refuse = !st.eif.Load()
			if !refuse {
				dp.natRewrite(data, l3, ihl, proto, true,
					natTarget{addr: hp.inAddr, port: hp.inPort, hasPort: dport != 0}, m.GSOType != 0)
				st.hairpin.Add(1)
			}
			dst, dport = hp.inAddr, hp.inPort
			hairpin = true
			fk = cgMakeKey(proto, src, dst, sport, dport, scope)
			se, idx, _, sh, ok = st.find(fk)
		}
		if !ok {
			fullBefore := st.full.Load()
			se, idx = st.create(cgCreateReq{
				Proto: proto, InAddr: src, InPort: sport, RemAddr: dst, RemPort: dport,
				VRF: scope, RetIf: m.InputIf, ExtAddr: mr.ExtAddr, PoolAddr: mr.poolAddr,
				NowSec: nowSec,
			})
			if se == nil {
				if st.full.Load() > fullBefore {
					dp.Nat.TableFull++
				} else {
					dp.Nat.OutOfPorts++
				}
				return natDrop
			}
			dp.Nat.SessCreated++
			// A freshly created session is not behind a lock; take one so the
			// rest of this function has the same guarantee either way.
			se, idx, _, sh, ok = st.find(fk)
			if !ok {
				return natDrop // reclaimed between create and use: astronomically unlikely
			}
		}
	}
	state := se.state.Load()
	// Remember which way this packet was sent, for the answer (see
	// cgStateHairpin). It follows the latest packet: one socket that dials a
	// server both by its public and by its inside address presents the server
	// with one conversation, and the answer can only go one way.
	if (state&cgStateHairpin != 0) != hairpin {
		if hairpin {
			se.state.Or(cgStateHairpin)
		} else {
			se.state.And(^uint32(cgStateHairpin))
		}
	}
	if refuse {
		release(sh)
		m.Error = ErrFiltered
		return natDrop
	}
	hasPort := state&cgStateHasPort != 0
	dp.natRewrite(data, l3, ihl, proto, false,
		natTarget{addr: se.extAddr, port: se.extPort, hasPort: hasPort}, m.GSOType != 0)
	se.touch(nowSec, dp.Pool.LiveLenOf(m))
	closed := false
	if proto == protoTCP {
		closed = dp.cgTrackTCP(st, se, idx, data, l3, ihl, false, nowSec)
	}
	dp.natCount(t, mr.rule, m, true)
	release(sh)
	if closed {
		st.expedite(idx, nowSec, fk) // takes the shard write lock: only once we are out
	}

	// Forward-VRF steering, as in natPAT: send the translated packet out
	// through the table that owns the external address.
	if mr.steerFwd && dp.v4FibIdx(mr.outIf) != dp.v4FibIdx(m.InputIf) {
		dp.Pool.steerLookup(m, mr.outIf)
	}
	return natDone
}

// natFragmentOut translates a non-first fragment of a masqueraded flow that
// the fragment table (nat_frag.go) has no first fragment for: source ADDRESS
// only, no port, no session. The address is the subscriber's paired external,
// the one its first fragment was translated behind, so all fragments of the
// datagram carry the same source and the far end can reassemble it. A later
// fragment whose first fragment was seen never gets here: it follows that
// fragment's translation.
//
// When the subscriber is unknown (its first fragment was lost, or reordered to
// arrive after this one), there is no paired address to use and the fragment is
// dropped rather than forwarded with its private source: emitting a private
// address, or guessing an external one, is worse than making the sender
// retransmit the datagram. Holding such a fragment until its first one arrives
// (virtual reassembly) is what would close this last gap.
func (dp *Dataplane) natFragmentOut(data []byte, l3, ihl int, proto uint8,
	src, scope uint32, m *PacketBuffer, t *natTable, mr *natMasq) int {

	st := t.cg
	if mr.noExt {
		dp.Nat.NoExternal++
		return natDrop
	}
	ext := mr.ExtAddr // a single-address masquerade rule names its external directly
	if ext == 0 {
		// A pool rule: the subscriber's first fragment recorded which pool
		// address it was paired with. Look it up without creating anything.
		if idx, ok := st.subLookup(subKey(src, scope)); ok {
			ext = st.subs.at(idx).pairAddr.Load()
		}
	}
	if ext == 0 {
		dp.Nat.FragNoSession++
		return natDrop
	}
	dp.natRewrite(data, l3, ihl, proto, false, natTarget{addr: ext, hasPort: false}, m.GSOType != 0)
	dp.natCount(t, mr.rule, m, true)
	if mr.steerFwd && dp.v4FibIdx(mr.outIf) != dp.v4FibIdx(m.InputIf) {
		dp.Pool.steerLookup(m, mr.outIf)
	}
	return natDone
}

// natReturnCg is the outside-role return path: match the packet against a
// session's reverse key and restore the inside destination.
// allowEIF is true only for packets arriving on a nat-outside interface.
// Endpoint-independent filtering is about admitting traffic from the internet
// to a live mapping; applying it to a packet from the INSIDE would turn a
// hairpin request — an inside host dialling another inside host's public
// address — into an inbound acceptance, delivering it without translating the
// source, so the answer would go to a private address that never asked.
func (dp *Dataplane) natReturnCg(data []byte, l3, ihl int, proto uint8, src uint32, sport uint16,
	dst uint32, dport uint16, m *PacketBuffer, t *natTable, nowSec uint32, allowEIF bool) int {

	st := t.cg
	rk := cgMakeKey(proto, src, dst, sport, dport, 0)
	se, idx, rev, sh, ok := st.find(rk)
	if !ok || !rev {
		release(sh)
		if !allowEIF {
			return natPass
		}
		// No session for this remote. Under endpoint-independent filtering the
		// mapping itself is the permission: if the inside socket has a live
		// mapping on this external port, traffic from ANY remote is delivered
		// to it (RFC 4787 REQ-8). That is what lets a peer reach a client
		// through an address it learned from a third party — the STUN premise,
		// and every peer-to-peer protocol built on it.
		// Not onto a mapping no rule covers any more: that would open a
		// session, for each new remote, for a host that is no longer behind
		// this NAT.
		if hp, ok := st.mappingByExternal(proto, dst, dport); ok && t.masqFor(hp.inAddr, hp.vrf) == nil {
			dp.Nat.StaleReturn++
			return natPass
		}
		var accepted bool
		se, idx, accepted = st.acceptInbound(proto, src, sport, dst, dport, nowSec)
		if !accepted {
			return natPass
		}
		se, idx, _, sh, ok = st.find(rk)
		if !ok {
			return natPass
		}
	}
	// A session no rule covers any more (its range was taken out of a rule,
	// or the rule deleted, while another rule keeps the external) is not
	// translated back: its host is no longer behind this NAT, and under
	// endpoint-independent filtering the mapping would admit any remote, with
	// each packet keeping it alive. Its host's own packets already leave
	// untranslated (masqFor finds no rule for them). Nothing is changed here:
	// a worker can be a configuration behind another, so the session is ended
	// by the control plane once the commit that uncovered it has succeeded
	// (Runner.EndUncoveredNAT, CGStoreHandle.ClearUncovered).
	cover := t.masqFor(se.inAddr, se.vrf)
	if cover == nil {
		release(sh)
		dp.Nat.StaleReturn++
		return natPass
	}
	state := se.state.Load()
	dp.natHairpinSess = state&cgStateHairpin != 0
	hasPort := state&cgStateHasPort != 0
	dp.natRewrite(data, l3, ihl, proto, true,
		natTarget{addr: se.inAddr, port: se.inPort, hasPort: hasPort}, m.GSOType != 0)

	// Return-VRF steering: resolve the restored private destination in the
	// table the flow came from, not this interface's (the overlapping-VPC
	// case). Only when they differ, so ordinary same-table NAT is untouched.
	if dp.v4FibIdx(se.retIf) != dp.v4FibIdx(m.InputIf) {
		dp.Pool.steerLookup(m, se.retIf)
	}
	se.touch(nowSec, dp.Pool.LiveLenOf(m))
	closed := false
	if proto == protoTCP {
		closed = dp.cgTrackTCP(st, se, idx, data, l3, ihl, true, nowSec)
	}
	dp.natCount(t, cover.rule, m, false)
	if !closed {
		release(sh)
		return natDone
	}
	fwd := se.keyOf(false) // not after the release: the record may be another session's by then
	release(sh)
	st.expedite(idx, nowSec, fwd)
	return natDone
}

// cgTrackTCP advances the session's TCP state from the flags of a packet. No
// sequence validation: the point is to reclaim a port seconds after a
// connection ends instead of ten minutes later, not to police the connection.
//
// It REPORTS that the connection closed rather than acting on it, because the
// caller is holding the session's shard read lock and expedite() needs the
// write lock on that same shard. Doing it here deadlocks the worker against
// itself on the first RST — which is exactly what it did, and what the full
// test suite caught by hanging.
//
// fromRemote says which direction the packet came from, so a FIN is attributed
// to the right half of the connection.
func (dp *Dataplane) cgTrackTCP(st *cgStore, se *cgSession, idx uint32,
	data []byte, l3, ihl int, fromRemote bool, nowSec uint32) (closed bool) {

	l4 := l3 + ihl
	if len(data) < l4+14 || !ipv4FirstFragment(data, l3) {
		return false
	}
	flags := data[l4+13]
	const (
		tcpFIN = 0x01
		tcpSYN = 0x02
		tcpRST = 0x04
		tcpACK = 0x10
	)
	// The other direction of the connection can be on another worker, holding
	// the same shard read lock, so the word is updated by compare-and-swap: a
	// plain store would drop what that worker wrote since the load (its FIN, a
	// reset, the hairpin mark). Closed is final, as in flowTableG.trackTCP: a
	// FIN after a reset is recorded and does not put the session back on the
	// transitory timeout.
	for {
		old := se.state.Load()
		state := old
		switch {
		case flags&tcpRST != 0:
			state = state&^cgStateTCPMask | cgTCPClosed | cgStateRST
		case flags&tcpFIN != 0:
			if fromRemote {
				state |= cgStateFinRev
			} else {
				state |= cgStateFinFwd
			}
			switch {
			case cgTCPOf(old) == cgTCPClosed:
			case state&cgStateFinFwd != 0 && state&cgStateFinRev != 0:
				state = state&^cgStateTCPMask | cgTCPClosed
			default:
				state = state&^cgStateTCPMask | cgTCPClosing
			}
		case cgTCPOf(state) == cgTCPSynSent && fromRemote && flags&tcpACK != 0:
			// Anything coming back from the remote on a SYN-sent session means
			// the far end answered: the connection is established, and it
			// graduates from the transitory timeout to the established one.
			state = state&^cgStateTCPMask | cgTCPEstablished
		}
		if state == old {
			return false
		}
		if se.state.CompareAndSwap(old, state) {
			return cgTCPOf(state) == cgTCPClosed && cgTCPOf(old) != cgTCPClosed
		}
	}
}
