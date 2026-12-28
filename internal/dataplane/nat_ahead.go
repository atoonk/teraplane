package dataplane

import (
	"encoding/binary"
	"slices"
	"unsafe"
)

// The short path through nat44, for packets of sessions that are there already.
//
// Such a packet waits for memory twice, for its slot in the session index and for
// its session, and with many sessions neither is in the cache. So the node looks
// at the whole vector first and asks for all these lines at once. After that it
// works through the vector in its order. A packet whose session is found where the
// look ahead has seen it is translated here. Every other packet takes the long
// path (natTranslate), which is untouched by all this.
//
// What the look ahead sees in the index is a hint: another worker, or an earlier
// packet of the same vector, may change it. Everything is asked again under the
// shard's lock (natShort). A packet that does not pass is left as it was.
//
// Both paths have to do the same. TestNATCompare runs them side by side: whoever
// changes one of them has to look at the other.

// natAhead is a packet that may take the short path.
type natAhead struct {
	head int    // where its IPv4 header begins in the pool's memory
	sum  int    // and its UDP or TCP checksum
	tcp  uint32 // the first TCP state in which it changes nothing
	key  cgKey
	hash uint32
	rev  uint32   // cgSlotRevBit for a packet from outside: it fits the session's reverse key
	at   int      // its place in the vector
	rule *natMasq // for a packet from inside, the rule that covers its host
	slot *cgSlot  // where its session was seen
	sess uint32   // and what the slot said; cgNil: not seen
}

// natVector is a worker's memory for the look ahead. SetNAT clears pkts, so that the
// rules and sessions it points to are not kept for longer than they are in use.
type natVector struct {
	pkts  [MaxFrame]natAhead
	lines [MaxFrame]uintptr
	vain  bool // the last look ahead brought no packet the short path (natWorthLooking)
	skip  int  // then so many packets go by before the next is tried
	// Packets that took the short path, and packets that tried and did not pass.
	// The tests ask for them.
	short, missed uint64
	pause         func() // runs between the look ahead and the work; tests only
}

// natAheadSlots is how far the look ahead searches: one cache line, if the search
// begins at the line's start. The long path finds what lies behind that.
const natAheadSlots = 8

// natAheadTry: one packet in so many is tried while the short path is of no use. A
// prime number, because packets of different kinds often take turns.
const natAheadTry = 11

// natWorthLooking decides whether a vector looks ahead: if a packet of the last one
// took the short path, or if a try, every natAheadTry-th packet from vector to vector,
// finds its session. So a flood of pings or a scan pays little. Live sessions are found
// again if they take turns with it in whole vectors or in short patterns, but not if
// the pattern repeats every natAheadTry packets and no try falls on them.
func (dp *Dataplane) natWorthLooking(in *Frame, t *natTable) bool {
	v := dp.natVec
	if !v.vain {
		return true
	}
	if v.skip >= in.N {
		v.skip -= in.N
		return false
	}
	tried := dp.natLook(in, t, v.skip, natAheadTry)
	// (in.N-1-v.skip)%natAheadTry packets of this vector came after the last try.
	v.skip = natAheadTry - 1 - (in.N-1-v.skip)%natAheadTry
	return slices.ContainsFunc(tried, func(x natAhead) bool { return x.sess != cgNil })
}

// natLookAhead returns the packets of a vector that may take the short path.
func (dp *Dataplane) natLookAhead(in *Frame, t *natTable) []natAhead {
	v := dp.natVec
	v.vain = true // unless one of them passes (natShort)
	ahead := dp.natLook(in, t, 0, 1)
	if v.pause != nil && len(ahead) > 0 {
		v.pause()
	}
	return ahead
}

// natLook chooses among every step-th packet, from first on, those that may take the
// short path, and fetches the lines they will need.
func (dp *Dataplane) natLook(in *Frame, t *natTable, first, step int) []natAhead {
	v := dp.natVec
	p := dp.Pool
	n := 0
	for i := first; i < in.N; i += step {
		id := in.Buffers[i]
		m := &p.meta[id]
		// First what the packet alone can answer, so that one that has to take the
		// long path costs little here: UDP, or TCP that neither opens nor closes a
		// connection, with a plain header.
		l3 := int(m.L3Off)
		room := int(m.Length) - l3
		if room < 28 { // the IPv4 and the UDP header
			continue
		}
		off := int(id)*p.bufSize + int(m.DataOff) + l3
		h := (*[28]byte)(p.data[off:])
		proto := h[9]
		if proto != protoUDP && proto != protoTCP {
			continue
		}
		// Version 4, no options, no fragment.
		if binary.BigEndian.Uint64(h[:])&0xff00000000003fff != 0x4500000000000000 {
			continue
		}
		x := &v.pkts[n]
		if proto == protoTCP {
			// Of the super-frames only gsoTypeTCPv4, whose value is a single bit.
			if room < 40 || p.data[off+33]&(tcpFlagSYN|tcpFlagFIN|tcpFlagRST) != 0 || m.GSOType&^gsoTypeTCPv4 != 0 {
				continue
			}
			x.sum, x.tcp = off+36, cgTCPEstablished
		} else {
			if m.GSOType != 0 { // rare, and rewrite does not know what natRewrite does with their checksum
				continue
			}
			x.sum, x.tcp = off+26, cgTCPNone
		}
		x.head = off
		if dp.natMayBeShort(x, h, m, t) {
			x.at = i
			x.hash = x.key.hash()
			x.slot, x.sess = t.cg.index.slotAt(x.hash, 0), cgNil
			v.lines[n] = uintptr(unsafe.Pointer(x.slot))
			n++
		}
	}
	if n == 0 {
		return nil
	}
	prefetchLines(&v.lines[0], n)
	for i := range v.pkts[:n] {
		x := &v.pkts[i]
		for j := range uint32(natAheadSlots) {
			slot := t.cg.index.slotAt(x.hash, j)
			hash, sess := slot.load()
			if sess == cgNil {
				break
			}
			if hash == x.hash && sess&cgSlotRevBit == x.rev {
				x.slot, x.sess = slot, sess
				v.lines[i] = uintptr(unsafe.Pointer(t.cg.sessions.at(sess & cgSlotIdxMask)))
				break
			}
		}
	}
	prefetchLines(&v.lines[0], n)
	return v.pkts[:n]
}

// natMayBeShort asks the rules whether a packet may take the short path, and fills
// in its key and rule. It may if it comes from an inside host that a masquerade rule
// covers, or from outside to an external address, and no static rule may apply to it;
// from inside, not if it goes to the router or to an external address.
func (dp *Dataplane) natMayBeShort(x *natAhead, h *[28]byte, m *PacketBuffer, t *natTable) bool {
	if int(m.InputIf) >= len(dp.natRole) || dp.natRole[m.InputIf] == natNone {
		return false
	}
	proto := h[9]
	src, dst, ports := binary.BigEndian.Uint32(h[12:]), binary.BigEndian.Uint32(h[16:]), binary.BigEndian.Uint32(h[20:])
	sport, dport := uint16(ports>>16), uint16(ports)
	outside := dp.natRole[m.InputIf] == natOutside
	if t.isExternal(dst) != outside || t.hasStatic && t.staticMayApply(proto, src, dst, sport, dport) {
		return false
	}
	if outside {
		x.key, x.rev = cgMakeKey(proto, src, dst, sport, dport, 0), cgSlotRevBit
		return true // the session says which inside host it is, and so which rule
	}
	fib := dp.v4FibForIf(m.InputIf)
	x.rule = t.masqFor(src, uint32(fib.ID))
	x.key, x.rev = cgMakeKey(proto, src, dst, sport, dport, uint32(fib.ID)), 0
	return x.rule != nil && !dp.dstIsLocalV4(fib, dst)
}

// staticMayApply reports whether the static rules have an entry for either side of
// a packet. For a packet from outside this asks more than the long path does: if only
// its source has an entry, it takes the long path without need.
func (t *natTable) staticMayApply(proto uint8, src, dst uint32, sport, dport uint16) bool {
	_, inPF := t.inPF[natL4Key{src, sport, proto}]
	_, outPF := t.outPF[natL4Key{dst, dport, proto}]
	_, in := t.inAddr[src]
	_, out := t.outAddr[dst]
	return inPF || outPF || in || out
}

// natShort translates a packet of a live session. If it returns false it has
// changed nothing, and the packet has to take the long path.
func (dp *Dataplane) natShort(x *natAhead, m *PacketBuffer, t *natTable, nowSec uint32) bool {
	if x.sess == cgNil {
		dp.natVec.missed++
		return false
	}
	sh := t.cg.index.shardFor(x.hash)
	sh.mu.RLock()
	const (
		// An ACK can complete a handshake, also on a session that still reads
		// closed. Apart from that a packet without SYN, FIN and RST changes nothing
		// in a session that is or was established (cgNextTCP).
		answered = cgStateAnsweredFwd | cgStateAnsweredRev
		looked   = cgStateHasPort | cgStateHairpin | cgStateDying | answered
	)
	se, outside, rule := t.cg.sessions.at(x.sess&cgSlotIdxMask), x.rev != 0, x.rule
	dir := cgFwd
	if outside {
		dir = cgRev
	}
	// The slot first. While it names the session, the record is a live one, and stays
	// so until the lock is released. If it does not, a sweeper may be clearing the
	// record right now, and no field of it may be read.
	hash, sess := x.slot.load()
	ok := hash == x.hash && sess == x.sess
	if ok {
		// It may be another session than the look ahead has seen. From x.tcp on all TCP
		// states will do: see the order of the cgTCP constants.
		state := se.state.Load()
		ok = se.keyOf(dir) == x.key && state&looked == cgStateHasPort && cgTCPOf(state) >= x.tcp
	}
	if ok && outside {
		rule = t.masqFor(se.inAddr, se.vrf)
		ok = rule != nil // no rule covers this host any more: see natReturnCg
	}
	if !ok {
		sh.mu.RUnlock()
		dp.natVec.missed++
		return false
	}
	table := m.InputIf // the interface whose table the packet is looked up in
	if outside {
		x.rewrite(dp.Pool, true, se.inAddr, se.inPort, m.GSOType != 0)
		table = se.retIf
	} else {
		x.rewrite(dp.Pool, false, se.extAddr, se.extPort, m.GSOType != 0)
		if rule.steerFwd {
			table = rule.outIf
		}
	}
	se.touch(nowSec, dp.Pool.LiveLenOf(m))
	dp.natCount(t, rule.rule, m, !outside)
	sh.mu.RUnlock()
	if table != m.InputIf && dp.v4FibIdx(table) != dp.v4FibIdx(m.InputIf) {
		dp.Pool.steerLookup(m, table)
	}
	dp.natVec.short++
	dp.natVec.vain = false
	return true
}

// rewrite puts in another address and port, as the destination or as the source. It
// does what natRewrite does, without the questions that natMayBeShort has answered.
func (x *natAhead) rewrite(p *BufferPool, dst bool, addr uint32, port uint16, partial bool) {
	h, l4sum := (*[28]byte)(p.data[x.head:]), (*[2]byte)(p.data[x.sum:])
	a, l4port := h[12:16], h[20:22]
	if dst {
		a, l4port = h[16:20], h[22:24]
	}
	oldAddr, oldPort := binary.BigEndian.Uint32(a), binary.BigEndian.Uint16(l4port)
	binary.BigEndian.PutUint32(a, addr)
	binary.BigEndian.PutUint16(l4port, port)
	// The address counts in both checksums, the port only in the second (RFC 1624).
	diff := ^oldAddr>>16 + ^oldAddr&0xffff + addr>>16 + addr&0xffff
	binary.BigEndian.PutUint16(h[10:], ChecksumFold(uint32(^binary.BigEndian.Uint16(h[10:]))+diff))
	c, udp := binary.BigEndian.Uint16(l4sum[:]), h[9] == protoUDP
	switch {
	case partial: // a super-frame: see natRewrite
		c = checksumPartialUpdate32(c, oldAddr, addr)
	case udp && c == 0:
		return // the sender has not calculated one
	default:
		c = ChecksumFold(uint32(^c) + diff + uint32(^oldPort) + uint32(port))
		if udp && c == 0 {
			c = 0xffff // for 0 says that there is none
		}
	}
	binary.BigEndian.PutUint16(l4sum[:], c)
}

// slotAt is the place where the search for hash looks after n others.
func (ix *cgIndex) slotAt(hash, n uint32) *cgSlot {
	sh := ix.shardFor(hash)
	return &sh.slots[(hash+n)&sh.mask]
}
