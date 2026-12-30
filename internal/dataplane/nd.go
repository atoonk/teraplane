package dataplane

// IPv6 Neighbor Discovery (RFC 4861) as graph nodes — the v6 analog of
// arp.go. Instead of ARP's flat request/reply, ND rides ICMPv6:
//
//   - Neighbor Solicitation (type 135): "who has target IP?", sent to the
//     target's solicited-node multicast (ff02::1:ffXX:XXXX), with a Source
//     Link-Layer Address option carrying the sender's MAC.
//   - Neighbor Advertisement (type 136): the reply, with a Target
//     Link-Layer Address option carrying the resolved MAC.
//
// Two v6-specific wrinkles vs ARP: every ICMPv6 message carries a checksum
// over a pseudo-header (src+dst+len+next-header) plus the body, and
// received NS/NA must have hop limit 255 (RFC 4861 §11.2 — a cheap
// anti-spoofing guarantee that the packet wasn't routed).
//
// "nd-input" learns from the SLLA/TLLA option and answers solicitations
// for our addresses in place; "ip6-nd" solicits unresolved next hops and
// drops-while-pending, exactly like ip4-arp.

import (
	"encoding/binary"
	"slices"
	"time"
)

const (
	ndOptSourceLLA  = 1
	ndOptTargetLLA  = 2
	naFlagRouter    = 0x80
	naFlagSolicited = 0x40
	naFlagOverride  = 0x20
)

// allNodesMcast (ff02::1) and the solicited-node prefix (ff02::1:ff00:0/104).
var solicitedNodePrefix = IP6{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff}

func solicitedNodeMcast(target IP6) IP6 {
	m := solicitedNodePrefix
	m[13], m[14], m[15] = target[13], target[14], target[15]
	return m
}

// ndInputFn: learn + answer neighbor solicitations.
func ndInputFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	pool := dp.Pool
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &pool.meta[id]
		// Linux Control Plane: the TAP owns neighbor discovery on this
		// interface, exactly as it owns ARP (arp.go). Without this an NA sent
		// to the router's GLOBAL address never reaches the daemon — the
		// multicast solicitation is punted by ip6-input's link-local rule, but
		// the unicast answer to it is not link-scoped, so it landed here and was
		// consumed. The daemon's neighbor stayed INCOMPLETE for ever, and no
		// IPv6 BGP or OSPFv3 session over linux-cp could be established at all.
		//
		// The dataplane GLEANS before it punts, as arp-input does, and for the
		// same reason: its own solicitations (a route's next hop the kernel has
		// never talked to, a reply to a source it has not resolved) draw
		// advertisements that land here. Punted unread, they went to a kernel
		// that never asked, which drops them, and the adjacency stayed
		// incomplete for ever. At an IX that is every IPv6 route a route
		// server hands over: the next hop is a member the router has no
		// session with, so nothing but the dataplane ever solicits it.
		//
		// (A solicitation for an address of a VRRP virtual router this router
		// is Active for is the exception: the dataplane answers it, vrrp.go.)
		if dp.ifs.entries[m.InputIf].lcp && dp.puntSink != nil &&
			!(dp.hasVRRP && dp.vrrpNDOurs(m.InputIf, pool.Bytes(id, m), int(m.L3Off))) {
			dp.ndGlean(id, m)
			if dp.puntToTap(m.InputIf, pool.Bytes(id, m)) {
				m.Error = ErrArpConsumed
				nexts[i] = NextDrop
				continue
			}
		}
		if dp.processND(id, m) {
			if dp.isBVI(m.InputIf) { // advertisement from a BVI: bridge into its domain
				m.OutputIf = m.InputIf
				nexts[i] = localNextBvi
			} else {
				nexts[i] = NextForward // advertisement generated in place -> tx
			}
		} else {
			m.Error = ErrArpConsumed
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}

// processND handles one NS/NA. Returns true if the buffer now holds an
// advertisement to transmit.
func (dp *Dataplane) processND(id BufferID, m *PacketBuffer) bool {
	nd, ok := dp.ndLearn(id, m)
	if !ok || nd.typ != icmp6NeighSol {
		return false
	}
	if !dp.ifs.entries[m.InputIf].hasAddr6(nd.target) {
		dp.Nd.NotForUs++
		return false
	}
	return dp.buildNA(m, dp.Pool.Data(id), int(m.DataOff)+int(m.L3Off), nd.target, nd.src, nd.mac, nd.haveMAC)
}

// ndGlean learns from an NS/NA without answering it: the half of processND a
// linux-cp interface still needs when the kernel owns the reply.
func (dp *Dataplane) ndGlean(id BufferID, m *PacketBuffer) { dp.ndLearn(id, m) }

// isND reports whether an IPv6 frame (data from the L2 header, l3 its offset)
// carries a neighbor solicitation or advertisement directly after the fixed
// header -- RFC 4861 messages have no extension headers in practice.
func isND(data []byte, l3 int) bool {
	if len(data) < l3+IPv6HeaderLen+1 || data[l3+6] != protoICMPv6 {
		return false
	}
	t := data[l3+IPv6HeaderLen]
	return t == icmp6NeighSol || t == icmp6NeighAdv
}

// ndMsg is what ndLearn read from one NS/NA.
type ndMsg struct {
	typ         uint8
	src, target IP6
	mac         [6]byte
	haveMAC     bool
}

// ndLearn validates one NS/NA and applies what it teaches the neighbor table:
// an advertisement refreshes the entry for its target, a solicitation may
// create one for its sender. ok is false for a malformed message.
func (dp *Dataplane) ndLearn(id BufferID, m *PacketBuffer) (nd ndMsg, ok bool) {
	buf := dp.Pool.Data(id)
	l3 := int(m.DataOff) + int(m.L3Off)
	if int(m.Length) < int(m.L3Off)+IPv6HeaderLen+24 {
		dp.Nd.Malformed++
		return nd, false
	}
	ip := buf[l3 : l3+IPv6HeaderLen]
	if ip[7] != 255 { // hop limit must be 255 (RFC 4861)
		dp.Nd.Malformed++
		return nd, false
	}
	var srcIP, targetIP IP6
	copy(srcIP[:], ip[8:24])
	// Clamp the ICMPv6 view to the bytes actually in the frame — buf is the full
	// 2048-byte slot, so an unclamped option walk would read stale bytes from the
	// previous packet and could learn a bogus neighbor. The length guard above
	// guarantees at least IPv6HeaderLen+24.
	avail := int(m.Length) - int(m.L3Off) - IPv6HeaderLen
	icmp := buf[l3+IPv6HeaderLen : l3+IPv6HeaderLen+avail]
	typ := icmp[0]
	copy(targetIP[:], icmp[8:24]) // NS/NA target address field

	// parse the single link-layer-address option we care about
	var optMAC [6]byte
	haveMAC := false
	opts := icmp[24:]
	for len(opts) >= 8 {
		otype, olen := opts[0], int(opts[1])*8
		if olen == 0 || olen > len(opts) {
			break
		}
		if (otype == ndOptSourceLLA || otype == ndOptTargetLLA) && olen >= 8 {
			copy(optMAC[:], opts[2:8])
			haveMAC = true
		}
		opts = opts[olen:]
	}

	nd = ndMsg{typ: typ, src: srcIP, target: targetIP, mac: optMAC, haveMAC: haveMAC}
	switch typ {
	case icmp6NeighAdv:
		if haveMAC {
			if dp.ifs.entries[m.InputIf].hasAddr6(targetIP) {
				// An advertisement FOR one of our addresses. Never cached, and
				// a conflict unless the MAC is ours as well. See arpLearn.
				if optMAC != dp.ifMAC(m.InputIf) {
					dp.Nd.AddrConflict++
				}
				return nd, true
			}
			exp := dp.now().Add(neighborTTL)
			override := icmp[4]&naFlagOverride != 0
			// An advertisement may only refresh an entry we already have; it
			// never creates one (RFC 4861 §7.2.5), and without the Override
			// flag it does not move a reachable one. See neighbor6Advert.
			switch dp.neighbor6Advert(m.InputIf, targetIP, optMAC, exp, override) {
			case advertKept:
				// We hold the entry and left it as it was. Not an advert for
				// an unknown target, and nothing a peer should hear about:
				// every replica holding the entry reaches the same verdict.
				return nd, true
			case advertNoEntry:
				dp.Nd.AdvNoEntry++
				// This replica has no entry, but another one may: the worker
				// that solicited is whichever gleaned the next hop, and the
				// answer comes back on whatever queue the NIC hashed it to.
				// Hand it on as refresh-only, which cannot create an entry
				// anywhere and so keeps §7.2.5 true for the node.
				//
				// Two gates, because this is the one path that turns an
				// unauthenticated packet from the segment into work on EVERY
				// replica. Measured undefended: 30k advertisements/s -- 15
				// Mbit/s, nothing to an attacker -- filled the publish queue
				// and cost 96% of it, so real solicitations lost their answers
				// and the session this whole mechanism exists to bring up
				// stayed down. The flood is cheaper than the fix it defeats.
				if icmp[4]&naFlagSolicited == 0 {
					// Nobody asked for this. A solicited advertisement is the
					// only kind that can be answering another worker, and an
					// attacker who sets the bit still meets the limiter below.
					return nd, true
				}
				if !dp.ndRefreshDue() {
					return nd, true
				}
				dp.Nd.AdvHandedOn++
				dp.emitNeighbor6Refresh(m.InputIf, targetIP, optMAC, exp, override)
				return nd, true
			}
			dp.Nd.AdvLearned++
			dp.emitNeighbor6(m.InputIf, targetIP, optMAC, NeighborReachable, exp) // fan to peers
		}
		return nd, true
	case icmp6NeighSol:
		// learn the solicitor from its SLLA (if unspecified src, skip)
		e := &dp.ifs.entries[m.InputIf]
		if haveMAC && srcIP != (IP6{}) && e.hasAddr6(srcIP) {
			// A solicitation sent FROM one of our addresses. See arpLearn.
			if optMAC != dp.ifMAC(m.InputIf) {
				dp.Nd.AddrConflict++
			}
			return nd, true
		}
		// Only a solicitation for one of OUR addresses teaches anything: one
		// for a third party is not addressed to this node and RFC 4861 §7.2.3
		// has it discarded, sender and all. Taking the sender anyway let any
		// station add a row per source address it named, without ever
		// addressing the router.
		if haveMAC && srcIP != (IP6{}) && e.hasAddr6(targetIP) {
			exp := dp.now().Add(neighborTTL)
			// A solicitation MAY create an entry (RFC 4861 §7.2.3) -- that is
			// how a peer becomes reachable at all -- so this is the half the
			// cap has to bound. Count and fan out only what was taken.
			if dp.neighbor6Update(m.InputIf, srcIP, optMAC, NeighborReachable, exp) {
				dp.Nd.SolLearned++
				dp.emitNeighbor6(m.InputIf, srcIP, optMAC, NeighborReachable, exp) // fan to peers
			}
		}
		return nd, true
	}
	dp.Nd.Malformed++
	return nd, false
}

// buildNA rewrites the solicitation buffer into a neighbor advertisement
// for targetIP, unicast back to the solicitor.
func (dp *Dataplane) buildNA(m *PacketBuffer, buf []byte, l3 int, targetIP, solIP IP6, solMAC [6]byte, haveSolMAC bool) bool {
	e := dp.ifs.entries[m.InputIf]
	ourMAC := dp.ifMAC(m.InputIf)
	flags := byte(naFlagSolicited | naFlagOverride)
	if dp.hasVRRP { // a virtual router's address answers with its virtual MAC
		var router bool
		if ourMAC, router = dp.vrrpMAC6(m.InputIf, targetIP, ourMAC); router {
			flags |= naFlagRouter
		}
	}

	// destination = solicitor (or all-nodes ff02::1 if NS came from ::)
	dstIP := solIP
	dstMAC := solMAC
	if solIP == (IP6{}) || !haveSolMAC {
		dstIP = IP6{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		dstMAC = [6]byte{0x33, 0x33, 0, 0, 0, 1}
	}

	// ICMPv6 NA: type 136, flags solicited|override, target, TLLA option
	na := make([]byte, 32)
	na[0] = icmp6NeighAdv
	na[4] = flags
	copy(na[8:24], targetIP[:])
	na[24] = ndOptTargetLLA
	na[25] = 1 // length in units of 8 bytes
	copy(na[26:32], ourMAC[:])

	// A solicitation may have no option and be shorter than the answer. If it also ends
	// where its buffer does, the answer starts earlier: nothing of the solicitation is
	// needed any more.
	l3 = min(l3, len(buf)-IPv6HeaderLen-len(na))

	// IPv6 header: src = our target address, dst = solicitor, hop 255
	ip := buf[l3 : l3+IPv6HeaderLen]
	ip[0], ip[1], ip[2], ip[3] = 0x60, 0, 0, 0
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(na)))
	ip[6] = protoICMPv6
	ip[7] = 255
	copy(ip[8:24], targetIP[:])
	copy(ip[24:40], dstIP[:])
	copy(buf[l3+IPv6HeaderLen:l3+IPv6HeaderLen+len(na)], na)
	putICMP6Checksum(ip, buf[l3+IPv6HeaderLen:l3+IPv6HeaderLen+len(na)])

	// L2: to solicitor, from us, IPv6 ethertype (VLAN-aware)
	l2 := NewAdjacency(dstMAC, ourMAC, e.vlan, e.port)
	l2.setL2EtherType(EtherTypeIPv6)
	newOff := l3 - int(l2.L2Len)
	copy(buf[newOff:l3], l2.L2[:l2.L2Len])
	m.Length = uint16(IPv6HeaderLen + len(na) + int(l2.L2Len))
	m.DataOff = uint16(newOff)
	m.L3Off = uint16(l2.L2Len)
	m.OutputIf = e.port
	dp.Nd.AdvSent++
	return true
}

// ip6-nd resolution: solicit unresolved next hops, drop pending.
func (dp *Dataplane) ndPendingOne(adj *Adjacency) {
	if adj.NextHop6 == (IP6{}) {
		return
	}
	nowN := dp.now().UnixNano()
	if nowN-adj.lastArpReq < int64(arpRetryEvery) {
		return
	}
	adj.lastArpReq = nowN
	dp.sendNS(adj.IfID, adj.NextHop6)
}

// ndRefreshPerSec bounds how many advertisements one replica may hand to its
// peers each second. ARP replies refused by the learn cap (arpLearn) draw on
// the same budget, so the refresh queue sees one ceiling per replica whatever
// the family.
//
// Sized against the legitimate load, which is one hand-off per neighbour
// resolution -- a router resolving its whole segment does tens, not thousands.
// Anything above this is a flood, and the point of the ceiling is that the
// create-capable learns in the same queue keep flowing while it is happening.
const ndRefreshPerSec = 256

// ndRefreshDue reports whether this replica may publish another advertisement
// to its peers, and counts the refusals so a flood is visible rather than
// merely survived. Called from the replica's own goroutine; no locking.
func (dp *Dataplane) ndRefreshDue() bool {
	sec := dp.now().Unix()
	if sec != dp.ndRefreshSec {
		dp.ndRefreshSec, dp.ndRefreshN = sec, 0
	}
	if dp.ndRefreshN >= ndRefreshPerSec {
		dp.Nd.RefreshThrottled++
		return false
	}
	dp.ndRefreshN++
	return true
}

// sendNS builds and transmits a neighbor solicitation for targetIP.
func (dp *Dataplane) sendNS(ifID uint16, targetIP IP6) {
	id, ok := dp.Pool.Alloc()
	if !ok {
		return
	}
	e := dp.ifs.entries[ifID]
	ourMAC := dp.ifMAC(ifID)
	srcIP := e.srcAddr6For(targetIP)
	if dp.hasVRRP {
		// The owner of a virtual address asks from it with the virtual MAC
		// (RFC 9568 8.2.2). A solicitation from an address of the router's
		// own keeps the interface MAC: the two belong together whichever
		// router is Active.
		ourMAC, _ = dp.vrrpMAC6(ifID, srcIP, ourMAC)
	}
	dstIP := solicitedNodeMcast(targetIP)
	dstMAC := [6]byte{0x33, 0x33, dstIP[12], dstIP[13], dstIP[14], dstIP[15]}

	ns := make([]byte, 32)
	ns[0] = icmp6NeighSol
	copy(ns[8:24], targetIP[:])
	ns[24] = ndOptSourceLLA
	ns[25] = 1
	copy(ns[26:32], ourMAC[:])

	buf := dp.Pool.Data(id)
	off := Headroom
	l2 := NewAdjacency(dstMAC, ourMAC, e.vlan, e.port)
	l2.setL2EtherType(EtherTypeIPv6)
	copy(buf[off:], l2.L2[:l2.L2Len])
	l3 := off + int(l2.L2Len)
	ip := buf[l3 : l3+IPv6HeaderLen]
	ip[0], ip[1], ip[2], ip[3] = 0x60, 0, 0, 0 // recycled buffers: zero flow label
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(ns)))
	ip[6] = protoICMPv6
	ip[7] = 255
	copy(ip[8:24], srcIP[:])
	copy(ip[24:40], dstIP[:])
	copy(buf[l3+IPv6HeaderLen:], ns)
	putICMP6Checksum(ip, buf[l3+IPv6HeaderLen:l3+IPv6HeaderLen+len(ns)])

	m := dp.Pool.Meta(id)
	m.Reset(uint16(off), uint16(int(l2.L2Len)+IPv6HeaderLen+len(ns)), 0)
	m.L3Off = uint16(l2.L2Len)
	dp.Nd.SolSent++
	if dp.isBVI(ifID) { // BVI solicitation: flood into the domain (multicast dst)
		m.OutputIf = ifID
		dp.injectTo(dp.bviLocalNode, id)
		return
	}
	m.OutputIf = e.port
	dp.injectToTx(id)
}

// putICMP6Checksum computes the ICMPv6 checksum over the RFC 2460
// pseudo-header (src, dst, upper-layer length, next header) plus the ICMP
// body, and writes it into the body's checksum field (bytes 2-3).
func putICMP6Checksum(ipHeader, icmp []byte) {
	icmp[2], icmp[3] = 0, 0
	var sum uint32
	for i := 8; i < 40; i += 2 { // src+dst addresses
		sum += uint32(binary.BigEndian.Uint16(ipHeader[i : i+2]))
	}
	sum += uint32(len(icmp)) // upper-layer length (fits 16 bits here)
	sum += protoICMPv6       // next header
	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	if len(icmp)&1 == 1 {
		sum += uint32(icmp[len(icmp)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(icmp[2:4], ^uint16(sum))
}

// NdStats mirrors ArpStats for observability.
type NdStats struct {
	SolSent    uint64
	AdvSent    uint64
	AdvLearned uint64
	SolLearned uint64
	NotForUs   uint64
	Malformed  uint64
	// AdvNoEntry counts neighbor advertisements THIS REPLICA could not use
	// because it holds no entry for the target (RFC 4861 §7.2.5).
	//
	// Read it per replica, not as an anomaly. Workers are shared-nothing, so on
	// an N-queue box the answer to a solicitation usually arrives on a worker
	// that did not send it, and that is a healthy resolution -- see
	// AdvHandedOn, which counts the subset that was passed to the peers, and
	// RefreshApplied on the receiving side, which counts the ones that landed.
	// AdvNoEntry rising while AdvHandedOn stays flat is the interesting case:
	// adverts for hosts nobody here asked about.
	AdvNoEntry uint64
	// AdvHandedOn counts advertisements this replica could not use and passed
	// to its peers, one of which had solicited it. The healthy multi-worker
	// resolution path.
	AdvHandedOn uint64
	// RefreshApplied counts advertisements handed over by ANOTHER replica that
	// this one was able to apply. Sums, across replicas, to the number of
	// cross-worker resolutions that completed.
	RefreshApplied uint64
	// RefreshThrottled counts hand-offs refused by the per-second ceiling
	// (ndRefreshPerSec). Nonzero means something on the segment is flooding
	// solicited advertisements (or ARP replies at an interface that is at its
	// learn cap): the ceiling is protecting the publish queue, and legitimate
	// resolution may be slowed while it lasts.
	RefreshThrottled uint64
	// LearnRefused is the ND half of the per-interface learn cap, sharing the
	// budget with Arp.LearnRefused (maxLearnedPerIf).
	LearnRefused uint64
	// PinOverruled is the ND half of Arp.PinOverruled -- an advertisement or
	// solicitation that tried to move a pinned entry.
	PinOverruled uint64
	// AddrConflict is the ND half of Arp.AddrConflict: a solicitation sent
	// FROM one of our addresses, or an advertisement FOR one, carrying a MAC
	// that is not ours.
	AddrConflict uint64
}

// SendUnsolicitedNA announces each of an interface's addresses (the v6
// equivalent of gratuitous ARP), so peers learn us without waiting.
func (dp *Dataplane) SendUnsolicitedNA(ifID uint16) {
	for _, ip := range dp.ifs.entries[ifID].addrs6 {
		dp.AnnounceAddr6(ifID, ip)
	}
}

// AnnounceAddr6 sends one unsolicited neighbor advertisement, with the
// override flag, for an address of the interface's own. See AnnounceAddr4.
func (dp *Dataplane) AnnounceAddr6(ifID uint16, ip IP6) {
	e := dp.ifs.entries[ifID]
	if e.vrrp.group6(ip) != nil || !slices.Contains(e.addrs6, ip) || !dp.hasLink(ifID) {
		return
	}
	port, sends := dp.announcePort(ifID)
	if !sends {
		return
	}
	id, ok := dp.Pool.Alloc()
	if !ok {
		return
	}
	ourMAC := dp.ifMAC(ifID)
	dstIP := IP6{0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	dstMAC := [6]byte{0x33, 0x33, 0, 0, 0, 1}
	na := make([]byte, 32)
	na[0] = icmp6NeighAdv
	na[4] = naFlagOverride
	copy(na[8:24], ip[:])
	na[24] = ndOptTargetLLA
	na[25] = 1
	copy(na[26:32], ourMAC[:])
	buf := dp.Pool.Data(id)
	off := Headroom
	l2 := NewAdjacency(dstMAC, ourMAC, e.vlan, e.port)
	l2.setL2EtherType(EtherTypeIPv6)
	copy(buf[off:], l2.L2[:l2.L2Len])
	l3 := off + int(l2.L2Len)
	iph := buf[l3 : l3+IPv6HeaderLen]
	iph[0], iph[1], iph[2], iph[3] = 0x60, 0, 0, 0
	binary.BigEndian.PutUint16(iph[4:6], uint16(len(na)))
	iph[6] = protoICMPv6
	iph[7] = 255
	copy(iph[8:24], ip[:])
	copy(iph[24:40], dstIP[:])
	copy(buf[l3+IPv6HeaderLen:], na)
	putICMP6Checksum(iph, buf[l3+IPv6HeaderLen:l3+IPv6HeaderLen+len(na)])
	m := dp.Pool.Meta(id)
	m.Reset(uint16(off), uint16(int(l2.L2Len)+IPv6HeaderLen+len(na)), 0)
	m.L3Off = uint16(l2.L2Len)
	if dp.isBVI(ifID) { // from a BVI: flood into its bridge domain
		m.OutputIf = ifID
		dp.injectTo(dp.bviLocalNode, id)
		return
	}
	m.OutputIf = port
	dp.injectToTx(id)
}

var _ = time.Second // keep time import if trimmed elsewhere
