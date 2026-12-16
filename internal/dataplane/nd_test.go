package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

// mkV6 builds an Ethernet+IPv6 packet with an arbitrary next-header body.
func mkV6(vlan uint16, src, dst IP6, nextHdr byte, body []byte, hop byte) []byte {
	l2 := EthHeaderLen
	if vlan != 0 {
		l2 += VlanTagLen
	}
	p := make([]byte, l2+IPv6HeaderLen+len(body))
	copy(p[0:6], []byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	copy(p[6:12], []byte{0x02, 0xee, 0, 0, 0, 0x02})
	n := 12
	if vlan != 0 {
		p[n], p[n+1] = 0x81, 0x00
		binary.BigEndian.PutUint16(p[n+2:n+4], vlan)
		n += 4
	}
	binary.BigEndian.PutUint16(p[n:n+2], EtherTypeIPv6)
	h := p[l2 : l2+IPv6HeaderLen]
	h[0] = 0x60
	binary.BigEndian.PutUint16(h[4:6], uint16(len(body)))
	h[6] = nextHdr
	h[7] = hop
	copy(h[8:24], src[:])
	copy(h[24:40], dst[:])
	copy(p[l2+IPv6HeaderLen:], body)
	if nextHdr == protoICMPv6 {
		putICMP6Checksum(h, p[l2+IPv6HeaderLen:])
	}
	if dst[0] == 0xff { // a group goes to the group's MAC, as a host sends it
		p[0], p[1] = 0x33, 0x33
		copy(p[2:6], dst[12:16])
	}
	return p
}

func mkNS(vlan uint16, src, target IP6, srcMAC [6]byte) []byte {
	body := make([]byte, 32)
	body[0] = icmp6NeighSol
	copy(body[8:24], target[:])
	body[24] = ndOptSourceLLA
	body[25] = 1
	copy(body[26:32], srcMAC[:])
	return mkV6(vlan, src, solicitedNodeMcast(target), protoICMPv6, body, 255)
}

func mkNA(vlan uint16, target IP6, tgtMAC [6]byte, dst IP6) []byte {
	return mkNAFlags(vlan, target, tgtMAC, dst, naFlagSolicited|naFlagOverride)
}

// mkNAFlags builds an advertisement with explicit flags. The Solicited bit is
// what tells a replica the advert may be answering another worker, so tests
// that care about the hand-off path have to set it deliberately.
func mkNAFlags(vlan uint16, target IP6, tgtMAC [6]byte, dst IP6, flags byte) []byte {
	body := make([]byte, 32)
	body[0] = icmp6NeighAdv
	body[4] = flags
	copy(body[8:24], target[:])
	body[24] = ndOptTargetLLA
	body[25] = 1
	copy(body[26:32], tgtMAC[:])
	return mkV6(vlan, target, dst, protoICMPv6, body, 255)
}

var (
	ourV6    = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01)
	peerV6   = ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02)
	dstV6    = ip6(0x30, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07)
	peer6MAC = [6]byte{0x02, 0xee, 0, 0, 0, 0x02}
)

func v6Rig(t *testing.T) *Dataplane {
	t.Helper()
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddRoute6(mask6(dstV6, 16), 16, peerV6, 0) // 3001::/16 via peer
	return dp
}

// TestNDReply: a solicitation for our address returns a correct
// advertisement with our MAC in the TLLA option, checksum valid.
func TestNDReply(t *testing.T) {
	dp := v6Rig(t)
	out, meta := inject(t, dp, 0, mkNS(0, peerV6, ourV6, peer6MAC))
	if out == nil {
		t.Fatalf("no advertisement (nd %+v)", dp.Nd)
	}
	if meta.OutputIf != 0 || binary.BigEndian.Uint16(out[12:14]) != EtherTypeIPv6 {
		t.Fatalf("bad NA L2: %x", out[:14])
	}
	icmp := out[EthHeaderLen+IPv6HeaderLen:]
	if icmp[0] != icmp6NeighAdv {
		t.Fatalf("not an NA: type %d", icmp[0])
	}
	// TLLA option carries our MAC
	if [6]byte(icmp[26:32]) != [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01} {
		t.Fatalf("TLLA mac %x", icmp[26:32])
	}
	// checksum must validate (recompute over pseudo-header, expect 0xffff)
	ipHdr := out[EthHeaderLen : EthHeaderLen+IPv6HeaderLen]
	if !icmp6ChecksumValid(ipHdr, icmp) {
		t.Fatal("NA checksum invalid")
	}
	if dp.Nd.AdvSent != 1 || dp.Nd.SolLearned != 1 {
		t.Fatalf("nd stats %+v", dp.Nd)
	}
	if nb, ok := dp.LookupNeighbor6(0, peerV6); !ok || nb.MAC != peer6MAC {
		t.Fatal("solicitor not learned")
	}
}

func icmp6ChecksumValid(ipHdr, icmp []byte) bool {
	var sum uint32
	for i := 8; i < 40; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ipHdr[i : i+2]))
	}
	sum += uint32(len(icmp)) + protoICMPv6
	for i := 0; i+1 < len(icmp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(icmp[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum) == 0xffff
}

// TestNDResolutionLifecycle: routed v6 packet -> NS emitted + drop -> NA
// arrives -> adjacency resolves -> forwards with the learned MAC.
func TestNDResolutionLifecycle(t *testing.T) {
	dp := v6Rig(t)
	pkt := mkV6(0, peerV6, dstV6, 17 /*UDP*/, make([]byte, 8), 64)

	out, _ := inject(t, dp, 0, pkt)
	if dp.Drops[ErrArpPending] != 0 {
		t.Fatalf("packet should be PARKED awaiting ND, not dropped: drops %v", dp.Drops)
	}
	// the tx during this inject is the NS, targeting the peer
	if out == nil || binary.BigEndian.Uint16(out[12:14]) != EtherTypeIPv6 {
		t.Fatalf("no NS emitted: %x", out)
	}
	icmp := out[EthHeaderLen+IPv6HeaderLen:]
	if icmp[0] != icmp6NeighSol || [16]byte(icmp[8:24]) != peerV6 {
		t.Fatalf("NS target wrong: %x", icmp[8:24])
	}
	// NS goes to the solicited-node multicast, L2 33:33:ff:xx:xx:xx
	if out[0] != 0x33 || out[1] != 0x33 || out[2] != 0xff {
		t.Fatalf("NS not to solicited-node mcast: %x", out[0:6])
	}
	if dp.Nd.SolSent != 1 {
		t.Fatalf("nd %+v", dp.Nd)
	}

	// the advertisement arrives
	inject(t, dp, 0, mkNA(0, peerV6, peer6MAC, ourV6))
	if nb, ok := dp.LookupNeighbor6(0, peerV6); !ok || nb.State != NeighborReachable {
		t.Fatal("peer not reachable after NA")
	}

	// now the packet forwards with the learned MAC and hop-1
	out, meta := inject(t, dp, 0, pkt)
	if out == nil {
		t.Fatalf("still not forwarded: drops %v", dp.Drops)
	}
	if string(out[0:6]) != string(peer6MAC[:]) {
		t.Fatalf("egress MAC %x, want %x", out[0:6], peer6MAC)
	}
	if meta.OutputIf != 0 || out[EthHeaderLen+7] != 63 {
		t.Fatal("v6 packet not rewritten (hop limit)")
	}
}

// TestGlean6: connected route -> on-link host triggers ND for the dest and
// a /128 host route.
func TestGlean6(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0) // 2001:db8::/64 connected

	onlink := ourV6
	onlink[15] = 0x55
	pkt := mkV6(0, peerV6, onlink, 17, make([]byte, 8), 64)
	out, _ := inject(t, dp, 0, pkt)
	if dp.Drops[ErrArpPending] != 0 {
		t.Fatalf("packet should be PARKED awaiting glean ND, not dropped: drops %v", dp.Drops)
	}
	if out == nil || out[EthHeaderLen+IPv6HeaderLen] != icmp6NeighSol {
		t.Fatal("no NS for glean")
	}
	if tgt := IP6(out[EthHeaderLen+IPv6HeaderLen+8 : EthHeaderLen+IPv6HeaderLen+24]); tgt != onlink {
		t.Fatalf("glean NS target %x, want the packet dst %x", tgt, onlink)
	}
	if adj := dp.v6Fibs[0].Lookup(&onlink); adj == 0 || dp.Adj[adj].Kind != AdjNexthop {
		t.Fatal("/128 host route not installed")
	}
	// resolve + forward
	hostMAC := [6]byte{0x02, 0xaa, 0, 0, 0, 0x55}
	inject(t, dp, 0, mkNA(0, onlink, hostMAC, ourV6))
	out, _ = inject(t, dp, 0, pkt)
	if out == nil || string(out[0:6]) != string(hostMAC[:]) {
		t.Fatalf("glean host not forwarded: drops %v", dp.Drops)
	}
}

// TestDualStack: one interface forwards both families independently.
func TestDualStack(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	// IPv4
	dp.SetInterfaceAddr(0, 0x0a020001)
	v4mac := [6]byte{0x02, 0x44, 0, 0, 0, 0x02}
	dp.AddNeighborStatic(0, 0x0a020002, v4mac)
	dp.AddRouteV4(0x01000000, 16, 0x0a020002, 0)
	// IPv6
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddNeighbor6Static(0, peerV6, peer6MAC)
	dp.AddRoute6(mask6(dstV6, 16), 16, peerV6, 0)

	out4, _ := inject(t, dp, 0, mkVlanPacket(0, 0x01000007))
	if out4 == nil || string(out4[0:6]) != string(v4mac[:]) ||
		binary.BigEndian.Uint16(out4[12:14]) != EtherTypeIPv4 {
		t.Fatalf("v4 forwarding broken in dual stack: %x", out4)
	}
	out6, _ := inject(t, dp, 0, mkV6(0, peerV6, dstV6, 17, make([]byte, 8), 64))
	if out6 == nil || string(out6[0:6]) != string(peer6MAC[:]) ||
		binary.BigEndian.Uint16(out6[12:14]) != EtherTypeIPv6 {
		t.Fatalf("v6 forwarding broken in dual stack: %x", out6)
	}
}

// TestNdPendingParkAndRelease: the v6 twin of TestArpPendingParkAndRelease —
// packets to an unresolved v6 next hop PARK on the adjacency and are released
// through ip6-rewrite when the NA lands; overflow beyond adjPendCap drops.
func TestNdPendingParkAndRelease(t *testing.T) {
	dp := v6Rig(t)
	pkt := mkV6(0, ourV6, dstV6, 17 /*UDP*/, make([]byte, 8), 64)

	var dataTx int
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		// count forwarded data packets: IPv6 UDP (the NS solicitations are ICMPv6)
		if binary.BigEndian.Uint16(b[12:14]) == EtherTypeIPv6 && b[EthHeaderLen+6] == 17 {
			dataTx++
		}
	}
	send := func(n int) {
		for i := 0; i < n; i++ {
			id, ok := dp.Pool.Alloc()
			if !ok {
				t.Fatal("pool exhausted")
			}
			copy(dp.Pool.Data(id)[Headroom:], pkt)
			dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
			f := dp.GetFrame()
			f.Buffers[0] = id
			f.N = 1
			dp.SendFrame(dp.EthernetInput, f)
			dp.RunPending()
		}
	}

	send(adjPendCap + 2) // fills the queue, 2 overflow
	if dataTx != 0 {
		t.Fatalf("parked packets transmitted early: %d", dataTx)
	}
	if dp.Drops[ErrArpPending] != 2 {
		t.Fatalf("overflow drops=%d, want 2", dp.Drops[ErrArpPending])
	}

	// the NA arrives: every parked packet forwards (sent by hand; inject()
	// would replace the counting TxHook).
	na := mkNA(0, peerV6, peer6MAC, ourV6)
	id, ok := dp.Pool.Alloc()
	if !ok {
		t.Fatal("pool exhausted")
	}
	copy(dp.Pool.Data(id)[Headroom:], na)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(na)), 0)
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()

	if dataTx != adjPendCap {
		t.Fatalf("released %d packets, want %d", dataTx, adjPendCap)
	}
	dp.TxHook = nil
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak: %d != %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// TestNdPendingSweep: v6 parked packets whose ND never resolves are freed by
// the NeighborTick6 sweep and counted.
func TestNdPendingSweep(t *testing.T) {
	dp := v6Rig(t)
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	pkt := mkV6(0, ourV6, dstV6, 17, make([]byte, 8), 64)
	inject(t, dp, 0, pkt) // parks
	if dp.Drops[ErrArpPending] != 0 {
		t.Fatalf("parked packet dropped early: %v", dp.Drops)
	}
	now = now.Add(5 * time.Second) // > pendSweepAfter
	dp.NeighborTick6(now)
	if dp.Drops[ErrArpPending] != 1 {
		t.Fatalf("sweep did not free the parked packet: %v", dp.Drops)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak after sweep")
	}
}

// TestResetAfterPanicClearsParked: the panic-recovery reclaim must clear every
// parked queue — ResetToFull returns those ids to the pool, and a later
// resolution releasing them would double-own buffers.
func TestResetAfterPanicClearsParked(t *testing.T) {
	dp := v6Rig(t)
	pkt := mkV6(0, ourV6, dstV6, 17, make([]byte, 8), 64)
	inject(t, dp, 0, pkt) // parks one packet
	dp.ResetAfterPanic()
	for i := range dp.Adj {
		if len(dp.Adj[i].pending) != 0 {
			t.Fatalf("adjacency %d still holds parked packets after reset", i)
		}
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("pool not fully reclaimed")
	}
	// a late NA must not resurrect anything
	inject(t, dp, 0, mkNA(0, peerV6, peer6MAC, ourV6))
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("late resolution disturbed the pool")
	}
}

// puntRecorder captures what the Linux Control Plane seam hands to a TAP.
type puntRecorder struct {
	ifID   uint16
	frames [][]byte
}

func (p *puntRecorder) PuntFrame(ifID uint16, frame []byte) {
	p.ifID = ifID
	p.frames = append(p.frames, append([]byte(nil), frame...))
}

// TestNDPuntedOnLCPInterface: on a linux-cp interface the TAP owns neighbor
// discovery, exactly as it owns ARP.
//
// The advertisement is the half that matters and the half that was missing. A
// solicitation arrives at the solicited-node multicast address, which ip6-input
// punts as link-local — but the ANSWER to it is unicast to the router's global
// address, which is not link-scoped, so it reached the ND node and was consumed
// there. The daemon on the TAP never saw it, its neighbor stayed INCOMPLETE, and
// no IPv6 session over linux-cp could be established at all: found by lab 418,
// where FRR could not bring up a single IPv6 BGP peer.
func TestNDPuntedOnLCPInterface(t *testing.T) {
	dp := v6Rig(t)
	rec := &puntRecorder{}
	dp.SetPuntSink(rec)
	dp.SetInterfaceLCP(0, true)

	// The peer answers our solicitation, unicast to our global address.
	out, _ := inject(t, dp, 0, mkNA(0, peerV6, peer6MAC, ourV6))
	if out != nil {
		t.Fatal("an lcp interface must not act on an advertisement itself")
	}
	if len(rec.frames) != 1 || rec.ifID != 0 {
		t.Fatalf("the advertisement was not punted to the TAP (%d frames)", len(rec.frames))
	}
	if got := rec.frames[0][EthHeaderLen+IPv6HeaderLen]; got != icmp6NeighAdv {
		t.Fatalf("punted frame is not the advertisement (icmp type %d)", got)
	}
	// It was punted, and it was ALSO learned: the glean (TestNDGleanOnLinuxCP).
	// This test used to insist the dataplane learn nothing on an lcp interface,
	// leaving the neighbor table to the kernel's netlink mirror. That is the
	// rule ARP dropped in bae65d1, for the reason the rig then hit in IPv6: the
	// kernel mirror only holds neighbors the kernel itself talked to.
	if nb, ok := dp.LookupNeighbor6(0, peerV6); !ok || nb.MAC != peer6MAC {
		t.Fatal("the advertisement was punted without being gleaned")
	}

	// A solicitation for our address is punted too, and answered by Linux.
	rec.frames = nil
	out, _ = inject(t, dp, 0, mkNS(0, peerV6, ourV6, peer6MAC))
	if out != nil {
		t.Fatal("an lcp interface must not answer a solicitation itself")
	}
	if len(rec.frames) != 1 {
		t.Fatalf("the solicitation was not punted (%d frames)", len(rec.frames))
	}
}

// --- tagged ND on a routed subinterface -------------------------------------
//
// The twin of TestArpTagged that never existed. Every ND test in this file
// injects on port 0 untagged, and the only tagged ND anywhere lands in a BRIDGE
// domain (irb_nd_test.go), which is the EthNextL2 branch — not the routed
// subinterface branch. So the path a VLAN-trunked router actually uses for
// neighbour discovery had no coverage at all, in either family for AF_XDP and
// in neither family here.

// A solicitation and an advertisement arriving TAGGED must be attributed to the
// subinterface that owns the VID, and the reply must go back out tagged.
func TestNdTagged(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	sub := dp.AddInterface(0, 2154)
	dp.SetInterfaceAddr6(sub, ourV6)

	// A solicitation for our address on the subinterface.
	out, meta := inject(t, dp, 0, mkNS(2154, peerV6, ourV6, peer6MAC))
	if out == nil {
		t.Fatalf("no advertisement for a tagged solicitation (nd %+v, drops %v)", dp.Nd, dp.Drops)
	}
	if meta.InputIf != sub {
		t.Fatalf("tagged NS classified to interface %d, want the subinterface %d", meta.InputIf, sub)
	}
	if binary.BigEndian.Uint16(out[12:14]) != EtherTypeVlan ||
		binary.BigEndian.Uint16(out[14:16])&0xfff != 2154 ||
		binary.BigEndian.Uint16(out[16:18]) != EtherTypeIPv6 {
		t.Fatalf("advertisement not tagged for vlan 2154: %x", out[:20])
	}
	// The solicitor is learned, and on the SUBINTERFACE — this is the key the
	// route-backed adjacency will look itself up under.
	if nb, ok := dp.LookupNeighbor6(sub, peerV6); !ok || nb.MAC != peer6MAC {
		t.Fatalf("solicitor not learned on the subinterface (nd %+v)", dp.Nd)
	}
	if _, ok := dp.LookupNeighbor6(0, peerV6); ok {
		t.Fatal("solicitor also learned on the PARENT port: two entries for one neighbour")
	}
}

// The full resolution cycle on a subinterface: a packet parks, an NS goes out
// tagged, the tagged advertisement resolves the entry, and the packet forwards.
// This is the physical lab's scenario minus the driver.
func TestNdTaggedResolutionLifecycle(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	sub := dp.AddInterface(0, 2154)
	dp.SetInterfaceAddr6(sub, ourV6)
	dp.AddRoute6(mask6(dstV6, 16), 16, peerV6, sub)

	pkt := mkV6(2154, peerV6, dstV6, 17 /*UDP*/, make([]byte, 8), 64)
	out, _ := inject(t, dp, 0, pkt)
	if out == nil || out[EthHeaderLen+VlanTagLen+IPv6HeaderLen] != icmp6NeighSol {
		t.Fatalf("no solicitation emitted for the tagged next hop: %x", out)
	}
	if binary.BigEndian.Uint16(out[14:16])&0xfff != 2154 {
		t.Fatalf("solicitation not tagged for vlan 2154: %x", out[:20])
	}

	// The advertisement arrives tagged and must resolve the subinterface entry.
	inject(t, dp, 0, mkNA(2154, peerV6, peer6MAC, ourV6))
	if dp.Nd.AdvNoEntry != 0 {
		t.Fatalf("the advertisement found no entry to refresh (nd %+v): the entry the "+
			"solicitation created is keyed on a different interface", dp.Nd)
	}
	nb, ok := dp.LookupNeighbor6(sub, peerV6)
	if !ok || nb.State != NeighborReachable {
		t.Fatalf("peer not reachable on the subinterface after a tagged NA (nd %+v)", dp.Nd)
	}

	out, _ = inject(t, dp, 0, pkt)
	if out == nil {
		t.Fatalf("still not forwarded after resolution: drops %v", dp.Drops)
	}
	if string(out[0:6]) != string(peer6MAC[:]) {
		t.Fatalf("egress MAC %x, want the learned %x", out[0:6], peer6MAC)
	}
}

// The bug itself, as a unit: the SAME advertisement arriving UNTAGGED.
//
// This is what an AF_XDP port hands the graph when the NIC has rx-vlan-offload
// on — the tag is stripped in hardware and there is no way to recover it, so a
// frame that belongs to the subinterface is attributed to the parent port. The
// symptom is not a drop, which is why nothing caught it: the neighbour is
// learned, just under a key nothing looks up, and the subinterface's adjacency
// waits for ever.
func TestNdUntaggedArrivalMisattributesToParent(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr6(0, ourV6) // the parent port is a real interface too
	sub := dp.AddInterface(0, 2154)
	dp.SetInterfaceAddr6(sub, ourV6)

	inject(t, dp, 0, mkNS(0, peerV6, ourV6, peer6MAC)) // tag stripped by the NIC

	_, onSub := dp.LookupNeighbor6(sub, peerV6)
	_, onParent := dp.LookupNeighbor6(0, peerV6)
	if onSub {
		t.Fatal("an untagged frame resolved the subinterface: the classifier " +
			"recovered a VID from somewhere, and this test no longer describes the bug")
	}
	if !onParent {
		t.Fatalf("expected the parent-port misattribution, got neither entry (nd %+v)", dp.Nd)
	}
	// Documented so the fix has something to point at: nothing here is a drop
	// or an error counter. The box looks healthy.
	if dp.Drops[ErrNoInterface] != 0 {
		t.Fatalf("unexpectedly counted as a drop (%v) — if this now errors, the "+
			"failure became visible and the enforcement in internal/afxdp may be "+
			"redundant", dp.Drops)
	}
}

// --- neighbour discovery across worker replicas -----------------------------
//
// Each worker owns one RX queue and its own shared-nothing Dataplane. A frame
// reaches exactly the replica whose queue RSS hashed it, and what that replica
// learns is fanned to the others by the runner (NeighborPublish ->
// ApplyNeighborEvent, simulated inline here as dyn_neighbor_test.go does).
//
// That model has a hole on the IPv6 side that IPv4 does not share. The
// incomplete entry for a next hop is created by the host-stack glean on WORKER
// ZERO alone (Runner.ResolveEgressInTable is an execWorker0 round-trip), but
// the advertisement answering its solicitation comes back on whatever queue the
// NIC picked. On that replica processND takes the icmp6NeighAdv branch, which
// may only REFRESH -- RFC 4861 7.2.5, an advertisement must never create -- so
// it counts AdvNoEntry, drops the advertisement, and never publishes. Worker
// zero is not told, and its entry stays incomplete for ever.
//
// The rule is right for one node; the code applies it per REPLICA, and "no
// entry on this replica" is not "no entry on this node".
//
// IPv4 is immune by accident: there is no arpRefresh, so an ARP reply on a
// replica that has never heard of the address creates and publishes it
// (arp.go -> neighborUpdate). That asymmetry is why the physical box showed a
// link-local neighbour reachable (learned from the peer's SOLICITATION, which
// is create-capable) beside a global one stuck incomplete (which needed the
// ADVERTISEMENT).
func TestNdAdvertisementOnAnotherWorkerStillResolves(t *testing.T) {
	clk := time.Unix(1000, 0)
	newRep := func() *Dataplane {
		dp := NewForwarder(Config{Routes: -1, Outputs: 1})
		dp.Clock = func() time.Time { return clk }
		dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
		dp.SetInterfaceAddr6(0, ourV6)
		dp.AddConnected6(mask6(ourV6, 64), 64, 0)
		return dp
	}
	w0, w1 := newRep(), newRep()
	// Simulate the runner's fan-out, as dyn_neighbor_test.go does.
	var events []NeighborEvent
	w0.NeighborPublish = func(ev NeighborEvent) { events = append(events, ev) }
	w1.NeighborPublish = func(ev NeighborEvent) { events = append(events, ev) }
	fanout := func(to ...*Dataplane) {
		for _, ev := range events {
			for _, o := range to {
				o.ApplyNeighborEvent(ev)
			}
		}
		events = nil
	}

	// Worker 0 resolves the next hop the way the host stack's glean does: a
	// packet to an on-link address creates the incomplete entry, installs the
	// /128 host route and sends the solicitation. (ProbeNeighbor6 only sends;
	// it deliberately creates nothing.)
	inject(t, w0, 0, mkV6(0, ourV6, peerV6, 17 /*UDP*/, make([]byte, 8), 64))
	nb0, ok := w0.LookupNeighbor6(0, peerV6)
	if !ok {
		t.Fatalf("worker 0 did not glean an entry for the on-link peer (nd %+v)", w0.Nd)
	}
	if nb0.State != NeighborIncomplete {
		t.Fatalf("gleaned entry is %v, want incomplete", nb0.State)
	}
	if w0.Nd.SolSent == 0 {
		t.Fatalf("worker 0 gleaned but never solicited (nd %+v)", w0.Nd)
	}
	fanout(w1)

	// The advertisement comes back on a different queue, so a different replica.
	inject(t, w1, 0, mkNA(0, peerV6, peer6MAC, ourV6))
	fanout(w0)

	nb, ok := w0.LookupNeighbor6(0, peerV6)
	if !ok || nb.State != NeighborReachable {
		t.Fatalf("worker 0 solicited and never learned the answer: its entry is %v "+
			"while worker 1 saw the advertisement (w1 nd %+v, w0 nd %+v). "+
			"The next hop stays unresolved for ever and the session never comes up",
			nb, w1.Nd, w0.Nd)
	}
	if nb.MAC != peer6MAC {
		t.Fatalf("worker 0 has MAC %x, want %x", nb.MAC, peer6MAC)
	}
}

// The other half of the same rule: publishing an unusable advertisement must
// not turn it into a way to CREATE entries. RFC 4861 §7.2.5 says an
// advertisement for an address we hold no entry for is discarded, and that has
// to stay true of the node, not just of the replica that received it --
// otherwise any host on the segment could populate every worker's neighbour
// table by shouting advertisements for addresses nobody asked about.
func TestNdUnsolicitedAdvertisementCreatesNothingAnywhere(t *testing.T) {
	clk := time.Unix(1000, 0)
	newRep := func() *Dataplane {
		dp := NewForwarder(Config{Routes: -1, Outputs: 1})
		dp.Clock = func() time.Time { return clk }
		dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
		dp.SetInterfaceAddr6(0, ourV6)
		dp.AddConnected6(mask6(ourV6, 64), 64, 0)
		return dp
	}
	w0, w1 := newRep(), newRep()
	var events []NeighborEvent
	w1.NeighborPublish = func(ev NeighborEvent) { events = append(events, ev) }

	// Nobody solicited anything. A genuinely UNSOLICITED advertisement (S=0)
	// arrives on w1 for a peer no replica has ever heard of.
	inject(t, w1, 0, mkNAFlags(0, peerV6, [6]byte{0xde, 0xad, 0, 0, 0, 1}, ourV6, naFlagOverride))
	if len(events) != 0 {
		t.Fatalf("an unsolicited advertisement was handed to the peers: %+v", events)
	}
	// And a solicited one for an address nobody holds is handed on, but still
	// creates nothing when it lands.
	inject(t, w1, 0, mkNA(0, peerV6, [6]byte{0xde, 0xad, 0, 0, 0, 1}, ourV6))
	for _, ev := range events {
		if !ev.RefreshOnly {
			t.Fatalf("an unusable advertisement was published as a create: %+v", ev)
		}
		w0.ApplyNeighborEvent(ev)
	}
	for name, dp := range map[string]*Dataplane{"w0": w0, "w1": w1} {
		if _, ok := dp.LookupNeighbor6(0, peerV6); ok {
			t.Fatalf("%s created a neighbour from an unsolicited advertisement", name)
		}
	}
}

// A refresh-only event must not resurrect an entry that was withdrawn, and must
// not overwrite a static one. Both are the same guarantee from different sides:
// the event carries no more authority than the advertisement it came from.
func TestNdRefreshOnlyEventRespectsExistingPolicy(t *testing.T) {
	clk := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.Clock = func() time.Time { return clk }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)

	static := [6]byte{0x02, 0x11, 0x11, 0x11, 0x11, 0x11}
	dp.AddNeighbor6Static(0, peerV6, static)
	dp.ApplyNeighborEvent(NeighborEvent{
		IfID: 0, V6: true, IP6: peerV6, MAC: [6]byte{0xde, 0xad, 0, 0, 0, 1},
		State: NeighborReachable, Expires: clk.Add(time.Minute), RefreshOnly: true,
	})
	if nb, ok := dp.LookupNeighbor6(0, peerV6); !ok || nb.MAC != static {
		t.Fatalf("a refresh-only event moved a static neighbour: %+v", nb)
	}
}

// The hand-off is the one path that turns an unauthenticated packet from the
// segment into work on every replica, so it is bounded twice. Undefended, a
// measured 30k advertisements/s cost 96% of the publish queue and kept the
// session it exists to establish DOWN -- the flood is cheaper than the fix it
// defeats.
func TestNdHandOffIsGatedAndRateLimited(t *testing.T) {
	clk := time.Unix(1000, 0)
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.Clock = func() time.Time { return clk }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr6(0, ourV6)
	dp.AddConnected6(mask6(ourV6, 64), 64, 0)
	var published int
	dp.NeighborPublish = func(NeighborEvent) { published++ }

	// Unsolicited adverts are free: counted, never handed on.
	for i := 0; i < 1000; i++ {
		tgt := peerV6
		tgt[15] = byte(i)
		inject(t, dp, 0, mkNAFlags(0, tgt, [6]byte{0xde, 0xad, 0, 0, 0, 1}, ourV6, naFlagOverride))
	}
	if published != 0 {
		t.Fatalf("%d unsolicited adverts were handed to the peers", published)
	}
	// The sweep passes over our own address (::1) four times; an advert for
	// that is a conflict, counted as one, not an unknown target.
	if dp.Nd.AdvNoEntry != 996 || dp.Nd.AddrConflict != 4 {
		t.Fatalf("AdvNoEntry = %d, AddrConflict = %d, want 996 and 4: the flood must still be visible",
			dp.Nd.AdvNoEntry, dp.Nd.AddrConflict)
	}

	// Solicited adverts for unknown targets ARE handed on, but only up to the
	// per-second ceiling; the rest are refused and counted.
	for i := 0; i < ndRefreshPerSec*4; i++ {
		tgt := peerV6
		tgt[14], tgt[15] = byte(i>>8), byte(i)
		inject(t, dp, 0, mkNA(0, tgt, [6]byte{0xde, 0xad, 0, 0, 0, 1}, ourV6))
	}
	if published != ndRefreshPerSec {
		t.Fatalf("published %d hand-offs in one second, want the ceiling of %d",
			published, ndRefreshPerSec)
	}
	if dp.Nd.RefreshThrottled == 0 {
		t.Fatal("the ceiling refused hand-offs without counting them: a flood would be invisible")
	}
	if dp.Nd.AdvHandedOn != uint64(ndRefreshPerSec) {
		t.Fatalf("AdvHandedOn = %d, want %d", dp.Nd.AdvHandedOn, ndRefreshPerSec)
	}

	// The budget is per second, not for ever: the next second resolves again.
	clk = clk.Add(time.Second)
	before := published
	inject(t, dp, 0, mkNA(0, peerV6, [6]byte{0xde, 0xad, 0, 0, 0, 2}, ourV6))
	if published != before+1 {
		t.Fatal("the ceiling did not refill on the next second")
	}
}

// TestNDGleanOnLinuxCP is the IPv6 twin of TestArpGleanOnLinuxCP, found at an
// IX: a route server hands over routes whose next hop is a member the router
// has no session with, so the kernel behind the TAP never resolves it and its
// netlink mirror never carries it. Only the dataplane solicits it -- and the
// answer was punted to a kernel that never asked, which drops it, while the
// dataplane's own entry stayed incomplete: every IPv6 route learned through
// the route server blackholed. IPv4 worked, because ARP already gleaned.
//
// The answer must be learned AND still punted, whichever way it arrives: to
// the router's global address it reaches nd-input; to its link-local address
// ip6-input punts it as link-scoped before nd-input ever sees it.
func TestNDGleanOnLinuxCP(t *testing.T) {
	ourLL := ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x0d, 0x57, 0xff, 0xfe, 0xff, 0xff, 0x01)
	peerLL := ip6(0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0xee, 0, 0xff, 0xfe, 0, 0, 0x02)
	far := ip6(0x40, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09)
	for _, tc := range []struct {
		name         string
		nextHop, dst IP6 // the route's next hop; where its answer is addressed
		routeDst     IP6
	}{
		{"global next hop, answer to our global address", peerV6, ourV6, dstV6},
		{"link-local next hop, answer to our link-local", peerLL, ourLL, far},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := v6Rig(t) // 3001::/16 via peerV6
			dp.AddRoute6(mask6(far, 16), 16, peerLL, 0)
			rec := &puntRecorder{}
			dp.SetPuntSink(rec)
			dp.SetInterfaceLCP(0, true)

			// Traffic to the route parks on the incomplete adjacency and
			// sends the dataplane's own solicitation.
			out, _ := inject(t, dp, 0, mkV6(0, peerV6, tc.routeDst, 17, make([]byte, 8), 64))
			if out == nil || out[EthHeaderLen+6] != protoICMPv6 || out[EthHeaderLen+IPv6HeaderLen] != icmp6NeighSol {
				t.Fatalf("the parked packet drew no solicitation of its own (tx %x)", out)
			}
			rec.frames = nil

			inject(t, dp, 0, mkNA(0, tc.nextHop, peer6MAC, tc.dst))
			if len(rec.frames) != 1 {
				t.Fatalf("%d frames punted, want exactly 1: the kernel must still see its ND", len(rec.frames))
			}
			nb, ok := dp.LookupNeighbor6(0, tc.nextHop)
			if !ok || nb.MAC != peer6MAC {
				t.Fatalf("the advertisement was punted without being learned (neighbor %+v, ok %v): "+
					"the dataplane's own next hops can never resolve on an lcp interface", nb, ok)
			}
			ai := dp.v6Fibs[0].Lookup(&tc.routeDst)
			if ai == 0 || dp.Adj[ai].L2Len == 0 {
				t.Fatal("the route's adjacency is still unresolved after the glean")
			}
		})
	}

	// The glean keeps RFC 4861 §7.2.5: an advertisement nobody solicited
	// creates nothing, punted or not.
	t.Run("an unsolicited advertisement creates no entry", func(t *testing.T) {
		dp := v6Rig(t)
		rec := &puntRecorder{}
		dp.SetPuntSink(rec)
		dp.SetInterfaceLCP(0, true)
		stranger := ip6(0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77)
		inject(t, dp, 0, mkNAFlags(0, stranger, peer6MAC, ourV6, naFlagOverride))
		if _, ok := dp.LookupNeighbor6(0, stranger); ok {
			t.Fatal("an unsolicited advertisement minted a neighbor entry through the glean")
		}
		if len(rec.frames) != 1 {
			t.Fatalf("%d frames punted, want 1", len(rec.frames))
		}
	})
}
