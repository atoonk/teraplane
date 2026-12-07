package dataplane

import (
	"encoding/binary"
	"testing"
	"time"
)

// mkArp builds an Ethernet+ARP frame (optionally 802.1Q-tagged).
func mkArp(vlan uint16, op uint16, senderMAC [6]byte, senderIP uint32, targetIP uint32, dstMAC [6]byte) []byte {
	l2 := EthHeaderLen
	if vlan != 0 {
		l2 += VlanTagLen
	}
	p := make([]byte, l2+arpPktLen)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], senderMAC[:])
	n := 12
	if vlan != 0 {
		p[n], p[n+1] = 0x81, 0x00
		binary.BigEndian.PutUint16(p[n+2:n+4], vlan)
		n += 4
	}
	binary.BigEndian.PutUint16(p[n:n+2], etherTypeARP)
	a := p[l2:]
	binary.BigEndian.PutUint16(a[0:2], 1)
	binary.BigEndian.PutUint16(a[2:4], EtherTypeIPv4)
	a[4], a[5] = 6, 4
	binary.BigEndian.PutUint16(a[6:8], op)
	copy(a[8:14], senderMAC[:])
	binary.BigEndian.PutUint32(a[14:18], senderIP)
	binary.BigEndian.PutUint32(a[24:28], targetIP)
	return p
}

// arpTestRig: forwarder with port MAC + interface address configured, plus
// a route via an unresolved next hop. Fake clock.
func arpTestRig(t *testing.T) (dp *Dataplane, clock *time.Time) {
	t.Helper()
	dp = NewForwarder(Config{Routes: -1, Outputs: 1})
	now := time.Unix(1000, 0)
	dp.Clock = func() time.Time { return now }
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr(0, 0x0a020001)    // 10.2.0.1 on if 0
	dp.AddRouteVia(0x0100, 0x0a020002, 0) // 1.0/16 via 10.2.0.2
	return dp, &now
}

const peerIPTest = 0x0a020002

var peerMACTest = [6]byte{0x02, 0xee, 0x00, 0x00, 0x00, 0x02}

// TestArpReply: a request for our address comes back as a correct reply.
func TestArpReply(t *testing.T) {
	dp, _ := arpTestRig(t)
	req := mkArp(0, arpOpRequest, peerMACTest, peerIPTest, 0x0a020001, broadcastMAC)
	out, meta := inject(t, dp, 0, req)
	if out == nil {
		t.Fatalf("no reply emitted (stats %+v)", dp.Arp)
	}
	if meta.OutputIf != 0 {
		t.Fatalf("reply egress port = %d", meta.OutputIf)
	}
	// L2: to requester, from us, ARP ethertype
	if string(out[0:6]) != string(peerMACTest[:]) ||
		binary.BigEndian.Uint16(out[12:14]) != etherTypeARP {
		t.Fatalf("bad reply L2: %x", out[:14])
	}
	a := out[EthHeaderLen:]
	if binary.BigEndian.Uint16(a[6:8]) != arpOpReply ||
		binary.BigEndian.Uint32(a[14:18]) != 0x0a020001 || // sender = our IP
		binary.BigEndian.Uint32(a[24:28]) != peerIPTest { // target = requester
		t.Fatalf("bad reply body: %x", a)
	}
	if dp.Arp.RepliesSent != 1 || dp.Arp.RequestsLearned != 1 {
		t.Fatalf("stats %+v", dp.Arp)
	}
	// requester was learned as a neighbor
	if nb, ok := dp.LookupNeighbor(0, peerIPTest); !ok || nb.MAC != peerMACTest {
		t.Fatal("requester not learned")
	}
}

// TestArpResolutionLifecycle: route via unresolved next hop -> first packet
// dropped arp-pending + request emitted; reply arrives -> adjacency
// resolves -> next packet forwards with the learned MAC.
func TestArpResolutionLifecycle(t *testing.T) {
	dp, clock := arpTestRig(t)

	// packet to 1.0.x.x: next hop unresolved
	var txSeen [][]byte
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		txSeen = append(txSeen, append([]byte(nil), b...))
	}
	pkt := mkVlanPacket(0, 0x01000007) // dst 1.0.0.7
	id, _ := dp.Pool.Alloc()
	copy(dp.Pool.Data(id)[Headroom:], pkt)
	dp.Pool.Meta(id).Reset(Headroom, uint16(len(pkt)), 0)
	f := dp.GetFrame()
	f.Buffers[0] = id
	f.N = 1
	dp.SendFrame(dp.EthernetInput, f)
	dp.RunPending()

	if dp.Drops[ErrArpPending] != 0 {
		t.Fatalf("packet should be PARKED awaiting resolution, not dropped: drops %v", dp.Drops)
	}
	if len(txSeen) != 1 { // the ARP request went out instead
		t.Fatalf("expected 1 ARP request on tx, got %d", len(txSeen))
	}
	req := txSeen[0]
	if binary.BigEndian.Uint16(req[12:14]) != etherTypeARP ||
		string(req[0:6]) != string(broadcastMAC[:]) ||
		binary.BigEndian.Uint32(req[EthHeaderLen+24:EthHeaderLen+28]) != peerIPTest {
		t.Fatalf("bad ARP request: %x", req)
	}
	if dp.Arp.RequestsSent != 1 {
		t.Fatalf("stats %+v", dp.Arp)
	}

	// rate limit: another packet within a second must not send another request
	txSeen = nil
	out, _ := inject(t, dp, 0, pkt)
	if out != nil || dp.Arp.RequestsSent != 1 {
		t.Fatalf("rate limit failed: requests=%d", dp.Arp.RequestsSent)
	}
	// ...but after the retry interval it does
	*clock = clock.Add(2 * time.Second)
	inject(t, dp, 0, pkt)
	if dp.Arp.RequestsSent != 2 {
		t.Fatalf("no retry after interval: requests=%d", dp.Arp.RequestsSent)
	}

	// the reply arrives: neighbor learned, adjacency resolved
	reply := mkArp(0, arpOpReply, peerMACTest, peerIPTest, 0x0a020001,
		[6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	inject(t, dp, 0, reply)
	if nb, ok := dp.LookupNeighbor(0, peerIPTest); !ok || nb.State != NeighborReachable {
		t.Fatal("neighbor not reachable after reply")
	}

	// now the packet forwards, dst MAC = learned neighbor
	out, meta := inject(t, dp, 0, pkt)
	if out == nil {
		t.Fatalf("packet still not forwarded: drops %v", dp.Drops)
	}
	if string(out[0:6]) != string(peerMACTest[:]) {
		t.Fatalf("egress dst MAC %x, want learned %x", out[0:6], peerMACTest)
	}
	if meta.OutputIf != 0 || out[EthHeaderLen+8] != 63 {
		t.Fatal("forwarded packet not rewritten properly")
	}
}

// TestNeighborExpiry: dynamic entries age out; adjacency reverts to
// incomplete and resolution restarts. Static entries survive.
func TestNeighborExpiry(t *testing.T) {
	dp, clock := arpTestRig(t)
	reply := mkArp(0, arpOpReply, peerMACTest, peerIPTest, 0x0a020001,
		[6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	inject(t, dp, 0, reply)
	pkt := mkVlanPacket(0, 0x01000007)
	if out, _ := inject(t, dp, 0, pkt); out == nil {
		t.Fatal("not forwarding after resolution")
	}

	// static neighbor on another IP for comparison
	dp.AddNeighborStatic(0, 0x0a020099, [6]byte{9, 9, 9, 9, 9, 9})

	*clock = clock.Add(neighborTTL + time.Minute)
	dp.NeighborTick(*clock)

	// the route-backed entry reverts to incomplete (kept so re-resolution can
	// find its adjacencies) rather than being deleted.
	if nb, ok := dp.LookupNeighbor(0, peerIPTest); !ok || nb.State != NeighborIncomplete {
		t.Fatalf("dynamic neighbor should revert to incomplete on expiry: ok=%v nb=%+v", ok, nb)
	}
	if _, ok := dp.LookupNeighbor(0, 0x0a020099); !ok {
		t.Fatal("static neighbor expired")
	}
	// forwarding is pending again + a new request goes out (note: tx now
	// sees the ARP request, so distinguish by EtherType, not nil-ness)
	before := dp.Arp.RequestsSent
	if out, _ := inject(t, dp, 0, pkt); out != nil &&
		binary.BigEndian.Uint16(out[12:14]) != etherTypeARP {
		t.Fatal("forwarded with expired neighbor")
	}
	if dp.Arp.RequestsSent != before+1 { // the packet itself parks awaiting the reply
		t.Fatalf("resolution did not restart (reqs %d -> %d)", before, dp.Arp.RequestsSent)
	}
}

// TestStaticNeighborRoute: static neighbor pre-installed -> route is born
// resolved, first packet forwards immediately.
func TestStaticNeighborRoute(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr(0, 0x0a020001)
	dp.AddNeighborStatic(0, peerIPTest, peerMACTest)
	dp.AddRouteVia(0x0100, peerIPTest, 0)

	out, _ := inject(t, dp, 0, mkVlanPacket(0, 0x01000007))
	if out == nil {
		t.Fatalf("static-neighbor route did not forward: drops %v", dp.Drops)
	}
	if string(out[0:6]) != string(peerMACTest[:]) {
		t.Fatalf("dst MAC %x", out[0:6])
	}
	if dp.Arp.RequestsSent != 0 {
		t.Fatal("ARP requested despite static neighbor")
	}
}

// TestGratuitousArpUpdates: a GARP with a new MAC re-resolves adjacencies.
func TestGratuitousArpUpdates(t *testing.T) {
	dp, _ := arpTestRig(t)
	inject(t, dp, 0, mkArp(0, arpOpReply, peerMACTest, peerIPTest, 0x0a020001,
		[6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}))

	newMAC := [6]byte{0x02, 0xee, 0x00, 0x00, 0x00, 0x99}
	garp := mkArp(0, arpOpRequest, newMAC, peerIPTest, peerIPTest, broadcastMAC)
	inject(t, dp, 0, garp)
	if dp.Arp.Gratuitous != 1 {
		t.Fatalf("gratuitous not counted: %+v", dp.Arp)
	}
	out, _ := inject(t, dp, 0, mkVlanPacket(0, 0x01000007))
	if out == nil || string(out[0:6]) != string(newMAC[:]) {
		t.Fatalf("adjacency not updated by GARP (dst %x)", out[0:6])
	}
}

// TestArpTagged: the whole exchange works on an 802.1Q subinterface, with
// the reply tagged for egress.
func TestArpTagged(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	sub := dp.AddInterface(0, 100)
	dp.SetInterfaceAddr(sub, 0x0a020001)

	req := mkArp(100, arpOpRequest, peerMACTest, peerIPTest, 0x0a020001, broadcastMAC)
	out, _ := inject(t, dp, 0, req)
	if out == nil {
		t.Fatalf("no tagged reply (stats %+v)", dp.Arp)
	}
	if binary.BigEndian.Uint16(out[12:14]) != EtherTypeVlan ||
		binary.BigEndian.Uint16(out[14:16])&0xfff != 100 ||
		binary.BigEndian.Uint16(out[16:18]) != etherTypeARP {
		t.Fatalf("reply not tagged for vlan 100: %x", out[:20])
	}
	if nb, ok := dp.LookupNeighbor(sub, peerIPTest); !ok || nb.MAC != peerMACTest {
		t.Fatal("not learned on subinterface")
	}
}

// TestArpPendingParkAndRelease: packets to an unresolved next hop PARK on the
// adjacency (kernel neighbour-queue behavior, no first-RTT loss) and are all
// released the moment the ARP reply lands; the queue is bounded and swept.
func TestArpPendingParkAndRelease(t *testing.T) {
	dp, _ := arpTestRig(t)
	pkt := mkVlanPacket(0, 0x01000007)

	var dataTx int
	dp.TxHook = func(_ BufferID, _ *PacketBuffer, b []byte) {
		if binary.BigEndian.Uint16(b[12:14]) == EtherTypeIPv4 {
			dataTx++
		}
	}
	sendN := func(n int) {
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

	// 3 packets: all park, none dropped, none transmitted, one ARP request out.
	sendN(3)
	if dp.Drops[ErrArpPending] != 0 || dataTx != 0 {
		t.Fatalf("parked packets dropped/transmitted early: drops=%d tx=%d", dp.Drops[ErrArpPending], dataTx)
	}
	if dp.Arp.RequestsSent != 1 {
		t.Fatalf("requests=%d, want 1", dp.Arp.RequestsSent)
	}

	// overflow: 3 already parked + adjPendCap more = adjPendCap+3 offered
	// against a queue of adjPendCap, so exactly 3 drop.
	sendN(adjPendCap)
	if dp.Drops[ErrArpPending] != 3 {
		t.Fatalf("overflow drops=%d, want 3", dp.Drops[ErrArpPending])
	}

	// the reply arrives: every parked packet forwards, dst MAC = the neighbor.
	// (sent by hand: inject() would replace the TxHook counting the releases)
	reply := mkArp(0, arpOpReply, peerMACTest, peerIPTest, 0x0a020001,
		[6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	rid, ok := dp.Pool.Alloc()
	if !ok {
		t.Fatal("pool exhausted")
	}
	copy(dp.Pool.Data(rid)[Headroom:], reply)
	dp.Pool.Meta(rid).Reset(Headroom, uint16(len(reply)), 0)
	rf := dp.GetFrame()
	rf.Buffers[0] = rid
	rf.N = 1
	dp.SendFrame(dp.EthernetInput, rf)
	dp.RunPending()
	if dataTx != adjPendCap {
		t.Fatalf("released %d packets, want %d (the parked set)", dataTx, adjPendCap)
	}
	dp.TxHook = nil
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatalf("buffer leak after release: %d != %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}

// TestArpPendingSweep: parked packets whose resolution never comes are freed
// by the NeighborTick sweep and counted as arp-pending.
func TestArpPendingSweep(t *testing.T) {
	dp, clock := arpTestRig(t)
	pkt := mkVlanPacket(0, 0x01000007)
	inject(t, dp, 0, pkt) // parks
	if dp.Drops[ErrArpPending] != 0 {
		t.Fatalf("parked packet dropped early: %v", dp.Drops)
	}
	*clock = clock.Add(5 * time.Second) // > pendSweepAfter
	dp.NeighborTick(*clock)
	if dp.Drops[ErrArpPending] != 1 {
		t.Fatalf("sweep did not free the parked packet: %v", dp.Drops)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Fatal("buffer leak after sweep")
	}
}
