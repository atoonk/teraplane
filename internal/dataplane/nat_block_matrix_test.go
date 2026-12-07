package dataplane

// The interaction matrix: combinations of features that each have tests of
// their own and none together.
//
// The scale review named these as real gaps rather than theoretical ones. Two of
// them (masquerade beside cgnat, and `clear nat sessions` with blocks held) were
// genuine bugs, fixed with their own tests elsewhere in this package; these pin
// the rest so the next feature does not quietly break one.

import (
	"encoding/binary"
	"testing"
)

// TestBlocksAreScopedPerVRF: no block or logging test used a non-zero VRF, and
// reLogSubscriber's recycle guard checks inAddr alone. Two subscribers with the
// SAME inside address in different routing tables are different customers, and
// must not share blocks, an external identity, or a log record.
func TestBlocksAreScopedPerVRF(t *testing.T) {
	st := blockRig(t, 128, 512, 0xC6336401, 0xC6336402)
	const in = uint32(0x64400001)

	alloc := func(vrf uint32) (*cgSubscriber, uint32, uint16) {
		_, sub, ok := st.subscriberAcquire(in, vrf, 1)
		if !ok {
			t.Fatalf("vrf %d: subscriberAcquire refused", vrf)
		}
		if !st.reservePort(sub, 1) {
			t.Fatalf("vrf %d: reservePort refused", vrf)
		}
		ext, port, ok := st.allocPort(sub, sub.pairAddr.Load(), in, 0, true, 1)
		if !ok {
			t.Fatalf("vrf %d: allocPort refused", vrf)
		}
		sub.pairAddr.CompareAndSwap(0, ext)
		return sub, ext, port
	}
	subA, extA, portA := alloc(0)
	subB, extB, portB := alloc(7)

	if subA == subB {
		t.Fatal("one subscriber record served two VRFs; they are different customers")
	}
	if extA == extB && portA == portB {
		t.Fatalf("both VRFs got %08x:%d — two customers behind one identity",
			extA, portA)
	}
	// Whatever address each landed on, their block ranges must not overlap ON
	// THE SAME ADDRESS. Different addresses may legitimately reuse a range.
	if extA == extB {
		for i := 0; i < cgMaxSubBlocks; i++ {
			a := subA.blocks[i]
			if a.empty() {
				continue
			}
			for j := 0; j < cgMaxSubBlocks; j++ {
				b := subB.blocks[j]
				if b.empty() {
					continue
				}
				if a.lo <= b.hi && b.lo <= a.hi {
					t.Fatalf("blocks overlap on %08x: [%d-%d] and [%d-%d]",
						extA, a.lo, a.hi, b.lo, b.hi)
				}
			}
		}
	}
	if v := subB.vrf.Load(); v != 7 {
		t.Errorf("the second subscriber records vrf %d, want 7", v)
	}
}

// TestVRFScopedSubscriberIsRestatedCorrectly: the interim walk resolves a
// subscriber by inAddr to pick its stripe lock. With two VRFs sharing an inside
// address, a restatement must name the right one's block on the right address.
func TestVRFScopedSubscriberIsRestatedCorrectly(t *testing.T) {
	st := blockRig(t, 128, 512, 0xC6336401, 0xC6336402)
	h := &CGStoreHandle{st: st}
	h.EnableNATLogging(1 << 16)
	const in = uint32(0x64400001)

	want := map[uint32]struct{ ext uint32 }{}
	for _, vrf := range []uint32{0, 7} {
		_, sub, _ := st.subscriberAcquire(in, vrf, 1)
		st.reservePort(sub, 1)
		ext, _, ok := st.allocPort(sub, sub.pairAddr.Load(), in, 0, true, 1)
		if !ok {
			t.Fatalf("vrf %d: allocPort refused", vrf)
		}
		sub.pairAddr.CompareAndSwap(0, ext)
		want[vrf] = struct{ ext uint32 }{ext}
	}
	buf := make([]NATLogEvent, 256)
	for h.DrainNATLog(buf) > 0 {
	}

	h.InterimReLog(1 << 20)
	active := 0
	for {
		n := h.DrainNATLog(buf)
		if n == 0 {
			break
		}
		for _, e := range buf[:n] {
			if e.Kind != NATLogBlockActive {
				continue
			}
			active++
			if e.InAddr != in {
				t.Errorf("restated the wrong subscriber: %08x", e.InAddr)
			}
			if e.ExtAddr == 0 {
				t.Error("a restatement carried no external address")
			}
		}
	}
	if active != len(want) {
		t.Fatalf("%d blocks restated, want %d — a VRF-scoped subscriber was "+
			"skipped or double-counted", active, len(want))
	}
}

// TestICMPConsumesBlockPorts: an ICMP echo identifier occupies the port field of
// the mapping, so it must come out of the subscriber's block like any other
// port. Handing it one from outside would put a subscriber on a port the log
// attributes to somebody else.
func TestICMPConsumesBlockPorts(t *testing.T) {
	dp, h := cgRig(t, 4096)
	st := h.st
	h.SetPortBlocks(128, cgDefaultBlockIdle, 512, nil)

	natInject(t, dp, 0, mkICMPEchoReq(lanHost, wanHost, 4321, 1))
	idx, ok := st.subLookup(subKey(lanHost, 0))
	if !ok {
		t.Fatal("ICMP created no subscriber")
	}
	sub := st.subs.at(idx)
	if sub.nblocks.Load() == 0 {
		t.Fatal("an ICMP identifier was allocated without taking a block")
	}
	for _, s := range cgSessionsOf(dp) {
		inside := false
		for i := 0; i < cgMaxSubBlocks; i++ {
			b := sub.blocks[i]
			if !b.empty() && s.ExtPort >= b.lo && s.ExtPort <= b.hi {
				inside = true
			}
		}
		if !inside {
			t.Fatalf("ICMP identifier %d is outside every block the subscriber "+
				"owns; the log would attribute it to a different customer", s.ExtPort)
		}
	}
}

// TestHairpinWhenPairAddrAndBlkAddrDiverge: a subscriber can be paired to one
// address and hold its blocks on another, because releaseBlocks clears blkAddr
// and leaves pairAddr, and B1's fall-forward re-pairs on a full grid. Hairpin
// detection asks "is this destination one of mine", and must recognise the
// address the subscriber is actually ON.
func TestHairpinWhenPairAddrAndBlkAddrDiverge(t *testing.T) {
	st := blockRig(t, 128, 512, 0xC6336401, 0xC6336402)
	const in = uint32(0x64400001)
	allocN(t, st, in, 1)

	idx, _ := st.subLookup(subKey(in, 0))
	sub := st.subs.at(idx)
	home := sub.blkAddr.Load()
	other := uint32(0xC6336401)
	if home == other {
		other = 0xC6336402
	}
	// Force the divergence.
	sub.pairAddr.Store(other)
	if sub.blkAddr.Load() != home {
		t.Fatal("setup: blkAddr moved")
	}

	// Allocation must follow the BLOCKS, not the pairing, or a port is handed
	// out on an address whose bitmap does not record it.
	st.reservePort(sub, 1)
	ext, port, ok := st.allocPort(sub, sub.pairAddr.Load(), in, 0, true, 1)
	if !ok {
		t.Fatal("allocation refused with pairAddr and blkAddr diverged")
	}
	if ext != home {
		t.Fatalf("allocated on %08x while the blocks are on %08x", ext, home)
	}
	// The port must be marked in use on the address it was handed out from:
	// take() refuses a port already claimed, so a second claim failing is the
	// proof that the first one landed on this address's bitmap.
	ap := st.ports.byIP[home]
	ap.mu.Lock()
	free := ap.take(port)
	ap.mu.Unlock()
	if free {
		t.Fatalf("port %d was not marked in use on %08x", port, home)
	}
}

// TestBlocksSurviveALoggingEditWithNoInterimInterval: logging enabled by a later
// commit with interim-interval 0 must not disturb blocks already held, and must
// not restate them either.
func TestBlocksSurviveALoggingEditWithNoInterimInterval(t *testing.T) {
	st := blockRig(t, 128, 512, 0xC6336401)
	h := &CGStoreHandle{st: st}
	const in = uint32(0x64400001)
	allocN(t, st, in, 3)
	before := blocksHeld(st)
	if before == 0 {
		t.Fatal("setup: no blocks")
	}

	// Logging arrives after the fact, as a later commit would deliver it.
	h.EnableNATLogging(4096)
	if after := blocksHeld(st); after != before {
		t.Fatalf("enabling logging changed live blocks from %d to %d", before, after)
	}
	// With no interim walk driven, nothing should be produced by the mere act of
	// enabling it.
	buf := make([]NATLogEvent, 256)
	if n := h.DrainNATLog(buf); n != 0 {
		t.Fatalf("enabling logging produced %d records on its own", n)
	}
}

// mkICMPEchoReq builds an inside-to-outside ICMP echo request. The identifier
// occupies the port field of the NAT mapping, which is the point of the test
// that uses it.
func mkICMPEchoReq(src, dst uint32, id, seq uint16) []byte {
	pkt := make([]byte, EthHeaderLen+IPv4HeaderLen+8)
	eth := pkt[:EthHeaderLen]
	eth[12], eth[13] = 0x08, 0x00
	ip := pkt[EthHeaderLen : EthHeaderLen+IPv4HeaderLen]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(IPv4HeaderLen+8))
	ip[8] = 64
	ip[9] = 1 // ICMP
	binary.BigEndian.PutUint32(ip[12:16], src)
	binary.BigEndian.PutUint32(ip[16:20], dst)
	binary.BigEndian.PutUint16(ip[10:12], ChecksumIPv4(ip))
	ic := pkt[EthHeaderLen+IPv4HeaderLen:]
	ic[0] = 8 // echo request
	binary.BigEndian.PutUint16(ic[4:6], id)
	binary.BigEndian.PutUint16(ic[6:8], seq)
	binary.BigEndian.PutUint16(ic[2:4], ChecksumFold(ChecksumSum(ic)))
	return pkt
}
