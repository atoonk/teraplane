package dataplane

// Deterministic port-block assignment (M5).
//
// The property being tested is the promise the mode makes to the abuse desk:
// for every subscriber in the configured space, forward and reverse are exact
// inverses, and no two subscribers can ever be handed the same port. If that
// holds, the mapping is answerable from the configuration alone and there is
// nothing to log.

import "testing"

// detRig: 1024 subscribers in 100.64.0.0/22 over 8 public addresses, on the
// whole dynamic port range. 128 subscribers per address, 503 ports each.
func detRig(t testing.TB, subBits int, nAddrs int, portLo, portHi uint16, pps uint32) (*cgStore, *cgDetMap) {
	t.Helper()
	var addrs []uint32
	for i := 0; i < nAddrs; i++ {
		addrs = append(addrs, 0xc6336400+uint32(i))
	}
	base := uint32(0x64400000) // 100.64.0.0
	span := uint32(1)<<uint(32-subBits) - 1
	portsPerAddr := uint32(portHi) - uint32(portLo) + 1
	blocks := pps
	if pps == 0 {
		t.Fatal("detRig needs an explicit ports-per-subscriber")
	}
	blocks = portsPerAddr / pps

	m, err := newDetMap(DetSpec{
		From:          []NATExtRange{{Lo: base, Hi: base + span}},
		Addrs:         addrs,
		PortLo:        portLo,
		PortHi:        portHi,
		BlocksPerAddr: blocks,
		PortsPerSub:   pps,
	})
	if err != nil {
		t.Fatalf("newDetMap: %v", err)
	}
	ps := newCGPortSpace([]CGPoolSpec{{Addrs: addrs, PortLo: portLo, PortHi: portHi}}, nil)
	ps.setPlan(m)
	return newCGStore(1<<16, ps), m
}

// Forward and reverse are exact inverses for every subscriber in the space.
// Checked exhaustively, because "for every subscriber" is the claim and 1024 of
// them is cheap.
func TestDetForwardReverseRoundTrip(t *testing.T) {
	_, m := detRig(t, 22, 8, 1024, 65535, 503)
	base := uint32(0x64400000)
	seen := map[uint32]map[uint16]bool{} // ext addr → port → taken
	for i := uint32(0); i < 1024; i++ {
		in := base + i
		ext, lo, hi, ok := m.forward(in)
		if !ok {
			t.Fatalf("subscriber %d has no block", i)
		}
		if hi < lo {
			t.Fatalf("subscriber %d got an inverted block %d-%d", i, lo, hi)
		}
		// No two subscribers may overlap: an overlap is two customers behind
		// one port, which is the one thing this mode exists to prevent.
		if seen[ext] == nil {
			seen[ext] = map[uint16]bool{}
		}
		for p := lo; ; p++ {
			if seen[ext][p] {
				t.Fatalf("port %d on %08x is in two subscribers' blocks", p, ext)
			}
			seen[ext][p] = true
			if p == hi {
				break
			}
		}
		// Every port in the block must name this subscriber back.
		for _, p := range []uint16{lo, lo + (hi-lo)/2, hi} {
			got, ok := m.reverse(ext, p)
			if !ok || got != in {
				t.Fatalf("reverse(%08x:%d) = %08x, ok=%v; want %08x", ext, p, got, ok, in)
			}
		}
	}
}

// An address outside the configured subscriber space has no block, and a port
// outside every block names nobody. Both must say so rather than guess: a
// confident wrong answer here is a wrongly-accused customer.
func TestDetRefusesWhatItDoesNotKnow(t *testing.T) {
	_, m := detRig(t, 22, 8, 1024, 65535, 503)
	if _, _, _, ok := m.forward(0x0a000001); ok {
		t.Fatal("an address outside the subscriber space was given a block")
	}
	if _, ok := m.reverse(0xc6336400, 100); ok {
		t.Fatal("a port below the pool's range named a subscriber")
	}
	if _, ok := m.reverse(0x08080808, 41000); ok {
		t.Fatal("an address outside the pool named a subscriber")
	}
	// The tail of the port range past the last block belongs to nobody: 8
	// addresses x 128 blocks x 503 ports leaves a remainder.
	if _, ok := m.reverse(0xc6336400, 65535); ok {
		t.Fatal("the unallocated tail of the port range named a subscriber")
	}
}

// A sizing that cannot seat the subscriber space is refused, not truncated. A
// truncated map is a NAT that works for most customers.
func TestDetRefusesAnUnseatablePlan(t *testing.T) {
	_, err := newDetMap(DetSpec{
		From:          []NATExtRange{{Lo: 0x64400000, Hi: 0x6440ffff}}, // 65536 subscribers
		Addrs:         []uint32{0xc6336400},                            // one address
		PortLo:        1024,
		PortHi:        65535,
		BlocksPerAddr: 128,
		PortsPerSub:   503,
	})
	if err == nil {
		t.Fatal("a pool seating 128 subscribers accepted 65536 of them")
	}
}

// Blocks that do not fit the range they are cut from are refused. Handing out a
// port past the end of the pool is how two subscribers end up sharing one.
func TestDetRefusesBlocksThatOverrunTheRange(t *testing.T) {
	_, err := newDetMap(DetSpec{
		From:          []NATExtRange{{Lo: 0x64400000, Hi: 0x64400003}},
		Addrs:         []uint32{0xc6336400},
		PortLo:        20000,
		PortHi:        20999, // 1000 usable ports
		BlocksPerAddr: 4,
		PortsPerSub:   512, // 4 x 512 = 2048 > 1000
	})
	if err != errDetOverrun {
		t.Fatalf("blocks overrunning the port range were accepted: %v", err)
	}
}

// The allocator honors the block: a subscriber's ports all come from its own
// range, and filling the block is refused rather than borrowing a neighbour's
// ports — which would make the arithmetic a lie.
func TestDetAllocatorStaysInTheBlock(t *testing.T) {
	const pps = 64
	st, m := detRig(t, 22, 8, 1024, 65535, pps)
	base := uint32(0x64400000)

	for _, sub := range []uint32{base, base + 1, base + 127, base + 128, base + 1023} {
		wantExt, lo, hi, ok := m.forward(sub)
		if !ok {
			t.Fatalf("subscriber %08x has no block", sub)
		}
		n := 0
		for i := 0; i < pps+16; i++ {
			se, _ := st.create(mkReq(protoUDP, sub, uint16(5000+i), wanHost, 53, 0))
			if se == nil {
				break
			}
			if se.extAddr != wantExt {
				t.Fatalf("subscriber %08x was translated to %08x, want its assigned %08x",
					sub, se.extAddr, wantExt)
			}
			if se.extPort < lo || se.extPort > hi {
				t.Fatalf("subscriber %08x got port %d, outside its block %d-%d",
					sub, se.extPort, lo, hi)
			}
			n++
		}
		if n != pps {
			t.Fatalf("subscriber %08x got %d ports, want exactly its block of %d", sub, n, pps)
		}
	}
	if st.noPort.Load() == 0 {
		t.Fatal("filling a deterministic block was not counted as port exhaustion")
	}
}

// Port preservation still applies, but only inside the block: a subscriber
// whose source port happens to fall in its own range keeps it, and one whose
// does not is placed rather than being handed a port it does not own.
func TestDetPortPreservationRespectsTheBlock(t *testing.T) {
	// 512-port blocks give 126 per address, so 1024 subscribers need 16.
	const pps = 512
	st, m := detRig(t, 22, 16, 1024, 65535, pps)
	sub := uint32(0x64400000) + 3
	_, lo, hi, _ := m.forward(sub)

	inBlock := lo + 10
	se, _ := st.create(mkReq(protoUDP, sub, inBlock, wanHost, 53, 0))
	if se == nil || se.extPort != inBlock {
		t.Fatalf("a source port inside the subscriber's own block was not preserved: got %v", se)
	}
	outside := uint16(1025)
	if outside >= lo && outside <= hi {
		outside = hi + 1
	}
	se2, _ := st.create(mkReq(protoUDP, sub, outside, wanHost, 53, 0))
	if se2 == nil {
		t.Fatal("create failed")
	}
	if se2.extPort < lo || se2.extPort > hi {
		t.Fatalf("preserving port %d handed out %d, outside the block %d-%d",
			outside, se2.extPort, lo, hi)
	}
}

// The assignment does not depend on anything the process learned at runtime, so
// it survives a restart: a fresh store built from the same configuration gives
// every subscriber the same answer. That is the whole promise.
func TestDetSurvivesARestart(t *testing.T) {
	_, a := detRig(t, 22, 8, 1024, 65535, 503)
	_, b := detRig(t, 22, 8, 1024, 65535, 503)
	base := uint32(0x64400000)
	for i := uint32(0); i < 1024; i++ {
		ea, la, ha, oka := a.forward(base + i)
		eb, lb, hb, okb := b.forward(base + i)
		if oka != okb || ea != eb || la != lb || ha != hb {
			t.Fatalf("subscriber %d moved across a restart: %08x:%d-%d then %08x:%d-%d",
				i, ea, la, ha, eb, lb, hb)
		}
	}
}
