package dataplane

// Deterministic CGNAT composed with a plain masquerade rule.
//
// The two rules share one port space and one store, which is the only thing
// they have in common: a deterministic cgnat rule serves the subscriber space
// it names, and a masquerade rule with an explicit external serves a source
// range that has nothing to do with it — a branch office behind a GRE tunnel,
// in the lab that found this.
//
// The failure this file pins down is silent and total. Deterministic mode was
// installed store-wide, so every allocation went through the deterministic map;
// the masquerade's inside addresses are not in that map, so every flow was
// refused, counted as port exhaustion, and reported against a pool sitting at
// 0/64512 used. Nothing in `show nat` named the rule that was doing it.

import (
	"sync"
	"testing"
)

const (
	detSubBase = 0x0ac80000 // 10.200.0.0/27, the deterministic subscriber space
	detSubLast = 0x0ac8001f
	detPoolA   = 0xc6336401 // 198.51.100.1
	detPoolB   = 0xc6336402 // 198.51.100.2
	masqExt    = 0xac1fd702 // 172.31.215.2, the masquerade external
	masqIn     = 0x0afc000a // 10.252.0.10, the GRE branch client
	svcHost    = 0x0afa0014 // 10.250.0.20, the service behind BGP
)

// detMasqRig builds the lab's shape: deterministic CGNAT over 10.200.0.0/27
// with 2048 ports per subscriber on a two-address pool, plus a separate plain
// masquerade external, in one port space.
func detMasqRig(t testing.TB) (*cgStore, *cgDetMap) {
	t.Helper()
	m, err := newDetMap(DetSpec{
		From:          []NATExtRange{{Lo: detSubBase, Hi: detSubLast}},
		Addrs:         []uint32{detPoolA, detPoolB},
		PortLo:        cgPortMin,
		PortHi:        65535,
		BlocksPerAddr: 31, // 31*2048 = 63488, inside the 64512-port range
		PortsPerSub:   2048,
	})
	if err != nil {
		t.Fatalf("newDetMap: %v", err)
	}
	ps := newCGPortSpace([]CGPoolSpec{
		{Addrs: []uint32{detPoolA, detPoolB}, PortLo: cgPortMin, PortHi: 65535},
		{Addrs: []uint32{masqExt}, NoBlocks: true}, // a plain masquerade external
	}, nil)
	ps.setPlan(m)
	return newCGStore(1<<16, ps), m
}

// The masquerade rule keeps ordinary dynamic allocation while a deterministic
// cgnat rule exists elsewhere on the box. This is the lab failure, as a unit:
// GRE branch client → masquerade external → service host.
func TestMasqueradeSurvivesDeterministicCGNAT(t *testing.T) {
	st, _ := detMasqRig(t)

	for _, tc := range []struct {
		name    string
		proto   uint8
		inPort  uint16
		remPort uint16
	}{
		{"icmp", protoICMP, 1, 1},
		{"tcp-5201", protoTCP, 40000, 5201},
		{"udp", protoUDP, 40001, 53},
	} {
		req := mkReq(tc.proto, masqIn, tc.inPort, svcHost, tc.remPort, 100)
		req.ExtAddr = masqExt // a masquerade rule names its external directly
		se, _ := st.create(req)
		if se == nil {
			t.Fatalf("%s: the masquerade flow was refused; deterministic CGNAT is "+
				"hijacking a rule it has nothing to do with", tc.name)
		}
		if se.extAddr != masqExt {
			t.Fatalf("%s: translated to %08x, want the masquerade external %08x",
				tc.name, se.extAddr, masqExt)
		}
		if se.extPort == 0 {
			t.Fatalf("%s: no port allocated", tc.name)
		}
		// The masquerade must not be placed on deterministic ground. Compared
		// against the pool literals, not against the predicate the allocator
		// uses: a detManaged() that regressed to always-false would agree with
		// itself and this assertion would pass.
		if se.extAddr == detPoolA || se.extAddr == detPoolB {
			t.Fatalf("%s: allocated on deterministic pool address %08x", tc.name, se.extAddr)
		}
	}
	if n := st.noPort.Load(); n != 0 {
		t.Fatalf("%d out-of-ports refusals on a pool that is nearly empty", n)
	}
	if used := st.ports.used()[masqExt]; used.Used != 3 {
		t.Fatalf("masquerade external shows %d/%d ports used, want 3", used.Used, used.Cap)
	}
}

// The deterministic rule is unchanged by the presence of the masquerade: its
// subscribers still land on their computed address, inside their computed
// block, and forward/reverse still answer.
func TestDeterministicUnchangedAlongsideMasquerade(t *testing.T) {
	st, m := detMasqRig(t)

	// Run the masquerade first, so the deterministic subscribers are placed in
	// a store that has already served another rule.
	req := mkReq(protoTCP, masqIn, 40000, svcHost, 5201, 100)
	req.ExtAddr = masqExt
	if se, _ := st.create(req); se == nil {
		t.Fatal("masquerade flow refused")
	}

	for _, sub := range []uint32{detSubBase, detSubBase + 1, detSubBase + 30, detSubLast} {
		wantExt, lo, hi, ok := m.forward(sub)
		if !ok {
			t.Fatalf("subscriber %08x has no block", sub)
		}
		se, _ := st.create(mkReq(protoUDP, sub, 5000, wanHost, 53, 100))
		if se == nil {
			t.Fatalf("subscriber %08x was refused", sub)
		}
		if se.extAddr != wantExt {
			t.Fatalf("subscriber %08x translated to %08x, want its assigned %08x",
				sub, se.extAddr, wantExt)
		}
		if se.extPort < lo || se.extPort > hi {
			t.Fatalf("subscriber %08x got port %d, outside its block %d-%d",
				sub, se.extPort, lo, hi)
		}
		if back, ok := m.reverse(se.extAddr, se.extPort); !ok || back != sub {
			t.Fatalf("reverse(%08x:%d) = %08x,%v, want %08x",
				se.extAddr, se.extPort, back, ok, sub)
		}
	}
}

// An inside address inside a deterministic `from` prefix but past the pool's
// seated capacity must be refused as the deterministic subscriber it is, not
// fall through to dynamic allocation and be handed a port no reverse lookup can
// attribute.
//
// newDetMap REFUSES to build such a map (errDetTooSmall), so this state cannot
// be reached from any configuration today, and the fields are poked directly to
// construct it. That is deliberate and it is the point: this is the only test
// that fails if `covers` is "simplified" into `forward(inAddr) ok`, which looks
// equivalent — and is, for every map the constructor can currently produce.
// Deleting this test because the state is unreachable would delete the guard's
// only reason to exist along with it. See cgDetMap.covers.
func TestDeterministicOverflowIsStillRefused(t *testing.T) {
	m, err := newDetMap(DetSpec{
		From:          []NATExtRange{{Lo: detSubBase, Hi: detSubLast}}, // 32 subscribers
		Addrs:         []uint32{detPoolA, detPoolB},
		PortLo:        cgPortMin,
		PortHi:        65535,
		BlocksPerAddr: 16, // seats exactly 32; index 32+ is off the end
		PortsPerSub:   2048,
	})
	if err != nil {
		t.Fatalf("newDetMap: %v", err)
	}
	// Widen the subscriber space past what the pool seats. An operator who did
	// this in a config would be stopped by validation long before here; the
	// fields are written directly because that is the only way to reach the
	// branch under test.
	m.subs[0].hi = detSubBase + 63
	m.nSubs = 64

	ps := newCGPortSpace([]CGPoolSpec{
		{Addrs: []uint32{detPoolA, detPoolB}, PortLo: cgPortMin, PortHi: 65535},
		{Addrs: []uint32{masqExt}, NoBlocks: true},
	}, nil)
	ps.setPlan(m)
	st := newCGStore(1<<16, ps)

	over := uint32(detSubBase) + 40
	if !m.covers(over) {
		t.Fatal("an address inside the from prefix is not covered")
	}
	if se, _ := st.create(mkReq(protoUDP, over, 5000, wanHost, 53, 100)); se != nil {
		t.Fatalf("an unseated deterministic subscriber was translated to %08x:%d "+
			"instead of being refused", se.extAddr, se.extPort)
	}
	if st.noPort.Load() == 0 {
		t.Fatal("the refusal was not counted as port exhaustion")
	}
}

// Dynamic allocation must never be placed on a deterministic pool address: a
// port handed out there is a port `show nat reverse` attributes to a subscriber
// that never sent the packet. A misconfigured masquerade pointing at the
// deterministic pool is refused instead.
func TestDynamicAllocationRefusesDeterministicGround(t *testing.T) {
	st, _ := detMasqRig(t)
	req := mkReq(protoTCP, masqIn, 40000, svcHost, 5201, 100)
	req.ExtAddr = detPoolA
	if se, _ := st.create(req); se != nil {
		t.Fatalf("a non-deterministic flow was placed on deterministic ground at %08x:%d",
			se.extAddr, se.extPort)
	}
}

// The rig's preconditions, and the two halves of the fix side by side.
//
// This does NOT catch the guard being deleted — the tests above do that, and
// deleting `covers` leaves this one passing. What it pins is the thing that
// would make those tests green for the wrong reason: if someone widened the
// rig's deterministic `from` until it covered the masquerade source, the
// masquerade would be "working" because it had become a deterministic
// subscriber, and the composition would no longer be under test at all.
//
// It also states the fix as a contrast that survives refactoring: the same
// inside address is refused by the deterministic mechanism and served by the
// allocator's real entry point. A change that makes those two agree has changed
// the behaviour this file exists for, whichever way it made them agree.
func TestTheRigReproducesTheLabPreconditions(t *testing.T) {
	st, _ := detMasqRig(t)
	det := st.ports.plan.Load().det
	if det.covers(masqIn) {
		t.Fatal("the masquerade source is inside the deterministic space; " +
			"the rig no longer reproduces the lab")
	}
	// The mechanism the pre-fix allocator applied to every flow in the store.
	if _, _, ok := st.ports.allocDet(det, masqIn, 40000, true); ok == cgSessNew {
		t.Fatal("allocDet accepted an address outside the deterministic space")
	}
	// The pool is empty while that refusal happens — the part that made the
	// failure unreadable in `show nat`.
	if used := st.ports.used()[masqExt]; used.Used != 0 {
		t.Fatalf("masquerade external shows %d ports used, want 0", used.Used)
	}
	// And the entry point the packet path actually uses serves it.
	if _, _, ok := st.ports.alloc(masqExt, masqIn, 40000, true); !ok {
		t.Fatal("alloc refused the masquerade flow the deterministic map does not cover")
	}
}

// Deterministic pool addresses must be ABSENT from the dynamic candidate list,
// not filtered out inside the search.
//
// pick hashes the inside address over the candidates to keep one subscriber on
// one external (RFC 4787 REQ-2) and walks forward when that one is full. Filter
// inside the walk and every subscriber that hashes into a deterministic run
// arrives at the same first eligible address: with a /24 deterministic pool
// beside two dynamic externals, one of them takes 99.6% of the subscribers and
// exhausts while the other sits idle. That is spurious port exhaustion, and the
// pool gauge that would explain it reads near zero — the same unreadable
// failure this whole file exists to prevent.
func TestDynamicAllocationSpreadsAcrossNonDeterministicAddresses(t *testing.T) {
	var pool []uint32
	for i := 0; i < 254; i++ {
		pool = append(pool, 0xc6336400+uint32(i))
	}
	dynA, dynB := uint32(0x0a0a0a01), uint32(0x0a0a0a02)
	ps := newCGPortSpace([]CGPoolSpec{
		{Addrs: pool}, {Addrs: []uint32{dynA, dynB}},
	}, nil)
	m, err := newDetMap(DetSpec{
		From: []NATExtRange{{Lo: detSubBase, Hi: detSubBase + 0xff}}, Addrs: pool,
		PortLo: cgPortMin, PortHi: 65535, BlocksPerAddr: 31, PortsPerSub: 2048,
	})
	if err != nil {
		t.Fatalf("newDetMap: %v", err)
	}
	ps.setPlan(m)

	const n = 20000
	counts := map[uint32]int{}
	for i := 0; i < n; i++ {
		ap := ps.pick(0, 0x0b000000+uint32(i), 0) // want=0: pooled, not pinned
		if ap == nil {
			t.Fatal("pick found no dynamic address")
		}
		counts[ap.addr]++
	}
	for _, a := range pool {
		if counts[a] != 0 {
			t.Fatalf("%d subscribers were placed on deterministic address %08x", counts[a], a)
		}
	}
	// Two candidates, so each should get roughly half. A skew past 4:1 means
	// the hash is spreading over addresses that cannot serve.
	lo, hi := counts[dynA], counts[dynB]
	if lo > hi {
		lo, hi = hi, lo
	}
	if lo == 0 || hi > 4*lo {
		t.Fatalf("subscribers collapsed onto one external: %08x=%d, %08x=%d of %d",
			dynA, counts[dynA], dynB, counts[dynB], n)
	}
}

// A refusal because the external is deterministic ground must not be reported
// as pool exhaustion. The remedy is a config edit; "the pool needs more
// addresses" sends the operator to buy address space that cannot help, and the
// pool gauge reads near zero the whole time.
func TestDeterministicGroundRefusalIsCountedApart(t *testing.T) {
	st, _ := detMasqRig(t)
	h := &CGStoreHandle{st: st}
	req := mkReq(protoTCP, masqIn, 40000, svcHost, 5201, 100)
	req.ExtAddr = detPoolA // config validation refuses this; the datapath must not lie about it
	if se, _ := st.create(req); se != nil {
		t.Fatalf("a non-deterministic flow was placed on deterministic ground at %08x:%d",
			se.extAddr, se.extPort)
	}
	r := h.Refusals()
	if r.DetGround != 1 {
		t.Fatalf("deterministic-ground refusals = %d, want 1", r.DetGround)
	}
	if r.PoolExhausted != 0 {
		t.Fatalf("the refusal was also charged to pool-exhausted (%d), which is the "+
			"misdirection the reason exists to end", r.PoolExhausted)
	}
}

// Installing, replacing and clearing the deterministic map while traffic flows.
//
// applyCGNATDeterministic runs on EVERY config commit, so this is an ordinary
// operation, not an exotic one. The map used to be a bare pointer written under
// the store lock — a lock the packet path deliberately never takes — and read
// unsynchronised by the allocator, which is both a data race and a nil
// dereference when a commit clears it between two of those reads. Run this
// under -race; without the detector it only fails when it crashes.
func TestDeterministicReconfigureUnderLoad(t *testing.T) {
	st, m := detMasqRig(t)
	h := &CGStoreHandle{st: st}
	spec := DetSpec{
		From:          []NATExtRange{{Lo: detSubBase, Hi: detSubLast}},
		Addrs:         []uint32{detPoolA, detPoolB},
		PortLo:        cgPortMin,
		PortHi:        65535,
		BlocksPerAddr: 31,
		PortsPerSub:   2048,
	}
	_ = m

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				// Both populations: one the map covers, one it never will.
				st.create(mkReq(protoUDP, detSubBase+uint32(i%32), uint16(1024+i%60000), wanHost, 53, 100))
				r := mkReq(protoUDP, masqIn, uint16(1024+i%60000), svcHost, 53, 100)
				r.ExtAddr = masqExt
				st.create(r)
			}
		}(w)
	}
	for i := 0; i < 300; i++ {
		h.SetDeterministic(spec)      // a commit that installs or re-installs it
		h.SetDeterministic(DetSpec{}) // a commit that removes the rule
	}
	close(stop)
	wg.Wait()
}
