package dataplane

import (
	"math/rand"
	"testing"
)

// refFib is a brute-force reference LPM (linear scan) for differential
// testing against the trie.
type refFib struct {
	routes map[v4key]uint32
}

func (r *refFib) insert(p uint32, l uint8, adj uint32) {
	r.routes[v4key{p & plenMask(l), l}] = adj
}
func (r *refFib) delete(p uint32, l uint8) { delete(r.routes, v4key{p & plenMask(l), l}) }
func (r *refFib) lookup(dst uint32) uint32 {
	for l := 32; l >= 0; l-- {
		if adj, ok := r.routes[v4key{dst & plenMask(uint8(l)), uint8(l)}]; ok {
			return adj
		}
	}
	return 0
}

func TestFibLPMBasics(t *testing.T) {
	f := newV4Fib(0)
	f.Insert(0, 0, 1)           // default route
	f.Insert(0x0a000000, 8, 2)  // 10/8
	f.Insert(0x0a020000, 16, 3) // 10.2/16
	f.Insert(0x0a020300, 24, 4) // 10.2.3/24
	f.Insert(0x0a020307, 32, 5) // 10.2.3.7/32
	cases := []struct {
		dst  uint32
		want uint32
	}{
		{0x08080808, 1}, // default
		{0x0a010101, 2}, // 10/8
		{0x0a02ffff, 3}, // 10.2/16
		{0x0a020399, 4}, // 10.2.3/24
		{0x0a020307, 5}, // exact /32
		{0x0a020306, 4}, // neighbor of /32 -> /24
	}
	for _, c := range cases {
		if got := f.Lookup(c.dst); got != c.want {
			t.Fatalf("lookup %08x = %d, want %d", c.dst, got, c.want)
		}
	}

	// deletion falls back to covering routes, layer by layer
	f.Delete(0x0a020307, 32)
	if got := f.Lookup(0x0a020307); got != 4 {
		t.Fatalf("after /32 delete: %d, want 4 (/24)", got)
	}
	f.Delete(0x0a020300, 24)
	if got := f.Lookup(0x0a020399); got != 3 {
		t.Fatalf("after /24 delete: %d, want 3 (/16)", got)
	}
	f.Delete(0x0a020000, 16)
	if got := f.Lookup(0x0a02ffff); got != 2 {
		t.Fatalf("after /16 delete: %d, want 2 (/8)", got)
	}
	f.Delete(0x0a000000, 8)
	if got := f.Lookup(0x0a010101); got != 1 {
		t.Fatalf("after /8 delete: %d, want 1 (default)", got)
	}
	f.Delete(0, 0)
	if got := f.Lookup(0x08080808); got != 0 {
		t.Fatalf("after default delete: %d, want 0", got)
	}
}

func TestFibReplace(t *testing.T) {
	f := newV4Fib(0)
	f.Insert(0x0a020000, 16, 3)
	f.Insert(0x0a020000, 16, 9) // replacement
	if got := f.Lookup(0x0a020101); got != 9 {
		t.Fatalf("replaced route = %d, want 9", got)
	}
	if f.Routes() != 1 {
		t.Fatalf("route count %d, want 1", f.Routes())
	}
}

// TestFibDifferential drives random inserts/deletes/lookups against the
// brute-force reference — the main correctness net for cover/push logic.
func TestFibDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	f := newV4Fib(0)
	ref := &refFib{routes: map[v4key]uint32{}}
	type route struct {
		p uint32
		l uint8
	}
	var installed []route
	for op := 0; op < 4000; op++ {
		switch {
		case len(installed) == 0 || rng.Intn(3) > 0: // insert (2/3)
			l := uint8(rng.Intn(33))
			p := rng.Uint32() & plenMask(l)
			adj := uint32(rng.Intn(1000) + 1)
			f.Insert(p, l, adj)
			ref.insert(p, l, adj)
			installed = append(installed, route{p, l})
		default: // delete
			i := rng.Intn(len(installed))
			r := installed[i]
			f.Delete(r.p, r.l)
			ref.delete(r.p, r.l)
			installed = append(installed[:i], installed[i+1:]...)
		}
		// probe: random addresses + perturbations of installed prefixes
		for k := 0; k < 8; k++ {
			var dst uint32
			if len(installed) > 0 && k%2 == 0 {
				r := installed[rng.Intn(len(installed))]
				dst = r.p | (rng.Uint32() &^ plenMask(r.l))
			} else {
				dst = rng.Uint32()
			}
			if got, want := f.Lookup(dst), ref.lookup(dst); got != want {
				t.Fatalf("op %d: lookup %08x = %d, want %d", op, dst, got, want)
			}
		}
	}
}

// TestGleanLifecycle: connected route -> traffic to an on-link host
// triggers glean (ARP for the destination itself + /32 host route);
// resolution completes the host adjacency; traffic then forwards.
func TestGleanLifecycle(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	now := dp.Clock // fake clock not needed; rate limit irrelevant here
	_ = now
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr(0, 0x0a020001)   // 10.2.0.1
	dp.AddConnectedV4(0x0a020000, 16, 0) // 10.2/16 connected

	// packet to on-link host 10.2.0.55; the only tx during this inject
	// should be the glean ARP request (the packet itself PARKS awaiting it)
	pkt := mkVlanPacket(0, 0x0a020037)
	out, _ := inject(t, dp, 0, pkt)
	if out != nil && out[12] == 0x08 && out[13] == 0x00 {
		t.Fatal("forwarded before resolution")
	}
	if dp.Drops[ErrArpPending] != 0 {
		t.Fatalf("packet should be PARKED, not dropped: drops %v", dp.Drops)
	}
	// the ARP request must target the DESTINATION itself
	if out == nil || len(out) < 42 || out[12] != 0x08 || out[13] != 0x06 {
		t.Fatalf("no ARP request emitted for glean (tx=%x)", out)
	}
	req := out
	if tgt := uint32(req[38])<<24 | uint32(req[39])<<16 | uint32(req[40])<<8 | uint32(req[41]); tgt != 0x0a020037 {
		t.Fatalf("glean ARP target %08x, want the packet dst", tgt)
	}
	// a /32 host route now exists
	if adj := dp.v4Fibs[0].Lookup(0x0a020037); adj == 0 || dp.Adj[adj].Kind != AdjNexthop {
		t.Fatal("host route not installed")
	}

	// host replies; adjacency resolves; traffic forwards
	hostMAC := [6]byte{0x02, 0xee, 0, 0, 0, 0x37}
	inject(t, dp, 0, mkArp(0, arpOpReply, hostMAC, 0x0a020037, 0x0a020001,
		[6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01}))
	out, _ = inject(t, dp, 0, pkt)
	if out == nil || string(out[0:6]) != string(hostMAC[:]) {
		t.Fatalf("glean host not forwarded after resolution: drops %v", dp.Drops)
	}
	// other hosts on the subnet remain independent
	if adj := dp.v4Fibs[0].Lookup(0x0a020099); dp.Adj[adj].Kind != AdjGlean {
		t.Fatal("unrelated host should still hit the glean adjacency")
	}
}

// TestLocalAddressDrop: traffic to our own IP is recognized as local, not
// forwarded or gleaned.
func TestLocalAddressDrop(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 1})
	dp.SetPortMAC(0, [6]byte{0x02, 0x0d, 0x57, 0xff, 0xff, 0x01})
	dp.SetInterfaceAddr(0, 0x0a020001)
	dp.AddConnectedV4(0x0a020000, 16, 0)

	out, _ := inject(t, dp, 0, mkVlanPacket(0, 0x0a020001))
	if out != nil {
		t.Fatal("local packet was transmitted")
	}
	if dp.Drops[ErrLocal] != 1 {
		t.Fatalf("not counted local: drops %v", dp.Drops)
	}
	if dp.Arp.RequestsSent != 0 {
		t.Fatal("gleaned our own address")
	}
}

// TestVrfIsolation: two tables, two interfaces, same prefix, different
// results — the multi-instance model.
func TestVrfIsolation(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	dp.SetPortMAC(0, [6]byte{2, 0, 0, 0, 0, 1})
	dp.SetPortMAC(1, [6]byte{2, 0, 0, 0, 0, 2})
	dp.BindInterfaceV4Fib(1, 10) // if 1 -> VRF 10; if 0 stays default

	macA := [6]byte{2, 0xaa, 0, 0, 0, 1}
	macB := [6]byte{2, 0xbb, 0, 0, 0, 2}
	dp.SetInterfaceAddr(0, 0x0a000001)
	dp.SetInterfaceAddr(1, 0x14000001)
	dp.AddNeighborStatic(0, 0x0a000002, macA)
	dp.AddNeighborStatic(1, 0x14000002, macB)
	dp.AddRouteV4(0x01000000, 16, 0x0a000002, 0) // 1.0/16 in default table
	dp.AddRouteV4(0x01000000, 16, 0x14000002, 1) // 1.0/16 in VRF 10

	pkt := mkVlanPacket(0, 0x01000007)
	outA, metaA := inject(t, dp, 0, pkt)
	outB, metaB := inject(t, dp, 1, pkt)
	if outA == nil || outB == nil {
		t.Fatalf("not forwarded: drops %v", dp.Drops)
	}
	if string(outA[0:6]) != string(macA[:]) || metaA.OutputIf != 0 {
		t.Fatal("default-table packet misrouted")
	}
	if string(outB[0:6]) != string(macB[:]) || metaB.OutputIf != 1 {
		t.Fatal("VRF-10 packet misrouted")
	}
}
