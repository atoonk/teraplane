package dataplane

import (
	"fmt"
	"math/rand"
	"reflect"
	"testing"
)

// The Maglev table of a VIP depends only on its ordered backend list. Each
// worker used to build its own copy inside SetLB, for every VIP, on every
// change to any VIP. MaglevCache builds each distinct table once.

// TestMaglevCacheTableIsTheTableSetLBWouldBuild: over random programs, with
// drained backends, repeated lists and reordered lists, the table a VIP is
// handed is the one a private build produces, v4 and v6.
func TestMaglevCacheTableIsTheTableSetLBWouldBuild(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	var c MaglevCache
	for round := 0; round < 30; round++ {
		var lc LBConfig
		var lc6 LBConfig6
		lists := map[string]bool{}
		for v := 0; v < 12; v++ {
			vc := LBVIPConfig{Addr: uint32(0xc6120000 + v), Proto: protoTCP, Port: 80}
			vc6 := LBVIPConfig6{Addr: IP6{0x20, 0x01, 0xd, 0xb8, 15: byte(v)}, Proto: protoTCP, Port: 80}
			key := ""
			for b, n := 0, rng.Intn(5); b < n; b++ {
				// few addresses and weights, so lists repeat and reorder
				addr, w := uint32(0x0a000001+rng.Intn(6)), uint16(rng.Intn(3))
				vc.Backends = append(vc.Backends, LBBackendConfig{Addr: addr, Weight: w})
				vc6.Backends = append(vc6.Backends, LBBackendConfig6{Addr: IP6{0xfd, 15: byte(addr)}, Weight: w})
				key += fmt.Sprintf("%x/%d,", addr, w)
			}
			lists[key] = true
			lc.VIPs, lc6.VIPs = append(lc.VIPs, vc), append(lc6.VIPs, vc6)
		}
		before := c.Builds()
		c.Fill(&lc, &lc6)
		if got := c.Builds() - before; got > uint64(2*len(lists)) {
			t.Fatalf("round %d: %d builds for %d distinct lists per family", round, got, len(lists))
		}
		for i, vc := range lc.VIPs {
			bes := make([]lbBackend, len(vc.Backends))
			for j, b := range vc.Backends {
				bes[j] = lbBackend{addr: b.Addr, weight: b.Weight}
			}
			if !reflect.DeepEqual(vc.Table, buildMaglev(bes)) {
				t.Fatalf("round %d vip %d: the cached table is not the table of %v", round, i, vc.Backends)
			}
			var ids []uint32
			var ws []uint16
			for _, b := range lc6.VIPs[i].Backends {
				ids, ws = append(ids, maglevID6(b.Addr)), append(ws, b.Weight)
			}
			if !reflect.DeepEqual(lc6.VIPs[i].Table, buildMaglevTable(ids, ws)) {
				t.Fatalf("round %d vip %d: the cached v6 table is not the table of %v", round, i, lc6.VIPs[i].Backends)
			}
		}
		// the same programs again: nothing to build
		before = c.Builds()
		c.Fill(&lc, &lc6)
		if c.Builds() != before {
			t.Fatalf("round %d: an unchanged program built %d tables", round, c.Builds()-before)
		}
		if round%3 == 0 {
			c.Sweep()
		}
	}
}

// TestMaglevCacheSweepForgetsOnlyTheUnused: a table lives as long as some
// program keeps asking for it, and no longer.
func TestMaglevCacheSweepForgetsOnlyTheUnused(t *testing.T) {
	var c MaglevCache
	prog := func(backends ...uint32) LBConfig {
		vc := LBVIPConfig{Addr: 1, Proto: protoTCP, Port: 80}
		for _, b := range backends {
			vc.Backends = append(vc.Backends, LBBackendConfig{Addr: b, Weight: 1})
		}
		return LBConfig{VIPs: []LBVIPConfig{vc}}
	}
	a, b := prog(10, 11), prog(10, 12)
	c.Fill(&a, &LBConfig6{})
	c.Sweep()
	c.Fill(&b, &LBConfig6{}) // the program moves from list a to list b
	c.Sweep()                // a was not asked for since the last sweep
	if n := len(c.tables); n != 1 {
		t.Fatalf("%d tables cached after the program moved on, want 1", n)
	}
	kept := b.VIPs[0].Table
	c.Fill(&b, &LBConfig6{})
	c.Sweep()
	c.Fill(&b, &LBConfig6{})
	if &b.VIPs[0].Table[0] != &kept[0] {
		t.Fatal("a table in use across sweeps was rebuilt")
	}
	if c.Builds() != 2 {
		t.Fatalf("%d builds, want 2", c.Builds())
	}
}

// TestSetLBSharesThePrebuiltTable: two workers given one program hold ONE
// table, and a worker given none still builds its own (standalone use).
func TestSetLBSharesThePrebuiltTable(t *testing.T) {
	lc := LBConfig{VIPs: []LBVIPConfig{{Addr: 0xc6336401, Proto: protoTCP, Port: 80, Mode: LBModeDNAT,
		Backends: []LBBackendConfig{{Addr: 0x0a000001, Weight: 1}, {Addr: 0x0a000002, Weight: 2}}}}}
	lc6 := LBConfig6{VIPs: []LBVIPConfig6{{Addr: IP6{0x20, 0x01, 15: 1}, Proto: protoTCP, Port: 80,
		Backends: []LBBackendConfig6{{Addr: IP6{0xfd, 15: 1}, Weight: 1}}}}}
	private := NewForwarder(Config{Routes: -1, Outputs: 1})
	private.SetLB(lc)
	private.SetLB6(lc6)

	var c MaglevCache
	c.Fill(&lc, &lc6)
	k := lbVIPKey{lc.VIPs[0].Addr, protoTCP, 80}
	k6 := lbVIPKey6{lc6.VIPs[0].Addr, protoTCP, 80}
	var first, first6 *uint16
	for w := 0; w < 3; w++ {
		dp := NewForwarder(Config{Routes: -1, Outputs: 1})
		dp.SetLB(lc)
		dp.SetLB6(lc6)
		got, got6 := dp.lb4.byKey[k].table, dp.lb6.byKey[k6].table
		if !reflect.DeepEqual(got, private.lb4.byKey[k].table) || !reflect.DeepEqual(got6, private.lb6.byKey[k6].table) {
			t.Fatalf("worker %d: the shared table differs from a privately built one", w)
		}
		if w == 0 {
			first, first6 = &got[0], &got6[0]
		} else if &got[0] != first || &got6[0] != first6 {
			t.Fatalf("worker %d holds its own copy of the table", w)
		}
	}
	if &private.lb4.byKey[k].table[0] == first {
		t.Fatal("the standalone dataplane did not build its own table")
	}
	if c.Builds() != 2 {
		t.Fatalf("%d builds for one v4 and one v6 list, want 2", c.Builds())
	}
}
