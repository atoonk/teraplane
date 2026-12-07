package dataplane

// Tests for generic prefix sets (prefix_set.go) and their consumption by
// policy programs: matcher semantics, incremental membership updates, and the
// property the whole design exists for — endpoint churn updates a set WITHOUT
// recompiling or even touching any program that references it.

import (
	"testing"
)

func TestPrefixSetMatcher(t *testing.T) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	all := ^uint32(0)
	dp.SetPrefixSet(7, []PrefixSetEntry{
		{Net: 0x0a2c000a, Mask: all},        // host 10.44.0.10
		{Net: 0x0a2c000b, Mask: all},        // host 10.44.0.11
		{Net: 0xc0a80000, Mask: 0xffff0000}, // 192.168.0.0/16
	})
	s := dp.pfxSets[7]
	for _, tc := range []struct {
		addr uint32
		want bool
	}{
		{0x0a2c000a, true},  // member host
		{0x0a2c000b, true},  // member host
		{0x0a2c000c, false}, // non-member host
		{0xc0a80101, true},  // inside the /16
		{0xc0a90101, false}, // outside the /16
	} {
		if got := s.contains(tc.addr); got != tc.want {
			t.Errorf("contains(%08x) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	// delta: remove a host, add another; prefix dedup on re-add
	dp.UpdatePrefixSet(7, []PrefixSetEntry{{Net: 0x0a2c000c, Mask: all}},
		[]PrefixSetEntry{{Net: 0x0a2c000a, Mask: all}})
	if s.contains(0x0a2c000a) || !s.contains(0x0a2c000c) {
		t.Fatal("delta update wrong")
	}
	dp.UpdatePrefixSet(7, []PrefixSetEntry{{Net: 0xc0a80000, Mask: 0xffff0000}}, nil)
	if len(s.prefixes) != 1 {
		t.Fatalf("duplicate prefix not deduped: %d entries", len(s.prefixes))
	}
	dp.UpdatePrefixSet(7, nil, []PrefixSetEntry{{Net: 0xc0a80000, Mask: 0xffff0000}})
	if s.contains(0xc0a80101) {
		t.Fatal("prefix not removed")
	}
	// replace preserves the OBJECT (referencing rules keep working)
	dp.SetPrefixSet(7, []PrefixSetEntry{{Net: 1, Mask: all}})
	if dp.pfxSets[7] != s {
		t.Fatal("SetPrefixSet replaced the object; rules would go stale")
	}
	if !s.contains(1) || s.contains(0x0a2c000c) {
		t.Fatal("replace membership wrong")
	}
}

// TestPrefixSetChurnNoRecompile: THE P2 property. A program references a set;
// membership updates flip packet verdicts immediately while the program object
// and its accumulated hit counters stay untouched.
func TestPrefixSetChurnNoRecompile(t *testing.T) {
	dp := polRig(t)
	const setID = 42
	all := ^uint32(0)
	// pod B ingress: allow tcp/8080 from members of set 42 (currently: pod A)
	dp.SetPrefixSet(setID, []PrefixSetEntry{{Net: podA, Mask: all}})
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{SetID: setID, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}, false, nil)
	prog := dp.pol.byAddr[podB].ingress // the compiled program object

	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 40000, 8080)); out == nil {
		t.Fatalf("set member denied: %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 2, mkTCP(extC, podB, 40000, 8080)); out != nil {
		t.Fatal("non-member allowed")
	}
	if prog.hits[0] != 1 {
		t.Fatalf("hits = %v, want [1]", prog.hits)
	}

	// churn: extC joins the set (a pod matching the label appearing) — one
	// membership delta, NO program touch
	dp.UpdatePrefixSet(setID, []PrefixSetEntry{{Net: extC, Mask: all}}, nil)
	if dp.pol.byAddr[podB].ingress != prog {
		t.Fatal("program object changed on membership update (recompile!)")
	}
	if out, _ := inject(t, dp, 2, mkTCP(extC, podB, 41000, 8080)); out == nil {
		t.Fatalf("new member denied after set add: %v", dp.Drops)
	}
	if prog.hits[0] != 2 {
		t.Fatalf("hits = %v, want [2] (counters must survive churn)", prog.hits)
	}

	// churn: pod A leaves the set — a FRESH connection from A now drops
	// (the earlier flows' sessions would keep them alive; different tuple here)
	dp.UpdatePrefixSet(setID, nil, []PrefixSetEntry{{Net: podA, Mask: all}})
	if dp.pol.byAddr[podB].ingress != prog {
		t.Fatal("program object changed on membership removal")
	}
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 42000, 8080)); out != nil {
		t.Fatal("removed member still allowed on a fresh connection")
	}
}

// TestPrefixSetInstallOrder: a program can reference a set that does not
// exist yet (empty = matches nothing); populating it later activates it.
func TestPrefixSetInstallOrder(t *testing.T) {
	dp := polRig(t)
	dp.SetEndpointPolicy(1, podB, true, []PolRuleSpec{
		{SetID: 9, Proto: uint16(protoTCP), PortLo: 8080, PortHi: 8080},
	}, false, nil)
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 40000, 8080)); out != nil {
		t.Fatal("empty (not yet populated) set matched")
	}
	dp.SetPrefixSet(9, []PrefixSetEntry{{Net: podA, Mask: ^uint32(0)}})
	if out, _ := inject(t, dp, 0, mkTCP(podA, podB, 40001, 8080)); out == nil {
		t.Fatalf("set populated after program install not honored: %v", dp.Drops)
	}
}

// TestPrefixSetShared: two pods' programs reference ONE set; a single
// membership update affects both (the label-selector sharing the compiler
// relies on).
func TestPrefixSetShared(t *testing.T) {
	dp := polRig(t)
	const setID = 5
	all := ^uint32(0)
	dp.SetPrefixSet(setID, nil) // empty
	rule := []PolRuleSpec{{SetID: setID, Proto: uint16(protoTCP), PortLo: 7000, PortHi: 7100}}
	dp.SetEndpointPolicy(0, podA, true, rule, false, nil)
	dp.SetEndpointPolicy(1, podB, true, rule, false, nil)
	if out, _ := inject(t, dp, 2, mkTCP(extC, podA, 1, 7050)); out != nil {
		t.Fatal("empty set matched (A)")
	}
	if out, _ := inject(t, dp, 2, mkTCP(extC, podB, 1, 7050)); out != nil {
		t.Fatal("empty set matched (B)")
	}
	dp.UpdatePrefixSet(setID, []PrefixSetEntry{{Net: extC, Mask: all}}, nil)
	if out, _ := inject(t, dp, 2, mkTCP(extC, podA, 2, 7050)); out == nil {
		t.Fatalf("shared set update not seen by pod A: %v", dp.Drops)
	}
	if out, _ := inject(t, dp, 2, mkTCP(extC, podB, 2, 7050)); out == nil {
		t.Fatalf("shared set update not seen by pod B: %v", dp.Drops)
	}
}

// BenchmarkPrefixSetContains: the fast-path membership probe against a
// realistically sized set (200 pod hosts + 2 CIDRs).
func BenchmarkPrefixSetContains(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	var entries []PrefixSetEntry
	for i := 0; i < 200; i++ {
		entries = append(entries, PrefixSetEntry{Net: 0x0a2c0000 + uint32(i), Mask: ^uint32(0)})
	}
	entries = append(entries,
		PrefixSetEntry{Net: 0xc0a80000, Mask: 0xffff0000},
		PrefixSetEntry{Net: 0xac100000, Mask: 0xfff00000})
	dp.SetPrefixSet(1, entries)
	s := dp.pfxSets[1]
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !s.contains(0x0a2c0000 + uint32(i%200)) {
			b.Fatal("member missed")
		}
	}
}

// BenchmarkPrefixSetMissViaPrefixes: worst case — a non-member that walks the
// whole prefix list after the map miss.
func BenchmarkPrefixSetMissViaPrefixes(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	entries := []PrefixSetEntry{
		{Net: 0xc0a80000, Mask: 0xffff0000},
		{Net: 0xac100000, Mask: 0xfff00000},
		{Net: 0x0a000000, Mask: 0xff000000},
	}
	for i := 0; i < 200; i++ {
		entries = append(entries, PrefixSetEntry{Net: 0x0a2c0000 + uint32(i), Mask: ^uint32(0)})
	}
	dp.SetPrefixSet(1, entries)
	s := dp.pfxSets[1]
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if s.contains(0xcb007109) { // matches nothing
			b.Fatal("false member")
		}
	}
}

// BenchmarkPrefixSetChurn: the control-plane cost of one membership delta
// (one pod appearing) against a 500-host set.
func BenchmarkPrefixSetChurn(b *testing.B) {
	dp := NewForwarder(Config{Routes: -1, Outputs: 2})
	var entries []PrefixSetEntry
	for i := 0; i < 500; i++ {
		entries = append(entries, PrefixSetEntry{Net: uint32(i), Mask: ^uint32(0)})
	}
	dp.SetPrefixSet(1, entries)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a := 0x10000000 + uint32(i)
		dp.UpdatePrefixSet(1, []PrefixSetEntry{{Net: a, Mask: ^uint32(0)}}, nil)
		dp.UpdatePrefixSet(1, nil, []PrefixSetEntry{{Net: a, Mask: ^uint32(0)}})
	}
}
