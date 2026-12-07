package dataplane

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"
)

// stagedBuildFib installs `routes` extra routes with an internet-like prefix
// mix (weighted /24-heavy) so lookups walk 1, 2, and 3 trie levels.
func stagedBuildFib(dp *Dataplane, routes int, seed int64) {
	rng := rand.New(rand.NewSource(seed))
	plens := []uint8{17, 18, 20, 22, 24, 24, 24, 24}
	f := dp.v4Fibs[0]
	for i := 0; i < routes; i++ {
		l := plens[rng.Intn(len(plens))]
		// keep clear of the bench harness's 1.x/16 routes and multicast
		p := (rng.Uint32()%0xdf000000 + 0x10000000) & plenMask(l)
		f.Insert(p, l, uint32(rng.Intn(63))+1)
	}
}

func stagedFrame(dp *Dataplane, ids []BufferID, dsts []uint32) Frame {
	var f Frame
	for i, id := range ids {
		m := &dp.Pool.meta[id]
		d := dp.Pool.Bytes(id, m)
		l3 := int(m.L3Off)
		binary.BigEndian.PutUint32(d[l3+16:l3+20], dsts[i%len(dsts)])
		f.Buffers[f.N] = id
		f.N++
	}
	return f
}

func stagedDrain(dp *Dataplane) {
	for _, p := range dp.pending {
		dp.PutFrame(p.frame)
	}
	dp.pending = dp.pending[:0]
}

type stagedVerdict struct {
	nextHop uint32
	err     uint16
}

func runStagedVariant(dp *Dataplane, fn NodeFn, f *Frame) []stagedVerdict {
	n := &dp.Nodes[dp.ip4LookupNode]
	for i := 0; i < f.N; i++ {
		m := &dp.Pool.meta[f.Buffers[i]]
		m.NextHop = 0
		m.Error = 0
	}
	fn(dp, n, f)
	out := make([]stagedVerdict, f.N)
	for i := 0; i < f.N; i++ {
		m := &dp.Pool.meta[f.Buffers[i]]
		out[i] = stagedVerdict{m.NextHop, uint16(m.Error)}
	}
	stagedDrain(dp)
	return out
}

// scalarLookupBody is the scalar loop with the adaptive dispatch pinned off,
// so the differential test compares the two bodies regardless of table size.
func scalarLookupBody(dp *Dataplane, n *Node, in *Frame) {
	saved := lookupForceScalar
	lookupForceScalar, lookupForceStaged = true, false
	ip4LookupFn(dp, n, in)
	lookupForceScalar = saved
}

// TestStagedLookupDifferential: the staged body matches the scalar body
// packet-for-packet across mixed hit/miss traffic on a deep table, including
// odd frame sizes.
func TestStagedLookupDifferential(t *testing.T) {
	dp := NewForwarder(Config{Routes: 64})
	stagedBuildFib(dp, 20000, 7)
	ids := benchSetup(t, dp, 256)
	rng := rand.New(rand.NewSource(9))

	for round := 0; round < 200; round++ {
		dsts := make([]uint32, 256)
		for i := range dsts {
			switch rng.Intn(3) {
			case 0: // guaranteed hit on the harness routes
				dsts[i] = RouteDst(rng.Intn(64), uint16(rng.Intn(1<<16)))
			case 1: // random: mix of deep-table hits and misses
				dsts[i] = rng.Uint32()
			default: // edge values
				edge := []uint32{0, 0xffffffff, 0x10000000, 0xefffffff}
				dsts[i] = edge[rng.Intn(len(edge))]
			}
		}
		f := stagedFrame(dp, ids, dsts)
		want := runStagedVariant(dp, scalarLookupBody, &f)
		got := runStagedVariant(dp, ip4LookupStagedFn, &f)
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("round %d pkt %d dst %08x: staged %+v want %+v", round, i, dsts[i], got[i], want[i])
			}
		}
	}
	for _, n := range []int{1, 2, 3, 5, 7, 63, 255} {
		dsts := make([]uint32, n)
		for i := range dsts {
			dsts[i] = rng.Uint32()
		}
		f := stagedFrame(dp, ids[:n], dsts)
		want := runStagedVariant(dp, scalarLookupBody, &f)
		got := runStagedVariant(dp, ip4LookupStagedFn, &f)
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("size %d pkt %d mismatch", n, i)
			}
		}
	}
}

// TestStagedLookupAdaptiveSwitch: the auto heuristic flips exactly at the
// threshold, tracks deletes back below it, and forwarding stays correct on
// both sides of the flip.
func TestStagedLookupAdaptiveSwitch(t *testing.T) {
	savedMin := stagedLookupMin
	savedF, savedS := lookupForceScalar, lookupForceStaged
	defer func() {
		stagedLookupMin = savedMin
		lookupForceScalar, lookupForceStaged = savedF, savedS
	}()
	lookupForceScalar, lookupForceStaged = false, false

	dp := NewForwarder(Config{Routes: 64})
	base := 0
	for _, f := range dp.v4Fibs {
		base += len(f.routes)
	}
	stagedLookupMin = base + 10

	if dp.lookupUseStaged() {
		t.Fatal("staged selected below threshold")
	}
	for i := 0; i < 10; i++ { // cross the threshold
		dp.v4Fibs[0].Insert(0x20000000+uint32(i)<<8, 24, 1)
	}
	if !dp.lookupUseStaged() {
		t.Fatal("staged not selected at threshold")
	}
	// replace-not-add must not double count
	dp.v4Fibs[0].Insert(0x20000000, 24, 2)
	n := 0
	for _, f := range dp.v4Fibs {
		n += len(f.routes)
	}
	if n != base+10 {
		t.Fatalf("replace changed route count: %d != %d", n, base+10)
	}
	dp.v4Fibs[0].Delete(0x20000000, 24) // drop back below
	if dp.lookupUseStaged() {
		t.Fatal("staged still selected after delete below threshold")
	}

	// forwarding correctness on both sides of the flip
	ids := benchSetup(t, dp, 64)
	dsts := make([]uint32, 64)
	for i := range dsts {
		dsts[i] = RouteDst(i%64, uint16(i))
	}
	f := stagedFrame(dp, ids, dsts)
	below := runStagedVariant(dp, ip4LookupFn, &f)
	dp.v4Fibs[0].Insert(0x20000000, 24, 2) // back above
	if !dp.lookupUseStaged() {
		t.Fatal("expected staged after re-insert")
	}
	above := runStagedVariant(dp, ip4LookupFn, &f)
	for i := range below {
		if below[i] != above[i] {
			t.Fatalf("pkt %d verdict changed across the adaptive flip: %+v vs %+v", i, below[i], above[i])
		}
	}
}

// BenchmarkStagedLookup: scalar vs staged node bodies over a 256-packet frame,
// per table size and traffic pattern. ns/pkt reported as a metric.
func BenchmarkStagedLookup(b *testing.B) {
	variants := []struct {
		name string
		fn   NodeFn
	}{
		{"scalar", scalarLookupBody},
		{"staged", ip4LookupStagedFn},
	}
	for _, routes := range []int{1_000, 1_000_000} {
		dp := NewForwarder(Config{Routes: 64})
		stagedBuildFib(dp, routes, int64(routes))
		ids := benchSetup(b, dp, 256)
		rng := rand.New(rand.NewSource(21))
		hot := make([]uint32, 256)
		for i := range hot {
			hot[i] = RouteDst(i%64, uint16(i*7))
		}
		uni := make([]uint32, 1<<16)
		for i := range uni {
			uni[i] = rng.Uint32()%0xdf000000 + 0x10000000
		}
		patterns := []struct {
			name string
			dsts []uint32
		}{{"hot64", hot}, {"uniform", uni}}
		var f Frame
		for _, id := range ids {
			f.Buffers[f.N] = id
			f.N++
		}
		l3s := make([]int, len(ids))
		for i, id := range ids {
			l3s[i] = int(dp.Pool.meta[id].L3Off)
		}
		for _, pat := range patterns {
			for _, v := range variants {
				b.Run(fmt.Sprintf("routes=%d/%s/%s", routes, pat.name, v.name), func(b *testing.B) {
					n := &dp.Nodes[dp.ip4LookupNode]
					mask := len(pat.dsts) - 1
					pos := 0
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						for j := 0; j < f.N; j++ {
							m := &dp.Pool.meta[f.Buffers[j]]
							d := dp.Pool.Bytes(f.Buffers[j], m)
							binary.BigEndian.PutUint32(d[l3s[j]+16:l3s[j]+20], pat.dsts[(pos+j)&mask])
						}
						pos += f.N
						v.fn(dp, n, &f)
						stagedDrain(dp)
					}
					b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(f.N), "ns/pkt")
				})
			}
		}
	}
}

// TestStagedLookupPerTableThreshold: the auto heuristic keys on the LARGEST
// single table, not the sum. A packet walks exactly one table, so six VRFs
// with 200k routes each are six small tries, not one 1.2M-route one; summing
// selected the staged body there and cost ~5% (measured, 130.2 vs 123.3
// cyc/hop on the fwdbench rig; docs/RESULTS-SIMD-BATCH.md addendum).
func TestStagedLookupPerTableThreshold(t *testing.T) {
	savedMin := stagedLookupMin
	savedF, savedS := lookupForceScalar, lookupForceStaged
	defer func() {
		stagedLookupMin = savedMin
		lookupForceScalar, lookupForceStaged = savedF, savedS
	}()
	lookupForceScalar, lookupForceStaged = false, false

	dp := NewForwarder(Config{Routes: 64})
	t1 := dp.V4FibIndex(1) // second table
	base := len(dp.v4Fibs[0].routes)

	// Threshold above either table alone, below their sum.
	stagedLookupMin = base + 40
	for i := 0; i < 30; i++ { // table 0: base+30 (< threshold)
		dp.v4Fibs[0].Insert(0x30000000+uint32(i)<<8, 24, 1)
	}
	for i := 0; i < 30; i++ { // table 1: 30 (< threshold); sum crosses it
		dp.v4Fibs[t1].Insert(0x40000000+uint32(i)<<8, 24, 1)
	}
	if dp.lookupUseStaged() {
		t.Fatalf("staged selected from SUMMED tables (max %d, sum %d, min %d): a packet walks one table",
			base+30, base+60, stagedLookupMin)
	}
	for i := 30; i < 45; i++ { // push table 0 alone past the threshold
		dp.v4Fibs[0].Insert(0x30000000+uint32(i)<<8, 24, 1)
	}
	if !dp.lookupUseStaged() {
		t.Fatal("staged not selected when one table crosses the threshold")
	}
}
