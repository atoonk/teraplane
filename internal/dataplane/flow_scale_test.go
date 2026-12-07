package dataplane

import (
	"runtime"
	"testing"
	"time"
)

// Flow-table memory at scale (gate G5: 1M v4 flows ≤ 128 MB flow-attributable).
//
// Measured, not derived from sizeof: the slab is only part of it. The index
// shards, the wheel, and the per-shard slot arrays all scale with capacity,
// and a design that quoted "64 bytes a flow" while the index quietly cost
// another 32 would pass arithmetic and fail a box.
func TestFlowScaleMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("scale: -short")
	}
	const n = 1 << 20

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	h := NewFlowTable(n, time.Now().Unix())
	ft := h.Table()
	nowSec := ft.nowSec(time.Now().Unix())
	created := 0
	for i := 0; i < n; i++ {
		k := makeSessKey(flowProtoTCP, 0x0a000000|uint32(i&0xffffff), 0xcb000001,
			uint16(1024+i%60000), 443, 0)
		if ft.create(k, 1, nowSec, tcpFlagSYN, true) != idxNil {
			created++
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)

	if created < n*9/10 {
		t.Fatalf("only %d of %d flows were created; the measurement below would "+
			"describe a table that never filled", created, n)
	}
	heap := after.HeapAlloc - before.HeapAlloc
	perFlow := float64(heap) / float64(created)
	t.Logf("%d flows: %.1f MB total, %.1f bytes/flow (record 64 + index + wheel)",
		created, float64(heap)/(1<<20), perFlow)
	if mb := float64(heap) / (1 << 20); mb > 128 {
		t.Fatalf("G5: %.1f MB for %d flows, gate is 128 MB", mb, created)
	}
	// The table must still be correct at this size, not merely present.
	if v := ft.Verify(); len(v) != 0 {
		t.Fatalf("invariants at 1M flows: %s", v[0].String())
	}
	if got := h.Stats().Active; got != created {
		t.Fatalf("active=%d, created=%d", got, created)
	}

	// And it must drain: a table that fills but cannot empty is a leak with a
	// long fuse.
	base := ft.epoch
	stall, last := 0, h.Stats().Active
	for s := int64(0); s < 400000 && h.Stats().Active > 0; s++ {
		h.SweepControlPlane(base + 4000 + s)
		if cur := h.Stats().Active; cur < last {
			last, stall = cur, 0
		} else if stall++; stall > 20000 {
			t.Fatalf("the drain stalled with %d of %d flows live", cur, created)
		}
	}
	if got := h.Stats().Active; got != 0 {
		t.Fatalf("%d flows survived the drain", got)
	}
	if v := ft.Verify(); len(v) != 0 {
		t.Fatalf("invariants after draining 1M flows: %s", v[0].String())
	}
}
