package dataplane

// Staged IPv4 lookup: an adaptive, memory-level-parallel variant of the
// ip4-lookup node for LARGE routing tables.
//
// The scalar node walks each packet's trie path (1-3 dependent loads) one
// packet at a time; on a table too big for the last-level cache every packet
// stalls on DRAM serially. This variant restructures the same work into
// whole-frame passes: pass 0 extracts all destinations and issues every
// packet's independent root-ply load, passes 1-2 walk the child plies only for
// the still-unresolved subset. The loads within a pass are independent, so the
// memory system overlaps them, which is what a prefetching quad loop buys in C.
// Results are packet-for-packet identical to the scalar node
// (TestStagedLookupDifferential enforces it).
//
// Measured (EPYC 4244P, docs/RESULTS-SIMD-BATCH.md): +5.5% single-core
// forwarded pps with real I/O on a DRAM-resident FIB (12M routes), ~null when
// the trie working set fits L3, about -4% on tiny/hot tables (the staging
// arrays cost more than they hide). Hence ADAPTIVE selection, once per frame:
// staged only when the total v4 route count says the table is big. Route
// scale is a proxy for both working-set size and flow diversity; the
// TERAPLANE_LOOKUP env escape hatch covers pathological cases (a huge table with
// extremely concentrated traffic, or calibration runs).
//
//	TERAPLANE_LOOKUP=auto|staged|scalar   selection mode (default auto)
//	TERAPLANE_LOOKUP_STAGED_MIN=N         auto threshold, total v4 routes (default 1e6)
//
// The 1e6 default was CALIBRATED on both target CPUs and needs no per-CPU
// tuning (docs/RESULTS-SIMD-BATCH.md, "9275F calibration"): staged is a wash
// at 100k routes and already positive at 1M on both the 32 MB-L3 EPYC 4244P
// and the "256 MB-L3" EPYC 9275F. The 9275F's marketing L3 is 8 x 32 MB CCX
// slices and a single worker core only allocates into its own CCD's slice, so
// its effective per-core cache — and therefore this threshold — matches the
// small box. Don't raise the default for big-L3 parts without re-measuring.

import (
	"encoding/binary"
	"github.com/atoonk/teraplane/internal/envknob"
	"strconv"
)

const stagedLookupMinDefault = 1_000_000

var (
	lookupForceStaged bool
	lookupForceScalar bool
	stagedLookupMin   = stagedLookupMinDefault
)

func init() {
	switch envknob.Get("LOOKUP") {
	case "staged":
		lookupForceStaged = true
	case "scalar":
		lookupForceScalar = true
	}
	if v := envknob.Get("LOOKUP_STAGED_MIN"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			stagedLookupMin = n
		}
	}
}

// lookupUseStaged decides, once per frame, whether ip4-lookup should run the
// staged body. Auto mode compares the LARGEST single table against the
// threshold — a map-header read per table, a few nanoseconds per 256 packets.
//
// Largest, not the sum: a packet walks exactly one table, so only that
// table's working set decides whether its trie loads miss. Summing counted a
// six-VRF router with 200k routes each as a 1.2M-route deployment and
// selected the staged body, which is ~5% slower when the per-table trie is
// still cache-resident (measured on the fwdbench rig: 130.2 vs 123.3
// cyc/hop at 6x200k; docs/RESULTS-SIMD-BATCH.md addendum).
//
// Known limitation, deliberate: route count is still only a proxy for the
// working set the TRAFFIC touches. A huge table with concentrated traffic
// stays cache-hot and would run faster scalar; the addendum has the data and
// the follow-up idea (select on observed spread). TERAPLANE_LOOKUP=scalar is the
// escape hatch meanwhile.
func (dp *Dataplane) lookupUseStaged() bool {
	if lookupForceScalar {
		return false
	}
	if lookupForceStaged {
		return true
	}
	for _, f := range dp.v4Fibs {
		if len(f.routes) >= stagedLookupMin {
			return true
		}
	}
	return false
}

// ip4LookupStagedFn is the staged body. It MUST stay behaviorally identical
// to the scalar loop in ip4LookupFn, including the next-table re-resolution
// and ECMP object paths.
func ip4LookupStagedFn(dp *Dataplane, n *Node, in *Frame) {
	var nexts [MaxFrame]uint8
	p := dp.Pool
	fibs, binding := dp.v4Fibs, dp.ifV4Fib

	var (
		dst  [MaxFrame]uint32
		fib  [MaxFrame]*V4Fib
		adj  [MaxFrame]uint32
		l3a  [MaxFrame]int32
		pend [MaxFrame]int32 // indices still holding an odd (ply) leaf
		leaf [MaxFrame]uint32
	)

	// Pass 0: extract dst, bind FIB, load the root leaf. All independent.
	np := 0
	for i := 0; i < in.N; i++ {
		id := in.Buffers[i]
		m := &p.meta[id]
		data := p.Bytes(id, m)
		l3 := int(m.L3Off)
		l3a[i] = int32(l3)
		d := binary.BigEndian.Uint32(data[l3+16 : l3+20])
		dst[i] = d
		f := fibs[binding[m.InputIf]]
		fib[i] = f
		l := f.rootLeaves[d>>16]
		if l&1 == 0 {
			adj[i] = l >> 1
		} else {
			leaf[i] = l
			pend[np] = int32(i)
			np++
		}
	}
	// Pass 1: second ply (/17../24). Loads across pending packets are independent.
	np2 := 0
	for k := 0; k < np; k++ {
		i := pend[k]
		f := fib[i]
		l := f.plies[leaf[i]>>1].leaves[(dst[i]>>8)&0xff]
		if l&1 == 0 {
			adj[i] = l >> 1
		} else {
			leaf[i] = l
			pend[np2] = i // compact in place: np2 <= k always
			np2++
		}
	}
	// Pass 2: final ply (/25../32); the leaf is always an adjacency here.
	for k := 0; k < np2; k++ {
		i := pend[k]
		f := fib[i]
		adj[i] = f.plies[leaf[i]>>1].leaves[dst[i]&0xff] >> 1
	}
	// Final pass: rare paths + verdicts (identical to the scalar body).
	for i := 0; i < in.N; i++ {
		a := adj[i]
		for d := 0; fwdKind(a) == fwdNextTable && d < nextTableMaxDepth; d++ {
			a = fibs[fwdNextTableTarget(a)].Lookup(dst[i])
		}
		if mm := &p.meta[in.Buffers[i]]; mm.NextHop >= fwdMemberSelMin {
			a = dp.fwdOverride(mm, a, false) // Intent-Based Forwarding (forwarding.go)
		}
		if fwdKind(a) == fwdDrop { // discard (blackhole) route: intentional drop
			m := &p.meta[in.Buffers[i]]
			m.Error = ErrDiscardRoute
			nexts[i] = NextDrop
			continue
		}
		if fwdIsObj(a) {
			id := in.Buffers[i]
			m := &p.meta[id]
			a = dp.resolveFwd(a, flowHash4(p.Bytes(id, m), int(l3a[i])))
			if fwdKind(a) == fwdMplsLabel { // labelled route: impose the stack
				m.NextHop = a
				nexts[i] = lookupNextMpls
				continue
			}
		}
		id := in.Buffers[i]
		m := &p.meta[id]
		if a != 0 {
			m.NextHop = a
			nexts[i] = NextForward
		} else {
			m.Error = ErrNoRoute
			nexts[i] = NextDrop
		}
	}
	dp.EnqueueByNext(n, in, &nexts)
}
