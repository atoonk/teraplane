package dataplane

import (
	"fmt"
	"unsafe"
)

// Flow-table invariant checking (M1, docs/DESIGN-DPI.md §9).
//
// The CGNAT campaign's lesson, applied before rather than after: every serious
// bug in that store was a violation of one stated invariant, and none of them
// was visible until a 32-bit counter wrapped past four billion two orders of
// magnitude downstream. Verify() is the general form of the check, and it
// ships with the table rather than arriving after the first corruption.
//
// Three lessons from nat_verify.go's own three defects are built in here:
//
//   - Allocation-free walking. The NAT version allocated a map per session and
//     per wheel slot — 262,144 map allocations per walk, 1.5 seconds at 1.9M
//     sessions, ~50 million packets lost. Flat slices sized once.
//   - No timing-based confirmation. It tried to distinguish real violations
//     from mid-creation records with a second walk 50 ms later, and reported
//     213 "confirmed" violations that were the instrument observing its own
//     interference — those records were blocked on the very locks the walk
//     held. The exact test is the published bit.
//   - Bounded output. A corrupted table can produce millions of findings.

const flowVerifyMaxViolations = 256

// FlowViolation is one broken invariant.
type FlowViolation struct {
	Check  string // stable check name, e.g. "wheel-duplicate"
	Flow   uint32 // record index, or idxNil when not record-specific
	Detail string
}

func (v FlowViolation) String() string {
	if v.Flow == idxNil {
		return fmt.Sprintf("%s: %s", v.Check, v.Detail)
	}
	return fmt.Sprintf("%s: flow %d: %s", v.Check, v.Flow, v.Detail)
}

// Verify walks the whole table and reports every broken invariant, bounded at
// flowVerifyMaxViolations. It takes each shard's lock in turn (never all at
// once) and allocates only its scratch arrays, so a walk on a live box costs
// forwarding throughput but does not stall it. Still control-plane only.
//
// Verify is EXACT ON A QUIESCENT TABLE. Its cross-record checks — "every live
// record has exactly one forward entry, one reverse entry and one wheel link"
// — compare facts gathered at different moments, so on a table under traffic a
// record created between two phases of the walk looks like a violation. That
// is not a hypothetical: it is what nat_verify.go's second and third defects
// were, and chasing it with a second walk 50ms later produced 213 "confirmed"
// violations that were the instrument watching itself.
//
// So there are two entry points, and the difference is which invariants can be
// PROVEN rather than which are convenient:
//
//	Verify()      every invariant; requires a quiescent table
//	VerifyLive()  only the shard-local invariants, each proven under the
//	              shard lock that governs it, so it is exact under traffic
func (ft *flowTableG[A]) Verify() []FlowViolation { return ft.verify(false) }

// VerifyLive checks the invariants that are provable while traffic runs: a
// record filed in two chains, a chain that cycles, a record whose wheelSlot
// disagrees with where it is filed, and a freed record still reachable. Each
// is decided entirely inside one shard's lock, which is also the lock any
// mutation of that shard must hold — so a finding here is real, and a clean
// result does not depend on the table holding still.
func (ft *flowTableG[A]) VerifyLive() []FlowViolation { return ft.verify(true) }

func (ft *flowTableG[A]) verify(live bool) []FlowViolation {
	var out []FlowViolation
	add := func(check string, idx uint32, format string, args ...any) {
		if len(out) < flowVerifyMaxViolations {
			out = append(out, FlowViolation{check, idx, fmt.Sprintf(format, args...)})
		}
	}

	// hw is a SNAPSHOT of how far the slab has been handed out. Records
	// created after this sample legitimately carry indices at or past it, and
	// reporting those as corruption is the instrument observing its own
	// interference — nat_verify.go's second defect, which produced 416
	// findings that were clean a second later. The provable rule instead:
	//
	//	idx >= slab.limit   impossible, always corruption
	//	idx in [hw, limit)  simply newer than this walk; not examined
	//
	// So the walk covers everything it sampled and says nothing about what
	// arrived while it ran.
	hw := ft.slab.highWater()
	limit := ft.slab.limit
	if hw == 0 {
		return nil
	}
	// Scratch, allocated once: how many wheel chains claim each record, how
	// many index entries point at it, and which slot the wheel says it is in.
	inWheel := make([]uint8, hw)
	wheelSlotSeen := make([]uint32, hw)
	// wheelShardSeen is the shard a record was last seen filed in, +1 (0 =
	// never seen). It exists because "this record is in two chains" is only
	// PROVABLE when both sightings happen inside one shard's lock hold: the
	// census takes the 256 shard locks one at a time, so a record legitimately
	// freed from shard 15 and re-created into shard 90 between two holds is
	// seen twice and is not corrupt. Reporting that was this instrument's own
	// version of nat_verify.go crying wolf, and it cost a long hunt through
	// code that turned out to be correct.
	wheelShardSeen := make([]uint32, hw)
	fwdEntries := make([]uint8, hw)
	revEntries := make([]uint8, hw)
	for i := range wheelSlotSeen {
		wheelSlotSeen[i] = idxNil
	}

	// --- free list ---------------------------------------------------------
	if _, ok := ft.slab.freeListLen(); !ok {
		add("free-list", idxNil, "free list is malformed (cycle, range, or count mismatch)")
	}

	// --- wheel census ------------------------------------------------------
	for s := range ft.wheel.shards {
		ws := &ft.wheel.shards[s]
		sh := &ft.index.shards[s]
		sh.mu.RLock()
		for slot := uint32(0); slot < flowWheelSlots; slot++ {
			steps := 0
			for idx := ws.slots[slot]; idx != idxNil; {
				if idx >= limit {
					add("wheel-range", idx, "chain in shard %d slot %d names an impossible index (slab limit %d)", s, slot, limit)
					break
				}
				if idx >= hw {
					break // created after the snapshot; not this walk's business
				}
				if inWheel[idx] == 255 {
					break
				}
				inWheel[idx]++
				if inWheel[idx] > 1 {
					sameShard := wheelShardSeen[idx] == uint32(s)+1
					// Within one shard: proven under the lock we hold, always
					// real — this is commit be4aec0's exact bug shape.
					// Across shards: only meaningful on a quiescent table.
					if sameShard || !live {
						add("wheel-duplicate", idx, "appears in %d wheel chains: shard %d slot %d AND shard %d slot %d",
							inWheel[idx], s, slot, wheelShardSeen[idx]-1, wheelSlotSeen[idx])
					}
				}
				wheelSlotSeen[idx] = slot
				wheelShardSeen[idx] = uint32(s) + 1
				f := ft.slab.at(idx)
				if f.wheelSlot != slot {
					add("wheel-slot-mismatch", idx, "filed in slot %d but its wheelSlot says %d", slot, f.wheelSlot)
				}
				if f.state.Load()&flowStPublished == 0 {
					add("wheel-freed", idx, "unpublished record is filed in shard %d slot %d", s, slot)
				}
				next := f.wheelNext
				if next == idx {
					add("wheel-cycle", idx, "record is its own successor in shard %d slot %d", s, slot)
					break
				}
				idx = next
				steps++
				if steps > int(hw)+1 {
					add("wheel-runaway", idx, "chain in shard %d slot %d exceeds the table size", s, slot)
					break
				}
			}
		}
		sh.mu.RUnlock()
	}

	// --- index census ------------------------------------------------------
	ft.index.walkEntries(func(idx uint32, rev bool) {
		if idx >= limit {
			add("index-range", idx, "index entry names an impossible index (slab limit %d)", limit)
			return
		}
		if idx >= hw {
			return // created after the snapshot
		}
		if rev {
			if revEntries[idx] < 255 {
				revEntries[idx]++
			}
		} else {
			if fwdEntries[idx] < 255 {
				fwdEntries[idx]++
			}
		}
		if ft.slab.at(idx).state.Load()&flowStPublished == 0 {
			add("index-freed", idx, "unpublished record is reachable through the index (rev=%v)", rev)
		}
	})

	// --- per-record consistency -------------------------------------------
	// Cross-record: these compare the wheel census against the index census
	// against the record, all sampled at different moments. Only meaningful
	// once the table has stopped moving.
	if live {
		return out
	}
	for idx := uint32(0); idx < hw; idx++ {
		f := ft.slab.at(idx)
		st := f.state.Load()
		published := st&flowStPublished != 0
		dying := st&flowStDying != 0
		if !published {
			// A free record must be reachable from nothing.
			if fwdEntries[idx]+revEntries[idx] != 0 || inWheel[idx] != 0 {
				add("free-reachable", idx, "free record has %d fwd, %d rev index entries and %d wheel links",
					fwdEntries[idx], revEntries[idx], inWheel[idx])
			}
			continue
		}
		if dying {
			// Claimed but not yet reclaimed: the forward entry and wheel link
			// are already gone, the reverse entry may still be there. This is
			// a legal transient, not a violation.
			continue
		}
		if fwdEntries[idx] != 1 {
			add("index-fwd-count", idx, "live record has %d forward index entries, want 1", fwdEntries[idx])
		}
		// A symmetric tuple (same address and port both ways) has one entry
		// serving both directions, by construction in create().
		if want := uint8(1); st&flowStSymmetric != 0 {
			if revEntries[idx] != 0 {
				add("index-rev-count", idx, "symmetric record has %d reverse index entries, want 0", revEntries[idx])
			}
		} else if revEntries[idx] != want {
			add("index-rev-count", idx, "live record has %d reverse index entries, want 1", revEntries[idx])
		}
		if inWheel[idx] != 1 {
			// A record mid-creation is published and index-inserted before it
			// is filed in the wheel. The exact test for that is wheelSlot,
			// not a timing window (nat_verify.go's third defect).
			if !(inWheel[idx] == 0 && f.wheelSlot == idxNil) {
				add("wheel-orphan", idx, "live record appears in %d wheel chains (wheelSlot=%d)",
					inWheel[idx], f.wheelSlot)
			}
		}
	}

	// --- gauges vs the live set -------------------------------------------
	gauge := ft.tcpN.Load() + ft.udpN.Load() + ft.icmpN.Load() + ft.otherN.Load()
	if slabLive := ft.slab.live(); gauge != int64(slabLive) {
		add("proto-gauge", idxNil, "per-protocol gauges sum to %d, slab reports %d live", gauge, slabLive)
	}
	for name, v := range map[string]int64{
		"tcp": ft.tcpN.Load(), "udp": ft.udpN.Load(),
		"icmp": ft.icmpN.Load(), "other": ft.otherN.Load(),
	} {
		if v < 0 {
			add("proto-negative", idxNil, "%s flow count is negative (%d)", name, v)
		}
	}
	return out
}

// Test-only helpers. sizeof* keep the record layout honest (a flowRec that
// grows past one cache line is a performance regression the size test catches
// before a benchmark does), and unlinkLockedUnsafeForTest lets a test build the
// corrupt states Verify must catch.
func sizeofFlowRec() int  { return int(unsafe.Sizeof(flowRec{})) }
func sizeofFlowRec6() int { return int(unsafe.Sizeof(flowRec6{})) }
func sizeofIdxSlot() int  { return int(unsafe.Sizeof(idxSlot{})) }

func (w *flowWheelG[A]) unlinkLockedUnsafeForTest(ft *flowTableG[A], idx uint32) {
	f := ft.slab.at(idx)
	h := ft.index.key.keyOf(f, false).hash()
	sh := ft.index.shardFor(h)
	sh.mu.Lock()
	w.unlinkLocked(ft, idx, 0)
	sh.mu.Unlock()
}

// sizeofACLRule reports the compiled match-rule size, guarded by a test: the
// rule array scales with the ruleset, so its size is a design constraint.
func sizeofACLRule() int { return int(unsafe.Sizeof(aclRule{})) }

func sizeofSessKey() int  { return int(unsafe.Sizeof(sessKey{})) }
func sizeofSessKey6() int { return int(unsafe.Sizeof(sessKey6{})) }
func sizeofDPISlot() int  { return int(unsafe.Sizeof(dpiSlot{})) }
