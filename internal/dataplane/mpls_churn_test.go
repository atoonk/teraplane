package dataplane

// MPLS lifecycle hardening: label routes and labelled IP routes churn
// (install / replace / delete, single-path and ECMP, swap<->PHP<->pop
// transitions) WHILE traffic flows, and the object pools must stay balanced —
// no leaked adjacencies, load-balances, or label objects, and no buffer leak.
// This is the M5 concern: the refcount paths (allocMplsLbl/mplsLblRelease,
// the LB-of-label-objects handleRetain generalization, the MPLS-adjacency
// sibling) are exercised far past the happy path.

import (
	"encoding/binary"
	"testing"
)

// mplsChurnBaseline records the object-pool occupancy of a fresh rig so a
// churn loop can assert it returns to exactly this after withdrawing
// everything it added.
func mplsChurnBaseline(dp *Dataplane) (adj, lb, obj int) {
	adj, _ = dp.AdjInUse()
	lb, _ = dp.LBInUse()
	obj, _ = dp.MplsLblInUse()
	return
}

func TestMplsChurnObjectBalance(t *testing.T) {
	dp := mplsRig(t)
	baseAdj, baseLB, baseObj := mplsChurnBaseline(dp)

	swapFrame := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 60)}, mplsPayload4(mHostIP, 0x08080808, 64, 1))
	imposeFrame := func() []byte {
		f := make([]byte, EthHeaderLen)
		copy(f[0:6], mIf0MAC[:])
		copy(f[6:12], mHostMAC[:])
		binary.BigEndian.PutUint16(f[12:14], EtherTypeIPv4)
		return append(f, mplsPayload4(mHostIP, 0x08080808, 64, 1)...)
	}()

	// Each iteration installs a swap label, a labelled route, and their ECMP
	// variants; sends traffic through them; then transitions and finally
	// withdraws everything — the pools must return to baseline every round.
	for round := 0; round < 200; round++ {
		// swap -> forward -> mutate to swap-and-push -> to PHP -> to pop
		dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
		inject(t, dp, 1, swapFrame)
		dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{17000, 16002}}})
		inject(t, dp, 1, swapFrame)
		dp.AddMplsSwap(16001, []MplsPath{ // ECMP swap
			{NextHop: mCoreANH, IfID: 1, Out: []uint32{16101}},
			{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16102}},
		})
		inject(t, dp, 1, swapFrame)
		dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2}}) // -> PHP
		inject(t, dp, 1, swapFrame)
		dp.AddMplsPop(16001, MplsPayloadV4, 0, true) // -> pop
		dp.DeleteMplsLabel(16001)

		// labelled IP route, single then ECMP, then withdrawn
		dp.AddRouteV4Labels(0x08080000, 16, mCoreANH, 1, []uint32{16001})
		inject(t, dp, 0, imposeFrame)
		dp.AddRouteV4MultiLabels(0x08080000, 16,
			[]uint32{mCoreANH, mCoreBNH}, []uint16{1, 2},
			[][]uint32{{16001}, {16002}}, nil)
		inject(t, dp, 0, imposeFrame)
		dp.DeleteRouteV4(0x08080000, 16, 1)
	}

	adj, lb, obj := mplsChurnBaseline(dp)
	if adj != baseAdj {
		t.Errorf("adjacency leak: %d in use, baseline %d", adj, baseAdj)
	}
	if lb != baseLB {
		t.Errorf("load-balance leak: %d in use, baseline %d", lb, baseLB)
	}
	if obj != baseObj {
		t.Errorf("label-object leak: %d in use, baseline %d", obj, baseObj)
	}
	checkNoLeak(t, dp)
}

// TestMplsChurnInterfaceToggle: enabling/disabling MPLS on an interface
// mid-traffic must never leak or misforward — a labelled frame is refused the
// instant the interface is disabled and accepted again when re-enabled.
func TestMplsChurnInterfaceToggle(t *testing.T) {
	dp := mplsRig(t)
	dp.AddMplsSwap(16001, []MplsPath{{NextHop: mCoreBNH, IfID: 2, Out: []uint32{16002}}})
	frame := mkMplsFrame(mIf1MAC, []uint32{mplsWord(16001, 0, true, 60)}, mplsPayload4(mHostIP, 0x08080808, 64, 1))
	for i := 0; i < 100; i++ {
		out, _ := inject(t, dp, 1, frame)
		if out == nil {
			t.Fatalf("round %d: not switched while enabled: %v", i, dp.Drops)
		}
		dp.SetInterfaceMpls(1, false)
		if out, _ := inject(t, dp, 1, frame); out != nil {
			t.Fatalf("round %d: switched while MPLS disabled", i)
		}
		dp.SetInterfaceMpls(1, true)
	}
	if dp.Drops[ErrMPLSDisabled] != 100 {
		t.Fatalf("mpls-disabled drops = %d, want 100", dp.Drops[ErrMPLSDisabled])
	}
	checkNoLeak(t, dp)
}
