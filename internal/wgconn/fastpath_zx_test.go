package wgconn

import (
	"fmt"
	"testing"

	zxreplay "golang.zx2c4.com/wireguard/replay"
)

// TestReplayWindowZXMatchesTheRealFilter pins replayWindowZX to the zx2c4
// packetio fork's real replay.Filter, the way TestReplayWindowMatchesTheRealFilter
// pins the Tailscale fork's. The transmit batch cap is sized against this
// constant, so a fork whose window shrank would leave the bound too loose and
// the far peer would drop valid packets as replays.
func TestReplayWindowZXMatchesTheRealFilter(t *testing.T) {
	const top = 1 << 20
	var f zxreplay.Filter
	if !f.ValidateCounter(top, ^uint64(0)>>1) {
		t.Fatal("filter rejected the first counter")
	}
	if !f.ValidateCounter(top-replayWindowZX, ^uint64(0)>>1) {
		t.Errorf("a counter %d behind the top was rejected: the real window is "+
			"SMALLER than replayWindowZX, so every batch bound is too loose", replayWindowZX)
	}
	var g zxreplay.Filter
	if !g.ValidateCounter(top, ^uint64(0)>>1) {
		t.Fatal("filter rejected the first counter")
	}
	if g.ValidateCounter(top-replayWindowZX-1, ^uint64(0)>>1) {
		t.Errorf("a counter %d behind the top was accepted: the real window is "+
			"LARGER than replayWindowZX, so the bound is needlessly tight", replayWindowZX+1)
	}
}

// TestTxBatchZXStaysInsideTheKernelWindow: the static driver's batch bound is
// sized for a PEER's window, and the smallest peer window in the field is the
// kernel's (8192; upstream wireguard-go 8128). The fork's own 131008 must not
// leak into the bound: a wrong assumption here is silent loss at a kernel
// peer, counted there as replays.
func TestTxBatchZXStaysInsideTheKernelWindow(t *testing.T) {
	t.Setenv("TERAPLANE_WG_TXBATCH", "")
	for _, workers := range []int{1, 8, 32, 48, 63, 64} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			bm, err := txBatchMaxForZX(workers)
			if err != nil {
				t.Fatalf("txBatchMaxForZX(%d): %v", workers, err)
			}
			if worst := workers*bm - 1; worst+slowPathReserve > replayWindow {
				t.Errorf("workers=%d batch=%d: worst case %d plus the %d reserve exceeds the %d-packet kernel window",
					workers, bm, worst, slowPathReserve, replayWindow)
			}
			want, _ := txBatchMaxFor(workers)
			if bm != want {
				t.Errorf("workers=%d: static bound %d differs from the shared bound %d", workers, bm, want)
			}
		})
	}
}
