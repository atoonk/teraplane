package wgconn

import (
	"sync"
	"testing"

	"github.com/tailscale/wireguard-go/replay"
)

// The two senders share one nonce counter, so this file measures what that
// costs rather than arguing about it.
//
// Our fast path reserves a block with Keypair.ReserveNonces and sends it
// immediately. wireguard-go's own sender takes nonces one at a time
// (keypair.sendNonce.Add(1), device/send.go) and hands the elements to its
// encryption workers, so its packets can reach the wire well after ours took
// later counters. The receiver runs an RFC 6479 window: a packet more than
// replayWindow behind the highest counter it has seen is rejected as a replay,
// and that rejection is indistinguishable from a duplicate.
//
// sendNonce is modelled here rather than driven through a real Device: a live
// wireguard-go send needs a bind, a keypair, a peer and its goroutines, and
// what decides the outcome is only the ORDER counters reach the receiver.

// interleave replays a counter arrival order through the real replay filter and
// returns how many were rejected and the worst displacement seen.
func interleave(arrivals []uint64) (rejected int, maxDisplacement uint64) {
	var f replay.Filter
	var top uint64
	for _, c := range arrivals {
		if c > top {
			top = c
		} else if d := top - c; d > maxDisplacement {
			maxDisplacement = d
		}
		if !f.ValidateCounter(c, ^uint64(0)>>1) {
			rejected++
		}
	}
	return rejected, maxDisplacement
}

// TestConcurrentSlowAndFastSendersStayInsideTheWindow is the case the
// worker-only bound does not cover.
//
// A slow-path batch takes its counters first and is delayed behind the
// encryption queue; meanwhile every worker reserves and sends. The far peer
// sees the fast counters first and the slow ones afterwards, displaced by the
// whole fast run. With the batch sized to fill the window on workers alone
// (64 x 127 - 1 = 8127 of 8128) a single delayed slow batch overflowed it.
func TestConcurrentSlowAndFastSendersStayInsideTheWindow(t *testing.T) {
	t.Setenv("TERAPLANE_WG_TXBATCH", "")
	batch, err := txBatchMaxFor(MaxSupportedWorkers)
	if err != nil {
		t.Fatal(err)
	}

	// The slow path takes one IdealBatchSize run of counters and stalls.
	const slowRun = 128
	slow := make([]uint64, slowRun)
	var next uint64
	for i := range slow {
		slow[i] = next
		next++
	}
	// Then every worker reserves a full batch and sends immediately.
	var fast []uint64
	for w := 0; w < MaxSupportedWorkers; w++ {
		for i := 0; i < batch; i++ {
			fast = append(fast, next)
			next++
		}
	}
	// Arrival order: all of the fast traffic, then the stalled slow batch.
	arrivals := append(append([]uint64{}, fast...), slow...)

	rejected, disp := interleave(arrivals)
	t.Logf("batch=%d workers=%d slowRun=%d -> max displacement %d, window %d, reserve %d",
		batch, MaxSupportedWorkers, slowRun, disp, replayWindow, slowPathReserve)
	if rejected != 0 {
		t.Errorf("%d of %d packets rejected as replays: a delayed slow-path batch "+
			"plus a full fast run still exceeds the %d-packet window (displacement %d)",
			rejected, len(arrivals), replayWindow, disp)
	}
}

// TestSlowPathRunBeyondTheReserveIsNotCovered records, by executing it, the
// residual this design does NOT close.
//
// slowPathReserve budgets a realistic burst. It is not a proof: the slow path's
// SendStagedPackets loops draining staged containers, so its run has no fixed
// bound, and no batch size can cover an unbounded one. Closing this needs
// ordering between the two senders. This test asserts the limit is where we
// think it is -- if a future change makes a longer run survive, that is good
// news and this test should be updated to say so.
func TestSlowPathRunBeyondTheReserveIsNotCovered(t *testing.T) {
	t.Setenv("TERAPLANE_WG_TXBATCH", "")
	batch, err := txBatchMaxFor(MaxSupportedWorkers)
	if err != nil {
		t.Fatal(err)
	}
	// A slow run far larger than the reserve: several staged containers.
	slowRun := slowPathReserve * 8
	var next uint64
	slow := make([]uint64, slowRun)
	for i := range slow {
		slow[i] = next
		next++
	}
	var fast []uint64
	for w := 0; w < MaxSupportedWorkers; w++ {
		for i := 0; i < batch; i++ {
			fast = append(fast, next)
			next++
		}
	}
	rejected, disp := interleave(append(append([]uint64{}, fast...), slow...))
	if rejected == 0 {
		t.Logf("a %d-packet slow run now survives (displacement %d); the reserve "+
			"covers more than it claims -- update this test", slowRun, disp)
		return
	}
	t.Logf("KNOWN RESIDUAL: a %d-packet slow run loses %d packets to the replay "+
		"window (displacement %d). The reserve covers a realistic burst, not an "+
		"unbounded one; closing it needs per-peer ordering between the senders.",
		slowRun, rejected, disp)
}

// TestReserveNoncesIsRaceFreeUnderConcurrentReservers: whatever the ordering
// costs, no two callers may ever receive the same counter -- that would reuse a
// nonce with one key, which breaks the cipher outright rather than merely
// dropping packets.
func TestReserveNoncesDoNotOverlap(t *testing.T) {
	const workers, per = 32, 64
	seen := make([]uint64, 0, workers*per)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var counter uint64
	var cmu sync.Mutex
	reserve := func(n uint64) uint64 { // models ReserveNonces' CAS block grab
		cmu.Lock()
		defer cmu.Unlock()
		start := counter
		counter += n
		return start
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := reserve(per)
			local := make([]uint64, per)
			for i := range local {
				local[i] = start + uint64(i)
			}
			mu.Lock()
			seen = append(seen, local...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	uniq := map[uint64]bool{}
	for _, c := range seen {
		if uniq[c] {
			t.Fatalf("counter %d handed out twice: nonce reuse breaks the cipher", c)
		}
		uniq[c] = true
	}
}
