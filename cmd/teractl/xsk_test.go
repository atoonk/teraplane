package main

import (
	"testing"

	"github.com/atoonk/teraplane/api"
)

// The AF_XDP stats struct carries kernel LOSS counters and system-call ACTIVITY
// counters together. Only the loss ones may pull an interface into the "loss
// with no drop reason" report: a busy, healthy port makes millions of system
// calls, and reporting that as loss would train operators to ignore the section.
func TestXskLostIgnoresSyscallActivity(t *testing.T) {
	if xskLost(nil) {
		t.Error("nil stats reported as loss")
	}
	busy := &api.XskStats{Received: 2_000_000_000, Polls: 90_000_000, Kicks: 1 << 20, KicksSuppressed: 1 << 22}
	if xskLost(busy) {
		t.Error("a busy but lossless port was reported as losing packets")
	}
	for name, x := range map[string]*api.XskStats{
		"rx dropped":   {RxDropped: 1, Polls: 5},
		"rx ring full": {RxRingFull: 1},
		"fill empty":   {FillEmpty: 1},
		"rx invalid":   {RxInvalid: 1},
		"tx invalid":   {TxInvalid: 1},
	} {
		if !xskLost(x) {
			t.Errorf("%s: real loss was not reported", name)
		}
	}
	// TxRingEmpty is documented informational, not loss.
	if xskLost(&api.XskStats{TxRingEmpty: 99}) {
		t.Error("tx-ring-empty wakeups reported as loss; they are informational")
	}
}
