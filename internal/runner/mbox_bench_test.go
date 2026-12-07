package runner

// Micro-benchmarks of the worker-loop control-check variants explored for the
// mailbox optimization (profiles showed the current 3-case select at ~12% of a
// saturated worker core at 80 Gbps — it runs once per batch, at spin rate).
//
// Variants (all with an empty mailbox / open stop channel — the hot case):
//   select3    — current: select { mbox, stop, default } (full selectgo + locks)
//   lenCheck   — if len(mbox) != 0, plus a nonblocking stop-channel receive
//   atomicFlag — one atomic.Bool load; senders set it after enqueueing
//   every16    — the select3, but only every 16th iteration
//
// The check must be per-iteration prompt for stop/commands (a batch is the unit
// of quiescence), so latency-vs-cost is the tradeoff being priced here.

import (
	"sync/atomic"
	"testing"
)

func BenchmarkMailboxCheck(b *testing.B) {
	mbox := make(chan Command, 256)
	stop := make(chan struct{})
	var pend atomic.Bool
	sink := 0 // defeat dead-code elimination

	b.Run("select3-current", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			select {
			case <-mbox:
				sink++
			case <-stop:
				sink++
			default:
			}
		}
	})
	b.Run("lenCheck", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if len(mbox) != 0 {
				sink++
			}
			select {
			case <-stop:
				sink++
			default:
			}
		}
	})
	b.Run("atomicFlag", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if pend.Load() {
				sink++
			}
		}
	})
	b.Run("every16-select3", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if i&0xf == 0 {
				select {
				case <-mbox:
					sink++
				case <-stop:
					sink++
				default:
				}
			}
		}
	})
	_ = sink
}
