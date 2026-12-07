package api

import "testing"

// PacketsPerPoll is the batching efficiency of a receive loop. The zero-poll
// case must not divide by zero: a socket that never blocked is the ideal, not
// an error.
func TestPacketsPerPoll(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    XskStats
		want float64
	}{
		{"never blocked", XskStats{Received: 5_000_000}, 0},
		{"well batched", XskStats{Received: 2_000_000, Polls: 100_000}, 20},
		{"a syscall per packet", XskStats{Received: 1000, Polls: 1000}, 1},
		{"nothing yet", XskStats{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.s.PacketsPerPoll(); got != tc.want {
				t.Fatalf("PacketsPerPoll() = %v, want %v", got, tc.want)
			}
		})
	}
}
