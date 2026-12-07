package server

import (
	"strings"
	"syscall"
	"testing"
)

// TestTxErrorText: every transmit-loss case names a cause. The zero case is
// the one that shipped broken -- an mlx5 port under load counted drops with
// no errno behind them, and `show interfaces` printed "(last error: )".
func TestTxErrorText(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		errno      int32
	}{
		{"ring full, no syscall failed", "ring full", 0},
		{"socket closed sentinel", "socket closed", -1},
		{"a real errno", syscall.ENOBUFS.Error(), int32(syscall.ENOBUFS)},
	} {
		got := txErrorText(tc.errno)
		if got == "" {
			t.Errorf("%s: empty cause", tc.name)
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want it to mention %q", tc.name, got, tc.want)
		}
	}
}
