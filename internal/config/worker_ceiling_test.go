package config

import (
	"testing"

	"github.com/atoonk/teraplane/internal/wgconn"
)

// TestWorkerCeilingsAgree ties the config's queue cap to the transport's
// worker ceiling. Queues are workers 1:1, and the WireGuard TX fast path sizes
// its batch for wgconn.MaxSupportedWorkers so that it stays safe across runner
// replacement (a commit can raise the queue count under a running tunnel
// node). If maxQueues ever rises above that ceiling, a 65-queue box could
// push a peer's nonce displacement past the replay window with no test
// noticing -- so the two must move together.
func TestWorkerCeilingsAgree(t *testing.T) {
	if maxQueues != wgconn.MaxSupportedWorkers {
		t.Fatalf("config maxQueues=%d but wgconn.MaxSupportedWorkers=%d: the WireGuard "+
			"TX batch is sized for the latter and would be unsafe at the former",
			maxQueues, wgconn.MaxSupportedWorkers)
	}
}
