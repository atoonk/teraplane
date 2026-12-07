package config

import (
	"fmt"
	"strings"
	"testing"
)

// One worker runs per queue, but the tunnel shard structures those workers
// index are capped at 64 (tundev.clampShards / runner.clampShards). Beyond that
// the two disagree and workers 64+ alias structures belonging to other workers:
// the inline-decrypt scratch buffers collide, so the bytes authorized by
// cryptokey routing are not the bytes forwarded, and a worker with no shard
// runs another worker's direct-drain hook. Both are silent memory corruption,
// so the config is refused rather than clamped (security audit 2026-08-01).
func TestQueuesAboveShardCapRejected(t *testing.T) {
	src := func(q int) string {
		return fmt.Sprintf(`system { hostname e; }
interfaces { eno2 { driver afxdp; queues %d; address 10.0.0.1/24; } }
routing { table main { } }`, q)
	}
	for _, q := range []int{65, 96, 128, 1000} {
		c, err := Parse("t", src(q))
		if err != nil {
			t.Fatalf("parse %d queues: %v", q, err)
		}
		err = Validate(c)
		if err == nil {
			t.Fatalf("queues %d validated; it must be refused (workers would outnumber the %d shard cap)", q, maxQueues)
		}
		if !strings.Contains(err.Error(), "at most 64 queues") {
			t.Fatalf("queues %d: error %q does not name the limit", q, err)
		}
	}
	// The boundary and everything under it stay valid.
	for _, q := range []int{1, 2, 48, maxQueues} {
		c, err := Parse("t", src(q))
		if err != nil {
			t.Fatalf("parse %d queues: %v", q, err)
		}
		if err := Validate(c); err != nil {
			t.Fatalf("queues %d must be valid, got: %v", q, err)
		}
	}
}

// The cap duplicated here must stay in sync with the shard cap it mirrors.
// Both clampShards implementations are in packages this one must not import,
// so the constant is copied and pinned by this test.
func TestMaxQueuesMirrorsShardCap(t *testing.T) {
	if maxQueues != 64 {
		t.Fatalf("maxQueues = %d; tundev.clampShards and runner.clampShards both cap at 64", maxQueues)
	}
}
