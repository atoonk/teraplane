package runner

// Structural proof of the multiqueue two-port bridge topology (§12): worker k
// owns queue pair k of BOTH interfaces and nothing else — the invariant that
// keeps every vring single-reader/single-writer with no locks. (The dynamic
// proof is the -race e2e in cmd/teraplane; this pins the construction.)

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

func TestMQBridgeTopology(t *testing.T) {
	dir := t.TempDir()
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    vm0 { driver vhostuser; mac 02:fe:00:00:00:10; vhost-user { socket %s; } bridge-domain lan; queues 4; }
    vm1 { driver vhostuser; mac 02:fe:00:00:00:11; vhost-user { socket %s; } bridge-domain lan; queues 4; }
}
routing { table main { } }
`, filepath.Join(dir, "vm0.sock"), filepath.Join(dir, "vm1.sock"))
	c, err := config.Parse("t", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r, err := Start(c.Effective(), 64)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer r.Stop()

	if len(r.Workers) != 4 {
		t.Fatalf("workers = %d, want 4 (one per queue pair)", len(r.Workers))
	}
	type owner struct {
		srv *vhostuser.Server
		qp  int
	}
	seen := map[owner]int{} // (server, queue) -> worker id; each must appear exactly once
	for k, w := range r.Workers {
		mp, ok := w.io.(*vhostuser.MultiPort)
		if !ok {
			t.Fatalf("worker %d io is %T, want *vhostuser.MultiPort", k, w.io)
		}
		if len(mp.Ports) != 2 {
			t.Fatalf("worker %d MultiPort has %d ports, want 2", k, len(mp.Ports))
		}
		for _, p := range mp.Ports {
			if p.Queue() != k {
				t.Fatalf("worker %d owns queue %d, want its own index", k, p.Queue())
			}
			o := owner{p.Server(), p.Queue()}
			if prev, dup := seen[o]; dup {
				t.Fatalf("queue (%p,%d) owned by workers %d AND %d — single-writer violated", o.srv, o.qp, prev, k)
			}
			seen[o] = k
		}
	}
	if len(seen) != 8 { // 2 interfaces x 4 queues, each owned exactly once
		t.Fatalf("owned queue set = %d, want 8", len(seen))
	}
	// stats aggregation surface exists for both interfaces.
	if _, ok := r.VhostGSOStats("vm0"); !ok {
		t.Fatal("no GSO stats for vm0")
	}
	if c, ok := r.VhostConnected("vm0"); !ok || c {
		t.Fatalf("VhostConnected(vm0) = %v,%v; want false,true (no guest yet)", c, ok)
	}
}
