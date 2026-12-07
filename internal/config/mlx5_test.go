package config

import (
	"strings"
	"testing"
)

func mlx5Config(t *testing.T, body string) *Config {
	t.Helper()
	c, err := Parse("t", body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return c
}

// TestMlx5Driver covers what the config layer promises about driver mlx5.
// It is deliberately hardware-free: none of these answers may depend on which
// machine runs the test, or on whether the binary carries the backend, because
// the same file has to validate the same way everywhere.
func TestMlx5Driver(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantErr string
	}{{
		name: "accepted without the backend compiled in",
		body: `system { hostname t; }
interfaces { eno2 { driver mlx5; address 10.0.0.1/24; } }
routing { table main { } }`,
	}, {
		name: "multi-queue is allowed, unlike afpacket",
		body: `system { hostname t; }
interfaces { eno2 { driver mlx5; queues 16; address 10.0.0.1/24; } }
routing { table main { } }`,
	}, {
		// The backend opens at most 64 send queues at four rings per
		// forwarder queue, so 17 is refused when the device opens. Refusing
		// it here means the operator hears about it at commit, before a live
		// change has stopped the dataplane to restart it.
		name: "above the backend ceiling is refused at commit",
		body: `system { hostname t; }
interfaces { eno2 { driver mlx5; queues 32; address 10.0.0.1/24; } }
routing { table main { } }`,
		wantErr: "at most 16 queues",
	}, {
		name: "the unknown-driver message lists mlx5",
		body: `system { hostname t; }
interfaces { eno2 { driver mlx6; address 10.0.0.1/24; } }
routing { table main { } }`,
		wantErr: "mlx5",
	}} {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(mlx5Config(t, tc.body))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("rejected: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("accepted, want an error mentioning %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

// TestMlx5DefaultQueuesCannotOutrunThePlanner pins the planner half of the
// runner's default. The runner fills in a queue count for an mlx5 interface
// that names none -- every queue the NIC has, capped -- and once did so for a
// shape the planner then refused at Start: a config that PASSED validation
// (which reads the file, where no count is written) and failed after a commit
// had already stopped the dataplane. The default the runner applies must be
// one the planner builds, and this is where that is checked.
func TestMlx5DefaultQueuesCannotOutrunThePlanner(t *testing.T) {
	c := mlx5Config(t, `system { hostname t; }
interfaces {
    eno2 { driver mlx5; address 10.0.0.1/24; }
    eno3 { driver mlx5; address 10.0.1.1/24; }
}
routing { table main { } }`)

	// The runner's default is every queue the NIC has, on every interface;
	// the planner builds that because mlx5 opens one transmit queue per
	// worker no matter its receive width.
	for _, n := range []string{"eno2", "eno3"} {
		c.Interfaces[n].Queues = 16
	}
	plan, err := PlanQueues(c)
	if err != nil {
		t.Fatalf("the default the runner applies is refused by the planner: %v", err)
	}
	if len(plan.Workers) != 16 {
		t.Fatalf("%d workers, want 16", len(plan.Workers))
	}
	// And unequal widths -- a 100G beside a 10G -- still give every worker
	// its own transmit queue on the narrower port.
	c.Interfaces["eno3"].Queues = 4
	plan, err = PlanQueues(c)
	if err != nil {
		t.Fatalf("unequal mlx5 widths refused: %v", err)
	}
	if plan.Ifaces[1].TxQueues != 16 || plan.Ifaces[1].RxQueues != 4 {
		t.Fatalf("eno3 rx %d tx %d, want rx 4 tx 16", plan.Ifaces[1].RxQueues, plan.Ifaces[1].TxQueues)
	}
}
