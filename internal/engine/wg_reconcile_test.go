package engine

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

// TestCommitReportsATunnelThatDidNotStart.
//
// Reconciling the tunnel nodes is deliberately not fatal to a commit: the rest
// of the configuration is applied and working, and a node that cannot start is
// retried on the next commit. But the error was discarded outright, so the
// commit returned success, /v1/status showed a healthy router, and the tunnel
// was down with nothing anywhere saying so.
func TestCommitReportsATunnelThatDidNotStart(t *testing.T) {
	// Booting with the wireguard interface already in the active config means
	// an ordinary later commit reconciles it -- and on a runner with no
	// programmed dataplane the node cannot start, which is the failure a real
	// router hits when a port claim or device creation fails.
	boot, err := config.Parse("t", wgConfText)
	if err != nil {
		t.Fatal(err)
	}
	e := New(boot, &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)

	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.44.0.0/24")] =
			config.Route{NextHop: netip.MustParseAddr("203.0.113.9")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	res, err := e.Commit(CommitOpts{Comment: "add a route"})
	if err != nil {
		t.Fatalf("the commit itself failed: %v", err)
	}
	if !res.Committed {
		t.Fatal("nothing was committed; the test proves nothing")
	}

	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "wireguard") && strings.Contains(w, "tunnel is down") {
			found = true
		}
	}
	if !found {
		t.Errorf("the commit reported no problem, but a wireguard node did not "+
			"start: warnings = %v", res.Warnings)
	}

	notes := e.Degraded()
	if len(notes) == 0 {
		t.Error("nothing was recorded as degraded: an operator reading /v1/status " +
			"sees a healthy router with a dead tunnel")
	}
}

// TestHealthyCommitReportsNoTunnelProblem keeps the report honest in the
// direction that matters more often.
func TestHealthyCommitReportsNoTunnelProblem(t *testing.T) {
	e := isoEngine(t)
	if err := e.EditCandidate(func(c *config.Config) error {
		c.Routing.Tables["main"].Routes[netip.MustParsePrefix("10.45.0.0/24")] =
			config.Route{NextHop: netip.MustParseAddr("10.1.0.2")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	res, err := e.Commit(CommitOpts{Comment: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range res.Warnings {
		if strings.Contains(w, "tunnel is down") {
			t.Errorf("a commit with no tunnels reported one down: %q", w)
		}
	}
	if len(e.Degraded()) != 0 {
		t.Errorf("a healthy commit recorded a degraded note: %v", e.Degraded())
	}
}

const wgConfText = `interfaces {
    a { driver afpacket; address 203.0.113.10/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=;
            listen-port 51820;
            listen-address 203.0.113.10;
            peer site-b {
                public-key c93dX8kSAKZoqvQyx7b9hZyG7rkds4Wvf3OI3EuiBBo=;
                endpoint 198.51.100.20:51820;
                allowed-ips [ 10.9.0.2/32 ];
            }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }`
