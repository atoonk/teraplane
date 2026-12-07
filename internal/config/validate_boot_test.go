package config

import (
	"strings"
	"testing"
)

// TestValidateBootToleratesADeadPeer is the blast-radius rule.
//
// Requiring `endpoint` is right, but enforcing it at BOOT the same way it is
// enforced at commit turns one already-dead peer into a dead router: the
// daemon exits, the unit restarts it two seconds later (Restart=on-failure),
// and it exits again, with every interface and route on the box down for the
// life of the loop. An operator upgrading into a new rule did nothing at boot
// to deserve that.
func TestValidateBootToleratesADeadPeer(t *testing.T) {
	src := wgBase(`        wireguard { private-key ` + wgKeyA + `; listen-port 51820; listen-address 192.0.2.1; peer x { public-key ` + wgKeyB + `; allowed-ips [ 10.2.0.0/16 ]; } }`)
	c, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	eff := c.Effective()

	// A commit is still refused: the operator is watching.
	if err := Validate(eff); err == nil {
		t.Fatal("Validate accepted a peer with no endpoint; commits must still refuse it")
	} else if !strings.Contains(err.Error(), "endpoint is required") {
		t.Fatalf("wrong refusal: %v", err)
	}

	// Boot starts, and says why.
	warn, err := ValidateBoot(eff)
	if err != nil {
		t.Fatalf("ValidateBoot refused to start over one dead peer: %v", err)
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "endpoint is required") {
		t.Fatalf("boot warnings = %v, want the endpoint problem reported once", warn)
	}
	// And it is NOT silently repaired: the daemon persists the active config
	// back to the operator's file on commit, so deleting their peer would be
	// worse than leaving it dead.
	if p := eff.Interfaces["wg0"].Wireguard.Peers["x"]; p == nil {
		t.Error("ValidateBoot removed the peer; it must report, not repair")
	}
}

// TestValidateBootStillRefusesAnUnappliableConfig: the tolerance is scoped to
// problems that disable one object. A config that cannot be applied at all
// must still stop the daemon rather than come up half-built.
func TestValidateBootStillRefusesAnUnappliableConfig(t *testing.T) {
	// A route whose next-hop resolves on no interface: not one object's problem.
	src := wgBase(wgValidBlock())
	src = strings.Replace(src, "routing { table main { } }",
		"routing { table main { route 10.9.9.0/24 { next-hop 198.18.99.99; } } }", 1)
	c, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateBoot(c.Effective()); err == nil {
		t.Fatal("ValidateBoot started on a config that cannot be applied")
	}
}
