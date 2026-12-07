package config

// Sizing a deterministic cgnat rule. The point of validating here rather than
// discovering it at runtime is that the failure mode is not "an error" — it is
// a NAT that quietly works for the first N subscribers and refuses the rest.

import (
	"strings"
	"testing"
)

const detBase = `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/22; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
`

func parseOK(t *testing.T, src string) *Config {
	t.Helper()
	cfg, err := Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return cfg
}

// The derived plan: no ports-per-subscriber given, so every subscriber is
// seated and each gets the largest block that fits.
func TestDetPlanDerivesTheBlockSize(t *testing.T) {
	cfg := parseOK(t, detBase+`nat {
    pool wan { prefix 203.0.113.0/25; }
    cgnat subs { from 100.64.0.0/22; pool wan; mode deterministic; }
}
`)
	p, ok := cfg.DetPlanOfRule("subs")
	if !ok {
		t.Fatal("no plan for a deterministic rule")
	}
	// A /25 is 128 addresses: a pool prefix is routed to the box, so the
	// all-zeros and all-ones hosts are ordinary usable addresses. 1024
	// subscribers over 128 addresses is 8 per address, and 64512/8 = 8064 ports.
	if p.Subscribers != 1024 || p.Addresses != 128 || p.BlocksPerAddr != 8 || p.PortsPerSub != 8064 {
		t.Fatalf("plan: %+v", p)
	}
	if !p.Seats() {
		t.Fatalf("the derived plan does not seat its own subscribers: %+v", p)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("a plan that seats everyone was rejected: %v", err)
	}
}

// A pool too small for the subscriber space is refused, and the message says
// what would have to change. An operator reading "invalid configuration" learns
// nothing; one reading "seats 252, you have 1024" knows what to do.
func TestDetPlanRefusesAnUnseatableSpace(t *testing.T) {
	cfg := parseOK(t, detBase+`nat {
    pool wan { prefix 203.0.113.64/29; }
    cgnat subs { from 100.64.0.0/22; pool wan; mode deterministic; ports-per-subscriber 8192; }
}
`)
	err := Validate(cfg)
	if err == nil {
		t.Fatal("a pool seating far fewer subscribers than `from` covers was accepted")
	}
	for _, want := range []string{"seats", "1024", "ports-per-subscriber"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not mention %q: %v", want, err)
		}
	}
}

// A block bigger than the pool's port range cannot work at all.
func TestDetPlanRefusesAnOversizedBlock(t *testing.T) {
	cfg := parseOK(t, detBase+`nat {
    pool wan { prefix 203.0.113.0/24; port-range 20000-21000; }
    cgnat subs { from 100.64.0.0/22; pool wan; mode deterministic; ports-per-subscriber 4096; }
}
`)
	err := Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "does not fit") {
		t.Fatalf("a block larger than the port range was accepted: %v", err)
	}
}

// ports-per-subscriber is meaningless without deterministic mode, and silently
// ignoring it would let an operator believe they had configured something.
func TestDetPortsPerSubscriberNeedsTheMode(t *testing.T) {
	cfg := parseOK(t, detBase+`nat {
    pool wan { prefix 203.0.113.0/24; }
    cgnat subs { from 100.64.0.0/22; pool wan; ports-per-subscriber 512; }
}
`)
	err := Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "mode deterministic") {
		t.Fatalf("ports-per-subscriber without the mode was accepted: %v", err)
	}
}

// The mode survives a print/parse round trip, or `show configuration` and the
// running state stop agreeing.
func TestDetModeRoundTripsThroughPrint(t *testing.T) {
	src := detBase + `nat {
    pool wan { prefix 203.0.113.0/24; port-range 2048-63487; }
    cgnat subs { from 100.64.0.0/22; pool wan; mode deterministic; ports-per-subscriber 2048; }
}
`
	cfg := parseOK(t, src)
	printed := Print(cfg)
	if !strings.Contains(printed, "mode deterministic;") {
		t.Fatalf("mode did not survive printing:\n%s", printed)
	}
	if !strings.Contains(printed, "ports-per-subscriber 2048;") {
		t.Fatalf("ports-per-subscriber did not survive printing:\n%s", printed)
	}
	again := parseOK(t, printed)
	p1, _ := cfg.DetPlanOfRule("subs")
	p2, _ := again.DetPlanOfRule("subs")
	if p1 != p2 {
		t.Fatalf("the plan changed across a round trip: %+v then %+v", p1, p2)
	}
}
