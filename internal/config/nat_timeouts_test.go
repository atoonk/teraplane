package config

// M0 (docs/DESIGN-CGNAT.md): `nat { timeouts { ... } }` — session idle
// timeouts are configuration, not constants compiled into the daemon.

import (
	"strings"
	"testing"
)

func TestNATTimeoutsParseAndPrint(t *testing.T) {
	src := `nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    timeouts {
        tcp-established 7440;
        udp 120;
        icmp 30;
    }
}
`
	cfg, err := Parse("test.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	to := cfg.NAT.Timeouts
	if to == nil {
		t.Fatal("timeouts not bound")
	}
	if to.TCPEstablished != 7440 || to.UDP != 120 || to.ICMP != 30 {
		t.Fatalf("timeouts mis-parsed: %+v", to)
	}

	// Canonical print must round-trip: what commit persists is what parses.
	out := Print(cfg)
	back, err := Parse("printed.conf", out)
	if err != nil {
		t.Fatalf("reparse printed config: %v\n%s", err, out)
	}
	if b := back.NAT.Timeouts; b == nil || *b != *to {
		t.Fatalf("round trip lost timeouts: %+v -> %+v\n%s", to, b, out)
	}
}

// Timeouts alone must not turn NAT on: the nat44 node appearing in the graph
// costs a port restart, and nobody asked for one by tuning a timer.
func TestNATTimeoutsAloneDoNotEnableNAT(t *testing.T) {
	cfg, err := Parse("test.conf", "nat { timeouts { udp 60; } }\n")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !cfg.NAT.empty() {
		t.Fatal("timeouts alone should leave NAT rule-empty")
	}
	// ... and it must still survive a print/parse cycle.
	if out := Print(cfg); out == "" || !strings.Contains(out, "timeouts") {
		t.Fatalf("timeouts dropped from canonical output:\n%s", out)
	}
	// No interface has a nat role, and that must still validate: a rule-less
	// nat section demands nothing of the interfaces. (Rules do — validation
	// insists on an inside and an outside — which is exactly the difference
	// being pinned here.)
	withIf, err := Parse("test.conf", `interfaces { eno1 { driver afpacket; address 10.0.0.1/24; } }
nat { timeouts { udp 60; } }
`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(withIf); err != nil {
		t.Fatalf("timeouts-only config should validate: %v", err)
	}
}

func TestNATTimeoutsPartial(t *testing.T) {
	cfg, err := Parse("test.conf", "nat { timeouts { udp 60; } }\n")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	to := cfg.NAT.Timeouts
	if to.UDP != 60 || to.TCPEstablished != 0 || to.ICMP != 0 {
		t.Fatalf("unset timeouts should stay zero (= default): %+v", to)
	}
}

func TestNATTimeoutsRejected(t *testing.T) {
	bad := []struct {
		name string
		src  string
	}{
		{"unknown key", "nat { timeouts { tcp-fin 30; } }"},
		{"not a number", "nat { timeouts { udp soon; } }"},
		{"negative", "nat { timeouts { udp -5; } }"},
		{"zero", "nat { timeouts { udp 0; } }"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse("test.conf", tc.src+"\n"); err == nil {
				t.Fatalf("expected a parse error for %q", tc.src)
			}
		})
	}

	// Values that parse but are operationally absurd are caught by Validate,
	// with a message that says what the floor is.
	tooSmall := []string{
		"nat { timeouts { udp 1; } }",
		"nat { timeouts { tcp-established 5; } }",
		"nat { timeouts { icmp 1; } }",
	}
	for _, src := range tooSmall {
		cfg, err := Parse("test.conf", src+"\n")
		if err != nil {
			t.Fatalf("parse %q: %v", src, err)
		}
		if err := Validate(cfg); err == nil {
			t.Fatalf("expected validation to reject %q", src)
		}
	}
}

// Timeouts are clone-safe: the candidate config must not alias the active
// one, or an edit would mutate the running configuration in place.
func TestNATTimeoutsClone(t *testing.T) {
	cfg, err := Parse("test.conf", "nat { timeouts { udp 60; } }\n")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	cp := cfg.Clone()
	cp.NAT.Timeouts.UDP = 999
	if cfg.NAT.Timeouts.UDP != 60 {
		t.Fatal("Clone aliased the timeouts struct")
	}
}
