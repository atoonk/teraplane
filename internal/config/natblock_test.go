package config

import (
	"strings"
	"testing"
)

// TestBlockPlanArithmetic pins the sizing an operator will see reported back.
func TestBlockPlanArithmetic(t *testing.T) {
	cases := []struct {
		name              string
		size, maxPorts    int
		wantSize, wantMax int
	}{
		{"defaults", 128, 0, 128, 4},
		{"rounds up to grid", 100, 512, 128, 4},
		{"one big block", 512, 512, 512, 1},
		{"grain-sized", 64, 512, 64, 8},
		{"capped at the block limit", 64, 4096, 64, MaxBlocksPerSubscriber},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{NAT: NAT{CGNAT: map[string]*CGNATRule{
				"subs": {PortBlockSize: tc.size, MaxPorts: tc.maxPorts},
			}}}
			p, ok := cfg.BlockPlanOfRule("subs")
			if !ok {
				t.Fatal("BlockPlanOfRule reported no plan for a rule with port-block-size")
			}
			if p.Size != tc.wantSize {
				t.Errorf("size = %d, want %d", p.Size, tc.wantSize)
			}
			if p.MaxBlocks != tc.wantMax {
				t.Errorf("maxBlocks = %d, want %d", p.MaxBlocks, tc.wantMax)
			}
			if p.Idle != DefaultBlockIdleTimeout {
				t.Errorf("idle = %d, want the default %d", p.Idle, DefaultBlockIdleTimeout)
			}
		})
	}
}

// TestBlockPlanAbsentWhenNotUsed: deterministic mode computes its block, so it
// must not report a dynamic plan; nor should a rule that never asked for one.
func TestBlockPlanAbsentWhenNotUsed(t *testing.T) {
	for _, r := range []*CGNATRule{
		{},
		{PortBlockSize: 128, Mode: "deterministic"},
	} {
		cfg := &Config{NAT: NAT{CGNAT: map[string]*CGNATRule{"subs": r}}}
		if _, ok := cfg.BlockPlanOfRule("subs"); ok {
			t.Errorf("reported a dynamic block plan for %+v", r)
		}
	}
}

// TestBlockValidationRefusals: each bad combination is refused with a message
// that names the fix, because the alternative is an operator meeting a
// subscriber stuck below its configured port limit with nothing to explain it.
func TestBlockValidationRefusals(t *testing.T) {
	base := `interfaces {
    lan { driver afxdp; address 100.64.0.1/10;   nat inside;  }
    wan { driver afxdp; address 203.0.113.1/30;  nat outside; }
}
routing { table main { } }
`
	cases := []struct {
		name string
		rule string
		want string
	}{
		{
			name: "blocks and deterministic together",
			rule: "port-block-size 128; mode deterministic;",
			want: "already assigns a fixed block",
		},
		{
			name: "port cap unreachable in the block limit",
			rule: "port-block-size 64; max-ports-per-subscriber 4096;",
			want: "Raise port-block-size",
		},
		{
			name: "block bigger than the maximum",
			rule: "port-block-size 8192;",
			want: "larger than the",
		},
		{
			name: "idle timeout without blocks",
			rule: "block-idle-timeout 60;",
			want: "only applies when port-block-size is set",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := base + "nat {\n    pool public { prefix 198.51.100.0/24; }\n    cgnat subs { from 100.64.0.0/10; pool public; " + tc.rule + " }\n}\n"
			cfg, err := Parse("t.conf", src)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(cfg)
			if err == nil {
				t.Fatalf("accepted %q, expected a refusal", tc.rule)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal did not mention %q:\n%s", tc.want, err)
			}
		})
	}
}

// TestBlockValidationAccepts the shapes an operator will actually write.
func TestBlockValidationAccepts(t *testing.T) {
	base := `interfaces {
    lan { driver afxdp; address 100.64.0.1/10;   nat inside;  }
    wan { driver afxdp; address 203.0.113.1/30;  nat outside; }
}
routing { table main { } }
`
	for _, rule := range []string{
		"port-block-size 128;",
		"port-block-size 128; max-ports-per-subscriber 512;",
		"port-block-size 512; max-ports-per-subscriber 4096;",
		"port-block-size 128; block-idle-timeout 300;",
	} {
		src := base + "nat {\n    pool public { prefix 198.51.100.0/24; }\n    cgnat subs { from 100.64.0.0/10; pool public; " + rule + " }\n}\n"
		cfg, err := Parse("t.conf", src)
		if err != nil {
			t.Fatalf("parse %q: %v", rule, err)
		}
		if err := Validate(cfg); err != nil {
			t.Fatalf("rejected %q: %v", rule, err)
		}
		// Round-trip: Print must reproduce what was parsed, or a commit through
		// the API silently drops the setting.
		back, err := Parse("t.conf", Print(cfg))
		if err != nil {
			t.Fatalf("reparse of Print output for %q: %v", rule, err)
		}
		got, want := back.NAT.CGNAT["subs"], cfg.NAT.CGNAT["subs"]
		if got.PortBlockSize != want.PortBlockSize || got.BlockIdleTimeout != want.BlockIdleTimeout {
			t.Fatalf("round-trip lost block settings for %q: got size=%d idle=%d, want size=%d idle=%d",
				rule, got.PortBlockSize, got.BlockIdleTimeout, want.PortBlockSize, want.BlockIdleTimeout)
		}
	}
}

// TestTwoCGNATRulesMustAgreeOnStoreWidePolicy is B8.
//
// The runner installs subscriber limits, filtering, deterministic mode and the
// port-block size from the alphabetically FIRST cgnat rule, store-wide. With two
// rules the second one's settings were silently ignored, and renaming a rule
// changed the behaviour of the entire box — with nothing in any `show` command
// to say so.
func TestTwoCGNATRulesMustAgreeOnStoreWidePolicy(t *testing.T) {
	const conf = `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/10; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool a { prefix 198.51.100.0/24; }
    pool b { prefix 198.51.101.0/24; }
    cgnat alpha { from 100.64.0.0/16; pool a; port-block-size 128; }
    cgnat beta  { from 100.65.0.0/16; pool b; port-block-size 512; }
}
`
	cfg, err := Parse("t.conf", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	err = Validate(cfg)
	if err == nil {
		t.Fatal("two cgnat rules with different port-block-size were accepted; " +
			"one of them is being silently ignored")
	}
	msg := err.Error()
	if !strings.Contains(msg, "port-block-size") ||
		!strings.Contains(msg, "alpha") || !strings.Contains(msg, "beta") {
		t.Fatalf("the error does not name the clause and both rules:\n%s", msg)
	}
}

// TestTwoCGNATRulesAgreeingIsFine: the check must not refuse the legitimate
// case of two subscriber ranges on two pools with one policy.
func TestTwoCGNATRulesAgreeingIsFine(t *testing.T) {
	const conf = `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/10; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool a { prefix 198.51.100.0/24; }
    pool b { prefix 198.51.101.0/24; }
    cgnat alpha { from 100.64.0.0/16; pool a; port-block-size 128; }
    cgnat beta  { from 100.65.0.0/16; pool b; port-block-size 128; }
}
`
	cfg, err := Parse("t.conf", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("two consistent cgnat rules were refused: %v", err)
	}
}

// TestBlockCapacityWarningStatesTheNumbers is the sizing report.
//
// Enabling port-block-size to make attribution logging affordable also cuts how
// many subscribers a pool can seat, by two orders of magnitude, and nothing said
// so. A /24 without blocks held 16,386,048 sessions; with a 128-port block it
// seats 128,016 subscribers, and with 512 it seats 32,004.
//
// It is a WARNING and not an error on purpose: blocks are allocated on demand,
// so a `from` space larger than the pool can seat is exactly how
// oversubscription is meant to work. The operator gets the arithmetic and makes
// the call.
func TestBlockCapacityWarningStatesTheNumbers(t *testing.T) {
	const conf = `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/10; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subs { from 100.64.0.0/10; pool public; port-block-size 128; }
}
`
	cfg, err := Parse("t.conf", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("an oversubscribed pool must be legal, not refused: %v", err)
	}
	ws := Warnings(cfg)
	if len(ws) != 1 {
		t.Fatalf("want one capacity warning, got %d: %v", len(ws), ws)
	}
	w := ws[0]
	// 254 usable addresses x (1008 slots / 2 slots per 128-port block) = 128,016.
	for _, want := range []string{"129,024", "4,194,304", "256 addresses", "504", "block-grid-full"} {
		if !strings.Contains(w, want) {
			t.Errorf("the warning does not mention %q:\n%s", want, w)
		}
	}
}

// TestBlockCapacitySilentWhenItFits: no warning when the pool seats the space,
// because a warning an operator learns to ignore is worse than none.
func TestBlockCapacitySilentWhenItFits(t *testing.T) {
	const conf = `interfaces {
    eno1 { driver afpacket; address 100.64.0.1/10; nat inside; }
    eno2 { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool public { prefix 198.51.100.0/24; }
    cgnat subs { from 100.64.0.0/22; pool public; port-block-size 128; }
}
`
	cfg, _ := Parse("t.conf", conf)
	if ws := Warnings(cfg); len(ws) != 0 {
		t.Fatalf("a pool seating 129,024 warned about a /22 (1024 subscribers): %v", ws)
	}
}

// TestBlockSeatsArithmetic pins the capacity table the docs and the warning both
// quote, per external address.
func TestBlockSeatsArithmetic(t *testing.T) {
	cases := []struct{ size, want int }{
		{64, 1008}, // one slot per block
		{128, 504}, // the default
		{512, 126}, // where utilization reads 0.8% at exhaustion
		{4096, 15}, // the configurable maximum
	}
	for _, tc := range cases {
		p := BlockPlan{Size: tc.size}
		if got := p.Seats(1); got != uint64(tc.want) {
			t.Errorf("port-block-size %d seats %d per address, want %d", tc.size, got, tc.want)
		}
	}
	zero := BlockPlan{Size: 0}
	if n := zero.Seats(10); n != 0 {
		t.Errorf("a zero block size seats %d, want 0", n)
	}
	def := BlockPlan{Size: 128}
	if n := def.Seats(0); n != 0 {
		t.Errorf("an empty pool seats %d, want 0", n)
	}
}
