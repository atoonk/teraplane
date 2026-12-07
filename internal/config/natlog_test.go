package config

import (
	"strings"
	"testing"
)

const logBase = `interfaces {
    lan { driver afxdp; address 100.64.0.1/10;   nat inside;  }
    wan { driver afxdp; address 203.0.113.1/30;  nat outside; }
}
routing { table main { } }
`

func natWith(rule, logging string) string {
	return logBase + "nat {\n    pool public { prefix 198.51.100.0/24; }\n" +
		"    cgnat subs { from 100.64.0.0/10; pool public; " + rule + " }\n" +
		logging + "}\n"
}

// TestLoggingMinimalConfigWorks is the headline UX claim: one line is a
// complete, valid, affordable configuration.
func TestLoggingMinimalConfigWorks(t *testing.T) {
	src := natWith("port-block-size 128;", "    logging { collector 10.0.0.5; }\n")
	cfg, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("the minimal configuration was rejected: %v", err)
	}
	p, ok := cfg.LogPlanOf()
	if !ok {
		t.Fatal("LogPlanOf reported nothing for a configured collector")
	}
	if len(p.Collectors) != 1 {
		t.Fatalf("got %d collectors, want 1", len(p.Collectors))
	}
	c := p.Collectors[0]
	if c.EffectiveFormat() != "ipfix" {
		t.Errorf("default format = %q, want ipfix", c.EffectiveFormat())
	}
	if c.EffectivePort() != DefaultIPFIXPort {
		t.Errorf("default port = %d, want %d", c.EffectivePort(), DefaultIPFIXPort)
	}
	if !c.Wants(LogEventPortBlocks) {
		t.Error("default event set does not include port-blocks")
	}
	if c.Wants(LogEventSessions) {
		t.Error("default event set includes per-session logging; the expensive knob must be typed")
	}
	if p.InterimInterval != DefaultInterimInterval {
		t.Errorf("interim interval = %d, want the default %d", p.InterimInterval, DefaultInterimInterval)
	}
	if !p.NeedsBlocks {
		t.Error("plan does not report needing port blocks")
	}
	if p.QueueDepth != DefaultLogQueueDepth {
		t.Errorf("queue depth = %d, want %d", p.QueueDepth, DefaultLogQueueDepth)
	}
}

// TestLoggingSyslogPortDefault: the format decides the port, so an operator
// switching to syslog does not also have to remember 514.
func TestLoggingSyslogPortDefault(t *testing.T) {
	src := natWith("port-block-size 128;",
		"    logging { collector 10.0.0.5 { format syslog; } }\n")
	cfg, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	c := cfg.NAT.Logging.Collectors[0]
	if c.EffectivePort() != DefaultSyslogPort {
		t.Fatalf("syslog collector port = %d, want %d", c.EffectivePort(), DefaultSyslogPort)
	}
}

// TestLoggingTwoCollectorsDifferentEvents is the deployment 6WIND's design
// supports and everyone else's makes awkward: blocks to the archive, quota to
// the NOC.
func TestLoggingTwoCollectorsDifferentEvents(t *testing.T) {
	src := natWith("port-block-size 128;", `    logging {
        collector 10.0.0.5 { format ipfix; events port-blocks; }
        collector 10.0.0.6 { format syslog; events quota, exhaustion; }
    }
`)
	cfg, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}
	cols := cfg.NAT.Logging.Collectors
	if len(cols) != 2 {
		t.Fatalf("got %d collectors, want 2", len(cols))
	}
	if !cols[0].Wants(LogEventPortBlocks) || cols[0].Wants(LogEventQuota) {
		t.Errorf("archive collector events = %v", cols[0].EffectiveEvents())
	}
	if !cols[1].Wants(LogEventQuota) || !cols[1].Wants(LogEventExhaustion) ||
		cols[1].Wants(LogEventPortBlocks) {
		t.Errorf("NOC collector events = %v", cols[1].EffectiveEvents())
	}
}

// TestLoggingRefusals: every one of these would otherwise produce a log that
// looks like it works and is not, so each is a commit error naming the fix.
func TestLoggingRefusals(t *testing.T) {
	cases := []struct {
		name, rule, logging, want string
	}{
		{
			name:    "block events with no block allocator",
			rule:    "", // no port-block-size
			logging: "    logging { collector 10.0.0.5; }\n",
			want:    "Add `port-block-size 128;`",
		},
		{
			name:    "block events against deterministic rules only",
			rule:    "mode deterministic;",
			logging: "    logging { collector 10.0.0.5; }\n",
			want:    "needs no logging at all",
		},
		{
			name:    "two collectors on one address and port",
			rule:    "port-block-size 128;",
			logging: "    logging { collector 10.0.0.5; collector 10.0.0.5; }\n",
			want:    "different port",
		},
		{
			name:    "template-interval on a syslog collector",
			rule:    "port-block-size 128;",
			logging: "    logging { collector 10.0.0.5 { format syslog; template-interval 30; } }\n",
			want:    "syslog has no templates",
		},
		{
			name:    "queue depth too small to absorb a burst",
			rule:    "port-block-size 128;",
			logging: "    logging { collector 10.0.0.5; queue-depth 8; }\n",
			want:    "too small to absorb a burst",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse("t.conf", natWith(tc.rule, tc.logging))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			err = Validate(cfg)
			if err == nil {
				t.Fatal("accepted a configuration that would log nothing useful")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refusal did not mention %q:\n%s", tc.want, err)
			}
		})
	}
}

// TestLoggingParseRefusals covers what the grammar rejects outright.
func TestLoggingParseRefusals(t *testing.T) {
	cases := []struct{ logging, want string }{
		{"    logging { }\n", "at least one collector"},
		{"    logging { collector 10.0.0.5 { format netflow; } }\n", "format must be ipfix or syslog"},
		{"    logging { collector 10.0.0.5 { events blocks; } }\n", "unknown event class"},
		{"    logging { collector 300.1.1.1; }\n", "bad collector address"},
		{"    logging { collector 10.0.0.5; interim-interval 5; }\n", "below the 60-second minimum"},
		{"    logging { collector 10.0.0.5; frobnicate 1; }\n", "unknown logging statement"},
		// Naming a class no encoder emits must be refused, not accepted into a
		// configuration that exports nothing.
		{"    logging { collector 10.0.0.5 { events sessions; } }\n", "not implemented yet"},
		{"    logging { collector 10.0.0.5 { events port-blocks, mappings; } }\n", "not implemented yet"},
	}
	for _, tc := range cases {
		_, err := Parse("t.conf", natWith("port-block-size 128;", tc.logging))
		if err == nil {
			t.Errorf("accepted %q", strings.TrimSpace(tc.logging))
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("for %q: error did not mention %q:\n%v", strings.TrimSpace(tc.logging), tc.want, err)
		}
	}
}

// TestLoggingInterimOffIsExplicit: leaving interim-interval out must never
// silently give up the loss insurance, so 0 means "off" and absence means
// "default on".
func TestLoggingInterimOffIsExplicit(t *testing.T) {
	on, err := Parse("t.conf", natWith("port-block-size 128;", "    logging { collector 10.0.0.5; }\n"))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := on.LogPlanOf()
	if p.InterimInterval != DefaultInterimInterval {
		t.Fatalf("omitted interim-interval resolved to %d, want the default %d",
			p.InterimInterval, DefaultInterimInterval)
	}

	off, err := Parse("t.conf", natWith("port-block-size 128;",
		"    logging { collector 10.0.0.5; interim-interval 0; }\n"))
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := off.LogPlanOf()
	if p2.InterimInterval != 0 {
		t.Fatalf("interim-interval 0 resolved to %d, want off", p2.InterimInterval)
	}
}

// TestLoggingRoundTripAndClone: Print must reproduce the block, and Clone must
// deep-copy it — a shared Collectors slice across config generations is the
// kind of bug that only shows up under a live edit.
func TestLoggingRoundTripAndClone(t *testing.T) {
	src := natWith("port-block-size 128;", `    logging {
        observation-domain 7;
        interim-interval 600;
        queue-depth 8192;
        collector 10.0.0.5;
        collector 10.0.0.6 { format syslog; port 1514; source 203.0.113.1; events quota, exhaustion; }
    }
`)
	cfg, err := Parse("t.conf", src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("validate: %v", err)
	}

	back, err := Parse("t.conf", Print(cfg))
	if err != nil {
		t.Fatalf("reparse of Print output: %v\n%s", err, Print(cfg))
	}
	a, b := cfg.NAT.Logging, back.NAT.Logging
	if a.ObservationDomain != b.ObservationDomain || a.InterimInterval != b.InterimInterval ||
		a.QueueDepth != b.QueueDepth || len(a.Collectors) != len(b.Collectors) {
		t.Fatalf("round-trip changed the logging block:\n%+v\n%+v", a, b)
	}
	for i := range a.Collectors {
		x, y := a.Collectors[i], b.Collectors[i]
		if x.Address != y.Address || x.Port != y.Port || x.Format != y.Format ||
			x.Source != y.Source || !sameStr(x.Events, y.Events) {
			t.Fatalf("round-trip changed collector %d:\n%+v\n%+v", i, x, y)
		}
	}

	cl := cfg.Clone()
	cl.NAT.Logging.Collectors[1].Events[0] = "MUTATED"
	cl.NAT.Logging.Collectors[0].Address = "9.9.9.9"
	if cfg.NAT.Logging.Collectors[1].Events[0] == "MUTATED" {
		t.Fatal("Clone shares the Events slice with the original")
	}
	if cfg.NAT.Logging.Collectors[0].Address == "9.9.9.9" {
		t.Fatal("Clone shares the Collectors slice with the original")
	}
}

// TestLoggingIsNotAPortRestart: turning logging on must be a live edit. It is
// not a NAT rule and must not appear in empty(), which is what drives the
// restart decision.
func TestLoggingIsNotAPortRestart(t *testing.T) {
	before, err := Parse("t.conf", natWith("port-block-size 128;", ""))
	if err != nil {
		t.Fatal(err)
	}
	after, err := Parse("t.conf", natWith("port-block-size 128;", "    logging { collector 10.0.0.5; }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if before.NAT.empty() != after.NAT.empty() {
		t.Fatal("adding a logging block changed NAT.empty(), which would restart the port")
	}
	for _, ch := range Diff(before, after) {
		if ch.PortRestart {
			t.Fatalf("adding a logging block produced a port restart: %+v", ch)
		}
	}
}

func sameStr(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
