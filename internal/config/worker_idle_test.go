package config

import (
	"strings"
	"testing"
)

const workerIdleBase = `interfaces { lan { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
`

func workerIdleParse(t *testing.T, system string) *Config {
	t.Helper()
	c, err := Parse("t", workerIdleBase+system)
	if err != nil {
		t.Fatalf("parse %q: %v", system, err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("validate %q: %v", system, err)
	}
	return c
}

// TestWorkerIdleParsePrint: the setting is optional, and what was written comes
// back out of the printer.
func TestWorkerIdleParsePrint(t *testing.T) {
	for _, tc := range []struct {
		in, value string
	}{
		{"", ""},
		{"system { worker-idle auto; }", "auto"},
		{"system { worker-idle poll; }", "poll"},
	} {
		c := workerIdleParse(t, tc.in)
		if c.System.WorkerIdle != tc.value {
			t.Errorf("%q: %q", tc.in, c.System.WorkerIdle)
		}
		out := Print(c)
		if tc.value == "" && strings.Contains(out, "worker-idle") ||
			tc.value != "" && !strings.Contains(out, "system {\n    worker-idle "+tc.value+";\n}\n") {
			t.Errorf("%q: printed\n%s", tc.in, out)
		}
		again, err := Parse("t", out)
		if err != nil || again.System.WorkerIdle != tc.value {
			t.Errorf("%q: the printed config parses to %q (%v)", tc.in, again.System.WorkerIdle, err)
		}
		if got := c.Clone().System.WorkerIdle; got != tc.value {
			t.Errorf("%q: the clone has %q", tc.in, got)
		}
	}
}

func TestWorkerIdleRefused(t *testing.T) {
	for _, in := range []string{"worker-idle;", "worker-idle adaptive;", "worker-idle auto poll;", "worker-idle { poll; }"} {
		if _, err := Parse("t", workerIdleBase+"system { "+in+" }"); err == nil || !strings.Contains(err.Error(), "worker-idle") {
			t.Errorf("%q: error %v, want one about worker-idle", in, err)
		}
	}
	// A config can also arrive as JSON, past the parser.
	c := workerIdleParse(t, "")
	c.System.WorkerIdle = "adaptive"
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), `system worker-idle must be auto or poll`) {
		t.Errorf("worker-idle adaptive validates with: %v", err)
	}
}

func TestWorkerIdleSetDelete(t *testing.T) {
	c := workerIdleParse(t, "system { hostname r1; }")
	for _, st := range []struct {
		line, want string
		err        bool
	}{
		{"set system worker-idle poll", "poll", false},
		{"set system worker-idle adaptive", "poll", true},
		{"set system worker-idle", "poll", true},
		{"delete system worker-idle poll", "poll", true},
		{"deactivate system worker-idle", "poll", true},
		{"set system worker-idle auto", "auto", false},
		{"delete system worker-idle", "", false},
	} {
		err := ApplySet(c, st.line)
		if (err != nil) != st.err || c.System.WorkerIdle != st.want {
			t.Errorf("%q: value %q, error %v", st.line, c.System.WorkerIdle, err)
		}
	}
	if c.System.Hostname != "r1" {
		t.Errorf("the hostname is now %q", c.System.Hostname)
	}
}

// TestWorkerIdleDiffIsLive: an edit is one change with the setting in effect
// on both sides, and never a port restart.
func TestWorkerIdleDiffIsLive(t *testing.T) {
	none := workerIdleParse(t, "")
	poll := workerIdleParse(t, "system { worker-idle poll; }")
	auto := workerIdleParse(t, "system { worker-idle auto; }")
	for _, tc := range []struct {
		old, new *Config
		from, to string
	}{
		{none, poll, "auto", "poll"},
		{poll, none, "poll", "auto"},
		{poll, auto, "poll", "auto"},
		{none, auto, "auto", "auto"},
	} {
		cs := Diff(tc.old, tc.new)
		if len(cs) != 1 || cs[0].Kind != KindWorkerIdle || cs[0].PortRestart || cs[0].Old != tc.from || cs[0].New != tc.to {
			t.Errorf("%s to %s: %+v", tc.from, tc.to, cs)
		}
	}
	if cs := Diff(poll, poll.Clone()); len(cs) != 0 {
		t.Errorf("the same config twice: %+v", cs)
	}
	if rank(KindWorkerIdle) == 99 {
		t.Error("KindWorkerIdle has no rank")
	}
}
