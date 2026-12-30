package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

// `show nat` says something about the expiry sweep only when it is behind. Positions
// with work left are no sign of that by themselves: at a high rate of new sessions a
// healthy sweep has a few between two of its ticks, most of the time.
func TestShowNATWarnsAboutExpiryOnlyWhenItIsBehind(t *testing.T) {
	for _, c := range []struct {
		name string
		ns   api.NATState
		want string // part of the line; "" for no line
	}{
		{"on time", api.NATState{SweepExamined: 1000}, ""},
		{"work left in four positions, no lag", api.NATState{SweepOwing: 4}, ""},
		{"a second behind, as after a clear or a stall of a moment", api.NATState{SweepOwing: 2, SweepLagSec: 1}, ""},
		{"two seconds behind", api.NATState{SweepLagSec: 2}, "2 s behind"},
		{"far behind with work left", api.NATState{SweepOwing: 300, SweepLagSec: 40}, "40 s behind, 300 positions"},
		{"the clock was set back", api.NATState{SweepLagSec: 600, SweepWaitSec: 600}, "waits 600 s for the clock"},
	} {
		got := natSweepLine(c.ns)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want a line with %q", c.name, got, c.want)
		}
	}
}

// The line is printed with the totals of `show nat`, after the sessions, and only then.
func TestShowNATPrintsTheExpiryLineWithTheTotals(t *testing.T) {
	var out bytes.Buffer
	printNATTotals(&out, api.NATState{Enabled: true, SNAT: 7, SessActive: 3, SessCreated: 9, SessExpired: 6, SweepLagSec: 12, SweepOwing: 5})
	want := "NAT: 7 source-translations, 0 dest-translations, 0 passthrough\n" +
		"PAT: 3 active sessions, 9 created, 6 expired, 0 cleared, 0 out-of-ports\n" +
		"     the expiry sweep is 12 s behind, 5 positions of its wheel have work left: sessions may end late\n"
	if out.String() != want {
		t.Errorf("printed:\n%s\nwant:\n%s", out.String(), want)
	}
	out.Reset()
	printNATTotals(&out, api.NATState{Enabled: true, SessActive: 3, SweepOwing: 4})
	if strings.Contains(out.String(), "sweep") {
		t.Errorf("a line about the sweep with no lag:\n%s", out.String())
	}
}

// And by the command itself.
func TestShowNATSaysWhenExpiryIsBehind(t *testing.T) {
	const line = "     the expiry sweep is 12 s behind, 5 positions of its wheel have work left: sessions may end late\n"
	if got := showText(t, "nat", api.NATState{Enabled: true, SessActive: 1, SweepLagSec: 12, SweepOwing: 5}); !strings.Contains(got, line) {
		t.Errorf("got %q, want the line %q", got, line)
	}
	if got := showText(t, "nat", api.NATState{Enabled: true, SessActive: 1, SweepOwing: 4}); strings.Contains(got, "sweep") {
		t.Errorf("a line about the sweep with no lag: %q", got)
	}
	const wait = "     expiry waits 90 s for the clock to catch up (the clock was set back): idle sessions may stay longer until then\n"
	if got := showText(t, "nat", api.NATState{Enabled: true, SessActive: 1, SweepLagSec: 90, SweepWaitSec: 90}); !strings.Contains(got, wait) {
		t.Errorf("got %q, want the line %q", got, wait)
	}
}
