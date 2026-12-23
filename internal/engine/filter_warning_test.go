package engine

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

const refusedForward = "port-forward web translates TCP 203.0.113.7:8443 to 10.0.0.8:443; egress-acl lan-out on lan has no permit"

const forwardPermit = "term web { state new; protocol tcp; destination-port 443; action permit; }"

func forwardConfig(t *testing.T, terms string) *config.Config {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces {
    wan { driver afpacket; address 203.0.113.1/24; nat outside; }
    lan { driver afpacket; address 10.0.0.1/24; nat inside; egress-acl lan-out; }
}
routing { table main { } }
system { flows { enable; } }
nat { port-forward web { protocol tcp; external 203.0.113.7 port 8443; internal 10.0.0.8 port 443; } }
acl { filter lan-out { term est { state established; action permit; } `+terms+` default-action deny; } }`)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// linesWith is how many of the lines say it; other things are reported as well.
func linesWith(lines []string, what string) (n int) {
	for _, l := range lines {
		if strings.Contains(l, what) {
			n++
		}
	}
	return n
}

// capturedLog collects the log until the returned function is called.
func capturedLog() (lines func() []string) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	return func() []string {
		slog.SetDefault(old)
		return strings.Split(buf.String(), "\n")
	}
}

// A port forward whose way in the output filter refuses is reported by a check
// every time, by a commit when it is new, and when the router starts.
func TestFilterWarningsAreReportedOnce(t *testing.T) {
	boot := func(cfg *config.Config) (*Engine, []string) {
		lines := capturedLog()
		e := New(cfg, &runner.Runner{}, "", t.TempDir())
		t.Cleanup(e.Close)
		return e, lines()
	}
	const note = "outputs that permit established connections only: lan (egress-acl lan-out)"

	e, log := boot(forwardConfig(t, forwardPermit))
	if n := linesWith(log, refusedForward) + linesWith(log, note); n != 0 {
		t.Fatalf("a configuration that is right: %q", log)
	}
	commit := func(what string, check, want int, fn func(c *config.Config)) {
		t.Helper()
		if err := e.EditCandidate(func(c *config.Config) error { fn(c); return nil }); err != nil {
			t.Fatal(err)
		}
		if _, err := e.Validate(); err != nil {
			t.Fatal(err)
		}
		if n := linesWith(e.CandidateWarnings(), refusedForward); n != check {
			t.Fatalf("%s: the check reports it %d times, want %d", what, n, check)
		}
		res, err := e.Commit(CommitOpts{Comment: what})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if n := linesWith(res.Warnings, refusedForward); n != want {
			t.Fatalf("%s: the commit reports it %d times, want %d: %q", what, n, want, res.Warnings)
		}
	}
	good, bad := forwardConfig(t, forwardPermit).ACL, forwardConfig(t, "").ACL
	host := func(n string) func(c *config.Config) { return func(c *config.Config) { c.System.Hostname = n } }
	commit("something else", 0, 0, host("r1"))
	commit("the permit goes", 1, 1, func(c *config.Config) { c.ACL = bad })
	commit("something else, still wrong", 1, 0, host("r2"))
	commit("the permit is back", 0, 0, func(c *config.Config) { c.ACL = good })
	commit("and goes again", 1, 1, func(c *config.Config) { c.ACL = bad })

	_, log = boot(forwardConfig(t, ""))
	if linesWith(log, refusedForward) != 1 || linesWith(log, note) != 1 {
		t.Fatalf("started with it: %q", log)
	}
}

// A commit that is refused, or fails while it is applied, has changed nothing:
// what it would have warned about is still new, or still reported, at the next.
func TestFilterWarningsAfterAFailedCommit(t *testing.T) {
	good, bad := forwardConfig(t, forwardPermit).ACL, forwardConfig(t, "").ACL
	for name, broken := range map[string]func(c *config.Config){
		"refused": func(c *config.Config) { c.Interfaces["lan"].EgressACL = []string{"lan-out", "missing"} },
		// The port does not exist, so it cannot be opened again.
		"failed": func(c *config.Config) { c.Interfaces["wan"].Queues = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			e := New(forwardConfig(t, forwardPermit), &runner.Runner{}, "", t.TempDir())
			t.Cleanup(e.Close)
			start := e.ActiveConfig().Config.Clone()
			edit := func(fn func(c *config.Config)) {
				t.Helper()
				if err := e.EditCandidate(func(c *config.Config) error { fn(c); return nil }); err != nil {
					t.Fatal(err)
				}
			}
			fail := func(acl map[string]*config.ACLFilter) {
				t.Helper()
				edit(func(c *config.Config) { c.ACL = acl; broken(c) })
				lines := capturedLog()
				_, err := e.Commit(CommitOpts{})
				if n := linesWith(lines(), refusedForward); err == nil || n != 0 {
					t.Fatalf("the commit: %v, and it logs the warning %d times", err, n)
				}
				edit(func(c *config.Config) { c.Interfaces = start.Clone().Interfaces })
			}
			commit := func(what string, want int, fn func(c *config.Config)) {
				t.Helper()
				edit(fn)
				res, err := e.Commit(CommitOpts{})
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				if n := linesWith(res.Warnings, refusedForward); n != want {
					t.Fatalf("%s: reported %d times, want %d", what, n, want)
				}
			}
			fail(bad)
			commit("the same without the fault", 1, func(c *config.Config) { c.ACL = bad })
			fail(good)
			commit("the permit still missing", 0, func(c *config.Config) { c.ACL = bad; c.System.Hostname = "r1" })
		})
	}
}

// A commit that nobody confirms is undone. What that brings back is new again,
// what was there all along is not, and what it takes away can come again.
func TestFilterWarningsAfterAnAutomaticRollback(t *testing.T) {
	good, bad := forwardConfig(t, forwardPermit).ACL, forwardConfig(t, "").ACL
	for _, tc := range []struct {
		name               string
		before, during     map[string]*config.ACLFilter
		commit, back, next int // the next commit has the permit missing
	}{
		{"the commit repairs it", bad, good, 0, 1, 0},
		{"the commit introduces it", good, bad, 1, 0, 1},
		{"the commit is about something else", bad, bad, 0, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := forwardConfig(t, "")
			cfg.ACL = tc.before
			e := New(cfg, &runner.Runner{}, "", t.TempDir())
			t.Cleanup(e.Close)
			commit := func(what string, want int, opts CommitOpts, acl map[string]*config.ACLFilter) {
				t.Helper()
				if err := e.EditCandidate(func(c *config.Config) error { c.ACL, c.System.Hostname = acl, what; return nil }); err != nil {
					t.Fatal(err)
				}
				res, err := e.Commit(opts)
				if err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				if n := linesWith(res.Warnings, refusedForward); n != want {
					t.Fatalf("%s: reported %d times, want %d", what, n, want)
				}
			}
			commit("unconfirmed", tc.commit, CommitOpts{ConfirmSeconds: 3600}, tc.during)
			deadline, armed := e.PendingConfirm()
			if !armed {
				t.Fatal("setup: nothing to confirm")
			}
			gen := e.ActiveConfig().Generation
			lines := capturedLog()
			e.autoRollback(deadline)
			if n := linesWith(lines(), refusedForward); n != tc.back {
				t.Fatalf("the rollback logs it %d times, want %d", n, tc.back)
			}
			if e.ActiveConfig().Generation == gen {
				t.Fatal("setup: not rolled back")
			}
			commit("next", tc.next, CommitOpts{}, bad)
		})
	}
}

// The line about services that were not checked is new once, as the others are.
func TestFilterAnalysisLimitIsReportedOnce(t *testing.T) {
	const line = "output-filter analysis reached its limit of 1000000 term checks: some port forwards or DNAT backends were not checked"
	e := New(forwardConfig(t, forwardPermit), &runner.Runner{}, "", t.TempDir())
	t.Cleanup(e.Close)
	commit := func(what string, check, want int, fn func(c *config.Config)) {
		t.Helper()
		if err := e.EditCandidate(func(c *config.Config) error { fn(c); return nil }); err != nil {
			t.Fatal(err)
		}
		if n := linesWith(e.CandidateWarnings(), line); n != check {
			t.Fatalf("%s: the check reports it %d times, want %d", what, n, check)
		}
		res, err := e.Commit(CommitOpts{})
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if n := linesWith(res.Warnings, line); n != want {
			t.Fatalf("%s: reported %d times, want %d", what, n, want)
		}
	}
	few := forwardConfig(t, forwardPermit).NAT.PortForward
	many := map[string]*config.PortForward{}
	for i := 0; i < 1001; i++ {
		f := *few["web"]
		f.ExtPort, f.IntPort = uint16(10_000+i), uint16(10_000+i)
		many[fmt.Sprintf("f%04d", i)] = &f
	}
	commit("a long filter", 0, 0, func(c *config.Config) {
		f := c.ACL["lan-out"]
		udp := *f.Terms[0]
		udp.State, udp.Protocol = nil, "udp"
		terms := make([]*config.ACLTerm, 0, 1001)
		for i := 0; i < 1000; i++ {
			u := udp
			u.Name = fmt.Sprintf("u%d", i)
			terms = append(terms, &u)
		}
		f.Terms = append(terms, f.Terms...)
	})
	commit("many forwards", 1, 1, func(c *config.Config) { c.NAT.PortForward = many })
	commit("something else", 1, 0, func(c *config.Config) { c.System.Hostname = "r1" })
	commit("few forwards", 0, 0, func(c *config.Config) { c.NAT.PortForward = few })
	commit("many again", 1, 1, func(c *config.Config) { c.NAT.PortForward = many })
}
