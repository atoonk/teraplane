package engine

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// A change of `system worker-idle` reaches the running workers: the commit
// keeps the runner and gives it the new setting, and a commit that fails after
// it gives the old one back. The runner's one interface does not exist, so a
// commit that restarted the ports would fail.
func TestWorkerIdleCommitLive(t *testing.T) {
	e, run := lbTestEngine(t)
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	applied := func() (out []string) {
		for _, l := range strings.Split(log.String(), "\n") {
			if _, v, ok := strings.Cut(l, `msg="worker-idle changed" setting=`); ok {
				out = append(out, strings.Fields(v)[0])
			}
		}
		log.Reset()
		return out
	}
	edit := func(fn func(*config.System)) {
		t.Helper()
		if err := e.EditCandidate(func(c *config.Config) error { fn(&c.System); return nil }); err != nil {
			t.Fatal(err)
		}
	}

	edit(func(s *config.System) { s.WorkerIdle = config.WorkerIdlePoll })
	if _, err := e.Commit(CommitOpts{Comment: "poll"}); err != nil {
		t.Fatal(err)
	}
	if e.run.Load() != run {
		t.Fatal("the commit replaced the runner")
	}
	if got := applied(); len(got) != 1 || got[0] != "poll" {
		t.Fatalf("the runner was given %v, want poll once", got)
	}

	edit(func(s *config.System) {
		s.WorkerIdle = ""
		s.GeoIP = &config.GeoIPConfig{CountryDatabase: "/nonexistent/country.mmdb"}
	})
	if _, err := e.Commit(CommitOpts{Comment: "fails"}); err == nil {
		t.Fatal("the commit with an unreadable geo database succeeded")
	}
	if got := applied(); len(got) != 2 || got[0] != "auto" || got[1] != "poll" {
		t.Fatalf("the runner was given %v, want auto and then poll again", got)
	}
}
