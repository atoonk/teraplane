package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// TestConcurrentCommitsEachReportTheirOwnGeneration.
//
// The generation in a commit response is what a client feeds back as its next
// If-Match. Handlers used to build the response by re-reading ActiveConfig()
// AFTER the commit returned, outside the lock, so a commit landing in between
// gave response A the changes of A and the generation of B. A client that
// trusted it would then guard its next write with a generation it had never
// based any work on.
//
// Eight unguarded commits each add a distinct route. Every one of them
// published its own generation, so the eight reported generations must be
// eight different numbers.
func TestConcurrentCommitsEachReportTheirOwnGeneration(t *testing.T) {
	ts, _ := ifMatchServer(t)
	const n = 32

	gens := make([]uint64, n)
	codes := make([]int, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			code, body := do(t, ts, "POST", "/v1/routes", "", "application/json",
				fmt.Sprintf(`{"prefix":"10.%d.0.0/24","nextHop":"10.1.0.2"}`, 120+i))
			codes[i] = code
			var env struct {
				Result struct {
					Generation uint64 `json:"generation"`
				} `json:"result"`
			}
			if err := json.Unmarshal([]byte(body), &env); err != nil {
				t.Errorf("commit %d: %v (%s)", i, err, body)
				return
			}
			gens[i] = env.Result.Generation
		}()
	}
	close(start)
	wg.Wait()

	seen := map[uint64][]int{}
	for i, g := range gens {
		if codes[i] != 201 {
			t.Fatalf("commit %d got %d", i, codes[i])
		}
		seen[g] = append(seen[g], i)
	}
	for g, who := range seen {
		if len(who) > 1 {
			t.Errorf("commits %v were all told generation %d; at most one of them "+
				"published it, so the others were handed a generation belonging to "+
				"somebody else's commit", who, g)
		}
	}
}

// TestCommitReportsChangesAndGenerationTogether: a commit's own changes and
// its own generation come from the same moment.
func TestCommitReportsChangesAndGenerationTogether(t *testing.T) {
	ts, e := ifMatchServer(t)
	code, body := do(t, ts, "PATCH", "/v1/config/candidate", "", "text/plain",
		"set routing table main route 10.99.0.0/24 next-hop 10.1.0.2")
	if code != 200 {
		t.Fatalf("staging got %d %s", code, body)
	}
	code, body = do(t, ts, "POST", "/v1/config/commit", "", "application/json", `{"comment":"x"}`)
	if code != 200 {
		t.Fatalf("commit got %d %s", code, body)
	}
	if got := e.ActiveConfig().Generation; !strings.Contains(body, fmt.Sprintf(`"generation":%d`, got)) {
		t.Errorf("the response does not carry the generation this commit published (%d): %s", got, body)
	}
	if !strings.Contains(body, "10.99.0.0/24") {
		t.Errorf("the response does not carry this commit's own changes: %s", body)
	}
}

// TestUnsaveableCommitIsReported200: the API says the commit happened, and
// says it is not on disk. It used to say 400, which reads as "nothing
// happened" for a change that is running.
func TestUnsaveableCommitIsReported200(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "notadir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse("t", ifMatchBaseConfig)
	if err != nil {
		t.Fatal(err)
	}
	e := engine.New(cfg, &runner.Runner{}, filepath.Join(blocker, "teraplane.conf"), t.TempDir())
	t.Cleanup(e.Close)
	s := New(e, "test", slog.New(slog.DiscardHandler))
	ts := httptest.NewServer(s.middleware(s.mux()))
	t.Cleanup(ts.Close)

	code, body := do(t, ts, "POST", "/v1/routes", "", "application/json",
		`{"prefix":"10.77.0.0/24","nextHop":"10.1.0.2"}`)
	if code != 201 {
		t.Fatalf("a commit that applied was answered %d: %s", code, body)
	}

	code, body = do(t, ts, "PATCH", "/v1/config/candidate", "", "text/plain",
		"set routing table main route 10.78.0.0/24 next-hop 10.1.0.2")
	if code != 200 {
		t.Fatalf("staging got %d %s", code, body)
	}
	code, body = do(t, ts, "POST", "/v1/config/commit", "", "application/json", `{"comment":"x"}`)
	if code != 200 {
		t.Fatalf("commit got %d %s, want 200: it applied", code, body)
	}
	if !strings.Contains(body, `"persisted":false`) {
		t.Errorf("the response does not say the config was not saved: %s", body)
	}
	if !strings.Contains(body, "persistError") {
		t.Errorf("the response does not say why: %s", body)
	}

	_, st := do(t, ts, "GET", "/v1/status", "", "", "")
	if !strings.Contains(st, "degraded") {
		t.Errorf("status does not report the router as degraded, so an operator "+
			"has no way to learn the config will not survive a restart: %s", st)
	}
}
