package server

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// The check of the candidate, which `commit check` and `config validate` ask for,
// changes nothing: not the candidate, not what runs, not what is saved in the state
// directory, and not a commit that waits to be confirmed. Here all four are there
// to be changed: a commit that was made with a confirmation outstanding, and a
// candidate with a further change on top of it.
func TestCheckOfTheCandidateChangesNothing(t *testing.T) {
	cfg, err := config.Parse("t", ifMatchBaseConfig)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	file := filepath.Join(t.TempDir(), "teraplane.conf")
	if err := os.WriteFile(file, []byte(ifMatchBaseConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	e := engine.New(cfg, &runner.Runner{}, file, state)
	t.Cleanup(e.Close)
	s := New(e, "test", slog.New(slog.DiscardHandler))
	ts := httptest.NewServer(s.middleware(s.mux()))
	t.Cleanup(ts.Close)

	ok := func(method, path, ctype, body string) string {
		t.Helper()
		code, out := do(t, ts, method, path, "", ctype, body)
		if code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, code, out)
		}
		return out
	}
	ok("PATCH", "/v1/config/candidate", "text/plain", "set routing table main route 10.40.0.0/24 next-hop 10.1.0.2")
	ok("POST", "/v1/config/commit", "application/json", `{"comment":"first","confirmSeconds":300}`)
	ok("PATCH", "/v1/config/candidate", "text/plain", "set routing table main route 10.41.0.0/24 next-hop 10.1.0.2")

	// The seconds left of the confirmation go down by themselves.
	// So does the uptime go up.
	left := regexp.MustCompile(`"(uptimeSec|confirm[A-Za-z]*(Seconds|Remaining|Left|Deadline|In)[A-Za-z]*)":[^,}]*`)
	snapshot := func() string {
		t.Helper()
		var b strings.Builder
		for _, path := range []string{"/v1/config/active", "/v1/config/candidate", "/v1/config/diff", "/v1/config/commits", "/v1/status"} {
			fmt.Fprintf(&b, "%s: %s\n", path, left.ReplaceAllString(ok("GET", path, "", ""), ""))
		}
		var files []string
		for _, dir := range []string{state, filepath.Dir(file)} {
			filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				raw, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, fmt.Sprintf("%s %d %x", p, len(raw), sha256.Sum256(raw)))
				return nil
			})
		}
		sort.Strings(files)
		return b.String() + strings.Join(files, "\n")
	}

	before := snapshot()
	if !strings.Contains(before, "10.41.0.0/24") || !strings.Contains(before, `"confirmGeneration"`) {
		t.Fatalf("the premise is not there: a staged change and a commit that waits to be confirmed:\n%s", before)
	}
	for range 3 {
		if plan := ok("POST", "/v1/config/validate", "", ""); !strings.Contains(plan, "10.41.0.0/24") {
			t.Errorf("the check does not plan the staged change: %s", plan)
		} else if !strings.Contains(plan, `"publishes":true`) || !regexp.MustCompile(`"confirmPending":[1-9]`).MatchString(plan) {
			// What a commit would do besides: make a generation, and with it make
			// the waiting commit permanent.
			t.Errorf("the check does not say that a commit makes a generation and which commit waits: %s", plan)
		}
	}
	if after := snapshot(); after != before {
		t.Errorf("the check changed something.\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
