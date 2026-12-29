package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/client"
)

// cliRig is a router that notes what it is asked for and answers with what a test
// gives it for each path.
type cliRig struct {
	t     *testing.T
	c     *client.Client
	mu    sync.Mutex
	asked []string          // "POST /v1/config/commit"
	fail  map[string]string // path: the message of a validation error
	ok    map[string]any    // path: the result
}

func newCLIRig(t *testing.T) *cliRig {
	t.Helper()
	r := &cliRig{t: t, fail: map[string]string{}, ok: map[string]any{}}
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		io.Copy(io.Discard, req.Body)
		r.mu.Lock()
		r.asked = append(r.asked, req.Method+" "+req.URL.Path)
		msg, bad := r.fail[req.URL.Path]
		res := r.ok[req.URL.Path]
		r.mu.Unlock()
		if bad {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": api.Error{Message: msg, Kind: api.KindValidation}})
			return
		}
		if res == nil {
			res = struct{}{}
		}
		raw, _ := json.Marshal(res)
		json.NewEncoder(w).Encode(map[string]json.RawMessage{"result": raw})
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	r.c = client.New(sock)
	return r
}

// run is the command, what it printed, and what it asked the router for.
func (r *cliRig) run(args string) (out string, asked []string, err error) {
	r.t.Helper()
	r.mu.Lock()
	r.asked = nil
	r.mu.Unlock()
	pr, pw, perr := os.Pipe()
	if perr != nil {
		r.t.Fatal(perr)
	}
	stdout := os.Stdout
	os.Stdout = pw
	err = run(context.Background(), r.c, strings.Fields(args), false)
	os.Stdout = stdout
	pw.Close()
	b, _ := io.ReadAll(pr)
	r.mu.Lock()
	defer r.mu.Unlock()
	return string(b), append([]string(nil), r.asked...), err
}

// changes reports whether a request can change the router: anything but a GET, and
// not the check of the candidate.
func changes(asked []string) []string {
	var out []string
	for _, a := range asked {
		if !strings.HasPrefix(a, "GET ") && a != "POST /v1/config/validate" {
			out = append(out, a)
		}
	}
	return out
}

// `commit check` checks the candidate and applies nothing. It used to commit: there was
// no such subcommand, the word was ignored, and the candidate was applied, ports
// restarted and all, for an operator who had asked for a dry run.
func TestCommitCheckAppliesNothing(t *testing.T) {
	r := newCLIRig(t)
	r.ok["/v1/config/validate"] = api.DiffResult{
		Plan: "~ interfaces.eno1.mtu  1500 -> 9000  (port restart: mtu)\nPlan: 0 to add, 1 to change, 0 to delete.\n",
		Changes: []api.Change{
			{Kind: "interface", Verb: "modify", Path: "interfaces.eno1.mtu", Old: "1500", New: "9000", PortRestart: true},
			{Kind: "route", Verb: "add", Path: "routing.static.10.0.0.0/8"},
		},
		Warnings: []string{"pool wan is oversubscribed"},
	}
	out, asked, err := r.run("commit check")
	if err != nil {
		t.Fatalf("commit check of a candidate that is in order: %v", err)
	}
	if got := changes(asked); len(got) != 0 {
		t.Fatalf("commit check asked the router for %v: it is to change nothing", got)
	}
	if len(asked) != 1 || asked[0] != "POST /v1/config/validate" {
		t.Errorf("commit check asked for %v, want the check of the candidate and nothing else", asked)
	}
	for _, want := range []string{
		"interfaces.eno1.mtu  1500 -> 9000",
		"commit check: the candidate is in order",
		"Nothing was applied",
		"1 of the 2 changes restarts the ports",
		"warning: pool wan is oversubscribed",
		"does not open",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("commit check does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "commit complete") {
		t.Errorf("commit check says that a commit was made:\n%s", out)
	}
}

// A candidate that a commit would refuse: the reason, an error, and nothing applied.
func TestCommitCheckOfACandidateThatWouldBeRefused(t *testing.T) {
	r := newCLIRig(t)
	r.fail["/v1/config/validate"] = "interfaces.eno9: no such device"
	out, asked, err := r.run("commit check")
	if err == nil || !strings.Contains(err.Error(), "interfaces.eno9: no such device") || !strings.Contains(err.Error(), "would be refused") {
		t.Errorf("commit check of a candidate that is refused: %v, want an error with the reason", err)
	}
	if got := changes(asked); len(got) != 0 {
		t.Errorf("it asked the router for %v", got)
	}
	if strings.Contains(out, "in order") {
		t.Errorf("it says the candidate is in order:\n%s", out)
	}
}

// No ports restart, no changes at all.
func TestCommitCheckSaysWhetherPortsRestart(t *testing.T) {
	r := newCLIRig(t)
	r.ok["/v1/config/validate"] = api.DiffResult{Plan: "+ routing.static.10.0.0.0/8\nPlan: 1 to add, 0 to change, 0 to delete.\n",
		Changes: []api.Change{{Kind: "route", Verb: "add", Path: "routing.static.10.0.0.0/8"}}}
	if out, _, err := r.run("commit check"); err != nil || !strings.Contains(out, "No port restarts") {
		t.Errorf("a change that restarts nothing: %v\n%s", err, out)
	}
	r.ok["/v1/config/validate"] = api.DiffResult{Plan: "No changes.\n"}
	if out, _, err := r.run("commit check"); err != nil || !strings.Contains(out, "No changes.") || strings.Contains(out, "restart") {
		t.Errorf("a candidate that is what runs: %v\n%s", err, out)
	}
}

// A word or a flag that a command does not know is refused, with the form of the
// command, before the router is asked for anything. Taken for nothing, it left the
// command to do all it does without the word: commit, confirm whatever is pending,
// discard the candidate, clear every session.
func TestUnknownWordsAreRefusedBeforeAnythingChanges(t *testing.T) {
	r := newCLIRig(t)
	r.ok["/v1/config/commit"] = api.CommitResult{Generation: 7, Persisted: true}
	for _, c := range []struct {
		args, form string
	}{
		{"commit chek", "commit [-comment C] [-confirm 5m]"},
		{"commit check now", "commit check"},
		{"commit check -comment x", "commit check"},
		{"commit -comment x check", "commit check"},
		{"commit dry-run", "commit [-comment C] [-confirm 5m]"},
		{"commit -comment x extra", "commit [-comment C] [-confirm 5m]"},
		{"commit confirmed 5", "commit [-comment C] [-confirm 5m]"},
		{"commit -dry-run", ""},
		{"confirm 7", "confirm [-generation N]"},
		{"confirm -generation 7 now", "confirm [-generation N]"},
		{"discard changes", "discard"},
		{"clear nat sessions -all 10.0.0.5", "clear nat sessions"},
		{"clear nat sessions -inside 10.0.0.5 10.0.0.6", "clear nat sessions"},
		{"clear nat pcp -all 10.0.0.5", "clear nat pcp"},
		{"clear flows 10.0.0.5 -all", "clear flows"},
		{"clear flows -all 10.0.0.5", "clear flows"},
	} {
		_, asked, err := r.run(c.args)
		if err == nil || !strings.Contains(err.Error(), c.form) {
			t.Errorf("%q: %v, want it refused with the form %q", c.args, err, c.form)
		}
		if len(asked) != 0 {
			t.Errorf("%q asked the router for %v before it was refused", c.args, asked)
		}
	}
	// What is right still works.
	for _, c := range []struct{ args, want string }{
		{"commit", "POST /v1/config/commit"},
		{"commit -comment x -confirm 5m", "POST /v1/config/commit"},
		{"discard", "POST /v1/config/discard"},
	} {
		_, asked, err := r.run(c.args)
		if err != nil || len(changes(asked)) != 1 || changes(asked)[0] != c.want {
			t.Errorf("%q: %v, asked for %v, want %s", c.args, err, asked, c.want)
		}
	}
}

// A commit that waits to be confirmed is made permanent by the next commit. The check
// says so, and it says when the candidate differs from what runs although no change is
// planned: in parts that are inactive, or in comments. "No changes." alone hid both.
func TestCommitCheckSaysWhatElseACommitWouldDo(t *testing.T) {
	r := newCLIRig(t)
	r.ok["/v1/config/validate"] = api.DiffResult{Plan: "No changes.\n", Publishes: true, ConfirmPending: 41}
	out, _, err := r.run("commit check")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"No changes.",
		"differs from what runs only in parts that are inactive or in comments",
		"a new generation",
		"Generation 41 waits to be confirmed",
		"A commit now makes it permanent",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("commit check does not say %q:\n%s", want, out)
		}
	}
	r.ok["/v1/config/validate"] = api.DiffResult{Plan: "No changes.\n"}
	if out, _, _ := r.run("commit check"); strings.Contains(out, "inactive") || strings.Contains(out, "waits to be confirmed") {
		t.Errorf("a candidate that is what runs, nothing waiting:\n%s", out)
	}
	if out, _, _ := r.run("commit check"); !strings.Contains(out, "a commit makes no new generation") || strings.Contains(out, "-confirm 5m") {
		t.Errorf("a candidate that is what runs:\n%s", out)
	}
}

// With -json the check prints the router's answer as it is, as the show commands do.
func TestCommitCheckAndConfigValidateInJSON(t *testing.T) {
	r := newCLIRig(t)
	r.ok["/v1/config/validate"] = api.DiffResult{Plan: "No changes.\n", Publishes: true, ConfirmPending: 41,
		Warnings: []string{"w"}}
	for _, cmd := range []string{"commit check", "config validate"} {
		pr, pw, _ := os.Pipe()
		stdout := os.Stdout
		os.Stdout = pw
		err := run(context.Background(), r.c, strings.Fields(cmd), true)
		os.Stdout = stdout
		pw.Close()
		raw, _ := io.ReadAll(pr)
		var got api.DiffResult
		if err != nil || json.Unmarshal(raw, &got) != nil || got.ConfirmPending != 41 || !got.Publishes || len(got.Warnings) != 1 {
			t.Errorf("%s -json: %v, printed %q", cmd, err, raw)
		}
	}
}
