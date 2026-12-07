package engine

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/runner"
)

const ringTestConf = `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }`

// ringEngine boots an engine from the file at conf (written from ringTestConf
// when it does not exist yet) with its ring under state. Calling it again on
// the same two paths is a daemon restart.
func ringEngine(t *testing.T, conf, state string) *Engine {
	t.Helper()
	if _, err := os.Stat(conf); err != nil {
		if err := os.WriteFile(conf, []byte(ringTestConf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	text, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse("boot", string(text))
	if err != nil {
		t.Fatal(err)
	}
	return New(cfg, &runner.Runner{}, conf, state)
}

func commitRoute(t *testing.T, e *Engine, pfx string) Result {
	t.Helper()
	stagePending(t, e, netip.MustParsePrefix(pfx))
	res, err := e.Commit(CommitOpts{Comment: pfx})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func ringComments(t *testing.T, e *Engine) []string {
	t.Helper()
	recs, err := e.Commits()
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(recs))
	for i, r := range recs {
		out[i] = r.Comment
	}
	return out
}

// A restart that boots the configuration the ring already has on top is not a
// commit. Recording it anyway had two costs. `rollback 1` after a restart
// loaded the configuration that was already running, so the operator who
// restarted a misbehaving daemon and then asked for the previous
// configuration got "No changes." And the ring keeps 50 entries: a daemon
// restarted 50 times by its supervisor had no history left to roll back to.
func TestRestartOnTheSameConfigAddsNoRingEntry(t *testing.T) {
	dir := t.TempDir()
	conf, state := filepath.Join(dir, "router.conf"), filepath.Join(dir, "state")

	e := ringEngine(t, conf, state)
	commitRoute(t, e, "10.9.0.0/24")
	commitRoute(t, e, "10.10.0.0/24")
	e.Close()
	want := []string{"10.10.0.0/24", "10.9.0.0/24", "boot"}
	if got := ringComments(t, e); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("ring before any restart = %q, want %q", got, want)
	}

	for i := 0; i < ringKeep+5; i++ {
		e = ringEngine(t, conf, state)
		e.Close()
	}
	if got := ringComments(t, e); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("ring after %d restarts on an unchanged config = %d entries %q, want the %d from before",
			ringKeep+5, len(got), got, len(want))
	}

	// What `rollback 1` is for: the configuration before the running one.
	e = ringEngine(t, conf, state)
	defer e.Close()
	rec, err := e.Rollback(1)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Comment != "10.9.0.0/24" {
		t.Errorf("rollback 1 after a restart loaded %q, want the commit before the running one", rec.Comment)
	}
	if text, _ := e.Candidate(); strings.Contains(text, "10.10.0.0/24") {
		t.Error("rollback 1 after a restart staged the running configuration")
	}
}

// The other direction: a boot from a file that is NOT what the ring has on
// top is recorded, or `rollback 0` would stage something that is not running.
// The file differs after a hand edit, and after a restart that dropped an
// unconfirmed or unsaved commit.
func TestRestartOnADifferentConfigIsRecorded(t *testing.T) {
	dir := t.TempDir()
	conf, state := filepath.Join(dir, "router.conf"), filepath.Join(dir, "state")

	e := ringEngine(t, conf, state)
	commitRoute(t, e, "10.9.0.0/24")
	e.Close()

	edited := strings.Replace(ringTestConf, "10.1.0.1/24", "10.2.0.1/24", 1)
	if err := os.WriteFile(conf, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	e = ringEngine(t, conf, state)
	defer e.Close()
	want := []string{"boot", "10.9.0.0/24", "boot"}
	if got := ringComments(t, e); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("ring = %q, want %q", got, want)
	}
	rec, err := e.CommitAt(0)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Text != e.active.Load().Text {
		t.Error("entry 0 of the ring is not the running configuration")
	}
}

// `show commits` skips an entry it cannot read; `rollback N` counted it. With
// one damaged file, every index past it named a different commit in the
// listing than the one rollback loaded, and the last index in the listing
// was refused.
func TestRollbackIndexIsTheListingIndex(t *testing.T) {
	dir := t.TempDir()
	conf, state := filepath.Join(dir, "router.conf"), filepath.Join(dir, "state")
	e := ringEngine(t, conf, state)
	defer e.Close()
	for _, p := range []string{"10.9.0.0/24", "10.10.0.0/24", "10.11.0.0/24", "10.12.0.0/24"} {
		commitRoute(t, e, p)
	}

	files, err := e.ring.files()
	if err != nil || len(files) != 5 {
		t.Fatalf("ring files: %d, %v", len(files), err)
	}
	// Damage the second newest: half a record, as a full disk leaves behind
	// when something other than this daemon wrote it.
	if err := os.WriteFile(files[1], []byte(`{"generation": 4, "te`), 0o600); err != nil {
		t.Fatal(err)
	}

	list, err := e.Commits()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 4 {
		t.Fatalf("the listing has %d entries, want the 4 readable ones", len(list))
	}
	for i, want := range list {
		got, err := e.CommitAt(i)
		if err != nil {
			t.Errorf("entry %d is in the listing (%q) and cannot be loaded: %v", i, want.Comment, err)
			continue
		}
		if got.Generation != want.Generation || got.Comment != want.Comment {
			t.Errorf("entry %d: the listing says generation %d %q, rollback loads generation %d %q",
				i, want.Generation, want.Comment, got.Generation, got.Comment)
		}
		if got.Text == "" {
			t.Errorf("entry %d loaded without its configuration", i)
		}
	}
	if _, err := e.CommitAt(len(list)); err == nil {
		t.Error("an index past the end of the listing loaded something")
	} else if !strings.Contains(err.Error(), "have 4") {
		t.Errorf("the refusal does not count the entries the listing shows: %v", err)
	}
}

// A daemon killed between creating a temp file and renaming it leaves the
// temp file. Nothing ever removed one: not the ring's pruning, which looks at
// *.json only, and not a later write, which picks a new random name. They are
// whole configurations, keys included.
func TestBootRemovesTempFilesAKillLeftBehind(t *testing.T) {
	dir := t.TempDir()
	conf, state := filepath.Join(dir, "router.conf"), filepath.Join(dir, "state")
	e := ringEngine(t, conf, state)
	commitRoute(t, e, "10.9.0.0/24")
	e.Close()

	commits := filepath.Join(state, "commits")
	stale := []string{
		filepath.Join(commits, "00000001763000000000000000.json.tmp-1234567"),
		filepath.Join(commits, "00000001763000000000000001.json.tmp-89"),
		conf + ".tmp-424242",
	}
	// Not ours, and must still be there afterwards.
	keep := []string{
		filepath.Join(commits, "notes.txt"),
		filepath.Join(dir, "router.conf.bak"),
		filepath.Join(dir, "other.conf.tmp-1"),
	}
	for _, p := range append(append([]string{}, stale...), keep...) {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory with a matching name is not a temp file of ours either.
	odd := conf + ".tmp-dir"
	if err := os.Mkdir(odd, 0o700); err != nil {
		t.Fatal(err)
	}
	before := ringComments(t, e)

	e = ringEngine(t, conf, state)
	defer e.Close()
	for _, p := range stale {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s is still there after a boot", filepath.Base(p))
		}
	}
	for _, p := range append(keep, odd) {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("the boot removed %s, which is not a temp file of the daemon", filepath.Base(p))
		}
	}
	if got := ringComments(t, e); strings.Join(got, "|") != strings.Join(before, "|") {
		t.Errorf("the cleanup changed the ring: %q, was %q", got, before)
	}
}

// A ring that cannot take the boot record is a ring that will not take the
// next commit either. The boot said nothing: `status` read healthy and `show
// commits` was empty.
func TestBootWithARingThatCannotBeWrittenIsDegraded(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "router.conf")
	// The ring directory's parent is a regular file: MkdirAll fails. (Mode
	// bits would not do, the tests run as root.)
	blocker := filepath.Join(dir, "state")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := ringEngine(t, conf, blocker)
	defer e.Close()
	notes := e.Degraded()
	if len(notes) != 1 {
		t.Fatalf("degraded notes = %v, want one about the rollback ring", notes)
	}
	d := notes[0].Detail
	if !strings.HasPrefix(d, "boot: ") || !strings.Contains(d, "rollback") {
		t.Errorf("the note does not say what is wrong: %q", d)
	}
}
