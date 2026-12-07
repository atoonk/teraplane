package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unsavedNotes is the degraded notes that say the running configuration is
// not in the config file.
func unsavedNotes(e *Engine) []string {
	var out []string
	for _, n := range e.Degraded() {
		if strings.Contains(n.Detail, "could not be written") {
			out = append(out, n.Detail)
		}
	}
	return out
}

// A commit that could not be written is running and not saved. The operator
// fixes the disk and runs `commit` again, which is what the warning invites.
// That commit has nothing to change, returned before the write, and printed
// "No changes." The file still held the old configuration, the DEGRADED line
// stayed, and the next restart lost the commit. The only ways to get the
// running configuration onto the disk were a second, different commit or
// copying `show config` by hand.
func TestUnsavedCommitIsSavedByTheNextCommit(t *testing.T) {
	e := unpersistableEngine(t)
	blocker := filepath.Dir(e.confPath)

	res := commitRoute(t, e, "10.5.0.0/24")
	if res.Persisted {
		t.Fatal("rig: the commit was saved")
	}
	if n := unsavedNotes(e); len(n) != 1 {
		t.Fatalf("rig: unsaved notes after the failed write = %q", n)
	}

	// Still broken: a commit with nothing to change tries, fails, and says so.
	res, err := e.Commit(CommitOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Committed {
		t.Error("a commit with nothing to change reports that it committed")
	}
	if res.Persisted || res.PersistErr == nil {
		t.Errorf("a commit on a router whose configuration is still not saved reports "+
			"Persisted=%v PersistErr=%v; the operator who re-runs commit to check is told it is fine",
			res.Persisted, res.PersistErr)
	}
	if n := unsavedNotes(e); len(n) != 1 {
		t.Errorf("unsaved notes after a second failed write = %d %q, want the one condition", len(n), n)
	}

	// The operator fixes it: the path is a directory now.
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	gen := e.ActiveConfig().Generation
	res, err = e.Commit(CommitOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Committed || res.Generation != gen || e.ActiveConfig().Generation != gen {
		t.Errorf("saving the running configuration made a new generation: committed=%v gen %d -> %d",
			res.Committed, gen, e.ActiveConfig().Generation)
	}
	if !res.Persisted || res.PersistErr != nil || !res.Resaved {
		t.Errorf("the commit that saved it reports Persisted=%v Resaved=%v PersistErr=%v",
			res.Persisted, res.Resaved, res.PersistErr)
	}
	b, err := os.ReadFile(e.confPath)
	if err != nil {
		t.Fatalf("the config file was not written: %v", err)
	}
	if string(b) != e.active.Load().Text {
		t.Errorf("the config file is not the running configuration:\n%s", b)
	}
	if n := unsavedNotes(e); len(n) != 0 {
		t.Errorf("the configuration is saved and status still says it is not: %q", n)
	}

	// And a commit on a healthy router does not claim to have saved anything.
	res, err = e.Commit(CommitOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resaved || !res.Persisted {
		t.Errorf("a commit with nothing to do on a healthy router: Resaved=%v Persisted=%v", res.Resaved, res.Persisted)
	}
}

// The same condition cleared by an ordinary commit that could be written.
func TestUnsavedNoteClearsWhenALaterCommitIsSaved(t *testing.T) {
	e := unpersistableEngine(t)
	blocker := filepath.Dir(e.confPath)

	commitRoute(t, e, "10.5.0.0/24")
	commitRoute(t, e, "10.6.0.0/24")
	commitRoute(t, e, "10.7.0.0/24")
	n := unsavedNotes(e)
	if len(n) != 1 {
		t.Fatalf("three unsaved commits left %d notes, want one condition: %q", len(n), n)
	}
	if !strings.Contains(n[0], "generation 4 ") {
		t.Errorf("the note names a generation that is not the running one: %q", n[0])
	}

	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	res := commitRoute(t, e, "10.8.0.0/24")
	if !res.Persisted {
		t.Fatalf("the commit was not saved: %v", res.PersistErr)
	}
	if n := unsavedNotes(e); len(n) != 0 {
		t.Errorf("status still says the configuration is not saved: %q", n)
	}
}

// Other degraded notes are a log of things that failed and stay. Clearing the
// unsaved condition must not take them with it, and must not reorder them.
func TestClearingTheUnsavedNoteKeepsTheOthers(t *testing.T) {
	e := unpersistableEngine(t)
	blocker := filepath.Dir(e.confPath)

	e.BootProblem("first")
	commitRoute(t, e, "10.5.0.0/24")
	e.BootProblem("second")

	notes := e.Degraded()
	if len(notes) != 3 {
		t.Fatalf("notes = %v", notes)
	}
	if last := notes[len(notes)-1].Detail; !strings.Contains(last, "could not be written") {
		t.Errorf("the unsaved condition is not the last line of the list: %q", last)
	}

	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Commit(CommitOpts{}); err != nil {
		t.Fatal(err)
	}
	notes = e.Degraded()
	if len(notes) != 2 || notes[0].Detail != "boot: first" || notes[1].Detail != "boot: second" {
		t.Errorf("notes after the save = %v, want the two boot problems in order", notes)
	}
}

// A commit waiting for its confirmation is deliberately not in the file. A
// `commit` with nothing to change during the window must not write it, and
// that includes the case where an older commit is still unsaved: the running
// configuration is the unconfirmed one, and writing "the running
// configuration" would make a restart boot what the timer exists to undo.
func TestNoChangeCommitDoesNotSaveAnUnconfirmedCommit(t *testing.T) {
	e := unpersistableEngine(t)
	commitRoute(t, e, "10.9.0.0/24") // running, not saved
	if len(unsavedNotes(e)) != 1 {
		t.Fatalf("rig: the first commit was saved: %v", e.Degraded())
	}
	blocker := filepath.Dir(e.confPath)
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	addRoute(t, e, "10.10.0.0/24") // ConfirmSeconds: 300

	res, err := e.Commit(CommitOpts{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Resaved {
		t.Error("a no-change commit reports it saved a configuration that is waiting to be confirmed")
	}
	if b, err := os.ReadFile(e.confPath); err == nil {
		t.Errorf("the config file was written during the confirmation window:\n%s", b)
	}
	if _, armed := e.PendingConfirm(); !armed {
		t.Error("the confirmation timer is gone")
	}

	// Confirming is what saves it, and that ends the unsaved condition.
	if !e.Confirm() {
		t.Fatal("the confirm was refused")
	}
	b, err := os.ReadFile(e.confPath)
	if err != nil || !strings.Contains(string(b), "10.9.0.0/24") || !strings.Contains(string(b), "10.10.0.0/24") {
		t.Errorf("after confirm the file does not hold both commits (%v):\n%s", err, b)
	}
	if n := unsavedNotes(e); len(n) != 0 {
		t.Errorf("the unsaved note outlived the confirm that wrote the file: %v", n)
	}
}
