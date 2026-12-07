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

// A commit waiting for its confirmation was written to the config file at
// once. A crash, a power cut or a supervisor restart inside the window then
// booted the unconfirmed configuration with no timer armed, which is the case
// `commit -confirm` exists for (the operator cannot reach the router to
// confirm) turned permanent.
func TestUnconfirmedCommitIsNotWhatTheRouterBoots(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "router.conf")
	if err := os.WriteFile(path, []byte(config.Print(cfg)), 0o644); err != nil {
		t.Fatal(err)
	}
	e := New(cfg, &runner.Runner{}, path, t.TempDir())
	t.Cleanup(e.Close)
	onDisk := func() string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// An ordinary commit is written when it is made.
	stagePending(t, e, netip.MustParsePrefix("10.9.0.0/24"))
	if _, err := e.Commit(CommitOpts{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(onDisk(), "10.9.0.0/24") {
		t.Fatal("an ordinary commit was not written to the config file")
	}

	// A confirmed commit runs, and is not yet what a restart would boot.
	res := addRoute(t, e, "10.10.0.0/24")
	if !strings.Contains(e.active.Load().Text, "10.10.0.0/24") {
		t.Fatal("the confirmed commit is not running")
	}
	if strings.Contains(onDisk(), "10.10.0.0/24") {
		t.Error("the config file holds a commit nobody has confirmed: a restart " +
			"before the deadline boots it with no auto-rollback armed")
	}
	if !res.Persisted || res.PersistErr != nil {
		t.Errorf("the commit reports a persistence failure (%v); nothing failed", res.PersistErr)
	}
	if d := e.Degraded(); len(d) != 0 {
		t.Errorf("a pending confirmation marked the router degraded: %v", d)
	}
	if _, err := config.Parse("boot", onDisk()); err != nil {
		t.Errorf("the file a restart would boot does not parse: %v", err)
	}

	// Confirming it makes it the boot configuration.
	if ok, _, err := e.ConfirmIf(&Precondition{Generation: res.Generation}); !ok || err != nil {
		t.Fatalf("confirm: ok=%v err=%v", ok, err)
	}
	if got := onDisk(); got != e.active.Load().Text {
		t.Errorf("after the confirmation the file is not the running config:\n%s", got)
	}

	// One that is never confirmed never reaches the file.
	addRoute(t, e, "10.11.0.0/24")
	deadline, armed := e.PendingConfirm()
	if !armed {
		t.Fatal("no timer armed")
	}
	e.autoRollback(deadline)
	got := onDisk()
	if strings.Contains(got, "10.11.0.0/24") || !strings.Contains(got, "10.10.0.0/24") {
		t.Errorf("after the auto-rollback the file is not the confirmed config:\n%s", got)
	}
	if got != e.active.Load().Text {
		t.Errorf("after the auto-rollback the file and the running config differ")
	}
}
