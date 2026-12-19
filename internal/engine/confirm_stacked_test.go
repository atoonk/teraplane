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

// confirmEngine is an engine with a config file, and a reader of that file.
func confirmEngine(t *testing.T) (*Engine, func() string) {
	t.Helper()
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
	return e, func() string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
}

// A confirmed commit made while another one waited armed its timer against
// that one, which nobody had confirmed. When it expired the router went back
// to the unconfirmed configuration and wrote it to the config file: the change
// the first timer was guarding became permanent with nothing watching it.
func TestStackedConfirmedCommitsRollBackToTheConfirmedConfig(t *testing.T) {
	e, onDisk := confirmEngine(t)
	confirmed := e.active.Load().Text

	addRoute(t, e, "198.51.100.0/24") // B, never confirmed
	addRoute(t, e, "203.0.113.0/24")  // C, made while B waits
	if got := onDisk(); got != confirmed {
		t.Fatalf("the config file changed before anything was confirmed:\n%s", got)
	}
	deadline, armed := e.PendingConfirm()
	if !armed {
		t.Fatal("no timer armed")
	}
	e.autoRollback(deadline)

	if got := e.active.Load().Text; got != confirmed {
		t.Errorf("after the timeout the router runs a configuration nobody confirmed:\n%s", got)
	}
	if got := onDisk(); got != confirmed {
		t.Errorf("after the timeout the config file holds a configuration nobody confirmed:\n%s", got)
	}
	if _, armed := e.PendingConfirm(); armed {
		t.Error("a timer is still armed after the auto-rollback")
	}
	if d := e.Degraded(); len(d) != 0 {
		t.Errorf("the auto-rollback marked the router degraded: %v", d)
	}
	// The ring keeps every commit, and the auto-rollback on top.
	if rec, err := e.CommitAt(0); err != nil || rec.Text != confirmed {
		t.Errorf("rollback 0 is not the configuration the router went back to (err %v)", err)
	}
	if rec, err := e.CommitAt(1); err != nil || !strings.Contains(rec.Text, "203.0.113.0/24") {
		t.Errorf("rollback 1 is not the second unconfirmed commit (err %v)", err)
	}
}

// Confirming the second one confirms what is running, the first included.
func TestConfirmingTheSecondStackedCommitKeepsBoth(t *testing.T) {
	e, onDisk := confirmEngine(t)
	addRoute(t, e, "198.51.100.0/24")
	res := addRoute(t, e, "203.0.113.0/24")
	if ok, _, err := e.ConfirmIf(&Precondition{Generation: res.Generation}); !ok || err != nil {
		t.Fatalf("confirm: ok=%v err=%v", ok, err)
	}
	got := onDisk()
	if got != e.active.Load().Text || !strings.Contains(got, "198.51.100.0/24") ||
		!strings.Contains(got, "203.0.113.0/24") {
		t.Errorf("after the confirmation the file is not the running config with both routes:\n%s", got)
	}
	if _, armed := e.PendingConfirm(); armed {
		t.Error("a timer is still armed after the confirmation")
	}

	// A third one that expires goes back to it, not to the boot config.
	addRoute(t, e, "192.0.2.0/24")
	deadline, _ := e.PendingConfirm()
	e.autoRollback(deadline)
	if e.active.Load().Text != got || onDisk() != got {
		t.Errorf("the timeout did not go back to the last confirmed config:\n%s", e.active.Load().Text)
	}
}

// An ordinary commit while one waits is the confirmation, as on Junos: what
// runs is written and no timer is left.
func TestPlainCommitWhileOneWaitsConfirmsIt(t *testing.T) {
	e, onDisk := confirmEngine(t)
	addRoute(t, e, "198.51.100.0/24")
	stagePending(t, e, netip.MustParsePrefix("203.0.113.0/24"))
	if _, err := e.Commit(CommitOpts{}); err != nil {
		t.Fatal(err)
	}
	if _, armed := e.PendingConfirm(); armed {
		t.Error("an ordinary commit left the timer armed")
	}
	got := onDisk()
	if got != e.active.Load().Text || !strings.Contains(got, "198.51.100.0/24") ||
		!strings.Contains(got, "203.0.113.0/24") {
		t.Errorf("after an ordinary commit the file is not the running config with both routes:\n%s", got)
	}
}
