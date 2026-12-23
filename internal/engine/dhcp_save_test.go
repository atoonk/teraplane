package engine

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/runner"
)

// The engine keeps the leases of the runner's DHCP clients in its state
// directory, and the runner's stop leaves them be only when they are there.

// quick is the saver's throttle, a hundred times shorter: a test that
// follows a change in the file does not wait the ten seconds between writes.
func quick(d time.Duration) <-chan time.Time { return time.After(d / 100) }

// dhSaved is the leases the file in g's state directory holds now.
func dhSaved(g *acRig) []string {
	var out []string
	for _, r := range LoadDHCPLeases(g.e.StateDir(), time.Now()) {
		out = append(out, r.If.Device+" "+r.Lease.Addr.String())
	}
	return out
}

func dhSavedIs(g *acRig, want string) func() bool {
	return func() bool { return strings.Join(dhSaved(g), ",") == want }
}

// A lease is on disk as soon as the client has it, private to the daemon, and
// gone from it when the client is.
func TestDHCPEngineSavesLease(t *testing.T) {
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	g.e.dhcpSave.after = quick
	if len(dhSaved(g)) != 0 {
		t.Fatal("a lease before any client")
	}
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the lease on disk", dhSavedIs(g, "a 192.0.2.10/24"))
	fi, err := os.Stat(filepath.Join(g.e.StateDir(), dhcpFileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v %v, want mode 0600", fi, err)
	}
	// The client taken away: its lease is given back, and is not kept.
	if err := g.commit(dhText("", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the file emptied", dhSavedIs(g, ""))
	vrWait(t, "the RELEASE", func() bool { return g.releases.Load() == 1 })
}

// A commit that fails and is undone takes nothing from the file: the lease
// stays on disk and is never given back.
func TestDHCPEngineFailedCommitKeepsFile(t *testing.T) {
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	g.e.dhcpSave.after = quick
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the lease on disk", dhSavedIs(g, "a 192.0.2.10/24"))
	if err := g.commit(acBadGeo + dhText("", "address 10.2.0.1/24;", "")); err == nil {
		t.Fatal("a commit with a country database that does not exist succeeded")
	}
	time.Sleep(100 * time.Millisecond)
	if got := dhSaved(g); strings.Join(got, ",") != "a 192.0.2.10/24" || g.releases.Load() != 0 {
		t.Fatalf("after a failed commit: file %v, %d releases", got, g.releases.Load())
	}
}

// A stop keeps the lease when it is on disk (the next start asks for it), and
// gives it back when the file cannot be written.
func TestDHCPEngineStopKeepsOrReleases(t *testing.T) {
	t.Run("on disk", func(t *testing.T) {
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		g.e.dhcpSave.after = quick
		if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
			t.Fatal(err)
		}
		vrWait(t, "the lease on disk", dhSavedIs(g, "a 192.0.2.10/24"))
		g.r.StopDHCPForTest()
		time.Sleep(100 * time.Millisecond)
		if g.releases.Load() != 0 || strings.Join(dhSaved(g), ",") != "a 192.0.2.10/24" {
			t.Fatalf("%d releases, file %v: a lease on disk was given back", g.releases.Load(), dhSaved(g))
		}
	})
	t.Run("not on disk", func(t *testing.T) {
		g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
		// A directory where the file goes: no write can take its place.
		if err := os.Mkdir(filepath.Join(g.e.StateDir(), dhcpFileName), 0o700); err != nil {
			t.Fatal(err)
		}
		h := svCapture(t)
		if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
			t.Fatal(err)
		}
		vrWait(t, "the warning", func() bool { return h.count(slog.LevelWarn, "could not be saved") == 1 })
		g.r.StopDHCPForTest()
		vrWait(t, "the RELEASE", func() bool { return g.releases.Load() == 1 })
	})
}

// A write that does not come back holds a commit up for nothing: the writing
// takes neither the engine's lock nor the runner's.
func TestDHCPSaveDoesNotTakeTheEngineLock(t *testing.T) {
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	block := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(block) }) }
	t.Cleanup(release)
	g.e.dhcpSave.write = func(string, []byte, bool) error { <-block; return nil }
	// within is a commit that must end while the disk is stuck.
	within := func(text string) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- g.commit(text) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			release() // so that the commit that waits ends, and the rig with it
			t.Fatal("a commit waits for the disk")
		}
	}
	within(dhText("dhcp;", "address 10.2.0.1/24;", ""))
	vrWait(t, "the lease", func() bool { _, ok := dhRoute(g, "main"); return ok })
	within(dhText("dhcp;", "address 10.2.0.1/24;", "route 203.0.113.0/24 { discard; }"))
	if len(g.r.DHCPLeases()) != 1 {
		t.Fatal("the runner's leases are not served while the disk is stuck")
	}
}

// The runner a port restart starts is attached to the saver as the first one
// is: what it holds is what the file holds, from then on. (A restart that
// keeps the clients keeps the leases; this one has none, and says so.)
func TestDHCPEngineAttachFollowsTheRunner(t *testing.T) {
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	g.e.dhcpSave.after = quick
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the lease on disk", dhSavedIs(g, "a 192.0.2.10/24"))
	next, stop := runner.NewTestRunner(dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2}))
	t.Cleanup(stop)
	g.e.mu.Lock()
	g.e.dhcpAttachLocked(next)
	g.e.mu.Unlock()
	vrWait(t, "the file follows the runner that was attached", dhSavedIs(g, ""))
}

// Engine.Close ends the saver's goroutine (what is told after it is not
// written); the stop that follows it still has the last word.
func TestDHCPEngineCloseEndsTheSaver(t *testing.T) {
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	g.e.dhcpSave.after = quick
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the lease on disk", dhSavedIs(g, "a 192.0.2.10/24"))
	g.e.Close()
	g.e.dhcpSave.mu.Lock()
	over := g.e.dhcpSave.over
	g.e.dhcpSave.mu.Unlock()
	if !over {
		t.Fatal("the saver still runs after Close")
	}
	g.r.StopDHCPForTest()
	time.Sleep(100 * time.Millisecond)
	if g.releases.Load() != 0 || strings.Join(dhSaved(g), ",") != "a 192.0.2.10/24" {
		t.Fatalf("%d releases, file %v: the stop after Close lost the lease", g.releases.Load(), dhSaved(g))
	}
}
