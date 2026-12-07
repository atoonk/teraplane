package secretfile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestReadRejectsFIFOWithoutBlocking is the point of the package. Credential
// files are read on the COMMIT path, inside the engine lock: os.ReadFile on a
// FIFO blocks until a writer appears, so a config naming one as
// private-key-file did not fail the commit -- it wedged the config engine, and
// every later commit with it.
func TestReadRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("cannot create a FIFO here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Read("private-key-file", path, Options{})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was accepted as a credential file")
		}
		if !strings.Contains(err.Error(), "FIFO") {
			t.Errorf("error should name the type, got: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read BLOCKED on a FIFO: this is the wedge, on the commit path")
	}
}

func TestReadRejectsOversize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, make([]byte, MaxSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read("private-key-file", path, Options{}); err == nil {
		t.Fatal("an oversize credential file was accepted")
	}
}

func TestReadRejectsDirectoryAndDevice(t *testing.T) {
	dir := t.TempDir()
	if _, err := Read("private-key-file", dir, Options{}); err == nil {
		t.Error("a directory was accepted as a credential file")
	}
	// /dev/zero is the read-until-OOM case.
	if _, err := os.Stat("/dev/zero"); err == nil {
		if _, err := Read("private-key-file", "/dev/zero", Options{}); err == nil {
			t.Error("/dev/zero was accepted as a credential file")
		}
	}
}

// TestReadFollowsSymlinks: Kubernetes mounts secrets as symlink farms, so a
// symlink to a regular file must work.
func TestReadFollowsSymlinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	link := filepath.Join(dir, "link")
	if err := os.WriteFile(real, []byte("  hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	got, err := Read("private-key-file", link, Options{})
	if err != nil {
		t.Fatalf("symlinked secret rejected: %v", err)
	}
	if got != "hunter2" {
		t.Errorf("got %q, want the trimmed contents", got)
	}
}

func TestRequirePrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read("auth-key-file", path, Options{RequirePrivate: true}); err == nil {
		t.Error("a world-readable credential was accepted")
	}
	if _, err := Read("auth-key-file", path, Options{}); err != nil {
		t.Errorf("permissions enforced when not asked for: %v", err)
	}
}
