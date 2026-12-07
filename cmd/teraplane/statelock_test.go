package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// roMount mounts a small tmpfs at a new directory and returns it with a
// function that remounts it read-only. Mode bits are no use here: the daemon
// and these tests run as root.
func roMount(t *testing.T) (dir string, readOnly func()) {
	t.Helper()
	dir = t.TempDir()
	if err := unix.Mount("tmpfs", dir, "tmpfs", 0, "size=256k"); err != nil {
		t.Skipf("cannot mount a tmpfs (%v); needs root", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(dir, unix.MNT_DETACH) })
	return dir, func() {
		t.Helper()
		if err := unix.Mount("", dir, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
			t.Fatalf("remount read-only: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "probe"), nil, 0o600); err == nil {
			t.Fatal("rig: the read-only mount takes writes")
		}
	}
}

// What the lock is for, pinned: one daemon per state directory, and the
// refusal names the holder.
func TestStateDirLockRefusesASecondDaemon(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a, problem, err := lockStateDir(dir, 0)
	if err != nil || problem != "" || a == nil {
		t.Fatalf("first lock: %v, problem %q", err, problem)
	}
	b, _, err := lockStateDir(dir, 200*time.Millisecond)
	if err == nil {
		b.Close()
		t.Fatal("a second daemon locked the same state directory")
	}
	if !strings.Contains(err.Error(), "pid "+strconv.Itoa(os.Getpid())) {
		t.Errorf("the refusal does not name the holder: %v", err)
	}
	a.Close()
	c, problem, err := lockStateDir(dir, 0)
	if err != nil || problem != "" {
		t.Fatalf("the lock was not released with its holder: %v, problem %q", err, problem)
	}
	c.Close()
}

// A router whose disk went read-only still has to forward after a restart. It
// used to exit here, on the lock file it could not open for writing.
func TestStateDirReadOnlyStillStartsAndStillLocks(t *testing.T) {
	mnt, readOnly := roMount(t)
	dir := filepath.Join(mnt, "state")

	// An earlier, healthy run left the lock file.
	a, problem, err := lockStateDir(dir, 0)
	if err != nil || problem != "" {
		t.Fatalf("lock on the writable directory: %v, problem %q", err, problem)
	}
	a.Close()
	readOnly()

	b, problem, err := lockStateDir(dir, 0)
	if err != nil {
		t.Fatalf("a read-only state directory refused the daemon: %v", err)
	}
	if b == nil {
		t.Fatal("no lock was taken although the lock file is there to take it on")
	}
	defer b.Close()
	if !strings.Contains(problem, "rollback ring") || !strings.Contains(problem, dir) {
		t.Errorf("the problem does not say what is lost, or where: %q", problem)
	}
	// And it is a lock: the second daemon on the same directory is refused.
	c, _, err := lockStateDir(dir, 200*time.Millisecond)
	if err == nil {
		if c != nil {
			c.Close()
		}
		t.Fatal("two daemons share a read-only state directory")
	}
	if !strings.Contains(err.Error(), "in use by another daemon") {
		t.Errorf("unexpected refusal: %v", err)
	}
}

// The same with no lock file to take: the directory is locked instead.
func TestStateDirReadOnlyWithoutALockFile(t *testing.T) {
	mnt, readOnly := roMount(t)
	dir := filepath.Join(mnt, "state")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	readOnly()

	a, problem, err := lockStateDir(dir, 0)
	if err != nil || a == nil || problem == "" {
		t.Fatalf("lock=%v problem=%q err=%v, want a lock on the directory and a problem", a != nil, problem, err)
	}
	defer a.Close()
	if b, _, err := lockStateDir(dir, 200*time.Millisecond); err == nil {
		if b != nil {
			b.Close()
		}
		t.Fatal("two daemons share a read-only state directory that has no lock file")
	}
}

// A state directory that does not exist and cannot be made: start with a
// problem and nothing locked. There is nothing in it to share.
func TestStateDirThatCannotBeCreated(t *testing.T) {
	mnt, readOnly := roMount(t)
	readOnly()
	dir := filepath.Join(mnt, "state")
	lock, problem, err := lockStateDir(dir, 0)
	if err != nil {
		t.Fatalf("refused to start: %v", err)
	}
	if lock != nil {
		lock.Close()
		t.Error("a lock was returned for a directory that does not exist")
	}
	if problem == "" {
		t.Error("no problem reported for a state directory that cannot be created")
	}
}
