package robustness

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// LockE2E serializes root networking end-to-end tests across every test binary
// in a `go test ./...` run. These tests create veth pairs, attach XDP programs,
// and toggle sysctls/ARP in the SHARED default network namespace — state that is
// process-global, not isolated by t.TempDir(). Go runs packages concurrently, so
// cmd/teraplane's netns test and internal/afxdp's veth test would otherwise race for
// the same global resources (link-name collisions, XDP attach conflicts, CPU
// contention on timing-sensitive traffic assertions), which flakes them.
//
// It takes an advisory file lock (flock LOCK_EX) on a well-known path, blocking
// until no other test process holds it, and returns an unlock func. The lock is
// per-machine and released automatically if the holder exits or panics (the fd
// closes / the deferred unlock runs), so a crashed test never wedges the tier.
//
// Usage — right after the root check, before touching the network:
//
//	if os.Geteuid() != 0 { t.Skip("requires root") }
//	defer robustness.LockE2E()()
//
// (`LockE2E()` runs now and acquires; its returned unlock is deferred.)
func LockE2E() func() {
	return fileLock(filepath.Join(os.TempDir(), "teraplane-e2e-netns.lock"))
}

// fileLock is the flock mechanism, parameterized on path so tests can exercise
// it on an isolated file rather than the shared e2e lock (which real e2e tests
// in a concurrent `go test ./...` are actively holding).
func fileLock(path string) func() {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {} // best-effort: if we can't lock, don't block the test
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		f.Close()
		return func() {}
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}
}
