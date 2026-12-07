package robustness

import (
	"path/filepath"
	"testing"
	"time"
)

// fileLock must be mutually exclusive: while one holder has it, another blocks
// until release. (flock is per open-file-description, so two locks on the same
// path in one process still exclude — matching the cross-process behavior.)
// The test uses its own temp path, NOT the shared e2e lock, so it doesn't
// contend with real e2e tests running concurrently under `go test ./...`.
func TestFileLockMutualExclusion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	unlock1 := fileLock(path)
	got := make(chan func(), 1)
	go func() { got <- fileLock(path) }()

	select {
	case <-got:
		t.Fatal("second lock acquired while the first was held")
	case <-time.After(150 * time.Millisecond): // still blocked — correct
	}

	unlock1()
	select {
	case unlock2 := <-got:
		unlock2()
	case <-time.After(2 * time.Second):
		t.Fatal("second lock did not acquire after the first released")
	}
}
