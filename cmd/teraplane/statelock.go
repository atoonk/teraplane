package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// lockStateDir takes an exclusive lock on <dir>/lock for the life of the
// process, so two daemons cannot share one state directory.
//
// They used to, silently. The rollback ring is a directory of timestamped
// snapshots, and every daemon on it listed, rolled back to and pruned the
// other's commits as its own: `show commits` interleaved two routers'
// histories, `rollback 0` on one staged the other's config (its ports, its
// addresses), and a busy daemon's pruning evicted the quiet one's history. The
// docs warned about it in two places; nothing enforced it.
//
// The lock is taken before the dataplane opens a single port, so the second
// daemon fails before it can take a NIC away from the first. A predecessor
// that is still exiting (a restart, a test that kills and relaunches) gets a
// few seconds to release it; the kernel drops a flock when its holder dies, so
// a crash never leaves the directory locked.
//
// A state directory that cannot be written is not a reason to stay down. A
// disk that went read-only under a running router is how this is met, and the
// restart that follows used to end here: no forwarding, because a history of
// commits could not be appended to. The daemon starts, and says what it is
// missing: problem is that sentence, for the log and the degraded list. The
// lock is still taken when there is anything to take it on. flock needs no
// write access, so the existing lock file is locked through a read-only
// descriptor, and where there is no lock file the directory itself is.
//
// err is only ever "another daemon holds it".
func lockStateDir(dir string, wait time.Duration) (lock *os.File, problem string, err error) {
	path := filepath.Join(dir, "lock")
	writable := true
	var f *os.File
	var werr error
	if werr = os.MkdirAll(dir, 0o750); werr == nil {
		f, werr = os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o640)
	}
	if werr != nil {
		writable = false
		problem = fmt.Sprintf("the state directory %s cannot be written (%v): commits made now "+
			"are not kept in the rollback ring, and nothing that stores files there can save them",
			dir, werr)
		if f, err = os.Open(path); err != nil {
			if f, err = os.Open(dir); err != nil {
				// Nothing there to share, so nothing to lock.
				return nil, problem, nil
			}
		}
	}
	deadline := time.Now().Add(wait)
	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			// A filesystem that cannot lock. Same answer as one that cannot
			// be written: start, and say so.
			f.Close()
			if problem == "" {
				problem = fmt.Sprintf("the state directory %s cannot be locked (%v): nothing stops "+
					"a second daemon from using it", dir, err)
			}
			return nil, problem, nil
		}
		if time.Now().After(deadline) {
			holder := ""
			if b, rerr := os.ReadFile(path); rerr == nil {
				holder = strings.TrimSpace(string(b))
			}
			f.Close()
			if holder != "" {
				holder = " (pid " + holder + ")"
			}
			return nil, "", fmt.Errorf("state dir %s is in use by another daemon%s; "+
				"give each daemon its own -state-dir", dir, holder)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if writable {
		// Who holds it, for the next daemon's error message. Best effort.
		_ = f.Truncate(0)
		_, _ = f.WriteAt([]byte(fmt.Sprintf("%d\n", os.Getpid())), 0)
	}
	return f, problem, nil
}
