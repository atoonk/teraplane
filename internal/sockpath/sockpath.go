// Package sockpath makes a configured filesystem path safe to bind a Unix
// socket on.
//
// The daemon binds sockets at operator-supplied paths: the management API
// socket, and every memif and vhost-user listener named in the config. The
// naive way to handle a leftover file is os.Remove before bind, which is
// fine right up until the path is not what you assumed. teraplane runs as root,
// so "clear whatever is in the way" means a mis-set path — or a config
// committed over the management API — can delete an arbitrary file. Pointing
// a socket at /dev/null once deleted the device node; that is the bug this
// package exists to prevent, and the same guard belongs on every socket the
// daemon opens, not just the one where it was first written.
//
// The rule: replace only something that is already a Unix socket and is not
// in use. Anything else — regular file, device, directory, symlink, FIFO —
// is refused untouched, and the operator is told to remove it themselves.
package sockpath

import (
	"fmt"
	"net"
	"os"
	"time"
)

// dialTimeout bounds the liveness probe. Long enough for a loaded box to
// answer, short enough that a startup path is not held up by a dead socket.
const dialTimeout = 200 * time.Millisecond

// MaxLen is the longest path a Unix socket can be bound on: sun_path is 108
// bytes on Linux and the last is the terminating NUL.
const MaxLen = 107

// Prepare makes path ready to bind. If something already exists there it MUST
// be a Unix socket we may replace: a live one is an error (another instance),
// a stale one is removed. Any other object is refused untouched.
//
// There is an unavoidable TOCTOU window between the Lstat, the dial and the
// Remove: a sufficiently privileged local process could swap the path in
// between. That is acceptable here because the directories these sockets live
// in are root-owned, and closing it would need openat2/RESOLVE_NO_SYMLINKS
// plumbing for no gain against an attacker who already has root.
func Prepare(path string) error {
	// The kernel's reason for a path that does not fit is "bind: invalid
	// argument", which names nothing. Say what is wrong before asking it.
	if len(path) > MaxLen {
		return fmt.Errorf("socket path %s is %d bytes long; a Unix socket path holds at most %d: use a shorter path",
			path, len(path), MaxLen)
	}
	fi, err := os.Lstat(path) // Lstat: a symlink is refused, never followed
	if os.IsNotExist(err) {
		return nil // clean path, safe to bind
	}
	if err != nil {
		return err
	}
	if fi.Mode().Type()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to use %s: it is a %s, not a Unix socket "+
			"(remove it yourself if this is intended)", path, Kind(fi.Mode()))
	}
	// it is a socket: alive or stale?
	if c, err := net.DialTimeout("unix", path, dialTimeout); err == nil {
		c.Close()
		return fmt.Errorf("another instance is serving %s", path)
	}
	return os.Remove(path) // stale socket: safe to remove
}

// RemoveOwn removes a socket file we created, but only if it is still a
// socket (defensive against a swap between bind and shutdown).
func RemoveOwn(path string) {
	if path == "" {
		return
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode().Type()&os.ModeSocket != 0 {
		_ = os.Remove(path)
	}
}

// Kind names a filesystem object type for error messages.
func Kind(m os.FileMode) string {
	switch {
	case m.IsRegular():
		return "regular file"
	case m.IsDir():
		return "directory"
	case m&os.ModeSymlink != 0:
		return "symbolic link"
	case m&os.ModeCharDevice != 0:
		return "character device"
	case m&os.ModeDevice != 0:
		return "block device"
	case m&os.ModeNamedPipe != 0:
		return "named pipe (FIFO)"
	default:
		return "non-socket file"
	}
}
