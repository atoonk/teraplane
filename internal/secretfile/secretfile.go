// Package secretfile reads small credential files from operator-supplied
// paths without letting the path itself become a weapon.
//
// The daemon reads credentials named in the config: WireGuard private and
// preshared keys, the Tailscale auth key, and similar. Those reads happen on
// the COMMIT path, inside the engine's lock, which is what makes a plain
// os.ReadFile dangerous here:
//
//   - a FIFO blocks the read forever, wedging the whole config engine rather
//     than failing one request;
//   - a character device like /dev/zero reads until the daemon is killed for
//     using all memory.
//
// So the target must be a regular file of bounded size. Symlinks ARE followed
// on purpose: Kubernetes mounts secrets as symlink farms, and refusing them
// would break the ordinary deployment while doing nothing for safety, since
// what matters is the type of the thing finally opened.
package secretfile

import (
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// MaxSize bounds a credential file. Keys and tokens are tens of bytes; 64 KiB
// is far above anything legitimate and far below anything that hurts.
const MaxSize = 64 << 10

// Kind names a filesystem object type for error messages.
func Kind(m os.FileMode) string {
	switch {
	case m.IsRegular():
		return "regular file"
	case m.IsDir():
		return "directory"
	case m&os.ModeCharDevice != 0:
		return "character device"
	case m&os.ModeDevice != 0:
		return "block device"
	case m&os.ModeNamedPipe != 0:
		return "named pipe (FIFO)"
	case m&os.ModeSocket != 0:
		return "socket"
	default:
		return "special file"
	}
}

// Options tunes a read. The zero value reads a regular file up to MaxSize with
// no permission requirement.
type Options struct {
	// RequirePrivate rejects a file readable by group or others. Use it for
	// material that is purely a credential.
	RequirePrivate bool
}

// Read returns the trimmed contents of the credential file at path. what names
// the setting for error messages ("private-key-file", "auth-key-file").
func Read(what, path string, opt Options) (string, error) {
	// Stat (following symlinks) BEFORE opening: opening a FIFO for reading
	// blocks until a writer appears, so the type check has to come first.
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", what, path, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s %s is a %s, not a regular file", what, path, Kind(fi.Mode()))
	}
	if opt.RequirePrivate {
		if perm := fi.Mode().Perm(); perm&0o077 != 0 {
			return "", fmt.Errorf("%s %s is readable by group or others (%04o); "+
				"it is a credential, chmod it to 0600", what, path, perm)
		}
	}
	if fi.Size() > MaxSize {
		return "", fmt.Errorf("%s %s is %d bytes, more than the %d-byte limit for a credential",
			what, path, fi.Size(), MaxSize)
	}

	// O_NONBLOCK is the belt to the type check's braces: if the path were
	// swapped for a FIFO between the Stat and the open, this returns rather
	// than hanging the engine.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", what, path, err)
	}
	defer f.Close()
	// Re-check on the opened descriptor, so what we read is what we vetted.
	if st, err := f.Stat(); err == nil && !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s %s changed to a %s while opening it",
			what, path, Kind(st.Mode()))
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", what, path, err)
	}
	if len(b) > MaxSize {
		return "", fmt.Errorf("%s %s is larger than the %d-byte limit for a credential",
			what, path, MaxSize)
	}
	key := strings.TrimSpace(string(b))
	if key == "" {
		return "", fmt.Errorf("%s %s is empty", what, path)
	}
	return key, nil
}
