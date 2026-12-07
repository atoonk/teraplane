package sockpath

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestPrepareRefusesNonSockets is the regression test for the
// bug where pointing the API socket at a non-socket path deleted it: a
// live teraplane -socket /dev/null removed the device node. Prepare must refuse
// to touch anything that is not a Unix socket.
//
// It now guards every socket the daemon binds — the management API, and the
// memif and vhost-user listeners, whose paths come from committed config.
func TestPrepareRefusesNonSockets(t *testing.T) {
	dir := t.TempDir()

	// each entry: a factory that creates the object, its expected kind word
	cases := []struct {
		name string
		make func(path string) error
		kind string
	}{
		{"regular-file", func(p string) error { return os.WriteFile(p, []byte("x"), 0o644) }, "regular file"},
		{"directory", func(p string) error { return os.Mkdir(p, 0o755) }, "directory"},
		{"fifo", func(p string) error { return syscall.Mkfifo(p, 0o644) }, "named pipe (FIFO)"},
		{"symlink", func(p string) error { return os.Symlink("/etc/hostname", p) }, "symbolic link"},
	}
	// a character device (the /dev/null case) — only when we can create one
	if os.Geteuid() == 0 {
		cases = append(cases, struct {
			name string
			make func(path string) error
			kind string
		}{"char-device", func(p string) error {
			return syscall.Mknod(p, syscall.S_IFCHR|0o666, int(devNull()))
		}, "character device"})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name)
			if err := tc.make(path); err != nil {
				t.Fatalf("setup: %v", err)
			}
			err := Prepare(path)
			if err == nil {
				t.Fatalf("%s: expected refusal, got nil (object may have been removed!)", tc.name)
			}
			if !strings.Contains(err.Error(), tc.kind) {
				t.Fatalf("%s: error %q should name the type %q", tc.name, err, tc.kind)
			}
			// the object MUST still exist — refusal means untouched
			if _, err := os.Lstat(path); err != nil {
				t.Fatalf("%s: object was removed despite refusal: %v", tc.name, err)
			}
		})
	}
}

// TestPrepareStaleSocket: a stale (unbound) socket file is
// removed so a fresh listener can bind.
func TestPrepareStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	// close the listener but leave the socket file behind (stale)
	// (Go's unix listener unlinks on Close; recreate the file as a bare
	// socket by binding then leaking the fd via a second listener path)
	l.Close()
	l2, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	// forcibly leave the file: take the underlying file and close only the
	// listener's accept loop, not unlinking. Simpler: rebind leaves a file;
	// simulate staleness by keeping the file but no accepting server.
	f, _ := l2.(*net.UnixListener).File()
	l2.(*net.UnixListener).SetUnlinkOnClose(false)
	l2.Close()
	if f != nil {
		f.Close()
	}
	if _, err := os.Lstat(path); err != nil {
		t.Skipf("could not stage a stale socket: %v", err)
	}

	// nothing is listening → prepareSocketPath removes the stale file
	if err := Prepare(path); err != nil {
		t.Fatalf("stale socket not cleared: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("stale socket file still present")
	}
}

// TestPrepareLiveSocket: a socket with a live listener is
// refused (another instance), and left in place.
func TestPrepareLiveSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() { // an accepting server makes DialTimeout succeed
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	err = Prepare(path)
	if err == nil || !strings.Contains(err.Error(), "another instance") {
		t.Fatalf("live socket not detected: %v", err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("live socket was removed")
	}
}

// TestPrepareMissing: a non-existent path is fine to bind.
func TestPrepareMissing(t *testing.T) {
	if err := Prepare(filepath.Join(t.TempDir(), "nope.sock")); err != nil {
		t.Fatalf("missing path should be ok: %v", err)
	}
}

func devNull() uint64 { return uint64(1)<<8 | 3 } // major 1, minor 3

// A path that does not fit sun_path used to reach bind(2), whose answer is
// "invalid argument" with no word about length. Prepare names the limit, and
// the longest path that does fit still binds.
func TestPrepareRefusesAPathTooLongToBind(t *testing.T) {
	long := "/run/" + strings.Repeat("a", MaxLen) + ".sock"
	err := Prepare(long)
	if err == nil || !strings.Contains(err.Error(), "at most 107") {
		t.Fatalf("Prepare(%d-byte path) = %v, want an error naming the 107-byte limit", len(long), err)
	}

	// Control: exactly MaxLen bytes is accepted by Prepare and by the kernel.
	dir, err := os.MkdirTemp("/tmp", "sp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	fits := filepath.Join(dir, strings.Repeat("b", MaxLen-len(dir)-1))
	if len(fits) != MaxLen {
		t.Fatalf("the control path is %d bytes, want %d", len(fits), MaxLen)
	}
	if err := Prepare(fits); err != nil {
		t.Fatalf("Prepare(%d-byte path): %v", len(fits), err)
	}
	l, err := net.Listen("unix", fits)
	if err != nil {
		t.Fatalf("the kernel refused a %d-byte path: %v", len(fits), err)
	}
	l.Close()
	// And one byte more is what the kernel refuses, so MaxLen is the limit and
	// not a guess below it.
	if l, err := net.Listen("unix", fits+"c"); err == nil {
		l.Close()
		t.Fatalf("the kernel bound a %d-byte path: MaxLen is too small", len(fits)+1)
	}
}
