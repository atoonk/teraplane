package vhostuser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestListenRefusesNonSocketPath: the vhost-user socket path comes straight from
// config, and the daemon runs as root. listenStream used to clear the path
// with an unconditional os.Remove, so committing
// `vhost-user { socket "/etc/shadow"; }` deleted that file. The guard the
// management socket already had (internal/sockpath) now covers this listener
// too.
func TestListenRefusesNonSocketPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "important.conf")
	if err := os.WriteFile(path, []byte("do not delete me"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := listenStream(path)
	if err == nil {
		_ = fd
		t.Fatal("vhost-user bound over a regular file instead of refusing it")
	}
	if !strings.Contains(err.Error(), "regular file") {
		t.Errorf("error should name the object type, got: %v", err)
	}
	b, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatalf("the file was DELETED by a refused bind: %v", rerr)
	}
	if string(b) != "do not delete me" {
		t.Error("the file was overwritten by a refused bind")
	}
}
