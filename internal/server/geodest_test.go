package server

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"
)

// TestCheckGeoDestRefusesArbitraryPaths: POST /v1/geoip/download took its
// destination straight from the request body and the downloader ends in an
// os.Rename over it. As root, that atomically replaces any writable file with
// a 0644 one. The URL is not caller-controlled, so the content is MMDB rather
// than arbitrary -- but replacing /etc/ld.so.preload with MMDB bytes is damage
// enough, and it is a management-API caller doing it.
func TestCheckGeoDestRefusesArbitraryPaths(t *testing.T) {
	state := t.TempDir()
	srv := newGeoDestServer(t, state)

	bad := []string{
		"/etc/shadow",
		"/etc/ld.so.preload",
		filepath.Join(state, "geoip", "..", "..", "etc", "passwd"),
		"relative/path.mmdb",
	}
	for _, p := range bad {
		if err := srv.checkGeoDest(p); err == nil {
			t.Errorf("accepted destination %q: an API caller could overwrite it", p)
		}
	}

	good := filepath.Join(state, "geoip", "dbip-country.mmdb")
	if err := srv.checkGeoDest(good); err != nil {
		t.Errorf("rejected the daemon's own state path %q: %v", good, err)
	}
}

// TestCheckGeoDestMessageIsActionable: a refusal has to tell the operator what
// to do instead, or it just looks like a bug.
func TestCheckGeoDestMessageIsActionable(t *testing.T) {
	srv := newGeoDestServer(t, t.TempDir())
	err := srv.checkGeoDest("/etc/shadow")
	if err == nil {
		t.Fatal("expected a refusal")
	}
	if !strings.Contains(err.Error(), "system geoip") {
		t.Errorf("refusal should point at the configured-path escape hatch: %v", err)
	}
}

// newGeoDestServer builds a Server whose engine has a real state directory.
func newGeoDestServer(t *testing.T, state string) *Server {
	t.Helper()
	cfg, err := config.Parse("t", `interfaces { a { driver afpacket; address 10.1.0.1/24; } }
routing { table main { } }`)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(state, "geoip"), 0o755); err != nil {
		t.Fatal(err)
	}
	eng := engine.New(cfg, &runner.Runner{}, "", state)
	t.Cleanup(eng.Close)
	return New(eng, "test", slog.Default())
}
