package geoip

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The destination directory is created if it does not exist: an operator
// pointing at /var/lib/teraplane/geoip on a fresh box must not have to mkdir
// first.
func TestDownloadCreatesDir(t *testing.T) {
	// a valid tiny mmdb to serve: reuse a real one if present, else skip the
	// network entirely and just prove the directory got made before the write.
	root := t.TempDir()
	dest := filepath.Join(root, "a", "b", "c", "country.mmdb")

	// Serve a body that is NOT a valid mmdb, so Download fails at verify — but
	// only AFTER it has created the directory and written the temp file, which
	// is the behaviour under test.
	orig := httpDo
	defer func() { httpDo = orig }()
	httpDo = func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader("not an mmdb")),
		}, nil
	}
	_, _, err := Download(DownloadRequest{Provider: ProviderIPinfo, Token: "x", Dest: dest})
	if err == nil {
		t.Fatal("expected verify to fail on a non-mmdb body")
	}
	// The nested directory must exist even though the download did not install.
	if _, statErr := os.Stat(filepath.Dir(dest)); statErr != nil {
		t.Fatalf("destination directory was not created: %v", statErr)
	}
}

// A body larger than the cap is refused, and nothing is installed. This is the
// gzip-bomb / streaming-wrong-URL defence: without the io.LimitReader the write
// would run until the disk filled.
func TestDownloadRefusesOversized(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "big.mmdb")
	orig := httpDo
	defer func() { httpDo = orig }()
	httpDo = func(r *http.Request) (*http.Response, error) {
		// An endless stream; the reader must stop it, not consume it all.
		return &http.Response{StatusCode: 200, Body: io.NopCloser(neverEnding{})}, nil
	}
	_, n, err := Download(DownloadRequest{Provider: ProviderIPinfo, Token: "x", Dest: dest})
	if err == nil {
		t.Fatal("an oversized body was accepted")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error does not name the size limit: %v", err)
	}
	if n > maxDownloadBytes {
		t.Errorf("wrote %d bytes, past the cap", n)
	}
	if _, statErr := os.Stat(dest); statErr == nil {
		t.Error("the oversized download was installed")
	}
}

// neverEnding is an io.Reader that yields zero bytes forever, cheaply.
type neverEnding struct{}

func (neverEnding) Read(p []byte) (int, error) { return len(p), nil }
