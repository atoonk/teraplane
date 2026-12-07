//go:build linux

package server

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// worldReachableSockDir returns a directory an unprivileged process can
// traverse. t.TempDir's parent is 0700, so a socket inside it is unreachable
// for the drop-privileges probe below and the refusal would come from the
// filesystem rather than from authorize -- which is exactly the confusion
// these tests exist to remove.
func worldReachableSockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "authz-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// serveAuthorized runs handler behind the REAL middleware + authorize chain on
// a unix socket, exactly as ListenAndServe assembles it.
func serveAuthorized(t *testing.T, srv *Server, sock string, h http.Handler) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sock, 0o666); err != nil { // reachable: authz must be what refuses
		t.Fatal(err)
	}
	httpSrv := &http.Server{
		Handler:     srv.middleware(srv.authorize(h)),
		ConnContext: peerCredContext,
	}
	go httpSrv.Serve(ln)
	t.Cleanup(func() { httpSrv.Close(); ln.Close() })
}

// TestPeerCredentialsReachTheHandler proves ConnContext is wired: without it
// every request arrives with no credentials, allowPeer(nil) fails closed, and
// the daemon would refuse everyone including root.
func TestPeerCredentialsReachTheHandler(t *testing.T) {
	sock := filepath.Join(worldReachableSockDir(t), "api.sock")
	srv := &Server{version: "test", started: time.Now(), log: slog.Default(),
		shutdown: make(chan struct{})}

	var seen *unix.Ucred
	serveAuthorized(t, srv, sock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = r.Context().Value(peerCredKey{}).(*unix.Ucred)
		respond(w, 200, map[string]string{"ok": "yes"})
	}))

	resp, err := unixGet(sock, "/v1/status")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if resp != 200 {
		t.Fatalf("this process (the daemon's own uid) got %d, want 200", resp)
	}
	if seen == nil {
		t.Fatal("no SO_PEERCRED reached the handler: ConnContext is not wired, " +
			"so authorize would refuse every caller")
	}
	if int(seen.Uid) != os.Geteuid() {
		t.Errorf("peer uid %d, want this process's %d", seen.Uid, os.Geteuid())
	}
}

// TestUnauthorizedPeerGets403OverTheSocket is the end-to-end refusal, produced
// by real kernel credentials from a second process.
//
// This is the test whose absence mattered: deleting s.authorize(...) or
// ConnContext from ListenAndServe stripped all access control from a root
// daemon and left every existing test green, because they only called
// allowPeer() directly.
func TestUnauthorizedPeerGets403OverTheSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to drop privileges")
	}
	sock := filepath.Join(worldReachableSockDir(t), "api.sock")
	srv := &Server{version: "test", started: time.Now(), log: slog.Default(),
		shutdown: make(chan struct{})}
	serveAuthorized(t, srv, sock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("an unauthorized caller reached the handler")
		respond(w, 200, map[string]string{"ok": "yes"})
	}))

	out, err := runAsUID(t, 65534, sock)
	if errors.Is(err, errNoSetpriv) {
		t.Skip("setpriv or curl unavailable")
	}
	if !contains(out, "403") {
		t.Fatalf("unprivileged peer got %q, want 403 -- authorization is not "+
			"refusing over a real socket", out)
	}
	if !contains(out, "api-group") {
		t.Errorf("the 403 does not name the remedy (-api-group): %q", out)
	}
}

// unixGet performs one GET over a unix socket and returns the status code.
func unixGet(sock, path string) (int, error) {
	c := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	resp, err := c.Get("http://localhost" + path)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
