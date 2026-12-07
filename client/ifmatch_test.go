package client

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/atoonk/teraplane/api"
)

// serveOnSocket runs h on a unix socket and returns a Client pointed at it,
// which is how the daemon is actually reached.
func serveOnSocket(t *testing.T, h http.Handler) *Client {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(func() { srv.Close(); os.Remove(sock) })
	return New(sock)
}

// TestClientSendsIfMatch: the concurrency control the docs advertise has to be
// reachable from the client that ships with the product. It was not: nothing
// in the client could set the header at all, so every automation built on it
// was last-writer-wins whether it wanted to be or not.
func TestClientSendsIfMatch(t *testing.T) {
	var seen []string
	c := serveOnSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" If-Match="+r.Header.Get("If-Match"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(api.Response{Type: "sync", Status: 200,
			Result: json.RawMessage(`{}`)})
	}))
	ctx := context.Background()

	if _, err := c.Commit(ctx, api.CommitRequest{Comment: "x"}, IfMatch(7)); err != nil {
		t.Fatal(err)
	}
	if err := c.Confirm(ctx, IfMatch(7)); err != nil {
		t.Fatal(err)
	}
	if err := c.AddRoute(ctx, "main", "10.0.0.0/24", "10.1.0.2", IfMatch(7)); err != nil {
		t.Fatal(err)
	}
	// The one that already carried a header of its own must keep it.
	if err := c.ApplySet(ctx, "set x", IfMatch(7)); err != nil {
		t.Fatal(err)
	}
	// And without the option, no header at all: guarding is opt-in.
	if err := c.Discard(ctx); err != nil {
		t.Fatal(err)
	}

	want := []string{
		`POST /v1/config/commit If-Match="7"`,
		`POST /v1/config/commit/confirm If-Match="7"`,
		`POST /v1/routes If-Match="7"`,
		`PATCH /v1/config/candidate If-Match="7"`,
		`POST /v1/config/discard If-Match=`,
	}
	for i, w := range want {
		if i >= len(seen) || seen[i] != w {
			t.Errorf("request %d = %q, want %q", i, seen[i], w)
		}
	}
}

// TestApplySetKeepsItsContentType: folding in an option must not drop the
// header the method already needed.
func TestApplySetKeepsItsContentType(t *testing.T) {
	var ctype string
	c := serveOnSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctype = r.Header.Get("Content-Type")
		_ = json.NewEncoder(w).Encode(api.Response{Type: "sync", Status: 200,
			Result: json.RawMessage(`{}`)})
	}))
	if err := c.ApplySet(context.Background(), "set x", IfMatch(3)); err != nil {
		t.Fatal(err)
	}
	if ctype != "text/x-teraplane-set" {
		t.Errorf("Content-Type = %q; the option replaced the header the call needs", ctype)
	}
}

// TestPreconditionFailedReadsTheNumbers: a client retrying after a 412 should
// not have to parse a sentence to learn what to retry against.
func TestPreconditionFailedReadsTheNumbers(t *testing.T) {
	c := serveOnSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		val, _ := json.Marshal(api.Precondition{Expected: 7, Current: 9})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPreconditionFailed)
		_ = json.NewEncoder(w).Encode(api.Response{Type: "error", Status: 412,
			Error: &api.Error{Message: "generation is 9, If-Match was 7",
				Kind: api.KindPrecondition, Value: val}})
	}))

	_, err := c.Commit(context.Background(), api.CommitRequest{}, IfMatch(7))
	if err == nil {
		t.Fatal("a 412 was not reported as an error")
	}
	cur, ok := PreconditionFailed(err)
	if !ok {
		t.Fatalf("PreconditionFailed did not recognise a 412: %v", err)
	}
	if cur != 9 {
		t.Errorf("current generation = %d, want 9", cur)
	}

	// An unrelated error must not look like one.
	if _, ok := PreconditionFailed(&APIError{Status: 404, Kind: api.KindNotFound}); ok {
		t.Error("a 404 was reported as a precondition failure")
	}
}
