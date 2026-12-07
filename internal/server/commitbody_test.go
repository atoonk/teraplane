package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// doChunked sends a request whose body length is unknown, which is what an
// HTTP client does when it streams: `curl --data-binary @-` from a pipe, or a
// Go client given a body that is not a *bytes.Reader. Transfer-Encoding is
// chunked and ContentLength is -1.
func doChunked(t *testing.T, ts *httptest.Server, method, path, ctype, body string) (int, string) {
	t.Helper()
	pr, pw := io.Pipe()
	go func() { _, _ = io.WriteString(pw, body); pw.Close() }()
	req, err := http.NewRequest(method, ts.URL+path, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1 // unknown: net/http will chunk it
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(b))
}

// TestChunkedCommitBodyIsNotDiscarded is the defect: the commit handler read
// its body only when Content-Length was positive. A streamed body reports -1,
// so the whole request body was skipped and confirmSeconds went with it -- the
// caller gets an UNPROTECTED commit while believing they armed a five-minute
// auto-rollback. That is the same failure the handler already refuses to
// deliver for a negative confirmSeconds, arriving through a different door.
func TestChunkedCommitBodyIsNotDiscarded(t *testing.T) {
	ts, e := ifMatchServer(t)

	// Stage a change so there is something to commit.
	code, body := do(t, ts, "PATCH", "/v1/config/candidate", "", "text/plain",
		"set routing table main route 10.90.0.0/24 next-hop 10.1.0.2")
	if code != 200 {
		t.Fatalf("staging the candidate got %d %s", code, body)
	}

	code, body = doChunked(t, ts, "POST", "/v1/config/commit", "application/json",
		`{"comment":"chunked","confirmSeconds":300}`)
	if code != 200 {
		t.Fatalf("chunked commit got %d %s", code, body)
	}
	if _, armed := e.PendingConfirm(); !armed {
		t.Error("the commit applied with NO auto-rollback armed: the streamed body " +
			"was discarded, so confirmSeconds never reached the engine and the " +
			"operator's safety net does not exist")
	}
	// The comment is not in the commit response; it goes to the rollback ring.
	// Reading it back there is what proves the whole body arrived, not just the
	// field this test happens to assert on.
	_, ring := do(t, ts, "GET", "/v1/config/commits", "", "", "")
	if !strings.Contains(ring, "chunked") {
		t.Errorf("the comment did not survive either, so more than confirmSeconds "+
			"was dropped: %s", ring)
	}
}

// TestEmptyCommitBodyStillCommits: the body is optional, and reading it
// unconditionally must not turn "no options" into an error.
func TestEmptyCommitBodyStillCommits(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"no body at all", ""},
		{"an empty JSON document", "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts, e := ifMatchServer(t)
			code, body := do(t, ts, "PATCH", "/v1/config/candidate", "", "text/plain",
				"set routing table main route 10.91.0.0/24 next-hop 10.1.0.2")
			if code != 200 {
				t.Fatalf("staging got %d %s", code, body)
			}
			code, body = do(t, ts, "POST", "/v1/config/commit", "", "application/json", tc.body)
			if code != 200 {
				t.Fatalf("got %d %s, want 200", code, body)
			}
			if _, armed := e.PendingConfirm(); armed {
				t.Error("a commit with no confirmSeconds armed a timer")
			}
		})
	}
}

// TestRequestBodyLimits: a body that says more than one thing is refused
// rather than half-read, and one that is too large says so as 413 instead of
// arriving as a confusing parse error.
func TestRequestBodyLimits(t *testing.T) {
	ts, _ := ifMatchServer(t)

	t.Run("trailing JSON after the document is refused", func(t *testing.T) {
		code, body := do(t, ts, "POST", "/v1/routes", "", "application/json",
			`{"prefix":"10.92.0.0/24","nextHop":"10.1.0.2"}{"prefix":"10.93.0.0/24","nextHop":"10.1.0.3"}`)
		if code == 201 {
			t.Errorf("a body carrying two documents was accepted (%s): the second "+
				"was silently dropped, so the caller cannot tell what was applied", body)
		}
		if code != 400 {
			t.Errorf("got %d %s, want 400", code, body)
		}
	})

	t.Run("an oversized body is 413, not a parse error", func(t *testing.T) {
		huge := fmt.Sprintf(`{"prefix":"10.94.0.0/24","nextHop":"10.1.0.2","comment":%q}`,
			strings.Repeat("x", 2<<20))
		code, body := do(t, ts, "POST", "/v1/routes", "", "application/json", huge)
		if code != http.StatusRequestEntityTooLarge {
			t.Errorf("got %d %s, want 413: an oversized request is a size problem "+
				"and should not be reported as malformed JSON", code, body)
		}
	})
}

// TestChunkedRibSourceKeepsItsDistance: the same Content-Length gate sat on
// RIB source registration, where losing the body is a routing decision. A BGP
// speaker registering at distance 20 would be registered at the default
// instead, and its routes would win or lose against static ones on a
// preference it never asked for.
func TestChunkedRibSourceKeepsItsDistance(t *testing.T) {
	ts, _ := ifMatchServer(t)

	code, body := doChunked(t, ts, "PUT", "/v1/rib/sources/bgp", "application/json",
		`{"distance":42,"ttlSeconds":90}`)
	if code != 200 {
		t.Fatalf("registering the source got %d %s", code, body)
	}

	_, list := do(t, ts, "GET", "/v1/rib/sources", "", "", "")
	if !strings.Contains(list, "42") {
		t.Errorf("the source was registered at the default distance, not the 42 it "+
			"asked for: %s", list)
	}
}

// TestChunkedOptionalBodiesSurvive: the same Content-Length gate sat on two
// more handlers, found a round after the first two. Streamed, an LB agent lost
// its lease TTL and a hot-plugged port its address and NAT role -- the body was
// discarded and defaults applied, with a 200 saying it worked.
func TestChunkedOptionalBodiesSurvive(t *testing.T) {
	ts, e := ifMatchServer(t)

	code, body := doChunked(t, ts, "PUT", "/v1/lb/agents/a1", "application/json",
		`{"ttlSeconds":45}`)
	if code != 200 {
		t.Fatalf("register got %d %s", code, body)
	}
	agents := e.LBAgents()
	if len(agents) != 1 {
		t.Fatalf("registered %d agents, want 1", len(agents))
	}
	if agents[0].TTLSeconds != 45 {
		t.Errorf("the agent holds a %ds lease, not the 45s it asked for: its "+
			"streamed body was discarded and the default applied",
			agents[0].TTLSeconds)
	}
}
