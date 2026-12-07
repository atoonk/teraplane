package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// TestPreconditionCarriesItsNumbers: the envelope tells clients to switch on
// kind and never to parse messages, so a 412 that puts the current generation
// only in prose leaves a client no way to retry except by reading English.
func TestPreconditionCarriesItsNumbers(t *testing.T) {
	ts, e := ifMatchServer(t)
	cur := e.ActiveConfig().Generation
	stale := cur + 7

	code, body := do(t, ts, "POST", "/v1/routes", `"`+strconv.FormatUint(stale, 10)+`"`,
		"application/json", `{"prefix":"10.60.0.0/24","nextHop":"10.1.0.2"}`)
	if code != http.StatusPreconditionFailed {
		t.Fatalf("got %d %s, want 412", code, body)
	}

	var env struct {
		Error struct {
			Kind  string `json:"kind"`
			Value struct {
				Expected uint64 `json:"expected"`
				Current  uint64 `json:"current"`
			} `json:"value"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Kind != "precondition" {
		t.Errorf("kind = %q, want precondition", env.Error.Kind)
	}
	if env.Error.Value.Current != cur {
		t.Errorf("value.current = %d, want %d: a client cannot retry against a "+
			"generation it has to parse out of a sentence", env.Error.Value.Current, cur)
	}
	if env.Error.Value.Expected != stale {
		t.Errorf("value.expected = %d, want %d", env.Error.Value.Expected, stale)
	}
}

// TestCandidateReadHasNoETag: the candidate has no version of its own --
// editing it does not move the generation -- so it carries no validator.
//
// It briefly did, set to the active generation, which reads as though echoing
// it back protects the candidate from a concurrent editor. It does not: two
// clients holding the same generation can both edit the candidate and both
// succeed, because neither edit changes what that number describes. Publishing
// a validator that never changes is worse than publishing none.
func TestCandidateReadHasNoETag(t *testing.T) {
	ts, _ := ifMatchServer(t)
	resp, err := http.Get(ts.URL + "/v1/config/candidate")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if tag := resp.Header.Get("ETag"); tag != "" {
		t.Errorf("the candidate read carries ETag %s, which does not change when "+
			"the candidate does", tag)
	}
	// The active config genuinely is versioned by the generation, so it keeps its.
	resp2, err := http.Get(ts.URL + "/v1/config/active")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	want := `"` + strconv.FormatUint(e2Gen(t, ts), 10) + `"`
	if tag := resp2.Header.Get("ETag"); tag != want {
		t.Errorf("active ETag = %q, want %q", tag, want)
	}
}

// TestIfMatchOnCandidateGuardsTheActiveGeneration states what the header
// actually does on a candidate call, so the behaviour is pinned rather than
// assumed: it refuses the edit if somebody COMMITTED since the caller read,
// and says nothing about another client editing the same candidate.
func TestIfMatchOnCandidateGuardsTheActiveGeneration(t *testing.T) {
	ts, e := ifMatchServer(t)
	gen := e.ActiveConfig().Generation
	tag := `"` + strconv.FormatUint(gen, 10) + `"`

	// Two candidate edits at the same generation: BOTH apply. This is the
	// documented last-writer-wins candidate model, asserted here so the
	// published documentation cannot drift back into claiming otherwise.
	for _, pfx := range []string{"10.31.0.0/24", "10.32.0.0/24"} {
		if code, body := do(t, ts, "PATCH", "/v1/config/candidate", tag, "text/plain",
			"set routing table main route "+pfx+" next-hop 10.1.0.2"); code != 200 {
			t.Fatalf("candidate edit %s got %d %s", pfx, code, body)
		}
	}

	// But once someone commits, the same guard is refused.
	if code, body := do(t, ts, "POST", "/v1/config/commit", tag, "application/json",
		`{"comment":"x"}`); code != 200 {
		t.Fatalf("commit got %d %s", code, body)
	}
	code, body := do(t, ts, "PATCH", "/v1/config/candidate", tag, "text/plain",
		"set routing table main route 10.33.0.0/24 next-hop 10.1.0.2")
	if code != http.StatusPreconditionFailed {
		t.Errorf("a candidate edit guarded by a pre-commit generation got %d %s, "+
			"want 412", code, body)
	}
}

// e2Gen reads the current generation over the API.
func e2Gen(t *testing.T, ts *httptest.Server) uint64 {
	t.Helper()
	_, body := do(t, ts, "GET", "/v1/status", "", "", "")
	var env struct {
		Result struct {
			Generation uint64 `json:"generation"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatal(err)
	}
	return env.Result.Generation
}
