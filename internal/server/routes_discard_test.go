package server

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

// TestRouteAPIDiscard: automation that owns blackholes (remote-triggered
// blackholing, a DDoS target pulled off the air) writes discard routes
// through the same API as next-hop routes, single and in a batch, and a
// request that names both a discard and a next hop is refused, not guessed.
func TestRouteAPIDiscard(t *testing.T) {
	ts, e := ifMatchServer(t)
	isDiscard := func(p string) bool {
		rt, ok := e.ActiveConfig().Config.Routing.Tables["main"].Routes[netip.MustParsePrefix(p)]
		return ok && rt.Discard && !rt.NextHop.IsValid() && len(rt.NextHops) == 0
	}

	code, body := do(t, ts, "POST", "/v1/routes", "", "application/json",
		`{"prefix":"192.0.2.0/24","discard":true}`)
	if code != http.StatusCreated || !isDiscard("192.0.2.0/24") {
		t.Fatalf("POST discard: %d %s; route %+v", code, body,
			e.ActiveConfig().Config.Routing.Tables["main"].Routes[netip.MustParsePrefix("192.0.2.0/24")])
	}

	code, body = do(t, ts, "POST", "/v1/routes:batch", "", "application/json",
		`{"table":"main","routes":[{"prefix":"198.51.100.7/32","discard":true},{"prefix":"10.92.0.0/24","nextHop":"10.1.0.2"}]}`)
	if code != http.StatusOK || !isDiscard("198.51.100.7/32") {
		t.Fatalf("batch with a discard: %d %s", code, body)
	}

	gen := e.ActiveConfig().Generation
	for _, bad := range []string{
		`{"prefix":"203.0.113.0/24","discard":true,"nextHop":"10.1.0.2"}`,
		`{"prefix":"203.0.113.0/24","discard":true,"nextHops":[{"nextHop":"10.1.0.2"}]}`,
	} {
		code, body = do(t, ts, "POST", "/v1/routes", "", "application/json", bad)
		if code != http.StatusBadRequest || !strings.Contains(body, "discard") {
			t.Errorf("%s: got %d %s, want 400 naming discard", bad, code, body)
		}
	}
	// The form GET /v1/state/routes prints is still not a next hop, and the
	// refusal says which field to use instead.
	code, body = do(t, ts, "POST", "/v1/routes", "", "application/json",
		`{"prefix":"203.0.113.0/24","nextHop":"discard"}`)
	if code != http.StatusBadRequest || !strings.Contains(body, `with \"discard\": true`) { // JSON-escaped
		t.Errorf(`nextHop "discard": got %d %s, want 400 pointing at "discard": true`, code, body)
	}
	if g := e.ActiveConfig().Generation; g != gen {
		t.Errorf("a refused request moved the generation %d -> %d", gen, g)
	}

	// And DELETE takes a discard away like any other route.
	code, body = do(t, ts, "DELETE", "/v1/routes/main/192.0.2.0%2f24", "", "", "")
	if code != http.StatusOK || isDiscard("192.0.2.0/24") {
		t.Errorf("DELETE of a discard: %d %s", code, body)
	}
}
