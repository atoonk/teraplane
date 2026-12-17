package server

import (
	"strings"
	"testing"
)

// Without a session the endpoint answers sessions: [], not null.
func TestStateBFD(t *testing.T) {
	ts, _ := ifMatchServer(t)
	code, body := do(t, ts, "GET", "/v1/state/bfd", "", "", "")
	if code != 200 || !strings.Contains(body, `"result":{"sessions":[]}`) {
		t.Fatalf("%d %q", code, body)
	}
}
