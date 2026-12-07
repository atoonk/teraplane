package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestOversizeCandidatePatchIsNotSilentlyTruncated is the sharp one. The
// candidate body is read with a LimitReader, so a body larger than the cap
// arrives CUT OFF rather than refused. The braces grammar usually survives that
// as a parse error (a truncated document has unbalanced braces), but the PATCH
// form is LINE-oriented: a prefix of `set` lines is perfectly valid, so a
// too-large batch applies the part that fit and silently drops the rest.
//
// A routing daemon pushing a large batch would have some of its routes applied
// and the rest discarded, with a 200 saying it worked.
func TestOversizeCandidatePatchIsNotSilentlyTruncated(t *testing.T) {
	ts, _ := ifMatchServer(t)

	// Every line is padded to exactly 64 bytes, so the 1 MiB cap lands exactly
	// on a line boundary (1048576 / 64 = 16384). The truncated body is then a
	// clean prefix of valid set lines -- which is the whole point: the parser
	// cannot tell it apart from what the caller meant to send.
	const lineLen = 64
	var b strings.Builder
	n := 0
	for b.Len() < 1<<20 {
		line := fmt.Sprintf("set routing table main route 10.%d.%d.0/24 next-hop 10.1.0.2",
			100+n/250, n%250)
		fmt.Fprintf(&b, "%-*s\n", lineLen-1, line)
		n++
	}
	// Past the cap: the line that must not go missing.
	tail := "set routing table main route 10.222.0.0/24 next-hop 10.1.0.9"
	fmt.Fprintf(&b, "%-*s\n", lineLen-1, tail)
	n++
	lines := b.String()
	if len(lines) <= 1<<20 {
		t.Fatalf("body is %d bytes; it must exceed the 1 MiB cap", len(lines))
	}

	// A batch this size is an ordinary one (the limit on a configuration body
	// is far above it), so it is accepted, and whole.
	code, body := do(t, ts, "PATCH", "/v1/config/candidate", "", "text/plain", lines)
	if code != 200 {
		t.Fatalf("a %d-byte batch of %d set lines: got %d %s, want it accepted", len(lines), n, code, body)
	}
	_, got := do(t, ts, "GET", "/v1/config/candidate", "", "", "")
	if !strings.Contains(got, "10.222.0.0/24") {
		t.Errorf("a %d-byte batch of %d set lines was accepted with 200 and its "+
			"tail discarded: the last route never reached the candidate, and "+
			"nothing told the caller", len(lines), n)
	}
}

// A body over the limit is refused as too large and never returned cut off.
// Asked of the reader with a small limit, so the test does not have to send
// the real one.
func TestBodyOverTheLimitIsRefusedNotTruncated(t *testing.T) {
	const limit = 1024
	for _, size := range []int{limit, limit + 1} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("PUT", "/v1/config/candidate", strings.NewReader(strings.Repeat("x", size)))
		body, err := readBodyUpTo(w, r, limit)
		var tooBig *http.MaxBytesError
		switch {
		case size <= limit && (err != nil || len(body) != size):
			t.Errorf("%d bytes under a %d limit: read %d, err %v", size, limit, len(body), err)
		case size > limit && !errors.As(err, &tooBig):
			t.Errorf("%d bytes over a %d limit: read %d bytes, err %v, want a size error", size, limit, len(body), err)
		}
	}
	if maxConfigBody < 64<<20 {
		t.Errorf("the configuration body limit is %d bytes: a router that boots from a 59 MB file must be able to load one", maxConfigBody)
	}
}
