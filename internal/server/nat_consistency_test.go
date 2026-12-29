package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// teractl tells what was left out from damage by this name.
func TestNATNotCheckedName(t *testing.T) {
	if api.NATNotChecked != dataplane.CGNotChecked {
		t.Errorf("%q in the API, %q in the store", api.NATNotChecked, dataplane.CGNotChecked)
	}
}

// The answer says whether the counts were compared, and why not. Scripts go by these names.
func TestNATConsistencyAnswer(t *testing.T) {
	bad := []dataplane.CGViolation{{Check: "wheel-cycle", Index: 7, Detail: "x"}, {Check: dataplane.CGNotChecked, Index: 1<<32 - 1, Detail: "y"}}
	const badJSON = `[{"check":"wheel-cycle","index":7,"detail":"x"},{"check":"index-not-checked","index":4294967295,"detail":"y"}]`
	for _, tc := range []struct {
		name    string
		v       []dataplane.CGViolation
		counts  dataplane.CGCounts
		checked bool
		want    string
	}{
		{"compared", nil, dataplane.CGCountsCompared, true, `{"checked":true,"violations":[],"count":0}`},
		{"busy", nil, dataplane.CGCountsBusy, true, `{"checked":true,"countsSkipped":true,"violations":[],"count":0}`},
		{"open", nil, dataplane.CGCountsOpen, true, `{"checked":true,"countsSkipped":true,"countsOpen":true,"violations":[],"count":0}`},
		{"compared, with damage", bad, dataplane.CGCountsCompared, true, `{"checked":true,"violations":` + badJSON + `,"count":2}`},
		{"busy, with damage", bad, dataplane.CGCountsBusy, true, `{"checked":true,"countsSkipped":true,"violations":` + badJSON + `,"count":2}`},
		{"no NAT", nil, dataplane.CGCountsBusy, false, `{"checked":false,"violations":[],"count":0}`},
	} {
		if got, err := json.Marshal(natConsistency(tc.v, tc.counts, tc.checked)); err != nil || string(got) != tc.want {
			t.Errorf("%s: %s, want %s (%v)", tc.name, got, tc.want, err)
		}
	}

	s, _, e := webRig(t, webPlainConfig)
	ask := func(when, want string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.stateNATConsistency(w, httptest.NewRequest("GET", "/v1/state/nat/consistency", nil))
		if got := w.Body.String(); w.Code != 200 || !strings.Contains(got, `"result":`+want) {
			t.Errorf("%s: %d %s, want %s", when, w.Code, got, want)
		}
	}
	ask("a router without NAT", `{"checked":false,"violations":[],"count":0}`)
	plain, err := config.Parse("t", webPlainConfig)
	if err != nil {
		t.Fatal(err)
	}
	masq, err := config.Parse("t", webPlainConfig+"nat { max-sessions 1024; masquerade out { from 10.1.0.0/24; to 203.0.113.1; } }")
	if err != nil {
		t.Fatal(err)
	}
	e.Runner().SetNAT(masq)
	defer e.Runner().SetNAT(plain)
	ask("a router with a session store", `{"checked":true,"violations":[],"count":0}`)
}
