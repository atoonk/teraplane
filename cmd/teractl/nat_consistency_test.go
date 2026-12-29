package main

import (
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

// Only a full check without a finding says ok (labs look for that word), and what it
// claims is what was looked at.
func TestNATConsistencyText(t *testing.T) {
	for _, tc := range []struct {
		res  api.NATConsistency
		want []string
	}{
		{api.NATConsistency{Checked: true}, []string{"ok: the session index,", "counts of mappings, subscribers and protocols agree"}},
		{api.NATConsistency{Checked: true, CountsSkipped: true}, []string{"No violation in the session index,", "NOT CHECKED: the store was busy"}},
		{api.NATConsistency{Checked: true, CountsSkipped: true, CountsOpen: true}, []string{"No violation in the session index,", "NOT CHECKED: work on a session is open"}},
		{api.NATConsistency{Checked: true, Count: 2}, []string{"2 INVARIANT VIOLATION(S)"}},
		{api.NATConsistency{Checked: true, Count: 2, CountsSkipped: true}, []string{"2 INVARIANT VIOLATION(S)", "NOT CHECKED: the store was busy"}},
		{api.NATConsistency{Checked: true, CountsSkipped: true}, []string{"the sessions and ports of each subscriber", "the references to each mapping", "the totals by protocol", "always busy"}},
		{api.NATConsistency{Checked: true, CountsSkipped: true, CountsOpen: true}, []string{"the references to each mapping"}},
		{api.NATConsistency{Checked: true, Count: 1, Violations: []api.NATViolation{{Check: api.NATNotChecked}}}, []string{"No violation in what was checked", "PART OF THE SESSION INDEX WAS NOT CHECKED"}},
		{api.NATConsistency{Checked: true, Count: 2, Violations: []api.NATViolation{{Check: api.NATNotChecked}, {Check: "wheel-cycle"}}}, []string{"1 INVARIANT VIOLATION(S)", "PART OF THE SESSION INDEX WAS NOT CHECKED"}},
	} {
		got := natConsistencyText(tc.res)
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%+v: %q does not say %q", tc.res, got, w)
			}
		}
		if full := tc.res.Count == 0 && !tc.res.CountsSkipped; strings.HasPrefix(got, "ok") != full {
			t.Errorf("%+v: %q", tc.res, got)
		}
		if strings.Contains(got, "indexes") {
			t.Errorf("%q claims more than the session index", got)
		}
	}
}

// A finding about the whole store has no session, and session 0 is one.
func TestNATViolationIndex(t *testing.T) {
	for index, want := range map[uint32]string{0: "0", 7: "7", 4294967295: "store"} {
		if got := natViolationIndex(api.NATViolation{Index: index}); got != want {
			t.Errorf("%d is shown as %q, want %q", index, got, want)
		}
	}
}
