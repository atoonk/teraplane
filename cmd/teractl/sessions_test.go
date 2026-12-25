package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/api"
)

func TestRenderSessionTables(t *testing.T) {
	var b bytes.Buffer
	renderSessionTables(&b, api.SessionTables{Tables: []api.SessionTable{
		{Name: "lb-dnat", Present: true, Active: 1000, Unanswered: 40, HalfOpen: 12, Finished: 300, AnsweredDatagrams: 5, Limit: 4096, HighWater: 1200,
			Created: 9000, Expired: 7900, Evicted: 100},
		{Name: "endpoint-policy", Limit: 1048576},
	}})
	// The table that does not exist has "-" in every column that says what
	// a table holds.
	const want = `TABLE            ACTIVE  LIMIT    HIGH-WATER  UNANSWERED  HALF-OPEN  FINISHED  DATAGRAMS  EVICTED  REFUSED
lb-dnat          1000    4096     1200        40          12         300       5          100      0
endpoint-policy  -       1048576  0           -           -          -         -          0        0
`
	if got := b.String(); got != want {
		t.Fatalf("show session-tables:\n%s\nwant:\n%s", got, want)
	}

	// A table over a lowered limit, one that has refused and one with
	// mapping conflicts say so.
	b.Reset()
	renderSessionTables(&b, api.SessionTables{Tables: []api.SessionTable{
		{Name: "lb-dnat", Present: true, Active: 30, Limit: 16, Unanswered: 2, Refused: 5, Conflicts: 3},
		{Name: "endpoint-policy", Present: true, Active: 12, Limit: 1048576},
	}})
	const wantNotes = `TABLE            ACTIVE  LIMIT    HIGH-WATER  UNANSWERED  HALF-OPEN  FINISHED  DATAGRAMS  EVICTED  REFUSED
lb-dnat          30      16       0           2           0          0         0          0        5
endpoint-policy  12      1048576  0           0           0          0         0          0        0

lb-dnat holds 30 sessions, over its limit of 16: no session is ended, and no new one is admitted until enough have expired.

lb-dnat: 5 packets of new connections refused: the table was full and the search found no session to make way, or it held more than a limit that was lowered (set system session-limits lb-dnat).

lb-dnat: 3 packets of new connections dropped as lb-dnat-conflict: a mapping through another VIP address or port still had the same backend and the same client address and port (an established or half-closed TCP connection, a UDP flow that has not expired, a TCP mapping in its first second unanswered or first five half-open, or any unexpired mapping when the packet is not a bare SYN).
`
	if got := b.String(); got != wantNotes {
		t.Fatalf("show session-tables:\n%s\nwant:\n%s", got, wantNotes)
	}
}

// TestRenderSessionTablesSaysWhatDatagramsCounts: when endpoint-policy has
// refused, the note says that its DATAGRAMS column also counts continuing
// one-way TCP fragment records, which a table full of them needs to be read.
func TestRenderSessionTablesSaysWhatDatagramsCounts(t *testing.T) {
	var b bytes.Buffer
	renderSessionTables(&b, api.SessionTables{Tables: []api.SessionTable{
		{Name: "lb-dnat", Present: true, Active: 3, Limit: 16, Refused: 1},
		{Name: "endpoint-policy", Present: true, Active: 16, Limit: 16, AnsweredDatagrams: 16, Refused: 7},
	}})
	const line = "In endpoint-policy, DATAGRAMS also counts continuing one-way TCP fragment records.\n"
	if got := b.String(); strings.Count(got, line) != 1 || !strings.HasSuffix(got, line) {
		t.Fatalf("show session-tables:\n%s\nwant the sentence once, under endpoint-policy's refusals", got)
	}
}
