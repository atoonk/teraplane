package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/atoonk/teraplane/api"
)

// renderSessionTables prints `show session-tables`: one line per table, and
// under the table a note for whatever in it asks for attention. A table that
// does not exist (no DNAT VIP, no endpoint policy) has a limit and counters
// and "-" for what it holds. DATAGRAMS is the answered UDP and ICMP
// sessions and, in endpoint-policy, continuing one-way TCP fragment records;
// the note on refusals says so, since a table full of them reads oddly
// otherwise. Everything else is in -json.
func renderSessionTables(w io.Writer, st api.SessionTables) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TABLE\tACTIVE\tLIMIT\tHIGH-WATER\tUNANSWERED\tHALF-OPEN\tFINISHED\tDATAGRAMS\tEVICTED\tREFUSED")
	for _, t := range st.Tables {
		gauge := func(n int) string {
			if !t.Present {
				return "-"
			}
			return fmt.Sprintf("%d", n)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\t%d\t%d\n", t.Name, gauge(t.Active), t.Limit, t.HighWater,
			gauge(t.Unanswered), gauge(t.HalfOpen), gauge(t.Finished), gauge(t.AnsweredDatagrams), t.Evicted, t.Refused)
	}
	tw.Flush()
	for _, t := range st.Tables {
		if t.Active > t.Limit {
			fmt.Fprintf(w, "\n%s holds %d sessions, over its limit of %d: no session is ended, and no new one is admitted until enough have expired.\n",
				t.Name, t.Active, t.Limit)
		}
		if t.Refused > 0 {
			fmt.Fprintf(w, "\n%s: %d packets of new connections refused: the table was full and the search found no session to make way, or it held more than a limit that was lowered (set system session-limits %s).\n",
				t.Name, t.Refused, t.Name)
			if t.Name == "endpoint-policy" {
				fmt.Fprintln(w, "In endpoint-policy, DATAGRAMS also counts continuing one-way TCP fragment records.")
			}
		}
		if t.Conflicts > 0 {
			fmt.Fprintf(w, "\n%s: %d packets of new connections dropped as lb-dnat-conflict: a mapping through another VIP address or port still had the same backend and the same client address and port (an established or half-closed TCP connection, a UDP flow that has not expired, a TCP mapping in its first second unanswered or first five half-open, or any unexpired mapping when the packet is not a bare SYN).\n",
				t.Name, t.Conflicts)
		}
	}
}
