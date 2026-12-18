package main

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/atoonk/teraplane/api"
)

// printBFD writes `show bfd`: a row per session. A peer no interface reaches
// shows "-" as its interface, and the reason follows the row. SINCE is the
// time since the last state change at now, "-" if none.
func printBFD(w io.Writer, st api.BFDState, now time.Time) {
	if len(st.Sessions) == 0 {
		fmt.Fprintln(w, "no bfd sessions")
		return
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INTERFACE\tPEER\tLOCAL\tSTATE\tREMOTE\tDIAG\tSINCE\tTX\tDETECT\tDOWNS\tCLIENTS")
	for _, s := range st.Sessions {
		tx, det, since := "-", "-", "-"
		if t, err := time.Parse(time.RFC3339Nano, s.Since); err == nil {
			since = now.Sub(t).Round(time.Second).String()
		}
		if s.TxMs > 0 {
			tx = strconv.FormatInt(s.TxMs, 10) + "ms"
		}
		if s.DetectMs > 0 {
			det = strconv.FormatInt(s.DetectMs, 10) + "ms"
		}
		line := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s", dash(s.Interface), s.Peer, dash(s.Local), s.State,
			s.RemoteState, s.Diag, since, tx, det, s.Downs, dash(strings.Join(s.Clients, ",")))
		if s.Reason != "" {
			line += "  (" + s.Reason + ")"
		}
		fmt.Fprintln(tw, line)
	}
	tw.Flush()
}
