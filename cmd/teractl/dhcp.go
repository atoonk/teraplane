package main

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/atoonk/teraplane/api"
)

// printDHCP writes `show dhcp`: a row per client. A client without a lease
// shows "-" for what the lease would say. Under the table, a line for each
// lease that is held but not used, and why.
func printDHCP(w io.Writer, st api.DHCPState) {
	if len(st.Leases) == 0 {
		fmt.Fprintln(w, "no dhcp clients configured")
		return
	}
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INTERFACE\tSTATE\tADDRESS\tROUTER\tSERVER\tEXPIRES")
	for _, l := range st.Leases {
		exp := "-"
		switch {
		case l.Address == "": // no lease: "-"
		case l.ExpiresIn < 0:
			exp = "never"
		default:
			exp = (time.Duration(l.ExpiresIn) * time.Second).String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", l.Interface, l.State, dash(l.Address), dash(l.Router), dash(l.Server), exp)
	}
	tw.Flush()
	for _, l := range st.Leases {
		if l.Unused != "" {
			fmt.Fprintf(w, "%s: the lease is not used: %s\n", l.Interface, l.Unused)
		}
	}
}
