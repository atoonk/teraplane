package main

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/atoonk/teraplane/api"
)

// printBondLACP writes the LACP part of `show bonds`: for each bond that runs
// LACP, a line with this end's identity and a row per member with the
// protocol's state on both ends. It writes nothing when every bond is static.
//
// MEMBER is the second column on purpose: scripts read the first table by
// column (member in the third), and a member name must not turn up there.
func printBondLACP(w io.Writer, bs []api.BondInfo) {
	for _, b := range bs {
		if b.Lacp == nil {
			continue
		}
		l := b.Lacp
		fmt.Fprintf(w, "\n%s: lacp %s, rate %s, system %d %s, key %d", b.Name, l.Mode, l.Rate, l.SystemPriority, l.System, l.Key)
		if b.MinLinks > 0 {
			fmt.Fprintf(w, ", min-links %d", b.MinLinks)
		}
		if l.RxDropped > 0 {
			fmt.Fprintf(w, ", %d slow-protocol frames dropped", l.RxDropped)
		}
		fmt.Fprintln(w)
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "BOND\tMEMBER\tSTATE\tFLAGS\tPARTNER\tKEY\tPORT\tPARTNER-FLAGS\tRX-PDU\tTX-PDU\tRX-BAD\tEXPIRED")
		for _, m := range b.Members {
			ml := m.Lacp
			if ml == nil {
				continue
			}
			partner, key, port, pflags := "-", "-", "-", "-"
			if p := ml.Partner; p != nil {
				partner = fmt.Sprintf("%d %s", p.SystemPriority, p.System)
				key, port, pflags = fmt.Sprint(p.Key), fmt.Sprint(p.Port), p.Flags
			}
			// Detail is the state with the reason a member carries nothing
			// (runner.LACPMemberState); a daemon from before it has only State.
			state := ml.Detail
			if state == "" {
				state = ml.State
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%d\t%d\t%d\n",
				b.Name, m.Name, state, ml.Flags, partner, key, port, pflags, ml.RxPDUs, ml.TxPDUs, ml.RxBad, ml.Expiries)
		}
		tw.Flush()
	}
	for _, b := range bs {
		if b.Lacp != nil {
			fmt.Fprintln(w, "\nflags: A active, F fast rate, G can aggregate, S in sync, C collecting, D distributing, d no partner heard, e partner timing out")
			return
		}
	}
}
