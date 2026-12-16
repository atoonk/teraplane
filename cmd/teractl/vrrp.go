package main

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/atoonk/teraplane/api"
)

// printVRRP writes `show vrrp`: a row per virtual router with its state and
// who the Active Router is, a second table with the timers and counters, a
// third with the tracked interfaces when there are any, and then only what is
// worth a look: advertisements that disagreed with this router's
// configuration, and VRRP packets that were thrown away.
func printVRRP(w io.Writer, st api.VRRPState) {
	notRunning := func() {
		for _, n := range st.NotRunning {
			fmt.Fprintf(w, "%s vrrp %d %s: NOT RUNNING: %s\n", n.Interface, n.VRID, n.Family, n.Reason)
		}
	}
	if len(st.Routers) == 0 {
		if len(st.NotRunning) == 0 {
			fmt.Fprintln(w, "no vrrp configured")
		}
		notRunning()
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INTERFACE\tVRID\tFAMILY\tSTATE\tFOR\tPRIORITY\tACTIVE-ROUTER\tADDRESSES")
	for _, r := range st.Routers {
		state := r.State
		switch {
		case !r.LinkUp:
			state += " (link down)"
		case r.HeldBy != "":
			state += " (" + r.HeldBy + " down)"
		case r.Owner:
			state += " (owner)"
		}
		active := "-"
		switch a := r.Active; {
		case r.Follows != "":
			active = "follows " + r.Follows
		case a == nil:
		case a.Local:
			active = "this router"
		default:
			active = fmt.Sprintf("%s (priority %d)", a.Address, a.Priority)
		}
		// A priority lowered by a tracked interface is shown with what it is
		// lowered from.
		prio := fmt.Sprint(r.Priority)
		if r.ConfiguredPriority != 0 && r.ConfiguredPriority != r.Priority {
			prio = fmt.Sprintf("%d (of %d)", r.Priority, r.ConfiguredPriority)
		}
		if r.Follows != "" {
			prio = "-"
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Interface, r.VRID, r.Family, state,
			time.Duration(r.StateSeconds*float64(time.Second)).Round(time.Second), prio, active, strings.Join(r.Addresses, " "))
	}
	tw.Flush()

	fmt.Fprintln(w)
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "INTERFACE\tVRID\tFAMILY\tVERSION\tINTERVAL\tDOWN-AFTER\tPREEMPT\tACCEPT\tVIRTUAL-MAC\tRX-ADV\tTX-ADV\tBECAME-ACTIVE\tRX-PRIO0\tTX-PRIO0")
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	for _, r := range st.Routers {
		c := r.Counters
		if r.Follows != "" {
			// It sends and reads no advertisements: what is left is what
			// its addresses do.
			fmt.Fprintf(tw, "%s\t%d\t%s\t-\t-\t-\t-\t%s\t%s\t-\t-\t%d\t-\t-\n", r.Interface, r.VRID, r.Family,
				onOff(r.Accept), r.VirtualMAC, c.BecameActive)
			continue
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%d\t%gs\t%.2fs\t%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\n", r.Interface, r.VRID, r.Family, r.Version,
			r.AdvertiseInterval, r.ActiveDownInterval, onOff(r.Preempt), onOff(r.Accept), r.VirtualMAC,
			c.AdvertsRx, c.AdvertsTx, c.BecameActive, c.PriorityZeroRx, c.PriorityZeroTx)
	}
	tw.Flush()

	tracks := false
	for _, r := range st.Routers {
		tracks = tracks || len(r.Tracks) > 0
	}
	if tracks {
		fmt.Fprintln(w)
		tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "INTERFACE\tVRID\tFAMILY\tTRACKS\tLINK\tWHILE-DOWN")
		for _, r := range st.Routers {
			for _, t := range r.Tracks {
				link, effect := "up", "leaves the virtual router"
				if !t.LinkUp {
					link = "down"
				}
				if t.Decrement != 0 {
					effect = fmt.Sprintf("priority -%d", t.Decrement)
				}
				fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\n", r.Interface, r.VRID, r.Family, t.Interface, link, effect)
			}
		}
		tw.Flush()
	}

	var notes []string
	for _, r := range st.Routers {
		who := fmt.Sprintf("%s vrrp %d %s", r.Interface, r.VRID, r.Family)
		if len(r.Subnets) > 0 {
			notes = append(notes, fmt.Sprintf("%s: %s connected to %s while this router is active", who, strings.Join(r.Subnets, ", "), r.Interface))
		}
		switch {
		case r.ChecksumConfigured:
			notes = append(notes, fmt.Sprintf("%s: checksum %s, as configured", who, r.Checksum))
		case r.Checksum == "pseudo-header":
			notes = append(notes, who+": sends the checksum with an IPv4 pseudo-header, as its peer does")
		}
		if a := r.Active; a != nil && !a.Local && a.AdvertiseInterval != r.AdvertiseInterval {
			notes = append(notes, fmt.Sprintf("%s: the Active Router advertises every %gs, this router is configured for %gs", who, a.AdvertiseInterval, r.AdvertiseInterval))
		}
		c := r.Counters
		for _, n := range []struct {
			n    uint64
			what string
		}{
			{c.VersionMismatch, "advertisements of the other VRRP version, dropped"},
			{c.IntervalMismatch, "advertisements with another interval"},
			{c.AddressMismatch, "advertisements with another address list"},
			{c.OwnerDiscards, "advertisements dropped: this router owns the addresses"},
			{c.OwnSource, "advertisements from this router's own address, dropped: another router has the same address (on an irb, give each router's bridge domain its own `mac`), or the LAN loops"},
		} {
			if n.n > 0 {
				notes = append(notes, fmt.Sprintf("%s: %d %s", who, n.n, n.what))
			}
		}
	}
	for _, d := range st.Discards {
		notes = append(notes, fmt.Sprintf("%s: %d VRRP packets discarded: %s", d.Interface, d.Packets, d.Reason))
	}
	if st.RxDropped > 0 {
		notes = append(notes, fmt.Sprintf("%d advertisements dropped before they were read: more arrived than VRRP reads at a time", st.RxDropped))
	}
	if st.RxOtherDropped > 0 {
		notes = append(notes, fmt.Sprintf("%d advertisements of other routers' virtual routers not read: more arrived than VRRP counts at a time (its own are not affected)", st.RxOtherDropped))
	}
	if len(notes) > 0 {
		fmt.Fprintln(w)
		for _, n := range notes {
			fmt.Fprintln(w, n)
		}
	}
	if len(st.NotRunning) > 0 {
		fmt.Fprintln(w)
		notRunning()
	}
}
