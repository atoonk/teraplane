// teractl is the teraplane CLI: a thin client over the management REST API
// (package client). Every subcommand maps to API calls — anything
// teractl can do, curl can do.
//
//	teractl status
//	teractl show config | candidate | diff | commits
//	teractl show routes [-table X] | interfaces | neighbors | workers | graph | counters
//	teractl set interfaces eno2 vlan 55 address 10.55.0.1/24
//	teractl delete routing table main route 10.9.0.0/16
//	teractl activate | deactivate <path...>
//	teractl config load <file> | validate
//	teractl commit [-comment ...] [-confirm 5m]
//	teractl commit check
//	teractl confirm | discard | rollback <n>
//	teractl route add <prefix> <next-hop>[@weight]... [-table X] | del <prefix> [-table X]
//	teractl events [-filter commit,...]
//
// -socket / TERAPLANE_SOCKET selects the daemon; -json
// prints raw API results.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/envknob"
	"github.com/atoonk/teraplane/internal/wire"
)

// prog is the name this binary was invoked as; hints name it.
var prog = filepath.Base(os.Args[0])

// ifaceState is the STATE column of show interfaces. The live link (Link)
// and routing's view of it are what it shows whenever the daemon gives them,
// on a port and on its VLAN units alike. The driver-specific words below are
// for a daemon that gives no Link (one older than link following), and only
// then: the connection booleans they read are not filled on a VLAN unit's
// row, and a dpdk port's DpdkLinkUp is the link at open, not now.
func ifaceState(i api.Interface) string {
	switch {
	case i.Inactive:
		return "inactive"
	case i.Link != "":
	case i.Driver == "memif" && !i.MemifConnected:
		return "down(no-peer)"
	case i.Driver == "vhostuser" && !i.VhostConnected:
		return "down(no-guest)"
	case i.Driver == "dpdk" && i.DpdkDriver != "" && i.Link == "":
		// A dpdk port whose link the monitor does not follow (a virtual
		// device with no link to read): what the PMD says now.
		switch {
		case i.DpdkLinkUnknown:
			return "unknown"
		case !i.DpdkLinkUp:
			return "down"
		}
	}
	state := "up"
	switch {
	case i.Link == api.LinkDown:
		state = "down"
	case i.Link == api.LinkUnknown:
		state = "unknown"
	case i.Link == "" && i.Parent == "irb" && i.Eligible != nil && !*i.Eligible && !i.LinkFollowDisabled:
		// An irb unit has no link: it is down with its bridge domain.
		state = "down"
	}
	if note := eligibilityNote(i); note != "" {
		state += "(" + note + ")"
	}
	return state
}

// eligibilityNote is what STATE adds when routing's view of an interface is
// not simply its link's: "hold-up:6.2s" for a link that is up and not used
// yet, "carrier" or "admin-down" for one that is down, "restarting",
// "gone:port-restart-needed". Empty for a link that reads up and is used, and
// for an interface whose eligibility is not followed. One word, with no
// space, as the column's other notes ("down(no-peer)"): scripts read STATE
// as the last field of a row.
func eligibilityNote(i api.Interface) string {
	if i.Eligible == nil {
		return ""
	}
	if i.LinkFollowDisabled {
		return "link-follow-disabled:routed"
	}
	r := i.OperReason
	switch r {
	case "":
		if *i.Eligible {
			return ""
		}
		return "not-routed"
	case "gone":
		return "gone:port-restart-needed"
	}
	if i.HoldRemainingMs > 0 {
		r += ":" + holdLeft(i.HoldRemainingMs)
	}
	if i.DampLevel > 0 && strings.HasPrefix(r, "hold-up") {
		r += fmt.Sprintf(",damp-level:%d", i.DampLevel)
	}
	return r
}

// holdLeft renders milliseconds as the hold notes do: "6.2s", "0.3s".
func holdLeft(ms int64) string {
	return strconv.FormatFloat(float64(ms)/1000, 'f', 1, 64) + "s"
}

// operLine is the detail line of routing's view of an interface for `show
// interfaces <name>`, empty for one whose eligibility is not followed.
func operLine(i api.Interface) string {
	if i.Eligible == nil {
		return ""
	}
	line := i.Name + " routing: "
	switch {
	case i.LinkFollowDisabled:
		line += "used whatever the link reads (link-follow disabled)"
	case *i.Eligible:
		line += "eligible"
	default:
		line += "not eligible"
	}
	if i.OperReason != "" && !i.LinkFollowDisabled {
		line += " (" + i.OperReason
		if i.HoldRemainingMs > 0 {
			line += ", " + holdLeft(i.HoldRemainingMs) + " left"
		}
		line += ")"
	}
	if i.DampLevel > 0 {
		line += fmt.Sprintf(", damp-level %d", i.DampLevel)
	}
	if i.Flaps > 0 {
		line += fmt.Sprintf(", %d flaps, the last at %s", i.Flaps, i.LastFlap)
	}
	return line
}

// peerMemoryLost lists the memif and vhost-user interfaces that gave up a peer
// connection because the shared memory became inaccessible, or is empty.
func peerMemoryLost(ifs []api.Interface) string {
	var b strings.Builder
	for _, i := range ifs {
		if i.PeerMemoryFaults == 0 {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("Peer connections given up:\n")
		}
		noun := "connections"
		if i.PeerMemoryFaults == 1 {
			noun = "connection"
		}
		fmt.Fprintf(&b, "  %-10s peer-memory %d %s: the shared memory became inaccessible.\n"+
			"             The cause is not known here; look at the peer and at the\n"+
			"             host's memory.\n", i.Name, i.PeerMemoryFaults, noun)
	}
	return b.String()
}

// queuesFailed lists the interfaces with failed queues, or is empty.
func queuesFailed(ifs []api.Interface) string {
	var b strings.Builder
	for _, i := range ifs {
		if i.FailedQueues == 0 {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("Failed queues, receive and transmit counted separately. " + api.FailedQueueAdvice + "\n")
		}
		fmt.Fprintf(&b, "  %-10s %d failed; %s\n", i.Name, i.FailedQueues, i.QueueError)
	}
	return b.String()
}

// linkLine is the detail line of a port's link for `show interfaces <name>`.
func linkLine(i api.Interface) string {
	line := fmt.Sprintf("%s link %s", i.Name, i.Link)
	if i.LinkSince != "" {
		line += " since " + i.LinkSince
	}
	switch i.LinkReason {
	case api.LinkReasonNetdevGone:
		line += ": the netdev this port opened was deleted; a commit that restarts the ports opens it again"
	case api.LinkReasonPortsNotOpen:
		line += ": the ports are not open (a port restart in progress, or one whose restore failed: then the dataplane is down)"
	case api.LinkReasonNetdevUnreadable:
		line += ": the netdev cannot be read now; it is read again until it can"
	}
	return line
}

// xskLost reports whether an AF_XDP socket's KERNEL counters show real loss.
// The same struct also carries system-call counters, which are healthy activity
// rather than loss, so they must not pull a clean port into the loss report.
func xskLost(x *api.XskStats) bool {
	return x != nil && (x.RxDropped > 0 || x.RxRingFull > 0 || x.FillEmpty > 0 ||
		x.RxInvalid > 0 || x.TxInvalid > 0)
}

func main() {
	sock := flag.String("socket", envOr("SOCKET", client.DefaultSocket), "teraplane management socket")
	asJSON := flag.Bool("json", false, "print raw JSON results")
	flag.Parse()
	args := flag.Args()
	// -json may also trail the subcommand (the documented form, e.g.
	// `show counters -json`); the flag package only parses it before positionals,
	// so strip any occurrence here too.
	filtered := args[:0]
	for _, a := range args {
		if a == "-json" || a == "--json" {
			*asJSON = true
			continue
		}
		filtered = append(filtered, a)
	}
	args = filtered
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	c := client.New(*sock)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, c, args, *asJSON); err != nil {
		var ec exitCode
		if errors.As(err, &ec) { // the command printed its own verdict; only the status is left
			os.Exit(int(ec))
		}
		fmt.Fprintln(os.Stderr, prog+":", err)
		os.Exit(1)
	}
}

// exitCode is a command outcome that is not an error message: the command
// already said what happened and only wants a non-zero status (ping with no
// replies exits 1, as ping(8) does, so scripts can test it).
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit %d", int(e)) }

// envOr resolves a bootstrap knob: TERAPLANE_<name>, then the default.
func envOr(name, def string) string { return envknob.GetOr(name, def) }

func usage() { fmt.Fprintln(os.Stderr, "usage: "+prog+usageText) }

// usageText lists every command. usage_test.go holds it to the dispatch below:
// a command the switch accepts and this text does not name fails the build's
// tests, which is how `show bonds`, `show flows` and `traffic capture` stopped
// being commands you had to already know about.
const usageText = ` [-socket PATH] [-json] <command>

  status                                daemon and config generation
  show config|candidate|diff|commits    configuration views
  show routes [-table X]|tables         FIB content / routing tables (VRFs)
  show interfaces|neighbors|workers|graph|counters   dataplane state
                                        (neighbors: STATE static|lcp|reachable|incomplete)
  show bridge-domains|tunnels|policers  L2 domains + MAC table, GRE, policers
  show bonds                            bond members: port, link, counters, LACP state
  show vrrp                             virtual routers: state, the Active Router, timers, counters
  show dhcp                             DHCP clients: state, leased address, router, server, time left
  show bfd                              BFD sessions: state, timers, clients
  show kubernetes                       the cluster connection and the pods this node routes to
  show wireguard|tailscale              encrypted tunnel interfaces: peers, handshakes, counters
  show nat [sessions]|acl|trace         feature state / packet paths
  trace [count]                         record the next count packets per worker (default 16) for show trace
  show flows [-src IP] [-dst IP] [-port N] [-proto tcp|udp|icmp|icmpv6] [-family inet|inet6] [-limit N]
                                        tracked flows: state, application, counters
                                        observed: no packet has passed the filters, the next is new
                                        admitted: a packet has passed, the next is established
                                        pickup: admitted in mid-stream (TCP), established but for a SYN
                                        STATE is how far the transport has come, not what filters decide
  clear flows <the same filters> | -all drop tracked flows; a stateful filter sees their packets as new
  show dpi                              application classification: engine, results, what got past it
  show applications [-known [-match S]] applications seen | names this build can classify
  show nat                              counters, pools and rules. Sessions count as expired after their
                                        idle timeout, and as cleared when a clear command, a change of
                                        the rules, or a port that becomes reserved has ended them;
                                        one past its timeout that such a walk removes first counts
                                        as cleared too. Created less expired less cleared is what is
                                        active, except while a commit replaces the session store
  show nat sessions [-inside IP] [-external IP] [-port N] [-proto tcp|udp|icmp] [-limit N]
  show nat consistency                 walk the session store and check its invariants; this
                                       pauses forwarding, for about 0.1 s with a million sessions,
                                       and several times that when memory is busy
  show nat subscribers [IP] [-limit N]  per-subscriber sessions, ports, external
  show nat errors                       why session creation is being refused
  show nat lookup <proto> <src[:port]> <dst[:port]>   explain one tuple end to end
  show nat forward <subscriber>         the public address and ports it owns
  show nat reverse <ip:port>            which subscriber held that address:port
  show nat logging                      attribution export: buffer, blocks, collectors
  show nat pcp [IP] [statistics]        Port Control Protocol leases | request, reply and drop counters
  test nat logging                      send a synthetic record through the exporter
  test flows export                     send a synthetic flow record to the flow collectors
  show geoip [<ip>]                     loaded geo databases | what the router thinks one address is
  show traffic [app <name>] by-country|by-asn|top-asn [-src]   live flows grouped by country or AS (dst by default)
  request geoip download [-provider dbip|ipinfo] [-asn] [-dry-run]
                                        fetch a country/ASN database and reload it (dbip needs no signup)
  clear nat sessions -inside IP | -all  drop stateful NAT sessions (does NOT reset them:
                                        in-progress downloads hang until they time out)
  clear nat pcp -inside IP | -all       drop PCP leases and release their external ports
  show loadbalancer [agents]            VIPs + per-backend counters | health agents
  show session-tables                   the load balancer's DNAT sessions and the endpoint policy's:
                                        how full, the limit, what was evicted and what was refused
                                        (show sessions is the same command); with -json, which every
                                        command takes, the counts and the evictions by class.
                                        DATAGRAMS: answered UDP and ICMP flows, and in endpoint-policy
                                        continuing one-way TCP fragment records.
                                        ICMP errors that policy permits are forwarded without a session
  show forwarding [<group>]             intent-based forwarding: groups, member state, policy terms
  explain forwarding <if> <src> <dst> [proto] [dport] [-sport <port>] [-application <name>]
                                        where a flow would go, and why the other members were not chosen.
                                        -application models the flow AFTER classification: without it you
                                        get the decision an unidentified flow takes, with it the one it
                                        moves to once identified
  request forwarding-group <g> member <m> drain|disable|enable|degrade|undegrade [note]
                                        drain takes no new flows and keeps the ones it has;
                                        disable moves them too. Runtime state, not config.
  show bgp [neighbors]                  embedded BGP speaker: config + peer sessions
  show bgp neighbor <ip>                one peer's full session detail
  show bgp neighbor <ip> received|advertised   routes received from / advertised to a peer
  show bgp neighbor <ip> filters        the filter chain the speaker is actually enforcing
  clear bgp neighbor <ip> [-soft]       reset a session, established or connecting, and lift a max-prefix shutdown;
                                        with -soft, keep the session and only re-run policy on its routes
  show bmp                              BMP provenance feed: freshness + monitored sessions
  show web                              status page + metrics listeners: address, allow list, requests
  show rates [iface] [-window 10m|24h]  traffic rates now and averaged over the window (the status page's numbers)
  show linux-cp                         Linux Control Plane: interface <-> TAP mirrors + imported counts
  show mpls                             MPLS: enabled interfaces, label routes, per-label + aggregate counters
  monitor [-interval 2s] [-count N] [-iface X]   live per-interface RX/TX rates (pps + bit/s)
  set|delete|activate|deactivate <path...>   edit the candidate
  config load <file>                    replace the candidate from a file
  config validate                       check the candidate, apply nothing
  commit check                          the same, and whether ports would restart
  commit [-comment C] [-confirm 5m]     apply the candidate
  confirm                               make a confirmed commit permanent
  discard                               reset candidate to active
  rollback <n>                          load n-th previous commit into candidate
  route add <prefix> <next-hop>[@weight]... [-table X]   (2+ next-hops = ECMP)
  route del <prefix> [-table X]
  show rib [-table X]                   all route candidates with statuses
  show rib stats                        how often the RIB recomputed, and why
  show route <ip> [-table X]            explain a lookup end to end
  rib register <name> [-distance N] [-ttl 30s]   ephemeral route source
  rib add <name> <prefix> <next-hop>    inject an ephemeral route
  rib del <name> <prefix>               withdraw one
  rib flush <name>                      withdraw everything from a source
  rib sources                           registered sources and leases
  ping <ip> [-count N] [-table X]       router-originated echo (v4)
  events [-filter commit,route,...]     follow the event stream
  traffic gen <iface> [-pps N | -bps N] [-size 64] [-flows N] [-dst-mac X] [-duration 10s]
  traffic sink <iface> [-duration 0]    count received / loss / dup / reorder
     (-backend afpacket|memif|afxdp; afxdp = zero-copy line rate; memif -socket <s> attaches to a daemon)
  traffic capture -i <iface> -count N [-dir in|out|both] [-proto P] [-host IP] [-port N] [-o file|-]
                                        pcap of live packets on one interface, from the running daemon`

func run(ctx context.Context, c *client.Client, args []string, asJSON bool) error {
	switch args[0] {
	case "status":
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(st)
		}
		host := st.Hostname
		if host == "" {
			host = "(no hostname set)"
		}
		fmt.Printf("%s  teraplane %s  api %s  generation %d  workers %d  up %s\n",
			host, st.Version, st.APIVersion, st.Generation, st.Workers,
			(time.Duration(st.UptimeSec) * time.Second).String())
		if st.ConfirmDeadline != "" {
			fmt.Printf("CONFIRM PENDING: auto-rollback at %s (%s confirm)\n", st.ConfirmDeadline, prog)
		}
		// Degraded notes were reported in the API and the event stream but
		// printed nowhere, so the operator this exists to warn had to know to
		// ask for -json. A recorded failure nobody sees is the same as one that
		// was swallowed, which is the thing the degraded list was added to stop.
		for _, d := range st.Degraded {
			fmt.Printf("DEGRADED %s: %s\n", d.Time, d.Detail)
		}
		return nil

	case "show":
		if len(args) < 2 {
			return fmt.Errorf("show what? config|candidate|diff|commits|rib|route|routes|tables|interfaces|neighbors|workers|graph|trace|counters|" +
				"nat|acl|loadbalancer|session-tables|forwarding|bgp|bmp|bridge-domains|tunnels|bonds|vrrp|dhcp|bfd|policers|flows|applications|dpi|geoip|traffic|" +
				"web|rates|kubernetes|wireguard|tailscale|mpls|linux-cp (teractl -h lists them with their arguments)")
		}
		return show(ctx, c, args[1], args[2:], asJSON)

	case "clear":
		return clear(ctx, c, args[1:])

	case "monitor":
		return monitor(ctx, c, args[1:])

	case "set", "delete", "activate", "deactivate":
		if len(args) < 2 {
			return fmt.Errorf("%s: missing path", args[0])
		}
		line := strings.Join(args, " ")
		if err := c.ApplySet(ctx, line); err != nil {
			return err
		}
		// The edit has landed. Rendering a plan validates the WHOLE candidate,
		// which an object built field by field cannot satisfy until its last
		// field arrives -- `set ... peer p2 public-key K` alone leaves a peer
		// with no endpoint. Reporting that as a failed `set` was wrong twice
		// over: the candidate DID change, and the operator, told it had not,
		// would commit the change later believing it was never made. Validity
		// is commit's decision; say what is missing and carry on.
		diff, err := c.Diff(ctx)
		if err != nil {
			var ae *client.APIError
			if errors.As(err, &ae) && ae.Kind == api.KindValidation {
				fmt.Printf("(candidate updated; no plan yet: %s)\n", ae.Msg)
				fmt.Println("(" + prog + " commit to apply, once the candidate is complete)")
				return nil
			}
			return err
		}
		fmt.Print(diff.Plan)
		fmt.Println("(candidate updated; " + prog + " commit to apply)")
		return nil

	case "config":
		if len(args) < 2 {
			return fmt.Errorf("config load <file> | validate")
		}
		switch args[1] {
		case "load":
			if len(args) != 3 {
				return fmt.Errorf("config load <file>")
			}
			text, err := os.ReadFile(args[2])
			if err != nil {
				return err
			}
			if err := c.SetCandidate(ctx, string(text)); err != nil {
				return err
			}
			diff, err := c.Diff(ctx)
			if err != nil {
				return err
			}
			fmt.Print(diff.Plan)
			return nil
		case "validate":
			res, err := c.Validate(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(res)
			}
			fmt.Print(res.Plan)
			fmt.Println("configuration check succeeds")
			printWarnings(res.Warnings)
			return nil
		}
		return fmt.Errorf("unknown config subcommand %q", args[1])

	case "commit":
		// `commit check` is the dry run of other routers' command lines. There was no
		// such subcommand here: the word was taken for nothing and the candidate was
		// committed, port restarts and all. So is any other word after commit: a
		// command that changes the router does not guess what was meant.
		if len(args) >= 2 && args[1] == "check" {
			if len(args) != 2 {
				return fmt.Errorf("commit check takes nothing after it (nothing was checked or committed)\n%s", commitForm)
			}
			return commitCheck(ctx, c, asJSON)
		}
		fs := flag.NewFlagSet("commit", flag.ContinueOnError)
		comment := fs.String("comment", "", "commit comment")
		confirm := fs.Duration("confirm", 0, "auto-rollback unless confirmed within this duration")
		ifMatch := fs.Uint64("if-match", 0, "commit only if the active generation is still this (412 otherwise)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("commit: %q is not something commit takes; nothing was committed\n%s", fs.Arg(0), commitForm)
		}
		var opts []client.ReqOption
		if *ifMatch != 0 {
			opts = append(opts, client.IfMatch(*ifMatch))
		}
		// The wire field is whole seconds, so anything under one second
		// truncates to zero and the commit silently becomes an ORDINARY,
		// unprotected one. That is the opposite of what -confirm is for: the
		// operator asked for a safety net precisely because they might lose
		// the box. Refuse instead of quietly downgrading.
		if *confirm != 0 && *confirm < time.Second {
			return fmt.Errorf("-confirm %s is less than one second; the auto-rollback "+
				"timer is whole seconds, so this would commit with NO protection at all", *confirm)
		}
		res, err := c.Commit(ctx, api.CommitRequest{
			Comment: *comment, ConfirmSeconds: int(confirm.Seconds())}, opts...)
		if err != nil {
			if cur, ok := client.PreconditionFailed(err); ok {
				return fmt.Errorf("someone else committed: the router is at generation %d, "+
					"not the %d you asked for. Re-read the config and try again", cur, *ifMatch)
			}
			return err
		}
		fmt.Print(res.Plan)
		fmt.Printf("commit complete (generation %d)\n", res.Generation)
		// After the result, not before: these are consequences of a config that
		// was applied, not reasons it might not be.
		printWarnings(res.Warnings)
		if res.Resaved {
			fmt.Printf("generation %d had not been saved; it is in the config file now\n", res.Generation)
		}
		if !res.Persisted {
			// It is running, and it will not come back. Loud, because every
			// other signal on the box says the commit succeeded.
			fmt.Printf("WARNING: generation %d is running but was NOT saved: %s\n"+
				"         it will be lost on restart until this is fixed\n",
				res.Generation, res.PersistError)
		}
		if *confirm > 0 {
			fmt.Printf("auto-rollback in %s unless confirmed\n", *confirm)
			// Name the commit, so the confirmation can name it too. Confirming
			// without naming it cancels whatever timer is armed, which after
			// somebody else commits is THEIR safety net, not this one.
			fmt.Printf("confirm it with:  teractl confirm -generation %d\n", res.Generation)
		}
		return nil

	case "confirm":
		fs := flag.NewFlagSet("confirm", flag.ContinueOnError)
		gen := fs.Uint64("generation", 0, "confirm only this commit (the generation `commit -confirm` printed)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("confirm: %q is not something confirm takes; nothing was confirmed\nconfirm [-generation N]", fs.Arg(0))
		}
		var opts []client.ReqOption
		if *gen != 0 {
			opts = append(opts, client.IfMatch(*gen))
		}
		// Read what is armed BEFORE confirming, so the confirmation can say
		// what it just made permanent. An operator who confirms without naming
		// a generation has cancelled whichever timer was armed, and if someone
		// else committed in the meantime that is their change, not this one.
		_, pending := pendingConfirmGeneration(ctx, c)
		if err := c.Confirm(ctx, opts...); err != nil {
			if cur, ok := client.PreconditionFailed(err); ok {
				return fmt.Errorf("generation %d is not the commit awaiting confirmation; "+
					"generation %d is. Confirming it would cancel an auto-rollback that "+
					"is not yours", *gen, cur)
			}
			return err
		}
		if pending != 0 {
			fmt.Printf("commit confirmed (generation %d)\n", pending)
		} else {
			fmt.Println("commit confirmed")
		}
		return nil

	case "discard":
		if len(args) != 1 {
			return fmt.Errorf("discard takes nothing after it; the candidate was not discarded\ndiscard")
		}
		if err := c.Discard(ctx); err != nil {
			return err
		}
		fmt.Println("candidate discarded")
		return nil

	case "rollback":
		if len(args) != 2 {
			return fmt.Errorf("rollback <n>")
		}
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return fmt.Errorf("bad rollback index %q", args[1])
		}
		if err := c.Rollback(ctx, n); err != nil {
			return err
		}
		diff, err := c.Diff(ctx)
		if err != nil {
			return err
		}
		fmt.Print(diff.Plan)
		fmt.Println("(loaded into candidate; " + prog + " commit to apply)")
		return nil

	case "route":
		fs := flag.NewFlagSet("route", flag.ContinueOnError)
		table := fs.String("table", "main", "routing table")
		if len(args) < 2 {
			return fmt.Errorf("route add|del ...")
		}
		switch args[1] {
		case "add":
			rest := args[2:]
			if err := fs.Parse(tailFlags(rest)); err != nil {
				return err
			}
			pos := positional(rest)
			if len(pos) < 2 {
				return fmt.Errorf("route add <prefix> <next-hop>[@weight] [<next-hop>[@weight] ...] [-table X]")
			}
			if len(pos) == 2 && !strings.Contains(pos[1], "@") {
				if err := c.AddRoute(ctx, *table, pos[0], pos[1]); err != nil {
					return err
				}
				fmt.Printf("route %s via %s added to table %s\n", pos[0], pos[1], *table)
				return nil
			}
			hops, err := parseNextHops(pos[1:]) // multipath (ECMP), optional ip@weight
			if err != nil {
				return err
			}
			if err := c.AddRouteMulti(ctx, *table, pos[0], hops); err != nil {
				return err
			}
			fmt.Printf("route %s via %s added to table %s\n", pos[0], nextHopsStr(hops), *table)
			return nil
		case "del":
			rest := args[2:]
			if err := fs.Parse(tailFlags(rest)); err != nil {
				return err
			}
			pos := positional(rest)
			if len(pos) != 1 {
				return fmt.Errorf("route del <prefix> [-table X]")
			}
			if err := c.DeleteRoute(ctx, *table, pos[0]); err != nil {
				return err
			}
			fmt.Printf("route %s removed from table %s\n", pos[0], *table)
			return nil
		}
		return fmt.Errorf("unknown route subcommand %q", args[1])

	case "rib":
		if len(args) < 2 {
			return fmt.Errorf("rib register|flush|add|del|sources ...")
		}
		switch args[1] {
		case "sources":
			srcs, err := c.RibSources(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(srcs)
			}
			tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
			defer tw.Flush()
			fmt.Fprintln(tw, "SOURCE\tDISTANCE\tROUTES\tTTL\tEXPIRES")
			for _, s := range srcs {
				fmt.Fprintf(tw, "%s\t%d\t%d\t%ds\t%s\n", s.Name, s.Distance, s.Routes, s.TTLSeconds, s.ExpiresAt)
			}
			return nil
		case "register":
			fs := flag.NewFlagSet("rib register", flag.ContinueOnError)
			distance := fs.Int("distance", 0, "administrative distance (default 10)")
			ttl := fs.Duration("ttl", 0, "lease: withdraw all routes if not refreshed")
			rest := args[2:]
			if err := fs.Parse(tailFlags(rest)); err != nil {
				return err
			}
			pos := positional(rest)
			if len(pos) != 1 {
				return fmt.Errorf("rib register <name> [-distance N] [-ttl 30s]")
			}
			if err := c.RegisterRibSource(ctx, pos[0], api.RibSourceRequest{
				Distance: uint8(*distance), TTLSeconds: int(ttl.Seconds())}); err != nil {
				return err
			}
			fmt.Printf("source %s registered\n", pos[0])
			return nil
		case "flush":
			if len(args) != 3 {
				return fmt.Errorf("rib flush <name>")
			}
			if err := c.UnregisterRibSource(ctx, args[2]); err != nil {
				return err
			}
			fmt.Printf("source %s flushed\n", args[2])
			return nil
		case "add", "del":
			fs := flag.NewFlagSet("rib route", flag.ContinueOnError)
			table := fs.String("table", "main", "routing table")
			metric := fs.Uint("metric", 0, "route metric")
			rest := args[2:]
			if err := fs.Parse(tailFlags(rest)); err != nil {
				return err
			}
			pos := positional(rest)
			if args[1] == "add" {
				if len(pos) != 3 {
					return fmt.Errorf("rib add <name> <prefix> <next-hop> [-table X] [-metric N]")
				}
				return c.RibPush(ctx, pos[0], []api.RibRoute{{Table: *table,
					Prefix: pos[1], NextHop: pos[2], Metric: uint32(*metric)}}, false)
			}
			if len(pos) != 2 {
				return fmt.Errorf("rib del <name> <prefix> [-table X]")
			}
			return c.RibDelete(ctx, pos[0], *table, pos[1])
		}
		return fmt.Errorf("unknown rib subcommand %q", args[1])

	case "ping":
		fs := flag.NewFlagSet("ping", flag.ContinueOnError)
		count := fs.Int("count", 3, "echo requests to send")
		table := fs.String("table", "main", "routing table")
		timeout := fs.Duration("timeout", time.Second, "per-packet timeout")
		rest := args[1:]
		if err := fs.Parse(tailFlags(rest)); err != nil {
			return err
		}
		pos := positional(rest)
		if len(pos) != 1 {
			return fmt.Errorf("ping <ip> [-count N] [-table X] [-timeout 1s]")
		}
		res, err := c.Ping(ctx, api.PingRequest{IP: pos[0], Table: *table,
			Count: *count, TimeoutMs: int(timeout.Milliseconds())})
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(res)
		}
		fmt.Printf("PING %s (table %s) from the router dataplane\n", res.IP, res.Table)
		for _, rp := range res.Replies {
			if rp.OK {
				fmt.Printf("  seq=%d reply received, rtt≈%.1f ms\n", rp.Seq, rp.RTTMs)
			} else {
				fmt.Printf("  seq=%d no reply (%s)\n", rp.Seq, rp.Note)
			}
		}
		fmt.Printf("%d sent, %d received, %d%% loss\n", res.Sent, res.Received, lossPct(res))
		if res.Received == 0 { // nothing sent (no route) is no reply too
			fmt.Println("hint:", prog, "show route", res.IP, "explains the forwarding decision")
			return exitCode(1) // no reply at all: ping(8)'s exit status
		}
		return nil

	case "test":
		pos := positional(args[1:])
		if len(pos) == 2 && pos[0] == "flows" && pos[1] == "export" {
			res, err := c.FlowExportTest(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(res)
			}
			if !res.Injected {
				fmt.Println(res.Note)
				return nil
			}
			fmt.Println("Injected a synthetic flow record.")
			fmt.Println(res.Note)
			fmt.Println("Look for a TCP flow 192.0.2.1 -> 198.51.100.1 on your collector; the templates")
			fmt.Println("went first, so it decodes at once. A refusal shows in teractl show flows; a")
			fmt.Println("silent drop on the path shows only as the record not arriving.")
			return nil
		}
		if len(pos) < 2 || pos[0] != "nat" || pos[1] != "logging" {
			return fmt.Errorf("usage: teractl test nat logging | teractl test flows export")
		}
		res, err := c.NATLoggingTest(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(res)
		}
		if !res.Injected {
			fmt.Println(res.Note)
			return nil
		}
		fmt.Println("Injected a synthetic attribution record.")
		fmt.Println(res.Note)
		fmt.Println("Look for a block-active record from 192.0.2.0 on your collector;")
		fmt.Println("if it does not arrive, teractl show nat logging has the send counters.")
		return nil

	case "request":
		return request(ctx, c, args[1:], asJSON)

	case "explain":
		// teractl explain forwarding <iface> <src> <dst> [proto] [dport] [-sport N]
		//
		// -sport is not decoration: the datapath hashes the source port, so
		// without it there is no single answer and the command says so rather
		// than picking a port and presenting the result as the truth.
		sport := 0
		app := ""
		rest := make([]string, 0, len(args)-1)
		for i := 1; i < len(args); i++ {
			if args[i] == "-sport" && i+1 < len(args) {
				v, err := strconv.Atoi(args[i+1])
				if err != nil || v < 1 || v > 65535 {
					return fmt.Errorf("-sport: expected a port 1-65535, got %q", args[i+1])
				}
				sport, i = v, i+1
				continue
			}
			// -application models the flow AFTER classification. Without it a
			// dry run has no flow and so no application, which is the honest
			// model of a flow's FIRST decision; with it, of its second.
			if args[i] == "-application" && i+1 < len(args) {
				app, i = args[i+1], i+1
				continue
			}
			rest = append(rest, args[i])
		}
		pos := positional(rest)
		if len(pos) < 4 || (pos[0] != "forwarding" && pos[0] != "forwarding-policy") {
			return fmt.Errorf("usage: teractl explain forwarding <interface> <src> <dst> [proto] [dport] [-sport <port>] [-application <name>]")
		}
		proto, dport := "tcp", 0
		if len(pos) > 4 {
			proto = pos[4]
		}
		if len(pos) > 5 {
			dport, _ = strconv.Atoi(pos[5])
		}
		ex, err := c.ExplainForwarding(ctx, pos[1], pos[2], pos[3], proto, sport, dport, app)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ex)
		}
		if ex.Note != "" {
			fmt.Println(ex.Note)
		}
		if ex.Policy == "" {
			return nil
		}
		fmt.Printf("policy %s on %s\n", ex.Policy, ex.Interface)
		if ex.Term == "" {
			fmt.Println("  no term matched: routed normally")
			return nil
		}
		fmt.Printf("  term %s matched", ex.Term)
		if ex.Group != "" {
			fmt.Printf(" -> group %s", ex.Group)
		}
		fmt.Println()
		// The freshness of the route data the answers below rest on. Worth
		// saying before the members, because it changes how much to trust them.
		src := ""
		switch ex.EligSource {
		case "bmp":
			src = " (from the bmp feed: " + ex.EligDetail + ")"
		case "speaker":
			src = " (from the embedded bgp speaker)"
		}
		switch ex.EligState {
		case "pending":
			fmt.Printf("  bgp eligibility: NO DATA YET%s: nothing has been learned for this\n", src)
			fmt.Println("    table, so no bound member is eligible and the group is falling back")
		case "stale":
			fmt.Printf("  bgp eligibility: STALE%s: the route provenance feed is\n", src)
			fmt.Println("    gone; these are the last answers it gave, still being enforced.")
			fmt.Println("    This is the FEED, not the sessions: see the per-member session state below")
		case "expired":
			fmt.Printf("  bgp eligibility: EXPIRED%s: the route provenance feed\n", src)
			fmt.Println("    was lost for too long, so no bound member is eligible and the group is")
			fmt.Println("    falling back")
		case "fresh":
			if src != "" {
				fmt.Printf("  bgp eligibility: fresh%s\n", src)
			}
		}
		for _, m := range ex.Members {
			mark := " "
			switch {
			case m.Chosen:
				mark = "*"
			case m.Candidate && !ex.Definite:
				mark = "?"
			}
			why := ""
			if m.Why != "" {
				why = "  (" + m.Why + ")"
			}
			if m.EligPeer != "" {
				peer := "  bgp: " + m.EligPeer
				// The session state, when it is known, sits with the peer it
				// describes — never merged into the feed's freshness above.
				if m.EligSession != "" {
					peer += " [session " + m.EligSession + "]"
				}
				why = peer + why
			}
			fmt.Printf("  %s %-12s %-9s share %d%%%s\n", mark, m.Name, m.State, m.SharePct, why)
		}
		switch {
		case ex.Decision == "member" && ex.Definite:
			// The port is named only when one was actually given: a group with
			// a single candidate is definite without one, and printing
			// "source port 0" there would look like a bug in the answer.
			if ex.SourcePort > 0 {
				fmt.Printf("  this flow (source port %d) takes %s\n", ex.SourcePort, ex.Member)
			} else {
				fmt.Printf("  this flow takes %s\n", ex.Member)
			}
		case ex.Decision == "member":
			// Note already spells out the candidate set and why.
			fmt.Println("  which member this flow takes depends on its source port (marked ?)")
			fmt.Println("  re-run with -sport <port> for a single concrete answer")
		case ex.Decision == "drop":
			fmt.Println("  no member is eligible and the group says drop: this flow is dropped")
		default:
			fmt.Println("  routed normally")
		}
		// The footnote has to follow what was actually asked. Without
		// -application a dry run has no flow and so no classification, which is
		// the honest model of a flow's FIRST decision; with it, application
		// terms ARE evaluated and saying otherwise would contradict the answer
		// printed directly above.
		if app != "" {
			fmt.Printf("  (modelled as %s; a dry run has no flow, so state terms are not evaluated)\n", app)
		} else {
			fmt.Println("  (a dry run has no flow, so state and application terms are not evaluated;")
			fmt.Println("   pass -application <name> to model this flow once it is identified)")
		}
		return nil

	case "trace":
		n := 16
		if pos := positional(args[1:]); len(pos) > 0 {
			v, err := strconv.Atoi(pos[0])
			if err != nil || v <= 0 {
				return fmt.Errorf("trace [count]: count must be a positive integer")
			}
			n = v
		}
		if err := c.ArmTrace(ctx, n); err != nil {
			return err
		}
		fmt.Printf("armed tracing for the next %d packets per worker; view with: %s show trace\n", n, prog)
		return nil

	case "events":
		fs := flag.NewFlagSet("events", flag.ContinueOnError)
		filter := fs.String("filter", "", "comma-separated event types")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var types []api.EventType
		if *filter != "" {
			for _, t := range strings.Split(*filter, ",") {
				types = append(types, api.EventType(strings.TrimSpace(t)))
			}
		}
		ch, err := c.Events(ctx, 0, types)
		if err != nil {
			return err
		}
		for ev := range ch {
			if asJSON {
				printJSON(ev)
				continue
			}
			fmt.Printf("%s  #%d %s%s\n", ev.Time, ev.ID, ev.Type, eventSummary(ev))
		}
		return nil
	case "traffic":
		return traffic(ctx, c, args[1:], asJSON)
	}
	usage()
	return fmt.Errorf("unknown command %q", args[0])
}

// clearBGPNeighbor resets a neighbor's session, or re-runs policy on it.
//
// It is also the way back for a neighbor that exceeded its prefix limit: the
// speaker shuts that one down AND LATCHES it, so it does not come back when it
// stops sending too much, and waiting does nothing.
func clearBGPNeighbor(ctx context.Context, c *client.Client, args []string) error {
	ip, soft, err := clearBGPNeighborArgs(args)
	if err != nil {
		return err
	}
	note, err := c.ClearBGPNeighbor(ctx, ip, soft)
	if err != nil {
		return err
	}
	if note != "" {
		// What the router did about it, or that the neighbor is held for its
		// link and not started.
		fmt.Printf("cleared %s: %s\n", ip, note)
		return nil
	}
	if soft {
		fmt.Printf("re-ran policy on the routes exchanged with %s (no session reset)\n", ip)
		return nil
	}
	// A router that sends no note.
	fmt.Printf("cleared %s\n", ip)
	return nil
}

// clearBGPNeighborArgs reads one address and an optional soft, in either order
// and with or without the dash: other routers' CLIs take the word alone. A word
// that is neither is refused, not ignored: a mistyped soft would reset the
// session.
func clearBGPNeighborArgs(args []string) (ip string, soft bool, err error) {
	const form = "clear bgp neighbor <ip> [-soft]"
	for _, a := range args {
		switch _, perr := netip.ParseAddr(a); {
		case a == "soft" || a == "-soft" || a == "--soft":
			soft = true
		case perr != nil:
			return "", false, fmt.Errorf("%q is not a neighbor address or -soft: %s", a, form)
		case ip != "":
			return "", false, fmt.Errorf("one neighbor at a time: %s", form)
		default:
			ip = a
		}
	}
	if ip == "" {
		return "", false, errors.New(form)
	}
	return ip, soft, nil
}

// clearNATPCP drops Port Control Protocol leases. Unlike clear nat sessions
// this is not a silent hang for the subscriber: a PCP client learns its
// mapping is gone at its next refresh (or from the epoch, which restarts
// here) and asks again.
func clearNATPCP(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("clear nat pcp", flag.ContinueOnError)
	inside := fs.String("inside", "", "clear only this inside host's leases")
	all := fs.Bool("all", false, "clear every lease (required when no -inside is given)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("clear nat pcp: %q is not something it takes; nothing was cleared\nclear nat pcp [-inside <ip>] [-all]", fs.Arg(0))
	}
	if *inside == "" && !*all {
		return fmt.Errorf("clear nat pcp: pass -inside <ip>, or -all to clear every lease")
	}
	// Both flags together are two different intents; guessing "-inside wins"
	// would silently keep every other subscriber's leases when the operator
	// meant -all, and guessing the other way would be worse.
	if *inside != "" && *all {
		return fmt.Errorf("clear nat pcp: -inside and -all are exclusive")
	}
	n, err := c.ClearNATPCP(ctx, *inside)
	if err != nil {
		return err
	}
	what := "leases"
	if *inside != "" {
		what = "leases for " + *inside
	}
	fmt.Printf("cleared %d PCP %s\n", n, what)
	return nil
}

// clear handles the destructive state commands. Today that is NAT sessions;
// the verb exists as its own top-level word so the blast radius is obvious
// from the command line ("clear" reads as an action, "show" never does).
func clear(ctx context.Context, c *client.Client, args []string) error {
	if len(args) >= 1 && args[0] == "flows" {
		return clearFlows(ctx, c, args[1:])
	}
	if len(args) >= 2 && args[0] == "bgp" && args[1] == "neighbor" {
		return clearBGPNeighbor(ctx, c, args[2:])
	}
	if len(args) >= 2 && args[0] == "nat" && args[1] == "pcp" {
		return clearNATPCP(ctx, c, args[2:])
	}
	if len(args) < 2 || args[0] != "nat" || args[1] != "sessions" {
		return fmt.Errorf("clear nat sessions [-inside <ip>] [-all] | clear nat pcp [-inside <ip>] [-all] | " +
			"clear flows [-src <ip>] [-all] | clear bgp neighbor <ip> [-soft]")
	}
	fs := flag.NewFlagSet("clear nat sessions", flag.ContinueOnError)
	inside := fs.String("inside", "", "clear only this inside host's sessions")
	all := fs.Bool("all", false, "clear every session (required when no -inside is given)")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("clear nat sessions: %q is not something it takes; nothing was cleared\nclear nat sessions [-inside <ip>] [-all]", fs.Arg(0))
	}
	// Clearing the whole table drops every connection behind the NAT. That is a
	// legitimate thing to want and a terrible thing to do by accident, so the
	// unfiltered form has to say so.
	if *inside == "" && !*all {
		return fmt.Errorf("clear nat sessions: pass -inside <ip>, or -all to clear every session")
	}
	if *inside != "" && *all {
		return fmt.Errorf("clear nat sessions: -inside and -all are exclusive")
	}
	n, err := c.ClearNATSessions(ctx, *inside)
	if err != nil {
		return err
	}
	what := "sessions"
	if *inside != "" {
		what = "sessions for " + *inside
	}
	fmt.Printf("cleared %d NAT %s\n", n, what)
	// Say what this did to traffic, at the moment it is done. A clear removes
	// the mapping; the peers on both ends still believe their connections
	// exist. A subscriber-initiated flow recovers on its next outbound packet,
	// which recreates a session. A flow the PEER is driving cannot: the
	// subscriber has nothing to send, so nothing recreates the mapping and the
	// peer's data is dropped from here on. Measured in the lab: a downloading
	// client sat wedged for fourteen minutes with 4 MB stuck in the server's
	// send queue, and neither end sent a reset.
	//
	// A RST to both ends would be the kind thing to do, and it is not
	// implementable today: the store keeps no TCP sequence numbers, so any
	// reset it synthesised would be out of window and discarded by both stacks.
	if n > 0 {
		fmt.Println("note: established connections are not reset, only forgotten. " +
			"Flows the subscriber drives will recreate themselves; flows the far " +
			"end drives (downloads in progress, inbound sessions) will hang until " +
			"they time out. Short-lived traffic is unaffected.")
	}
	return nil
}

// natSessionQuery turns "show nat sessions -inside 10.0.0.5 -limit 20" into
// the server's filter query string. A NAT gateway holds far too many sessions
// to page through by eye, so the useful question is always "which ones".
func natSessionQuery(args []string) string {
	fs := flag.NewFlagSet("show nat sessions", flag.ContinueOnError)
	inside := fs.String("inside", "", "inside (private) address")
	external := fs.String("external", "", "external (translated) address")
	remote := fs.String("remote", "", "remote peer address")
	port := fs.Int("port", 0, "external port")
	proto := fs.String("proto", "", "tcp | udp | icmp | <number>")
	limit := fs.Int("limit", 0, "maximum sessions to list (0 = server default)")
	if err := fs.Parse(tailFlags(args)); err != nil {
		return ""
	}
	q := url.Values{}
	add := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	add("inside", *inside)
	add("external", *external)
	add("remote", *remote)
	add("proto", *proto)
	if *port != 0 {
		q.Set("port", strconv.Itoa(*port))
	}
	if *limit != 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	return q.Encode()
}

// tailFlags/positional split "10.0.0.0/16 10.2.0.7 -table x" style args
// (flags after positionals, the natural CLI order).
func tailFlags(args []string) []string {
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			return args[i:]
		}
	}
	return nil
}

func positional(args []string) []string {
	for i, a := range args {
		if strings.HasPrefix(a, "-") {
			return args[:i]
		}
	}
	return args
}

// parseNextHops parses ECMP next-hop tokens of the form "<ip>" or "<ip>@<weight>"
// (weight 1..65535). "@" is the separator so IPv6 colons stay unambiguous.
func parseNextHops(toks []string) ([]api.RouteNextHop, error) {
	hops := make([]api.RouteNextHop, 0, len(toks))
	for _, t := range toks {
		ip, wStr, hasW := strings.Cut(t, "@")
		h := api.RouteNextHop{NextHop: ip}
		if hasW {
			n, err := strconv.Atoi(wStr)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("bad weight in %q (want 1..65535)", t)
			}
			h.Weight = uint16(n)
		}
		hops = append(hops, h)
	}
	return hops, nil
}

// nextHopsStr renders a multipath next-hop set for CLI confirmation output.
func nextHopsStr(hops []api.RouteNextHop) string {
	parts := make([]string, len(hops))
	for i, h := range hops {
		if h.Weight > 1 {
			parts[i] = fmt.Sprintf("%s@%d", h.NextHop, h.Weight)
		} else {
			parts[i] = h.NextHop
		}
	}
	return strings.Join(parts, ", ")
}

// ribNextHop is the NEXT-HOP column of `show rib`: a discard route, a
// next-table route and a route into a tunnel have no next hop and say what
// they do, where an empty column would read as a route that is missing one.
func ribNextHop(e api.RibEntry) string {
	if e.NextTable != "" {
		return "next-table " + e.NextTable
	}
	if e.Tunnel != "" {
		return "tunnel " + e.Tunnel
	}
	if e.Discard && e.NextHop == "" {
		return "discard"
	}
	if len(e.NextHops) > 1 {
		return ribMultipath(e)
	}
	return e.NextHop
}

// ribMultipath is the next hops of a multipath route: those it forwards
// over, and the configured ones that give it no path ("10.0.1.2 (ecmp,
// 10.0.0.2 not usable)"). A recursive route's paths have on-link next hops
// of their own, so it lists the configured ones.
func ribMultipath(e api.RibEntry) string {
	var used []string
	for _, p := range e.Paths {
		if !slices.Contains(used, p.NextHop) {
			used = append(used, p.NextHop)
		}
	}
	direct := len(used) > 0
	for _, h := range used {
		direct = direct && slices.Contains(e.NextHops, h)
	}
	if !direct {
		return strings.Join(e.NextHops, ",") + " (ecmp)"
	}
	var unused []string
	for _, h := range e.NextHops {
		if !slices.Contains(used, h) {
			unused = append(unused, h)
		}
	}
	out := strings.Join(used, ",")
	switch {
	case len(unused) > 0:
		out += " (ecmp, " + strings.Join(unused, ",") + " not usable)"
	default:
		out += " (ecmp)"
	}
	return out
}

// ribIface is the IFACE column of `show rib`: every interface a multipath
// route leaves by.
func ribIface(e api.RibEntry) string {
	if len(e.Paths) < 2 {
		return e.Interface
	}
	var ifs []string
	for _, p := range e.Paths {
		if !slices.Contains(ifs, p.Interface) {
			ifs = append(ifs, p.Interface)
		}
	}
	return strings.Join(ifs, ",")
}

// ribWhy is the WHY column of `show rib`. An active route whose next hop lies
// inside a discard route is installed as a discard: nothing else on the row
// says the traffic is dropped, or which route decided it.
func ribWhy(e api.RibEntry) string {
	if e.Discard && e.NextHop != "" && e.Status == "active" {
		return "discarded: next hop inside discard route " + e.ResolvedVia
	}
	return e.Reason
}

// ribVia is how a candidate forwards, for the one-line forms: "via <next
// hop>", "discard", "next-table <table>" or "tunnel <interface>".
func ribVia(e api.RibEntry) string {
	if e.NextTable != "" {
		return "next-table " + e.NextTable
	}
	if e.Tunnel != "" {
		return "tunnel " + e.Tunnel
	}
	if e.Discard && e.NextHop == "" {
		return "discard"
	}
	if len(e.NextHops) > 1 {
		return "via " + ribMultipath(e)
	}
	return "via " + e.NextHop
}

// printLookup renders the layered route explanation.
func printLookup(lk api.RouteLookup) {
	fmt.Printf("route lookup %s (table %s)\n", lk.IP, lk.Table)
	if lk.RIB == nil {
		fmt.Println("  RIB: no matching route")
	} else {
		b := lk.RIB.Best
		fmt.Printf("  RIB: %s\n", lk.RIB.Prefix)
		fmt.Printf("    selected: %s (distance %d", b.Source, b.Distance)
		if b.Metric > 0 {
			fmt.Printf(", metric %d", b.Metric)
		}
		fmt.Print(")")
		if len(b.Paths) > 1 {
			for k, p := range b.Paths {
				sep := ","
				if k == 0 {
					sep = " via"
				}
				fmt.Printf("%s %s dev %s", sep, p.NextHop, p.Interface)
			}
			if b.Status == "active" && len(b.NextHops) > 1 && !b.Discard {
				fmt.Print(" (ecmp)")
			}
		} else {
			if b.NextHop != "" {
				fmt.Printf(" via %s", b.NextHop)
			}
			if b.Interface != "" {
				fmt.Printf(" dev %s", b.Interface)
			}
		}
		switch {
		case b.NextTable != "":
			fmt.Printf(" next-table %s", b.NextTable)
		case b.Tunnel != "":
			fmt.Printf(" tunnel %s", b.Tunnel)
		case b.Discard && b.NextHop == "":
			fmt.Print(" discard")
		case b.Discard:
			fmt.Printf(", discarded: the next hop lies inside discard route %s", b.ResolvedVia)
		}
		fmt.Println()
		if b.ImmediateNextHop != "" {
			fmt.Printf("    recursive: resolved through %s → on-link hop %s\n",
				b.ResolvedVia, b.ImmediateNextHop)
		}
		for _, c := range lk.RIB.Candidates {
			if c.Source == b.Source {
				continue
			}
			// The RIB's reason for a shadowed candidate already opens with the
			// word ("shadowed by static (distance 1 < 20)"), so the status in
			// front of it read "shadowed: shadowed by ...".
			fmt.Printf("    candidate: %s (distance %d) %s, ", c.Source, c.Distance, ribVia(c))
			switch {
			case c.Reason == "":
				fmt.Print(c.Status)
			case strings.HasPrefix(c.Reason, c.Status+" "):
				fmt.Print(c.Reason)
			default:
				fmt.Printf("%s: %s", c.Status, c.Reason)
			}
			fmt.Println()
		}
		for _, p := range lk.RIB.InactiveLonger {
			fmt.Printf("    note: longer prefix %s exists but has no active candidate\n", p)
		}
	}
	f := lk.FIB
	if f == nil || !f.Matched {
		fmt.Println("  FIB: no match; packets to this address are dropped (no-route)")
		return
	}
	if f.Discard {
		fmt.Printf("  FIB: %s (%s)", f.Prefix, f.Origin)
		if f.ViaTable != "" {
			fmt.Printf(" [leaked via next-table to %s]", f.ViaTable)
		}
		fmt.Println(" matched a discard route; packets are dropped (counted as discard-route)")
		return
	}
	fmt.Printf("  FIB: %s (%s)", f.Prefix, f.Origin)
	if f.ViaTable != "" {
		fmt.Printf(" [leaked via next-table to %s]", f.ViaTable)
	}
	if f.NextHop != "" {
		fmt.Printf(" via %s", f.NextHop)
	}
	if f.Interface != "" {
		fmt.Printf(" dev %s", f.Interface)
	}
	fmt.Printf(" port %d\n", f.OutputPort)
	switch {
	case f.Resolved && f.NeighborMAC != "":
		fmt.Printf("    neighbor: %s (%s), frames go out with this MAC\n", f.NeighborMAC, f.NeighborState)
	case f.Resolved:
		fmt.Println("    adjacency resolved")
	default:
		fmt.Println("    adjacency UNRESOLVED; packets queue behind ARP/ND resolution")
	}
}

func lossPct(res api.PingResult) int {
	if res.Sent == 0 {
		return 100
	}
	return (res.Sent - res.Received) * 100 / res.Sent
}

// fwdReason renders why a member is not simply active: the measured reason
// first (it is the one the operator did not choose), then the administrative
// one.
func fwdReason(m api.ForwardingMemberInfo) string {
	switch {
	case m.HealthReason != "":
		return m.HealthReason
	case m.AdminReason != "":
		return m.AdminReason
	}
	// A binding that has matched NOTHING, on a feed that is current, is a
	// different problem from a member with no path to one destination, and it
	// is fixed differently — usually with an explicit `bgp-neighbor`, because
	// the next-hop the member forwards to is not the address the paths carry.
	// The two are indistinguishable in traffic terms and unrelated in cause, so
	// they are never rendered as the same sentence.
	if m.EligBound && m.EligState == "fresh" {
		v4, v6 := memberFamilies(m)
		dead := (!v4 || m.Coverage == "none") && (!v6 || m.Coverage6 == "none")
		if dead {
			return "this binding matches no accepted path at all (wrong bgp-neighbor?)"
		}
	}
	return "-"
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// humanRate is the bit-rate and packet-rate humanizer: a rate is read at a
// glance, so show G/M/k with a decimal or two rather than raw digits.
func humanRate(v float64, unit string) string {
	switch {
	case v >= 1e9:
		return fmt.Sprintf("%.2f G%s", v/1e9, unit)
	case v >= 1e6:
		return fmt.Sprintf("%.2f M%s", v/1e6, unit)
	case v >= 1e3:
		return fmt.Sprintf("%.1f k%s", v/1e3, unit)
	default:
		return fmt.Sprintf("%.0f %s", v, unit)
	}
}

// monitor is a live per-interface traffic view: it samples the same counters
// `show interfaces` prints, every interval, and renders the DELTA as rates
// (packets/s and bits/s, RX and TX). Runs until interrupted, or for -count
// samples. Rates are per the actual elapsed time between samples, not the
// nominal interval, so a slow round-trip does not inflate them.
func monitor(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("monitor", flag.ContinueOnError)
	interval := fs.Duration("interval", 2*time.Second, "seconds between samples")
	count := fs.Int("count", 0, "stop after N samples (0 = until interrupted)")
	iface := fs.String("iface", "", "limit to one interface and its subinterfaces")
	if err := fs.Parse(args); err != nil {
		return err
	}

	type sample struct {
		rxP, rxB, txP, txB, drop uint64
	}
	prev := map[string]sample{}
	var prevT time.Time

	// L1 bit/s adds the on-wire framing back (internal/wire): the same
	// arithmetic the status page uses, so the two agree to the bit.
	wireOverhead := wire.Overhead

	human := humanRate

	tick := time.NewTicker(*interval)
	defer tick.Stop()
	for n := 0; ; {
		ifs, err := c.Interfaces(ctx)
		if err != nil {
			return err
		}
		now := time.Now()
		dt := now.Sub(prevT).Seconds()
		first := prevT.IsZero()

		// Clear screen + home cursor for an in-place refresh (like top). The
		// escape is understood by every terminal we target; when redirected to
		// a file it is harmless noise on its own line.
		fmt.Print("\033[H\033[2J")
		fmt.Printf("teraplane monitor  interval %s  %s  (bit/s is L1, on-wire)\n\n", interval.String(), now.Format("15:04:05"))
		tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "INTERFACE\tRX-PPS\tRX-BPS\tTX-PPS\tTX-BPS\tDROPS")
		for _, i := range ifs {
			if *iface != "" && i.Name != *iface && !strings.HasPrefix(i.Name, *iface+".") {
				continue
			}
			// Total loss for this port: NIC-ring drops before the datapath
			// (RxNicDrops, usually the big one at high pps), ingest drops the
			// dataplane did not read in time (RxKernelDrops), and
			// forwarded-then-unsendable (TxDrops).
			cur := sample{i.RxPackets, i.RxBytes, i.TxPackets, i.TxBytes,
				i.RxNicDrops + i.RxKernelDrops + i.TxDrops}
			ovh := wireOverhead(i.Driver)
			var rxPps, rxBps, txPps, txBps, dropPps float64
			if p, ok := prev[i.Name]; ok && dt > 0 {
				// L1 bit/s: add wireOverhead bytes per frame so the number is
				// on-wire line utilisation, matching an L1 generator.
				rxPps = float64(cur.rxP-p.rxP) / dt
				rxBps = (float64(cur.rxB-p.rxB) + float64(cur.rxP-p.rxP)*ovh) * 8 / dt
				txPps = float64(cur.txP-p.txP) / dt
				txBps = (float64(cur.txB-p.txB) + float64(cur.txP-p.txP)*ovh) * 8 / dt
				dropPps = float64(cur.drop-p.drop) / dt
			}
			prev[i.Name] = cur
			if first {
				fmt.Fprintf(tw, "%s\t-\t-\t-\t-\t-\n", i.Name) // no delta yet
				continue
			}
			drops := human(dropPps, "pps")
			if dropPps == 0 {
				drops = "-" // quiet when clean, so a real drop stands out
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", i.Name,
				human(rxPps, "pps"), human(rxBps, "bit/s"),
				human(txPps, "pps"), human(txBps, "bit/s"), drops)
		}
		tw.Flush()
		prevT = now

		if !first {
			n++
			if *count > 0 && n >= *count {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			fmt.Println()
			return nil
		case <-tick.C:
		}
	}
}

func show(ctx context.Context, c *client.Client, what string, rest []string, asJSON bool) error {
	tw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	defer tw.Flush()
	switch what {
	case "config":
		doc, err := c.ActiveConfig(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(doc)
		}
		fmt.Printf("# generation %d\n%s", doc.Generation, doc.Text)
		return nil
	case "candidate":
		doc, err := c.CandidateConfig(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(doc)
		}
		fmt.Print(doc.Text)
		return nil
	case "diff":
		res, err := c.Diff(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(res)
		}
		fmt.Print(res.Plan)
		return nil
	case "commits":
		recs, err := c.Commits(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(recs)
		}
		fmt.Fprintln(tw, "IDX\tGEN\tTIME\tCOMMENT")
		for _, r := range recs {
			fmt.Fprintf(tw, "%d\t%d\t%s\t%s\n", r.Index, r.Generation, r.Time, r.Comment)
		}
		return nil
	case "rib":
		if len(rest) > 0 && rest[0] == "stats" {
			st, err := c.RibStats(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(st)
			}
			printRibStats(st)
			return nil
		}
		fs := flag.NewFlagSet("show rib", flag.ContinueOnError)
		table := fs.String("table", "main", "routing table")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		entries, err := c.Rib(ctx, *table)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(entries)
		}
		fmt.Fprintln(tw, "PREFIX\tSOURCE\tDIST\tMETRIC\tNEXT-HOP\tIFACE\tSTATUS\tWHY")
		for _, e := range entries {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\t%s\t%s\n", e.Prefix, e.Source,
				e.Distance, e.Metric, ribNextHop(e), ribIface(e), e.Status, ribWhy(e))
		}
		return nil
	case "route":
		fs := flag.NewFlagSet("show route", flag.ContinueOnError)
		table := fs.String("table", "main", "routing table")
		if err := fs.Parse(tailFlags(rest)); err != nil {
			return err
		}
		pos := positional(rest)
		if len(pos) != 1 {
			return fmt.Errorf("show route <ip> [-table X]")
		}
		lk, err := c.Lookup(ctx, *table, pos[0])
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(lk)
		}
		printLookup(lk)
		return nil
	case "routes":
		fs := flag.NewFlagSet("routes", flag.ContinueOnError)
		table := fs.String("table", "main", "routing table")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		routes, err := c.Routes(ctx, *table)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(routes)
		}
		fmt.Fprintln(tw, "PREFIX\tNEXT-HOP\tORIGIN\tINTERFACE\tRESOLVED")
		for _, r := range routes {
			nh := r.NextHop
			if len(r.NextHops) > 1 { // ECMP: render the member set (with weights)
				nh = nextHopsStr(r.NextHops) + " (ecmp)"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\n", r.Prefix, nh, r.Origin, r.Iface, r.Resolved)
		}
		return nil
	case "interfaces":
		ifs, err := c.Interfaces(ctx)
		if err != nil {
			return err
		}
		// Naming an interface asks for DETAIL; the bare listing stays a fleet
		// overview, so the per-socket breakdown below is printed only here.
		detail := len(rest) > 0
		if detail { // `show interfaces <name>`: that interface and its units
			name := rest[0]
			f := ifs[:0]
			for _, i := range ifs {
				if i.Name == name || strings.HasPrefix(i.Name, name+".") {
					f = append(f, i)
				}
			}
			if len(f) == 0 {
				return fmt.Errorf("no interface %q", name)
			}
			ifs = f
		}
		if asJSON {
			return printJSON(ifs)
		}
		fmt.Fprintln(tw, "NAME\tDRIVER\tMAC\tMTU\tQUEUES\tTABLE\tADDRESSES\tRX-PKTS\tRX-BYTES\tTX-PKTS\tTX-BYTES\tSTATE")
		for _, i := range ifs {
			state := ifaceState(i)
			addrs := strings.Join(i.Addresses, ",")
			if i.Bridge != "" {
				addrs = "(bridge: " + i.Bridge + ")"
			}
			mac := i.MAC
			if mac == "" {
				mac = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%s\t%s\t%d\t%d\t%d\t%d\t%s\n", i.Name, i.Driver, mac,
				i.MTU, i.Queues, i.Table, addrs, i.RxPackets, i.RxBytes, i.TxPackets, i.TxBytes, state)
		}
		// Naming an interface also says since when its link has been as it is.
		if detail {
			first := true
			for _, i := range ifs {
				// An irb unit has no link, only its domain's routing line.
				if i.Link == "" && (i.Parent != "irb" || i.Eligible == nil) {
					continue
				}
				if first {
					tw.Flush()
					fmt.Println()
					first = false
				}
				if i.Link != "" {
					fmt.Println(linkLine(i))
				}
				if l := operLine(i); l != "" {
					fmt.Println(l)
				}
			}
		}
		// Kernel receive-ring drops. Shown only when non-zero, because when it is
		// non-zero it is usually the answer: packets the kernel threw away before
		// the dataplane ever saw them, invisible in every counter above and in the
		// netdev's own statistics, looking exactly like loss on the wire.
		kdShown := false
		for _, i := range ifs {
			if i.RxKernelDrops == 0 && i.TxDrops == 0 && i.RxOversize == 0 && i.TxOversize == 0 && i.RxRingMismatch == 0 && !xskLost(i.Xsk) {
				continue
			}
			if !kdShown {
				tw.Flush()
				fmt.Println("\nLoss with no drop reason (invisible to every counter above):")
				kdShown = true
			}
			if i.RxKernelDrops > 0 && !xskLost(i.Xsk) { // afxdp prints the breakdown instead
				fmt.Printf("  %-10s rx-ring %d packets (kernel discarded them; we read too slowly)\n",
					i.Name, i.RxKernelDrops)
			}
			if i.TxDrops > 0 {
				// "tx-failed" only when a transmit call actually failed;
				// a full ring is congestion, and calling that a failure
				// sends an operator looking for a broken port.
				label := "tx-failed"
				if strings.Contains(i.TxLastError, "ring full") {
					label = "tx-dropped"
				}
				fmt.Printf("  %-10s %s %d packets (%s)\n",
					i.Name, label, i.TxDrops, i.TxLastError)
			}
			if i.RxRingMismatch > 0 {
				// Not loss: these packets were forwarded. Listed here because
				// it is the other thing no counter above shows, and the one
				// an operator must act on.
				fmt.Printf("  %-10s rx-ring-mismatch %d packets read from the socket queue did not\n"+
					"             match their ring slot: this kernel does not behave as the\n"+
					"             low-latency receive ring expects, and the packets may be wrong.\n"+
					"             Fix: set TERAPLANE_AFPACKET_LOW_LATENCY=0 and restart; please\n"+
					"             report the kernel version (uname -r).\n",
					i.Name, i.RxRingMismatch)
			}
			if i.RxOversize > 0 {
				// With offload passthrough on (the default) super-frames ride
				// the GSO ring and never land here; this fires only with
				// TERAPLANE_AFPACKET_GSO=0 or when ring setup fell back.
				// One counter, several causes: a frame too big for a receive
				// buffer, a frame the kernel truncated, a super-frame past the
				// largest legal packet, or a ring cursor that pointed outside
				// its block. They share a fix often enough to share a line, but
				// the text must not claim to know which one happened.
				fmt.Printf("  %-10s rx-oversize %d frames the receive path could not take whole,\n"+
					"             usually a receive-side offload coalescing segments into\n"+
					"             super-frames this socket mode cannot forward.\n"+
					"             Fix: re-enable offload passthrough (unset TERAPLANE_AFPACKET_GSO),\n"+
					"             or disable coalescing: ethtool -K %s gro off lro off\n",
					i.Name, i.RxOversize, i.Name)
			}
			if i.TxOversize > 0 {
				// Inside TxDrops, named because the fix is a size. A jumbo
				// forwarded to a port whose backend frame is smaller than the
				// interface mtu (the port's ceiling is what refuses the mtu at
				// commit, so this is the guest side: a vhost-user guest
				// without mergeable receive buffers posts one page per frame).
				fix := "raise the port's frame (restart with the mtu in the config file)"
				if i.Driver == "vhostuser" {
					fix = "the guest must negotiate mergeable RX buffers (mrg_rxbuf=on) or lower its mtu"
				}
				fmt.Printf("  %-10s tx-oversize %d packets larger than the port can send whole\n"+
					"             Fix: %s\n", i.Name, i.TxOversize, fix)
			}
			if x := i.Xsk; xskLost(x) {
				fmt.Printf("  %-10s xsk: rx-dropped %d  rx-ring-full %d  fill-empty %d  rx-invalid %d  tx-invalid %d\n",
					i.Name, x.RxDropped, x.RxRingFull, x.FillEmpty, x.RxInvalid, x.TxInvalid)
				if x.RxDropped > 0 {
					// The kernel's rx_dropped on a copy-mode socket is almost
					// always "packet longer than one UMEM frame". On a generic
					// port that is receive coalescing below it; the daemon turns
					// it off at bind and logs any device it could not change.
					fmt.Printf("             rx-dropped: frames longer than one AF_XDP frame. On a generic-mode\n" +
						"             port (VLAN device) that is GRO/LRO on the device below it:\n" +
						"             ethtool -K <lower device> gro off lro off; see the daemon log\n")
				}
			}
		}
		if s := queuesFailed(ifs); s != "" {
			tw.Flush()
			fmt.Print("\n" + s)
		}
		if s := peerMemoryLost(ifs); s != "" {
			tw.Flush()
			fmt.Print("\n" + s)
		}
		// AF_XDP socket detail, only when an interface was named. The numbers
		// are per-socket behaviour (what the receive and transmit loops do with
		// system calls, and what the kernel rings rejected), which is what you
		// want when ONE port is being investigated and pure noise in a listing
		// of every port.
		if detail {
			for _, i := range ifs {
				x := i.Xsk
				if x == nil {
					continue
				}
				tw.Flush()
				fmt.Printf("\n%s AF_XDP sockets (%d queues, summed):\n", i.Name, i.Queues)
				if x.Polls == 0 {
					// A saturated port never waits: every read is served from
					// the ring, so it pays no receive system calls at all.
					fmt.Printf("  receive   never waited; %d packets read straight from the ring\n", x.Received)
				} else {
					fmt.Printf("  receive   %.1f packets per wait; %d waits, %d packets\n",
						x.PacketsPerPoll(), x.Polls, x.Received)
				}
				if x.Kicks > 0 {
					fmt.Printf("  transmit  %.1f packets per kick; %d kicks, %d skipped (the driver was already awake)\n",
						float64(i.TxPackets)/float64(x.Kicks), x.Kicks, x.KicksSuppressed)
				} else {
					fmt.Printf("  transmit  no kicks issued yet\n")
				}
				fmt.Printf("  rejected  rx-dropped %d  rx-ring-full %d  fill-empty %d  rx-invalid %d  tx-invalid %d\n",
					x.RxDropped, x.RxRingFull, x.FillEmpty, x.RxInvalid, x.TxInvalid)
				if x.Tuning != "" {
					// A host-level NIC setting, not process state: it changes how
					// the kernel schedules receive work for everything on this
					// card, and it is put back when the daemon stops cleanly.
					fmt.Printf("  napi      %s (applied to the NIC; restored when the daemon stops)\n", x.Tuning)
				}
				if p := x.PacketsPerPoll(); x.Polls > 1000 && p > 0 && p < 2 {
					fmt.Println("  Near one packet per wait: the receive loop is paying a system call")
					fmt.Println("  per packet. It wakes for less than is already queued, so raise how")
					fmt.Println("  much each read drains.")
				}
			}
		}
		// GSO passthrough detail (only for interfaces that have seen super-frames).
		gsoShown := false
		for _, i := range ifs {
			if i.GSO == nil {
				continue
			}
			if !gsoShown {
				tw.Flush()
				fmt.Println("\nGSO passthrough:")
				gsoShown = true
			}
			g := i.GSO
			fmt.Printf("  %-10s rx-obj=%d rx-seg=%d  pass-obj=%d pass-bytes=%d  segmented=%d  drop-incompat=%d  alloc-fail=%d  chain-hwm=%d\n",
				i.Name, g.RxObjects, g.RxSegments, g.PassObjects, g.PassBytes, g.Segmented, g.DropIncompatible, g.ChainAllocFail, g.ChainDepthHWM)
		}
		return nil
	case "neighbors":
		ns, err := c.Neighbors(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ns)
		}
		// STATE is what kind of entry it is, ORIGIN is who put it there:
		//   static/config     pinned by the operator, immune to the wire
		//   lcp/kernel        imported by the Linux Control Plane; netlink owns it
		//   reachable/learned learned from ARP or ND, expires
		//   incomplete        a route wants it; resolution has not finished
		//   WORKERS           resolved/holding, across the shared-nothing
		//                     replicas. Anything but n/n means some workers are
		//                     dropping traffic for this next hop while this row
		//                     reads healthy — the merged view shows the
		//                     resolved copy. Blank on a single-worker box.
		multi := false
		for _, n := range ns {
			if n.Workers > 1 || n.Resolved != n.Workers {
				multi = true
				break
			}
		}
		hdr := "IP\tMAC\tINTERFACE\tSTATE\tORIGIN"
		if multi {
			hdr += "\tWORKERS"
		}
		fmt.Fprintln(tw, hdr)
		for _, n := range ns {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s", n.IP, n.MAC, n.Iface, n.State, n.Origin)
			if multi {
				fmt.Fprintf(tw, "\t%d/%d", n.Resolved, n.Workers)
			}
			fmt.Fprintln(tw)
		}
		return nil
	case "workers":
		ws, err := c.Workers(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ws)
		}
		// The QUEUES column appears only when placement is a per-worker
		// property, so single-queue routers keep the narrow table they had.
		queues := false
		for _, w := range ws {
			if len(w.Queues) > 0 {
				queues = true
			}
		}
		if queues {
			fmt.Fprintln(tw, "ID\tCORE\tQUEUES\tRX\tTX\tDROPS\tIDLE")
		} else {
			fmt.Fprintln(tw, "ID\tCORE\tRX\tTX\tDROPS\tIDLE")
		}
		for _, w := range ws {
			if queues {
				fmt.Fprintf(tw, "%d\t%d\t%s\t%d\t%d\t%d\t%s\n", w.ID, w.Core,
					joinOr(w.Queues, "-"), w.RxPackets, w.TxPackets, w.Drops, w.Idle)
				continue
			}
			fmt.Fprintf(tw, "%d\t%d\t%d\t%d\t%d\t%s\n", w.ID, w.Core, w.RxPackets, w.TxPackets, w.Drops, w.Idle)
		}
		return nil
	case "graph":
		g, err := c.Graph(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(g)
		}
		fmt.Fprintln(tw, "NODE\tCALLS\tVECTORS\tVEC/CALL")
		for _, n := range g {
			name := n.Name
			if n.Off {
				// Counters from before a commit took the node out of the path.
				name += " (off)"
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\t%.1f\n", name, n.Calls, n.Vectors, n.VecCall)
		}
		return nil
	case "tables", "vrf", "vrfs":
		ts, err := c.Tables(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ts)
		}
		fmt.Fprintln(tw, "TABLE\tROUTES\tINTERFACES")
		for _, t := range ts {
			fmt.Fprintf(tw, "%s\t%d\t%s\n", t.Name, t.Routes, joinOr(t.Interfaces, "-"))
		}
		return nil
	case "bridge-domains", "bridge-domain", "bd", "l2":
		bds, err := c.BridgeDomains(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(bds)
		}
		if len(bds) == 0 {
			fmt.Println("no bridge domains configured")
			return nil
		}
		for _, bd := range bds {
			fmt.Printf("bridge-domain %s\n", bd.Name)
			fmt.Printf("  members: %s\n", joinOr(bd.Members, "(none)"))
			if bd.BVI != "" {
				fmt.Printf("  bvi:     %s (%s)\n", bd.BVI, bd.BVIMAC)
			}
			if bd.VNI != 0 {
				fmt.Printf("  vxlan:   vni %d, local %s, remotes %s\n", bd.VNI, bd.VXLANLocal, joinOr(bd.VXLANRemotes, "-"))
				if bd.EVPN {
					fmt.Printf("  evpn:    learned %s\n", joinOr(bd.VXLANLearned, "none"))
					// The twin's state, because "learned none" alone cannot
					// distinguish a quiet fabric from a domain with no twin at
					// all -- the control plane being dead looks like peace.
					switch {
					case bd.EVPNTwinUp:
						fmt.Printf("  twin:    %s\n", joinOr(bd.EVPNTwin, "-"))
					case bd.EVPNTwinProblem != "":
						fmt.Printf("  twin:    MISSING - %s\n", bd.EVPNTwinProblem)
					default:
						fmt.Printf("  twin:    MISSING (no Linux Control Plane running?)\n")
					}
					if bd.EVPNRefused > 0 {
						fmt.Printf("  evpn:    %d remote VTEPs REFUSED (per-domain limit reached)\n",
							bd.EVPNRefused)
					}
				}
			}
			if len(bd.MACs) == 0 {
				fmt.Println("  mac-table: (empty)")
			} else {
				fmt.Println("  mac-table:")
				fmt.Fprintln(tw, "\tMAC\tINTERFACE\tTYPE\tAGE")
				for _, m := range bd.MACs {
					typ := "dynamic"
					if m.Static {
						typ = "static"
					}
					// An EVPN station is named by its source, not just marked
					// static: "static" alone does not say whether a route put
					// it there or whether the domain is flooding-and-learning.
					if m.EVPNVTEP != "" {
						typ = "evpn " + m.EVPNVTEP
					}
					fmt.Fprintf(tw, "\t%s\t%s\t%s\t%d\n", m.MAC, m.Iface, typ, m.AgeEp)
				}
				tw.Flush()
			}
		}
		return nil
	case "tunnels", "tunnel", "gre":
		ts, err := c.Tunnels(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ts)
		}
		if len(ts) == 0 {
			fmt.Println("no tunnels configured")
			return nil
		}
		fmt.Fprintln(tw, "NAME\tSOURCE\tDESTINATION\tKEY\tSEQ")
		for _, t := range ts {
			key := "-"
			if t.Key != nil {
				key = fmt.Sprintf("%d", *t.Key)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%t\n", t.Name, t.Source, t.Destination, key, t.Sequence)
		}
		return nil
	case "bonds", "bond":
		bs, err := c.Bonds(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(bs)
		}
		if len(bs) == 0 {
			fmt.Println("no bonds configured")
			return nil
		}
		// LINK is the member's own link. IN-USE is whether the bond sends
		// on it: a member can have its link and carry nothing (LACP has not
		// agreed, or the bond is below min-links).
		fmt.Fprintln(tw, "BOND\tMAC\tMEMBER\tPORT\tLINK\tRX-PKTS\tRX-BYTES\tTX-PKTS\tTX-BYTES\tIN-USE")
		for _, b := range bs {
			for _, m := range b.Members {
				link, use := "down", "no"
				if m.Link {
					link = "up"
				}
				if m.Up {
					use = "yes"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%d\t%d\t%d\t%d\t%s\n", b.Name, b.Mac, m.Name, m.Port, link, m.RxPkts, m.RxBytes, m.TxPkts, m.TxBytes, use)
			}
		}
		tw.Flush()
		for _, b := range bs {
			if b.State != "" && b.State != "up" {
				fmt.Printf("%s is %s\n", b.Name, b.State)
			}
		}
		tw.Flush()
		printBondLACP(os.Stdout, bs)
		return nil
	case "vrrp":
		st, err := c.VRRP(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(st)
		}
		printVRRP(os.Stdout, st)
		return nil
	case "dhcp":
		st, err := c.DHCP(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(st)
		}
		printDHCP(os.Stdout, st)
		return nil
	case "bfd":
		st, err := c.BFD(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(st)
		}
		printBFD(os.Stdout, st, time.Now())
		return nil
	case "policers", "policer":
		ps, err := c.Policers(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ps)
		}
		if len(ps) == 0 {
			fmt.Println("no policers configured")
			return nil
		}
		fmt.Fprintln(tw, "NAME\tKIND\tRATE\tBURST\tCONFORM\tEXCEED")
		for _, p := range ps {
			unit := "bps"
			if p.PPS {
				unit = "pps"
			}
			burst := "-"
			if p.Burst > 0 {
				burst = fmt.Sprintf("%d", p.Burst)
			}
			fmt.Fprintf(tw, "%s\t%s\t%d %s\t%s\t%d\t%d\n", p.Name, p.Kind, p.Rate, unit, burst, p.Conform, p.Exceed)
		}
		return nil
	case "trace":
		tr, err := c.Traces(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(tr)
		}
		if len(tr) == 0 {
			fmt.Println("no packets traced (arm first with: " + prog + " trace [count])")
			return nil
		}
		for i, t := range tr {
			fmt.Printf("Packet %d: %s\n", i+1, strings.Join(t.Path, " → "))
		}
		return nil
	case "nat":
		if pos := positional(rest); len(pos) > 0 && pos[0] == "consistency" {
			res, err := c.NATConsistency(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(res)
			}
			if !res.Checked {
				// Never "ok". A check that did not run is not a clean result,
				// and reporting it as one is the exact defect class this
				// command exists to catch.
				fmt.Println("NOT CHECKED: NAT is not configured on this router")
				return nil
			}
			fmt.Println(natConsistencyText(res))
			if res.Count == 0 {
				return nil
			}
			fmt.Fprintln(tw, "CHECK\tSESSION\tDETAIL")
			for _, v := range res.Violations {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", v.Check, natViolationIndex(v), v.Detail)
			}
			tw.Flush()
			if !natDamaged(res) {
				return nil
			}
			return fmt.Errorf("the NAT session store is inconsistent")
		}
		if pos := positional(rest); len(pos) > 0 && pos[0] == "subscribers" {
			q := url.Values{}
			if len(pos) > 1 {
				q.Set("address", pos[1]) // show nat subscribers <ip>
			}
			fs := flag.NewFlagSet("show nat subscribers", flag.ContinueOnError)
			limit := fs.Int("limit", 0, "maximum subscribers to list")
			if err := fs.Parse(tailFlags(rest)); err == nil && *limit != 0 {
				q.Set("limit", strconv.Itoa(*limit))
			}
			list, err := c.NATSubscribers(ctx, q.Encode())
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(list)
			}
			if l := list.Limits; l != nil {
				fmt.Printf("limits: %d sessions, %d ports per subscriber\n", l.MaxSessions, l.MaxPorts)
			}
			fmt.Fprintln(tw, "SUBSCRIBER\tEXTERNAL\tSESSIONS\tPORTS\tBLOCKS\tIDLE(s)")
			for _, s := range list.Subscribers {
				fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%d\t%d\n",
					s.Address, s.External, s.Sessions, s.Ports, s.Blocks, s.BlockIdleSecs)
			}
			tw.Flush()
			if list.Total > len(list.Subscribers) {
				fmt.Printf("(showing %d of %d subscribers)\n", len(list.Subscribers), list.Total)
			}
			return nil
		}
		if pos := positional(rest); len(pos) > 0 && pos[0] == "pcp" {
			// show nat pcp [<ip>] [statistics]
			if len(pos) > 1 && pos[1] == "statistics" {
				st, err := c.NATPCPStats(ctx)
				if err != nil {
					return err
				}
				if asJSON {
					return printJSON(st)
				}
				if !st.Enabled {
					fmt.Println("PCP is not configured (nat { pcp { ... } })")
					return nil
				}
				fmt.Printf("requests %d, active leases %d, epoch %ds\n", st.Requests, st.Active, st.Epoch)
				group := func(title string, rows []api.PCPCounter) {
					fmt.Fprintf(tw, "%s\t\n", title)
					for _, r := range rows {
						fmt.Fprintf(tw, "  %s\t%d\n", r.Name, r.Count)
					}
				}
				group("REQUESTS BY OPCODE", st.Opcodes)
				group("REPLIES BY RESULT", st.Responses)
				group("DROPPED (no reply)", st.Drops)
				group("REFUSED BY CAUSE", st.Refusals)
				group("LEASES", st.Leases)
				tw.Flush()
				return nil
			}
			q := url.Values{}
			if len(pos) > 1 {
				q.Set("address", pos[1])
			}
			list, err := c.NATPCP(ctx, q.Encode())
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(list)
			}
			if !list.Enabled {
				fmt.Println("PCP is not configured (nat { pcp { ... } })")
				return nil
			}
			fmt.Printf("%d leases, epoch %ds\n", list.Total, list.Epoch)
			fmt.Fprintln(tw, "SUBSCRIBER\tTABLE\tOP\tPROTO\tINTERNAL\tEXTERNAL\tREMOTE\tCLIENT\tLEFT(s)\tCREATED")
			for _, l := range list.Leases {
				table := l.Table
				if table == "" {
					table = "main"
				}
				remote := l.Remote
				if remote == "" {
					remote = "-"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
					l.Subscriber, table, l.Opcode, l.Protocol, l.Internal, l.External, remote, l.Client, l.Remaining, l.Created)
			}
			tw.Flush()
			return nil
		}
		if pos := positional(rest); len(pos) > 0 && pos[0] == "lookup" {
			// show nat lookup <proto> <src[:port]> <dst[:port]> [-table X]
			if len(pos) != 4 {
				return fmt.Errorf("show nat lookup <tcp|udp|icmp> <src[:port]> <dst[:port]> [-table X]")
			}
			fs := flag.NewFlagSet("show nat lookup", flag.ContinueOnError)
			table := fs.String("table", "", "routing table (VRF) the inside host is in")
			if err := fs.Parse(tailFlags(rest)); err != nil {
				return err
			}
			q := url.Values{}
			q.Set("proto", pos[1])
			q.Set("src", pos[2])
			q.Set("dst", pos[3])
			if *table != "" {
				q.Set("table", *table)
			}
			lk, err := c.NATLookup(ctx, q.Encode())
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(lk)
			}
			if lk.Found {
				fmt.Printf("session   %s (%s)\n", lk.Direction, lk.Protocol)
				fmt.Printf("inside    %s\n", lk.Inside)
				fmt.Printf("external  %s\n", lk.External)
				fmt.Printf("remote    %s\n", lk.Remote)
				if lk.State != "" {
					fmt.Printf("state     %s\n", lk.State)
				}
				fmt.Printf("idle      %ds of %ds\n", lk.IdleSec, lk.TimeoutSec)
				fmt.Printf("traffic   %d packets, %d bytes\n", lk.Packets, lk.Bytes)
			} else {
				fmt.Println("no session for this tuple")
				if lk.Inside != "" {
					fmt.Printf("mapping   %s -> %s\n", lk.Inside, lk.External)
				}
			}
			if lk.MaxSessions > 0 || lk.SubSessions > 0 {
				fmt.Printf("subscriber %d/%d sessions, %d/%d ports\n",
					lk.SubSessions, lk.MaxSessions, lk.SubPorts, lk.MaxPorts)
			}
			if lk.Note != "" {
				fmt.Printf("note      %s\n", lk.Note)
			}
			return nil
		}
		// show nat forward <subscriber> / show nat reverse <ip:port> — the
		// deterministic attribution pair. `reverse` is the abuse-desk command:
		// it names the subscriber behind a public address and port by
		// arithmetic, with no log to search and none to have lost.
		if pos := positional(rest); len(pos) == 2 && (pos[0] == "forward" || pos[0] == "reverse") {
			var at api.NATAttribution
			var err error
			if pos[0] == "forward" {
				at, err = c.NATForward(ctx, pos[1])
			} else {
				at, err = c.NATReverse(ctx, pos[1])
			}
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(at)
			}
			if !at.Found {
				fmt.Println(at.Note)
				return nil
			}
			fmt.Printf("subscriber %s\n", at.Subscriber)
			fmt.Printf("external   %s ports %d-%d\n", at.External, at.PortLow, at.PortHigh)
			return nil
		}
		if pos := positional(rest); len(pos) > 0 && pos[0] == "logging" {
			st, err := c.NATLogging(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(st)
			}
			if !st.Enabled {
				fmt.Fprintln(tw, "NAT attribution logging is not configured.")
				fmt.Fprintln(tw, "Add: nat { logging { collector <address>; } }")
				return nil
			}
			fmt.Fprintf(tw, "buffer:\t%d/%d queued, %d emitted, %d DROPPED\n",
				st.Pending, st.Capacity, st.Emitted, st.Dropped)
			if st.BlocksEnabled {
				fmt.Fprintf(tw, "blocks:\t%d live, %d ports each, up to %d per subscriber, %ds hold-down\n",
					st.BlocksLive, st.BlockSize, st.MaxBlocks, st.BlockIdleSecs)
				// The capacity that actually binds. Pool utilization is about
				// ports and reads near zero while this reaches 100%.
				if st.GridCap > 0 {
					slots := st.BlockSize / 64
					if slots < 1 {
						slots = 1
					}
					pct := float64(st.GridUsed) / float64(st.GridCap) * 100
					fmt.Fprintf(tw, "grid:\t%d/%d slots used (%.1f%%), room for about %d more subscribers\n",
						st.GridUsed, st.GridCap, pct, (st.GridCap-st.GridUsed)/slots)
				}
				if st.GridFull > 0 {
					// LOWER, not raise. A bigger block occupies more grid slots
					// and so seats FEWER subscribers; it is the answer to log
					// volume, not to capacity. Getting this backwards here sends
					// a NOC tech to halve the remaining capacity mid-incident.
					fmt.Fprintf(tw, "\t%d allocations REFUSED for want of grid room; add pool addresses or LOWER port-block-size (halving it doubles the seats)\n",
						st.GridFull)
				}
			} else {
				fmt.Fprintln(tw, "blocks:\tnot allocated, so port-block events will be EMPTY;")
				fmt.Fprintln(tw, "\tadd `port-block-size 128;` to a cgnat rule")
			}
			if st.InterimInterval > 0 {
				fmt.Fprintf(tw, "interim:\tlive blocks re-logged every %ds\n", st.InterimInterval)
			} else {
				fmt.Fprintln(tw, "interim:\tOFF, so a lost allocation record is unrecoverable")
			}
			fmt.Fprintf(tw, "ipfix:\tobservation domain %d\n", st.ObservationDomain)
			if st.RateLimited > 0 {
				fmt.Fprintf(tw, "limits:\t%d exhaustion/quota records suppressed by rate limiting\n",
					st.RateLimited)
			}
			fmt.Fprintln(tw, "")
			fmt.Fprintln(tw, "COLLECTOR\tFORMAT\tEVENTS\tVIA\tSENT\tFAILED\tLAST ERROR")
			for _, col := range st.Collectors {
				fmt.Fprintf(tw, "%s:%d\t%s\t%s\t%s\t%d\t%d\t%s\n",
					col.Address, col.Port, col.Format, strings.Join(col.Events, ","),
					col.Transport, col.Sent, col.Failed, col.LastErr)
			}
			return nil
		}
		if pos := positional(rest); len(pos) > 0 && pos[0] == "errors" {
			errs, err := c.NATErrors(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(errs)
			}
			fmt.Fprintln(tw, "REASON\tCOUNT\tMEANING")
			for _, e := range errs {
				fmt.Fprintf(tw, "%s\t%d\t%s\n", e.Reason, e.Count, e.Note)
			}
			return nil
		}
		if len(positional(rest)) > 0 && positional(rest)[0] == "sessions" {
			list, err := c.NATSessions(ctx, natSessionQuery(rest))
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(list)
			}
			fmt.Fprintln(tw, "PROTO\tINSIDE\tREMOTE\tEXTERNAL\tPKTS\tBYTES\tAGE(s)\tRULE")
			for _, s := range list.Sessions {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\n",
					s.Proto, s.Inside, s.Remote, s.External, s.Packets, s.Bytes, s.AgeSec, s.Rule)
			}
			tw.Flush()
			if list.Matched > list.Returned {
				fmt.Printf("(showing %d of %d matching sessions; raise -limit to see more)\n",
					list.Returned, list.Matched)
			}
			return nil
		}
		ns, err := c.NAT(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ns)
		}
		if !ns.Enabled {
			fmt.Println("NAT not configured")
			if !ns.Counted() {
				return nil
			}
		}
		printNATTotals(os.Stdout, ns)
		if ns.Mappings > 0 || ns.Hairpin > 0 || ns.EIFAccepted > 0 {
			fmt.Printf("     %d mappings, %d hairpinned, %d inbound accepted on a mapping\n",
				ns.Mappings, ns.Hairpin, ns.EIFAccepted)
		}
		if ss := ns.Sessions; ss != nil {
			if ns.SessActive > 0 {
				fmt.Printf("     %d tcp, %d udp, %d icmp", ss.TCP, ss.UDP, ss.ICMP)
				if ss.Other > 0 {
					fmt.Printf(", %d other", ss.Other)
				}
				fmt.Println()
			}
			for _, p := range ss.Pools {
				// The percentage is the binding resource. With port blocks in
				// play the grid is nearly always the one that runs out first, so
				// it is printed beside the ports rather than left to be derived:
				// "3% ports" next to "100% blocks" is the whole story, and the
				// ports figure alone is the misleading half.
				if p.BlocksCap > 0 {
					fmt.Printf("POOL %s: %.1f%% used: %d/%d blocks (%.1f%%), %d/%d ports\n",
						p.Address, p.Util*100, p.BlocksUsed, p.BlocksCap, p.BlockUtil*100,
						p.PortsUsed, p.PortsUsed+p.PortsFree)
					continue
				}
				fmt.Printf("POOL %s: %d/%d ports used (%.1f%%)\n",
					p.Address, p.PortsUsed, p.PortsUsed+p.PortsFree, p.Util*100)
			}
		}
		if t := ns.Timeouts; t != nil {
			fmt.Printf("timeouts: tcp-established %ds, udp %ds, icmp %ds\n",
				t.TCPEstablished, t.UDP, t.ICMP)
			if t.TCPTransitory > 0 || t.TCPClosed > 0 {
				fmt.Printf("          tcp-transitory %ds, tcp-closed %ds\n",
					t.TCPTransitory, t.TCPClosed)
			}
		}
		if d := ns.Deterministic; d != nil {
			fmt.Printf("deterministic: %d subscribers over %d addresses, %d per address, %d ports each\n",
				d.Subscribers, d.Addresses, d.BlocksPerAddr, d.PortsPerSub)
			fmt.Println("               `show nat reverse <ip:port>` names the subscriber; no logs needed")
		}
		fmt.Fprintln(tw, "RULE\tKIND\tHITS\tBYTES")
		for _, r := range ns.Rules {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\n", r.Name, r.Kind, r.Hits, r.Bytes)
		}
		return nil
	case "flows":
		return showFlows(ctx, c, rest, asJSON)
	case "session-tables", "sessions":
		st, err := c.SessionTables(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(st)
		}
		renderSessionTables(os.Stdout, st)
		return nil
	case "applications", "apps":
		return showApplications(ctx, c, rest, asJSON)
	case "dpi":
		return showDPI(ctx, c, asJSON)
	case "geoip", "geo":
		return showGeoIP(ctx, c, rest, asJSON)
	case "traffic":
		return showTraffic(ctx, c, rest, asJSON)
	case "acl":
		as, err := c.ACL(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(as)
		}
		if !as.Enabled {
			fmt.Println("ACL not configured")
			return nil
		}
		if len(as.Attachments) > 0 {
			fmt.Fprintln(tw, "INTERFACE\tINGRESS\tEGRESS")
			for _, a := range as.Attachments {
				fmt.Fprintf(tw, "%s\t%s\t%s\n", a.Interface,
					joinOr(a.Ingress, "-"), joinOr(a.Egress, "-"))
			}
			tw.Flush()
			fmt.Println()
		}
		fmt.Printf("implicit denies: %d\n", as.Denies)
		fmt.Fprintln(tw, "FILTER\tTERM\tMATCH\tACTION\tHITS\tBYTES")
		for _, f := range as.Filters {
			for _, t := range f.Terms {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\n", f.Name, t.Name, t.Match, t.Action, t.Hits, t.Bytes)
			}
			if f.DefaultAction != "" {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t-\n", f.Name, "(default)", "-", f.DefaultAction, f.DefaultHits)
			}
		}
		if len(as.Policers) > 0 {
			tw.Flush()
			fmt.Fprintln(tw, "\nRATE-LIMITER\tCONFORM\tEXCEED")
			for _, p := range as.Policers {
				fmt.Fprintf(tw, "%s\t%d\t%d\n", p.Name, p.Conform, p.Exceed)
			}
		}
		if len(as.Counters) > 0 {
			tw.Flush()
			fmt.Fprintln(tw, "\nCOUNTER\tPACKETS\tBYTES")
			for _, c := range as.Counters {
				fmt.Fprintf(tw, "%s\t%d\t%d\n", c.Name, c.Packets, c.Bytes)
			}
		}
		if as.Rejects > 0 {
			tw.Flush()
			fmt.Printf("\nrejected: %d\n", as.Rejects)
		}
		return nil
	case "loadbalancer", "lb":
		if len(positional(rest)) > 0 && positional(rest)[0] == "agents" {
			ags, err := c.LBAgents(ctx)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(ags)
			}
			if len(ags) == 0 {
				fmt.Println("no load-balancer health agents registered")
				return nil
			}
			fmt.Fprintln(tw, "AGENT\tBACKENDS\tTTL(s)\tEXPIRES")
			for _, a := range ags {
				fmt.Fprintf(tw, "%s\t%d\t%d\t%s\n", a.Name, a.Backends, a.TTLSeconds, orDash(a.ExpiresAt))
			}
			return nil
		}
		ls, err := c.LB(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ls)
		}
		if !ls.Enabled {
			fmt.Println("load balancer not configured")
			return nil
		}
		for _, v := range ls.VIPs {
			name := ""
			if v.Name != "" {
				name = v.Name + "  "
			}
			fmt.Printf("VIP %s%s:%d/%s  mode %s\n", name, v.Address, v.Port, v.Protocol, v.Mode)
			fmt.Fprintln(tw, "  BACKEND\tWEIGHT\tPACKETS\tBYTES")
			for _, b := range v.Backends {
				weight := fmt.Sprintf("%d", b.Weight)
				if b.Drained {
					weight = "0 (drained)"
				}
				fmt.Fprintf(tw, "  %s\t%s\t%d\t%d\n", b.Address, weight, b.Packets, b.Bytes)
			}
			tw.Flush()
			fmt.Println()
		}
		return nil
	case "forwarding", "forwarding-group", "forwarding-groups":
		fs, err := c.Forwarding(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(fs)
		}
		if !fs.Enabled {
			fmt.Println("intent-based forwarding not configured")
			return nil
		}
		want := ""
		if p := positional(rest); len(p) > 0 {
			want = p[0]
		}
		// A name that matches nothing used to print an empty page and exit 0,
		// which reads as "this group is fine".
		if want != "" {
			found := false
			for _, g := range fs.Groups {
				found = found || g.Name == want
			}
			if !found {
				return fmt.Errorf("no forwarding group %q", want)
			}
		}
		for _, g := range fs.Groups {
			if want != "" && g.Name != want {
				continue
			}
			fmt.Printf("group %s  table %s  fallback %s  decisions %d  fallbacks %d  drops %d",
				g.Name, g.Table, g.Fallback, g.Decisions, g.Fallbacks, g.Drops)
			// The provenance feed's freshness belongs to the group header, not
			// to a member column: it is a property of the FEED. A member is not
			// unhealthy because the feed hiccupped.
			for _, m := range g.Members {
				if m.EligBound && m.EligState != "" {
					fmt.Printf("  bgp-eligibility %s", m.EligState)
					// Name the source: "stale" is fixed in a different place
					// depending on whether it is the embedded speaker or a
					// feed from another daemon.
					if g.EligSource == "bmp" {
						fmt.Printf(" (bmp)")
					}
					break
				}
			}
			if g.UntrackedPackets > 0 {
				fmt.Printf("  untracked-pkts %d", g.UntrackedPackets)
			}
			fmt.Println()
			// The v6 share column appears only for a group that carries IPv6,
			// so an IPv4-only router prints the table it always did. Keyed on
			// whether a member has an IPv6 TARGET rather than on a non-zero
			// share, or the column vanished exactly when a v6 member went down
			// — the moment it is needed to explain why v6 is falling back.
			anyV6 := false
			for _, m := range g.Members {
				if m.Buckets6 > 0 || m.Interface != "" {
					anyV6 = true
					continue
				}
				if a, err := netip.ParseAddr(m.NextHop); err == nil && a.Is6() {
					anyV6 = true
				}
			}
			// ELIGIBLE is the AGGREGATE answer over the whole table — it does
			// not, and must not look like it does, answer "can this member
			// carry destination X". `explain forwarding <dst>` answers that,
			// using the same table and the same selection the datapath uses.
			anyElig := false
			for _, m := range g.Members {
				anyElig = anyElig || m.EligBound
			}
			hdr := "  MEMBER\tVIA\tWEIGHT\tADMIN\tHEALTH\tSTATE\tSHARE"
			if anyV6 {
				hdr += "\tSHARE-V6"
			}
			if anyElig {
				hdr += "\tELIGIBLE"
				// A member's eligibility is per family, and a v6 member's IPv4
				// coverage is always "none" — printing that in a single column
				// reads as "this member has no paths" when it has all of them.
				if anyV6 {
					hdr += "\tELIGIBLE-V6"
				}
				hdr += "\tBINDING\tBGP-PEER"
			}
			fmt.Fprintln(tw, hdr+"\tPACKETS\tBYTES\tREASON")
			for _, m := range g.Members {
				via := m.NextHop
				if via == "" {
					via = m.Interface
				}
				row := fmt.Sprintf("  %s\t%s\t%d\t%s\t%s\t%s\t%s",
					m.Name, via, m.Weight, m.Admin, m.Health, m.State,
					sharePct(m.SharePct, m.Buckets))
				if anyV6 {
					row += "\t" + sharePct(m.SharePct6, m.Buckets6)
				}
				if anyElig {
					// VIA is where packets go; BGP-PEER is whose routes make
					// this member eligible to send them there. They are
					// different questions and are shown as different columns.
					cov, cov6, bind, peer := m.Coverage, m.Coverage6, m.EligBinding, m.EligPeer
					if !m.EligBound {
						cov, cov6, bind, peer = "unbound", "unbound", "-", "-"
					}
					// A member that cannot carry a family has no answer in it.
					v4ok, v6ok := memberFamilies(m)
					if !v4ok {
						cov = "-"
					}
					if !v6ok {
						cov6 = "-"
					}
					row += "\t" + cov
					if anyV6 {
						row += "\t" + cov6
					}
					row += "\t" + bind + "\t" + peer
				}
				fmt.Fprintf(tw, "%s\t%d\t%d\t%s\n", row, m.Packets, m.Bytes, fwdReason(m))
			}
			tw.Flush()
			fmt.Println()
		}
		if want == "" && len(fs.Terms) > 0 {
			// FLOWS means flows. Packets steered with no flow behind them get
			// their own column, and only when there are any.
			anyUntracked := false
			for _, t := range fs.Terms {
				anyUntracked = anyUntracked || t.UntrackedPackets > 0
			}
			thdr := "POLICY\tTERM\tMATCH\tFORWARD\tFLOWS"
			if anyUntracked {
				thdr += "\tUNTRACKED-PKTS"
			}
			fmt.Fprintln(tw, thdr)
			for _, t := range fs.Terms {
				fwd := t.Group
				if fwd == "" {
					fwd = "fib"
				}
				row := fmt.Sprintf("%s\t%s\t%s\t%s\t%d", t.Policy, t.Term, t.Match, fwd, t.Hits)
				if anyUntracked {
					row += fmt.Sprintf("\t%d", t.UntrackedPackets)
				}
				fmt.Fprintln(tw, row)
			}
			tw.Flush()
			fmt.Println()
			if len(fs.Attachments) > 0 {
				fmt.Fprintln(tw, "INTERFACE\tPOLICY")
				names := make([]string, 0, len(fs.Attachments))
				for k := range fs.Attachments {
					names = append(names, k)
				}
				sort.Strings(names)
				for _, k := range names {
					fmt.Fprintf(tw, "%s\t%s\n", k, fs.Attachments[k])
				}
				tw.Flush()
				fmt.Println()
			}
			fmt.Printf("flows re-decided: %d   re-steered by application: %d   dropped with no eligible member: %d\n",
				fs.Redecided, fs.AppResteered, fs.NoMember)
			if fs.AppRewalks > 0 {
				// Say why the per-term FLOWS column can add up to more than the
				// number of flows, rather than leaving an operator to work it
				// out from two numbers that look like they should agree.
				//
				// The excess is the number of RE-WALKS, not of re-steers: every
				// flow on an application-aware policy walks the policy a second
				// time once its application is known, and counts a term hit
				// again -- whether or not the answer changed.
				fmt.Printf("  (every flow re-walks the policy once its application is known, "+
					"counting a term a second time, so per-term FLOWS exceeds unique flows "+
					"by %d; %d of those re-walks actually moved the flow)\n",
					fs.AppRewalks, fs.AppResteered)
			}
		}
		return nil
	case "bgp":
		// `show bgp neighbor <ip> received|advertised` — handled first so it works
		// with -json (the list's -json return further down must not intercept it).
		if len(rest) >= 3 && rest[0] == "neighbor" &&
			(rest[2] == "received" || rest[2] == "received-routes" ||
				rest[2] == "advertised" || rest[2] == "advertised-routes") {
			ip := rest[1]
			advertised := rest[2] == "advertised" || rest[2] == "advertised-routes"
			pr, err := c.BGPPeerRoutes(ctx, ip, advertised)
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(pr)
			}
			fmt.Printf("%s routes for %s (%d)\n", pr.Direction, pr.Neighbor, len(pr.Routes))
			if len(pr.Routes) == 0 {
				return nil
			}
			fmt.Fprintln(tw, "PREFIX\tNEXT-HOP\tAS-PATH\tLOCAL-PREF")
			for _, r := range pr.Routes {
				lp := ""
				if r.LocalPref > 0 {
					lp = fmt.Sprintf("%d", r.LocalPref)
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.Prefix, r.NextHop, r.ASPath, lp)
			}
			return nil
		}
		// `show bgp neighbor <ip> filters` — the chain the speaker is RUNNING,
		// read back from the speaker. `show config` says what was asked for;
		// this says what is enforcing, and an operator gets to compare them.
		if len(rest) >= 3 && rest[0] == "neighbor" && (rest[2] == "filters" || rest[2] == "filter") {
			nf, err := c.BGPPeerFilters(ctx, rest[1])
			if err != nil {
				return err
			}
			if asJSON {
				return printJSON(nf)
			}
			printBGPNeighborFilters(tw, nf)
			return nil
		}
		bs, err := c.BGP(ctx)
		if err != nil {
			return err
		}
		// `show bgp neighbor <ip>` — detail for one peer.
		if len(rest) >= 2 && rest[0] == "neighbor" {
			ip := rest[1]
			for _, n := range bs.Neighbors {
				if n.Address != ip {
					continue
				}
				if asJSON {
					return printJSON(n)
				}
				bgpNeighborDetail(tw, bs, n)
				return nil
			}
			return fmt.Errorf("no bgp neighbor %q", ip)
		}
		// `show bgp` / `show bgp neighbors` — the peer list.
		if asJSON {
			return printJSON(bs)
		}
		if !bs.Enabled {
			fmt.Println("bgp not configured")
			return nil
		}
		fmt.Printf("local-as %d  router-id %s  sources %s\n", bs.LocalAS, bs.RouterID, bs.Sources)
		printBGPFilterHealth(bs)
		printBGPServers(bs)
		if len(bs.Neighbors) == 0 {
			fmt.Println("no neighbors configured")
			return nil
		}
		fmt.Fprintln(tw, "NEIGHBOR\tPEER-AS\tTABLE\tSTATE\tUPTIME\tRECEIVED\tACCEPTED\tMSG-RX/TX")
		for _, n := range bs.Neighbors {
			table := n.Table
			if table == "" {
				table = "main"
			}
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%d\t%d\t%d/%d\n",
				n.Address, n.PeerAS, table, bgpStateStr(n), uptimeStr(n.UptimeSecs),
				n.Received, n.Accepted, n.MsgRcvd, n.MsgSent)
		}
		return nil
	case "web":
		ws, err := c.Web(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ws)
		}
		if !ws.Configured {
			fmt.Println("status page not configured (system { web { listen ...; allow [ ... ]; } } or -web)")
		} else if ws.Error != "" {
			fmt.Printf("status page configured on %s but NOT LISTENING: %s\n", ws.Listen, ws.Error)
			fmt.Println("  the bind is retried on the next commit")
		} else {
			allow := "  allow " + strings.Join(ws.Allow, ", ")
			if len(ws.Allow) == 0 {
				allow = "  (loopback: only loopback clients are served)"
			}
			fmt.Printf("status page on http://%s/%s\n", ws.Listen, allow)
		}
		fmt.Printf("requests %d  rejected %d", ws.Requests, ws.Rejected)
		if ws.Rejected > 0 {
			fmt.Print("  (403: the client's address is not in `allow`)")
		}
		fmt.Println()
		switch {
		case !ws.Metrics.Configured:
			fmt.Println("metrics not configured (system { metrics { port ...; } } or -metrics)")
		case ws.Metrics.Error != "":
			fmt.Printf("metrics configured on %s but NOT LISTENING: %s\n", ws.Metrics.Listen, ws.Metrics.Error)
		default:
			fmt.Printf("metrics on http://%s/metrics\n", ws.Metrics.Listen)
		}
		return nil
	case "rates":
		var iface, window string
		for _, a := range rest {
			switch {
			case a == "-window" || a == "--window":
				window = "?" // the next token
			case window == "?":
				window = a
			case iface == "":
				iface = a
			default:
				return fmt.Errorf("show rates: unexpected argument %q", a)
			}
		}
		if window == "?" {
			return errors.New("show rates: -window needs a duration (10m, 1h, 24h)")
		}
		rs, err := c.Rates(ctx, window, iface)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(rs)
		}
		return printRates(rs, iface)
	case "bmp":
		bm, err := c.BMP(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(bm)
		}
		if !bm.Configured {
			fmt.Println("bmp not configured (routing { bmp { listen ...; } })")
			return nil
		}
		if bm.Error != "" {
			// Configured and NOT running. Printing "not configured" here sent
			// an operator to re-read a block that was already correct, while
			// every gated group sat in its fallback.
			fmt.Printf("bmp configured on %s (table %s) but NOT LISTENING: %s\n",
				bm.Listen, bm.Table, bm.Error)
			fmt.Println("  the bind is retried every 5s; groups with bgp-eligibility " +
				"are applying their fallback until it succeeds")
			return nil
		}
		conn := "no feed connected"
		if bm.Connected {
			conn = "feed connected"
		}
		// The feed's freshness and the sessions' state are printed as two
		// separate things because they ARE two separate things: these sessions
		// belong to another daemon, and they can all be up while this feed is
		// stale.
		allow := "  allow " + strings.Join(bm.Allow, ", ")
		if len(bm.Allow) == 0 {
			// Not "allow anyone": the commit refuses an empty list off
			// loopback, so this can only be a loopback listener.
			allow = "  (loopback: the OS is the allow list)"
		}
		fmt.Printf("listening on %s  table %s  %s%s\n", bm.Listen, bm.Table, conn, allow)
		fmt.Printf("provenance %s  (the freshness of the eligibility data, not of the sessions below)\n", bm.State)
		fmt.Printf("connects %d  disconnects %d  messages %d  routes %d  peer-up %d  peer-down %d\n",
			bm.Connects, bm.Disconnects, bm.Messages, bm.Routes, bm.PeerUps, bm.PeerDowns)
		if bm.PrePolicyEmpty > 0 {
			fmt.Printf("pre-policy end-of-rib markers %d  (benign: a sender emits these whatever its monitor mode)\n",
				bm.PrePolicyEmpty)
		}
		if bm.PrePolicy > 0 {
			fmt.Printf("WARNING: %d pre-policy route monitoring messages ignored; eligibility needs\n", bm.PrePolicy)
			fmt.Println("  what this router ACCEPTED, so the sender needs `bmp monitor ... post-policy`")
		}
		if bm.Unbound > 0 {
			fmt.Printf("unbound-peer messages %d  (peers no forwarding member is bound to)\n", bm.Unbound)
		}
		if bm.Rejected > 0 {
			// Deliberately loud. BMP has no authentication, so the allow list
			// is the only thing standing between a stranger and this router's
			// idea of which uplinks hold a path to a destination.
			fmt.Printf("rejected %d  (connections closed unread: the sender's address is not in `allow`)\n",
				bm.Rejected)
		}
		if bm.IdleDrops > 0 {
			fmt.Printf("idle drops %d  (connections that never produced a complete view)\n", bm.IdleDrops)
		}
		if bm.PeersDropped > 0 {
			fmt.Printf("peers dropped %d  (the per-peer table is full)\n", bm.PeersDropped)
		}
		if bm.ParseErrors > 0 {
			fmt.Printf("parse errors %d  last: %s\n", bm.ParseErrors, bm.LastError)
		}
		if len(bm.Peers) == 0 {
			fmt.Println("no peers reported yet")
			return nil
		}
		fmt.Fprintln(tw, "PEER	SESSION	SINCE	BOUND")
		for _, p := range bm.Peers {
			state := "down"
			if p.Up {
				state = "up"
			}
			if p.Stale {
				state += " (last seen)"
			}
			bound := "-"
			if p.Bound {
				bound = "yes"
			}
			fmt.Fprintf(tw, "%s	%s	%s	%s\n", p.Peer, state, p.Since, bound)
		}
		return nil
	case "kubernetes", "k8s":
		ks, err := c.Kubernetes(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ks)
		}
		if !ks.Enabled {
			fmt.Println("kubernetes subsystem not enabled (start teraplane with -kubeconfig)")
			return nil
		}
		conn := "disconnected"
		if ks.Connected {
			conn = "connected"
		}
		fmt.Printf("node %s  apiserver %s  pods %d  last-sync %ds ago\n", ks.Node, conn, ks.Pods, ks.LastSyncSecs)
		if len(ks.Pods_) == 0 {
			return nil
		}
		fmt.Fprintln(tw, "POD-IP\tNAMESPACE\tNAME\tSERVICE-ACCOUNT")
		for _, p := range ks.Pods_ {
			sa := p.ServiceAccount
			if sa == "" {
				sa = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.IP, p.Namespace, p.Name, sa)
		}
		return nil
	case "wireguard", "wg":
		wl, err := c.Wireguard(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(wl)
		}
		if len(wl.Interfaces) == 0 {
			fmt.Println("no wireguard interfaces configured")
			return nil
		}
		for _, w := range wl.Interfaces {
			listen := w.ListenAddress
			if w.ListenAddress6 != "" {
				if listen != "" {
					listen += ","
				}
				listen += w.ListenAddress6
			}
			fmt.Printf("%s  listen %s:%d  public-key %s\n", w.Interface, listen, w.ListenPort, w.PublicKey)
			fmt.Printf("  rx %d pkts / %d bytes    tx %d pkts / %d bytes",
				w.RxPackets, w.RxBytes, w.TxPackets, w.TxBytes)
			if w.RxDrops > 0 {
				fmt.Printf("    rx-drops %d", w.RxDrops)
			}
			if w.TxDrops > 0 {
				fmt.Printf("    tx-drops %d", w.TxDrops)
			}
			if w.TxUndeliverable > 0 {
				fmt.Printf("    tx-undeliverable %d", w.TxUndeliverable)
			}
			fmt.Println()
			fmt.Printf("  outer rx %d / tx %d", w.OuterRx, w.OuterTx)
			if w.OuterRxDrops > 0 {
				fmt.Printf("    outer-rx-drops %d", w.OuterRxDrops)
			}
			if w.OuterTxErrs > 0 {
				fmt.Printf("    outer-tx-errs %d", w.OuterTxErrs)
			}
			if w.OuterRxShards > 1 {
				fmt.Printf("    outer-rx-readers %d", w.OuterRxShards)
			}
			// Only when non-zero: eviction is a saturated-queue behaviour, so
			// a number here at all is the signal.
			if w.OuterRxEvicted > 0 {
				fmt.Printf("    outer-rx-evicted %d", w.OuterRxEvicted)
			}
			fmt.Println()
			if w.FastPathDecrypted > 0 || w.FastPathPunted > 0 {
				fmt.Printf("  fastpath inline %d / punted %d", w.FastPathDecrypted, w.FastPathPunted)
				if w.FastPathFailed > 0 {
					fmt.Printf(" / failed %d", w.FastPathFailed)
				}
				if w.FastPathReplayed > 0 {
					fmt.Printf(" / replayed %d", w.FastPathReplayed)
				}
				// Non-zero means a peer used an inner source address it is not
				// allowed to speak for. Worth seeing every time.
				if w.FastPathUnallowed > 0 {
					fmt.Printf(" / source-not-allowed %d", w.FastPathUnallowed)
				}
				fmt.Println()
			}
			if w.TxFastPathEncrypted > 0 || w.TxFastPathPunted > 0 ||
				w.TxFastPathSendErr > 0 || w.TxFastPathNoDevice > 0 {
				fmt.Printf("  fastpath-tx inline %d / punted %d", w.TxFastPathEncrypted, w.TxFastPathPunted)
				if w.TxFastPathNoRoute > 0 {
					fmt.Printf(" / no-route %d", w.TxFastPathNoRoute)
				}
				if w.TxFastPathNoSession > 0 {
					fmt.Printf(" / no-session %d", w.TxFastPathNoSession)
				}
				if w.TxFastPathNonceExhausted > 0 {
					fmt.Printf(" / nonce-exhausted %d", w.TxFastPathNonceExhausted)
				}
				if w.TxFastPathSendErr > 0 {
					fmt.Printf(" / send-err %d", w.TxFastPathSendErr)
				}
				if w.TxFastPathNoDevice > 0 {
					fmt.Printf(" / no-device %d", w.TxFastPathNoDevice)
				}
				fmt.Println()
			}
			if w.LastError != "" {
				fmt.Printf("  last error: %s\n", w.LastError)
			}
			if len(w.Peers) > 0 {
				// A local tabwriter per interface, flushed before the next
				// unbuffered Printf (the show tailscale lesson: one long-lived
				// tabwriter reorders output).
				ptw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
				fmt.Fprintln(ptw, "  PEER\tENDPOINT\tHANDSHAKE\tRX\tTX\tALLOWED-IPS")
				for _, p := range w.Peers {
					name := p.Name
					if name == "" {
						name = "(removed)" // still draining on the device
					}
					ep := p.Endpoint
					if ep == "" {
						ep = "-" // no endpoint reported (every peer has a configured one, so this is the device not yet carrying it)
					}
					hs := "never"
					if p.LastHandshake != "" {
						if ts, err := time.Parse(time.RFC3339, p.LastHandshake); err == nil {
							hs = fmt.Sprintf("%s ago", time.Since(ts).Round(time.Second))
						}
					}
					allowed := strings.Join(p.AllowedIPs, ",")
					if allowed == "" {
						allowed = "-"
					}
					fmt.Fprintf(ptw, "  %s\t%s\t%s\t%d B\t%d B\t%s\n",
						name, ep, hs, p.RxBytes, p.TxBytes, allowed)
				}
				ptw.Flush()
			}
		}
		return nil
	case "tailscale", "ts":
		tl, err := c.Tailscale(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(tl)
		}
		if len(tl.Interfaces) == 0 {
			fmt.Println("no tailscale interfaces configured")
			return nil
		}
		for _, t := range tl.Interfaces {
			state := "offline"
			if t.Online {
				state = "online"
			}
			addrs := strings.Join(t.Addresses, ",")
			if addrs == "" {
				addrs = "(not yet assigned)"
			}
			fmt.Printf("%s  %s  hostname %s  address %s\n", t.Interface, state, t.Hostname, addrs)
			if len(t.AdvertiseRoutes) > 0 {
				fmt.Printf("  advertising %s\n", strings.Join(t.AdvertiseRoutes, " "))
			}
			if t.AdvertiseExitNode {
				fmt.Println("  advertising exit node")
			}
			if t.StateDir != "" {
				fmt.Printf("  state %s\n", t.StateDir)
			}
			if t.Transport != "" {
				fmt.Printf("  transport %s", t.Transport)
				if t.Transport == "dataplane" {
					fmt.Printf("    outer rx %d / tx %d", t.OuterRx, t.OuterTx)
					if t.OuterRxDrops > 0 {
						fmt.Printf("    outer-rx-drops %d", t.OuterRxDrops)
					}
					if t.OuterTxErrs > 0 {
						fmt.Printf("    outer-tx-errs %d", t.OuterTxErrs)
					}
					if t.OuterRxShards > 1 {
						fmt.Printf("    outer-rx-readers %d", t.OuterRxShards)
					}
					// Packets this transport refused before the dataplane was
					// asked, so the gap between the encrypt counter and
					// "outer tx" stays attributable.
					if n := t.OuterTxRefClosed + t.OuterTxRefGeneve + t.OuterTxRefFamily; n > 0 {
						fmt.Printf("\n  outer-tx-refused %d", n)
						if t.OuterTxRefGeneve > 0 {
							fmt.Printf(" / geneve %d", t.OuterTxRefGeneve)
						}
						if t.OuterTxRefFamily > 0 {
							fmt.Printf(" / family %d", t.OuterTxRefFamily)
						}
						if t.OuterTxRefClosed > 0 {
							fmt.Printf(" / closed %d", t.OuterTxRefClosed)
						}
					}
					if t.FastPathDecrypted > 0 || t.FastPathPunted > 0 {
						fmt.Printf("\n  fastpath inline %d / punted %d", t.FastPathDecrypted, t.FastPathPunted)
						if t.FastPathFailed > 0 {
							fmt.Printf(" / failed %d", t.FastPathFailed)
						}
						if t.FastPathReplayed > 0 {
							fmt.Printf(" / replayed %d", t.FastPathReplayed)
						}
						// Non-zero means a peer sent an inner source address it is
						// not allowed to use (or a malformed header). Worth seeing.
						if t.FastPathUnallowed > 0 {
							fmt.Printf(" / source-not-allowed %d", t.FastPathUnallowed)
						}
					}
					// The ENCRYPT side. Printed on its own line and only when the
					// experiment has done something, so a router running the
					// default (slow) send path looks exactly as it always did.
					// Deliberately triggered by ANY of the counters, not just
					// encrypted/punted: a fast path failing every send moved
					// only send-err, and the old condition printed nothing at
					// all -- the exact silent failure this line exists to catch.
					if t.TxFastPathEncrypted > 0 || t.TxFastPathPunted > 0 ||
						t.TxFastPathSendErr > 0 || t.TxFastPathNoDevice > 0 {
						fmt.Printf("\n  fastpath-tx inline %d / punted %d", t.TxFastPathEncrypted, t.TxFastPathPunted)
						// Each reason implies a different fix, so name them
						// rather than collapsing into one "punted" number:
						// no-route is a routing/netmap problem, no-session means
						// rekey is pending, nonce-exhausted means the session
						// must rekey before it can send at all, and send-err is
						// the endpoint being unavailable.
						if t.TxFastPathNoRoute > 0 {
							fmt.Printf(" / no-route %d", t.TxFastPathNoRoute)
						}
						if t.TxFastPathNoSession > 0 {
							fmt.Printf(" / no-session %d", t.TxFastPathNoSession)
						}
						if t.TxFastPathNonceExhausted > 0 {
							fmt.Printf(" / nonce-exhausted %d", t.TxFastPathNonceExhausted)
						}
						if t.TxFastPathSendErr > 0 {
							fmt.Printf(" / send-err %d", t.TxFastPathSendErr)
						}
						// No handshake has completed, so there is no routing
						// table yet. Distinct from every other reason: nothing
						// is wrong with the packet, the session does not exist.
						if t.TxFastPathNoDevice > 0 {
							fmt.Printf(" / no-device %d", t.TxFastPathNoDevice)
						}
					}
				}
				fmt.Println()
			}
			fmt.Printf("  rx %d pkts / %d bytes    tx %d pkts / %d bytes",
				t.RxPackets, t.RxBytes, t.TxPackets, t.TxBytes)
			if t.RxDrops > 0 {
				fmt.Printf("    rx-drops %d", t.RxDrops)
			}
			if t.TxDrops > 0 {
				fmt.Printf("    tx-drops %d", t.TxDrops)
			}
			if t.TxUndeliverable > 0 {
				fmt.Printf("    tx-undeliverable %d", t.TxUndeliverable)
			}
			fmt.Println()
			if t.LastError != "" {
				fmt.Printf("  last error: %s\n", t.LastError)
			}
			if len(t.Peers) > 0 {
				// A local tabwriter per interface, flushed before the next
				// unbuffered Printf: mixing one long-lived tabwriter with
				// direct prints reordered the output (tables printed at exit).
				ptw := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
				fmt.Fprintln(ptw, "  PEER\tADDRESSES\tROUTES\tSTATE")
				for _, p := range t.Peers {
					st := "offline"
					if p.Online {
						st = "online"
					}
					rts := strings.Join(p.Routes, ",")
					if rts == "" {
						rts = "-"
					}
					fmt.Fprintf(ptw, "  %s\t%s\t%s\t%s\n", p.Name,
						strings.Join(p.Addresses, ","), rts, st)
				}
				ptw.Flush()
			}
		}
		return nil
	case "mpls":
		ms, err := c.MPLS(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(ms)
		}
		if !ms.Enabled {
			fmt.Println("mpls not configured")
			return nil
		}
		if len(ms.Interfaces) > 0 {
			fmt.Printf("interfaces: %s\n", strings.Join(ms.Interfaces, ", "))
		}
		fmt.Printf("switched %d pkts / %d bytes, imposed %d / %d, disposed %d / %d\n",
			ms.Switched, ms.SwitchedBytes, ms.Imposed, ms.ImposedBytes, ms.Disposed, ms.DisposedBytes)
		if len(ms.Labels) > 0 {
			fmt.Fprintln(tw, "LABEL\tOP\tOUT\tPAYLOAD\tTABLE\tSOURCE\tPKTS\tBYTES")
			for _, l := range ms.Labels {
				out := "-"
				if len(l.Out) > 0 {
					parts := make([]string, len(l.Out))
					for i, o := range l.Out {
						parts[i] = strconv.FormatUint(uint64(o), 10)
					}
					out = strings.Join(parts, " ")
				}
				payload := l.Payload
				if payload == "" {
					payload = "-" // swap/php: no payload family to report
				}
				table := l.Table
				if table == "" {
					table = "-"
				}
				src := l.Source
				if l.Shadowed {
					src += " (shadowed)"
				}
				fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%d\t%d\n",
					l.Label, l.Op, out, payload, table, src, l.Pkts, l.Bytes)
			}
		}
		return nil
	case "linux-cp", "linuxcp":
		lc, err := c.LinuxCP(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(lc)
		}
		if !lc.Enabled {
			fmt.Println("linux control plane not configured")
			return nil
		}
		fmt.Fprintln(tw, "INTERFACE\tHOST-IF\tTABLE\tSTATE\tROUTES\tNEIGHBORS")
		for _, p := range lc.Pairs {
			table := p.Table
			if table == "" {
				table = "main"
			}
			state := "down"
			if p.Up {
				state = "up"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\n",
				p.Interface, p.HostIf, table, state, p.Routes, p.Neighbors)
		}
		return nil
	case "counters":
		cs, err := c.Counters(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return printJSON(cs)
		}
		fmt.Fprintf(tw, "rx\t%d pkts\t%d bytes\n", cs.RxPackets, cs.RxBytes)
		fmt.Fprintf(tw, "tx\t%d pkts\t%d bytes\n", cs.TxPackets, cs.TxBytes)
		for _, k := range sortedCounterKeys(cs.Drops) {
			fmt.Fprintf(tw, "drop %s\t%d\t\n", k, cs.Drops[k])
		}
		if ic := cs.Icmp; ic != nil {
			if ic.TimeExceeded > 0 {
				fmt.Fprintf(tw, "icmp-gen time-exceeded\t%d\t\n", ic.TimeExceeded)
			}
			if ic.PacketTooBig > 0 {
				fmt.Fprintf(tw, "icmp-gen packet-too-big\t%d\t\n", ic.PacketTooBig)
			}
		}
		if rs := cs.Resolver; rs != nil {
			for _, c := range []struct {
				name string
				n    uint64
			}{
				{"arp requests-sent", rs.ArpRequestsSent},
				{"arp replies-sent", rs.ArpRepliesSent},
				{"arp replies-learned", rs.ArpRepliesLearned},
				{"arp requests-learned", rs.ArpRequestsLearned},
				{"arp gratuitous", rs.ArpGratuitous},
				{"arp not-for-us", rs.ArpNotForUs},
				{"arp malformed", rs.ArpMalformed},
				{"arp learn-refused", rs.ArpLearnRefused},
				{"arp pin-overruled", rs.ArpPinOverruled},
				{"arp address-conflict", rs.ArpAddrConflict},
				{"nd solicits-sent", rs.NdSolicitsSent},
				{"nd adverts-sent", rs.NdAdvertsSent},
				{"nd adverts-learned", rs.NdAdvertsLearned},
				{"nd solicits-learned", rs.NdSolicitsLearned},
				{"nd not-for-us", rs.NdNotForUs},
				{"nd adverts-no-entry", rs.NdAdvertsNoEntry},
				{"nd learn-refused", rs.NdLearnRefused},
				{"nd pin-overruled", rs.NdPinOverruled},
				{"nd address-conflict", rs.NdAddrConflict},
				{"nd malformed", rs.NdMalformed},
			} {
				if c.n > 0 {
					fmt.Fprintf(tw, "%s\t%d\t\n", c.name, c.n)
				}
			}
		}
		if hs := cs.HostStack; hs != nil {
			for _, c := range []struct {
				name string
				n    uint64
				note string
			}{
				{"host-stack enqueued", hs.Enqueued, ""},
				{"host-stack sent", hs.Sent, ""},
				{"host-stack injected", hs.Injected, "sent through the graph (an irb unit, a tunnel, or a dpdk port with no kernel netdev)"},
				{"host-stack inject batches", hs.InjectBatches, "commands that ran on a worker with packets for the graph"},
				{"host-stack inject packets", hs.InjectPackets, "packets in those commands: 1 a batch at a trickle, up to 64 under load"},
				{"host-stack queue high-water", hs.QueueHighWater, "the deepest the egress queue has been, of 2048"},
				{"host-stack graph-queue high-water", hs.GraphQueueHighWater, "the deepest the queue for the graph has been, of 8192"},
				{"host-stack super-frames", hs.SuperFrames, ""},
				{"host-stack send-errors", hs.SendErrors, ""},
				{"host-stack drop queue-full", hs.DropQueueFull, "the stack outran its egress queue (TCP retransmits)"},
				{"host-stack drop graph-queue-full", hs.DropGraphQueueFull, "a worker took no packets for longer than the queue for the graph covers (TCP retransmits)"},
				{"host-stack drop refused", hs.DropRefused, "the dataplane had no buffer for an injected packet"},
				{"host-stack drop malformed", hs.DropMalformed, ""},
				{"host-stack drop super-frame", hs.DropSuperFrame, "too big to inject into a tunnel"},
				{"host-stack drop no-dataplane", hs.DropNoDataplane, ""},
				{"host-stack drop no-route", hs.DropNoRoute, ""},
				{"host-stack drop arp-pending", hs.DropArpPending, "transient: clears when ARP/ND answers"},
				{"host-stack drop local", hs.DropLocal, "destination is one of our own addresses"},
				{"host-stack drop no-table", hs.DropNoTable, "the neighbor's table (VRF) does not exist"},
				{"host-stack drop no-kernel-port", hs.DropNoKernelPort, "egress port has no kernel netdev (memif/vhost-user)"},
			} {
				if c.n > 0 {
					fmt.Fprintf(tw, "%s\t%d\t%s\n", c.name, c.n, c.note)
				}
			}
		}
		if cs.FragNoL4 > 0 {
			fmt.Fprintf(tw, "frag no-l4\t%d\tnon-first fragments matched L3-only\n", cs.FragNoL4)
		}
		if cs.TCPMSSClamped > 0 {
			fmt.Fprintf(tw, "tcp-mss clamped\t%d\tSYNs whose MSS was lowered\n", cs.TCPMSSClamped)
		}
		if g := cs.Segmentation; g != nil {
			fmt.Fprintf(tw, "gso segmented\t%d\tsuper-frames -> %d packets\n", g.FramesSegmented, g.SegmentsOut)
			if g.DropNoBuffer > 0 {
				fmt.Fprintf(tw, "gso drop no-buffer\t%d\t\n", g.DropNoBuffer)
			}
			if g.DropBadFrame > 0 {
				fmt.Fprintf(tw, "gso drop bad-frame\t%d\t\n", g.DropBadFrame)
			}
		}
		if g := cs.TunnelGRO; g != nil {
			if g.Trains > 0 {
				fmt.Fprintf(tw, "tunnel-gro merged\t%d\tinner segments -> %d trains\n",
					g.MergedSegs, g.Trains)
			}
			if g.SplitTrains > 0 {
				fmt.Fprintf(tw, "tunnel-gro split\t%d\tdatagrams <- %d coalesced\n",
					g.SplitDgrams, g.SplitTrains)
			}
			if g.SplitBadDesc > 0 {
				fmt.Fprintf(tw, "tunnel-gro drop bad-desc\t%d\t\n", g.SplitBadDesc)
			}
		}
		if b := cs.Bridge; b != nil {
			fmt.Fprintf(tw, "bridge known-unicast\t%d\t\n", b.KnownUnicast)
			fmt.Fprintf(tw, "bridge flooded\t%d\tto %d copies\n", b.Flooded, b.FloodCopies)
			for _, c := range []struct {
				name string
				n    uint64
				note string
			}{
				{"bridge hairpin", b.Hairpin, ""},
				{"bridge no-members", b.NoMembers, ""},
				{"bridge learn-full", b.LearnFull, "MAC table at capacity"},
				{"bridge own-full", b.OwnFull, "MAC table had no room for a gateway or virtual router MAC"},
				{"bridge clone-fail", b.CloneFail, "flood copies not made: some members missed the frame"},
				{"bridge aged", b.Aged, ""},
				{"bridge bvi-punt", b.BviPunt, ""},
				{"bridge bvi-inject", b.BviInject, ""},
			} {
				if c.n > 0 {
					fmt.Fprintf(tw, "%s\t%d\t%s\n", c.name, c.n, c.note)
				}
			}
		}
		if cs.Panics > 0 { // should never be nonzero — a contained crash-class bug
			fmt.Fprintf(tw, "PANICS\t%d\t(recovered; investigate)\n", cs.Panics)
		}
		return nil
	}
	return fmt.Errorf("unknown show target %q", what)
}

// joinOr joins a list with commas, or returns alt when the list is empty.
func joinOr(list []string, alt string) string {
	if len(list) == 0 {
		return alt
	}
	return strings.Join(list, ",")
}

// printBGPNeighborFilters renders the installed chain beside the configured
// filter names. Two things are worth an operator's eye here: a direction that
// is not assigned at all (nothing is filtering it), and a chain that does not
// match the filters the config names (something failed to install).
func printBGPNeighborFilters(tw *tabwriter.Writer, nf api.BGPNeighborFilters) {
	fmt.Printf("neighbor %s\n", nf.Neighbor)
	fmt.Printf("  configured  import: %s   export: %s\n",
		joinOrNone(nf.Configured.Import), joinOrNone(nf.Configured.Export))
	for _, p := range nf.Installed {
		fmt.Printf("\n  %s (running): ", p.Direction)
		if !p.Assigned {
			fmt.Printf("NO POLICY ASSIGNED -- nothing is filtering this direction "+
				"(routes fall through to %q)\n", p.DefaultAction)
		} else {
			// NOT the fall-through for this peer: p.DefaultAction is the global
			// default, which stays "accept" so the router's own redistributed
			// routes survive. This peer's fall-through is the trailing
			// "reject any" below, which is where default-deny lives. Printing
			// "fall-through accept" on a default-deny router reads as the one
			// thing that is not true.
			fmt.Printf("%d rule(s), first match wins, then default-deny "+
				"(the trailing \"reject any\")\n", len(p.Rules))
		}
		if len(p.Rules) == 0 {
			continue
		}
		fmt.Fprintln(tw, "  \tACTION\tMATCH\tSET\tSTATEMENT")
		for _, r := range p.Rules {
			fmt.Fprintf(tw, "  \t%s\t%s\t%s\t%s\n", r.Action, r.Match, r.SetAction, r.Statement)
		}
		tw.Flush()
	}
}

func joinOrNone(ss []string) string {
	if len(ss) == 0 {
		return "(none -- default-deny: nothing is accepted/advertised)"
	}
	return strings.Join(ss, ", ")
}

// printBGPFilterHealth says so, loudly, when a speaker's filters are not the
// ones the configuration asks for. Silence means every table is enforcing what
// was committed -- the normal case, and not worth a line.
func printBGPFilterHealth(bs api.BGPState) {
	for _, f := range bs.Filters {
		switch f.State {
		case "", api.FilterEnforced:
			continue
		case api.FilterUnfiltered:
			fmt.Printf("!! FILTERS NOT RUNNING (table %s): %s\n"+
				"   routes are being accepted and advertised WITHOUT filtering since %s\n",
				f.Table, f.Error, f.Since)
		case api.FilterWasUnfiltered:
			fmt.Printf("!! filters are enforcing again (table %s), but this speaker RAN "+
				"UNFILTERED earlier in its life\n"+
				"   routes may have been accepted or advertised without filtering; "+
				"restart the speaker to clear this\n", f.Table)
		case api.FilterDenyAll:
			fmt.Printf("!! filters %s (table %s) since %s: %s\n"+
				"   this speaker is refusing EVERY route in both directions; no BGP routes "+
				"will be learned or advertised in this table until the filters commit "+
				"cleanly\n", f.State, f.Table, f.Since, f.Error)
		case api.FilterStale:
			fmt.Printf("!! filters %s (table %s) since %s: %s\n"+
				"   the filters you committed could not be built, so the PREVIOUS ones are "+
				"still enforcing; fix the config and commit again\n",
				f.State, f.Table, f.Since, f.Error)
		default:
			fmt.Printf("!! filters %s (table %s) since %s: %s\n",
				f.State, f.Table, f.Since, f.Error)
		}
	}
}

// printBGPServers lists the RPKI caches and BMP stations, a line each.
func printBGPServers(bs api.BGPState) {
	up := func(b bool) string {
		if b {
			return "up"
		}
		return "DOWN"
	}
	for _, c := range bs.RPKICaches {
		fmt.Printf("rpki-cache %s (table %s): %s, serial %d, %d IPv4 and %d IPv6 records\n",
			c.Address, c.Table, up(c.Up), c.Serial, c.RecordsV4, c.RecordsV6)
	}
	for _, s := range bs.Stations {
		fmt.Printf("bmp-station %s (table %s): %s\n", s.Address, s.Table, up(s.Up))
	}
	for _, r := range bs.Ranges {
		fmt.Printf("listen-range %s (group %s): %d of at most %d neighbors, %d connections refused\n",
			strings.Join(r.Prefixes, " "), r.Group, r.Neighbors, r.Limit, r.Refused)
	}
}

// bgpNeighborDetail renders the full per-neighbor view for `show bgp neighbor <ip>`.
func bgpNeighborDetail(tw *tabwriter.Writer, bs api.BGPState, n api.BGPNeighborInfo) {
	kind := "eBGP"
	localAS := n.LocalAS
	if localAS == 0 { // a daemon older than this client
		localAS = bs.LocalAS
	}
	if n.PeerAS == localAS {
		kind = "iBGP"
	}
	table := n.Table
	if table == "" {
		table = "main"
	}
	fmt.Fprintf(tw, "peer:\t%s  (AS %d, %s)\n", n.Address, n.PeerAS, kind)
	if n.Description != "" {
		fmt.Fprintf(tw, "description:\t%s\n", n.Description)
	}
	fmt.Fprintf(tw, "local:\tAS %d  router-id %s\n", localAS, bs.RouterID)
	fmt.Fprintf(tw, "table:\t%s\n", table)
	if n.Group != "" {
		dynamic := ""
		if n.Dynamic {
			dynamic = "  (dynamic neighbor)"
		}
		fmt.Fprintf(tw, "group:\t%s%s\n", n.Group, dynamic)
	}
	if n.TTLSecurity > 0 {
		fmt.Fprintf(tw, "ttl-security:\t%d hops, %d segments dropped\n", n.TTLSecurity, n.TTLDrops)
	}
	if n.MD5 {
		fmt.Fprintf(tw, "tcp-md5:\ton, %d segments dropped\n", n.MD5Drops)
	}
	if len(n.Families) > 0 {
		fmt.Fprintf(tw, "families:\t%s\n", strings.Join(n.Families, ", "))
	}
	if n.Source != "" {
		fmt.Fprintf(tw, "source:\t%s\n", n.Source)
	}
	for _, line := range bgpSourceNotes(n) {
		fmt.Fprintf(tw, "\t%s\n", line)
	}
	fmt.Fprintf(tw, "state:\t%s\n", bgpStateStr(n))
	fmt.Fprintf(tw, "uptime:\t%s\n", uptimeStr(n.UptimeSecs))
	switch {
	case n.Held != "" && n.ShutdownReason != "":
		// Two things keep it down, and the link alone will not start it.
		fmt.Fprintf(tw, "\tit starts when %s and the shutdown below is cleared\n", bgpHeldUntil(n))
	case n.Held != "":
		fmt.Fprintf(tw, "\tnot shut down: it starts by itself when %s\n", bgpHeldUntil(n))
		if n.NextSource != "" {
			fmt.Fprintf(tw, "\tafter about a minute the router tries to connect from %s instead, whose link is up\n", n.NextSource)
		}
	default:
		fmt.Fprintf(tw, "timers:\thold %ds, keepalive %ds, negotiated-hold %ds\n", n.HoldTime, n.Keepalive, n.NegotiatedHold)
	}
	fmt.Fprintf(tw, "prefixes:\treceived %d, accepted %d, rejected %d\n", n.Received, n.Accepted, n.Received-n.Accepted)
	fmt.Fprintf(tw, "messages:\treceived %d, sent %d\n", n.MsgRcvd, n.MsgSent)
	// The first question after "why is this session up but empty?" is which
	// filters it has, and filtering is default-deny -- so a peer with none is
	// dead by design, which belongs here rather than making the operator go
	// and read the config to find out.
	imp, exp := strings.Join(n.Import, ", "), strings.Join(n.Export, ", ")
	if imp == "" {
		imp = "(none: accepts nothing)"
	}
	if exp == "" {
		exp = "(none: advertises nothing)"
	}
	if n.ShutdownReason != "" {
		fmt.Fprintf(tw, "\t%s\n", n.ShutdownReason)
		// The way back from the prefix limit. A session that is down for any
		// other reason does not want its max-prefix raised.
		if n.PrefixLimit != nil && n.PrefixLimit.Tripped {
			fmt.Fprintf(tw, "\traise its max-prefix and commit, or `teractl clear bgp neighbor %s`\n",
				n.Address)
		}
	}
	if l := n.PrefixLimit; l != nil {
		state := "ok"
		switch {
		case l.Tripped:
			// Not "ok": the count is zero because the session was torn down.
			state = "EXCEEDED (session shut down until cleared)"
		case l.Over && l.WarnOnly:
			state = "OVER THE LIMIT (warn-only, session left up)"
		case l.Over:
			state = "OVER THE LIMIT"
		case l.Threshold > 0:
			state = fmt.Sprintf("warns at %d%%", l.Threshold)
		}
		action := "session is torn down if exceeded"
		if l.WarnOnly {
			action = "warn-only: NOT enforced"
		}
		fmt.Fprintf(tw, "max-prefix:\t%d (%s) -- %s\n", l.Max, action, state)
	}
	fmt.Fprintf(tw, "filters:\timport %s, export %s\n", imp, exp)
	if n.Received > 0 && n.Accepted == 0 {
		fmt.Fprintf(tw, "\tevery route this peer sent was rejected by the import filter\n")
	}
	fmt.Fprintf(tw, "\t`show bgp neighbor %s filters` shows the chain actually enforcing\n",
		n.Address)
}

// bgpSourceNotes is why a neighbor has the source it has, and what the router
// does about it by itself: nothing to say when it is the only one there is.
func bgpSourceNotes(n api.BGPNeighborInfo) (out []string) {
	down := n.SessionState != "ESTABLISHED"
	switch {
	case down && n.LastSource != "" && n.LastSource == n.Source && (n.PlannedSource != "" || n.NextSource != ""):
		out = append(out, "the last session was from this address")
	case down && n.LastSource != "" && n.LastSource != n.Source && n.LastSource == n.NextSource:
		out = append(out, fmt.Sprintf("the last session was from %s", n.LastSource))
	case down && n.LastSource != "" && n.LastSource != n.Source:
		out = append(out, fmt.Sprintf("the last session was from %s; the router goes back to it when it can be used and its link is up", n.LastSource))
	}
	if n.NextSource != "" && n.Held == "" {
		out = append(out, fmt.Sprintf("the router tries this address and %s in turn, each for about a minute, until the session is up", n.NextSource))
	}
	if n.PlannedSource != "" {
		keeps := ""
		if n.NextSource == "" {
			keeps = "kept while the router has it; "
		}
		out = append(out, fmt.Sprintf("%sa restart of the router would use %s; `local-address` on the neighbor pins one", keeps, n.PlannedSource))
	}
	return out
}

// bgpStateStr is a neighbor's session state as the tables show it. One the
// router holds down itself says why, and for how long it has been held, by the
// router's clock. For want of a link routing uses, in the words `show
// interfaces` has for it: "IDLE (link down on eth1, held 12s)", "IDLE (bond0
// below min-links, held 12s)", "IDLE (eth1 is up, in hold-up; held 3s)". For
// want of its source: "IDLE (source address 100.64.0.1 is not available, held
// 3s)", or the table whose BGP speaker uses it. One the speaker refused says why, and "retrying" only when the
// router tries again by itself: not when it waits for a commit.
func bgpStateStr(n api.BGPNeighborInfo) string {
	switch {
	case n.NotStarted != "" && n.NotStartedRetrying:
		return fmt.Sprintf("%s (not started: %s, retrying)", n.SessionState, n.NotStarted)
	case n.NotStarted != "":
		return fmt.Sprintf("%s (not started: %s)", n.SessionState, n.NotStarted)
	case n.Held == "":
		return n.SessionState
	case n.HeldSince == "":
		return fmt.Sprintf("%s (%s)", n.SessionState, n.Held)
	}
	sep := ", "
	if strings.Contains(n.Held, ", ") {
		sep = "; " // a reason with a comma of its own
	}
	return fmt.Sprintf("%s (%s%sheld %s)", n.SessionState, n.Held, sep, time.Duration(n.HeldSecs)*time.Second)
}

// bgpHeldUntil is what a held neighbor waits for, with its interfaces named:
// "eth1 is up and routed again", "eth1 or eth2 is up and routed again". One
// held with no interface named waits for its source address: the reason says
// whether the router does not have it, the host stack did not take it, or
// another table uses it.
func bgpHeldUntil(n api.BGPNeighborInfo) string {
	if len(n.HeldInterfaces) == 0 {
		return "its source address can be used"
	}
	return strings.Join(n.HeldInterfaces, " or ") + " is up and routed again"
}

// uptimeStr renders a session uptime (seconds) compactly, or "-" when down.
func uptimeStr(secs int64) string {
	if secs <= 0 {
		return "-"
	}
	d := time.Duration(secs) * time.Second
	switch {
	case d >= 24*time.Hour:
		return fmt.Sprintf("%dd%02dh", secs/86400, (secs%86400)/3600)
	case d >= time.Hour:
		return fmt.Sprintf("%dh%02dm", secs/3600, (secs%3600)/60)
	case d >= time.Minute:
		return fmt.Sprintf("%dm%02ds", secs/60, secs%60)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// sortedCounterKeys returns a map's keys in stable order so counter output
// is diffable across runs.
func sortedCounterKeys(m map[string]uint64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// printWarnings renders non-fatal notes from a commit or a check.
//
// Wrapped to a readable width and prefixed, because these are two or three
// sentences of arithmetic and an unwrapped 300-character line in a terminal is
// a line nobody reads.
func printWarnings(ws []string) {
	for _, w := range ws {
		fmt.Println()
		for i, line := range wrapText(w, 76) {
			if i == 0 {
				fmt.Printf("warning: %s\n", line)
			} else {
				fmt.Printf("         %s\n", line)
			}
		}
	}
}

// wrapText breaks s on spaces at width columns.
func wrapText(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return nil
	}
	var out []string
	line := words[0]
	for _, w := range words[1:] {
		if len(line)+1+len(w) > width {
			out = append(out, line)
			line = w
			continue
		}
		line += " " + w
	}
	return append(out, line)
}

// flowQuery builds the query string for `show flows` / `clear flows` from
// their shared flag set.
func flowQuery(name string, args []string) (string, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	src := fs.String("src", "", "source address (as the initiator sent it)")
	dst := fs.String("dst", "", "destination address")
	port := fs.Int("port", 0, "match either port")
	proto := fs.String("proto", "", "tcp | udp | icmp | icmpv6")
	family := fs.String("family", "", "inet | inet6 (default: both)")
	limit := fs.Int("limit", 0, "maximum flows to list (0 = server default)")
	// A rejected flag must be reported, not swallowed. Returning an empty
	// query on a typo would list EVERY flow while the operator believed a
	// filter was applied, which is the wrong answer delivered confidently.
	if err := fs.Parse(tailFlags(args)); err != nil {
		return "", err
	}
	q := url.Values{}
	for k, v := range map[string]string{"src": *src, "dst": *dst, "proto": *proto, "family": *family} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if *port != 0 {
		q.Set("port", strconv.Itoa(*port))
	}
	if fs.Lookup("limit").Value.String() != "0" {
		q.Set("limit", strconv.Itoa(*limit))
	}
	return q.Encode(), nil
}

// showFlows renders the generic flow table: a summary line, then a bounded
// page of flows with the truncation footer `show nat sessions` established.
func showFlows(ctx context.Context, c *client.Client, args []string, jsonOut bool) error {
	q, err := flowQuery("show flows", args)
	if err != nil {
		return err
	}
	fl, err := c.Flows(ctx, q)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(fl)
	}
	if !fl.Enabled {
		fmt.Println("flow tracking is not enabled (system { flows { enable; } })")
		return nil
	}
	fmt.Printf("flows: %d active of %d capacity: %d tcp, %d udp, %d icmp, %d other\n",
		fl.Active, fl.Capacity, fl.TCP, fl.UDP, fl.ICMP, fl.Other)
	// Per-family, because "is IPv6 actually being tracked" is a question the
	// combined number cannot answer and an operator will ask on day one.
	fmt.Printf("       %d IPv4, %d IPv6\n", fl.V4Active, fl.V6Active)
	fmt.Printf("       %d created, %d expired, %d cleared\n", fl.Created, fl.Expired, fl.Cleared)
	if e := fl.Export; e.Enabled {
		fmt.Printf("export: %d records (%d interim, %d buffered), %d exported, active-timeout %ds\n",
			e.Records, e.Interim, e.Buffered, e.Exported, e.ActiveTimeout)
		for _, c := range e.Collectors {
			fmt.Printf("        %s %s: %d datagrams sent, %d templates", c.Address, c.Format, c.Messages, c.Templates)
			if c.Transport != "" {
				fmt.Printf(" (%s)", c.Transport)
			}
			if c.SendFails > 0 {
				// A send failure means this collector is not hearing us.
				fmt.Printf(", %d send failures%s", c.SendFails, errSuffix(c.LastError))
			}
			fmt.Println()
		}
		if e.Dropped > 0 {
			// Dropped records are an attribution hole: flows nobody will ever
			// have a record of. It deserves the shout.
			fmt.Printf("        DROPPED %d records: the export buffer filled (system flows export queue-depth)\n", e.Dropped)
		}
	}
	if fl.TableFull > 0 || fl.IndexFull > 0 {
		// Untracked flows mean a stateful policy fell through to its default
		// action, so this is a failure to shout about, not a statistic.
		fmt.Printf("       REFUSED: %d table-full, %d index-full; flows went UNTRACKED\n",
			fl.TableFull, fl.IndexFull)
	}
	if len(fl.Flows) == 0 {
		return nil
	}
	// The APPLICATION column only appears when classification is on, so a
	// router without DPI shows exactly the table it showed before.
	// The APPLICATION and PATH columns each appear only when they have
	// something to say, so a router without classification or without a
	// forwarding policy shows exactly the table it showed before.
	anyApp, anyPath := false, false
	for _, f := range fl.Flows {
		anyApp = anyApp || f.AppState != ""
		anyPath = anyPath || f.Path != ""
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	hdr := "PROTO\tSOURCE\tDESTINATION\tSTATE\tADMISSION"
	if anyApp {
		hdr += "\tAPPLICATION"
	}
	if anyPath {
		hdr += "\tPATH"
	}
	fmt.Fprintln(w, hdr+"\tPKTS\tBYTES\tAGE(s)\tIDLE(s)")
	for _, f := range fl.Flows {
		row := fmt.Sprintf("%s\t%s\t%s\t%s\t%s", f.Proto, f.Source, f.Dest, f.State, flowAdmissionLabel(f))
		if anyApp {
			row += "\t" + flowAppLabel(f)
		}
		if anyPath {
			p := f.Path
			if p == "" {
				p = "-"
			}
			row += "\t" + p
		}
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\n", row, f.Packets, f.Bytes, f.AgeSec, f.IdleSec)
	}
	w.Flush()
	if fl.Matched > fl.Returned {
		fmt.Printf("(showing %d of %d matching flows; raise -limit to see more)\n",
			fl.Returned, fl.Matched)
	}
	return nil
}

// clearFlows reclaims tracked flows. Like `clear nat sessions`, the unfiltered
// form must say -all out loud: dropping every flow makes a stateful policy
// re-evaluate every conversation on the box as new.
func clearFlows(ctx context.Context, c *client.Client, args []string) error {
	fs := flag.NewFlagSet("clear flows", flag.ContinueOnError)
	all := fs.Bool("all", false, "clear every flow (required when no filter is given)")
	src := fs.String("src", "", "clear only flows from this source address")
	dst := fs.String("dst", "", "clear only flows to this destination address")
	proto := fs.String("proto", "", "clear only this protocol (tcp | udp | icmp | icmpv6)")
	family := fs.String("family", "", "clear only this family (inet | inet6)")
	port := fs.Int("port", 0, "clear only flows with this port")
	if err := fs.Parse(tailFlags(args)); err != nil {
		return err
	}
	if words := append(positional(args), fs.Args()...); len(words) != 0 {
		return fmt.Errorf("clear flows: %q is not something it takes; nothing was cleared\nclear flows [-src <ip>] [-dst <ip>] [-proto P] [-port N] [-family F] [-all]", words[0])
	}
	filtered := *src != "" || *dst != "" || *proto != "" || *port != 0 || *family != ""
	if !filtered && !*all {
		return fmt.Errorf("clear flows: pass a filter (-src/-dst/-proto/-port), or -all to clear every flow")
	}
	q := url.Values{}
	for k, v := range map[string]string{"src": *src, "dst": *dst, "proto": *proto, "family": *family} {
		if v != "" {
			q.Set(k, v)
		}
	}
	if *port != 0 {
		q.Set("port", strconv.Itoa(*port))
	}
	res, err := c.ClearFlows(ctx, q.Encode())
	if err != nil {
		return err
	}
	fmt.Printf("cleared %d flows\n", res.Cleared)
	return nil
}

func errSuffix(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

// flowAdmissionLabel renders what the filters make of a flow (api.Flow).
func flowAdmissionLabel(f api.Flow) string {
	if f.Admission == "" {
		return "unknown" // a daemon that does not say
	}
	return f.Admission
}

// flowAppLabel renders a flow's classification for the table. The three cases
// an operator has to tell apart get three distinct renderings: a named
// application, a flow still being worked on, and one that finished without a
// name. A bare protocol (TLS with no service behind it) shows the protocol,
// because that is genuinely what was learned.
func flowAppLabel(f api.Flow) string {
	name := f.Application
	if name == "" {
		name = f.Protocol // a bare carrying protocol is still what was learned
	}
	switch f.AppState {
	case "classifying":
		// Provisional: named, but the classifier is still refining it (a DNS
		// query before its response, a TLS SNI before the certificate). The
		// trailing ellipsis says "this may sharpen" without hiding the answer.
		if name != "" {
			return name + "…"
		}
		return "(classifying)"
	case "unknown":
		if name != "" {
			return name // e.g. TLS with no service identified behind it
		}
		return "(unknown)"
	}
	if name != "" {
		return name
	}
	return "-"
}

// showApplications renders what is flowing, by application.
func showApplications(ctx context.Context, c *client.Client, args []string, jsonOut bool) error {
	fs := flag.NewFlagSet("show applications", flag.ContinueOnError)
	known := fs.Bool("known", false, "list the application names this build's classifier can report")
	match := fs.String("match", "", "with -known, list only names containing this substring")
	if err := fs.Parse(tailFlags(args)); err != nil {
		return err
	}
	q := url.Values{}
	if *known {
		q.Set("known", "1")
		if *match != "" {
			q.Set("match", *match)
		}
	}
	st, err := c.ApplicationsQuery(ctx, q.Encode())
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(st)
	}
	if !st.Enabled {
		fmt.Println("application classification is not enabled (system { dpi { enable; } })")
		return nil
	}
	if *known {
		// The vocabulary, not the traffic: what an `application` term may name.
		for _, n := range st.Known {
			fmt.Println(n)
		}
		fmt.Printf("%d applications\n", len(st.Known))
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "APPLICATION\tFLOWS\tPACKETS\tBYTES")
	for _, a := range st.Apps {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\n", a.Name, a.Flows, a.Packets, a.Bytes)
	}
	// Always print these two, even at zero: "nothing is unclassified" is a
	// useful thing to see, and their absence would read as a missing feature.
	fmt.Fprintf(w, "(classifying)\t%d\t%d\t%d\n",
		st.Classifying.Flows, st.Classifying.Packets, st.Classifying.Bytes)
	fmt.Fprintf(w, "(unknown)\t%d\t%d\t%d\n", st.Unknown.Flows, st.Unknown.Packets, st.Unknown.Bytes)
	w.Flush()
	return nil
}

// showDPI renders classification health — the numbers that say whether the
// classifier is keeping up and whether its state is bounded.
func showDPI(ctx context.Context, c *client.Client, jsonOut bool) error {
	st, err := c.DPI(ctx)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(st)
	}
	if !st.Enabled {
		fmt.Println("application classification is not enabled (system { dpi { enable; } })")
		return nil
	}
	fmt.Printf("engine:      %s %s, %d applications known\n", st.Engine, st.Version, st.Applications)
	fmt.Printf("classifying: %d of %d concurrent\n", st.InFlight, st.Capacity)
	fmt.Printf("results:     %d classified, %d unknown, %d gave up (budget %d packets, timeout %ds)\n",
		st.Classified, st.UnknownFinal, st.GaveUp, st.PacketBudget, st.ClassifyTimeout)
	fmt.Printf("fed:         %d packets, %d bytes\n", st.PacketsFed, st.BytesFed)
	if st.ProvisionalPackets > 0 || st.AppDeniedFlows > 0 {
		// The pre-identification window, measured: what a deny rule cannot
		// stop, because identification needs the packets it would deny.
		fmt.Printf("pending:     %d packets (%d bytes) permitted while classification was pending\n",
			st.ProvisionalPackets, st.ProvisionalBytes)
		fmt.Printf("app-denied:  %d flows; %d packets (%d bytes) escaped before identification\n",
			st.AppDeniedFlows, st.LeakedPackets, st.LeakedBytes)
	}
	if st.Orphaned > 0 {
		fmt.Printf("orphaned:    %d (flows that ended mid-classification, normal under churn)\n", st.Orphaned)
	}
	if st.AtCapacity > 0 {
		// Flows that went unclassified are the one number here worth an alert:
		// they are traffic the box cannot describe.
		fmt.Printf("AT CAPACITY: %d flows went unclassified; raise system dpi max-classifying\n", st.AtCapacity)
	}
	return nil
}

// request is the action verb for things the router fetches or performs on
// demand, Juniper's `request` shape. Today it has one subject, geoip.
func request(ctx context.Context, c *client.Client, args []string, asJSON bool) error {
	pos := positional(args)
	// request forwarding-group <group> member <member> drain|disable|enable|degrade|undegrade [note]
	//
	// Runtime state, deliberately not config: draining a link for maintenance
	// is something you do now and undo later, and it must not survive as a
	// silent claim in a committed file. The config's own `drain` keyword is
	// there for the case where it should.
	if len(pos) > 0 && (pos[0] == "forwarding-group" || pos[0] == "forwarding") {
		if len(pos) < 5 || pos[2] != "member" {
			return fmt.Errorf("usage: teractl request forwarding-group <group> member <member> " +
				"drain|disable|enable|degrade|undegrade [note]")
		}
		// Two independent dimensions: admin is what the operator asks for,
		// health is what the router knows. `degrade` is the one health value an
		// operator can assert, because nothing measures path quality until
		// probing lands and degraded-weight would otherwise be unreachable.
		admin, health := "", ""
		switch pos[4] {
		case "drain":
			admin = "drain"
		case "disable", "disabled", "down":
			admin = "disabled"
		case "enable", "enabled", "clear", "undrain":
			admin = "enabled"
		case "degrade", "degraded":
			health = "degraded"
		case "undegrade", "healthy":
			health = "healthy"
		default:
			return fmt.Errorf("state must be drain, disable, enable, degrade, or undegrade (got %q)", pos[4])
		}
		note := strings.Join(pos[5:], " ")
		if err := c.SetForwardingState(ctx, pos[1], pos[3], admin, health, note); err != nil {
			return err
		}
		switch {
		case admin == "drain":
			fmt.Printf("%s/%s draining: no new flows, established flows keep using it\n", pos[1], pos[3])
		case admin == "disabled":
			fmt.Printf("%s/%s disabled: its flows will move to another member\n", pos[1], pos[3])
		case health == "degraded":
			fmt.Printf("%s/%s degraded: it keeps taking new flows, at the group's degraded-weight share\n", pos[1], pos[3])
		case health == "healthy":
			fmt.Printf("%s/%s no longer degraded: back to its configured weight\n", pos[1], pos[3])
		default:
			fmt.Printf("%s/%s enabled\n", pos[1], pos[3])
		}
		return nil
	}
	if len(pos) < 2 || pos[0] != "geoip" || pos[1] != "download" {
		return fmt.Errorf("usage: teractl request geoip download [...] | teractl request forwarding-group <g> member <m> drain|disable|enable")
	}
	fs := flag.NewFlagSet("request geoip download", flag.ContinueOnError)
	provider := fs.String("provider", "dbip", "dbip | ipinfo")
	asn := fs.Bool("asn", false, "fetch the ASN database instead of the country one")
	token := fs.String("token", "", "IPinfo token (prefer -token-file)")
	tokenFile := fs.String("token-file", "", "file holding the IPinfo token, mode 0600")
	dest := fs.String("dest", "", "where the file lands: a path named by `system geoip { }` "+
		"or one under the daemon's state directory (default: the configured path)")
	dryRun := fs.Bool("dry-run", false, "print the URL it would fetch and stop")
	if err := fs.Parse(tailFlags(args)); err != nil {
		return err
	}

	req := api.GeoIPDownloadRequest{
		Provider: *provider, ASN: *asn, Token: *token, Dest: *dest, DryRun: *dryRun,
	}
	// A credential on a command line lands in shell history and in `ps`, so
	// the file forms are the documented ones and are read here, in the
	// operator's own security context, never by the daemon.
	if *tokenFile != "" {
		v, err := readSecretFile("token-file", *tokenFile)
		if err != nil {
			return err
		}
		req.Token = v
	}

	res, err := c.GeoIPDownload(ctx, req)
	if err != nil {
		return err
	}
	if asJSON {
		return printJSON(res)
	}
	if res.DryRun {
		fmt.Printf("would fetch: %s\n", res.URL)
		fmt.Println(res.Note)
		return nil
	}
	fmt.Printf("downloaded %s (%s) -> %s (%.1f MB)\n", res.Provider, res.URL, res.Path,
		float64(res.Bytes)/(1<<20))
	if res.Reloaded {
		fmt.Println("the running geo table was reloaded; teractl show geoip has the details")
	}
	if res.Note != "" {
		fmt.Println(res.Note)
	}
	return nil
}

// readSecretFile reads a credential from a file, refusing one any other user
// on the box can read. Same treatment as the Tailscale auth key: a file mode
// is the only thing standing between a licence key and every other account.
func readSecretFile(kw, path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", kw, path, err)
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("%s %s is readable by group or others (%04o); it is a credential, chmod it to 0600", kw, path, perm)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", kw, path, err)
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s %s is empty", kw, path)
	}
	return s, nil
}

// showGeoIP renders the geo database state, or resolves one address. The
// single-address form is the `show nat lookup` of this feature: the fastest
// answer to "why did my country term not match" is what the router thinks the
// address is.
func showGeoIP(ctx context.Context, c *client.Client, args []string, jsonOut bool) error {
	if pos := positional(args); len(pos) > 0 {
		lk, err := c.GeoIPLookup(ctx, pos[0])
		if err != nil {
			return err
		}
		if jsonOut {
			return printJSON(lk)
		}
		if !lk.Found {
			fmt.Printf("%s: not in the loaded database (no country, no AS)\n", lk.Address)
			return nil
		}
		fmt.Printf("%s: country %s", lk.Address, orDash(lk.Country))
		if lk.ASN != 0 {
			fmt.Printf(", AS%d", lk.ASN)
		}
		fmt.Println()
		return nil
	}

	st, err := c.GeoIP(ctx)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(st)
	}
	if !st.Enabled {
		fmt.Println("no geo database is loaded (system { geoip { country-database ...; } })")
		fmt.Println("fetch one with: teractl request geoip download")
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "DATABASE\tKIND\tBUILT\tPATH")
	for _, s := range st.Sources {
		built := "-"
		if s.BuildUnix > 0 {
			built = time.Unix(s.BuildUnix, 0).UTC().Format("2006-01-02")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.Type, s.Kind, built, s.Path)
	}
	tw.Flush()
	fmt.Printf("\nnetworks:  %d country (v4) + %d (v6), %d asn (v4) + %d (v6)\n",
		st.NetsCountry4, st.NetsCountry6, st.NetsASN4, st.NetsASN6)
	fmt.Printf("distinct:  %d countries, %d autonomous systems\n", st.Countries, st.ASNs)
	if st.LoadedUnix > 0 {
		age := "just now"
		if st.AgeSeconds > 0 {
			age = uptimeStr(st.AgeSeconds) + " ago"
		}
		fmt.Printf("loaded:    %s (%s)\n", time.Unix(st.LoadedUnix, 0).UTC().Format(time.RFC3339), age)
	}
	fmt.Printf("lookups:   %d packets resolved\n", st.Lookups)
	if st.NoDB > 0 {
		// A geo term evaluated with no table matches nothing, silently. That
		// is a policy that is not doing what it says, so it is not a debug
		// counter — it is the first line an operator should read.
		fmt.Printf("NO DATA:   %d packets hit a geo term with no database loaded (they matched nothing)\n", st.NoDB)
	}
	// The licence's credit line, once per distinct source. Two files from the
	// same vendor carry the same string, and printing it twice reads as a bug.
	shown := map[string]bool{}
	for _, s := range st.Sources {
		if s.Attribution != "" && !shown[s.Attribution] {
			shown[s.Attribution] = true
			fmt.Printf("\n%s\n", s.Attribution)
		}
	}
	return nil
}

// showTraffic renders `show traffic`: live flows aggregated by country or AS
// number, optionally filtered to one application.
//
//	show traffic by-country [-src]
//	show traffic by-asn | top-asn [-src]
//	show traffic app <name> by-country|by-asn [-src]
func showTraffic(ctx context.Context, c *client.Client, args []string, jsonOut bool) error {
	dir := "dst"
	rest := make([]string, 0, len(args))
	for _, a := range args {
		switch a {
		case "-src":
			dir = "src"
		case "-dst":
			dir = "dst"
		default:
			rest = append(rest, a)
		}
	}

	app, dim := "", ""
	i := 0
	if len(rest) >= 2 && rest[0] == "app" {
		app, i = rest[1], 2
	}
	if i >= len(rest) {
		return fmt.Errorf("usage: teractl show traffic [app <name>] by-country|by-asn [-src]")
	}
	switch rest[i] {
	case "by-country":
		dim = "country"
	case "by-asn", "top-asn":
		dim = "asn" // top-asn is a pure alias; the server already sorts by bytes
	default:
		return fmt.Errorf("show traffic: want by-country, by-asn or top-asn, got %q", rest[i])
	}

	q := "dim=" + dim + "&dir=" + dir
	if app != "" {
		q += "&app=" + url.QueryEscape(app)
	}
	st, err := c.Traffic(ctx, q)
	if err != nil {
		return err
	}
	if jsonOut {
		return printJSON(st)
	}
	if !st.Enabled {
		fmt.Println("no geo database is loaded, or no flows are being tracked")
		fmt.Println("load a database (system geoip { }) and track flows (a state or application term)")
		return nil
	}

	end := "destination"
	if st.Direction == "src" {
		end = "source"
	}
	head := strings.ToUpper(dim)
	if app != "" {
		fmt.Printf("%s traffic by %s %s:\n", app, end, dim)
	} else {
		fmt.Printf("traffic by %s %s:\n", end, dim)
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "%s\tFLOWS\tPACKETS\tBYTES\n", head)
	if len(st.Buckets) == 0 {
		tw.Flush()
		fmt.Println("(no matching flows)")
		return nil
	}
	for _, b := range st.Buckets {
		key := b.Country
		if dim == "asn" {
			if b.ASN == 0 {
				key = "(unknown)"
			} else {
				key = fmt.Sprintf("AS%d", b.ASN)
			}
		} else if key == "--" {
			key = "-- (unknown)"
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%s\n", key, b.Flows, b.Packets, humanBytes(b.Bytes))
	}
	tw.Flush()
	return nil
}

// humanBytes renders a byte count in binary units, for a readable traffic table.
func humanBytes(n uint64) string {
	const u = 1024
	if n < u {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(u), 0
	for x := n / u; x >= u; x /= u {
		div *= u
		exp++
	}
	// exp counts the 1024-divisions taken, indexing the unit prefix: 0->K, 1->M,
	// and so on. It cannot exceed 5 (E) for a uint64, so the index is in range.
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// sharePct renders a member's share of new flows. A member holding at least one
// bucket takes traffic, however little: printing it as "0%" made it
// indistinguishable from a drained member that takes none at all.
// memberFamilies reports which families a forwarding member can carry: a
// next-hop member serves its own family, an interface (tunnel) member both.
func memberFamilies(m api.ForwardingMemberInfo) (v4, v6 bool) {
	if m.NextHop == "" {
		return true, true
	}
	if a, err := netip.ParseAddr(m.NextHop); err == nil {
		return a.Is4(), a.Is6()
	}
	return true, true
}

func sharePct(pct, buckets int) string {
	if pct == 0 && buckets > 0 {
		return "<1%"
	}
	return fmt.Sprintf("%d%%", pct)
}

// pendingConfirmGeneration reports which commit is awaiting confirmation. Best
// effort: it decorates a message, so a status call that fails is not a reason
// to refuse the confirmation the operator asked for.
func pendingConfirmGeneration(ctx context.Context, c *client.Client) (error, uint64) {
	st, err := c.Status(ctx)
	if err != nil {
		return err, 0
	}
	return nil, st.ConfirmGeneration
}

// printRates renders a rates response: each series as its latest sample and
// the mean over the window, which is what the status page's sparkline says.
func printRates(rs api.Rates, iface string) error {
	if !rs.Sampled {
		fmt.Println("rates are not being sampled (the daemon is not running the sampler)")
		return nil
	}
	if len(rs.Total) == 0 {
		if rs.Step == 60 {
			fmt.Println("no samples yet: a window over 10m is drawn from one-minute means, the first of which needs a full minute")
		} else {
			fmt.Println("no samples yet: the first rate needs two seconds of counters")
		}
		return nil
	}
	mean := func(ss []api.RateSample) api.RateSample {
		var m api.RateSample
		for _, s := range ss {
			m.RxPps += s.RxPps
			m.RxBps += s.RxBps
			m.TxPps += s.TxPps
			m.TxBps += s.TxBps
			m.DropPps += s.DropPps
		}
		n := float64(len(ss))
		m.RxPps, m.RxBps, m.TxPps, m.TxBps, m.DropPps = m.RxPps/n, m.RxBps/n, m.TxPps/n, m.TxBps/n, m.DropPps/n
		return m
	}
	row := func(name string, ss []api.RateSample) {
		if len(ss) == 0 {
			return
		}
		now, avg := ss[len(ss)-1], mean(ss)
		fmt.Printf("%-18s now  rx %10s %10s   tx %10s %10s   drops %s\n", name,
			humanRate(now.RxBps, "bps"), humanRate(now.RxPps, "pps"),
			humanRate(now.TxBps, "bps"), humanRate(now.TxPps, "pps"), humanRate(now.DropPps, "pps"))
		fmt.Printf("%-18s %-4s rx %10s %10s   tx %10s %10s   drops %s\n", "", rs.Window,
			humanRate(avg.RxBps, "bps"), humanRate(avg.RxPps, "pps"),
			humanRate(avg.TxBps, "bps"), humanRate(avg.TxPps, "pps"), humanRate(avg.DropPps, "pps"))
	}
	if iface == "" {
		row("total", rs.Total)
		last := rs.Total[len(rs.Total)-1]
		fmt.Printf("%-18s flows %d  nat sessions %d  (%d samples, %ds each)\n", "", last.Flows, last.NATSessions, len(rs.Total), rs.Step)
	}
	names := make([]string, 0, len(rs.Interfaces))
	for n := range rs.Interfaces {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		row(n, rs.Interfaces[n])
	}
	if iface != "" && len(names) == 0 {
		return fmt.Errorf("no interface %q in the sampler's history", iface)
	}
	return nil
}

// eventSummary is the one-line rendering of an event's payload.
// routeEventSummary is a route event as `events` prints it: who changed
// what, then each change on a line of its own.
func routeEventSummary(e api.RouteEvent) string {
	out := "  " + e.Source
	if e.Cause != "" {
		out += " (" + e.Cause
		if len(e.Interfaces) > 0 {
			out += " " + strings.Join(e.Interfaces, ",")
		}
		out += ")"
	}
	noun := "changes"
	if e.Total == 1 {
		noun = "change"
	}
	out += fmt.Sprintf(": %d %s", e.Total, noun)
	for _, op := range e.Ops {
		out += "\n    " + op
	}
	if more := e.Total - len(e.Ops); more > 0 {
		out += fmt.Sprintf("\n    ... and %d more", more)
	}
	return out
}

func eventSummary(ev api.Event) string {
	onOff := func(b bool, on, off string) string {
		if b {
			return on
		}
		return off
	}
	switch ev.Type {
	case api.EventBGPNeighbor:
		var e api.BGPNeighborEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			if e.Reason != "" && e.From == "" && e.To == "" {
				return fmt.Sprintf("  %s AS%d (%s): %s", e.Address, e.PeerAS, e.Table, e.Reason)
			}
			return fmt.Sprintf("  %s AS%d (%s): %s -> %s", e.Address, e.PeerAS, e.Table, e.From, e.To)
		}
	case api.EventBond:
		var e api.BondEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			if e.Member == "" {
				return fmt.Sprintf("  %s: %s -> %s", e.Bond, e.From, e.To)
			}
			return fmt.Sprintf("  %s member %s: %s -> %s", e.Bond, e.Member, e.From, e.To)
		}
	case api.EventVRRP:
		var e api.VRRPEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			what := ""
			if e.What != "state" {
				what = e.What + " "
			}
			line := fmt.Sprintf("  %s vrrp %d %s: %s%s -> %s", e.Interface, e.VRID, e.Family, what, e.From, e.To)
			if e.Detail != "" {
				line += " (" + e.Detail + ")"
			}
			return line
		}
	case api.EventBFD:
		var e api.BFDEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			line := fmt.Sprintf("  %s bfd %s: %s -> %s", e.Interface, e.Peer, e.From, e.To)
			if e.Diag != "" && e.Diag != "none" {
				line += " (" + e.Diag + ")"
			}
			return line
		}
	case api.EventDHCP:
		var e api.DHCPEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			line := fmt.Sprintf("  %s dhcp: %s -> %s", e.Interface, e.From, e.To)
			if e.Address != "" {
				line += " (" + e.Address
				if e.Router != "" {
					line += " via " + e.Router
				}
				line += ")"
			}
			return line
		}
	case api.EventRoute:
		var e api.RouteEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			return routeEventSummary(e)
		}
	case api.EventLink:
		var e api.LinkEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			return fmt.Sprintf("  %s (%s): %s", e.Interface, e.Driver, onOff(e.Up, "up", "down"))
		}
	case api.EventFlowTable:
		var e api.FlowTableEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			return fmt.Sprintf("  %s (%d of %d)", onOff(e.Full, "full: new flows refused", "recovered"), e.Active, e.Capacity)
		}
	case api.EventExportCollector:
		var e api.ExportCollectorEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			if e.Failing {
				return fmt.Sprintf("  %s (%s): sends failing: %s", e.Address, e.Format, e.LastError)
			}
			return fmt.Sprintf("  %s (%s): recovered", e.Address, e.Format)
		}
	case api.EventNATPool:
		var e api.NATPoolEvent
		if json.Unmarshal(ev.Data, &e) == nil {
			return fmt.Sprintf("  %s (%d out-of-port drops)", onOff(e.Exhausted, "no port could be had, see show nat errors", "recovered"), e.OutOfPorts)
		}
	default:
		var ce api.CommitEvent
		if json.Unmarshal(ev.Data, &ce) == nil && ce.Generation > 0 {
			out := fmt.Sprintf("  gen %d  %d change(s)", ce.Generation, len(ce.Changes))
			if ce.Comment != "" {
				out += fmt.Sprintf("  %q", ce.Comment)
			}
			return out
		}
	}
	return ""
}

// printRibStats renders "show rib stats".
func printRibStats(st api.RibStats) {
	sec := func(v float64) string {
		return time.Duration(v * float64(time.Second)).Round(time.Microsecond).String()
	}
	fmt.Printf("incremental settles  %d (%d prefixes)\n", st.Incremental, st.IncrementalPrefixes)
	fmt.Printf("full settles         %d\n", st.Full)
	if st.Full > 0 {
		fmt.Printf("  a source distance changed            %d\n", st.FullBase)
		fmt.Printf("  a changed prefix covers a next hop   %d\n", st.FullResolver)
		fmt.Printf("  time: total %s, last %s, longest %s\n", sec(st.FullSeconds), sec(st.LastFullSeconds), sec(st.MaxFullSeconds))
	}
	if st.LastFullCause != "" {
		fmt.Printf("last full settle     %s\n", st.LastFullCause)
	}
	fmt.Printf("tracked next hops    %d\n", st.NextHops)
	if st.VerifyOK+st.VerifyMismatch > 0 {
		fmt.Printf("verify               %d checked, %d MISMATCH\n", st.VerifyOK+st.VerifyMismatch, st.VerifyMismatch)
	}
}

// natViolationIndex is the SESSION column. A finding about the whole store has the highest
// number, and 0 is a session like any other.
func natViolationIndex(v api.NATViolation) string {
	if v.Index == math.MaxUint32 {
		return "store"
	}
	return strconv.FormatUint(uint64(v.Index), 10)
}

// natDamaged reports whether the check found damage, and not only parts that it left out.
func natDamaged(res api.NATConsistency) bool {
	return slices.ContainsFunc(res.Violations, func(v api.NATViolation) bool { return v.Check != api.NATNotChecked })
}

// natConsistencyText is the first lines of `show nat consistency`, above the violations if
// there are any. It says no more than what was checked: the indexes of the mappings and of
// the subscribers are not.
func natConsistencyText(res api.NATConsistency) string {
	const parts = "the session index, the expiry wheel and the list of free sessions"
	const counts = "\nThese are the sessions and ports of each subscriber, the references to each mapping, " +
		"the totals by protocol, and whether a session is lost that nothing names.\n"
	skipped := ""
	switch {
	case res.CountsOpen:
		skipped = "The counts were NOT CHECKED: work on a session is open, and did not move during the check." + counts +
			"A worker that waits for the CPU can be the reason. If an idle router says this again, please report it."
	case res.CountsSkipped:
		skipped = "The counts were NOT CHECKED: the store was busy." + counts +
			"They are compared only while no session comes or goes. On a router that is always busy, " +
			"that takes a moment with the traffic drained."
	}
	damage := res.Count
	for _, v := range res.Violations {
		if v.Check == api.NATNotChecked {
			damage--
		}
	}
	if damage < res.Count {
		skipped = strings.TrimSpace("PART OF THE SESSION INDEX WAS NOT CHECKED, see below. That is no damage. " + skipped)
	}
	switch {
	case damage != 0:
		return fmt.Sprintf("%d INVARIANT VIOLATION(S)\n\n%s", damage, skipped)
	case damage < res.Count:
		return "No violation in what was checked. " + skipped
	case skipped != "":
		return "No violation in " + parts + ". " + skipped
	}
	return "ok: " + parts + " are sound, and the counts of mappings, subscribers and protocols agree with them"
}

// natSweepBehindSec is the lag from which `show nat` says that the expiry sweep is
// behind. The sweep comes eight times a second and makes up for a tick it missed in
// the next, so a healthy one reads 0. It reads 1 for a moment after something held it
// off for a second: a long clear, a stall of the process. Two whole seconds it does
// not reach unless it cannot keep up or does not run.
const natSweepBehindSec = 2

// natSweepLine is the line of `show nat` about the expiry sweep, or "" when there is
// nothing to say. It goes by the lag. The number of positions with work left is not a
// warning by itself: at a high rate of new sessions a sweep that keeps up has a few
// between two of its ticks.
func natSweepLine(ns api.NATState) string {
	switch {
	case ns.SweepWaitSec > 0:
		return fmt.Sprintf("     expiry waits %d s for the clock to catch up (the clock was set back): idle sessions may stay longer until then", ns.SweepWaitSec)
	case ns.SweepLagSec >= natSweepBehindSec:
		return fmt.Sprintf("     the expiry sweep is %d s behind, %d positions of its wheel have work left: sessions may end late",
			ns.SweepLagSec, ns.SweepOwing)
	}
	return ""
}

// printNATTotals is the first lines of `show nat`: the translations, the sessions, and
// what there is to say about the expiry sweep.
func printNATTotals(w io.Writer, ns api.NATState) {
	fmt.Fprintf(w, "NAT: %d source-translations, %d dest-translations, %d passthrough\n",
		ns.SNAT, ns.DNAT, ns.Passthrough)
	if ns.SessCreated > 0 || ns.SessActive > 0 || ns.OutOfPorts > 0 {
		fmt.Fprintf(w, "PAT: %d active sessions, %d created, %d expired, %d cleared, %d out-of-ports\n",
			ns.SessActive, ns.SessCreated, ns.SessExpired, ns.SessCleared, ns.OutOfPorts)
	}
	if line := natSweepLine(ns); line != "" {
		fmt.Fprintln(w, line)
	}
}

// commitForm is the forms of commit, for a command line that is none of them.
const commitForm = "commit [-comment C] [-confirm 5m] [-if-match N]   apply the candidate\n" +
	"commit check                                      check the candidate, apply nothing"

// commitCheck is `commit check`: what a commit of the candidate would do, without
// doing it. The router checks the candidate as a commit does before it applies
// anything and plans the changes. It does not touch the candidate, what runs, what
// is saved, or a commit that waits to be confirmed.
func commitCheck(ctx context.Context, c *client.Client, asJSON bool) error {
	res, err := c.Validate(ctx)
	if err != nil {
		var ae *client.APIError
		if errors.As(err, &ae) && ae.Kind == api.KindValidation {
			return fmt.Errorf("commit check: a commit would be refused: %s\n(nothing was applied)", ae.Msg)
		}
		return err
	}
	if asJSON {
		return printJSON(res)
	}
	fmt.Print(res.Plan)
	fmt.Println("commit check: the candidate is in order. Nothing was applied.")
	restarts := 0
	for _, ch := range res.Changes {
		if ch.PortRestart {
			restarts++
		}
	}
	// A planned change is a commit, whatever else the answer says.
	publishes := res.Publishes || len(res.Changes) != 0
	switch {
	case !publishes:
		fmt.Println("The candidate is what runs: a commit makes no new generation.")
	case len(res.Changes) == 0:
		// "No changes." is not all of it: such a commit is still a commit.
		fmt.Println("The candidate differs from what runs only in parts that are inactive or in comments:")
		fmt.Println("a commit changes nothing that runs, and makes a new generation.")
	case restarts == 0:
		fmt.Println("No port restarts: a commit applies this without taking a port down.")
	case restarts == 1:
		fmt.Printf("1 of the %d changes restarts the ports: a commit takes every port down and up again.\n", len(res.Changes))
	default:
		fmt.Printf("%d of the %d changes restart the ports: a commit takes every port down and up again.\n", restarts, len(res.Changes))
	}
	switch {
	case res.ConfirmPending != 0 && publishes:
		fmt.Printf("Generation %d waits to be confirmed. A commit now makes it permanent: it is no longer\n", res.ConfirmPending)
		fmt.Println("rolled back by itself. A commit with -confirm is checked for its own way back as well,")
		fmt.Println("which this check does not do.")
	case res.ConfirmPending != 0:
		fmt.Printf("Generation %d waits to be confirmed, and goes back by itself unless it is.\n", res.ConfirmPending)
	}
	printWarnings(res.Warnings)
	// What it cannot know.
	fmt.Println()
	fmt.Println("A check does not open a device or a socket. What only fails then shows when the")
	fmt.Println("candidate is committed: a port that will not open, a listener's address in use.")
	if publishes {
		// With nothing to publish, -confirm arms no timer.
		fmt.Println("`commit -confirm 5m` goes back by itself unless it is confirmed.")
	}
	return nil
}
