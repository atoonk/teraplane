// rib-agent is an example external route source for Teraplane's RIB. It shows
// how a control-plane program — a BGP speaker, a health checker, an orchestrator
// — dynamically programs the dataplane over the management API, without ever
// touching the config file.
//
// The pattern it demonstrates is the "protocol seat":
//
//   - register an ephemeral source with an administrative distance and a lease
//     (TTL). The source's routes compete with statics/connected by distance and
//     never enter the running config; a commit or rollback leaves them untouched.
//   - hold the lease with a heartbeat. If this agent dies, the daemon withdraws
//     its routes when the lease lapses — a crashed BGP speaker can't strand routes.
//   - announce / withdraw routes as they're learned (incremental), or push the
//     whole desired table with :sync (level-triggered, like a BGP RIB-out).
//
// Run it against a lab daemon (see the two-interface quickstart), then watch the
// routes appear with `teractl show rib` / `teractl show routes`.
//
//	sudo rib-agent -demo                        # scripted announce/withdraw/sync
//	sudo rib-agent -source bgp -distance 20      # then type commands on stdin:
//	  announce 10.9.0.0/16 192.168.1.10
//	  withdraw 10.9.0.0/16
//	  sync
//	  dump
//
// A real BGP daemon feeds this the same way: translate its updates into
// `announce <prefix> <nexthop>` / `withdraw <prefix>` lines (e.g. an exabgp
// `process` script piping into this agent's stdin), or call the same
// client.RibPush / RibDelete methods directly.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/client"
)

func main() {
	sock := flag.String("socket", client.DefaultSocket, "management API unix socket")
	source := flag.String("source", "bgp-agent", "RIB source name")
	distance := flag.Int("distance", 20, "administrative distance (eBGP 20, OSPF 110, iBGP 200)")
	ttl := flag.Duration("ttl", 30*time.Second, "lease TTL: routes withdraw if the agent stops refreshing (0 = no lease)")
	table := flag.String("table", "main", "routing table")
	demo := flag.Bool("demo", false, "run a scripted demo instead of reading commands from stdin")
	flag.Parse()

	c := client.New(*sock)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	a := &agent{c: c, source: *source, table: *table, distance: uint8(*distance),
		ttlSec: int(ttl.Seconds()), want: map[string]api.RibRoute{}}

	// Register the source (idempotent PUT). Distance + TTL are the lease terms.
	if err := a.register(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "rib-agent: register source: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "registered RIB source %q  distance=%d  ttl=%s  socket=%s\n",
		*source, *distance, ttl, *sock)

	// Heartbeat: a write refreshes the lease, so re-register at ttl/2 to hold it
	// while we're alive. Stop it (and everything else) when ctx is cancelled.
	var hb sync.WaitGroup
	if a.ttlSec > 0 {
		hb.Add(1)
		go func() {
			defer hb.Done()
			t := time.NewTicker(*ttl / 2)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					if err := a.register(ctx); err != nil && ctx.Err() == nil {
						fmt.Fprintf(os.Stderr, "heartbeat: %v\n", err)
					}
				}
			}
		}()
	}

	if *demo {
		a.runDemo(ctx)
	} else {
		a.repl(ctx)
	}

	// Clean shutdown: withdraw everything this source installed. (Skipping this —
	// e.g. a crash — is exactly what the lease protects against.)
	stop()
	hb.Wait()
	cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := c.UnregisterRibSource(cctx, *source); err != nil {
		fmt.Fprintf(os.Stderr, "unregister: %v\n", err)
	} else {
		fmt.Fprintf(os.Stderr, "unregistered %q: routes withdrawn\n", *source)
	}
}

type agent struct {
	c        *client.Client
	source   string
	table    string
	distance uint8
	ttlSec   int

	mu   sync.Mutex
	want map[string]api.RibRoute // desired set (this agent's "RIB-out"), keyed by prefix
}

func (a *agent) register(ctx context.Context) error {
	return a.c.RegisterRibSource(ctx, a.source, api.RibSourceRequest{Distance: a.distance, TTLSeconds: a.ttlSec})
}

// announce adds/replaces one route, both in the desired set and on the daemon
// (incremental — the shape a BGP UPDATE with NLRI maps onto).
func (a *agent) announce(ctx context.Context, prefix, nextHop string, metric uint32) error {
	r := api.RibRoute{Table: a.table, Prefix: prefix, NextHop: nextHop, Metric: metric}
	a.mu.Lock()
	a.want[prefix] = r
	a.mu.Unlock()
	return a.c.RibPush(ctx, a.source, []api.RibRoute{r}, false)
}

// withdraw removes one route (a BGP withdrawal).
func (a *agent) withdraw(ctx context.Context, prefix string) error {
	a.mu.Lock()
	delete(a.want, prefix)
	a.mu.Unlock()
	return a.c.RibDelete(ctx, a.source, a.table, prefix)
}

// sync pushes the whole desired set declaratively — the daemon diffs and makes
// its copy match, dropping anything this source had that's no longer wanted.
// This is the level-triggered reconcile a speaker runs on reconnect or on a tick.
func (a *agent) sync(ctx context.Context) error {
	a.mu.Lock()
	routes := make([]api.RibRoute, 0, len(a.want))
	for _, r := range a.want {
		routes = append(routes, r)
	}
	a.mu.Unlock()
	return a.c.RibPush(ctx, a.source, routes, true)
}

// dump prints the daemon's view of this source's routes (status + why).
func (a *agent) dump(ctx context.Context) error {
	entries, err := a.c.Rib(ctx, a.table)
	if err != nil {
		return err
	}
	mine := entries[:0]
	for _, e := range entries {
		if e.Source == a.source {
			mine = append(mine, e)
		}
	}
	sort.Slice(mine, func(i, j int) bool { return mine[i].Prefix < mine[j].Prefix })
	tw := tabwriter.NewWriter(os.Stderr, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PREFIX\tNEXT-HOP\tDIST\tSTATUS\tWHY")
	for _, e := range mine {
		why := e.Reason
		if e.ShadowedBy != "" {
			why = "shadowed by " + e.ShadowedBy
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\n", e.Prefix, e.NextHop, e.Distance, e.Status, why)
	}
	if len(mine) == 0 {
		fmt.Fprintf(tw, "(no routes from source %q)\n", a.source)
	}
	return tw.Flush()
}

// repl reads "announce/withdraw/sync/dump/quit" commands from stdin. The scan
// runs in a goroutine so Ctrl-C is responsive even while blocked on input.
func (a *agent) repl(ctx context.Context) {
	fmt.Fprintln(os.Stderr, "commands: announce <prefix> <nexthop> [metric] | withdraw <prefix> | sync | dump | quit")
	lines := make(chan string)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	for {
		var line string
		var ok bool
		select {
		case <-ctx.Done():
			return
		case line, ok = <-lines:
			if !ok {
				return
			}
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		var err error
		switch f[0] {
		case "announce", "a":
			if len(f) < 3 {
				fmt.Fprintln(os.Stderr, "usage: announce <prefix> <nexthop> [metric]")
				continue
			}
			var metric uint32
			if len(f) > 3 {
				m, _ := strconv.ParseUint(f[3], 10, 32)
				metric = uint32(m)
			}
			err = a.announce(ctx, f[1], f[2], metric)
		case "withdraw", "w":
			if len(f) < 2 {
				fmt.Fprintln(os.Stderr, "usage: withdraw <prefix>")
				continue
			}
			err = a.withdraw(ctx, f[1])
		case "sync":
			err = a.sync(ctx)
		case "dump", "show":
			err = a.dump(ctx)
		case "quit", "exit", "q":
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown command %q\n", f[0])
			continue
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		} else if f[0] != "dump" && f[0] != "show" {
			fmt.Fprintln(os.Stderr, "ok")
		}
	}
}

// runDemo drives a scripted scenario so the example is runnable without typing.
func (a *agent) runDemo(ctx context.Context) {
	steps := []struct {
		msg string
		fn  func() error
	}{
		{"announce 10.9.0.0/16 via 192.168.1.10", func() error { return a.announce(ctx, "10.9.0.0/16", "192.168.1.10", 0) }},
		{"announce 10.20.0.0/16 via 192.168.2.10 (metric 50)", func() error { return a.announce(ctx, "10.20.0.0/16", "192.168.2.10", 50) }},
		{"dump: both should be active", a.dumpErr(ctx)},
		{"withdraw 10.9.0.0/16", func() error { return a.withdraw(ctx, "10.9.0.0/16") }},
		{"sync: reconcile the daemon to the desired set", func() error { return a.sync(ctx) }},
		{"dump: only 10.20.0.0/16 remains", a.dumpErr(ctx)},
	}
	for _, s := range steps {
		if ctx.Err() != nil {
			return
		}
		fmt.Fprintf(os.Stderr, "\n>> %s\n", s.msg)
		if err := s.fn(); err != nil {
			fmt.Fprintf(os.Stderr, "   error: %v\n", err)
		}
		sleep(ctx, 1500*time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "\ndemo done, holding the source for 5s so you can `teractl show rib`, then withdrawing")
	sleep(ctx, 5*time.Second)
}

func (a *agent) dumpErr(ctx context.Context) func() error { return func() error { return a.dump(ctx) } }

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
