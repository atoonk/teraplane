// Command localcontrol runs a standalone Tailscale test control plane for the
// performance rigs: the same in-process testcontrol + local DERP/STUN the e2e
// tier uses, but as its own process, so routers under test run as separate
// taskset-able daemons (docs/PLAN-TAILSCALE-PERF.md phase 1).
//
// It prints the control URL on stdout, then serves an admin endpoint:
//
//	GET /approve?hostname=<node>&routes=<pfx>[,<pfx>...]   approve subnet routes
//
// on -admin (default 127.0.0.1:9911). No auth key is needed by nodes; this is
// a lab-only control plane that trusts everyone who can reach it.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"tailscale.com/net/netns"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// shimTB satisfies testing.TB (via embedding) just enough for
// integration.RunDERPAndSTUN, which wants Helper/Cleanup/Logf/Fatalf.
type shimTB struct {
	testing.TB
	cleanups []func()
}

func (s *shimTB) Helper()                        {}
func (s *shimTB) Name() string                   { return "localcontrol" }
func (s *shimTB) Logf(format string, a ...any)   {}
func (s *shimTB) Errorf(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
func (s *shimTB) Fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}
func (s *shimTB) Cleanup(f func()) { s.cleanups = append(s.cleanups, f) }

func main() {
	admin := flag.String("admin", "127.0.0.1:9911", "admin endpoint (route approval)")
	host := flag.String("host", "127.0.0.1", "address to serve control and DERP on (must be reachable by every node)")
	port := flag.Int("port", 0, "fixed control port (0 = pick one). A rig that restarts this server otherwise has to rewrite every node's login-server URL")
	flag.Parse()

	netns.SetEnabled(false)
	shim := &shimTB{}
	derpMap := integration.RunDERPAndSTUN(shim, logger.Discard, *host)
	control := &testcontrol.Server{DERPMap: derpMap}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	if *host != "127.0.0.1" || *port != 0 {
		// Serve on a routable address: nodes on other machines must reach both
		// the control plane and DERP.
		ln, err := net.Listen("tcp", net.JoinHostPort(*host, strconv.Itoa(*port)))
		if err != nil {
			fmt.Fprintln(os.Stderr, "listen:", err)
			os.Exit(1)
		}
		control.HTTPTestServer.Listener.Close()
		control.HTTPTestServer.Listener = ln
	}
	control.HTTPTestServer.Start()
	defer control.HTTPTestServer.Close()
	fmt.Println(control.HTTPTestServer.URL)

	mux := http.NewServeMux()
	mux.HandleFunc("/approve", func(w http.ResponseWriter, r *http.Request) {
		hostname := r.URL.Query().Get("hostname")
		var routes []netip.Prefix
		for _, p := range strings.Split(r.URL.Query().Get("routes"), ",") {
			if p == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(p)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			routes = append(routes, pfx)
		}
		// A node that re-registers (fresh state dir, same hostname) leaves its
		// old entry in the table. Approving the FIRST match sent the routes to
		// the dead key and no live peer ever received them -- surfaced as the
		// entire benchmark load being dropped as "disallowed source" on every
		// client (round 111). Approve the NEWEST registration, and say how
		// many stale twins it shadowed.
		var k key.NodePublic
		var kID int64 = -1
		dups := 0
		for _, n := range control.AllNodes() {
			if n.Hostinfo.Hostname() == hostname {
				dups++
				if int64(n.ID) > kID {
					k, kID = n.Key, int64(n.ID)
				}
			}
		}
		if kID < 0 {
			http.Error(w, "no node named "+hostname+" (is it up yet?)", 404)
			return
		}
		control.SetSubnetRoutes(k, routes)
		if dups > 1 {
			fmt.Fprintf(w, "approved %v for %s (node id %d; WARNING: %d stale duplicate registrations shadowed)\n", routes, hostname, kID, dups-1)
		} else {
			fmt.Fprintf(w, "approved %v for %s (node id %d)\n", routes, hostname, kID)
		}
	})
	// A silent bind failure here leaves a PREVIOUS localcontrol serving the
	// admin port: approvals then land on that zombie's stale node table while
	// this process serves the map -- the round-111 failure. Die loudly instead.
	go func() {
		if err := http.ListenAndServe(*admin, mux); err != nil {
			fmt.Fprintln(os.Stderr, "admin listener:", err)
			os.Exit(1)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	for i := len(shim.cleanups) - 1; i >= 0; i-- {
		shim.cleanups[i]()
	}
}
