package main

// End-to-end Phase 1 slice test (docs/DESIGN-MGMT.md §12): boot the full
// daemon stack (config file → runner → engine → REST over UDS) on a veth
// topology, keep live traffic flowing through the router, and exercise the
// management API — including the proof requirement that forwarding is
// preserved while routes change under a running ping.
//
// Topology:  ns1(hA 10.10.1.2) ── gvE1[router]gvE2 ── (hB 10.10.2.2)ns2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	teraplane "github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/server"
)

const e2eConf = `
interfaces {
    gvE1 { driver afpacket; address 10.10.1.1/24; }
    gvE2 { driver afpacket; address 10.10.2.1/24; }
}
routing {
    table main { }
}
`

func TestE2EManagementSlice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	defer robustness.LockE2E()() // serialize root netns/veth e2e across test binaries
	ipcmd := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	for _, ns := range []string{"tera1", "tera2"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ipcmd("netns", "add", "tera1")
	ipcmd("netns", "add", "tera2")
	defer exec.Command("ip", "netns", "del", "tera1").Run()
	defer exec.Command("ip", "netns", "del", "tera2").Run()
	ipcmd("link", "add", "gvE1", "type", "veth", "peer", "name", "hA", "netns", "tera1")
	ipcmd("link", "add", "gvE2", "type", "veth", "peer", "name", "hB", "netns", "tera2")
	defer exec.Command("ip", "link", "del", "gvE1").Run()
	defer exec.Command("ip", "link", "del", "gvE2").Run()
	ipcmd("link", "set", "gvE1", "up")
	ipcmd("link", "set", "gvE2", "up")
	ipcmd("-n", "tera1", "link", "set", "hA", "up")
	ipcmd("-n", "tera2", "link", "set", "hB", "up")
	ipcmd("-n", "tera1", "addr", "add", "10.10.1.2/24", "dev", "hA")
	ipcmd("-n", "tera2", "addr", "add", "10.10.2.2/24", "dev", "hB")
	ipcmd("-n", "tera1", "route", "add", "default", "via", "10.10.1.1")
	ipcmd("-n", "tera2", "route", "add", "default", "via", "10.10.2.1")
	// a "remote" prefix that lives behind ns2
	ipcmd("-n", "tera2", "addr", "add", "10.99.0.5/32", "dev", "lo")
	for _, k := range []string{"net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.hB.rp_filter=0"} {
		exec.Command("ip", "netns", "exec", "tera2", "sysctl", "-qw", k).Run()
	}

	// --- boot the daemon stack in-process ---------------------------------
	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	if err := os.WriteFile(confPath, []byte(e2eConf), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(confPath, e2eConf)
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatal(err)
	}
	run, err := runner.Start(cfg.Effective(), 64)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(cfg, run, confPath, dir)
	defer func() { eng.Runner().Stop() }() // port replaces swap the runner
	srv := server.New(eng, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	sock := filepath.Join(dir, "api.sock")
	go func() { _ = srv.ListenAndServe(sock) }()
	defer srv.Shutdown(2 * time.Second)

	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	call := func(method, path string, body string) (int, []byte) {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, "http://teraplane"+path, rd)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	result := func(b []byte, v any) {
		t.Helper()
		var env api.Response
		if err := json.Unmarshal(b, &env); err != nil {
			t.Fatalf("bad envelope: %v: %s", err, b)
		}
		if env.Type == "error" {
			t.Fatalf("api error: %+v", env.Error)
		}
		if v != nil {
			if err := json.Unmarshal(env.Result, v); err != nil {
				t.Fatalf("bad result: %v: %s", err, env.Result)
			}
		}
	}

	// wait for the API and basic forwarding (glean ARP has to resolve)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("api socket never appeared")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := pingOK(t, "tera1", "10.10.2.2", 10); err != nil {
		t.Fatalf("baseline forwarding through router failed: %v", err)
	}

	// --- continuous traffic for the rest of the test ----------------------
	pingCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pingDone := make(chan string, 1)
	go func() {
		cmd := exec.CommandContext(pingCtx, "ip", "netns", "exec", "tera1",
			"ping", "-i", "0.02", "-w", "20", "-q", "10.10.2.2")
		// Stop with SIGINT, not the default SIGKILL: ping only prints the
		// statistics block (which the continuity verdict parses) on a clean
		// exit. On a fast box the live window finishes well inside the 20s
		// deadline, and a SIGKILLed ping yields no summary at all.
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 5 * time.Second // SIGKILL backstop if ping ignores INT
		out, _ := cmd.CombinedOutput()
		pingDone <- string(out)
	}()

	// --- status + state endpoints ------------------------------------------
	var st api.Status
	code, b := call("GET", "/v1/status", "")
	if code != 200 {
		t.Fatalf("status: %d %s", code, b)
	}
	result(b, &st)
	if st.Generation != 1 || st.Workers != 1 {
		t.Fatalf("status: %+v", st)
	}
	var ifs []api.Interface
	_, b = call("GET", "/v1/state/interfaces", "")
	result(b, &ifs)
	if len(ifs) != 2 || ifs[0].Name != "gvE1" || ifs[0].Driver != "afpacket" {
		t.Fatalf("interfaces: %+v", ifs)
	}
	var routes []api.Route
	_, b = call("GET", "/v1/state/routes?table=main", "")
	result(b, &routes)
	connected := 0
	for _, r := range routes {
		if r.Origin == "connected" {
			connected++
		}
	}
	if connected != 2 {
		t.Fatalf("want 2 connected routes: %+v", routes)
	}

	// --- imperative route add while traffic flows --------------------------
	code, b = call("POST", "/v1/routes", `{"prefix":"10.99.0.0/16","nextHop":"10.10.2.2"}`)
	if code != 201 {
		t.Fatalf("route add: %d %s", code, b)
	}
	if err := pingOK(t, "tera1", "10.99.0.5", 10); err != nil {
		t.Fatalf("routed prefix unreachable after API add: %v", err)
	}

	// active config + file reflect the change (one write path)
	var doc api.ConfigDoc
	_, b = call("GET", "/v1/config/active", "")
	result(b, &doc)
	if !strings.Contains(doc.Text, "route 10.99.0.0/16 { next-hop 10.10.2.2; }") {
		t.Fatalf("active config missing route:\n%s", doc.Text)
	}
	onDisk, _ := os.ReadFile(confPath)
	if !bytes.Contains(onDisk, []byte("10.99.0.0/16")) {
		t.Fatal("config file not persisted on commit")
	}
	if doc.Generation != 2 {
		t.Fatalf("generation: %d", doc.Generation)
	}

	// RIB shadowing: a static equal to a connected prefix must NOT reach
	// the FIB (pre-RIB it clobbered the glean adjacency and broke the LAN)
	code, b = call("POST", "/v1/routes", `{"prefix":"10.10.2.0/24","nextHop":"10.10.1.2"}`)
	if code != 201 {
		t.Fatalf("shadowed static add: %d %s", code, b)
	}
	if err := pingOK(t, "tera1", "10.10.2.2", 5); err != nil {
		t.Fatalf("connected subnet broken by shadowed static: %v", err)
	}
	var shadowRoutes []api.Route
	_, b = call("GET", "/v1/state/routes?table=main", "")
	result(b, &shadowRoutes)
	for _, rt := range shadowRoutes {
		if rt.Prefix == "10.10.2.0/24" && rt.Origin != "connected" {
			t.Fatalf("connected route displaced in FIB: %+v", rt)
		}
	}
	if code, _ = call("DELETE", "/v1/routes/main/10.10.2.0%2F24", ""); code != 200 {
		t.Fatal("shadowed static delete failed")
	}
	if err := pingOK(t, "tera1", "10.10.2.2", 5); err != nil {
		t.Fatalf("connected subnet broken by shadowed static removal: %v", err)
	}

	// --- delete + candidate/diff/commit cycle -------------------------------
	code, _ = call("DELETE", "/v1/routes/main/10.99.0.0%2F16", "")
	if code != 200 {
		t.Fatalf("route delete: %d", code)
	}
	if pingOK(t, "tera1", "10.99.0.5", 3) == nil {
		t.Fatal("route still forwarding after delete")
	}
	// full-document candidate replace: re-add the route
	newConf := strings.Replace(e2eConf, "table main { }",
		"table main { route 10.99.0.0/16 { next-hop 10.10.2.2; } }", 1)
	code, b = call("PUT", "/v1/config/candidate", newConf)
	if code != 200 {
		t.Fatalf("candidate put: %d %s", code, b)
	}
	var diff api.DiffResult
	_, b = call("GET", "/v1/config/diff", "")
	result(b, &diff)
	if !strings.Contains(diff.Plan, "+ route main 10.99.0.0/16") {
		t.Fatalf("diff plan wrong:\n%s", diff.Plan)
	}
	code, b = call("POST", "/v1/config/commit", `{"comment":"e2e"}`)
	if code != 200 {
		t.Fatalf("commit: %d %s", code, b)
	}
	if err := pingOK(t, "tera1", "10.99.0.5", 10); err != nil {
		t.Fatalf("route not restored by commit: %v", err)
	}

	// --- error paths ---------------------------------------------------------
	// validation error: unresolvable next-hop
	code, _ = call("POST", "/v1/routes", `{"prefix":"10.98.0.0/16","nextHop":"172.16.9.9"}`)
	if code != 400 {
		t.Fatalf("bad next-hop accepted: %d", code)
	}
	// If-Match precondition
	req, _ := http.NewRequest("POST", "http://teraplane/v1/routes",
		strings.NewReader(`{"prefix":"10.97.0.0/16","nextHop":"10.10.2.2"}`))
	req.Header.Set("If-Match", `"1"`)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 412 {
		t.Fatalf("stale If-Match not rejected: %d", resp.StatusCode)
	}
	// 404
	code, _ = call("DELETE", "/v1/routes/main/10.55.0.0%2F16", "")
	if code != 404 {
		t.Fatalf("missing route delete: %d", code)
	}

	// --- Phase 2: live lifecycle under the same continuous ping -------------

	// routes:batch — atomic multi-route change
	code, b = call("POST", "/v1/routes:batch",
		`{"routes":[{"prefix":"10.90.0.0/16","nextHop":"10.10.2.2"},
		            {"prefix":"10.91.0.0/16","nextHop":"10.10.2.2"}]}`)
	if code != 200 {
		t.Fatalf("routes:batch: %d %s", code, b)
	}
	var routesNow []api.Route
	_, b = call("GET", "/v1/state/routes?table=main", "")
	result(b, &routesNow)
	batchSeen := 0
	for _, rt := range routesNow {
		if rt.Prefix == "10.90.0.0/16" || rt.Prefix == "10.91.0.0/16" {
			batchSeen++
		}
	}
	if batchSeen != 2 {
		t.Fatalf("batch routes not installed: %+v", routesNow)
	}
	// batch with one bad entry is all-or-nothing
	code, _ = call("POST", "/v1/routes:batch",
		`{"routes":[{"prefix":"10.92.0.0/16","nextHop":"10.10.2.2"},
		            {"prefix":"10.93.0.0/16","nextHop":"172.31.9.9"}]}`)
	if code != 400 {
		t.Fatalf("bad batch accepted: %d", code)
	}
	_, b = call("GET", "/v1/state/routes?table=main", "")
	result(b, &routesNow)
	for _, rt := range routesNow {
		if rt.Prefix == "10.92.0.0/16" {
			t.Fatal("failed batch partially applied")
		}
	}

	// live secondary address on gvE2
	ipcmd("-n", "tera2", "addr", "add", "10.20.2.2/24", "dev", "hB")
	var cand api.ConfigDoc
	_, b = call("GET", "/v1/config/candidate", "")
	result(b, &cand)
	withAddr := strings.Replace(cand.Text, "address 10.10.2.1/24;",
		"address 10.10.2.1/24;\n        address 10.20.2.1/24;", 1)
	if code, b = call("PUT", "/v1/config/candidate", withAddr); code != 200 {
		t.Fatalf("candidate put addr: %d %s", code, b)
	}
	var commitRes api.CommitResult
	code, b = call("POST", "/v1/config/commit", "")
	if code != 200 {
		t.Fatalf("commit addr: %d %s", code, b)
	}
	result(b, &commitRes)
	for _, c := range commitRes.Changes {
		if c.PortRestart {
			t.Fatalf("address add flagged port restart: %+v", c)
		}
	}
	if err := pingOK(t, "tera1", "10.20.2.2", 10); err != nil {
		t.Fatalf("live-added address not forwarding: %v", err)
	}

	// live VLAN subinterface on gvE1
	ipcmd("-n", "tera1", "link", "add", "link", "hA", "name", "hA.55", "type", "vlan", "id", "55")
	ipcmd("-n", "tera1", "link", "set", "hA.55", "up")
	ipcmd("-n", "tera1", "addr", "add", "10.55.0.2/24", "dev", "hA.55")
	ipcmd("-n", "tera1", "route", "add", "10.90.0.0/16", "via", "10.55.0.1")
	ipcmd("-n", "tera2", "addr", "add", "10.90.0.5/32", "dev", "lo")
	exec.Command("ip", "netns", "exec", "tera1", "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0").Run()

	_, b = call("GET", "/v1/config/candidate", "")
	result(b, &cand)
	withVlan := strings.Replace(cand.Text, "driver afpacket;",
		"driver afpacket;\n        vlan 55 { address 10.55.0.1/24; }", 1) // gvE1 sorts first
	if code, b = call("PUT", "/v1/config/candidate", withVlan); code != 200 {
		t.Fatalf("candidate put vlan: %d %s", code, b)
	}
	code, b = call("POST", "/v1/config/commit", "")
	if code != 200 {
		t.Fatalf("commit vlan: %d %s", code, b)
	}
	result(b, &commitRes)
	if !strings.Contains(commitRes.Plan, "+ vlan gvE1.55") || strings.Contains(commitRes.Plan, "port restart") {
		t.Fatalf("vlan plan wrong:\n%s", commitRes.Plan)
	}
	// traffic enters via the new tagged subinterface, exits untagged
	if err := pingOK(t, "tera1", "10.90.0.5", 10); err != nil {
		t.Fatalf("VLAN subinterface not forwarding: %v", err)
	}

	// live VLAN delete: the path via vlan 55 goes away
	_, b = call("GET", "/v1/config/candidate", "")
	result(b, &cand)
	noVlan := strings.Replace(cand.Text, "vlan 55 {\n            address 10.55.0.1/24;\n        }\n", "", 1)
	if code, b = call("PUT", "/v1/config/candidate", noVlan); code != 200 {
		t.Fatalf("candidate del vlan: %d %s", code, b)
	}
	if code, b = call("POST", "/v1/config/commit", ""); code != 200 {
		t.Fatalf("commit del vlan: %d %s", code, b)
	}
	if pingOK(t, "tera1", "10.90.0.5", 2) == nil {
		t.Fatal("removed VLAN still forwarding")
	}

	// --- continuity verdict for the LIVE window ------------------------------
	cancel()
	out := <-pingDone
	loss, ok := parseLoss(out)
	if !ok {
		t.Fatalf("cannot parse ping output:\n%s", out)
	}
	if loss > 2.0 { // live changes must not disturb unrelated forwarding
		t.Fatalf("forwarding disrupted during live changes: %.1f%% loss\n%s", loss, out)
	}
	t.Logf("continuous ping through live commits (routes, batch, address, VLAN add/del): %.1f%% loss", loss)

	// --- port replace: attribute change restarts ports, forwarding recovers --
	_, b = call("GET", "/v1/config/candidate", "")
	result(b, &cand)
	withCores := strings.Replace(cand.Text, "driver afpacket;", "driver afpacket;\n        cores [ 0 ];", 1)
	if code, b = call("PUT", "/v1/config/candidate", withCores); code != 200 {
		t.Fatalf("candidate put cores: %d %s", code, b)
	}
	code, b = call("POST", "/v1/config/commit", "")
	if code != 200 {
		t.Fatalf("commit cores: %d %s", code, b)
	}
	result(b, &commitRes)
	if !strings.Contains(commitRes.Plan, "-/+ port gvE1") || !strings.Contains(commitRes.Plan, "port restart") {
		t.Fatalf("port replace plan wrong:\n%s", commitRes.Plan)
	}
	if err := pingOK(t, "tera1", "10.10.2.2", 15); err != nil {
		t.Fatalf("forwarding did not recover after port restart: %v", err)
	}
	if err := pingOK(t, "tera1", "10.99.0.5", 10); err != nil {
		t.Fatalf("routes not reprogrammed after port restart: %v", err)
	}

	// --- bridge domains: port add (restart) + live L2/L3 mode flip ----------
	for _, ns := range []string{"tera3", "tera4"} {
		exec.Command("ip", "netns", "del", ns).Run()
	}
	ipcmd("netns", "add", "tera3")
	ipcmd("netns", "add", "tera4")
	defer exec.Command("ip", "netns", "del", "tera3").Run()
	defer exec.Command("ip", "netns", "del", "tera4").Run()
	ipcmd("link", "add", "gvB1", "type", "veth", "peer", "name", "hC", "netns", "tera3")
	ipcmd("link", "add", "gvB2", "type", "veth", "peer", "name", "hD", "netns", "tera4")
	defer exec.Command("ip", "link", "del", "gvB1").Run()
	defer exec.Command("ip", "link", "del", "gvB2").Run()
	ipcmd("link", "set", "gvB1", "up")
	ipcmd("link", "set", "gvB2", "up")
	ipcmd("-n", "tera3", "link", "set", "hC", "up")
	ipcmd("-n", "tera4", "link", "set", "hD", "up")
	ipcmd("-n", "tera3", "addr", "add", "10.60.0.3/24", "dev", "hC")
	ipcmd("-n", "tera4", "addr", "add", "10.60.0.4/24", "dev", "hD")

	_, b = call("GET", "/v1/config/candidate", "")
	result(b, &cand)
	withBridge := strings.Replace(cand.Text, "interfaces {",
		`interfaces {
    gvB1 { driver afpacket; bridge-domain lan; }
    gvB2 { driver afpacket; bridge-domain lan; }`, 1) +
		"bridge-domains { lan { } }\n"
	if code, b = call("PUT", "/v1/config/candidate", withBridge); code != 200 {
		t.Fatalf("candidate put bridge: %d %s", code, b)
	}
	code, b = call("POST", "/v1/config/commit", "")
	if code != 200 {
		t.Fatalf("commit bridge: %d %s", code, b)
	}
	// two hosts on one subnet, bridged through the dataplane
	if err := pingOK(t, "tera3", "10.60.0.4", 15); err != nil {
		t.Fatalf("bridge not forwarding after port add: %v", err)
	}

	// live mode flip: gvB2 leaves the bridge -> flood has no other member
	_, b = call("GET", "/v1/config/candidate", "")
	result(b, &cand)
	noBd := strings.Replace(cand.Text, "driver afpacket;\n        bridge-domain lan;\n    }\n    gvE1", "driver afpacket;\n    }\n    gvE1", 1)
	if noBd == cand.Text {
		t.Fatalf("bridge flip: pattern not found in candidate:\n%s", cand.Text)
	}
	if code, b = call("PUT", "/v1/config/candidate", noBd); code != 200 {
		t.Fatalf("candidate put unbridge: %d %s", code, b)
	}
	code, b = call("POST", "/v1/config/commit", "")
	if code != 200 {
		t.Fatalf("commit unbridge: %d %s", code, b)
	}
	result(b, &commitRes)
	if strings.Contains(commitRes.Plan, "port restart") {
		t.Fatalf("L2/L3 flip should be live:\n%s", commitRes.Plan)
	}
	if pingOK(t, "tera3", "10.60.0.4", 2) == nil {
		t.Fatal("bridge still forwarding after member left")
	}
	// and back — live rejoin restores bridging
	if code, b = call("PUT", "/v1/config/candidate", cand.Text); code != 200 {
		t.Fatalf("candidate put rebridge: %d %s", code, b)
	}
	if code, b = call("POST", "/v1/config/commit", ""); code != 200 {
		t.Fatalf("commit rebridge: %d %s", code, b)
	}
	if err := pingOK(t, "tera3", "10.60.0.4", 10); err != nil {
		t.Fatalf("bridge not restored by live rejoin: %v", err)
	}

	// --- Phase 3: inactive:, rollback ring, confirmed commit ----------------

	// deactivate the 10.99.0.0/16 route: config keeps it, dataplane loses it
	_, b = call("GET", "/v1/config/candidate", "")
	result(b, &cand)
	deact := strings.Replace(cand.Text, "route 10.99.0.0/16",
		"inactive: route 10.99.0.0/16", 1)
	if code, b = call("PUT", "/v1/config/candidate", deact); code != 200 {
		t.Fatalf("candidate deactivate: %d %s", code, b)
	}
	code, b = call("POST", "/v1/config/commit", `{"comment":"park the drain route"}`)
	if code != 200 {
		t.Fatalf("commit deactivate: %d %s", code, b)
	}
	result(b, &commitRes)
	if !strings.Contains(commitRes.Plan, "- route main 10.99.0.0/16") {
		t.Fatalf("deactivate plan wrong:\n%s", commitRes.Plan)
	}
	if pingOK(t, "tera1", "10.99.0.5", 2) == nil {
		t.Fatal("inactive route still forwarding")
	}
	_, b = call("GET", "/v1/config/active", "")
	result(b, &doc)
	if !strings.Contains(doc.Text, "inactive: route 10.99.0.0/16") {
		t.Fatalf("inactive route missing from active config:\n%s", doc.Text)
	}
	// reactivate = one-word edit, plan shows the add
	react := strings.Replace(doc.Text, "inactive: route 10.99.0.0/16", "route 10.99.0.0/16", 1)
	call("PUT", "/v1/config/candidate", react)
	if code, _ = call("POST", "/v1/config/commit", ""); code != 200 {
		t.Fatal("commit reactivate failed")
	}
	if err := pingOK(t, "tera1", "10.99.0.5", 10); err != nil {
		t.Fatalf("reactivated route not forwarding: %v", err)
	}

	// rollback ring: history exists, rollback 1 restores the previous config
	var recs []api.CommitRecord
	_, b = call("GET", "/v1/config/commits", "")
	result(b, &recs)
	if len(recs) < 5 {
		t.Fatalf("ring too small: %d entries", len(recs))
	}
	if recs[len(recs)-1].Comment != "boot" {
		t.Fatalf("oldest entry should be boot: %+v", recs[len(recs)-1])
	}
	// rollback 1 = the deactivated-route config; commit it and the route dies
	if code, b = call("POST", "/v1/config/rollback/1", ""); code != 200 {
		t.Fatalf("rollback: %d %s", code, b)
	}
	var diffRes api.DiffResult
	_, b = call("GET", "/v1/config/diff", "")
	result(b, &diffRes)
	if !strings.Contains(diffRes.Plan, "- route main 10.99.0.0/16") {
		t.Fatalf("rollback diff wrong:\n%s", diffRes.Plan)
	}
	call("POST", "/v1/config/discard", "") // don't apply; ring verified

	// confirmed commit: break the 10.99 route, never confirm, watch it heal
	_, b = call("GET", "/v1/config/candidate", "")
	result(b, &cand)
	broken := strings.Replace(cand.Text, "route 10.99.0.0/16 { next-hop 10.10.2.2; }",
		"route 10.99.0.0/16 { next-hop 10.10.1.2; }", 1) // wrong side: blackholes
	if broken == cand.Text {
		t.Fatalf("confirm test: pattern not found:\n%s", cand.Text)
	}
	call("PUT", "/v1/config/candidate", broken)
	code, b = call("POST", "/v1/config/commit", `{"comment":"oops","confirmSeconds":3}`)
	if code != 200 {
		t.Fatalf("confirmed commit: %d %s", code, b)
	}
	_, b = call("GET", "/v1/status", "")
	result(b, &st)
	if st.ConfirmDeadline == "" {
		t.Fatal("status missing confirm deadline")
	}
	if pingOK(t, "tera1", "10.99.0.5", 2) == nil {
		t.Fatal("broken route unexpectedly forwarding") // sanity: it IS broken
	}
	// do NOT confirm; the timer must restore the previous config
	deadlineWait := time.Now().Add(10 * time.Second)
	healed := false
	for time.Now().Before(deadlineWait) {
		if pingOK(t, "tera1", "10.99.0.5", 1) == nil {
			healed = true
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !healed {
		t.Fatal("auto-rollback did not restore forwarding")
	}
	_, b = call("GET", "/v1/config/active", "")
	result(b, &doc)
	if !strings.Contains(doc.Text, "route 10.99.0.0/16 { next-hop 10.10.2.2; }") {
		t.Fatalf("auto-rollback config wrong:\n%s", doc.Text)
	}
	st = api.Status{} // fresh decode: omitempty fields don't overwrite
	_, b = call("GET", "/v1/status", "")
	result(b, &st)
	if st.ConfirmDeadline != "" {
		t.Fatal("confirm still pending after auto-rollback")
	}

	// confirmed commit that IS confirmed sticks
	call("PUT", "/v1/config/candidate", broken)
	call("POST", "/v1/config/commit", `{"comment":"intentional","confirmSeconds":60}`)
	if code, _ = call("POST", "/v1/config/commit/confirm", ""); code != 200 {
		t.Fatal("confirm failed")
	}
	if pingOK(t, "tera1", "10.99.0.5", 2) == nil {
		t.Fatal("confirmed config was rolled back anyway")
	}
	// second confirm is a 409 (nothing pending)
	if code, _ = call("POST", "/v1/config/commit/confirm", ""); code != 409 {
		t.Fatalf("double confirm: %d", code)
	}
	// restore the good route for the final graph check
	call("PUT", "/v1/config/candidate", cand.Text)
	call("POST", "/v1/config/commit", "")

	// --- Phase 4: client package, SSE events, set-paths, teractl ----------
	cl := teraplane.New(sock)
	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	evCh, err := cl.Events(cctx, 0, []api.EventType{api.EventCommit})
	if err != nil {
		t.Fatalf("events subscribe: %v", err)
	}
	// drain the replayed history so we only see the next commit
	drained := 0
	for draining := true; draining; {
		select {
		case <-evCh:
			drained++
		case <-time.After(300 * time.Millisecond):
			draining = false
		}
	}

	// set-path edit through the client + commit
	if err := cl.ApplySet(cctx, "set routing table main route 10.42.0.0/16 next-hop 10.10.2.2"); err != nil {
		t.Fatalf("client ApplySet: %v", err)
	}
	diffRes2, err := cl.Diff(cctx)
	if err != nil || !strings.Contains(diffRes2.Plan, "+ route main 10.42.0.0/16") {
		t.Fatalf("client diff: %v\n%s", err, diffRes2.Plan)
	}
	commitRes2, err := cl.Commit(cctx, api.CommitRequest{Comment: "via set-path"})
	if err != nil {
		t.Fatalf("client commit: %v", err)
	}
	// the SSE event for that commit arrives with matching payload
	select {
	case ev := <-evCh:
		var ce api.CommitEvent
		if ev.Type != api.EventCommit || json.Unmarshal(ev.Data, &ce) != nil ||
			ce.Generation != commitRes2.Generation || ce.Comment != "via set-path" {
			t.Fatalf("commit event wrong: %+v (want gen %d)", ev, commitRes2.Generation)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no commit event on SSE stream")
	}

	// typed error handling through the client
	err = cl.DeleteRoute(cctx, "main", "10.77.77.0/24")
	var apiErr *teraplane.APIError
	if !errors.As(err, &apiErr) || apiErr.Kind != api.KindNotFound || !teraplane.IsNotFound(err) {
		t.Fatalf("client error typing: %v", err)
	}
	// per-interface RX accounting is live
	ifs2, err := cl.Interfaces(cctx)
	if err != nil {
		t.Fatal(err)
	}
	rxSeen := false
	for _, i := range ifs2 {
		if i.RxPackets > 0 {
			rxSeen = true
		}
	}
	if !rxSeen {
		t.Fatalf("no per-interface RX counts: %+v", ifs2)
	}

	// teractl: the real binary against the live daemon
	ctlBin := filepath.Join(dir, "teractl")
	if out, err := exec.Command("go", "build", "-o", ctlBin, "github.com/atoonk/teraplane/cmd/teractl").CombinedOutput(); err != nil {
		t.Fatalf("build teractl: %v: %s", err, out)
	}
	ctl := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(ctlBin, append([]string{"-socket", sock}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("teractl %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	if out := ctl("status"); !strings.Contains(out, "generation") {
		t.Fatalf("teractl status: %s", out)
	}
	if out := ctl("show", "routes"); !strings.Contains(out, "10.42.0.0/16") ||
		!strings.Contains(out, "connected") {
		t.Fatalf("teractl show routes: %s", out)
	}
	if out := ctl("set", "routing", "table", "main", "route", "10.43.0.0/16", "next-hop", "10.10.2.2"); !strings.Contains(out, "+ route main 10.43.0.0/16") {
		t.Fatalf("teractl set: %s", out)
	}
	if out := ctl("commit", "-comment", "from teractl"); !strings.Contains(out, "commit complete") {
		t.Fatalf("teractl commit: %s", out)
	}
	if out := ctl("show", "commits"); !strings.Contains(out, "from teractl") ||
		!strings.Contains(out, "boot") {
		t.Fatalf("teractl show commits: %s", out)
	}
	if out := ctl("show", "interfaces"); !strings.Contains(out, "gvE1") {
		t.Fatalf("teractl show interfaces: %s", out)
	}
	// deactivate through teractl, then roll it back through teractl
	ctl("deactivate", "routing", "table", "main", "route", "10.43.0.0/16")
	ctl("commit")
	if out := ctl("show", "config"); !strings.Contains(out, "inactive: route 10.43.0.0/16") {
		t.Fatalf("teractl deactivate: %s", out)
	}
	if out := ctl("rollback", "1"); !strings.Contains(out, "+ route main 10.43.0.0/16") {
		t.Fatalf("teractl rollback diff: %s", out)
	}
	ctl("commit", "-comment", "rollback 1")
	if out := ctl("show", "config"); strings.Contains(out, "inactive: route 10.43.0.0/16") {
		t.Fatalf("rollback commit didn't reactivate: %s", out)
	}

	var g []api.GraphNode
	_, b = call("GET", "/v1/state/graph", "")
	result(b, &g)
	if len(g) == 0 {
		t.Fatal("no graph stats")
	}
	t.Logf("phase 4: SSE ok (replayed %d), client + teractl end-to-end ok", drained)

	// --- Phase 5: ephemeral sources, selection under traffic, explain -------
	defer eng.Close()
	ipcmd("-n", "tera2", "addr", "add", "10.70.0.5/32", "dev", "lo")
	routeEvents, err := cl.Events(cctx, 0, []api.EventType{api.EventRoute})
	if err != nil {
		t.Fatal(err)
	}
	nextRouteEvent := func(wantOp string) {
		t.Helper()
		deadline := time.After(8 * time.Second)
		for {
			select {
			case ev := <-routeEvents:
				var re api.RouteEvent
				if json.Unmarshal(ev.Data, &re) == nil {
					for _, op := range re.Ops {
						if strings.Contains(op, wantOp) {
							return
						}
					}
				}
			case <-deadline:
				t.Fatalf("no route event containing %q", wantOp)
			}
		}
	}

	// external agent injects a route with a 3s lease
	if err := cl.RegisterRibSource(cctx, "probe", api.RibSourceRequest{TTLSeconds: 3}); err != nil {
		t.Fatal(err)
	}
	if err := cl.RibPush(cctx, "probe", []api.RibRoute{
		{Prefix: "10.70.0.0/16", NextHop: "10.10.2.2"}}, false); err != nil {
		t.Fatal(err)
	}
	nextRouteEvent("add main 10.70.0.0/16")
	if err := pingOK(t, "tera1", "10.70.0.5", 10); err != nil {
		t.Fatalf("ephemeral route not forwarding: %v", err)
	}

	// show route lookup explains the full chain
	lk, err := cl.Lookup(cctx, "main", "10.70.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if lk.RIB == nil || lk.RIB.Best.Source != "probe" || lk.RIB.Prefix != "10.70.0.0/16" {
		t.Fatalf("lookup RIB layer wrong: %+v", lk.RIB)
	}
	if lk.FIB == nil || !lk.FIB.Matched || lk.FIB.NextHop != "10.10.2.2" ||
		lk.FIB.Interface != "gvE2" || !lk.FIB.Resolved || lk.FIB.NeighborMAC == "" {
		t.Fatalf("lookup FIB layer wrong: %+v", lk.FIB)
	}

	// a config static (distance 1) takes over — deliberately via the wrong
	// side, so the takeover is observable as traffic breaking
	if err := cl.ApplySet(cctx, "set routing table main route 10.70.0.0/16 next-hop 10.10.1.2"); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Commit(cctx, api.CommitRequest{}); err != nil {
		t.Fatal(err)
	}
	if pingOK(t, "tera1", "10.70.0.5", 2) == nil {
		t.Fatal("static did not take over (ephemeral still forwarding)")
	}
	lk, _ = cl.Lookup(cctx, "main", "10.70.0.5")
	if lk.RIB.Best.Source != "static" {
		t.Fatalf("static not selected: %+v", lk.RIB.Best)
	}
	shadowSeen := false
	for _, c := range lk.RIB.Candidates {
		if c.Source == "probe" && c.Status == "shadowed" && c.ShadowedBy == "static" && c.Reason != "" {
			shadowSeen = true
		}
	}
	if !shadowSeen {
		t.Fatalf("probe not explained as shadowed: %+v", lk.RIB.Candidates)
	}
	// remove the static (keep the probe lease alive) → ephemeral resumes
	if err := cl.ApplySet(cctx, "delete routing table main route 10.70.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if err := cl.RibPush(cctx, "probe", []api.RibRoute{
		{Prefix: "10.70.0.0/16", NextHop: "10.10.2.2"}}, false); err != nil { // refresh lease
		t.Fatal(err)
	}
	if _, err := cl.Commit(cctx, api.CommitRequest{}); err != nil {
		t.Fatal(err)
	}
	if err := pingOK(t, "tera1", "10.70.0.5", 10); err != nil {
		t.Fatalf("ephemeral did not resume after static removal: %v", err)
	}

	// unresolved parking is visible with a reason
	if err := cl.RibPush(cctx, "probe", []api.RibRoute{
		{Prefix: "10.71.0.0/16", NextHop: "172.31.9.9"}}, false); err != nil {
		t.Fatal(err)
	}
	ribEntries, err := cl.Rib(cctx, "main")
	if err != nil {
		t.Fatal(err)
	}
	parked := false
	for _, e := range ribEntries {
		if e.Prefix == "10.71.0.0/16" && e.Status == "unresolved" &&
			strings.Contains(e.Reason, "not on any connected subnet") {
			parked = true
		}
	}
	if !parked {
		t.Fatalf("unresolved route not explained in show rib: %+v", ribEntries)
	}

	// teractl surfaces all of it
	if out := ctl("show", "rib"); !strings.Contains(out, "probe") || !strings.Contains(out, "unresolved") {
		t.Fatalf("teractl show rib: %s", out)
	}
	if out := ctl("show", "route", "10.70.0.5"); !strings.Contains(out, "selected: probe") ||
		!strings.Contains(out, "neighbor:") {
		t.Fatalf("teractl show route: %s", out)
	}

	// lease expiry: stop refreshing → routes withdraw on their own
	nextRouteEventStart := time.Now()
	nextRouteEvent("del main 10.70.0.0/16")
	t.Logf("lease expired after %s", time.Since(nextRouteEventStart).Round(time.Second))
	if pingOK(t, "tera1", "10.70.0.5", 2) == nil {
		t.Fatal("expired lease still forwarding")
	}
	var srcs []api.RibSource
	if srcs, err = cl.RibSources(cctx); err != nil || len(srcs) != 0 {
		t.Fatalf("expired source still registered: %+v (%v)", srcs, err)
	}
	// no-match lookup is honest
	lk, _ = cl.Lookup(cctx, "main", "203.0.113.9")
	if lk.FIB == nil || lk.FIB.Matched || lk.RIB != nil {
		t.Fatalf("no-route lookup wrong: %+v", lk)
	}

	// --- 5.4: recursive resolution with real traffic -------------------------
	// static 192.0.2.0/24 via 10.10.2.2 (on-link); ephemeral 203.0.113.0/24
	// via 192.0.2.1 — reachable ONLY through the static. 203.0.113.9
	// answers from ns2's loopback.
	ipcmd("-n", "tera2", "addr", "add", "203.0.113.9/32", "dev", "lo")
	if err := cl.RegisterRibSource(cctx, "bgp", api.RibSourceRequest{Distance: 20}); err != nil {
		t.Fatal(err)
	}
	if err := cl.ApplySet(cctx, "set routing table main route 192.0.2.0/24 next-hop 10.10.2.2"); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Commit(cctx, api.CommitRequest{Comment: "resolver"}); err != nil {
		t.Fatal(err)
	}
	if err := cl.RibPush(cctx, "bgp", []api.RibRoute{
		{Prefix: "203.0.113.0/24", NextHop: "192.0.2.1"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := pingOK(t, "tera1", "203.0.113.9", 10); err != nil {
		t.Fatalf("recursive route not forwarding: %v", err)
	}
	lk, err = cl.Lookup(cctx, "main", "203.0.113.9")
	if err != nil || lk.RIB == nil {
		t.Fatalf("recursive lookup: %v %+v", err, lk)
	}
	b5 := lk.RIB.Best
	if b5.Source != "bgp" || b5.NextHop != "192.0.2.1" ||
		b5.ImmediateNextHop != "10.10.2.2" || b5.ResolvedVia != "192.0.2.0/24" {
		t.Fatalf("recursive explain wrong: %+v", b5)
	}
	if lk.FIB.NextHop != "10.10.2.2" || !lk.FIB.Resolved {
		t.Fatalf("recursive FIB layer wrong: %+v", lk.FIB)
	}
	if out := ctl("show", "route", "203.0.113.9"); !strings.Contains(out, "recursive: resolved through 192.0.2.0/24") {
		t.Fatalf("teractl recursive explain: %s", out)
	}
	// the resolver disappears → the recursive route must withdraw
	if err := cl.ApplySet(cctx, "delete routing table main route 192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Commit(cctx, api.CommitRequest{}); err != nil {
		t.Fatal(err)
	}
	if pingOK(t, "tera1", "203.0.113.9", 2) == nil {
		t.Fatal("recursive route survived its resolver")
	}
	lk, _ = cl.Lookup(cctx, "main", "203.0.113.9")
	if lk.RIB != nil {
		t.Fatalf("withdrawn recursive route still matching: %+v", lk.RIB)
	}
	t.Log("phase 5: ephemeral source, shadowing takeover, explain, lease expiry, recursion ok")

	// --- troubleshooting: ICMP echo + hostname -------------------------------
	// hosts can ping their gateway (the dataplane answers for its own IPs)
	if err := pingOK(t, "tera1", "10.10.1.1", 5); err != nil {
		t.Fatalf("router does not answer pings to its own address: %v", err)
	}
	if err := pingOK(t, "tera2", "10.10.2.1", 5); err != nil {
		t.Fatalf("router gateway 2 not answering: %v", err)
	}
	// router-originated ping reaches a host (glean-resolves on the way)
	pres, err := cl.Ping(cctx, api.PingRequest{IP: "10.10.1.2", Count: 3})
	if err != nil {
		t.Fatal(err)
	}
	if pres.Received != 3 {
		t.Fatalf("router ping host: %+v", pres)
	}
	// and reports failure honestly for an unroutable target
	pres, err = cl.Ping(cctx, api.PingRequest{IP: "203.0.113.99", Count: 1, TimeoutMs: 300})
	if err != nil || pres.Received != 0 || len(pres.Replies) != 1 ||
		!strings.Contains(pres.Replies[0].Note, "no route") {
		t.Fatalf("unroutable ping not explained: %+v (%v)", pres, err)
	}
	if out := ctl("ping", "10.10.2.2", "-count", "2"); !strings.Contains(out, "2 received, 0% loss") {
		t.Fatalf("teractl ping: %s", out)
	}

	// hostname: set-path → commit → status + config
	ctl("set", "system", "hostname", "lab-router-1")
	ctl("commit", "-comment", "name the box")
	if out := ctl("status"); !strings.Contains(out, "lab-router-1") {
		t.Fatalf("hostname not in status: %s", out)
	}
	if out := ctl("show", "config"); !strings.Contains(out, "hostname lab-router-1;") {
		t.Fatalf("hostname not in config: %s", out)
	}
	t.Log("troubleshooting: gateway echo, router ping, hostname ok")
}

func pingOK(t *testing.T, ns, dst string, tries int) error {
	t.Helper()
	var lastErr error
	for i := 0; i < tries; i++ {
		out, err := exec.Command("ip", "netns", "exec", ns,
			"ping", "-c", "1", "-W", "1", dst).CombinedOutput()
		if err == nil {
			return nil
		}
		lastErr = fmt.Errorf("%v: %s", err, out)
	}
	return lastErr
}

func parseLoss(out string) (float64, bool) {
	i := strings.Index(out, "% packet loss")
	if i < 0 {
		return 0, false
	}
	j := strings.LastIndexAny(out[:i], " ,")
	var loss float64
	if _, err := fmt.Sscanf(out[j+1:i], "%f", &loss); err != nil {
		return 0, false
	}
	return loss, true
}
