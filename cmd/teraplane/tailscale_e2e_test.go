//go:build tailscale_integration

// Opt-in end-to-end test for the tailscale integration that needs NO internet,
// NO real tailnet, and NO credentials: the Tailscale control plane is an
// in-process test server (tailscale.com/tstest/integration/testcontrol) with
// local DERP+STUN, so the whole thing runs against 127.0.0.1.
//
// It proves the full subnet-router datapath the unit tests cannot: a real
// tsnet peer (userspace netstack) opens a TCP connection to a host that lives
// BEHIND the router, and the request crosses
//
//	peer netstack -> WireGuard -> teraplane magicsock -> tundev -> ip4-input ->
//	FIB -> afpacket -> veth -> LAN namespace HTTP server (and back)
//
// with zero kernel TUN anywhere. Along the way it exercises login-server,
// ephemeral, auth-key-file, advertise-routes and advertise-exit-node, the
// config knobs no other test runs end to end.
//
// Skipped unless TERAPLANE_TAILSCALE_TEST=1 (and root, for the veth + afpacket).
// Run with:
//
//	test/tailscale/run-e2e.sh
//	# or: TERAPLANE_TAILSCALE_TEST=1 go test -tags tailscale_integration \
//	#       -run TestTailscaleSubnetRouterE2E -timeout 10m -v ./cmd/teraplane/
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/runner"

	"tailscale.com/ipn"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func TestTailscaleSubnetRouterE2E(t *testing.T) {
	if os.Getenv("TERAPLANE_TAILSCALE_TEST") != "1" {
		t.Skip("tailscale e2e: set TERAPLANE_TAILSCALE_TEST=1 to run (fully local, no tailnet needed)")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root (veth + afpacket)")
	}

	// In-process nodes must not consult Linux netns for their sockets.
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })

	// --- the control plane, entirely on 127.0.0.1 --------------------------
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{DERPMap: derpMap}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	controlURL := control.HTTPTestServer.URL
	t.Logf("testcontrol at %s", controlURL)

	// --- the LAN behind the router: one namespace with an HTTP server ------
	const (
		lanNS     = "terats"
		hostVeth  = "gvTS0"
		lanVeth   = "lanA"
		lanPrefix = "10.77.0.0/24"
		routerIP  = "10.77.0.1"
		lanIP     = "10.77.0.2"
		lanPort   = "8099"
	)
	ipcmd := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	exec.Command("ip", "netns", "del", lanNS).Run() // stale state from a crashed run
	ipcmd("netns", "add", lanNS)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", lanNS).Run() })
	ipcmd("link", "add", hostVeth, "type", "veth", "peer", "name", lanVeth, "netns", lanNS)
	t.Cleanup(func() { exec.Command("ip", "link", "del", hostVeth).Run() })
	ipcmd("link", "set", hostVeth, "up")
	ipcmd("-n", lanNS, "link", "set", lanVeth, "up")
	ipcmd("-n", lanNS, "addr", "add", lanIP+"/24", "dev", lanVeth)
	ipcmd("-n", lanNS, "route", "add", "default", "via", routerIP)
	// Offloads OFF on both veth ends: with tx checksumming on, the LAN host's
	// replies cross the veth with partial checksums, and the tailscale peer's
	// userspace netstack (which does verify them) silently drops every one.
	exec.Command("ethtool", "-K", hostVeth, "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", lanNS, "ethtool", "-K", lanVeth, "tx", "off", "rx", "off").Run()

	httpSrv := exec.Command("ip", "netns", "exec", lanNS,
		"python3", "-m", "http.server", lanPort, "--bind", lanIP)
	if err := httpSrv.Start(); err != nil {
		t.Fatalf("lan http server: %v", err)
	}
	t.Cleanup(func() { httpSrv.Process.Kill(); httpSrv.Wait() })

	// --- teraplane in-process: LAN interface + a tailscale interface -----------
	dir := t.TempDir()
	// Not a secret: testcontrol accepts any key (RequireAuthKey is unset).
	// It exists because ephemeral requires auth-key-file, and it is 0600
	// because readAuthKeyFile enforces that for real keys too.
	keyFile := filepath.Join(dir, "authkey")
	if err := os.WriteFile(keyFile, []byte("tskey-auth-e2e-local-testcontrol"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf := fmt.Sprintf(`system { hostname ts-e2e; }
interfaces {
    %s { driver afpacket; address %s/24; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname tera-e2e;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s ];
            advertise-exit-node;
        }
    }
}
routing { table main { } }
`, hostVeth, routerIP, keyFile, controlURL, lanPrefix)
	confPath := filepath.Join(dir, "teraplane.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(confPath, conf)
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
	t.Cleanup(func() { eng.Runner().Stop() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	}
	if err := eng.StartTailscale(log); err != nil {
		t.Fatalf("StartTailscale: %v", err)
	}
	t.Cleanup(eng.Close)

	// --- the router registers, comes online, learns its address ------------
	waitFor := func(what string, timeout time.Duration, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timeout waiting for %s", what)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	tsState := func() *engine.TailscaleState {
		for _, s := range eng.TailscaleStates() {
			if s.Interface == "ts0" {
				return &s
			}
		}
		return nil
	}
	waitFor("router node online with a tailnet address", 60*time.Second, func() bool {
		s := tsState()
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	st := tsState()
	if st.Transport != "kernel" {
		t.Fatalf("transport = %q, want kernel", st.Transport)
	}
	if !st.AdvertiseExitNode || len(st.AdvertiseRoutes) != 1 {
		t.Fatalf("advertisement state = exit:%v routes:%v", st.AdvertiseExitNode, st.AdvertiseRoutes)
	}
	t.Logf("router online: self=%s addrs=%v", st.Self, st.Addresses)

	// The CONTROL PLANE must have received the advertisement (routes + exit
	// node land in Hostinfo.RoutableIPs). This is what an admin would approve.
	var routerKey key.NodePublic
	waitFor("advertised routes visible at control", 30*time.Second, func() bool {
		for _, n := range control.AllNodes() {
			if n.Hostinfo.Hostname() != "tera-e2e" {
				continue
			}
			routerKey = n.Key
			var haveLAN, haveV4Default bool
			for i := 0; i < n.Hostinfo.RoutableIPs().Len(); i++ {
				switch n.Hostinfo.RoutableIPs().At(i).String() {
				case lanPrefix:
					haveLAN = true
				case "0.0.0.0/0":
					haveV4Default = true
				}
			}
			return haveLAN && haveV4Default
		}
		return false
	})

	// Approve the LAN route (programmatic stand-in for the admin console).
	// The default routes stay unapproved: the peer must NOT get 0/0.
	control.SetSubnetRoutes(routerKey, []netip.Prefix{netip.MustParsePrefix(lanPrefix)})

	// --- a real tailscale peer (tsnet, userspace netstack) -----------------
	peer := &tsnet.Server{
		Hostname:   "peer-e2e",
		Dir:        filepath.Join(dir, "peer"),
		ControlURL: controlURL,
		Ephemeral:  true,
		Logf:       logger.Discard,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := peer.Up(ctx); err != nil {
		t.Fatalf("peer up: %v", err)
	}
	t.Cleanup(func() { peer.Close() })
	plc, err := peer.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	// accept-routes, so the approved subnet is routable from the peer
	if _, err := plc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true,
	}); err != nil {
		t.Fatalf("peer accept-routes: %v", err)
	}

	// --- the proof: HTTP through the tunnel to the LAN host ----------------
	httpc := &http.Client{
		Transport: &http.Transport{DialContext: peer.Dial},
		Timeout:   5 * time.Second,
	}
	var lastErr error
	waitFor("HTTP 200 from the LAN host through the tunnel", 60*time.Second, func() bool {
		resp, err := httpc.Get("http://" + lanIP + ":" + lanPort + "/")
		if err != nil {
			if lastErr == nil || err.Error() != lastErr.Error() {
				t.Logf("tunnel dial not ready yet: %v", err)
			}
			lastErr = err
			return false
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("status %d", resp.StatusCode)
			return false
		}
		return true
	})
	t.Logf("HTTP 200 from %s:%s via the tunnel (no kernel TUN anywhere)", lanIP, lanPort)

	// The router's device counters must show the traffic actually crossed
	// the tundev seam (and not some kernel path).
	st = tsState()
	if st.RxPackets == 0 || st.TxPackets == 0 {
		t.Fatalf("tunnel device saw no traffic: rx=%d tx=%d", st.RxPackets, st.TxPackets)
	}
	cgnat := false
	for _, a := range st.Addresses {
		if a.Addr().Is4() && config.TailnetV4.Contains(a.Addr()) {
			cgnat = true
		}
	}
	if !cgnat {
		t.Errorf("no learned address in the tailnet CGNAT range: %v", st.Addresses)
	}
	t.Logf("device counters: rx=%d tx=%d rxDrops=%d txDrops=%d",
		st.RxPackets, st.TxPackets, st.RxDrops, st.TxDrops)
}

// --- shared harness for the how-to validation tests --------------------------
//
// The three tests below validate the docs-site how-to designs
// (how-to/tailscale-gateway) end to end against the same in-process control
// server: subnet router with NAT masquerade, default-route (exit node)
// forwarding, and the BGP-combined site gateway. Each uses its own namespaces
// and addresses so they can run in one `go test` invocation.

func tsRequireRoot(t *testing.T) {
	if os.Getenv("TERAPLANE_TAILSCALE_TEST") != "1" {
		t.Skip("tailscale e2e: set TERAPLANE_TAILSCALE_TEST=1 to run (fully local, no tailnet needed)")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root (veth + afpacket)")
	}
}

func tsStartControl(t *testing.T) (*testcontrol.Server, string) {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	derpMap := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{DERPMap: derpMap}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control, control.HTTPTestServer.URL
}

func tsIPCmd(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, out)
	}
}

// tsLanNS builds one namespace behind the router: veth pair (offloads off), an
// address and default route inside, and an HTTP server whose log (client
// addresses included) is written to the returned path.
func tsLanNS(t *testing.T, ns, hostVeth, inVeth, inAddr, gw, port string) (logPath string) {
	t.Helper()
	exec.Command("ip", "netns", "del", ns).Run()
	tsIPCmd(t, "netns", "add", ns)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
	tsIPCmd(t, "link", "add", hostVeth, "type", "veth", "peer", "name", inVeth, "netns", ns)
	t.Cleanup(func() { exec.Command("ip", "link", "del", hostVeth).Run() })
	tsIPCmd(t, "link", "set", hostVeth, "up")
	tsIPCmd(t, "-n", ns, "link", "set", inVeth, "up")
	tsIPCmd(t, "-n", ns, "addr", "add", inAddr, "dev", inVeth)
	tsIPCmd(t, "-n", ns, "route", "add", "default", "via", gw)
	exec.Command("ethtool", "-K", hostVeth, "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", ns, "ethtool", "-K", inVeth, "tx", "off", "rx", "off").Run()

	logPath = filepath.Join(t.TempDir(), "http.log")
	ip := strings.Split(inAddr, "/")[0]
	srv := exec.Command("ip", "netns", "exec", ns, "sh", "-c",
		fmt.Sprintf("exec python3 -m http.server %s --bind %s > %s 2>&1", port, ip, logPath))
	if err := srv.Start(); err != nil {
		t.Fatalf("http server in %s: %v", ns, err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	return logPath
}

// tsTeraplane boots a daemon stack in-process from a config string.
func tsTeraplane(t *testing.T, conf string) *engine.Engine {
	t.Helper()
	dir := t.TempDir()
	confPath := filepath.Join(dir, "teraplane.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(confPath, conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(cfg.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	run, err := runner.Start(cfg.Effective(), 64)
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(cfg, run, confPath, dir)
	t.Cleanup(func() { eng.Runner().Stop() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	}
	// Mirror the daemon's boot order (cmd/teraplane/main.go): the host stack
	// auto-enables when the config has a bgp block, then BGP, then tailscale.
	if cfg.Effective().Routing.BGP != nil {
		if err := eng.EnableHostStack(1500, log); err != nil {
			t.Fatalf("EnableHostStack: %v", err)
		}
		if err := eng.StartBGP(log); err != nil {
			t.Fatalf("StartBGP: %v", err)
		}
	}
	if err := eng.StartTailscale(log); err != nil {
		t.Fatalf("StartTailscale: %v", err)
	}
	t.Cleanup(eng.Close)
	return eng
}

func tsAuthKeyFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "authkey")
	// Not a secret: the in-process control server accepts any key.
	if err := os.WriteFile(p, []byte("tskey-auth-e2e-local-testcontrol"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func tsWaitFor(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func tsOnline(eng *engine.Engine) *engine.TailscaleState {
	for _, s := range eng.TailscaleStates() {
		if s.Interface == "ts0" {
			return &s
		}
	}
	return nil
}

// tsApprove approves routes for the node with the given tailnet hostname,
// the programmatic stand-in for the admin console.
func tsApprove(t *testing.T, control *testcontrol.Server, hostname string, routes []netip.Prefix) {
	t.Helper()
	var k key.NodePublic
	tsWaitFor(t, "node "+hostname+" at control", 30*time.Second, func() bool {
		for _, n := range control.AllNodes() {
			if n.Hostinfo.Hostname() == hostname {
				k = n.Key
				return true
			}
		}
		return false
	})
	control.SetSubnetRoutes(k, routes)
}

// tsPeer brings up a tsnet peer with accept-routes on.
func tsPeer(t *testing.T, controlURL, name string) *tsnet.Server {
	t.Helper()
	peer := &tsnet.Server{
		Hostname:   name,
		Dir:        filepath.Join(t.TempDir(), "peer"),
		ControlURL: controlURL,
		Ephemeral:  true,
		Logf:       logger.Discard,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := peer.Up(ctx); err != nil {
		t.Fatalf("peer up: %v", err)
	}
	t.Cleanup(func() { peer.Close() })
	plc, err := peer.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{RouteAll: true}, RouteAllSet: true,
	}); err != nil {
		t.Fatalf("peer accept-routes: %v", err)
	}
	return peer
}

// tsFetch retries an HTTP GET through the peer's netstack until 200 or timeout.
func tsFetch(t *testing.T, peer *tsnet.Server, url string) {
	t.Helper()
	tsFetchWithin(t, peer, url, 60*time.Second)
}

// tsFetchWithin is tsFetch with an explicit deadline, for paths whose
// convergence has its own timers (a BGP session's connect-retry jitter can
// legitimately take beyond a minute).
func tsFetchWithin(t *testing.T, peer *tsnet.Server, url string, timeout time.Duration) {
	t.Helper()
	httpc := &http.Client{Transport: &http.Transport{DialContext: peer.Dial}, Timeout: 5 * time.Second}
	var lastErr error
	defer func() {
		if t.Failed() && lastErr != nil {
			t.Logf("last fetch error for %s: %v", url, lastErr)
		}
	}()
	tsWaitFor(t, "HTTP 200 from "+url, timeout, func() bool {
		resp, err := httpc.Get(url)
		if err != nil {
			lastErr = err
			return false
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode == 200
	})
}

// TestHowToSubnetRouterNAT is docs how-to/tailscale-gateway design 1: subnet
// router with masquerade. Proves forwarding AND that the LAN host saw the
// ROUTER's address, not the peer's 100.x (i.e. the masquerade really applied
// to tunnel traffic).
func TestHowToSubnetRouterNAT(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	logPath := tsLanNS(t, "tsht1", "htA", "eth0", "10.78.0.2/24", "10.78.0.1", "8098")
	conf := fmt.Sprintf(`system { hostname ht1; }
interfaces {
    htA { driver afpacket; address 10.78.0.1/24; nat outside; }
    ts0 {
        driver tailscale;
        nat inside;
        tailscale {
            hostname howto-nat-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ 10.78.0.0/24 ];
        }
    }
}
nat { masquerade ts-clients { from 100.64.0.0/10; to 10.78.0.1; } }
routing { table main { } }
`, tsAuthKeyFile(t), controlURL)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "howto-nat-gw", []netip.Prefix{netip.MustParsePrefix("10.78.0.0/24")})
	peer := tsPeer(t, controlURL, "howto-nat-peer")
	tsFetch(t, peer, "http://10.78.0.2:8098/")

	// The server log records the client address per request: it must be the
	// router's LAN address (the masquerade) and never a raw tailnet 100.x.
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "10.78.0.1") {
		t.Fatalf("server never saw the masqueraded address; log:\n%s", b)
	}
	if strings.Contains(string(b), "100.") {
		t.Fatalf("server saw a raw tailnet address (masquerade not applied); log:\n%s", b)
	}
	t.Logf("HTTP through the tunnel with the source rewritten to 10.78.0.1 (masquerade applied)")
}

// TestHowToDefaultRoute is docs how-to/tailscale-gateway design 2, the exit
// node DATA PATH: the gateway advertises the default route, control approves
// 0.0.0.0/0, and a peer reaches a host on the "internet" side (a wan
// namespace) through the tunnel, masqueraded to the wan address.
func TestHowToDefaultRoute(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	logPath := tsLanNS(t, "tsht2", "htB", "eth0", "198.51.100.10/24", "198.51.100.1", "8097")
	conf := fmt.Sprintf(`system { hostname ht2; }
interfaces {
    htB { driver afpacket; address 198.51.100.1/24; nat outside; }
    ts0 {
        driver tailscale;
        nat inside;
        tailscale {
            hostname howto-exit-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-exit-node;
        }
    }
}
nat { masquerade tailnet-out { from 100.64.0.0/10; to 198.51.100.1; } }
routing { table main { } }
`, tsAuthKeyFile(t), controlURL)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "howto-exit-gw", []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")})
	peer := tsPeer(t, controlURL, "howto-exit-peer")

	// The peer SELECTS the gateway as its exit node (the client-side half of
	// the exit-node story), by the gateway's tailnet IP.
	var exitIP netip.Addr
	for _, p := range tsOnline(eng).Addresses {
		if p.Addr().Is4() {
			exitIP = p.Addr()
		}
	}
	if !exitIP.IsValid() {
		t.Fatal("gateway has no v4 tailnet address")
	}
	plc, err := peer.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := plc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs: ipn.Prefs{ExitNodeIP: exitIP}, ExitNodeIPSet: true,
	}); err != nil {
		t.Fatalf("select exit node: %v", err)
	}
	tsFetch(t, peer, "http://198.51.100.10:8097/")

	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "198.51.100.1") {
		t.Fatalf("wan host did not see the masqueraded wan address; log:\n%s", b)
	}
	t.Logf("default-route traffic exited via the gateway, masqueraded to the wan address")
}

// TestHowToBGP is docs how-to/tailscale-gateway "combine it with BGP": the
// gateway advertises a static /16 aggregate to the tailnet while the specific
// /24 behind a core router arrives over a real BGP session; a peer's request
// crosses tunnel -> BGP-learned route -> core -> site host and back.
func TestHowToBGP(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	// gateway <-veth-> core, both teraplane instances in this process
	exec.Command("ip", "link", "del", "htgwc").Run()
	tsIPCmd(t, "link", "add", "htgwc", "type", "veth", "peer", "name", "htcgw")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "htgwc").Run() })
	for _, l := range []string{"htgwc", "htcgw"} {
		tsIPCmd(t, "link", "set", l, "up")
		exec.Command("ethtool", "-K", l, "tx", "off", "rx", "off").Run()
	}
	// the site host lives behind the core
	logPath := tsLanNS(t, "tsht3", "htsite", "eth0", "10.66.37.10/24", "10.66.37.1", "8096")

	// The core runs as a REAL teraplane subprocess, the production shape. (Two
	// embedded BGP speakers inside one test process proved timing-fragile:
	// session establishment sometimes took minutes of collision and
	// idle-hold rounds; as separate processes, like every synthetic BGP
	// scenario, it comes up promptly.)
	coreDir := t.TempDir()
	coreBin := filepath.Join(coreDir, "teraplane")
	// cwd during `go test` is this package's directory, so "." is cmd/teraplane
	if out, err := exec.Command("go", "build", "-o", coreBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build core teraplane: %v: %s", err, out)
	}
	coreConf := filepath.Join(coreDir, "core.conf")
	if err := os.WriteFile(coreConf, []byte(`system { hostname ht3-core; }
interfaces {
    htcgw  { driver afpacket; address 10.255.0.2/30; }
    htsite { driver afpacket; address 10.66.37.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.255.0.2;
        filter announce { permit 10.66.0.0/16 orlonger; }
        redistribute connected;
        neighbor 10.255.0.1 { peer-as 65010; export announce; }
    }
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	coreLog, err := os.Create(filepath.Join(coreDir, "core.log"))
	if err != nil {
		t.Fatal(err)
	}
	coreCmd := exec.Command(coreBin, "-config", coreConf,
		"-socket", filepath.Join(coreDir, "core.sock"), "-state-dir", "", "-log-level", "warn")
	coreCmd.Stdout, coreCmd.Stderr = coreLog, coreLog
	if err := coreCmd.Start(); err != nil {
		t.Fatalf("start core: %v", err)
	}
	t.Cleanup(func() { coreCmd.Process.Kill(); coreCmd.Wait(); coreLog.Close() })

	gwConf := fmt.Sprintf(`system { hostname ht3-gw; }
interfaces {
    htgwc { driver afpacket; address 10.255.0.1/30; nat outside; }
    ts0 {
        driver tailscale;
        nat inside;
        tailscale {
            hostname howto-bgp-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ 10.66.0.0/16 ];
        }
    }
}
nat { masquerade ts-clients { from 100.64.0.0/10; to 10.255.0.1; } }
routing {
    table main { }
    bgp {
        local-as 65010;
        router-id 10.255.0.9;
        filter site-in { permit 10.66.0.0/16 orlonger; }
        neighbor 10.255.0.2 { peer-as 65000; import site-in; }
    }
}
`, tsAuthKeyFile(t), controlURL)
	// The gateway's router-id (10.255.0.9) is deliberately HIGHER than the
	// core's: with two gobgp speakers both dialing, BGP collision resolution
	// keeps the higher router-id's outgoing connection, so the winner is
	// decided on the first exchange instead of after rounds of reject and
	// idle-hold backoff (which occasionally pushed establishment past any
	// reasonable test window).
	gw := tsTeraplane(t, gwConf)
	tsWaitFor(t, "gateway online", 60*time.Second, func() bool {
		s := tsOnline(gw)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "howto-bgp-gw", []netip.Prefix{netip.MustParsePrefix("10.66.0.0/16")})
	peer := tsPeer(t, controlURL, "howto-bgp-peer")

	// The fetch only succeeds once the gateway holds the BGP-learned
	// 10.66.37.0/24 (it has no other route inside the aggregate), so a 200
	// proves the session came up AND the route steered the tunnel traffic.
	tsFetchWithin(t, peer, "http://10.66.37.10:8096/", 150*time.Second)

	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "10.255.0.1") {
		t.Fatalf("site host did not see the gateway's masqueraded address; log:\n%s", b)
	}
	t.Logf("tunnel -> BGP-learned route -> core -> site host verified (and back, masqueraded)")
}

// TestMultiQueueSubnetRouter proves a tailscale interface works alongside a
// MULTI-QUEUE physical interface: 2 afxdp generic queues on a multi-queue
// veth = 2 workers. Tunnel ingress is pinned to worker 0 (ordering, single
// wake consumer) and every worker carries an egress splitter. Queue
// DISTRIBUTION is deliberately not asserted: veth under generic XDP delivers
// everything to rx queue 0 regardless of flow variety (see the note in the
// body); hardware RSS is where spreading is proven. What this rig proves is
// correct forwarding with zero drops on a 2-worker router.
func TestMultiQueueSubnetRouter(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns, hostVeth, inVeth = "tsmq", "mqA", "eth0"
		routerIP, lanIP      = "10.79.0.1", "10.79.0.2"
		port                 = "8095"
	)
	exec.Command("ip", "netns", "del", ns).Run()
	tsIPCmd(t, "netns", "add", ns)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
	// the multi-queue veth: 2 RX/TX queues on both ends
	tsIPCmd(t, "link", "add", hostVeth, "numrxqueues", "2", "numtxqueues", "2",
		"type", "veth", "peer", "name", inVeth, "numrxqueues", "2", "numtxqueues", "2", "netns", ns)
	t.Cleanup(func() { exec.Command("ip", "link", "del", hostVeth).Run() })
	tsIPCmd(t, "link", "set", hostVeth, "up")
	tsIPCmd(t, "-n", ns, "link", "set", inVeth, "up")
	tsIPCmd(t, "-n", ns, "addr", "add", lanIP+"/24", "dev", inVeth)
	tsIPCmd(t, "-n", ns, "route", "add", "default", "via", routerIP)
	exec.Command("ethtool", "-K", hostVeth, "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", ns, "ethtool", "-K", inVeth, "tx", "off", "rx", "off").Run()
	logPath := filepath.Join(t.TempDir(), "http.log")
	srv := exec.Command("ip", "netns", "exec", ns, "sh", "-c",
		fmt.Sprintf("exec python3 -m http.server %s --bind %s > %s 2>&1", port, lanIP, logPath))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })

	conf := fmt.Sprintf(`system { hostname mq1; }
interfaces {
    %s { driver afxdp; generic; queues 2; address %s/24; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname howto-mq-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ 10.79.0.0/24 ];
        }
    }
}
routing { table main { } }
`, hostVeth, routerIP, tsAuthKeyFile(t), controlURL)
	eng := tsTeraplane(t, conf)
	if got := len(eng.Runner().Workers); got != 2 {
		t.Fatalf("workers = %d, want 2 (one per queue)", got)
	}
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "howto-mq-gw", []netip.Prefix{netip.MustParsePrefix("10.79.0.0/24")})
	peer := tsPeer(t, controlURL, "howto-mq-peer")

	// first fetch with retries (path establishment), then a burst of fresh
	// connections so the flow hash spreads them across both queues
	tsFetch(t, peer, "http://"+lanIP+":"+port+"/")
	for i := 0; i < 12; i++ {
		httpc := &http.Client{Transport: &http.Transport{DialContext: peer.Dial, DisableKeepAlives: true}, Timeout: 5 * time.Second}
		resp, err := httpc.Get("http://" + lanIP + ":" + port + "/")
		if err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("fetch %d: status %d", i, resp.StatusCode)
		}
	}
	st := tsOnline(eng)
	if st.RxDrops != 0 || st.TxDrops != 0 {
		t.Fatalf("tunnel drops on the multi-queue path: rx=%d tx=%d", st.RxDrops, st.TxDrops)
	}
	// Distribution across queues is NOT asserted here, deliberately: veth
	// with generic XDP delivers everything to rx queue 0 no matter how the
	// flows vary (measured: 120 distinct-destination UDP flows, all 120 on
	// queue 0), so any spread assertion in this rig either always fails or
	// tests nothing. Hardware RSS hashes the 5-tuple and does spread; the
	// 10G benchmark rounds carry that proof. What this rig CAN prove is that
	// the 2-worker router forwards correctly with zero drops (above) and
	// which worker carried the wire traffic (logged for debugging).
	t.Logf("per-worker wire rx: %v", eng.Runner().WorkerRxPackets())
	t.Logf("13 fetches through the tunnel on a 2-queue router; rx=%d tx=%d, zero drops", st.RxPackets, st.TxPackets)
}

// TestHowToSubnetRouterV6 proves the IPv6 INNER path end to end: a v6-only
// LAN behind the gateway, the v6 prefix advertised and approved, and a peer
// request that crosses peer netstack (fd7a source) -> WireGuard -> tundev ->
// ip6-input -> v6 FIB -> ND on the LAN veth -> v6 HTTP server, with the
// reply riding the fd7a::/48 tunnel-egress route back. No NAT: v6 subnet
// routing is the routed design.
func TestHowToSubnetRouterV6(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns, hostVeth, inVeth = "tsht6", "ht6A", "eth0"
		lanPfx               = "2001:db8:66::/64"
		routerIP             = "2001:db8:66::1"
		lanIP                = "2001:db8:66::10"
		port                 = "8094"
	)
	exec.Command("ip", "netns", "del", ns).Run()
	tsIPCmd(t, "netns", "add", ns)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
	tsIPCmd(t, "link", "add", hostVeth, "type", "veth", "peer", "name", inVeth, "netns", ns)
	t.Cleanup(func() { exec.Command("ip", "link", "del", hostVeth).Run() })
	tsIPCmd(t, "link", "set", hostVeth, "up")
	tsIPCmd(t, "-n", ns, "link", "set", inVeth, "up")
	tsIPCmd(t, "-n", ns, "-6", "addr", "add", lanIP+"/64", "dev", inVeth, "nodad")
	tsIPCmd(t, "-n", ns, "-6", "route", "add", "default", "via", routerIP)
	exec.Command("ethtool", "-K", hostVeth, "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", ns, "ethtool", "-K", inVeth, "tx", "off", "rx", "off").Run()
	logPath := filepath.Join(t.TempDir(), "http.log")
	srv := exec.Command("ip", "netns", "exec", ns, "sh", "-c",
		fmt.Sprintf("exec python3 -m http.server %s --bind %s > %s 2>&1", port, lanIP, logPath))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })

	conf := fmt.Sprintf(`system { hostname ht6; }
interfaces {
    %s { driver afpacket; address %s/64; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname howto-v6-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s ];
        }
    }
}
routing { table main { } }
`, hostVeth, routerIP, tsAuthKeyFile(t), controlURL, lanPfx)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "howto-v6-gw", []netip.Prefix{netip.MustParsePrefix(lanPfx)})
	peer := tsPeer(t, controlURL, "howto-v6-peer")
	tsFetch(t, peer, "http://["+lanIP+"]:"+port+"/")

	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "fd7a:") {
		t.Fatalf("server did not log a tailnet v6 client address; log:\n%s", b)
	}
	st := tsOnline(eng)
	t.Logf("IPv6 through the tunnel: rx=%d tx=%d rxDrops=%d txDrops=%d, client seen as fd7a:...",
		st.RxPackets, st.TxPackets, st.RxDrops, st.TxDrops)
}

// TestTransportDataplaneV6 proves the IPv6 OUTER transport: the gateway's
// encrypted traffic is served by the dataplane on a v6 address
// (transport-address6). The peer runs on kernel sockets in the root netns and
// reaches the gateway ONLY over v6 (the v4 transport address is deliberately
// unreachable), so ciphertext moving through the outer counters proves the
// direct v6 dataplane path: kernel peer -> veth -> afpacket -> ip6-local ->
// claimed v6 UDP port -> magicsock, and gateway replies via buildUDPv6 ->
// ip6-lookup -> ND -> veth. A DERP fallback would leave the counters at zero,
// so the assertion cannot pass by relay.
func TestTransportDataplaneV6(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	// inner LAN (v4) behind the gateway
	tsLanNS(t, "tsv6t", "tv6L", "eth0", "10.80.0.2/24", "10.80.0.1", "8093")

	// the TRANSPORT link: kernel end (peer side) <-> teraplane end (afpacket)
	exec.Command("ip", "link", "del", "tv6K").Run()
	tsIPCmd(t, "link", "add", "tv6K", "type", "veth", "peer", "name", "tv6A")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "tv6K").Run() })
	for _, l := range []string{"tv6K", "tv6A"} {
		tsIPCmd(t, "link", "set", l, "up")
		exec.Command("ethtool", "-K", l, "tx", "off", "rx", "off").Run()
	}
	tsIPCmd(t, "-6", "addr", "add", "2001:db8:99::99/64", "dev", "tv6K", "nodad")

	conf := fmt.Sprintf(`system { hostname tsv6t; }
interfaces {
    tv6L { driver afpacket; address 10.80.0.1/24; }
    tv6A { driver afpacket; address 2001:db8:99::1/64; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname v6-transport-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ 10.80.0.0/24 ];
            port 42061;
            transport dataplane;
            transport-address 192.0.2.61;
            transport-address6 2001:db8:99::1;
        }
    }
}
routing { table main { } }
`, tsAuthKeyFile(t), controlURL)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	if st := tsOnline(eng); st.Transport != "dataplane" {
		t.Fatalf("transport = %q, want dataplane", st.Transport)
	}
	tsApprove(t, control, "v6-transport-gw", []netip.Prefix{netip.MustParsePrefix("10.80.0.0/24")})
	peer := tsPeer(t, controlURL, "v6-transport-peer")

	tsFetch(t, peer, "http://10.80.0.2:8093/")

	// The proof: ciphertext crossed the DATAPLANE outer transport. Only the
	// v6 conn is reachable (192.0.2.61 exists nowhere the peer can route to),
	// and DERP-relayed traffic never touches these counters.
	tsWaitFor(t, "outer v6 ciphertext on the dataplane", 30*time.Second, func() bool {
		s := tsOnline(eng)
		return s.OuterRx > 20 && s.OuterTx > 20
	})
	s := tsOnline(eng)
	t.Logf("direct IPv6 dataplane path: outer rx=%d tx=%d (rxDrops=%d txErrs=%d)",
		s.OuterRx, s.OuterTx, s.OuterRxDrops, s.OuterTxErrs)
}

// TestTransportDataplaneV4 is the IPv4 twin of the V6 test, and the only
// end-to-end exercise of the v4 outer path (buildUDPv4, the ip4-local port
// claim): before it existed, only the fake-seam unit tests covered it, and the
// benchmark rigs were the sole proof it worked on a wire. It also runs with
// no-transport-checksum, so the zero-checksum datagrams the LAN-only knob
// emits are proven against a real kernel receiver, not just a byte comparison.
func TestTransportDataplaneV4(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	tsLanNS(t, "tsv4t", "tv4L", "eth0", "10.86.0.2/24", "10.86.0.1", "8094")

	// the TRANSPORT link: kernel end (peer side) <-> teraplane end (afpacket)
	exec.Command("ip", "link", "del", "tv4K").Run()
	tsIPCmd(t, "link", "add", "tv4K", "type", "veth", "peer", "name", "tv4A")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "tv4K").Run() })
	for _, l := range []string{"tv4K", "tv4A"} {
		tsIPCmd(t, "link", "set", l, "up")
		exec.Command("ethtool", "-K", l, "tx", "off", "rx", "off").Run()
	}
	tsIPCmd(t, "addr", "add", "192.0.2.99/24", "dev", "tv4K")

	conf := fmt.Sprintf(`system { hostname tsv4t; }
interfaces {
    tv4L { driver afpacket; address 10.86.0.1/24; }
    tv4A { driver afpacket; address 192.0.2.62/24; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname v4-transport-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ 10.86.0.0/24 ];
            port 42062;
            transport dataplane;
            transport-address 192.0.2.62;
            no-transport-checksum;
        }
    }
}
routing { table main { } }
`, tsAuthKeyFile(t), controlURL)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	if st := tsOnline(eng); st.Transport != "dataplane" {
		t.Fatalf("transport = %q, want dataplane", st.Transport)
	}
	tsApprove(t, control, "v4-transport-gw", []netip.Prefix{netip.MustParsePrefix("10.86.0.0/24")})
	peer := tsPeer(t, controlURL, "v4-transport-peer")

	tsFetch(t, peer, "http://10.86.0.2:8094/")

	// The proof: ciphertext crossed the DATAPLANE outer transport in v4 —
	// with the UDP checksum field zero, accepted by the peer's kernel socket.
	tsWaitFor(t, "outer v4 ciphertext on the dataplane", 30*time.Second, func() bool {
		s := tsOnline(eng)
		return s.OuterRx > 20 && s.OuterTx > 20
	})
	s := tsOnline(eng)
	t.Logf("direct IPv4 dataplane path (no outer checksum): outer rx=%d tx=%d (rxDrops=%d txErrs=%d)",
		s.OuterRx, s.OuterTx, s.OuterRxDrops, s.OuterTxErrs)
}

// TestVMDualStack is the "IPv6 with virtual machines" proof: a real QEMU/KVM
// guest attaches over vhost-user as a DUAL-STACK LAN host behind the gateway,
// and a tailscale peer fetches from it over IPv4 and IPv6 through the tunnel.
// Beyond routing, this exercises the vhost-user checksum-offload handling for
// v6 guest replies end to end: the peer's netstack verifies every checksum,
// so a family gap there would fail the v6 fetch.
//
// Additionally skipped (on top of the tier gates) when QEMU or the prepared
// guest image is unavailable; run test/qemu/setup.sh once to provision.
func TestVMDualStack(t *testing.T) {
	tsRequireRoot(t)
	img := "../../test/qemu/prepared.img"
	sshKey := "../../test/qemu/id_ed25519"
	if _, err := os.Stat("/dev/kvm"); err != nil {
		t.Skip("no /dev/kvm")
	}
	if _, err := os.Stat(img); err != nil {
		t.Skip("no prepared guest image (run test/qemu/setup.sh)")
	}
	control, controlURL := tsStartControl(t)

	const (
		sock           = "/tmp/teraplane-ts-vmds.sock"
		mac            = "02:fe:00:00:cc:01"
		sshPort        = "5641"
		gw4, vm4, pfx4 = "10.81.0.1", "10.81.0.2", "10.81.0.0/28"
		gw6, vm6, pfx6 = "2001:db8:81::1", "2001:db8:81::2", "2001:db8:81::/64"
	)
	os.Remove(sock)
	t.Cleanup(func() { os.Remove(sock) })

	conf := fmt.Sprintf(`system { hostname tsvmds; }
interfaces {
    vmds0 {
        driver vhostuser;
        vhost-user { socket %s; }
        mac 02:fe:00:00:dd:01;
        address %s/28;
        address %s/64;
    }
    ts0 {
        driver tailscale;
        tailscale {
            hostname vmds-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s %s ];
        }
    }
}
routing { table main { } }
`, sock, gw4, gw6, tsAuthKeyFile(t), controlURL, pfx4, pfx6)
	eng := tsTeraplane(t, conf)

	// boot the guest against the vhost-user socket
	exec.Command("pkill", "-9", "-f", "teraplane-tsvmds").Run()
	time.Sleep(200 * time.Millisecond)
	qemu := exec.Command("qemu-system-x86_64",
		"-machine", "q35,accel=kvm", "-cpu", "host", "-m", "768", "-smp", "2",
		"-object", "memory-backend-memfd,id=mem,size=768M,share=on",
		"-numa", "node,memdev=mem",
		"-drive", "file="+img+",if=virtio,snapshot=on",
		"-netdev", "user,id=mgmt,hostfwd=tcp:127.0.0.1:"+sshPort+"-:22",
		"-device", "virtio-net-pci,netdev=mgmt",
		"-chardev", "socket,id=char0,path="+sock+",reconnect=1",
		"-netdev", "vhost-user,id=dut,chardev=char0,queues=1",
		"-device", "virtio-net-pci,netdev=dut,mac="+mac,
		"-name", "teraplane-tsvmds", "-nographic", "-serial", "none", "-monitor", "none")
	qlog, err := os.Create(filepath.Join(t.TempDir(), "qemu.log"))
	if err != nil {
		t.Fatal(err)
	}
	qemu.Stdout, qemu.Stderr = qlog, qlog
	if err := qemu.Start(); err != nil {
		t.Fatalf("qemu: %v", err)
	}
	t.Cleanup(func() { qemu.Process.Kill(); qemu.Wait(); qlog.Close() })

	vmSSH := func(cmd string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "ssh",
			"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
			"-o", "ConnectTimeout=4", "-o", "LogLevel=ERROR",
			"-i", sshKey, "-p", sshPort, "root@127.0.0.1", cmd).CombinedOutput()
		return string(out), err
	}
	tsWaitFor(t, "guest ssh", 150*time.Second, func() bool {
		_, err := vmSSH("true")
		return err == nil
	})
	dev, _ := vmSSH(`for i in /sys/class/net/*; do [ "$(cat $i/address)" = "` + mac + `" ] && basename $i; done; true`)
	if strings.TrimSpace(dev) == "" {
		t.Fatalf("guest DUT dev not found: %q", dev)
	}
	d := strings.TrimSpace(dev)
	if out, err := vmSSH(fmt.Sprintf(
		"ip addr add %s/28 dev %s && ip -6 addr add %s/64 dev %s nodad && ip link set %s up && "+
			"ip route replace 100.64.0.0/10 via %s && ip -6 route replace fd7a:115c:a1e0::/48 via %s && "+
			"(python3 -m http.server 8092 --bind :: >/tmp/http.log 2>&1 &) && sleep 1 && echo ok",
		vm4, d, vm6, d, d, gw4, gw6)); err != nil {
		t.Fatalf("guest config: %v: %s", err, out)
	}

	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "vmds-gw", []netip.Prefix{
		netip.MustParsePrefix(pfx4), netip.MustParsePrefix(pfx6)})
	peer := tsPeer(t, controlURL, "vmds-peer")

	tsFetch(t, peer, "http://"+vm4+":8092/")
	t.Logf("IPv4 through the tunnel to the VM: 200")
	tsFetch(t, peer, "http://["+vm6+"]:8092/")
	t.Logf("IPv6 through the tunnel to the VM: 200")

	s := tsOnline(eng)
	if s.RxDrops != 0 || s.TxDrops != 0 {
		t.Fatalf("tunnel drops: rx=%d tx=%d", s.RxDrops, s.TxDrops)
	}
	t.Logf("dual-stack VM behind the gateway: rx=%d tx=%d, zero drops", s.RxPackets, s.TxPackets)
}

// --- adversarial round: five tests aimed at where the integration is most
// likely to break. Each covers IPv4 AND IPv6 where the feature is dual-stack.

// tsLanNSDual builds a LAN namespace with both families configured.
func tsLanNSDual(t *testing.T, ns, hostVeth, inVeth, a4, gw4, a6, gw6 string) {
	t.Helper()
	exec.Command("ip", "netns", "del", ns).Run()
	tsIPCmd(t, "netns", "add", ns)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
	tsIPCmd(t, "link", "add", hostVeth, "type", "veth", "peer", "name", inVeth, "netns", ns)
	t.Cleanup(func() { exec.Command("ip", "link", "del", hostVeth).Run() })
	tsIPCmd(t, "link", "set", hostVeth, "up")
	tsIPCmd(t, "-n", ns, "link", "set", inVeth, "up")
	tsIPCmd(t, "-n", ns, "addr", "add", a4, "dev", inVeth)
	tsIPCmd(t, "-n", ns, "-6", "addr", "add", a6, "dev", inVeth, "nodad")
	tsIPCmd(t, "-n", ns, "route", "add", "default", "via", gw4)
	tsIPCmd(t, "-n", ns, "-6", "route", "add", "default", "via", gw6)
	exec.Command("ethtool", "-K", hostVeth, "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", ns, "ethtool", "-K", inVeth, "tx", "off", "rx", "off").Run()
}

// tsServe starts an HTTP server on both families in a namespace.
func tsServe(t *testing.T, ns, port string) {
	t.Helper()
	srv := exec.Command("ip", "netns", "exec", ns, "sh", "-c",
		"exec python3 -m http.server "+port+" --bind :: >/dev/null 2>&1")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
}

// tsGet does one fetch through the peer, returning success.
func tsGet(peer *tsnet.Server, url string, timeout time.Duration) bool {
	httpc := &http.Client{
		Transport: &http.Transport{DialContext: peer.Dial, DisableKeepAlives: true},
		Timeout:   timeout,
	}
	resp, err := httpc.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	return resp.StatusCode == 200
}

// TestTsACL: an ingress ACL attached to the tailscale interface must filter
// TUNNEL traffic, in both families. The docs promise exactly this ("put an
// ingress-acl on ts0 to restrict what tailnet clients may reach") and nothing
// has ever verified it: tunnel packets enter the graph at ip4-input/ip6-input
// from TunnelRxBatch, not from a port, so the ACL feature has to see them
// with the tunnel's ifID.
func TestTsACL(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns              = "tsacl"
		lan4, gw4, pfx4 = "10.82.0.2", "10.82.0.1", "10.82.0.0/24"
		lan6, gw6, pfx6 = "2001:db8:82::2", "2001:db8:82::1", "2001:db8:82::/64"
	)
	tsLanNSDual(t, ns, "aclA", "eth0", lan4+"/24", gw4, lan6+"/64", gw6)
	tsServe(t, ns, "8090") // permitted
	tsServe(t, ns, "8081") // denied by the ACL

	conf := fmt.Sprintf(`system { hostname tsacl; }
interfaces {
    aclA { driver afpacket; address %s/24; address %s/64; }
    ts0 {
        driver tailscale;
        ingress-acl guard;
        tailscale {
            hostname acl-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s %s ];
        }
    }
}
acl { filter guard {
    term deny4 { family inet;  protocol tcp; destination-port 8081; action deny; }
    term deny6 { family inet6; protocol tcp; destination-port 8081; action deny; }
    default-action permit;
} }
routing { table main { } }
`, gw4, gw6, tsAuthKeyFile(t), controlURL, pfx4, pfx6)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "acl-gw", []netip.Prefix{
		netip.MustParsePrefix(pfx4), netip.MustParsePrefix(pfx6)})
	peer := tsPeer(t, controlURL, "acl-peer")

	tsFetch(t, peer, "http://"+lan4+":8090/")   // v4 permitted
	tsFetch(t, peer, "http://["+lan6+"]:8090/") // v6 permitted
	if tsGet(peer, "http://"+lan4+":8081/", 4*time.Second) {
		t.Error("IPv4 ACL did not block port 8081 on tunnel ingress")
	}
	if tsGet(peer, "http://["+lan6+"]:8081/", 4*time.Second) {
		t.Error("IPv6 ACL did not block port 8081 on tunnel ingress")
	}
	t.Logf("ingress ACL on ts0 filtered tunnel traffic in both families")
}

// TestTsVRF: a tailscale interface bound to a non-main routing table. The
// config surface allows `table`, and programTailscale passes it through, but
// nothing has checked that the LEARNED tailnet address (SetTailscaleAddrs)
// and the routes into the interface (the `tailscale` RIB source) land in that
// VRF rather than main. If they went to main, return traffic to the peer would have no
// route in the VRF and the fetch would hang.
func TestTsVRF(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns              = "tsvrf"
		lan4, gw4, pfx4 = "10.83.0.2", "10.83.0.1", "10.83.0.0/24"
		lan6, gw6, pfx6 = "2001:db8:83::2", "2001:db8:83::1", "2001:db8:83::/64"
	)
	tsLanNSDual(t, ns, "vrfA", "eth0", lan4+"/24", gw4, lan6+"/64", gw6)
	tsServe(t, ns, "8089")

	conf := fmt.Sprintf(`system { hostname tsvrf; }
interfaces {
    vrfA { driver afpacket; table blue; address %s/24; address %s/64; }
    ts0 {
        driver tailscale;
        table blue;
        tailscale {
            hostname vrf-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s %s ];
        }
    }
}
routing { table main { } table blue { } }
`, gw4, gw6, tsAuthKeyFile(t), controlURL, pfx4, pfx6)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "vrf-gw", []netip.Prefix{
		netip.MustParsePrefix(pfx4), netip.MustParsePrefix(pfx6)})
	peer := tsPeer(t, controlURL, "vrf-peer")

	tsFetch(t, peer, "http://"+lan4+":8089/")
	tsFetch(t, peer, "http://["+lan6+"]:8089/")

	// Isolation: the tunnel-egress routes must live in blue ONLY. First the
	// positive control (they ARE in blue) — without it, an API change that
	// empties Routes() would make the leak check below pass vacuously.
	inBlue := false
	for _, ri := range eng.Runner().Routes("blue") {
		if !ri.V6 && ri.Plen == 10 && ri.Prefix4 == 0x64400000 {
			inBlue = true
		}
	}
	if !inBlue {
		t.Error("tunnel route 100.64.0.0/10 missing from table blue")
	}
	// Then the leak check: a double-install (blue AND main) would forward
	// too — this catches what the fetches cannot.
	for _, ri := range eng.Runner().Routes("main") {
		if !ri.V6 && ri.Plen == 10 && ri.Prefix4 == 0x64400000 { // 100.64.0.0/10
			t.Error("tunnel route 100.64.0.0/10 leaked into table main (belongs in blue)")
		}
		if ri.V6 && ri.Plen == 48 && netip.AddrFrom16(ri.Prefix6) == netip.MustParseAddr("fd7a:115c:a1e0::") {
			t.Error("tunnel route fd7a:115c:a1e0::/48 leaked into table main (belongs in blue)")
		}
	}
	t.Logf("tailscale interface in VRF blue forwarded both families; main is clean")
}

// TestTsCommitChurn: config commits while the tunnel carries traffic. This
// aims squarely at the newest code (reconcileTailscaleLocked and
// replayTailscale). Two commits, both nastier than they look:
//
//  1. a LIVE change (add an advertised prefix): the node's tailscale config
//     changed, so the reconcile stops and restarts it. Traffic must recover.
//  2. a PORT-RESTART change (add cores to the physical interface): the whole
//     runner is rebuilt, and every running node must be re-registered on the
//     fresh workers, with its learned address and tunnel routes re-pushed.
//     Before replayTailscale existed this silently blackholed the tunnel
//     until a daemon restart.
//
// Verified in both families after each commit.
func TestTsCommitChurn(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns              = "tschurn"
		lan4, gw4, pfx4 = "10.84.0.2", "10.84.0.1", "10.84.0.0/24"
		lan6, gw6, pfx6 = "2001:db8:84::2", "2001:db8:84::1", "2001:db8:84::/64"
		extra4          = "10.84.9.0/24" // added by the live commit
	)
	tsLanNSDual(t, ns, "chA", "eth0", lan4+"/24", gw4, lan6+"/64", gw6)
	tsServe(t, ns, "8088")

	keyFile := tsAuthKeyFile(t) // ONE path: t.TempDir() gives a new dir per call,
	// and a changed auth-key-file is (correctly) a hard change that restarts the node.
	mkConf := func(routes, cores string) string {
		return fmt.Sprintf(`system { hostname tschurn; }
interfaces {
    chA { driver afpacket; %s address %s/24; address %s/64; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname churn-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s ];
        }
    }
}
routing { table main { } }
`, cores, gw4, gw6, keyFile, controlURL, routes)
	}
	eng := tsTeraplane(t, mkConf(pfx4+" "+pfx6, ""))
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "churn-gw", []netip.Prefix{
		netip.MustParsePrefix(pfx4), netip.MustParsePrefix(pfx6)})
	peer := tsPeer(t, controlURL, "churn-peer")
	tsFetch(t, peer, "http://"+lan4+":8088/")
	tsFetch(t, peer, "http://["+lan6+"]:8088/")
	t.Logf("baseline forwarding before any commit: ok")

	commit := func(text, what string) {
		t.Helper()
		if err := eng.SetCandidate(text); err != nil {
			t.Fatalf("%s: candidate: %v", what, err)
		}
		if _, err := eng.Commit(engine.CommitOpts{Comment: what}); err != nil {
			t.Fatalf("%s: commit: %v", what, err)
		}
	}

	// 1. live change to the tailscale block itself
	before := tsOnline(eng)
	commit(mkConf(pfx4+" "+pfx6+" "+extra4, ""), "add an advertised prefix")
	tsWaitFor(t, "node back online after the live commit", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	after := tsOnline(eng)
	// An advertisement-only change must be applied IN PLACE: same node, same
	// tailnet address, no re-registration (a restart would blackhole the
	// tunnel while peers rediscover it).
	if fmt.Sprint(before.Addresses) != fmt.Sprint(after.Addresses) {
		t.Errorf("live advertise-routes commit restarted the node: addrs %v -> %v",
			before.Addresses, after.Addresses)
	}
	if len(after.AdvertiseRoutes) != 3 {
		t.Errorf("new prefix not applied: advertise = %v", after.AdvertiseRoutes)
	}
	t.Logf("after live commit: addrs kept %v, advertise %v -> %v",
		after.Addresses, before.AdvertiseRoutes, after.AdvertiseRoutes)
	tsApprove(t, control, "churn-gw", []netip.Prefix{
		netip.MustParsePrefix(pfx4), netip.MustParsePrefix(pfx6)})
	if st, err := peer.LocalClient(); err == nil {
		if pst, err := st.Status(context.Background()); err == nil {
			for _, p := range pst.Peer {
				t.Logf("peer sees node %s: online=%v allowedIPs/routes=%v",
					p.HostName, p.Online, p.PrimaryRoutes)
			}
		}
	}
	tsFetch(t, peer, "http://"+lan4+":8088/")
	tsFetch(t, peer, "http://["+lan6+"]:8088/")
	t.Logf("forwarding survived the live tailscale-config commit (both families)")

	// 2. port-restart commit: the runner is rebuilt under the running node
	commit(mkConf(pfx4+" "+pfx6+" "+extra4, "cores [ 0 ];"), "port restart")
	tsFetch(t, peer, "http://"+lan4+":8088/")
	tsFetch(t, peer, "http://["+lan6+"]:8088/")
	s := tsOnline(eng)
	t.Logf("forwarding survived the PORT-RESTART commit (both families): rx=%d tx=%d",
		s.RxPackets, s.TxPackets)
}

// TestTsPMTUD: a packet larger than the tunnel MTU must draw an ICMP
// Fragmentation Needed (v4) / Packet Too Big (v6) FROM THE ROUTER, so path
// MTU discovery works through the tunnel. The inner MTU is 1280, well under
// the LAN's 1500, so a LAN host sending a full-size packet toward a tailnet
// peer is exactly the case a real deployment hits on its first large
// download. Nothing has ever checked that the tunnel interface's MTU is
// enforced, or that the ICMP error is generated with the tunnel's MTU.
func TestTsPMTUD(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns              = "tspmtu"
		lan4, gw4, pfx4 = "10.85.0.2", "10.85.0.1", "10.85.0.0/24"
		lan6, gw6, pfx6 = "2001:db8:85::2", "2001:db8:85::1", "2001:db8:85::/64"
	)
	tsLanNSDual(t, ns, "pmA", "eth0", lan4+"/24", gw4, lan6+"/64", gw6)

	conf := fmt.Sprintf(`system { hostname tspmtu; }
interfaces {
    pmA { driver afpacket; address %s/24; address %s/64; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname pmtu-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s %s ];
        }
    }
}
routing { table main { } }
`, gw4, gw6, tsAuthKeyFile(t), controlURL, pfx4, pfx6)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "pmtu-gw", []netip.Prefix{
		netip.MustParsePrefix(pfx4), netip.MustParsePrefix(pfx6)})
	peer := tsPeer(t, controlURL, "pmtu-peer")
	peerV4, peerV6 := "", ""
	tsWaitFor(t, "peer tailnet addresses", 30*time.Second, func() bool {
		a4, a6 := peer.TailscaleIPs()
		if a4.IsValid() {
			peerV4 = a4.String()
		}
		if a6.IsValid() {
			peerV6 = a6.String()
		}
		return peerV4 != "" && peerV6 != ""
	})

	// v4: DF-set ping larger than the tunnel MTU must draw Frag Needed.
	out, _ := exec.Command("ip", "netns", "exec", ns,
		"ping", "-c", "2", "-W", "3", "-M", "do", "-s", "1400", peerV4).CombinedOutput()
	if !strings.Contains(string(out), "Frag needed") && !strings.Contains(string(out), "message too long") {
		t.Errorf("IPv4 oversize packet drew no Fragmentation Needed:\n%s", out)
	} else {
		t.Logf("IPv4 PMTUD: router reported Frag Needed for a 1400-byte payload")
	}
	// v6: same, expecting Packet Too Big.
	out6, _ := exec.Command("ip", "netns", "exec", ns,
		"ping", "-6", "-c", "2", "-W", "3", "-M", "do", "-s", "1400", peerV6).CombinedOutput()
	if !strings.Contains(string(out6), "Packet too big") && !strings.Contains(string(out6), "message too long") {
		t.Errorf("IPv6 oversize packet drew no Packet Too Big:\n%s", out6)
	} else {
		t.Logf("IPv6 PMTUD: router reported Packet Too Big for a 1400-byte payload")
	}

	// and normal-size traffic still works in both families
	if out, err := exec.Command("ip", "netns", "exec", ns,
		"ping", "-c", "3", "-W", "3", "-s", "800", peerV4).CombinedOutput(); err != nil {
		t.Errorf("in-MTU IPv4 ping failed: %v\n%s", err, out)
	}
	if out, err := exec.Command("ip", "netns", "exec", ns,
		"ping", "-6", "-c", "3", "-W", "3", "-s", "800", peerV6).CombinedOutput(); err != nil {
		t.Errorf("in-MTU IPv6 ping failed: %v\n%s", err, out)
	}
}

// TestTsAcceptRoutes: with accept-routes, subnets that OTHER tailnet nodes
// advertise must be installed as tunnel-egress routes, in both families, and
// WITHDRAWN when the peer stops advertising them. This is the only direction
// of route programming nothing has covered: the node handing its peers'
// subnets to the engine (tsSyncRoutes), the RIB sync that replaces the set
// (which withdraws what the new set no longer contains), and the fingerprint
// guard that decides when to hand anything over at all. A leak here means stale routes keep
// steering LAN traffic into a tunnel that no longer carries the prefix.
func TestTsAcceptRoutes(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns              = "tsacc"
		lan4, gw4, pfx4 = "10.87.0.2", "10.87.0.1", "10.87.0.0/24"
		lan6, gw6, pfx6 = "2001:db8:87::2", "2001:db8:87::1", "2001:db8:87::/64"
		peer4, peer6    = "10.88.0.0/24", "2001:db8:88::/64" // advertised BY the peer
	)
	tsLanNSDual(t, ns, "accA", "eth0", lan4+"/24", gw4, lan6+"/64", gw6)

	conf := fmt.Sprintf(`system { hostname tsacc; }
interfaces {
    accA { driver afpacket; address %s/24; address %s/64; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname acc-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s %s ];
            accept-routes;
        }
    }
}
routing { table main { } }
`, gw4, gw6, tsAuthKeyFile(t), controlURL, pfx4, pfx6)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	_ = tsPeer(t, controlURL, "acc-peer") // its advertisements are what we test

	// the peer becomes a subnet router for two prefixes
	var peerKey key.NodePublic
	tsWaitFor(t, "peer node at control", 30*time.Second, func() bool {
		for _, n := range control.AllNodes() {
			if n.Hostinfo.Hostname() == "acc-peer" {
				peerKey = n.Key
				return true
			}
		}
		return false
	})
	control.SetSubnetRoutes(peerKey, []netip.Prefix{
		netip.MustParsePrefix(peer4), netip.MustParsePrefix(peer6)})

	tsIfID, ok := eng.Runner().IfID(config.LogicalIf{Device: "ts0"})
	if !ok {
		t.Fatal("ts0 has no ifID")
	}
	hasRoute := func(pfx netip.Prefix) bool {
		for _, ri := range eng.Runner().Routes("main") {
			if ri.IfID != tsIfID || ri.Plen != uint8(pfx.Bits()) {
				continue
			}
			if pfx.Addr().Is4() && !ri.V6 {
				var b [4]byte
				b[0], b[1], b[2], b[3] = byte(ri.Prefix4>>24), byte(ri.Prefix4>>16), byte(ri.Prefix4>>8), byte(ri.Prefix4)
				if netip.AddrFrom4(b) == pfx.Addr() {
					return true
				}
			}
			if pfx.Addr().Is6() && ri.V6 && netip.AddrFrom16(ri.Prefix6) == pfx.Addr() {
				return true
			}
		}
		return false
	}

	tsWaitFor(t, "peer's IPv4 subnet installed via ts0", 60*time.Second, func() bool {
		return hasRoute(netip.MustParsePrefix(peer4))
	})
	tsWaitFor(t, "peer's IPv6 subnet installed via ts0", 30*time.Second, func() bool {
		return hasRoute(netip.MustParsePrefix(peer6))
	})
	t.Logf("accept-routes installed both peer subnets as tunnel-egress routes")

	// the peer stops advertising: both routes must be WITHDRAWN
	control.SetSubnetRoutes(peerKey, nil)
	tsWaitFor(t, "peer's IPv4 subnet withdrawn", 60*time.Second, func() bool {
		return !hasRoute(netip.MustParsePrefix(peer4))
	})
	tsWaitFor(t, "peer's IPv6 subnet withdrawn", 30*time.Second, func() bool {
		return !hasRoute(netip.MustParsePrefix(peer6))
	})
	// the tailnet's own ranges must SURVIVE the withdraw (they are not peer
	// subnets; losing them would break every reply toward the tailnet).
	if !hasRoute(netip.MustParsePrefix("100.64.0.0/10")) || !hasRoute(netip.MustParsePrefix("fd7a:115c:a1e0::/48")) {
		t.Fatal("withdrawing peer subnets also removed the tailnet ranges")
	}
	t.Logf("both peer subnets withdrawn; tailnet ranges intact")
}

// TestTsLinuxCPCoexists answers the operator question "can I run FRR/BIRD on
// a Teraplane box that is also a tailnet node?" for the SUPPORTED shape: the
// Linux Control Plane mirrors a PHYSICAL interface to a TAP while a tailscale
// interface runs in the same daemon. The daemon must boot with both, the TAP
// must appear with the mirrored interface's address, and tunnel forwarding
// must be unaffected.
//
// The unsupported shape (linux-cp ON the tailscale interface) is refused by
// validation: the tunnel carries bare IP with no Ethernet layer, so there are
// no frames to mirror. See internal/config/validate.go.
func TestTsLinuxCPCoexists(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns              = "tslcp"
		lan4, gw4, pfx4 = "10.92.0.2", "10.92.0.1", "10.92.0.0/24"
		lan6, gw6, pfx6 = "2001:db8:92::2", "2001:db8:92::1", "2001:db8:92::/64"
	)
	tsLanNSDual(t, ns, "lcpA", "eth0", lan4+"/24", gw4, lan6+"/64", gw6)
	tsServe(t, ns, "8087")

	conf := fmt.Sprintf(`system { hostname tslcp; }
interfaces {
    lcpA {
        driver afpacket;
        linux-cp { host-if lcp-test0; }
        address %s/24;
        address %s/64;
    }
    ts0 {
        driver tailscale;
        tailscale {
            hostname lcp-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s %s ];
        }
    }
}
routing { table main { } }
`, gw4, gw6, tsAuthKeyFile(t), controlURL, pfx4, pfx6)
	eng := tsTeraplane(t, conf)
	if err := eng.StartLinuxCP(slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("StartLinuxCP alongside tailscale: %v", err)
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", "lcp-test0").Run() })

	// the TAP exists and carries the mirrored interface's addresses, so an
	// unmodified FRR/BIRD would see the interface it expects
	tsWaitFor(t, "the lcp TAP appears with its addresses", 30*time.Second, func() bool {
		out, err := exec.Command("ip", "addr", "show", "lcp-test0").CombinedOutput()
		return err == nil && strings.Contains(string(out), gw4) && strings.Contains(string(out), gw6)
	})
	t.Logf("linux-cp TAP lcp-test0 is up with %s and %s, next to a running tailnet node", gw4, gw6)

	// Prime the mirrored link: with linux-cp, LINUX owns ARP/ND on that
	// interface, so the dataplane only gets an adjacency once Linux has
	// resolved the neighbor and the engine imported it. A single ping from
	// the LAN host does that, exactly as it would in a real deployment.
	exec.Command("ip", "netns", "exec", ns, "ping", "-c", "3", "-i", "0.3", "-W", "2", gw4).Run()
	exec.Command("ip", "netns", "exec", ns, "ping", "-6", "-c", "3", "-i", "0.3", "-W", "2", gw6).Run()

	// ...and the tunnel still forwards, both families
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "lcp-gw", []netip.Prefix{
		netip.MustParsePrefix(pfx4), netip.MustParsePrefix(pfx6)})
	peer := tsPeer(t, controlURL, "lcp-peer")
	tsFetch(t, peer, "http://"+lan4+":8087/")
	tsFetch(t, peer, "http://["+lan6+"]:8087/")
	t.Logf("tunnel forwarding unaffected by the Linux Control Plane (both families)")
}

// TestTsPingRouterOverTunnel: a tailnet peer must be able to reach the
// ROUTER ITSELF over the tunnel, in both families. This is the case the
// integration documented as "limited": the reply is generated at
// ip4-local/ip6-local and turned around by echoL2Return, which used to
// overwrite the first 12 bytes at DataOff with MAC addresses. On a tunnel
// there is no Ethernet header there, so it corrupted the IP header and the
// terminator dropped the reply with no counter anywhere.
//
// Everything that terminates ON the router over the tunnel depends on this
// path, a routing daemon peering across the tunnel most of all.
func TestTsPingRouterOverTunnel(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	conf := fmt.Sprintf(`system { hostname tsself; }
interfaces {
    ts0 {
        driver tailscale;
        tailscale {
            hostname self-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
        }
    }
}
routing { table main { } }
`, tsAuthKeyFile(t), controlURL)
	eng := tsTeraplane(t, conf)
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	_ = control
	peer := tsPeer(t, controlURL, "self-peer")

	var gw4, gw6 netip.Addr
	for _, p := range tsOnline(eng).Addresses {
		if p.Addr().Is4() {
			gw4 = p.Addr()
		} else {
			gw6 = p.Addr()
		}
	}
	if !gw4.IsValid() || !gw6.IsValid() {
		t.Fatalf("router has no dual-stack tailnet address: %v", tsOnline(eng).Addresses)
	}

	lc, err := peer.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	// ICMP through the tunnel to the router's own address, each family.
	for _, tc := range []struct {
		name string
		ip   netip.Addr
	}{{"IPv4", gw4}, {"IPv6", gw6}} {
		var last string
		ok := false
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) && !ok {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			pr, err := lc.Ping(ctx, tc.ip, tailcfg.PingICMP)
			cancel()
			switch {
			case err != nil:
				last = err.Error()
			case pr.Err != "":
				last = pr.Err
			case pr.LatencySeconds > 0:
				ok = true
				t.Logf("%s: peer pinged the router's own tunnel address %s in %.1f ms",
					tc.name, tc.ip, pr.LatencySeconds*1000)
			default:
				last = "no latency reported"
			}
			if !ok {
				time.Sleep(2 * time.Second)
			}
		}
		if !ok {
			t.Errorf("%s: peer could not ping the router's own tunnel address %s (last: %s)",
				tc.name, tc.ip, last)
		}
	}

	// TCP to the router over the tunnel: the same path a routing daemon needs
	// (inbound to the host stack, and the stack's replies back out the
	// tunnel). The demo listeners bind the unspecified address, so they
	// accept on the learned tailnet address once it is added to the stack.
	eng.SetHostStackPolicy(true, true, 1500) // demo listeners: something to connect to
	if err := eng.EnableHostStack(1500, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatalf("host stack: %v", err)
	}
	httpc := &http.Client{Transport: &http.Transport{DialContext: peer.Dial, DisableKeepAlives: true}, Timeout: 5 * time.Second}
	for _, tc := range []struct {
		name, url string
	}{
		{"IPv4", "http://" + gw4.String() + "/"},
		{"IPv6", "http://[" + gw6.String() + "]/"},
	} {
		ok := false
		var last error
		deadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(deadline) && !ok {
			resp, err := httpc.Get(tc.url)
			if err != nil {
				last = err
				time.Sleep(2 * time.Second)
				continue
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			ok = resp.StatusCode == 200
		}
		if !ok {
			t.Errorf("%s: no TCP to the router over the tunnel (%s): %v", tc.name, tc.url, last)
		} else {
			t.Logf("%s: TCP to the router's own tunnel address served (%s)", tc.name, tc.url)
		}
	}
}

// TestTsStateDirResume proves the PRODUCTION identity shape, which every other
// test skips by using ephemeral: a node with a state-dir must come back as the
// SAME tailnet node after a daemon restart, with no auth key present. A fresh
// registration would need the key (absent on the second boot) and would be
// assigned a different address, so same-address-and-online is a real proof of
// resume, not a smoke check. The config has no physical interface, so this
// also exercises the idlePort worker in the Go tier.
func TestTsStateDirResume(t *testing.T) {
	tsRequireRoot(t)
	_, controlURL := tsStartControl(t)
	stateDir := t.TempDir()

	mk := func(withKey bool) string {
		key := ""
		if withKey {
			key = "auth-key-file " + tsAuthKeyFile(t) + ";"
		}
		return fmt.Sprintf(`system { hostname tsresume; }
interfaces {
    ts0 {
        driver tailscale;
        tailscale {
            hostname resume-gw;
            %s
            login-server %s;
            state-dir %s;
            port 42063;
        }
    }
}
routing { table main { } }
`, key, controlURL, stateDir)
	}

	eng := tsTeraplane(t, mk(true))
	var first []netip.Prefix
	tsWaitFor(t, "first boot online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		if s == nil || !s.Online || len(s.Addresses) == 0 {
			return false
		}
		first = append([]netip.Prefix(nil), s.Addresses...)
		return true
	})
	eng.Close()
	eng.Runner().Stop()

	// Second boot: NO auth key. Identity must come from the state dir.
	eng2 := tsTeraplane(t, mk(false))
	tsWaitFor(t, "resumed node online without an auth key", 60*time.Second, func() bool {
		s := tsOnline(eng2)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	got := tsOnline(eng2).Addresses
	if fmt.Sprint(got) != fmt.Sprint(first) {
		t.Fatalf("resumed node has addresses %v, want the first boot's %v (a NEW registration, not a resume)", got, first)
	}
	t.Logf("identity resumed from state-dir: %v across a restart, no auth key on the second boot", got)
}
