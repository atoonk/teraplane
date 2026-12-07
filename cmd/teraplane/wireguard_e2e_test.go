//go:build wireguard_integration

package main

// Static WireGuard e2e: a real teraplane stack in-process, peered with KERNEL
// WireGuard in a network namespace over a veth underlay. This is the
// interoperability proof: the far side is the reference implementation driven
// by the standard `ip`/`wg` tooling, so anything that only works
// Teraplane-to-Teraplane fails here.
//
// Run: sudo go test -tags wireguard_integration -run TestWG ./cmd/teraplane/

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/atoonk/teraplane/internal/runner"
)

func wgRequireRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root (veth + netns + kernel wireguard)")
	}
	if _, err := exec.LookPath("wg"); err != nil {
		t.Skip("wireguard-tools (wg) not installed")
	}
}

func wgIP(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %v: %v: %s", args, err, out)
	}
}

func wgInNS(t *testing.T, ns string, cmd ...string) string {
	t.Helper()
	out, err := exec.Command("ip", append([]string{"netns", "exec", ns}, cmd...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("netns %s: %v: %v: %s", ns, cmd, err, out)
	}
	return string(out)
}

func wgTryNS(ns string, cmd ...string) error {
	return exec.Command("ip", append([]string{"netns", "exec", ns}, cmd...)...).Run()
}

// wgKeypair generates a WireGuard keypair with the reference tooling.
func wgKeypair(t *testing.T) (priv, pub string) {
	t.Helper()
	out, err := exec.Command("wg", "genkey").Output()
	if err != nil {
		t.Fatalf("wg genkey: %v", err)
	}
	priv = strings.TrimSpace(string(out))
	c := exec.Command("wg", "pubkey")
	c.Stdin = strings.NewReader(priv)
	out, err = c.Output()
	if err != nil {
		t.Fatalf("wg pubkey: %v", err)
	}
	return priv, strings.TrimSpace(string(out))
}

// wgNS builds a namespace joined to the root ns by a veth pair, with offloads
// off on both ends (afpacket sees raw frames).
func wgNS(t *testing.T, ns, hostVeth, inVeth, inAddr string) {
	t.Helper()
	exec.Command("ip", "netns", "del", ns).Run()
	wgIP(t, "netns", "add", ns)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
	wgIP(t, "link", "add", hostVeth, "type", "veth", "peer", "name", inVeth, "netns", ns)
	t.Cleanup(func() { exec.Command("ip", "link", "del", hostVeth).Run() })
	wgIP(t, "link", "set", hostVeth, "up")
	wgIP(t, "-n", ns, "link", "set", "lo", "up")
	wgIP(t, "-n", ns, "link", "set", inVeth, "up")
	wgIP(t, "-n", ns, "addr", "add", inAddr, "dev", inVeth)
	exec.Command("ethtool", "-K", hostVeth, "tx", "off", "rx", "off").Run()
	exec.Command("ip", "netns", "exec", ns, "ethtool", "-K", inVeth, "tx", "off", "rx", "off").Run()
}

// wgKernelPeer configures a kernel WireGuard device in ns, peered with the
// router. allowed is the comma-joined allowed-ips for the router as a peer.
func wgKernelPeer(t *testing.T, ns, dev, priv string, port int, addr, routerPub, routerEndpoint, allowed string) {
	t.Helper()
	if err := wgTryNS(ns, "ip", "link", "add", dev, "type", "wireguard"); err != nil {
		t.Skip("kernel wireguard unavailable in namespace")
	}
	keyFile := filepath.Join(t.TempDir(), "peer.key")
	if err := os.WriteFile(keyFile, []byte(priv+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wgInNS(t, ns, "wg", "set", dev, "private-key", keyFile, "listen-port", fmt.Sprint(port),
		"peer", routerPub, "endpoint", routerEndpoint, "allowed-ips", allowed,
		"persistent-keepalive", "5")
	wgInNS(t, ns, "ip", "addr", "add", addr, "dev", dev)
	wgInNS(t, ns, "ip", "link", "set", dev, "up")
}

// wgTeraplane boots a daemon stack in-process from a config string, mirroring the
// daemon's boot order (runner -> engine -> StartWireguard).
func wgTeraplane(t *testing.T, conf string) *engine.Engine {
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
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	// Mirror the daemon's boot order (cmd/teraplane/main.go): host stack
	// auto-enables when the config has a bgp block, then BGP, then wireguard.
	if cfg.Effective().Routing.BGP != nil {
		if err := eng.EnableHostStack(1500, log); err != nil {
			t.Fatalf("EnableHostStack: %v", err)
		}
		if err := eng.StartBGP(log); err != nil {
			t.Fatalf("StartBGP: %v", err)
		}
	}
	if err := eng.StartWireguard(log); err != nil {
		t.Fatalf("StartWireguard: %v", err)
	}
	t.Cleanup(eng.Close)
	return eng
}

func wgWaitFor(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// wgState returns the state of one wireguard interface, or nil.
func wgState(eng *engine.Engine, iface string) *engine.WireguardState {
	for _, s := range eng.WireguardStates() {
		if s.Interface == iface {
			return &s
		}
	}
	return nil
}

// wgPingOK pings once from a namespace (1s deadline), reporting success.
func wgPingOK(ns, from, to string) bool {
	args := []string{"netns", "exec", ns, "ping", "-c", "1", "-W", "1"}
	if from != "" {
		args = append(args, "-I", from)
	}
	args = append(args, to)
	return exec.Command("ip", args...).Run() == nil
}

// TestWGKernelInterop4 is the first end-to-end proof: Teraplane and kernel
// WireGuard, IPv4 inner over IPv4 outer.
//
//	wglan ns (10.99.0.5) --veth-- [router: wgl0 10.99.0.1 | wg0 10.9.0.1] --veth-- wgpeer ns
//	                                            router wg listen 192.0.2.1:51820
//	                              wgpeer: underlay 192.0.2.2, kernel wg 10.9.0.2 + 10.77.0.1
//
// Asserts: standard handshake completes, tunnel addresses ping both ways,
// ROUTED traffic crosses in both directions (LAN host <-> peer's second
// address, i.e. neither endpoint address), and per-peer state/counters on the
// Teraplane side move.
func TestWGKernelInterop4(t *testing.T) {
	wgRequireRoot(t)
	defer robustness.LockE2E()()

	routerPriv, routerPub := wgKeypair(t)
	peerPriv, peerPub := wgKeypair(t)

	// Underlay + LAN namespaces.
	wgNS(t, "wgpeer", "wgu0", "u0", "192.0.2.2/24")
	wgNS(t, "wglan", "wgl0", "l0", "10.99.0.5/24")
	wgInNS(t, "wglan", "ip", "route", "add", "default", "via", "10.99.0.1")

	eng := wgTeraplane(t, fmt.Sprintf(`
system { hostname wg-e2e; }
interfaces {
    wgu0 { driver afpacket; address 192.0.2.1/24; }
    wgl0 { driver afpacket; address 10.99.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer kernel {
                public-key %s;
                endpoint 192.0.2.2:51821;
                allowed-ips [ 10.9.0.2/32 10.77.0.0/24 ];
            }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { route 10.77.0.0/24 { tunnel wg0; } } }
`, routerPriv, peerPub))

	// Kernel peer: wg device with the router as its peer, a second address
	// (10.77.0.1) representing a network behind it, and a route to the LAN.
	wgKernelPeer(t, "wgpeer", "wgk0", peerPriv, 51821, "10.9.0.2/24",
		routerPub, "192.0.2.1:51820", "10.9.0.0/24,10.99.0.0/24")
	wgInNS(t, "wgpeer", "ip", "addr", "add", "10.77.0.1/32", "dev", "lo")
	wgInNS(t, "wgpeer", "ip", "route", "add", "10.99.0.0/24", "dev", "wgk0")

	// The node came up with our public key derived correctly.
	st := wgState(eng, "wg0")
	if st == nil {
		t.Fatal("wg0 missing from WireguardStates")
	}
	if st.PublicKey != routerPub {
		t.Fatalf("derived public key %q, want %q", st.PublicKey, routerPub)
	}
	if st.LastError != "" {
		t.Fatalf("node error: %s", st.LastError)
	}

	// Tunnel-address connectivity, peer-initiated (their kernel initiates the
	// handshake on first traffic; our responder path answers).
	wgWaitFor(t, "peer->router tunnel-address ping", 30*time.Second, func() bool {
		return wgPingOK("wgpeer", "", "10.9.0.1")
	})

	// A standard handshake completed and is visible in per-peer state.
	wgWaitFor(t, "handshake visible in state", 10*time.Second, func() bool {
		s := wgState(eng, "wg0")
		return s != nil && len(s.Peers) == 1 && !s.Peers[0].LastHandshake.IsZero()
	})
	s := wgState(eng, "wg0")
	p := s.Peers[0]
	if p.Name != "kernel" || p.PublicKey != peerPub {
		t.Fatalf("peer state: name=%q pub=%q", p.Name, p.PublicKey)
	}
	if p.Endpoint.Addr() != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("peer endpoint = %v", p.Endpoint)
	}

	// The far end of the LINK itself: the peer's tunnel address lives inside
	// wg0's connected prefix, which must route THROUGH the tunnel (a glean
	// adjacency would silently blackhole it — there is no ARP on a tunnel).
	// This is the path a BGP session over the tunnel would use.
	wgWaitFor(t, "lan -> peer tunnel address (connected prefix via tunnel)", 20*time.Second, func() bool {
		return wgPingOK("wglan", "", "10.9.0.2")
	})

	// Routed traffic, both directions, neither address a tunnel endpoint:
	// LAN host -> peer-side network (our side encrypts, initiation already
	// done) and peer-side network -> LAN host (their side encrypts).
	wgWaitFor(t, "lan->peer routed ping (10.99.0.5 -> 10.77.0.1)", 20*time.Second, func() bool {
		return wgPingOK("wglan", "", "10.77.0.1")
	})
	wgWaitFor(t, "peer->lan routed ping (10.77.0.1 -> 10.99.0.5)", 20*time.Second, func() bool {
		return wgPingOK("wgpeer", "10.77.0.1", "10.99.0.5")
	})

	// Counters moved on the inner seam, the outer transport, and the peer.
	s = wgState(eng, "wg0")
	if s.RxPackets == 0 || s.TxPackets == 0 {
		t.Errorf("inner counters flat: rx=%d tx=%d", s.RxPackets, s.TxPackets)
	}
	if s.OuterRx == 0 || s.OuterTx == 0 {
		t.Errorf("outer counters flat: rx=%d tx=%d", s.OuterRx, s.OuterTx)
	}
	if p := wgState(eng, "wg0").Peers[0]; p.RxBytes == 0 || p.TxBytes == 0 {
		t.Errorf("peer counters flat: rx=%d tx=%d", p.RxBytes, p.TxBytes)
	}

	// Both inline fast paths carried traffic, not only wireguard-go's own
	// pipeline. Without this the test stays green when a fast path punts
	// everything to the slow path, which is the failure the fast-path counters
	// exist to catch. The encrypt half matters most here: the far side is the
	// kernel, so a datagram the fast path built wrong (an 8-byte headroom left
	// in front of the header, say) is dropped there and the routed ping above
	// fails -- and this proves the datagrams that got through were the fast
	// path's own.
	t.Logf("fast paths: decrypted=%d punted=%d | encrypted=%d punted=%d",
		s.FastPathDecrypted, s.FastPathPunted, s.TxFastPathEncrypted, s.TxFastPathPunted)
	if os.Getenv("TERAPLANE_WG_FASTPATH") != "0" {
		if s.FastPathDecrypted == 0 {
			t.Errorf("inline decrypt never engaged: decrypted=0 punted=%d", s.FastPathPunted)
		}
		if os.Getenv("TERAPLANE_WG_TX_FASTPATH") != "0" && s.TxFastPathEncrypted == 0 {
			t.Errorf("inline encrypt never engaged: encrypted=0 punted=%d no-session=%d send-err=%d no-device=%d",
				s.TxFastPathPunted, s.TxFastPathNoSession, s.TxFastPathSendErr, s.TxFastPathNoDevice)
		}
	}

	// Dataplane-only proof, the cheap half: the ROUTER side created no kernel
	// wireguard/TUN netdev and no kernel UDP socket on the listen port (the
	// only wireguard device anywhere is the peer's, in its namespace).
	if out, _ := exec.Command("ip", "-d", "link", "show", "type", "wireguard").CombinedOutput(); strings.TrimSpace(string(out)) != "" {
		t.Errorf("a kernel wireguard device exists in the root namespace:\n%s", out)
	}
	if out, _ := exec.Command("ss", "-lun").CombinedOutput(); strings.Contains(string(out), ":51820 ") {
		t.Errorf("a kernel UDP socket is bound on 51820 (transport must be the dataplane):\n%s", out)
	}
}

// TestWGMultiPeer: one wireguard interface, three independent kernel peers
// with disjoint allowed-ips. Proves per-peer session isolation (each peer
// handshakes and exchanges traffic with the correct identity), and that
// cryptokey routing is ENFORCED with the fast paths on: a peer sending from
// an inner source outside its allowed-ips is dropped and counted, never
// forwarded.
func TestWGMultiPeer(t *testing.T) {
	wgRequireRoot(t)
	defer robustness.LockE2E()()

	routerPriv, routerPub := wgKeypair(t)
	type kp struct{ priv, pub string }
	peers := make([]kp, 3)
	for i := range peers {
		peers[i].priv, peers[i].pub = wgKeypair(t)
	}

	wgNS(t, "wgmp", "wgm0", "u0", "192.0.2.2/24")

	eng := wgTeraplane(t, fmt.Sprintf(`
system { hostname wg-multi; }
interfaces {
    wgm0 { driver afpacket; address 192.0.2.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer p1 { public-key %s; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
            peer p2 { public-key %s; endpoint 192.0.2.2:51822; allowed-ips [ 10.9.0.3/32 ]; }
            peer p3 { public-key %s; endpoint 192.0.2.2:51823; allowed-ips [ 10.9.0.4/32 ]; }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
`, routerPriv, peers[0].pub, peers[1].pub, peers[2].pub))

	// Three kernel wg devices in one namespace, one per peer identity. /32
	// addresses (no overlapping connected routes) plus one policy rule per
	// source, so each tunnel address deterministically uses its own device —
	// kernel wireguard does not install allowed-ips routes itself.
	for i, p := range peers {
		dev := fmt.Sprintf("wgk%d", i+1)
		wgKernelPeer(t, "wgmp", dev, p.priv, 51821+i, fmt.Sprintf("10.9.0.%d/32", i+2),
			routerPub, "192.0.2.1:51820", "10.9.0.1/32")
		table := fmt.Sprint(100 + i)
		wgInNS(t, "wgmp", "ip", "route", "add", "10.9.0.1/32", "dev", dev, "table", table)
		wgInNS(t, "wgmp", "ip", "rule", "add", "from", fmt.Sprintf("10.9.0.%d", i+2), "lookup", table)
	}

	// Every peer converses with the router concurrently: ping sourced from
	// each tunnel address takes its own device, session, and counters.
	for i := 1; i <= 3; i++ {
		src := fmt.Sprintf("10.9.0.%d", i+1)
		wgWaitFor(t, "peer "+src+" ping", 30*time.Second, func() bool {
			return wgPingOK("wgmp", src, "10.9.0.1")
		})
	}
	wgWaitFor(t, "three peer handshakes in state", 10*time.Second, func() bool {
		s := wgState(eng, "wg0")
		if s == nil || len(s.Peers) != 3 {
			return false
		}
		for _, p := range s.Peers {
			if p.LastHandshake.IsZero() || p.RxBytes == 0 {
				return false
			}
		}
		return true
	})
	s := wgState(eng, "wg0")
	for i, p := range s.Peers { // sorted p1,p2,p3
		if want := peers[i].pub; p.PublicKey != want {
			t.Errorf("peer %s: pubkey %q, want %q (cross-peer state mixup)", p.Name, p.PublicKey, want)
		}
		if p.Endpoint.Port() != uint16(51821+i) {
			t.Errorf("peer %s: endpoint %v, want port %d", p.Name, p.Endpoint, 51821+i)
		}
	}

	// Cryptokey routing under load: p1 sends from an inner source that is NOT
	// in its allowed-ips. The packet authenticates (it IS p1) but must be
	// dropped and counted, never forwarded — allowed-ips is the authorization
	// boundary, not a routing hint.
	// The PEER side must be willing to emit the forgery: widen ITS allowed-ips
	// for the router (their outbound cryptokey routing) so dst 10.9.0.99 is
	// sendable — the point is that OUR side must still refuse the inner source.
	wgInNS(t, "wgmp", "wg", "set", "wgk1", "peer", routerPub,
		"allowed-ips", "10.9.0.1/32,10.9.0.99/32")
	wgInNS(t, "wgmp", "ip", "addr", "add", "10.66.0.1/32", "dev", "wgk1")
	wgInNS(t, "wgmp", "ip", "route", "add", "10.9.0.99/32", "dev", "wgk1", "src", "10.66.0.1")
	before := wgState(eng, "wg0").FastPathUnallowed
	if wgPingOK("wgmp", "10.66.0.1", "10.9.0.99") {
		t.Error("a forged inner source was answered")
	}
	wgWaitFor(t, "unallowed-source drops counted", 10*time.Second, func() bool {
		st := wgState(eng, "wg0")
		// The drop lands on the fast path (FastPathUnallowed) when it is on,
		// or inside wireguard-go (invisible here) when off — only assert the
		// counter with the fast path enabled.
		return st.FastPathDecrypted == 0 || st.FastPathUnallowed > before
	})

	// With the fast paths on (the default), the bulk of the traffic must have
	// taken them: engagement, not just correctness.
	if st := wgState(eng, "wg0"); st.FastPathDecrypted == 0 && os.Getenv("TERAPLANE_WG_FASTPATH") != "0" {
		t.Errorf("inline decrypt never engaged: decrypted=0 punted=%d", st.FastPathPunted)
	}
}

// TestWGCommitChurn: peer lifecycle through real commits. Adding a peer,
// moving an endpoint and removing a peer must reconcile LIVE on the running
// device (KindWireguard, never a port restart), so the surviving peer's
// session — and its traffic — carry straight through every commit. Rollback
// restores the previous peer set the same way.
func TestWGCommitChurn(t *testing.T) {
	wgRequireRoot(t)
	defer robustness.LockE2E()()

	routerPriv, routerPub := wgKeypair(t)
	p1Priv, p1Pub := wgKeypair(t)
	p2Priv, p2Pub := wgKeypair(t)

	wgNS(t, "wgch", "wgc0", "u0", "192.0.2.2/24")

	confFor := func(peers string) string {
		return fmt.Sprintf(`
system { hostname wg-churn; }
interfaces {
    wgc0 { driver afpacket; address 192.0.2.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address 192.0.2.1;
%s
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
`, routerPriv, peers)
	}
	p1Block := fmt.Sprintf(`            peer p1 { public-key %s; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }`, p1Pub)
	p2Block := fmt.Sprintf(`            peer p2 { public-key %s; endpoint 192.0.2.2:51822; allowed-ips [ 10.9.0.3/32 ]; }`, p2Pub)

	eng := wgTeraplane(t, confFor(p1Block))
	wgKernelPeer(t, "wgch", "wgk1", p1Priv, 51821, "10.9.0.2/32",
		routerPub, "192.0.2.1:51820", "10.9.0.1/32")
	wgInNS(t, "wgch", "ip", "route", "add", "10.9.0.1/32", "dev", "wgk1")

	wgWaitFor(t, "p1 session", 30*time.Second, func() bool {
		return wgPingOK("wgch", "10.9.0.2", "10.9.0.1")
	})
	wgWaitFor(t, "p1 handshake in state", 10*time.Second, func() bool {
		s := wgState(eng, "wg0")
		return s != nil && len(s.Peers) == 1 && !s.Peers[0].LastHandshake.IsZero()
	})
	hs1 := wgState(eng, "wg0").Peers[0].LastHandshake

	commit := func(conf, what string) []config.Change {
		t.Helper()
		if err := eng.SetCandidate(conf); err != nil {
			t.Fatalf("%s: SetCandidate: %v", what, err)
		}
		plan, err := eng.Commit(engine.CommitOpts{Comment: what})
		if err != nil {
			t.Fatalf("%s: Commit: %v", what, err)
		}
		return plan.Changes
	}

	// Add p2: the plan must be a soft KindWireguard reconcile, no port churn.
	plan := commit(confFor(p1Block+"\n"+p2Block), "add p2")
	var sawWG, sawRestart bool
	for _, ch := range plan {
		if ch.Kind == config.KindWireguard {
			sawWG = true
		}
		if ch.PortRestart {
			sawRestart = true
		}
	}
	if !sawWG || sawRestart {
		t.Fatalf("add-peer plan: KindWireguard=%v portRestart=%v (want true,false): %+v", sawWG, sawRestart, plan)
	}

	// p2 comes alive; p1's session was never disturbed (same handshake, and
	// still passing traffic).
	wgKernelPeer(t, "wgch", "wgk2", p2Priv, 51822, "10.9.0.3/32",
		routerPub, "192.0.2.1:51820", "10.9.0.1/32")
	wgInNS(t, "wgch", "ip", "route", "add", "10.9.0.1/32", "dev", "wgk2", "table", "102")
	wgInNS(t, "wgch", "ip", "rule", "add", "from", "10.9.0.3", "lookup", "102")
	wgWaitFor(t, "p2 session after live add", 30*time.Second, func() bool {
		return wgPingOK("wgch", "10.9.0.3", "10.9.0.1")
	})
	if !wgPingOK("wgch", "10.9.0.2", "10.9.0.1") {
		t.Fatal("p1 lost connectivity when p2 was added")
	}
	s := wgState(eng, "wg0")
	if len(s.Peers) != 2 {
		t.Fatalf("peers after add = %d", len(s.Peers))
	}
	for _, p := range s.Peers {
		if p.Name == "p1" && p.LastHandshake.Before(hs1) {
			t.Error("p1 handshake went backwards: the device was rebuilt, not reconciled")
		}
	}

	// Endpoint move for p2 (config change only; same port for simplicity of
	// the far side): still a soft commit.
	moved := strings.ReplaceAll(p2Block, "192.0.2.2:51822", "192.0.2.2:51823")
	plan = commit(confFor(p1Block+"\n"+moved), "move p2 endpoint")
	for _, ch := range plan {
		if ch.PortRestart {
			t.Fatalf("endpoint move restarted ports: %+v", plan)
		}
	}
	wgInNS(t, "wgch", "wg", "set", "wgk2", "listen-port", "51823")
	wgWaitFor(t, "p2 session after endpoint move", 30*time.Second, func() bool {
		return wgPingOK("wgch", "10.9.0.3", "10.9.0.1")
	})

	// Remove p2: its traffic must stop, p1's must not.
	commit(confFor(p1Block), "remove p2")
	wgWaitFor(t, "p2 traffic stops after removal", 20*time.Second, func() bool {
		return !wgPingOK("wgch", "10.9.0.3", "10.9.0.1")
	})
	if !wgPingOK("wgch", "10.9.0.2", "10.9.0.1") {
		t.Fatal("p1 lost connectivity when p2 was removed")
	}
	if s := wgState(eng, "wg0"); len(s.Peers) != 1 || s.Peers[0].Name != "p1" {
		t.Fatalf("peers after remove: %+v", s.Peers)
	}

	// Rollback (to the add-p2 generation): p2 returns, live.
	if _, err := eng.Rollback(2); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	rbPlan, err := eng.Commit(engine.CommitOpts{Comment: "rollback to p1+p2"})
	if err != nil {
		t.Fatalf("rollback commit: %v", err)
	}
	_ = rbPlan
	wgWaitFor(t, "p2 back in state after rollback", 10*time.Second, func() bool {
		s := wgState(eng, "wg0")
		return s != nil && len(s.Peers) == 2
	})
	// The kernel peer's session was orphaned while p2 was removed and its
	// re-initiation cadence backs off; recreate its device (fresh immediate
	// handshake) — what is under test is OUR side accepting p2 again.
	wgInNS(t, "wgch", "ip", "link", "del", "wgk2")
	wgKernelPeer(t, "wgch", "wgk2", p2Priv, 51822, "10.9.0.3/32",
		routerPub, "192.0.2.1:51820", "10.9.0.1/32")
	wgInNS(t, "wgch", "ip", "route", "add", "10.9.0.1/32", "dev", "wgk2", "table", "102")
	wgWaitFor(t, "p2 session after rollback", 30*time.Second, func() bool {
		return wgPingOK("wgch", "10.9.0.3", "10.9.0.1")
	})

	// An UNRELATED port restart (a new physical interface) must not kill the
	// wireguard node: replayWireguard re-attaches the device, rebinds the
	// port claims onto the fresh runner, and the kernel peers' sessions
	// carry straight through — no re-handshake, no peer-side change.
	wgNS(t, "wgchx", "wgcx0", "x0", "172.30.0.5/24")
	hsBefore := map[string]time.Time{}
	for _, p := range wgState(eng, "wg0").Peers {
		hsBefore[p.Name] = p.LastHandshake
	}
	withExtra := strings.Replace(confFor(p1Block+"\n"+p2Block),
		"    wgc0 { driver afpacket; address 192.0.2.1/24; }",
		"    wgc0 { driver afpacket; address 192.0.2.1/24; }\n    wgcx0 { driver afpacket; address 172.30.0.1/24; }", 1)
	plan = commit(withExtra, "add unrelated interface (port restart)")
	sawRestart = false
	for _, ch := range plan {
		if ch.PortRestart {
			sawRestart = true
		}
	}
	if !sawRestart {
		t.Fatalf("adding an interface did not plan a port restart: %+v", plan)
	}
	wgWaitFor(t, "p1 traffic after the port restart (replay)", 30*time.Second, func() bool {
		return wgPingOK("wgch", "10.9.0.2", "10.9.0.1")
	})
	wgWaitFor(t, "p2 traffic after the port restart (replay)", 30*time.Second, func() bool {
		return wgPingOK("wgch", "10.9.0.3", "10.9.0.1")
	})
	for _, p := range wgState(eng, "wg0").Peers {
		if before, ok := hsBefore[p.Name]; ok && p.LastHandshake.Before(before) {
			t.Errorf("peer %s handshake went backwards across the port restart (node was rebuilt, not replayed)", p.Name)
		}
	}

	// A LISTEN-PORT change is the hard case: the plan must say port restart.
	hard := strings.ReplaceAll(confFor(p1Block), "listen-port 51820", "listen-port 51830")
	plan = commit(hard, "hard: listen-port change")
	sawRestart = false
	for _, ch := range plan {
		if ch.PortRestart {
			sawRestart = true
		}
	}
	if !sawRestart {
		t.Fatalf("listen-port change did not plan a port restart: %+v", plan)
	}
}

// wgVethPair creates a root-namespace veth pair (both ends stay in the root
// ns, each bound by one in-process daemon), offloads off.
func wgVethPair(t *testing.T, a, b string) {
	t.Helper()
	exec.Command("ip", "link", "del", a).Run()
	wgIP(t, "link", "add", a, "type", "veth", "peer", "name", b)
	t.Cleanup(func() { exec.Command("ip", "link", "del", a).Run() })
	wgIP(t, "link", "set", a, "up")
	wgIP(t, "link", "set", b, "up")
	exec.Command("ethtool", "-K", a, "tx", "off", "rx", "off").Run()
	exec.Command("ethtool", "-K", b, "tx", "off", "rx", "off").Run()
}

// TestWGMTUCommitAppliesOnce: an `mtu` commit on a wireguard interface
// restarts the node, and the node it starts must have the NEW mtu. It used to
// read the MTU from the active config, which during a commit is still the old
// one: the node came back with the old MTU, and the next commit (whatever it
// changed) saw the mismatch and restarted it a second time.
func TestWGMTUCommitAppliesOnce(t *testing.T) {
	wgRequireRoot(t)
	defer robustness.LockE2E()()

	routerPriv, routerPub := wgKeypair(t)
	p1Priv, p1Pub := wgKeypair(t)
	wgNS(t, "wgmt", "wgm0", "m0", "192.0.2.2/24")

	confFor := func(mtu, extra string) string {
		return fmt.Sprintf(`
system { hostname wg-mtu; }
interfaces {
    wgm0 { driver afpacket; address 192.0.2.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer p1 { public-key %s; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
%s
    }
}
routing { table main { %s } }
`, routerPriv, p1Pub, mtu, extra)
	}
	eng := wgTeraplane(t, confFor("", ""))
	wgKernelPeer(t, "wgmt", "wgk1", p1Priv, 51821, "10.9.0.2/32",
		routerPub, "192.0.2.1:51820", "10.9.0.1/32")
	wgInNS(t, "wgmt", "ip", "route", "add", "10.9.0.1/32", "dev", "wgk1")
	wgWaitFor(t, "session", 30*time.Second, func() bool {
		return wgPingOK("wgmt", "10.9.0.2", "10.9.0.1")
	})
	if s := wgState(eng, "wg0"); s.MTU != 1420 {
		t.Fatalf("default mtu = %d, want 1420", s.MTU)
	}

	commit := func(conf, what string) []config.Change {
		t.Helper()
		if err := eng.SetCandidate(conf); err != nil {
			t.Fatalf("%s: SetCandidate: %v", what, err)
		}
		plan, err := eng.Commit(engine.CommitOpts{Comment: what})
		if err != nil {
			t.Fatalf("%s: Commit: %v", what, err)
		}
		return plan.Changes
	}

	plan := commit(confFor("        mtu 1400;", ""), "mtu 1400")
	said := false
	for _, ch := range plan {
		if ch.Kind == config.KindMTU && strings.Contains(ch.New, "wireguard node restarts") {
			said = true
		}
		if ch.Kind == config.KindMTU && !strings.Contains(ch.Old, "1420") {
			t.Errorf("the plan shows the old mtu as %q; a wireguard interface defaults to 1420", ch.Old)
		}
	}
	if !said {
		t.Errorf("the plan does not say the node restarts: %+v", plan)
	}
	if s := wgState(eng, "wg0"); s == nil || s.MTU != 1400 {
		t.Fatalf("after the mtu commit the running node has mtu %d, want 1400", s.MTU)
	}
	wgWaitFor(t, "session after the mtu commit", 30*time.Second, func() bool {
		return wgPingOK("wgmt", "10.9.0.2", "10.9.0.1")
	})

	// An unrelated commit must leave the node alone. A restarted node has a
	// new device, whose counters start from zero.
	before := wgState(eng, "wg0").TxPackets
	if before == 0 {
		t.Fatal("no packets counted on the tunnel; the restart check below would prove nothing")
	}
	commit(confFor("        mtu 1400;", "route 203.0.113.0/24 { discard; }"), "unrelated")
	if s := wgState(eng, "wg0"); s == nil || s.TxPackets < before || s.MTU != 1400 {
		t.Errorf("an unrelated commit restarted the wireguard node: tx %d -> %d, mtu %d",
			before, s.TxPackets, s.MTU)
	}
}

// TestWGTeraplaneToTeraplane: two in-process Teraplane routers with a
// wireguard link between them over a shared veth underlay — dual-stack INNER
// (v4 + v6) over a v4 outer, LAN to LAN in both directions and both
// families, with both WireGuard implementations being ours.
func TestWGTeraplaneToTeraplane(t *testing.T) {
	wgRequireRoot(t)
	defer robustness.LockE2E()()

	aPriv, aPub := wgKeypair(t)
	bPriv, bPub := wgKeypair(t)

	wgVethPair(t, "wgtua", "wgtub") // shared underlay, one end per router
	wgNS(t, "wgtla", "wgtl0", "l0", "10.99.1.5/24")
	wgInNS(t, "wgtla", "ip", "-6", "addr", "add", "fd00:a::5/64", "dev", "l0", "nodad")
	wgInNS(t, "wgtla", "ip", "route", "add", "default", "via", "10.99.1.1")
	wgInNS(t, "wgtla", "ip", "-6", "route", "add", "default", "via", "fd00:a::1")
	wgNS(t, "wgtlb", "wgtm0", "l0", "10.99.2.5/24")
	wgInNS(t, "wgtlb", "ip", "-6", "addr", "add", "fd00:b::5/64", "dev", "l0", "nodad")
	wgInNS(t, "wgtlb", "ip", "route", "add", "default", "via", "10.99.2.1")
	wgInNS(t, "wgtlb", "ip", "-6", "route", "add", "default", "via", "fd00:b::1")

	confFor := func(underIf, lanIf, underAddr, lan4, lan6, wg4, wg6, priv, peerPub, peerEP, peerWG4, peerWG6, peerLan4, peerLan6 string) string {
		return fmt.Sprintf(`
system { hostname wg-t2t; }
interfaces {
    %s { driver afpacket; address %s/24; }
    %s { driver afpacket; address %s; address %s; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address %s;
            peer other {
                public-key %s;
                endpoint %s;
                allowed-ips [ %s/32 %s/128 %s %s ];
            }
        }
        address %s/24;
        address %s/64;
    }
}
routing { table main {
    route %s { tunnel wg0; }
    route %s { tunnel wg0; }
} }
`, underIf, underAddr, lanIf, lan4, lan6, priv, underAddr, peerPub, peerEP,
			peerWG4, peerWG6, peerLan4, peerLan6, wg4, wg6, peerLan4, peerLan6)
	}

	engA := wgTeraplane(t, confFor("wgtua", "wgtl0", "192.0.2.1", "10.99.1.1/24", "fd00:a::1/64",
		"10.9.0.1", "fd00:9::1", aPriv, bPub, "192.0.2.2:51820",
		"10.9.0.2", "fd00:9::2", "10.99.2.0/24", "fd00:b::/64"))
	engB := wgTeraplane(t, confFor("wgtub", "wgtm0", "192.0.2.2", "10.99.2.1/24", "fd00:b::1/64",
		"10.9.0.2", "fd00:9::2", bPriv, aPub, "192.0.2.1:51820",
		"10.9.0.1", "fd00:9::1", "10.99.1.0/24", "fd00:a::/64"))

	// LAN to LAN, both families, both directions. The first packet initiates
	// the Teraplane-to-Teraplane handshake.
	wgWaitFor(t, "lanA -> lanB v4", 30*time.Second, func() bool {
		return wgPingOK("wgtla", "", "10.99.2.5")
	})
	wgWaitFor(t, "lanB -> lanA v4", 20*time.Second, func() bool {
		return wgPingOK("wgtlb", "", "10.99.1.5")
	})
	ping6 := func(ns, dst string) bool {
		return exec.Command("ip", "netns", "exec", ns, "ping", "-6", "-c", "1", "-W", "1", dst).Run() == nil
	}
	wgWaitFor(t, "lanA -> lanB v6 inner over v4 outer", 20*time.Second, func() bool {
		return ping6("wgtla", "fd00:b::5")
	})
	wgWaitFor(t, "lanB -> lanA v6 inner over v4 outer", 20*time.Second, func() bool {
		return ping6("wgtlb", "fd00:a::5")
	})
	// Tunnel addresses across the link (connected prefix via the tunnel).
	wgWaitFor(t, "lanA -> B's tunnel address", 20*time.Second, func() bool {
		return wgPingOK("wgtla", "", "10.9.0.2")
	})

	// Both sides recorded the handshake and counters in both directions.
	for _, eng := range []*engine.Engine{engA, engB} {
		s := wgState(eng, "wg0")
		if s == nil || len(s.Peers) != 1 || s.Peers[0].LastHandshake.IsZero() {
			t.Fatalf("handshake missing on one side: %+v", s)
		}
		if s.Peers[0].RxBytes == 0 || s.Peers[0].TxBytes == 0 {
			t.Errorf("peer counters flat on one side: %+v", s.Peers[0])
		}
	}
}

// TestWGOuterV6: the outer transport rides IPv6 (listen-address6, a v6
// endpoint) while the inner traffic is DUAL-STACK — with the v4-outer cases
// in the other tests this completes the inner/outer address-family matrix
// (v4/v4, v4+v6/v4, v4/v6, v6/v6). Kernel wireguard on the far side.
func TestWGOuterV6(t *testing.T) {
	wgRequireRoot(t)
	defer robustness.LockE2E()()

	routerPriv, routerPub := wgKeypair(t)
	peerPriv, peerPub := wgKeypair(t)

	wgNS(t, "wgp6", "wgu6", "u0", "192.0.2.2/24") // v4 addr unused; v6 below
	wgInNS(t, "wgp6", "ip", "-6", "addr", "add", "2001:db8:77::2/64", "dev", "u0", "nodad")

	eng := wgTeraplane(t, fmt.Sprintf(`
system { hostname wg-v6; }
interfaces {
    wgu6 { driver afpacket; address 2001:db8:77::1/64; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address6 2001:db8:77::1;
            peer kernel {
                public-key %s;
                endpoint "[2001:db8:77::2]:51821";
                allowed-ips [ 10.9.0.2/32 fd00:9::2/128 ];
            }
        }
        address 10.9.0.1/24;
        address fd00:9::1/64;
    }
}
routing { table main { } }
`, routerPriv, peerPub))

	wgKernelPeer(t, "wgp6", "wgk0", peerPriv, 51821, "10.9.0.2/24",
		routerPub, "[2001:db8:77::1]:51820", "10.9.0.0/24,fd00:9::/64")
	wgInNS(t, "wgp6", "ip", "-6", "addr", "add", "fd00:9::2/64", "dev", "wgk0", "nodad")

	wgWaitFor(t, "v4 inner over v6 outer", 30*time.Second, func() bool {
		return wgPingOK("wgp6", "", "10.9.0.1")
	})
	wgWaitFor(t, "v6 inner over v6 outer", 20*time.Second, func() bool {
		return exec.Command("ip", "netns", "exec", "wgp6",
			"ping", "-6", "-c", "1", "-W", "1", "fd00:9::1").Run() == nil
	})
	s := wgState(eng, "wg0")
	if len(s.Peers) != 1 || s.Peers[0].LastHandshake.IsZero() {
		t.Fatalf("no handshake over the v6 outer: %+v", s)
	}
	if got := s.Peers[0].Endpoint.Addr(); got != netip.MustParseAddr("2001:db8:77::2") {
		t.Errorf("peer endpoint = %v, want the v6 underlay address", got)
	}
	if s.OuterRx == 0 || s.OuterTx == 0 {
		t.Errorf("outer v6 counters flat: rx=%d tx=%d", s.OuterRx, s.OuterTx)
	}
}

// TestWGWrongKey: a peer configured with the WRONG public key must never
// complete a handshake — state stays clean (LastHandshake zero, an
// understandable picture), the daemon neither panics nor wedges, and fixing
// the key via a commit brings the peer up without a restart.
func TestWGWrongKey(t *testing.T) {
	wgRequireRoot(t)
	defer robustness.LockE2E()()

	routerPriv, routerPub := wgKeypair(t)
	peerPriv, peerPub := wgKeypair(t)
	_, strangerPub := wgKeypair(t) // the wrong key

	wgNS(t, "wgwk", "wgw0", "u0", "192.0.2.2/24")

	confFor := func(pub string) string {
		return fmt.Sprintf(`
system { hostname wg-wrongkey; }
interfaces {
    wgw0 { driver afpacket; address 192.0.2.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer kernel { public-key %s; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
`, routerPriv, pub)
	}
	eng := wgTeraplane(t, confFor(strangerPub))
	wgKernelPeer(t, "wgwk", "wgk0", peerPriv, 51821, "10.9.0.2/24",
		routerPub, "192.0.2.1:51820", "10.9.0.0/24")

	// The kernel peer hammers handshakes for a few seconds; none may complete.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		wgPingOK("wgwk", "", "10.9.0.1")
	}
	s := wgState(eng, "wg0")
	if len(s.Peers) != 1 {
		t.Fatalf("peers = %d", len(s.Peers))
	}
	if !s.Peers[0].LastHandshake.IsZero() {
		t.Fatal("a handshake completed against the wrong public key")
	}
	if s.Peers[0].RxBytes != 0 {
		t.Errorf("payload accepted from an unauthenticated peer: rx=%d", s.Peers[0].RxBytes)
	}

	// Fix the key with a soft commit: the peer must come up.
	if err := eng.SetCandidate(confFor(peerPub)); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Commit(engine.CommitOpts{Comment: "fix peer key"}); err != nil {
		t.Fatal(err)
	}
	wgWaitFor(t, "peer up after the key fix", 30*time.Second, func() bool {
		return wgPingOK("wgwk", "", "10.9.0.1")
	})
}

// TestWGPMTUD: the tunnel MTU is enforced on egress with ICMP Frag Needed,
// so path-MTU discovery works through the router; packets under the MTU pass.
func TestWGPMTUD(t *testing.T) {
	wgRequireRoot(t)
	defer robustness.LockE2E()()

	routerPriv, routerPub := wgKeypair(t)
	peerPriv, peerPub := wgKeypair(t)

	wgNS(t, "wgmt", "wgt0", "u0", "192.0.2.2/24")
	wgNS(t, "wgml", "wgs0", "l0", "10.99.0.5/24")
	wgInNS(t, "wgml", "ip", "route", "add", "default", "via", "10.99.0.1")

	eng := wgTeraplane(t, fmt.Sprintf(`
system { hostname wg-pmtud; }
interfaces {
    wgt0 { driver afpacket; address 192.0.2.1/24; }
    wgs0 { driver afpacket; address 10.99.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer kernel { public-key %s; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
        mtu 1400;
    }
}
routing { table main { } }
`, routerPriv, peerPub))
	_ = eng

	wgKernelPeer(t, "wgmt", "wgk0", peerPriv, 51821, "10.9.0.2/24",
		routerPub, "192.0.2.1:51820", "10.9.0.0/24,10.99.0.0/24")
	wgInNS(t, "wgmt", "ip", "route", "add", "10.99.0.0/24", "dev", "wgk0")

	ok := func() bool { return wgPingOK("wgml", "", "10.9.0.2") }
	deadline0 := time.Now().Add(30 * time.Second)
	for !ok() {
		if time.Now().After(deadline0) {
			t.Logf("state at timeout: %+v", wgState(eng, "wg0"))
			out, _ := exec.Command("ip", "netns", "exec", "wgmt", "wg", "show", "wgk0").CombinedOutput()
			t.Logf("kernel peer wg show:\n%s", out)
			t.Fatal("timeout waiting for tunnel up")
		}
		time.Sleep(300 * time.Millisecond)
	}

	// Under the MTU: passes end to end (1300 + 28 < 1400).
	if out, err := exec.Command("ip", "netns", "exec", "wgml",
		"ping", "-M", "do", "-s", "1300", "-c", "1", "-W", "2", "10.9.0.2").CombinedOutput(); err != nil {
		t.Fatalf("1300-byte DF ping should fit in mtu 1400: %v\n%s", err, out)
	}
	// Over the MTU with DF: the router must answer Frag Needed naming ~1400.
	out, _ := exec.Command("ip", "netns", "exec", "wgml",
		"ping", "-M", "do", "-s", "1450", "-c", "1", "-W", "2", "10.9.0.2").CombinedOutput()
	if !strings.Contains(strings.ToLower(string(out)), "frag needed") &&
		!strings.Contains(strings.ToLower(string(out)), "mtu") {
		t.Fatalf("no ICMP Frag Needed for an oversize DF packet:\n%s", out)
	}
}
