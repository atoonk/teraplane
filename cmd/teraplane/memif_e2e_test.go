package main

// Hardware-independent end-to-end tests: boot the full daemon (config → runner →
// engine) with memif interfaces and drive real traffic through the shared-memory
// rings with an in-process memif slave peer. No root, veth, netns, or NICs.

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atoonk/teraplane/api"
	teraplane "github.com/atoonk/teraplane/client"
	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/rib"
	"github.com/atoonk/teraplane/internal/runner"
	"github.com/atoonk/teraplane/internal/server"
)

// bootMemifd parses conf, boots runner+engine (which applies config routes), and
// returns the engine plus the temp dir. The daemon is torn down on cleanup.
func bootMemifd(t *testing.T, dir, conf string) *engine.Engine {
	t.Helper()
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
		t.Fatalf("runner start: %v", err)
	}
	eng := engine.New(cfg, run, confPath, dir)
	t.Cleanup(func() { eng.Runner().Stop() })
	return eng
}

func memifEthIPv4(dstMAC, srcMAC [6]byte, src, dst uint32, ttl byte) []byte {
	p := make([]byte, 14+20+8)
	copy(p[0:6], dstMAC[:])
	copy(p[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(p[12:14], 0x0800)
	h := p[14:34]
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], 28)
	h[8] = ttl
	h[9] = 17
	binary.BigEndian.PutUint32(h[12:16], src)
	binary.BigEndian.PutUint32(h[16:20], dst)
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(h[10:12], ^uint16(sum))
	return p
}

// memifEthUDP is memifEthIPv4 with explicit L4 ports (for ACL/NAT matching).
func memifEthUDP(dstMAC, srcMAC [6]byte, src, dst uint32, sport, dport uint16, ttl byte) []byte {
	p := memifEthIPv4(dstMAC, srcMAC, src, dst, ttl)
	binary.BigEndian.PutUint16(p[34:36], sport)
	binary.BigEndian.PutUint16(p[36:38], dport)
	binary.BigEndian.PutUint16(p[38:40], 8)
	return p
}

func dialPeer(t *testing.T, sock string, id uint32) *memif.Peer {
	t.Helper()
	pr, err := memif.Connect(memif.PeerConfig{Socket: sock, ID: id, Mode: memif.ModeEthernet, Log2RingSize: 8})
	if err != nil {
		t.Fatalf("connect %s: %v", sock, err)
	}
	t.Cleanup(func() { pr.Close() })
	return pr
}

// waitPeer waits until dev's peer is connected and routing uses the port.
func waitPeer(t *testing.T, eng *engine.Engine, dev string) {
	t.Helper()
	waitConnected(t, eng, dev)
	waitRouting(t, eng, config.LogicalIf{Device: dev})
}

// waitConnected waits until dev's peer is connected, and no longer: routing
// uses the port only after the up hold.
func waitConnected(t *testing.T, eng *engine.Engine, dev string) {
	t.Helper()
	// Generous on purpose: the loop returns as soon as the peer is up, so this
	// costs nothing when the box is idle. Two seconds was a bet that it is,
	// and `go test ./...` runs every package at once -- TestMemifGREKeyed
	// failed here under that load and passed alone.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if c, ok := eng.Runner().MemifConnected(dev); ok && c {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("memif %s peer never connected", dev)
}

// waitRouting waits until routing uses lif: until the connected network of
// each of its addresses is in the RIB through it. An interface with no
// address of its own (a bridge member) has none to wait for.
//
// A memif or vhost-user port's link is its peer, and routes follow the link:
// the port has no peer when the daemon starts, so its connected network and
// every route through it are out of the table, and they return once the peer
// has stayed connected for the up hold (a second by default). A frame sent
// the moment the peer connects has no route and is dropped.
//
// The RIB is read under the engine's lock, and the sync that puts a link's
// networks back hands the workers every route that changed before it lets
// that lock go. So when the connected network is seen here, the routes that
// resolve through it are in every worker's FIB.
func waitRouting(t *testing.T, eng *engine.Engine, lif config.LogicalIf) {
	t.Helper()
	var missing netip.Prefix
	// As generous as waitPeer's, and for its reason: this returns as soon as
	// the routes are there.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		var ok bool
		if missing, ok = routingMissing(eng, lif); ok {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("routing never used %s: its connected network %s is not in the RIB (eligible=%v)",
		lif.Device, missing, eng.Runner().OperEligible(lif))
}

// routingMissing reports whether every connected network of lif is in the RIB
// through it, and the first that is not.
func routingMissing(eng *engine.Engine, lif config.LogicalIf) (netip.Prefix, bool) {
	ifc := eng.ActiveConfig().Effective.Interfaces[lif.Device]
	if ifc == nil {
		return netip.Prefix{}, false
	}
	table, addrs, bridged := ifc.Table, ifc.Addrs, ifc.Bridge != ""
	if lif.VLAN != 0 {
		sub := ifc.VLANs[lif.VLAN]
		if sub == nil {
			return netip.Prefix{}, false
		}
		table, addrs, bridged = sub.Table, sub.Addrs, sub.Bridge != ""
	}
	if bridged {
		return netip.Prefix{}, true
	}
	if table == "" {
		table = "main"
	}
	for _, a := range addrs {
		if a.Bits() == a.Addr().BitLen() || a.Addr().IsLinkLocalUnicast() && a.Addr().Is6() {
			continue // a host address or an IPv6 link-local one: no connected network
		}
		m, ok := eng.RIB().Lookup(table, a.Masked().Addr())
		if !ok || m.Prefix != a.Masked() || m.Best.Source != rib.SourceConnected || m.Best.If != lif {
			return a.Masked(), false
		}
	}
	return netip.Prefix{}, true
}

func ifByName(ifs []api.Interface, name string) *api.Interface {
	for i := range ifs {
		if ifs[i].Name == name {
			return &ifs[i]
		}
	}
	return nil
}

// The state API/CLI must reflect memif operational state: socket path always,
// MemifConnected flipping false→true when a peer attaches.
func TestMemifOperStateAPI(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock")
	conf := fmt.Sprintf(`interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 10.0.1.1/24; }
}
routing { table main { } }
`, m0)
	eng := bootMemifd(t, dir, conf)
	srv := server.New(eng, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	apiSock := filepath.Join(dir, "api.sock")
	go func() { _ = srv.ListenAndServe(apiSock) }()
	t.Cleanup(func() { srv.Shutdown(2 * time.Second) })
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(apiSock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cl := teraplane.New(apiSock)
	ctx := context.Background()

	ifs, err := cl.Interfaces(ctx)
	if err != nil {
		t.Fatalf("interfaces: %v", err)
	}
	m := ifByName(ifs, "memif0")
	if m == nil || m.Driver != "memif" {
		t.Fatalf("memif0 not in state: %+v", ifs)
	}
	if m.MemifSocket != m0 {
		t.Fatalf("memifSocket = %q, want %q", m.MemifSocket, m0)
	}
	if m.MemifConnected {
		t.Fatal("memif0 reported connected with no peer")
	}

	pr, err := memif.Connect(memif.PeerConfig{Socket: m0, ID: 0, Mode: memif.ModeEthernet, Log2RingSize: 8})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer pr.Close()
	// The API reports the peer at once, not after the up hold.
	waitConnected(t, eng, "memif0")

	ifs, _ = cl.Interfaces(ctx)
	if m := ifByName(ifs, "memif0"); m == nil || !m.MemifConnected {
		t.Fatalf("memif0 not reported connected after peer attached: %+v", m)
	}
}

// A memif interface with no peer must not stop the daemon from booting, and it
// reports operationally down until a peer connects.
func TestMemifNoPeerBoots(t *testing.T) {
	dir := t.TempDir()
	conf := fmt.Sprintf(`interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 10.0.1.1/24; }
}
routing { table main { } }
`, filepath.Join(dir, "m0.sock"))
	eng := bootMemifd(t, dir, conf)
	if c, ok := eng.Runner().MemifConnected("memif0"); !ok || c {
		t.Fatalf("memif0 should exist and be operationally down (ok=%v connected=%v)", ok, c)
	}
	// the listener socket exists, so a peer *could* connect
	if _, err := os.Stat(filepath.Join(dir, "m0.sock")); err != nil {
		t.Fatalf("listener socket missing: %v", err)
	}
}

// Route an IPv4 packet from one memif to another through the whole running
// daemon; verify egress port, neighbor rewrite, TTL decrement.
func TestMemifDaemonRouting(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock")
	m1 := filepath.Join(dir, "m1.sock")
	conf := fmt.Sprintf(`interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 10.0.1.1/24; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.2.1/24; }
}
routing {
    table main { route 10.0.9.0/24 { next-hop 10.0.2.2; } }
    neighbor 10.0.2.2 02:fe:00:00:00:22;
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)

	pr0, err := memif.Connect(memif.PeerConfig{Socket: m0, ID: 0, Mode: memif.ModeEthernet, Log2RingSize: 8})
	if err != nil {
		t.Fatalf("connect peer0: %v", err)
	}
	defer pr0.Close()
	pr1, err := memif.Connect(memif.PeerConfig{Socket: m1, ID: 0, Mode: memif.ModeEthernet, Log2RingSize: 8})
	if err != nil {
		t.Fatalf("connect peer1: %v", err)
	}
	defer pr1.Close()
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	in := memifEthIPv4([6]byte{2, 0xfe, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 0x99},
		0x0a000105 /*10.0.1.5*/, 0x0a000905 /*10.0.9.5*/, 64)
	if err := pr0.Inject(in); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("peer1 received %d frames, want 1", len(got))
	}
	out := got[0]
	if want := [6]byte{2, 0xfe, 0, 0, 0, 0x22}; string(out[0:6]) != string(want[:]) {
		t.Fatalf("dst MAC = %x, want neighbor %x", out[0:6], want)
	}
	if want := [6]byte{2, 0xfe, 0, 0, 0, 0x11}; string(out[6:12]) != string(want[:]) {
		t.Fatalf("src MAC = %x, want egress port %x", out[6:12], want)
	}
	if out[14+8] != 63 {
		t.Fatalf("TTL = %d, want 63", out[14+8])
	}
}

// Bridge two memifs in one bridge-domain: an unknown-unicast frame from one
// floods to the other, L2-unchanged (no TTL decrement, no rewrite).
func TestMemifBridging(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock")
	m1 := filepath.Join(dir, "m1.sock")
	conf := fmt.Sprintf(`bridge-domains { lan { } }
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } bridge-domain lan; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } bridge-domain lan; }
}
routing { table main { } }
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	frame := memifEthUDP([6]byte{2, 0, 0, 0, 0, 0xbb}, [6]byte{2, 0, 0, 0, 0, 0xaa},
		0x0a000105, 0x0a000106, 1000, 2000, 64)
	if err := pr0.Inject(frame); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("peer1 received %d bridged frames, want 1", len(got))
	}
	if string(got[0]) != string(frame) {
		t.Fatalf("bridged frame altered:\n got %x\nwant %x", got[0], frame)
	}
}

// Two VRFs with the SAME destination prefix routed to different egress ports:
// proves per-interface table binding and FIB isolation.
func TestMemifVRFIsolation(t *testing.T) {
	dir := t.TempDir()
	s := func(n string) string { return filepath.Join(dir, n) }
	conf := fmt.Sprintf(`interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } table red;  address 10.0.1.1/24; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } table red;  address 10.0.2.1/24; }
    memif2 { driver memif; mac 02:fe:00:00:00:12; memif { socket %s; id 0; } table blue; address 10.0.3.1/24; }
    memif3 { driver memif; mac 02:fe:00:00:00:13; memif { socket %s; id 0; } table blue; address 10.0.4.1/24; }
}
routing {
    table main { }
    table red  { route 10.9.0.0/16 { next-hop 10.0.2.2; } }
    table blue { route 10.9.0.0/16 { next-hop 10.0.4.2; } }
    neighbor 10.0.2.2 02:fe:00:00:00:22;
    neighbor 10.0.4.2 02:fe:00:00:00:44;
}
`, s("m0.sock"), s("m1.sock"), s("m2.sock"), s("m3.sock"))
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, s("m0.sock"), 0)
	pr1 := dialPeer(t, s("m1.sock"), 0)
	pr2 := dialPeer(t, s("m2.sock"), 0)
	pr3 := dialPeer(t, s("m3.sock"), 0)
	for _, d := range []string{"memif0", "memif1", "memif2", "memif3"} {
		waitPeer(t, eng, d)
	}
	dst := uint32(0x0a090005) // 10.9.0.5, routed in BOTH tables to different egress

	// red: memif0 -> memif1 (neighbor ..:22)
	pr0.Inject(memifEthIPv4([6]byte{2, 0xfe, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 1}, 0x0a000105, dst, 64))
	if g := pr1.RecvAll(1, 2*time.Second); len(g) != 1 || g[0][5] != 0x22 {
		t.Fatalf("red VRF: memif1 got %d frames, dstMAC[5]=%v", len(g), lastMAC(g))
	}
	if g := pr3.RecvAll(1, 200*time.Millisecond); g != nil {
		t.Fatal("red traffic leaked into blue VRF (memif3)")
	}
	// blue: memif2 -> memif3 (neighbor ..:44), same dst
	pr2.Inject(memifEthIPv4([6]byte{2, 0xfe, 0, 0, 0, 0x12}, [6]byte{2, 0, 0, 0, 0, 1}, 0x0a000305, dst, 64))
	if g := pr3.RecvAll(1, 2*time.Second); len(g) != 1 || g[0][5] != 0x44 {
		t.Fatalf("blue VRF: memif3 got %d frames, dstMAC[5]=%v", len(g), lastMAC(g))
	}
}

func lastMAC(g [][]byte) any {
	if len(g) == 0 {
		return "none"
	}
	return g[0][0:6]
}

// Ingress ACL on a memif: a matching packet is dropped, a non-matching one is
// forwarded.
func TestMemifACL(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock")
	m1 := filepath.Join(dir, "m1.sock")
	conf := fmt.Sprintf(`acl {
    filter block { default-action permit; term drop-4242 { protocol udp; destination-port 4242; action deny; } }
}
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 10.0.1.1/24; ingress-acl [ block ]; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.2.1/24; }
}
routing {
    table main { route 10.0.9.0/24 { next-hop 10.0.2.2; } }
    neighbor 10.0.2.2 02:fe:00:00:00:22;
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	// denied: UDP/4242
	pr0.Inject(memifEthUDP([6]byte{2, 0xfe, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 1}, 0x0a000105, 0x0a000905, 1000, 4242, 64))
	if g := pr1.RecvAll(1, 300*time.Millisecond); g != nil {
		t.Fatal("ACL failed to drop UDP/4242")
	}
	// permitted: UDP/4243
	pr0.Inject(memifEthUDP([6]byte{2, 0xfe, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 1}, 0x0a000105, 0x0a000905, 1000, 4243, 64))
	if g := pr1.RecvAll(1, 2*time.Second); len(g) != 1 {
		t.Fatalf("ACL wrongly dropped UDP/4243 (got %d)", len(g))
	}
}

// Static SNAT (NAT-1) across memifs: a packet from the inside memif egresses
// the outside memif with its source address translated.
func TestMemifNAT(t *testing.T) {
	dir := t.TempDir()
	m0 := filepath.Join(dir, "m0.sock")
	m1 := filepath.Join(dir, "m1.sock")
	conf := fmt.Sprintf(`nat { static-nat h { internal 10.0.1.5; external 198.51.0.5; } }
interfaces {
    memif0 { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } address 10.0.1.1/24; nat inside; }
    memif1 { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } address 10.0.2.1/24; nat outside; }
}
routing {
    table main { route 10.0.9.0/24 { next-hop 10.0.2.2; } }
    neighbor 10.0.2.2 02:fe:00:00:00:22;
}
`, m0, m1)
	eng := bootMemifd(t, dir, conf)
	pr0 := dialPeer(t, m0, 0)
	pr1 := dialPeer(t, m1, 0)
	waitPeer(t, eng, "memif0")
	waitPeer(t, eng, "memif1")

	in := memifEthUDP([6]byte{2, 0xfe, 0, 0, 0, 0x10}, [6]byte{2, 0, 0, 0, 0, 1},
		0x0a000105 /*10.0.1.5*/, 0x0a000905 /*10.0.9.5*/, 1000, 2000, 64)
	if err := pr0.Inject(in); err != nil {
		t.Fatalf("inject: %v", err)
	}
	got := pr1.RecvAll(1, 2*time.Second)
	if len(got) != 1 {
		t.Fatalf("outside memif received %d frames, want 1", len(got))
	}
	src := binary.BigEndian.Uint32(got[0][14+12 : 14+16])
	if src != 0xC6330005 /*198.51.0.5*/ {
		t.Fatalf("SNAT source = %08x, want 198.51.0.5 (c6330005)", src)
	}
	if got[0][14+8] != 63 {
		t.Fatalf("TTL = %d, want 63", got[0][14+8])
	}
}

// IRB integration: memif interfaces are first-class bridge members of an
// IRB/BVI domain and coexist with a routed memif. L2 forwarding between two
// bridged memif members works with the BVI present, and the routed memif
// forwards independently.
//
// (Routing INTO the bridged subnet via the BVI from a routed port is exercised
// by the dataplane unit tests in internal/dataplane/irb_test.go; the config
// plane's route-via-BVI resolution is a separate, pre-existing TODO — see
// docs/DESIGN-IRB.md — and is intentionally not asserted here.)
func TestMemifIRBBridgeMember(t *testing.T) {
	dir := t.TempDir()
	s := func(n string) string { return filepath.Join(dir, n) }
	conf := fmt.Sprintf(`bridge-domains { lan { l3-interface irb.10; } }
interfaces {
    irb { unit 10 { address 10.0.5.1/24; } }
    memifa  { driver memif; mac 02:fe:00:00:00:10; memif { socket %s; id 0; } bridge-domain lan; }
    memifb  { driver memif; mac 02:fe:00:00:00:11; memif { socket %s; id 0; } bridge-domain lan; }
    memifrt { driver memif; mac 02:fe:00:00:00:12; memif { socket %s; id 0; } address 10.0.6.1/24; }
}
routing {
    table main { route 10.0.9.0/24 { next-hop 10.0.6.2; } }
    neighbor 10.0.6.2 02:fe:00:00:00:62;
}
`, s("a.sock"), s("b.sock"), s("rt.sock"))
	eng := bootMemifd(t, dir, conf)
	pa := dialPeer(t, s("a.sock"), 0)
	pb := dialPeer(t, s("b.sock"), 0)
	prt := dialPeer(t, s("rt.sock"), 0)
	for _, d := range []string{"memifa", "memifb", "memifrt"} {
		waitPeer(t, eng, d)
	}

	// bridging between two memif members of the IRB domain
	l2 := memifEthUDP([6]byte{2, 0, 0, 0, 0, 0xbb}, [6]byte{2, 0, 0, 0, 0, 0xaa}, 0x0a000501, 0x0a000502, 1, 2, 64)
	if err := pa.Inject(l2); err != nil {
		t.Fatalf("inject bridged: %v", err)
	}
	if g := pb.RecvAll(1, 2*time.Second); len(g) != 1 || string(g[0]) != string(l2) {
		t.Fatalf("bridging between memif members of the IRB domain failed (got %d)", len(g))
	}

	// the routed memif in the same daemon forwards normally (next hop 10.0.6.2
	// is on memifrt's own subnet, so the frame hairpins back out to that peer)
	rt := memifEthIPv4([6]byte{2, 0xfe, 0, 0, 0, 0x12}, [6]byte{2, 0, 0, 0, 0, 1}, 0x0a000605, 0x0a000905, 64)
	if err := prt.Inject(rt); err != nil {
		t.Fatalf("inject routed: %v", err)
	}
	g := prt.RecvAll(1, 2*time.Second)
	if len(g) != 1 || g[0][5] != 0x62 || g[0][14+8] != 63 {
		t.Fatalf("routed memif in an IRB config did not forward correctly: got %d frames", len(g))
	}
}
