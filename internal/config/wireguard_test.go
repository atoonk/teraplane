package config

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// Test keys: syntactically valid (base64 of 32 bytes), obviously not real.
var (
	wgKeyA = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xA1}, 32))
	wgKeyB = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xB2}, 32))
	wgKeyC = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xC3}, 32))
)

// wgBase builds a minimal valid config: a physical LAN interface owning the
// listen-address, plus one wireguard interface rendered from the arguments.
func wgBase(wgBlock string) string {
	return fmt.Sprintf(`system { hostname edge; }
interfaces {
    eth0 { driver afpacket; address 192.0.2.1/24; address 2001:db8::1/64; }
    wg0 {
        driver wireguard;
%s
        address 10.9.0.1/24;
    }
}
routing { table main { } }`, wgBlock)
}

func wgValidBlock() string {
	return fmt.Sprintf(`        wireguard {
            private-key %s;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer site-b {
                public-key %s;
                endpoint 203.0.113.9:51820;
                allowed-ips [ 10.9.0.2/32 172.16.0.0/12 ];
                persistent-keepalive 25;
            }
        }`, wgKeyA, wgKeyB)
}

func TestWireguardParse(t *testing.T) {
	c, err := Parse("t", wgBase(wgValidBlock()))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ifc := c.Interfaces["wg0"]
	if ifc == nil || ifc.Driver != "wireguard" {
		t.Fatalf("wg0 missing or wrong driver: %+v", ifc)
	}
	wg := ifc.Wireguard
	if wg == nil {
		t.Fatal("wireguard sub-block missing")
	}
	if wg.PrivateKey != wgKeyA || wg.ListenPort != 51820 ||
		wg.ListenAddress != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("wireguard block = %+v", wg)
	}
	p := wg.Peers["site-b"]
	if p == nil {
		t.Fatal("peer site-b missing")
	}
	if p.PublicKey != wgKeyB ||
		p.Endpoint != netip.MustParseAddrPort("203.0.113.9:51820") ||
		len(p.AllowedIPs) != 2 || p.AllowedIPs[1] != netip.MustParsePrefix("172.16.0.0/12") ||
		p.PersistentKeepalive != 25 {
		t.Errorf("peer = %+v", p)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestWireguardParseErrors(t *testing.T) {
	for _, tc := range []struct{ name, block, wantErr string }{
		{"hostname endpoint", `wireguard { peer x { endpoint vpn.example.com:51820; } }`, "literal ip:port"},
		{"bad port", `wireguard { listen-port 70000; }`, "bad wireguard listen-port"},
		{"dup peer", `wireguard { peer x { } peer x { } }`, "duplicate wireguard peer"},
		{"unknown stmt", `wireguard { frobnicate 1; }`, "unknown wireguard statement"},
		{"unknown peer stmt", `wireguard { peer x { frobnicate; } }`, "unknown wireguard peer statement"},
		{"bad allowed-ips", `wireguard { peer x { allowed-ips [ notaprefix ]; } }`, "bad allowed-ips prefix"},
		{"v4 listen-address6", `wireguard { listen-address6 192.0.2.1; }`, "bad wireguard listen-address6"},
		{"bad keepalive", `wireguard { peer x { persistent-keepalive never; } }`, "bad persistent-keepalive"},
	} {
		src := wgBase("        " + tc.block)
		_, err := Parse("t", src)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err = %v, want substring %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestWireguardRoundTrip(t *testing.T) {
	c1, err := Parse("t", wgBase(wgValidBlock()))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	text := Print(c1)
	if !strings.Contains(text, "driver wireguard") || !strings.Contains(text, "wireguard {") {
		t.Fatalf("printed config lost the wireguard block:\n%s", text)
	}
	// The inline private key is the ONE sanctioned place key material lives
	// in rendered output: the config text must round-trip through
	// commit/rollback, so the printer must carry it verbatim.
	if !strings.Contains(text, wgKeyA) {
		t.Fatalf("printed config lost the inline private key (config text must round-trip):\n%s", text)
	}
	c2, err := Parse("t2", text)
	if err != nil {
		t.Fatalf("reparse of printed config: %v\n%s", err, text)
	}
	a, b := c1.Interfaces["wg0"].Wireguard, c2.Interfaces["wg0"].Wireguard
	if b == nil {
		t.Fatalf("round-trip lost the wireguard sub-block:\n%s", text)
	}
	if a.PrivateKey != b.PrivateKey || a.ListenPort != b.ListenPort ||
		a.ListenAddress != b.ListenAddress || len(a.Peers) != len(b.Peers) {
		t.Errorf("round-trip differs:\n before %+v\n after  %+v", a, b)
	}
	pa, pb := a.Peers["site-b"], b.Peers["site-b"]
	if pb == nil || pa.PublicKey != pb.PublicKey || pa.Endpoint != pb.Endpoint ||
		len(pa.AllowedIPs) != len(pb.AllowedIPs) || pa.PersistentKeepalive != pb.PersistentKeepalive {
		t.Errorf("peer round-trip differs:\n before %+v\n after  %+v", pa, pb)
	}
}

// TestWireguardNoSecretsOutsideConfigText: every RENDERED view derived from
// the config except the config text itself — diff plans (attrSummary,
// wgSummary) — must be free of private-key material. The public key is fine
// (wg show prints it); the private key never.
func TestWireguardNoSecretsOutsideConfigText(t *testing.T) {
	old, err := Parse("t", wgBase(wgValidBlock()))
	if err != nil {
		t.Fatal(err)
	}
	// A key rotation plus a peer edit: the node change and the peer change both render.
	newSrc := strings.ReplaceAll(wgBase(wgValidBlock()), wgKeyA, wgKeyC)
	newSrc = strings.ReplaceAll(newSrc, "persistent-keepalive 25;", "persistent-keepalive 13;")
	new_, err := Parse("t2", newSrc)
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range Diff(old, new_) {
		for _, s := range []string{ch.Path, ch.Old, ch.New} {
			if strings.Contains(s, wgKeyA) || strings.Contains(s, wgKeyC) {
				t.Errorf("diff change %s %s renders private-key material: %q", ch.Kind, ch.Verb, s)
			}
		}
	}
	// The rotation must still be visible as a change: the plan says the key
	// changed, without the key.
	var keyChange bool
	for _, ch := range Diff(old, new_) {
		if ch.Kind == KindWireguard && strings.Contains(ch.New, "private-key changed") {
			keyChange = true
		}
	}
	if !keyChange {
		t.Errorf("an inline key rotation is not named in the plan: %+v", Diff(old, new_))
	}
}

func TestWireguardDiffKinds(t *testing.T) {
	base, err := Parse("t", wgBase(wgValidBlock()))
	if err != nil {
		t.Fatal(err)
	}
	// Peer-only change: soft, KindWireguard, NO port restart anywhere.
	soft, _ := Parse("t2", strings.ReplaceAll(wgBase(wgValidBlock()),
		"endpoint 203.0.113.9:51820;", "endpoint 203.0.113.77:51820;"))
	var sawWG bool
	for _, ch := range Diff(base, soft) {
		if ch.PortRestart {
			t.Errorf("peer endpoint change produced a port-restart change: %+v", ch)
		}
		if ch.Kind == KindWireguard {
			sawWG = true
		}
	}
	if !sawWG {
		t.Error("peer endpoint change emitted no KindWireguard reconcile")
	}
	// Listen-port change: hard for the node, and only for the node. The plan
	// carries one wireguard change that names the new port and says the node
	// restarts; no port is replaced. It used to be a port replace, which
	// closed every NIC on the router to move one UDP listener.
	hard, _ := Parse("t3", strings.ReplaceAll(wgBase(wgValidBlock()),
		"listen-port 51820;", "listen-port 51821;"))
	var sawNode bool
	for _, ch := range Diff(base, hard) {
		if ch.PortRestart || ch.Kind == KindPort {
			t.Errorf("listen-port change restarts the ports: %+v", ch)
		}
		if ch.Kind == KindWireguard && strings.Contains(ch.Old, "listen-port 51820") &&
			strings.Contains(ch.New, "listen-port 51821") && strings.Contains(ch.New, "node restarts") {
			sawNode = true
		}
	}
	if !sawNode {
		t.Errorf("listen-port change is not planned as a node restart: %+v", Diff(base, hard))
	}
	// Control: an interface becoming a wireguard interface is still a port replace.
	plain, err := Parse("t5", "system { hostname edge; }\ninterfaces { eth0 { driver afpacket; address 192.0.2.1/24; address 2001:db8::1/64; } }\nrouting { table main { } }")
	if err != nil {
		t.Fatal(err)
	}
	sawPort := false
	for _, ch := range Diff(plain, base) {
		sawPort = sawPort || (ch.Kind == KindPort && ch.PortRestart && ch.Path == "port wg0")
	}
	if !sawPort {
		t.Errorf("adding a wireguard interface is not a port restart: %+v", Diff(plain, base))
	}
	// A route via wg0 appearing is a route change and nothing else: not the
	// GRE reconcile, and not the wireguard one either (the route is the
	// RIB's, and the node has nothing to do).
	routed, _ := Parse("t4", strings.Replace(wgBase(wgValidBlock()),
		"routing { table main { } }",
		"routing { table main { route 172.16.0.0/12 { tunnel wg0; } } }", 1))
	sawRoute := false
	for _, ch := range Diff(base, routed) {
		switch ch.Kind {
		case KindRoute:
			sawRoute = true
		default:
			t.Errorf("a wireguard route emitted more than a route change: %+v", ch)
		}
	}
	if !sawRoute {
		t.Error("a wireguard route appearing emitted no route change")
	}
}

func TestWireguardValidate(t *testing.T) {
	for _, tc := range []struct{ name, src, wantErr string }{
		{"no key", wgBase(`        wireguard { listen-port 51820; listen-address 192.0.2.1; }`),
			"requires private-key or private-key-file"},
		{"both keys", wgBase(fmt.Sprintf(`        wireguard { private-key %s; private-key-file /k; listen-port 51820; listen-address 192.0.2.1; }`, wgKeyA)),
			"mutually exclusive"},
		{"bad key", wgBase(`        wireguard { private-key AAAA; listen-port 51820; listen-address 192.0.2.1; }`),
			"not a valid key"},
		{"no listen-port", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-address 192.0.2.1; }`, wgKeyA)),
			"requires a listen-port"},
		{"no listen-address", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; }`, wgKeyA)),
			"requires listen-address"},
		{"foreign listen-address", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; listen-address 198.51.100.9; }`, wgKeyA)),
			"not a configured interface address"},
		{"driver without block", `system { hostname e; } interfaces { wg0 { driver wireguard; } } routing { table main { } }`,
			"requires a wireguard { } block"},
		{"block without driver", fmt.Sprintf(`system { hostname e; } interfaces { eth0 { driver afpacket; address 192.0.2.1/24; } wg0 { wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; } } } routing { table main { } }`, wgKeyA),
			"requires driver wireguard"},
		{"peer no pubkey", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; peer x { endpoint 203.0.113.9:51820; allowed-ips [ 10.0.0.0/8 ]; } }`, wgKeyA)),
			"public-key is required"},
		{"dup pubkey", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; peer x { public-key %s; endpoint 203.0.113.9:51820; } peer y { public-key %s; endpoint 203.0.113.10:51820; } }`, wgKeyA, wgKeyB, wgKeyB)),
			"already used by peer"},
		{"dup allowed-ips", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; peer x { public-key %s; endpoint 203.0.113.9:51820; allowed-ips [ 10.0.0.0/8 ]; } peer y { public-key %s; endpoint 203.0.113.10:51820; allowed-ips [ 10.0.0.0/8 ]; } }`, wgKeyA, wgKeyB, wgKeyC)),
			"already assigned to peer"},
		// A peer without an endpoint used to be ACCEPTED as a "passive peer"
		// whose address would be learned when it initiated. This WireGuard
		// (the Tailscale fork) has no such learning, so that peer could never
		// be answered: the config is now refused rather than silently dead.
		{"peer without endpoint", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; peer x { public-key %s; allowed-ips [ 10.2.0.0/16 ]; } }`, wgKeyA, wgKeyB)),
			"endpoint is required"},
		{"endpoint with port 0", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; peer x { public-key %s; endpoint 203.0.113.9:0; } }`, wgKeyA, wgKeyB)),
			"port 0 is not a destination"},
		{"v6 endpoint without listen-address6", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; peer x { public-key %s; endpoint "[2001:db8::9]:51820"; } }`, wgKeyA, wgKeyB)),
			"requires listen-address6"},
		{"bridge on wg", strings.Replace(wgBase(wgValidBlock()), "address 10.9.0.1/24;", "bridge-domain lan;", 1),
			"takes no bridge"},
		{"loop guard", strings.Replace(wgBase(wgValidBlock()),
			"routing { table main { } }",
			"routing { table main { route 203.0.113.0/24 { tunnel wg0; } } }", 1),
			"routed back through wireguard interface"},
	} {
		c, err := Parse("t", tc.src)
		if err != nil {
			t.Errorf("%s: parse failed (want a VALIDATE error): %v", tc.name, err)
			continue
		}
		err = Validate(c)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: Validate err = %v, want substring %q", tc.name, err, tc.wantErr)
		}
	}

	// Positive cases.
	for _, tc := range []struct{ name, src string }{
		{"valid", wgBase(wgValidBlock())},
		{"key file", wgBase(`        wireguard { private-key-file /etc/teraplane/wg0.key; listen-port 51820; listen-address 192.0.2.1; }`)},
		{"v6 only", wgBase(fmt.Sprintf(`        wireguard { private-key %s; listen-port 51820; listen-address6 2001:db8::1; peer x { public-key %s; endpoint "[2001:db8::9]:7"; } }`, wgKeyA, wgKeyB))},
		{"route to peer LAN via wg0", strings.Replace(wgBase(wgValidBlock()),
			"routing { table main { } }",
			"routing { table main { route 172.16.0.0/12 { tunnel wg0; } } }", 1)},
	} {
		c, err := Parse("t", tc.src)
		if err != nil {
			t.Errorf("%s: parse: %v", tc.name, err)
			continue
		}
		if err := Validate(c); err != nil {
			t.Errorf("%s: valid config rejected: %v", tc.name, err)
		}
	}
}

func TestWireguardPortCollision(t *testing.T) {
	src := fmt.Sprintf(`system { hostname e; }
interfaces {
    eth0 { driver afpacket; address 192.0.2.1/24; }
    wg0 { driver wireguard; wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; } address 10.9.0.1/24; }
    wg1 { driver wireguard; wireguard { private-key %s; listen-port 51820; listen-address 192.0.2.1; } address 10.10.0.1/24; }
}
routing { table main { } }`, wgKeyA, wgKeyB)
	c, err := Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "already claimed by interface") {
		t.Errorf("duplicate listen-port accepted: %v", err)
	}
}

func TestWireguardSetPath(t *testing.T) {
	cfg := New()
	lines := []string{
		"set interfaces eth0 driver afpacket",
		"set interfaces eth0 address 192.0.2.1/24",
		"set interfaces wg0 driver wireguard",
		"set interfaces wg0 wireguard private-key " + wgKeyA,
		"set interfaces wg0 wireguard listen-port 51820",
		"set interfaces wg0 wireguard listen-address 192.0.2.1",
		"set interfaces wg0 wireguard peer hub public-key " + wgKeyB,
		"set interfaces wg0 wireguard peer hub endpoint 203.0.113.9:51820",
		"set interfaces wg0 wireguard peer hub allowed-ips 10.2.0.0/16 10.3.0.0/16",
		"set interfaces wg0 wireguard peer hub persistent-keepalive 25",
		"set interfaces wg0 address 10.9.0.1/24",
	}
	for _, l := range lines {
		if err := ApplySet(cfg, l); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	wg := cfg.Interfaces["wg0"].Wireguard
	if wg == nil || wg.ListenPort != 51820 || wg.PrivateKey != wgKeyA {
		t.Fatalf("set paths built: %+v", wg)
	}
	p := wg.Peers["hub"]
	if p == nil || p.PublicKey != wgKeyB || len(p.AllowedIPs) != 2 || p.PersistentKeepalive != 25 {
		t.Fatalf("peer built: %+v", p)
	}
	if err := Validate(cfg); err != nil {
		t.Fatalf("set-built config invalid: %v", err)
	}
	// Deletes.
	for _, l := range []string{
		"delete interfaces wg0 wireguard peer hub endpoint",
		"delete interfaces wg0 wireguard peer hub",
	} {
		if err := ApplySet(cfg, l); err != nil {
			t.Fatalf("%s: %v", l, err)
		}
	}
	if len(cfg.Interfaces["wg0"].Wireguard.Peers) != 0 {
		t.Error("peer delete left the peer behind")
	}
}

func TestWireguardClone(t *testing.T) {
	c, err := Parse("t", wgBase(wgValidBlock()))
	if err != nil {
		t.Fatal(err)
	}
	cl := c.Clone()
	cl.Interfaces["wg0"].Wireguard.Peers["site-b"].AllowedIPs[0] = netip.MustParsePrefix("192.0.2.0/24")
	cl.Interfaces["wg0"].Wireguard.Peers["evil"] = &WireguardPeer{PublicKey: wgKeyC}
	orig := c.Interfaces["wg0"].Wireguard
	if orig.Peers["site-b"].AllowedIPs[0] != netip.MustParsePrefix("10.9.0.2/32") {
		t.Error("clone aliases AllowedIPs")
	}
	if _, leaked := orig.Peers["evil"]; leaked {
		t.Error("clone aliases the Peers map")
	}
}
