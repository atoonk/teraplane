package runner

// Regression for the host-stack egress hole on AF_XDP: portIfIndex was only
// populated by the afpacket open path, so on an AF_XDP router
// ResolveEgressInTable resolved the FIB and the (VLAN-tagged) adjacency and
// then failed the final port->kernel-ifindex step — every native-BGP packet
// the embedded netstack produced was counted as an unroutable drop while
// `show neighbors` and `show routes` looked healthy. Found on the physical
// three-host lab; no synthetic lab combined the host stack with afxdp.
//
// The shapes below are the ones the fix claims to cover. Each was verified by
// hand once during review; they are here so nobody has to do that again.

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/robustness"
)

// hseVeth creates a veth pair with q rx/tx queues and returns the near name.
func hseVeth(t *testing.T, name string, q int) string {
	t.Helper()
	peer := name + "p"
	exec.Command("ip", "link", "del", name).Run()
	qs := fmt.Sprint(q)
	out, err := exec.Command("ip", "link", "add", name,
		"numrxqueues", qs, "numtxqueues", qs, "mtu", "1504",
		"type", "veth", "peer", "name", peer,
		"numrxqueues", qs, "numtxqueues", qs, "mtu", "1504").CombinedOutput()
	if err != nil {
		t.Fatalf("create %s: %v: %s", name, err, out)
	}
	t.Cleanup(func() { exec.Command("ip", "link", "del", name).Run() })
	for _, l := range []string{name, peer} {
		if out, err := exec.Command("ip", "link", "set", l, "up").CombinedOutput(); err != nil {
			t.Fatalf("up %s: %v: %s", l, err, out)
		}
	}
	return name
}

// startRouter parses, validates and starts one router, failing the test on any
// step. The runner is stopped before the test's veths are deleted (t.Cleanup
// runs last-in-first-out and the veth cleanup was registered first).
func startRouter(t *testing.T, conf string) *Runner {
	t.Helper()
	c, err := config.Parse("t", conf)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := config.Validate(c.Effective()); err != nil {
		t.Fatalf("validate: %v", err)
	}
	r, err := Start(c.Effective(), 64)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(r.Stop)
	return r
}

// TestHostStackEgressResolves proves both halves of the fix on each AF_XDP
// shape: startup published the port's kernel ifindex, and the host stack's
// resolver hands back that ifindex plus a complete L2 header. The static
// neighbor is deliberate — it removes the ARP-resolving window, so a failure
// here is the bug, not a race with the first SYN.
func TestHostStackEgressResolves(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths and AF_XDP sockets")
	}

	const peerMAC = "02:11:22:33:44:55"
	cases := []struct {
		name   string
		veth   string
		queues int
		// ifBody is the interface block; peer is the destination to resolve.
		ifBody string
		peer   string
		// wantL2 is the expected header length: 14 untagged, 18 with a VLAN tag.
		wantL2 int
		vlan   uint16
	}{
		{
			name: "tagged single queue", veth: "hse0", queues: 1,
			ifBody: "vlan 2131 { address 10.61.0.1/24; }",
			peer:   "10.61.0.2", wantL2: 18, vlan: 2131,
		},
		{
			// The physical shape has one queue; a multi-queue router opens its
			// sockets through a different runner branch, so the ifindex has to
			// be published there too.
			name: "tagged multi queue", veth: "hse1", queues: 2,
			ifBody: "vlan 2131 { address 10.62.0.1/24; }",
			peer:   "10.62.0.2", wantL2: 18, vlan: 2131,
		},
		{
			name: "untagged", veth: "hse2", queues: 1,
			ifBody: "address 10.63.0.1/24;",
			peer:   "10.63.0.2", wantL2: 14,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer robustness.LockE2E()()
			veth := hseVeth(t, tc.veth, tc.queues)
			r := startRouter(t, fmt.Sprintf(`system { hostname t; }
interfaces {
    %s { driver afxdp; generic; queues %d; mtu 1504;
        %s
    }
}
routing { neighbor %s %s; table main { } }
`, veth, tc.queues, tc.ifBody, tc.peer, peerMAC))

			ifi, err := net.InterfaceByName(veth)
			if err != nil {
				t.Fatalf("ifindex of %s: %v", veth, err)
			}

			// Half one: Start published this port's kernel ifindex.
			port, ok := r.PortIndex(veth)
			if !ok {
				t.Fatalf("no dataplane port for %s", veth)
			}
			pif := r.portIfIndexes()
			if int(port) >= len(pif) || pif[port] != ifi.Index {
				t.Fatalf("portIfIndex[%d] = %v (len %d), want %d: the open path did not publish the kernel ifindex",
					port, pif, len(pif), ifi.Index)
			}

			// Half two: the resolver returns that ifindex and a full L2 header.
			l2, idx, st := r.ResolveEgressInTable(netip.MustParseAddr(tc.peer), "main")
			if st != dataplane.EgressOK {
				t.Fatalf("ResolveEgressInTable = %s; host-stack egress is blackholed", st)
			}
			if idx != ifi.Index {
				t.Fatalf("egress ifindex = %d, want %d (%s)", idx, ifi.Index, veth)
			}
			// dst MAC 6 + src MAC 6 + optional 802.1Q tag 4 + ethertype 2.
			if len(l2) != tc.wantL2 {
				t.Fatalf("l2 = % x (len %d), want %d bytes", l2, len(l2), tc.wantL2)
			}
			if got := net.HardwareAddr(l2[0:6]).String(); got != peerMAC {
				t.Fatalf("dst MAC = %s, want %s", got, peerMAC)
			}
			if tc.vlan != 0 {
				if l2[12] != 0x81 || l2[13] != 0x00 {
					t.Fatalf("TPID = %02x%02x, want 8100", l2[12], l2[13])
				}
				if vid := (uint16(l2[14])<<8 | uint16(l2[15])) & 0x0fff; vid != tc.vlan {
					t.Fatalf("VID = %d, want %d", vid, tc.vlan)
				}
			}
			if et := l2[len(l2)-2:]; et[0] != 0x08 || et[1] != 0x00 {
				t.Fatalf("ethertype = %02x%02x, want 0800", et[0], et[1])
			}
		})
	}
}

// TestVerifyPortIfIndexesCatchesARename: the ifindexes are resolved by name
// before the drivers bind their sockets, so a rename in that window would leave
// the host stack transmitting on an interface the dataplane does not own — and
// it would succeed, so nothing would look wrong. Start must refuse instead.
func TestVerifyPortIfIndexesCatchesARename(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths and AF_XDP sockets")
	}
	defer robustness.LockE2E()()
	veth := hseVeth(t, "hse4", 1)
	r := startRouter(t, fmt.Sprintf(`system { hostname t; }
interfaces { %s { driver afxdp; generic; queues 1; address 10.66.0.1/24; } }
routing { table main { } }
`, veth))

	if err := r.verifyPortIfIndexes([]string{veth}); err != nil {
		t.Fatalf("a stable interface must verify: %v", err)
	}
	// Simulate the race: the published ifindex belongs to a different netdev.
	port, ok := r.PortIndex(veth)
	if !ok {
		t.Fatalf("no dataplane port for %s", veth)
	}
	r.mapMu.Lock()
	r.setPortIfIndexLocked(port, 999999)
	r.mapMu.Unlock()
	err := r.verifyPortIfIndexes([]string{veth})
	if err == nil {
		t.Fatalf("a changed ifindex must refuse to start")
	}
	if !strings.Contains(err.Error(), "changed kernel ifindex") {
		t.Fatalf("error should name the problem, got: %v", err)
	}
}

// TestHostStackEgressRefusesMemifPort: a memif port has no kernel netdev, so
// locally originated traffic cannot leave through it. The resolver must say so
// by name rather than hand the VirtioTx socket ifindex 0 (a sendto to
// "unspecified interface"). memif cannot share a config with afxdp, hence its
// own router here.
func TestHostStackEgressRefusesMemifPort(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: opens a memif socket")
	}
	defer robustness.LockE2E()()
	r := startRouter(t, fmt.Sprintf(`system { hostname t; }
interfaces {
    mif0 { driver memif; mac 02:00:00:00:00:01; memif { socket %s; id 0; } address 10.65.0.1/24; }
}
routing { neighbor 10.65.0.2 02:11:22:33:44:56; table main { } }
`, t.TempDir()+"/memif.sock"))

	if _, _, st := r.ResolveEgressInTable(netip.MustParseAddr("10.65.0.2"), "main"); st != dataplane.EgressNoNetdev {
		t.Fatalf("memif egress = %s, want no-netdev", st)
	}
}

// TestHostStackEgressFailureReasons: the reasons an operator acts on must not
// collapse into one another. A detached port (simulated the way DetachPort
// clears an ifindex, which no config can express) reads no-netdev; an unknown
// VRF reads no-table; an address with no route reads no-route.
func TestHostStackEgressFailureReasons(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths and AF_XDP sockets")
	}
	defer robustness.LockE2E()()
	veth := hseVeth(t, "hse3", 1)
	r := startRouter(t, fmt.Sprintf(`system { hostname t; }
interfaces {
    %s { driver afxdp; generic; queues 1; address 10.64.0.1/24; }
}
routing { neighbor 10.64.0.2 02:11:22:33:44:55; table main { } }
`, veth))

	peer := netip.MustParseAddr("10.64.0.2")
	if _, _, st := r.ResolveEgressInTable(peer, "main"); st != dataplane.EgressOK {
		t.Fatalf("afxdp egress = %s, want ok", st)
	}
	if _, _, st := r.ResolveEgressInTable(peer, "nosuch"); st != dataplane.EgressNoTable {
		t.Fatalf("unknown table = %s, want no-table", st)
	}
	if _, _, st := r.ResolveEgressInTable(netip.MustParseAddr("203.0.113.9"), "main"); st != dataplane.EgressNoRoute {
		t.Fatalf("unrouted destination = %s, want no-route", st)
	}
	port, ok := r.PortIndex(veth)
	if !ok {
		t.Fatalf("no dataplane port for %s", veth)
	}
	r.mapMu.Lock()
	r.setPortIfIndexLocked(port, 0)
	r.mapMu.Unlock()
	if _, _, st := r.ResolveEgressInTable(peer, "main"); st != dataplane.EgressNoNetdev {
		t.Fatalf("detached port egress = %s, want no-netdev", st)
	}
}

// TestHostStackEgressThroughIRBResolvesToTheGraph: a destination reached through an
// irb unit has no port of its own. The bridge domain picks the member the
// neighbor's MAC was learned on and that member adds its VLAN tag, so the only
// way out is the forwarding graph: the resolver must answer TunnelIfIndex, as
// it does for a tunnel, and not a netdev to write the frame to.
//
// It used to hand back the gateway's untagged header with the kernel ifindex
// of port 0, the value a BVI's unused port field reads as. Every packet the
// host stack sent to a neighbor on an irb unit then left the first port of the
// configuration, untagged: a BGP session on an irb unit came up only when the
// domain's member was that port, untagged. The routed port here sorts first
// (port 0) so neither member is it.
func TestHostStackEgressThroughIRBResolvesToTheGraph(t *testing.T) {
	const peerMAC = "02:11:22:33:44:55"
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates veths and AF_XDP sockets")
	}
	defer robustness.LockE2E()()
	routed := hseVeth(t, "hse5", 1)
	plain := hseVeth(t, "hse6", 1)
	tagged := hseVeth(t, "hse7", 1)
	r := startRouter(t, fmt.Sprintf(`system { hostname t; }
interfaces {
    %s { driver afxdp; generic; queues 1; mtu 1504; address 10.67.0.1/24; }
    %s { driver afxdp; generic; queues 1; mtu 1504; bridge-domain bd1; }
    %s { driver afxdp; generic; queues 1; mtu 1504; vlan 100 { bridge-domain bd2; } }
    irb {
        unit 1 { address 10.68.0.1/24; address 2001:db8:68::1/64; }
        unit 2 { address 10.69.0.1/24; address 2001:db8:69::1/64; }
    }
}
bridge-domains {
    bd1 { l3-interface irb.1; }
    bd2 { l3-interface irb.2; }
}
routing {
    neighbor 10.67.0.2 %[4]s;
    neighbor 10.68.0.2 %[4]s;
    neighbor 2001:db8:68::2 %[4]s;
    neighbor 10.69.0.2 %[4]s;
    neighbor 2001:db8:69::2 %[4]s;
    table main { }
}
`, routed, plain, tagged, peerMAC))

	if port, ok := r.PortIndex(routed); !ok || port != 0 {
		t.Fatalf("the routed port must be port 0 for this test to mean anything, got %d (%v)", port, ok)
	}
	ifi, err := net.InterfaceByName(routed)
	if err != nil {
		t.Fatalf("ifindex of %s: %v", routed, err)
	}
	// Control: a neighbor on the routed port still resolves to its netdev.
	if l2, idx, st := r.ResolveEgressInTable(netip.MustParseAddr("10.67.0.2"), "main"); st != dataplane.EgressOK || idx != ifi.Index || len(l2) != 14 {
		t.Fatalf("routed port egress = %s ifindex %d l2 % x, want ok on ifindex %d with a 14-byte header", st, idx, l2, ifi.Index)
	}
	for _, c := range []struct{ name, peer string }{
		{"untagged member, IPv4", "10.68.0.2"},
		{"untagged member, IPv6", "2001:db8:68::2"},
		{"VLAN member, IPv4", "10.69.0.2"},
		{"VLAN member, IPv6", "2001:db8:69::2"},
	} {
		l2, idx, st := r.ResolveEgressInTable(netip.MustParseAddr(c.peer), "main")
		if st != dataplane.EgressOK {
			t.Errorf("%s: egress to %s = %s, want ok", c.name, c.peer, st)
			continue
		}
		if idx != TunnelIfIndex || l2 != nil {
			t.Errorf("%s: egress to %s = ifindex %d (port 0 is %d) l2 % x, want TunnelIfIndex and no header: "+
				"the frame would be written to a port's netdev past the bridge domain",
				c.name, c.peer, idx, ifi.Index, l2)
		}
	}
}
