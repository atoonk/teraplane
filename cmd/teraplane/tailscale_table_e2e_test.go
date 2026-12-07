//go:build tailscale_integration

// End-to-end tests for the routes into a tailscale interface as a RIB source
// (internal/engine/tailscale_routes.go), against a real node and the
// in-process control server. See tailscale_e2e_test.go for how the rig works.
//
// They cover the two things a commit can do to those routes that no test ran
// with a real node: move the interface to another routing table without a
// restart, and change `accept-routes`.
package main

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/engine"

	"tailscale.com/types/key"
)

// tsRouteVia reports whether table holds a route for pfx that leaves through
// ts0, read from the forwarding table and not from the RIB: what the packets
// follow.
func tsRouteVia(t *testing.T, eng *engine.Engine, table string, pfx netip.Prefix) bool {
	t.Helper()
	tsIfID, ok := eng.Runner().IfID(config.LogicalIf{Device: "ts0"})
	if !ok {
		t.Fatal("ts0 has no ifID")
	}
	for _, ri := range eng.Runner().Routes(table) {
		if ri.IfID != tsIfID || ri.Plen != uint8(pfx.Bits()) {
			continue
		}
		if pfx.Addr().Is4() && !ri.V6 {
			b := [4]byte{byte(ri.Prefix4 >> 24), byte(ri.Prefix4 >> 16), byte(ri.Prefix4 >> 8), byte(ri.Prefix4)}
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

// tsCommitLive commits text and fails the test when the commit restarted the
// ports: a restart rebuilds every table from the configuration, which is the
// boot path, and the tests that call this mean the live one.
func tsCommitLive(t *testing.T, eng *engine.Engine, text, what string) {
	t.Helper()
	if err := eng.SetCandidate(text); err != nil {
		t.Fatalf("%s: candidate: %v", what, err)
	}
	res, err := eng.Commit(engine.CommitOpts{Comment: what})
	if err != nil {
		t.Fatalf("%s: commit: %v", what, err)
	}
	if !res.Committed {
		t.Fatalf("%s: the commit changed nothing", what)
	}
	for _, c := range res.Changes {
		if c.PortRestart {
			t.Fatalf("%s: the commit restarted the ports (%s: %s); the test meant a live change",
				what, c.Path, c.RestartWhy)
		}
	}
}

var (
	tsRange4 = netip.MustParsePrefix("100.64.0.0/10")
	tsRange6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// TestTsTableMoveLive moves a tailscale interface, and the LAN behind it, to
// another routing table by a live commit and back.
//
// The routes into the tunnel have to move with the interface. They did not:
// the node wrote them into whichever table the interface was bound to at the
// time it reported, and a later `table` change rebound the interface and left
// them behind. A packet from the LAN for a tailnet peer then found no route in
// the table it was looked up in, and the old table kept two routes into an
// interface that no longer belonged to it. Nothing recovered it but a restart.
//
// TestTsVRF boots in the table and so cannot see this.
func TestTsTableMoveLive(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns              = "tsmove"
		lan4, gw4, pfx4 = "10.93.0.2", "10.93.0.1", "10.93.0.0/24"
		lan6, gw6, pfx6 = "2001:db8:93::2", "2001:db8:93::1", "2001:db8:93::/64"
	)
	tsLanNSDual(t, ns, "mvA", "eth0", lan4+"/24", gw4, lan6+"/64", gw6)
	tsServe(t, ns, "8093")

	keyFile := tsAuthKeyFile(t) // one path for every commit: a new one restarts the node
	mkConf := func(table string) string {
		bind := ""
		if table != "main" {
			bind = "table " + table + ";"
		}
		return fmt.Sprintf(`system { hostname tsmove; }
interfaces {
    mvA { driver afpacket; %s address %s/24; address %s/64; }
    ts0 {
        driver tailscale;
        %s
        tailscale {
            hostname move-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s %s ];
        }
    }
}
routing { table main { } table blue { } }
`, bind, gw4, gw6, bind, keyFile, controlURL, pfx4, pfx6)
	}
	eng := tsTeraplane(t, mkConf("main"))
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	tsApprove(t, control, "move-gw", []netip.Prefix{
		netip.MustParsePrefix(pfx4), netip.MustParsePrefix(pfx6)})
	peer := tsPeer(t, controlURL, "move-peer")

	check := func(when, in, notIn string) {
		t.Helper()
		tsFetch(t, peer, "http://"+lan4+":8093/")
		tsFetch(t, peer, "http://["+lan6+"]:8093/")
		for _, pfx := range []netip.Prefix{tsRange4, tsRange6} {
			// The positive check first: without it an empty Routes() would
			// make the absence check below pass for nothing.
			if !tsRouteVia(t, eng, in, pfx) {
				t.Errorf("%s: %s via ts0 is missing from table %s", when, pfx, in)
			}
			if tsRouteVia(t, eng, notIn, pfx) {
				t.Errorf("%s: %s via ts0 is in table %s, which ts0 is not bound to", when, pfx, notIn)
			}
		}
	}
	check("at boot", "main", "blue")

	tsCommitLive(t, eng, mkConf("blue"), "move to blue")
	check("after the move to blue", "blue", "main")

	tsCommitLive(t, eng, mkConf("main"), "move back to main")
	check("after the move back", "main", "blue")
}

// TestTsAcceptRoutesByCommit turns `accept-routes` off and on by commit while
// a peer advertises subnets.
//
// What the peers advertise is learned by the node; whether it is used is
// configuration. The two used to be decided in one place, the node's status
// poll, so a commit that changed the setting took effect a poll later and the
// routes it meant to remove carried traffic into the tunnel until then. The
// setting is now read where the routes are built, at the commit. The checks
// here are therefore made the moment Commit returns, without a wait.
func TestTsAcceptRoutesByCommit(t *testing.T) {
	tsRequireRoot(t)
	control, controlURL := tsStartControl(t)

	const (
		ns              = "tsaccc"
		lan4, gw4, pfx4 = "10.94.0.2", "10.94.0.1", "10.94.0.0/24"
		lan6, gw6, pfx6 = "2001:db8:94::2", "2001:db8:94::1", "2001:db8:94::/64"
	)
	peer4 := netip.MustParsePrefix("10.95.0.0/24") // advertised BY the peer
	peer6 := netip.MustParsePrefix("2001:db8:95::/64")
	tsLanNSDual(t, ns, "accB", "eth0", lan4+"/24", gw4, lan6+"/64", gw6)

	keyFile := tsAuthKeyFile(t)
	mkConf := func(accept bool) string {
		acc := ""
		if accept {
			acc = "accept-routes;"
		}
		return fmt.Sprintf(`system { hostname tsaccc; }
interfaces {
    accB { driver afpacket; address %s/24; address %s/64; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname accc-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
            advertise-routes [ %s %s ];
            %s
        }
    }
}
routing { table main { } }
`, gw4, gw6, keyFile, controlURL, pfx4, pfx6, acc)
	}
	eng := tsTeraplane(t, mkConf(true))
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	_ = tsPeer(t, controlURL, "accc-peer")
	var peerKey key.NodePublic
	tsWaitFor(t, "peer node at control", 30*time.Second, func() bool {
		for _, n := range control.AllNodes() {
			if n.Hostinfo.Hostname() == "accc-peer" {
				peerKey = n.Key
				return true
			}
		}
		return false
	})
	control.SetSubnetRoutes(peerKey, []netip.Prefix{peer4, peer6})

	// The learned set reaches the engine: this wait is the only one, and what
	// it waits for is the node, not the commit.
	tsWaitFor(t, "peer's subnets installed via ts0", 60*time.Second, func() bool {
		return tsRouteVia(t, eng, "main", peer4) && tsRouteVia(t, eng, "main", peer6)
	})

	commit := func(accept bool, what string) {
		t.Helper()
		if err := eng.SetCandidate(mkConf(accept)); err != nil {
			t.Fatalf("%s: candidate: %v", what, err)
		}
		res, err := eng.Commit(engine.CommitOpts{Comment: what})
		if err != nil {
			t.Fatalf("%s: commit: %v", what, err)
		}
		for _, c := range res.Changes {
			t.Logf("%s: change %s (port restart: %v)", what, c.Path, c.PortRestart)
		}
	}
	ranges := func(when string) {
		t.Helper()
		for _, pfx := range []netip.Prefix{tsRange4, tsRange6} {
			if !tsRouteVia(t, eng, "main", pfx) {
				t.Errorf("%s: the tailnet range %s is gone", when, pfx)
			}
		}
	}

	commit(false, "accept-routes off")
	for _, pfx := range []netip.Prefix{peer4, peer6} {
		if tsRouteVia(t, eng, "main", pfx) {
			t.Errorf("accept-routes was turned off and %s still leaves through ts0", pfx)
		}
	}
	ranges("after accept-routes off")

	// Off has to hold: the node keeps polling and keeps seeing the peer's
	// subnets, and none of those polls may bring the routes back.
	time.Sleep(12 * time.Second)
	for _, pfx := range []netip.Prefix{peer4, peer6} {
		if tsRouteVia(t, eng, "main", pfx) {
			t.Errorf("accept-routes is off and %s came back through ts0", pfx)
		}
	}

	commit(true, "accept-routes on")
	for _, pfx := range []netip.Prefix{peer4, peer6} {
		if !tsRouteVia(t, eng, "main", pfx) {
			t.Errorf("accept-routes was turned on and %s is not installed when the commit returns", pfx)
		}
	}
	ranges("after accept-routes on")

	// The peer withdraws while accept-routes is on: still followed.
	control.SetSubnetRoutes(peerKey, nil)
	tsWaitFor(t, "peer's subnets withdrawn", 60*time.Second, func() bool {
		return !tsRouteVia(t, eng, "main", peer4) && !tsRouteVia(t, eng, "main", peer6)
	})
	ranges("after the peer withdrew")
}
