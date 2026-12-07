//go:build tailscale_integration

package main

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// tsPingRouter sends ICMP echoes through the tunnel from peer to ip until one
// is answered or the timeout passes, and returns the last failure. The echo is
// answered by the router's dataplane, not by its tailscale node: it is the
// test of the address being a local address in the table the tunnel's packets
// are looked up in.
func tsPingRouter(peer *tsnet.Server, ip netip.Addr, timeout time.Duration) error {
	lc, err := peer.LocalClient()
	if err != nil {
		return err
	}
	last := "not tried"
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(time.Second) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		pr, err := lc.Ping(ctx, ip, tailcfg.PingICMP)
		cancel()
		switch {
		case err != nil:
			last = err.Error()
		case pr.Err != "":
			last = pr.Err
		case pr.LatencySeconds > 0:
			return nil
		default:
			last = "no latency reported"
		}
	}
	return fmt.Errorf("no echo reply from %s within %s (last: %s)", ip, timeout, last)
}

// TestTsTableMoveKeepsRouterAddress moves a tailscale interface to another
// routing table by a live commit and pings the router's own tailnet address
// from a peer, before and after.
//
// The address is learned from the tailnet, not configured, so the rebind did
// not know of it: it moved the configured addresses to the new table and left
// the learned one in the old. In the new table the address then matched the
// tailnet range, a route back into the tunnel, and the router sent every
// packet addressed to itself back to the peer it came from. A BGP session
// across the tunnel went down with it.
func TestTsTableMoveKeepsRouterAddress(t *testing.T) {
	tsRequireRoot(t)
	_, controlURL := tsStartControl(t)

	keyFile := tsAuthKeyFile(t)
	mkConf := func(table string) string {
		bind := ""
		if table != "main" {
			bind = "table " + table + ";"
		}
		return fmt.Sprintf(`system { hostname tsaddr; }
interfaces {
    ts0 {
        driver tailscale;
        %s
        tailscale {
            hostname addr-gw;
            ephemeral;
            auth-key-file %s;
            login-server %s;
        }
    }
}
routing { table main { } table blue { } }
`, bind, keyFile, controlURL)
	}
	eng := tsTeraplane(t, mkConf("main"))
	tsWaitFor(t, "router online", 60*time.Second, func() bool {
		s := tsOnline(eng)
		return s != nil && s.Online && len(s.Addresses) > 0
	})
	peer := tsPeer(t, controlURL, "addr-peer")

	var addrs []netip.Addr
	for _, p := range tsOnline(eng).Addresses {
		addrs = append(addrs, p.Addr())
	}
	if len(addrs) < 2 {
		t.Fatalf("router has no dual-stack tailnet address: %v", addrs)
	}
	ping := func(when string, timeout time.Duration) {
		t.Helper()
		for _, a := range addrs {
			if err := tsPingRouter(peer, a, timeout); err != nil {
				t.Errorf("%s: %v", when, err)
			}
		}
	}
	// The control: the rig can ping the router at all.
	ping("at boot", 60*time.Second)
	if t.Failed() {
		t.FailNow()
	}

	tsCommitLive(t, eng, mkConf("blue"), "move to blue")
	if now := fmt.Sprint(tsOnline(eng).Addresses); now == "[]" {
		t.Fatalf("the move restarted the node: it has no address")
	}
	ping("after the move to blue", 30*time.Second)

	tsCommitLive(t, eng, mkConf("main"), "move back to main")
	ping("after the move back", 30*time.Second)
}
