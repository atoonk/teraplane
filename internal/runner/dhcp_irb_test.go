package runner

import (
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/insomniacslk/dhcp/dhcpv4"
)

// How a DHCP client on an irb unit lives through commits: nothing is given
// back or asked for before a commit stands, as on a port (dhcp_commit_test.go).

// boundIRB is a client on irb.10, the gateway of bd, with its lease in use.
func boundIRB(t *testing.T) *dhcpRig {
	t.Helper()
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.irbCommit("bd")
	d.serve()
	if _, ok := d.r.DHCPLeases()[dhcpIRB10]; !ok || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("not bound: %+v", d.r.DHCPStatus())
	}
	d.take()
	return d
}

// msgs is the DHCP message types in what was sent, with the port each left by.
func msgs(d *dhcpRig) (types []dhcpv4.MessageType, ports []uint16) {
	for _, s := range d.take() {
		types = append(types, s.m.MessageType())
		ports = append(ports, s.port)
	}
	return types, ports
}

// A commit that moves the unit to another domain and is then undone: the
// gateway is back where it was, and the client goes on with its lease. Nothing
// was given back and nothing asked for.
func TestDHCPIRBMoveUndone(t *testing.T) {
	d := boundIRB(t)
	old, _ := d.gateway(1)
	before := d.cfg
	d.cfg = dhcpIRBCfg(t, "", "l3-interface irb.10;")
	d.r.SetBridgeIRB(d.cfg, "bd")
	d.r.SetBridgeIRB(d.cfg, "cc")
	if d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the address stayed on the gateway that left the domain")
	}
	// A later step fails: the engine's revert, in reverse, then the SetDHCP
	// and the reassertion that end it.
	d.cfg = before
	d.r.SetBridgeIRB(d.cfg, "cc")
	d.r.SetBridgeIRB(d.cfg, "bd")
	d.r.SetDHCP(d.cfg)
	d.r.DHCPReassert()
	if types, _ := msgs(d); len(types) != 0 {
		t.Fatalf("the undone move sent %v, want nothing", types)
	}
	if gw, _ := d.gateway(1); gw != old {
		t.Fatalf("bd's gateway is %d, was %d", gw, old)
	}
	if _, ok := d.r.DHCPLeases()[dhcpIRB10]; !ok || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("the lease is not in use again: %+v", d.r.DHCPStatus())
	}
}

// A commit that takes the gateway away from the unit's domain, and dhcp off
// the unit with it (dhcp on a unit no domain names is refused). Deletes run
// highest rank first: the DHCP step parks the client, the IRB step detaches
// the gateway, and the SetDHCP that ends the commit gives the lease back out
// of the domain's port. No client is left.
func TestDHCPIRBUnbound(t *testing.T) {
	d := boundIRB(t)
	d.cfg = dhcpIRBCfg(t, "", "")
	d.cfg.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
	d.r.StageDHCP(d.cfg)
	d.r.SetBridgeIRB(d.cfg, "bd")
	if types, _ := msgs(d); len(types) != 0 || d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("before the commit ends: sent %v, address still on %v", types, d.local("main", dhcpLeased.Addr()))
	}
	if _, ok := d.gateway(1); ok {
		t.Fatal("bd still has its gateway")
	}
	d.r.SetDHCP(d.cfg)
	types, ports := msgs(d)
	if len(types) != 1 || types[0] != dhcpv4.MessageTypeRelease || ports[0] != portLan {
		t.Fatalf("sent %v by %v, want one RELEASE out of bd's port lan (%d)", types, ports, portLan)
	}
	if st := d.r.DHCPStatus(); len(st) != 0 {
		t.Fatalf("a client is left: %+v", st)
	}
}

// The domain's gateway goes to another unit with dhcp of its own. The domain
// keeps its gateway (one per domain), now the other unit's: the first unit's
// lease goes back out of the domain's port, and then the second unit asks by
// the gateway. Both send from the
// domain's MAC, so a server that knows clients by MAC sees one client, and
// the RELEASE has to come first.
func TestDHCPIRBGatewayToAnotherUnit(t *testing.T) {
	src := func(l3 string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; bridge-domain bd; }
			irb { unit 10 { dhcp; } unit 20 { dhcp; } }
		}
		bridge-domains { bd { l3-interface `+l3+`; mac `+irbMAC1+`; } }`)
	}
	d := newDHCPIRBRig(t, src("irb.10"))
	d.irbCommit("bd")
	d.serve()
	d.take()
	gw, _ := d.gateway(1)
	d.cfg = src("irb.20")
	d.irbCommit("bd")
	types, ports := msgs(d)
	if len(types) != 2 || types[0] != dhcpv4.MessageTypeRelease || types[1] != dhcpv4.MessageTypeDiscover ||
		ports[0] != portLan || ports[1] != gw {
		t.Fatalf("sent %v by %v, want a RELEASE out of lan (%d) and then a DISCOVER by the gateway (%d)", types, ports, portLan, gw)
	}
	if st := d.r.DHCPStatus(); len(st) != 1 || st[0].If != (config.LogicalIf{Device: config.IRBDevice, VLAN: 20}) {
		t.Fatalf("clients: %+v, want irb.20's alone", st)
	}
}

// The RELEASE of an irb unit waits for a member of its own domain: with all
// of them down it is not lost, and a link of another domain is no way out.
func TestDHCPIRBReleaseWaitsForItsDomain(t *testing.T) {
	d := boundIRB(t)
	up := map[string]bool{}
	d.r.linkState = func(dev string) bool { return up[dev] }
	none := dhcpIRBCfg(t, "l3-interface irb.10;", "")
	none.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
	d.r.StageDHCP(none)
	d.r.SetDHCP(none)
	if types, _ := msgs(d); len(types) != 0 || len(d.r.dhcp.pending) != 1 {
		t.Fatalf("with the domain's links down: sent %v, %d waiting; want nothing sent and one waiting", types, len(d.r.dhcp.pending))
	}
	up["wan"] = true // cc's member, not bd's
	d.now = d.now.Add(time.Second)
	d.r.dhcpTurn(nil)
	if types, _ := msgs(d); len(types) != 0 {
		t.Fatalf("another domain's link up: sent %v", types)
	}
	up["lan"] = true
	d.now = d.now.Add(time.Second)
	d.r.dhcpTurn(nil)
	if types, _ := msgs(d); len(types) != 1 || types[0] != dhcpv4.MessageTypeRelease || len(d.r.dhcp.pending) != 0 {
		t.Fatalf("bd's link up: sent %v, %d waiting; want the RELEASE", types, len(d.r.dhcp.pending))
	}
}

// A port restart keeps an irb unit's lease, as a port's: the runner that
// starts finds the unit the gateway of its domain again and goes on with it.
func TestDHCPIRBHandOverKeepsLease(t *testing.T) {
	a := boundIRB(t)
	carry := a.r.DHCPHandOver()
	a.r.Stop()
	if len(a.sent) != 0 {
		t.Fatalf("the old runner sent %d frames handing over", len(a.sent))
	}
	b := newDHCPIRBRig(t, a.cfg)
	b.now = a.now
	b.r.dhcp.carry, b.r.dhcp.late = carry.clients, carry.pending
	b.irbCommit("bd")
	if types, _ := msgs(b); len(types) != 0 {
		t.Fatalf("the new runner sent %v, want nothing: the lease is kept", types)
	}
	if l, ok := b.r.DHCPLeases()[dhcpIRB10]; !ok || l.Addr != dhcpLeased || !b.local("main", dhcpLeased.Addr()) {
		t.Fatalf("the new runner's leases: %+v", b.r.DHCPStatus())
	}
}

// A RELEASE of an irb unit that waits for its domain's links crosses a port
// restart, and leaves from the runner that starts once a member is up.
func TestDHCPIRBWaitingReleaseCrossesRestart(t *testing.T) {
	a := boundIRB(t)
	up := map[string]bool{}
	a.r.linkState = func(dev string) bool { return up[dev] }
	none := dhcpIRBCfg(t, "l3-interface irb.10;", "")
	none.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
	a.r.StageDHCP(none)
	a.r.SetDHCP(none)
	if len(a.r.dhcp.pending) != 1 {
		t.Fatalf("%d waiting, want 1", len(a.r.dhcp.pending))
	}
	carry := a.r.DHCPHandOver()
	a.r.Stop()
	if types, _ := msgs(a); len(types) != 0 {
		t.Fatalf("the old runner sent %v handing over", types)
	}
	b := newDHCPIRBRig(t, none)
	b.now = a.now
	b.r.linkState = func(dev string) bool { return up[dev] }
	b.r.dhcp.carry, b.r.dhcp.late = carry.clients, carry.pending
	b.irbCommit("bd")
	if types, _ := msgs(b); len(types) != 0 || len(b.r.dhcp.pending) != 1 {
		t.Fatalf("the new runner, links down: sent %v, %d waiting", types, len(b.r.dhcp.pending))
	}
	up["lan"] = true
	b.now = b.now.Add(time.Second)
	b.r.dhcpTurn(nil)
	if types, ports := msgs(b); len(types) != 1 || types[0] != dhcpv4.MessageTypeRelease || ports[0] != portLan {
		t.Fatalf("a member up: sent %v by %v, want the RELEASE out of lan (%d)", types, ports, portLan)
	}
}

// `dhcp` taken off an irb unit together with a port restart: the runner that
// starts gives the carried lease back, out of the domain's port.
func TestDHCPIRBRemovedWithRestart(t *testing.T) {
	a := boundIRB(t)
	carry := a.r.DHCPHandOver()
	a.r.Stop()
	none := dhcpIRBCfg(t, "l3-interface irb.10;", "")
	none.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
	b := newDHCPIRBRig(t, none)
	b.now = a.now
	b.r.dhcp.carry, b.r.dhcp.late = carry.clients, carry.pending
	b.irbCommit("bd")
	if types, ports := msgs(b); len(types) != 1 || types[0] != dhcpv4.MessageTypeRelease || ports[0] != portLan {
		t.Fatalf("sent %v by %v, want the RELEASE out of lan (%d)", types, ports, portLan)
	}
}

// The RELEASE of an irb unit leaves once one port of its domain is up, out of
// every port: the server is behind one of them, and which one is not known
// here. Waiting for all of them would hold it back behind a port unplugged for
// good. With all of them down it waits.
func TestDHCPIRBReleaseOneMemberUp(t *testing.T) {
	cfg := func(dhcp string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; bridge-domain bd; }
			lan2 { driver afpacket; bridge-domain bd; }
			irb { unit 10 { `+dhcp+` } }
		}
		bridge-domains { bd { l3-interface irb.10; mac `+irbMAC1+`; } }`)
	}
	for _, first := range []string{"", "lan", "lan2"} {
		t.Run("first up: "+first, func(t *testing.T) {
			d := newDHCPIRBRig(t, cfg("dhcp;"))
			d.irbCommit("bd")
			d.serve()
			d.take()
			up := map[string]bool{first: true}
			d.r.linkState = func(dev string) bool { return up[dev] }
			if first == "" { // all down: it waits, and the first port up sends it
				d.r.StageDHCP(cfg(""))
				d.r.SetDHCP(cfg(""))
				if types, _ := msgs(d); len(types) != 0 || len(d.r.dhcp.pending) != 1 {
					t.Fatalf("all down: sent %v, %d waiting; want nothing sent and one waiting", types, len(d.r.dhcp.pending))
				}
				up["lan2"] = true
				d.now = d.now.Add(time.Second)
				d.r.dhcpTurn(nil)
			} else {
				d.r.StageDHCP(cfg(""))
				d.r.SetDHCP(cfg(""))
			}
			if types, ports := msgs(d); len(types) != 2 || types[0] != dhcpv4.MessageTypeRelease || types[1] != dhcpv4.MessageTypeRelease ||
				ports[0] != portLan || ports[1] != portLan2 || len(d.r.dhcp.pending) != 0 {
				t.Fatalf("sent %v by %v, %d waiting; want the RELEASE out of lan (%d) and lan2 (%d)", types, ports, len(d.r.dhcp.pending), portLan, portLan2)
			}
		})
	}
}
