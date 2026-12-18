package runner

import (
	"strconv"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/insomniacslk/dhcp/dhcpv4"
)

// The LAN an irb unit's lease came from is its bridge domain's, reached by the
// domain's member ports. A gateway's number says nothing about it: a port
// restart numbers gateways afresh, and a domain can lose members, or be made
// again with others. A lease is used only on the domain it came from, and is
// given back out of the ports that domain had.

// The member ports newDHCPIRBRig gives the runner.
const (
	portLan  = 21
	portWan  = 22
	portLan2 = 23
)

// restart is a port restart: a hands its clients over and stops, and the
// runner that starts, with cfg, takes them.
func (a *dhcpRig) restart(cfg *config.Config) *dhcpRig {
	carry := a.r.DHCPHandOver()
	a.r.Stop()
	if len(a.sent) != 0 {
		a.t.Fatalf("the old runner sent %d frames handing over", len(a.sent))
	}
	b := newDHCPIRBRig(a.t, cfg)
	b.now = a.now
	b.r.linkState = a.r.linkState
	b.r.dhcp.carry, b.r.dhcp.late = carry.clients, carry.pending
	return b
}

// releaseBy fails unless sent is one RELEASE out of each of ports, in order,
// followed by what rest says (message types).
func releaseBy(t *testing.T, what string, sent []dhcpSent, ports []uint16, rest ...dhcpv4.MessageType) {
	t.Helper()
	var got []string
	ok := len(sent) == len(ports)+len(rest)
	for i, s := range sent {
		got = append(got, s.m.MessageType().String()+"@"+strconv.Itoa(int(s.port)))
		switch {
		case !ok:
		case i < len(ports):
			ok = s.m.MessageType() == dhcpv4.MessageTypeRelease && s.port == ports[i] && s.vlan == 0
		default:
			ok = s.m.MessageType() == rest[i-len(ports)]
		}
	}
	if !ok {
		t.Fatalf("%s: sent %v, want a RELEASE out of each of %v, then %v", what, got, ports, rest)
	}
}

// The unit moves to another domain in a commit that also restarts the ports.
// With the same gateway MAC on both domains, and the gateway numbered alike by
// the runner that starts, nothing about the client changed but its LAN: the
// lease is not used there; it is given back on the LAN it came from, and the
// unit asks the new one.
func TestDHCPIRBRestartToAnotherDomain(t *testing.T) {
	for _, mac2 := range []string{irbMAC1, irbMAC2} {
		t.Run(mac2, func(t *testing.T) {
			src := func(bd, cc string) *config.Config {
				return vrrpIRBParse(t, `interfaces {
					lan { driver afpacket; bridge-domain bd; }
					wan { driver afpacket; bridge-domain cc; }
					irb { unit 10 { dhcp; } }
				}
				bridge-domains { bd { `+bd+` mac `+irbMAC1+`; } cc { `+cc+` mac `+mac2+`; } }`)
			}
			a := newDHCPIRBRig(t, src("l3-interface irb.10;", ""))
			a.irbCommit("bd")
			a.serve()
			a.take()
			b := a.restart(src("", "l3-interface irb.10;"))
			b.irbCommit("cc")
			releaseBy(t, "the runner that starts", b.take(), []uint16{portLan}, dhcpv4.MessageTypeDiscover)
			if _, ok := b.r.DHCPLeases()[dhcpIRB10]; ok || b.local("main", dhcpLeased.Addr()) {
				t.Fatalf("the lease of bd's LAN is in use on cc's: %+v", b.r.DHCPStatus())
			}
		})
	}
}

// A RELEASE that waits for bd's link crosses a port restart that also gives
// the gateway to cc: it leaves on bd's LAN once that link is up, not by the
// gateway into cc.
func TestDHCPIRBWaitingReleaseKeepsItsLAN(t *testing.T) {
	up := map[string]bool{"wan": true}
	a := boundIRB(t)
	a.r.linkState = func(dev string) bool { return up[dev] }
	none := dhcpIRBCfg(t, "l3-interface irb.10;", "")
	none.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
	a.r.StageDHCP(none)
	a.r.SetDHCP(none)
	if len(a.r.dhcp.pending) != 1 {
		t.Fatalf("%d waiting, want 1", len(a.r.dhcp.pending))
	}
	moved := dhcpIRBCfg(t, "", "l3-interface irb.10;")
	moved.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
	b := a.restart(moved)
	b.irbCommit("cc")
	b.now = b.now.Add(time.Second)
	b.r.dhcpTurn(nil)
	if sent := b.take(); len(sent) != 0 {
		t.Fatalf("bd's link down: sent %d frames", len(sent))
	}
	up["lan"] = true
	b.now = b.now.Add(time.Second)
	b.r.dhcpTurn(nil)
	releaseBy(t, "bd's link up", b.take(), []uint16{portLan})
}

// The domain changes its members while the unit stays its gateway. A member
// that leaves may be the one the server is behind: the lease is given back out
// of the ports the domain had, and the unit asks again. One that joins changes
// nothing.
func TestDHCPIRBMembersChange(t *testing.T) {
	src := func(lan, lan2 string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; `+lan+` }
			lan2 { driver afpacket; `+lan2+` }
			irb { unit 10 { dhcp; } }
		}
		bridge-domains { bd { l3-interface irb.10; mac `+irbMAC1+`; } }`)
	}
	d := newDHCPIRBRig(t, src("bridge-domain bd;", ""))
	d.irbCommit("bd")
	d.serve()
	d.take()
	d.cfg = src("bridge-domain bd;", "bridge-domain bd;")
	d.r.SetDHCP(d.cfg)
	if sent := d.take(); len(sent) != 0 {
		t.Fatalf("a member joined: sent %d frames", len(sent))
	}
	if _, ok := d.r.DHCPLeases()[dhcpIRB10]; !ok {
		t.Fatal("a member joined: the lease is not in use")
	}
	d.cfg = src("", "bridge-domain bd;")
	d.r.SetDHCP(d.cfg)
	releaseBy(t, "lan left", d.take(), []uint16{portLan, portLan2}, dhcpv4.MessageTypeDiscover)
	if _, ok := d.r.DHCPLeases()[dhcpIRB10]; ok {
		t.Fatal("lan left: the lease is still in use")
	}
	// The last member leaves, the domain is empty: the lease the unit got by
	// lan2 is given back out of lan2.
	for i := 0; i < 10 && len(d.sent) == 0; i++ { // the DISCOVER was taken above: its retry
		d.now = d.now.Add(time.Second)
		d.r.dhcpTurn(nil)
	}
	d.serve()
	d.take()
	if _, ok := d.r.DHCPLeases()[dhcpIRB10]; !ok {
		t.Fatalf("not bound again by lan2: %+v", d.r.DHCPStatus())
	}
	d.cfg = src("", "")
	d.r.SetDHCP(d.cfg)
	releaseBy(t, "the domain emptied", d.take(), []uint16{portLan2}, dhcpv4.MessageTypeDiscover)
}

// The domain is deleted, its member back to a routed port, with the unit's
// gateway and dhcp, in one commit: the lease is given back out of the port the
// domain had.
func TestDHCPIRBDomainDeleted(t *testing.T) {
	d := boundIRB(t)
	gone := vrrpIRBParse(t, `interfaces {
		lan { driver afpacket; }
		wan { driver afpacket; bridge-domain cc; }
		irb { unit 10 { } }
	}
	bridge-domains { cc { mac `+irbMAC2+`; } }`)
	d.r.StageDHCP(gone)
	d.r.SetBridgeIRB(gone, "bd")
	if sent := d.take(); len(sent) != 0 {
		t.Fatalf("before the commit ends: sent %d frames", len(sent))
	}
	d.r.SetDHCP(gone)
	releaseBy(t, "the commit stands", d.take(), []uint16{portLan})
}

// A RELEASE waits for bd's link; meanwhile bd is made again, with wan and
// irb.20 as its gateway. It leaves on lan, the port bd had, once that is up:
// not by the gateway of the domain that has bd's name and number now.
func TestDHCPIRBWaitingReleaseDomainMadeAgain(t *testing.T) {
	up := map[string]bool{"wan": true}
	d := boundIRB(t)
	d.r.linkState = func(dev string) bool { return up[dev] }
	none := dhcpIRBCfg(t, "", "")
	none.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
	d.r.StageDHCP(none)
	d.r.SetBridgeIRB(none, "bd")
	d.r.SetDHCP(none)
	if len(d.r.dhcp.pending) != 1 {
		t.Fatalf("%d waiting, want 1", len(d.r.dhcp.pending))
	}
	again := vrrpIRBParse(t, `interfaces {
		lan { driver afpacket; }
		wan { driver afpacket; bridge-domain bd; }
		irb { unit 10 { } unit 20 { } }
	}
	bridge-domains { bd { l3-interface irb.20; mac `+irbMAC1+`; } }`)
	d.r.SetBridgeIRB(again, "bd")
	d.r.SetDHCP(again)
	d.now = d.now.Add(time.Second)
	d.r.dhcpTurn(nil)
	if sent := d.take(); len(sent) != 0 {
		t.Fatalf("lan down: sent %d frames", len(sent))
	}
	up["lan"] = true
	d.now = d.now.Add(time.Second)
	d.r.dhcpTurn(nil)
	releaseBy(t, "lan up", d.take(), []uint16{portLan})
}

// `dhcp` and the gateway both go in a commit that restarts the ports, the
// lease's link up or down: the carried lease, or its waiting RELEASE, leaves
// out of bd's port, whether irb.10 is now no gateway at all or cc's.
func TestDHCPIRBRemovedWithRestartLeavesOnItsLAN(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cc     string
		domain []string
	}{{"no gateway", "", nil}, {"cc's gateway", "l3-interface irb.10;", []string{"cc"}}} {
		for _, down := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: ", lan up", true: ", lan down"}[down], func(t *testing.T) {
				up := map[string]bool{"lan": !down, "wan": true}
				a := boundIRB(t)
				a.r.linkState = func(dev string) bool { return up[dev] }
				if down { // the RELEASE is waiting when the ports restart
					keep := dhcpIRBCfg(t, "l3-interface irb.10;", "")
					keep.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
					a.r.StageDHCP(keep)
					a.r.SetDHCP(keep)
					if len(a.r.dhcp.pending) != 1 {
						t.Fatalf("%d waiting, want 1", len(a.r.dhcp.pending))
					}
				}
				next := dhcpIRBCfg(t, "", tc.cc)
				next.Interfaces[config.IRBDevice].VLANs[10].DHCP = nil
				b := a.restart(next)
				b.irbCommit(tc.domain...)
				if down {
					if sent := b.take(); len(sent) != 0 {
						t.Fatalf("lan down: sent %d frames", len(sent))
					}
					up["lan"] = true
					b.now = b.now.Add(time.Second)
					b.r.dhcpTurn(nil)
				}
				releaseBy(t, "the runner that starts", b.take(), []uint16{portLan})
			})
		}
	}
}

// A member that is a VLAN of a port: the RELEASE leaves out of the port,
// tagged as the member is.
func TestDHCPIRBReleaseOutOfVLANMember(t *testing.T) {
	src := func(dhcp string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; vlan 100 { bridge-domain bd; } }
			lan2 { driver afpacket; bridge-domain bd; }
			irb { unit 10 { `+dhcp+` } }
		}
		bridge-domains { bd { l3-interface irb.10; mac `+irbMAC1+`; } }`)
	}
	d := newDHCPIRBRig(t, src("dhcp;"))
	d.irbCommit("bd")
	d.serve()
	d.take()
	none := src("")
	d.r.StageDHCP(none)
	d.r.SetDHCP(none)
	sent := d.take()
	if len(sent) != 2 || sent[0].m.MessageType() != dhcpv4.MessageTypeRelease || sent[0].port != portLan || sent[0].vlan != 100 ||
		sent[1].m.MessageType() != dhcpv4.MessageTypeRelease || sent[1].port != portLan2 || sent[1].vlan != 0 {
		t.Fatalf("sent %+v, want the RELEASE out of lan tagged 100 and out of lan2 untagged", sent)
	}
}

// A commit that changes the domain's members and, on some interface, dhcp
// (so the engine runs a DHCP step: StageDHCP) and then fails is undone: the engine's StageDHCP and SetDHCP with
// the configuration before it. The client goes on with its lease, whether a
// member was taken away or added; nothing is given back or asked for.
func TestDHCPIRBMembersChangeUndone(t *testing.T) {
	src := func(lan2 string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; bridge-domain bd; }
			lan2 { driver afpacket; `+lan2+` }
			irb { unit 10 { dhcp; } }
		}
		bridge-domains { bd { l3-interface irb.10; mac `+irbMAC1+`; } }`)
	}
	for _, tc := range []struct{ name, before, during string }{
		{"a member taken away", "bridge-domain bd;", ""},
		{"a member added", "", "bridge-domain bd;"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := src(tc.before)
			d := newDHCPIRBRig(t, old)
			d.irbCommit("bd")
			d.serve()
			d.take()
			d.r.StageDHCP(src(tc.during)) // the commit's DHCP step
			d.r.StageDHCP(old)            // the undo
			d.r.SetDHCP(old)
			d.r.DHCPReassert()
			if sent := d.take(); len(sent) != 0 {
				t.Fatalf("the undone commit sent %d frames", len(sent))
			}
			if _, ok := d.r.DHCPLeases()[dhcpIRB10]; !ok || !d.local("main", dhcpLeased.Addr()) {
				t.Fatalf("the lease is not in use again: %+v", d.r.DHCPStatus())
			}
		})
	}
}
