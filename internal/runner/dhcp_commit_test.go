package runner

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
)

// A claim carried across a port restart counts only when its holder can make
// it good. Here eth1 used 192.0.2.10/24 and eth0 held 192.0.2.11/24 back; the
// restart configures 192.0.2.10 elsewhere, so eth1's lease cannot be used, and
// eth0's must be, in the same pass and not at some later commit.
func TestDHCPRunnerClaimThatCannotBeUsedYields(t *testing.T) {
	d := newDHCPRig(t, clashSrcOnlyEth1())
	d.serve()
	src := clashSrc("dhcp;")
	d.r.SetDHCP(vrrpParse(t, src))
	old := dhcpLeased
	defer func() { dhcpLeased = old }()
	dhcpLeased = netip.MustParsePrefix("192.0.2.11/24")
	d.serve()
	if _, ok := d.r.DHCPLeases()[dhcpEth0]; ok {
		t.Fatal("eth0's lease is in use beside eth1's: the rig is not what the test needs")
	}
	next := strings.Replace(src, "eth0 { driver afpacket;", "eth0 { driver afpacket; vlan 100 { address 192.0.2.10/32; }", 1)
	carry := d.r.DHCPHandOver()
	d.r.Stop()
	b := carryTo(t, d, next, carry)
	leases := b.r.DHCPLeases()
	if l, ok := leases[dhcpEth0]; !ok || l.Addr != dhcpLeased || len(leases) != 1 {
		t.Fatalf("after the restart: leases %v, status %+v; want eth0's %s in use and eth1's held", leases, b.r.DHCPStatus(), dhcpLeased)
	}
	if !b.local("main", dhcpLeased.Addr()) {
		t.Fatal("eth0's address is not on the workers")
	}
}

// Three clients, each giving way to the next one's claim, and the last one's
// lease collides with a configured address: the pass that finds a claim came
// to nothing decides again.
func TestDHCPRunnerDecideAgainWhenAClaimFails(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	c := d.r.dhcp.order[0]
	d.r.dhcpMu.Lock()
	c.claim = true
	again := d.r.dhcpDecide(d.r.dhcp.order)
	d.r.dhcpMu.Unlock()
	if again {
		t.Fatal("a claim whose lease is used asked for another pass")
	}
	d.r.SetDHCP(vrrpParse(t, strings.Replace(dhcpSrc("dhcp;"), "address 198.51.100.2/24;", "address 198.51.100.2/24; address 192.0.2.10/32;", 1)))
	d.r.dhcpMu.Lock()
	c.claim = true
	again = d.r.dhcpDecide(d.r.dhcp.order)
	d.r.dhcpMu.Unlock()
	if !again {
		t.Fatal("a claim that came to nothing did not ask for another pass")
	}
}

// The renewal leaves by the client's own port, to the next hop on its own
// interface, whichever path of a route with several next hops the packet's
// flow would hash to.
func TestDHCPRunnerRenewOnOwnPortWithECMP(t *testing.T) {
	old := dhcpServer
	defer func() { dhcpServer = old }()
	other := [6]byte{2, 0, 0, 0, 0, 0xbb}
	for i := byte(1); i < 14; i++ {
		dhcpServer = netip.AddrFrom4([4]byte{203, 0, 113, i})
		d := bound(t, dhcpSrc("dhcp;"))
		d.r.Exec(func(dp *dataplane.Dataplane) {
			dp.AddNeighborStatic(0, 0xc0000201, dhcpServerMAC)
			dp.AddNeighborStatic(1, 0xc6336401, other)
			dp.AddRouteV4Multi(0xcb007100, 24, []uint32{0xc0000201, 0xc6336401}, []uint16{0, 1})
		})
		d.wire.take()
		d.now = d.now.Add(1801 * time.Second)
		d.r.dhcpTurn(nil)
		fs := d.toServer()
		if len(fs) != 1 || fs[0].Port != 0 || len(d.sent) != 0 {
			t.Fatalf("server %s: %d frames to the next hop on eth0, %d others; want the one renewal on eth0's port", dhcpServer, len(fs), len(d.sent))
		}
		time.Sleep(20 * time.Millisecond)
		for _, f := range d.wire.take() {
			if [6]byte(f[:6]) == other {
				t.Fatalf("server %s: a frame left by eth1", dhcpServer)
			}
		}
		d.r.Stop()
	}
}

// The next hop noted for one server is not another server's. A lease from
// 192.0.2.254 ends with a NAK; the next one comes from 192.0.2.253 and is
// held back; its RELEASE after a port restart must not go to .254's MAC.
func TestDHCPRunnerViaIsOfItsServer(t *testing.T) {
	old := dhcpServer
	defer func() { dhcpServer = old }()
	d := bound(t, dhcpSrc("dhcp;"))
	d.knowServer()
	d.now = d.now.Add(1801 * time.Second)
	d.r.dhcpTurn(nil)
	fs := d.toServer()
	if len(fs) != 1 {
		t.Fatalf("%d renewals", len(fs))
	}
	m, err := dhcpv4.FromBytes(fs[0].Data[42:])
	if err != nil {
		t.Fatal(err)
	}
	d.r.dhcpTurn([]dhcpPkt{{ifID: 0, data: dhcpReply(m, dhcpv4.MessageTypeNak, dhcpLeased)}})
	if c := d.r.dhcp.order[0]; c.via != [6]byte{} || c.viaTo.IsValid() {
		t.Fatalf("after the NAK the client still has a next hop: %x for %v", c.via, c.viaTo)
	}
	dhcpServer = netip.MustParseAddr("192.0.2.253")
	d.serve()
	d.r.SetDHCP(vrrpParse(t, clashSrc("address 192.0.2.99/24;"))) // the new lease is held back
	if len(d.r.DHCPLeases()) != 0 {
		t.Fatalf("the lease is in use: %+v", d.r.DHCPStatus())
	}
	next := "interfaces { eth0 { driver afpacket; } eth1 { driver afpacket; address 192.0.2.99/24; } } routing { table main { } table blue { } }"
	carry := d.r.DHCPHandOver()
	d.r.Stop()
	b := carryTo(t, d, next, carry)
	if len(b.sent) != 1 {
		t.Fatalf("new runner sent %d frames, want the RELEASE", len(b.sent))
	}
	f := b.sent[0].Data
	if [6]byte(f[:6]) != [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} || netip.AddrFrom4([4]byte(f[30:34])) != dhcpServer {
		t.Fatalf("RELEASE for %v went to %x; want it for %s as a broadcast frame, no next hop being known", netip.AddrFrom4([4]byte(f[30:34])), f[:6], dhcpServer)
	}
}

// The next hop handed over is the one the table has when the ports restart,
// not the one the last renewal happened to use.
func TestDHCPRunnerHandOverNotesTheNextHopOfNow(t *testing.T) {
	old := dhcpServer
	defer func() { dhcpServer = old }()
	dhcpServer = netip.MustParseAddr("203.0.113.5")
	d := bound(t, dhcpSrc("dhcp;"))
	nextMAC := [6]byte{2, 0, 0, 0, 0, 2}
	d.r.Exec(func(dp *dataplane.Dataplane) {
		dp.AddNeighborStatic(0, 0xc0000201, dhcpServerMAC)
		dp.AddNeighborStatic(0, 0xc0000202, nextMAC)
		dp.AddRouteV4(0, 0, 0xc0000201, 0)
	})
	d.now = d.now.Add(1801 * time.Second)
	d.r.dhcpTurn(nil)
	if len(d.toServer()) != 1 {
		t.Fatal("no renewal by the first next hop")
	}
	d.r.Exec(func(dp *dataplane.Dataplane) { dp.AddRouteV4(0, 0, 0xc0000202, 0) })
	next := dhcpSrc("dhcp { hostname changed; }")
	carry := d.r.DHCPHandOver()
	d.r.Stop()
	b := carryTo(t, d, next, carry)
	if len(b.sent) != 2 || [6]byte(b.sent[0].Data[:6]) != nextMAC {
		t.Fatalf("new runner sent %d frames, the first to %x; want the RELEASE to %x", len(b.sent), b.sent[0].Data[:6], nextMAC)
	}
}

// A RELEASE that cannot leave waits for its link: the address goes at once,
// the frame when the link is up, and to the next hop the table had.
func TestDHCPRunnerReleaseWaitsForLink(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.knowServer()
	up := false
	d.r.linkState = func(string) bool { return up }
	d.r.SetDHCP(vrrpParse(t, dhcpSrc("")))
	if len(d.sent) != 0 {
		t.Fatalf("%d frames sent on a link that is down", len(d.sent))
	}
	if d.local("main", dhcpLeased.Addr()) || len(d.r.DHCPLeases()) != 0 {
		t.Fatal("the address stayed while the RELEASE waits")
	}
	if w := d.r.dhcpWait(d.now); w > dhcpHoldRetry {
		t.Fatalf("the monitor would sleep %v with a RELEASE waiting", w)
	}
	d.now = d.now.Add(time.Second)
	d.r.dhcpTurn(nil)
	if len(d.sent) != 0 {
		t.Fatal("sent before the link came up")
	}
	up = true
	d.now = d.now.Add(time.Second)
	d.r.dhcpTurn(nil)
	fs := d.toServer()
	if len(fs) != 1 || fs[0].Port != 0 || len(d.sent) != 0 {
		t.Fatalf("link up: %d frames to the server's MAC, %d broadcasts; want the one RELEASE", len(fs), len(d.sent))
	}
	if m, err := dhcpv4.FromBytes(fs[0].Data[42:]); err != nil || m.MessageType() != dhcpv4.MessageTypeRelease {
		t.Fatalf("not a RELEASE: %v %v", m, err)
	}
	d.now = d.now.Add(time.Minute)
	d.r.dhcpTurn(nil)
	if len(d.sent) != 0 || len(d.r.dhcp.pending) != 0 {
		t.Fatal("the RELEASE was sent twice, or still waits")
	}
}

// After dhcpReleaseFor it is sent, link or none; and a runner that stops
// sends what waits at once.
func TestDHCPRunnerReleaseWaitEnds(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		d := bound(t, dhcpSrc("dhcp;"))
		d.r.linkState = func(string) bool { return false }
		d.r.SetDHCP(vrrpParse(t, dhcpSrc("")))
		d.now = d.now.Add(dhcpReleaseFor - time.Millisecond)
		d.r.dhcpTurn(nil)
		if len(d.sent) != 0 {
			t.Fatal("sent before the wait was over")
		}
		d.now = d.now.Add(2 * time.Millisecond)
		d.r.dhcpTurn(nil)
		if !hasMsg(d.take(), dhcpv4.MessageTypeRelease) {
			t.Fatal("the RELEASE was dropped when the wait ended")
		}
	})
	t.Run("stop", func(t *testing.T) {
		d := bound(t, dhcpSrc("dhcp;"))
		d.r.linkState = func(string) bool { return false }
		d.r.SetDHCP(vrrpParse(t, dhcpSrc("")))
		d.r.Stop()
		if !hasMsg(d.take(), dhcpv4.MessageTypeRelease) {
			t.Fatal("a stopping runner dropped the RELEASE that waited")
		}
	})
}

// A step of a commit takes the client off its interface and keeps the lease.
// If the commit is undone the client goes on as it was: no RELEASE, no
// DISCOVER, the same lease, the address back.
func TestDHCPRunnerStagedRemovalUndone(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	before := d.r.dhcp.order[0]
	d.r.StageDHCP(vrrpParse(t, dhcpSrc("")))
	if len(d.sent) != 0 {
		t.Fatalf("the step sent %+v; nothing is given back before the commit stands", d.take())
	}
	if d.local("main", dhcpLeased.Addr()) || len(d.r.DHCPLeases()) != 0 || len(d.r.DHCPStatus()) != 0 {
		t.Fatal("the parked client still has its address, or is still listed")
	}
	for _, undo := range []func(*config.Config){d.r.StageDHCP, d.r.SetDHCP} { // the undo's step, then its end
		undo(d.cfg)
		if len(d.sent) != 0 || d.r.dhcp.order[0] != before || !d.local("main", dhcpLeased.Addr()) {
			t.Fatalf("undone: sent %d frames, same client %v, local %v", len(d.sent), d.r.dhcp.order[0] == before, d.local("main", dhcpLeased.Addr()))
		}
	}
	if l, ok := d.r.DHCPLeases()[dhcpEth0]; !ok || l.Addr != dhcpLeased || len(d.r.dhcp.parked) != 0 {
		t.Fatalf("leases %v", d.r.DHCPLeases())
	}
	// It goes on: the renewal at T1 is this lease's.
	d.now = d.now.Add(1801*time.Second + dhcpHoldFor)
	d.r.dhcpTurn(nil)
	d.now = d.now.Add(dhcpHoldFor)
	d.r.dhcpTurn(nil)
	if !hasMsg(d.take(), dhcpv4.MessageTypeRequest) {
		t.Fatal("the client did not renew after the undo")
	}
}

// When the commit stands, the lease is given back at its end: to the next
// hop noted when the client was parked, though its address and routes are
// gone by then.
func TestDHCPRunnerStagedRemovalStands(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.knowServer()
	next := vrrpParse(t, dhcpSrc("address 192.0.2.10/24;"))
	d.r.StageDHCP(next)
	if len(d.sent) != 0 {
		t.Fatal("the step gave the lease back")
	}
	d.r.SetDHCP(next)
	fs := d.toServer()
	if len(fs) != 1 || fs[0].Port != 0 || len(d.sent) != 0 {
		t.Fatalf("%d frames to the server's MAC, %d broadcasts; want the one RELEASE", len(fs), len(d.sent))
	}
	if m, err := dhcpv4.FromBytes(fs[0].Data[42:]); err != nil || m.MessageType() != dhcpv4.MessageTypeRelease {
		t.Fatalf("not a RELEASE: %v %v", m, err)
	}
	if len(d.r.dhcp.parked) != 0 || len(d.r.dhcp.order) != 0 {
		t.Fatal("a client is left")
	}
	d.r.SetDHCP(next)
	if len(d.sent) != 0 {
		t.Fatal("given back twice")
	}
}

// Options changed in a commit that is undone: the client that started with
// the new options goes, and the old one goes on with its lease.
func TestDHCPRunnerStagedChangeUndone(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	before := d.r.dhcp.order[0]
	d.r.StageDHCP(vrrpParse(t, dhcpSrc("dhcp { hostname other; }")))
	if sent := d.take(); len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatalf("the step sent %+v, want the new client's DISCOVER alone", sent)
	}
	d.r.StageDHCP(d.cfg)
	d.r.SetDHCP(d.cfg)
	if hasMsg(d.take(), dhcpv4.MessageTypeRelease) {
		t.Fatal("the undo gave a lease back")
	}
	if d.r.dhcp.order[0] != before || !d.local("main", dhcpLeased.Addr()) || len(d.r.dhcp.parked) != 0 {
		t.Fatal("the old client is not back with its lease")
	}
}

// A port restart that takes the client's interface away gives nothing back
// before it stands: if it fails, the configuration restored has the lease.
func TestDHCPRunnerHandOverInterfaceRemoved(t *testing.T) {
	gone := "interfaces {\n    eth1 { driver afpacket; address 198.51.100.2/24; }\n}\nrouting { table main { } table blue { } }\n"
	t.Run("restart failed", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		carry := a.r.DHCPHandOver()
		a.r.Stop()
		if len(a.sent) != 0 || len(carry.clients) != 1 {
			t.Fatalf("the old runner sent %d frames and carried %d clients", len(a.sent), len(carry.clients))
		}
		b := carryTo(t, a, dhcpSrc("dhcp;"), carry)
		if len(b.sent) != 0 || !b.local("main", dhcpLeased.Addr()) {
			t.Fatalf("restored: sent %d frames, local %v; want the lease as it was", len(b.sent), b.local("main", dhcpLeased.Addr()))
		}
	})
	t.Run("restart stands", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		carry := a.r.DHCPHandOver()
		a.r.Stop()
		// carryTo's runner has both ports whatever its configuration says;
		// this one is built without eth0, as the restart leaves it.
		b := &dhcpRig{t: t, now: a.now, wire: &txRecord{}}
		b.cfg = vrrpParse(t, gone)
		b.r = vrrpRunner(t, b.cfg)
		delete(b.r.Ports, "eth0")
		delete(b.r.IfIDs, dhcpEth0)
		b.r.clock = func() time.Time { return b.now }
		b.r.slowTx = func(f []dataplane.RawFrame) { b.sent = append(b.sent, f...) }
		b.r.dhcp.carry = carry.clients
		b.r.SetDHCP(b.cfg)
		if len(b.sent) != 0 || len(b.r.dhcp.order) != 0 || b.r.dhcp.carry != nil {
			t.Fatalf("no port to send from: sent %d frames", len(b.sent))
		}
	})
	t.Run("only its interface went, the port stays", func(t *testing.T) {
		// The port is there and the logical interface is not: the RELEASE
		// leaves from the port, and nothing is taken off an interface that
		// does not exist.
		a := bound(t, dhcpSrc("dhcp;"))
		a.knowServer()
		carry := a.r.DHCPHandOver()
		a.r.Stop()
		b := &dhcpRig{t: t, now: a.now, wire: &txRecord{}}
		b.cfg = vrrpParse(t, gone)
		b.r = vrrpRunner(t, b.cfg)
		delete(b.r.IfIDs, dhcpEth0)
		b.r.clock = func() time.Time { return b.now }
		b.r.slowTx = func(f []dataplane.RawFrame) { b.sent = append(b.sent, f...) }
		b.r.dhcp.carry = carry.clients
		b.r.SetDHCP(b.cfg)
		fs := b.toServer()
		if len(fs) != 1 || fs[0].Port != 0 || len(b.sent) != 0 {
			t.Fatalf("%d frames to the server's MAC on eth0's port, %d others; want the one RELEASE", len(fs), len(b.sent))
		}
	})
}
