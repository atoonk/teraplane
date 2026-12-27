package engine

import (
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/dhcp"
	"github.com/atoonk/teraplane/internal/rib"
)

// These tests run the runner's real DHCP clients on the commit rig's worker,
// on the wall clock, against a server played here: it reads what the clients
// send (SetTestSlowTx) and answers through the worker's receive path, as a
// server on the wire would.

var (
	dhLeaseA  = netip.MustParsePrefix("192.0.2.10/24")
	dhLeaseB  = netip.MustParsePrefix("198.51.100.10/24")
	dhDefault = netip.MustParsePrefix("0.0.0.0/0")
	dhIfB     = config.LogicalIf{Device: "b"}
)

// dhRouter is the router a lease names: the first address of its subnet.
func dhRouter(l netip.Prefix) netip.Addr { return l.Masked().Addr().Next() }

// dhText is a configuration with interfaces a and b, each with the given
// statements, and routes in main. Table blue exists.
func dhText(a, b, routes string) string {
	return `interfaces {
    a { driver afpacket; ` + a + ` }
    b { driver afpacket; ` + b + ` }
}
routing { table main { ` + routes + ` } table blue { } }`
}

// dhBoot boots the rig on text and starts a server that leases dhLeaseA on
// interface a and dhLeaseB on b. The clients start with the first commit
// that configures them, as on a router whose configuration gains `dhcp`.
func dhBoot(t *testing.T, text string) *acRig {
	t.Helper()
	g, _ := dhBootLeases(t, text)
	return g
}

// dhBootLeases is dhBoot with the server's answer for a port in the test's
// hands: the returned function changes the lease the server gives there.
// dhPause as a lease: the server answers nothing until another is set.
var dhPause = netip.MustParsePrefix("0.0.0.0/0")

func dhBootLeases(t *testing.T, text string) (*acRig, func(port uint16, lease netip.Prefix)) {
	t.Helper()
	g := acBoot(t, text)
	g.r.PortMAC = map[string][6]byte{"a": {0x02, 0x0d, 0x57, 0, 0, 1}, "b": {0x02, 0x0d, 0x57, 0, 0, 2}}
	var mu sync.Mutex
	var sent []dataplane.RawFrame
	g.r.SetTestSlowTx(func(f []dataplane.RawFrame) {
		mu.Lock()
		sent = append(sent, f...)
		mu.Unlock()
	})
	leases := map[uint16]netip.Prefix{0: dhLeaseA, 1: dhLeaseB}
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			mu.Lock()
			frames := sent
			sent = nil
			mu.Unlock()
			for _, f := range frames {
				// A frame out of an irb unit's gateway is answered as a
				// host on interface a, a member of the unit's domain.
				mu.Lock()
				port, lease := f.Port, leases[f.Port]
				mu.Unlock()
				if lease == dhPause {
					// The server is slow: the frame waits for the next
					// setter call that gives an address.
					mu.Lock()
					sent = append(sent, f)
					mu.Unlock()
					continue
				}
				if !lease.IsValid() {
					port, lease = 0, dhLeaseA
				}
				if rep := dhAnswer(f.Data, lease); rep != nil {
					dhInject(g, port, rep)
				}
			}
			select {
			case <-done:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	t.Cleanup(func() { close(done); <-ended })
	return g, func(port uint16, l netip.Prefix) {
		mu.Lock()
		leases[port] = l
		mu.Unlock()
	}
}

// dhAnswer is the server's answer to a frame the router sent: an OFFER for a
// DISCOVER, an ACK for a REQUEST, as an Ethernet frame. Nil for anything
// else.
func dhAnswer(frame []byte, lease netip.Prefix) []byte {
	if len(frame) < 14+28 || binary.BigEndian.Uint16(frame[12:]) != 0x0800 {
		return nil
	}
	req, err := dhcpv4.FromBytes(frame[14+28:])
	if err != nil {
		return nil
	}
	typ := dhcpv4.MessageTypeOffer
	switch req.MessageType() {
	case dhcpv4.MessageTypeDiscover:
	case dhcpv4.MessageTypeRequest:
		typ = dhcpv4.MessageTypeAck
	default:
		return nil
	}
	srv := net.IP(lease.Masked().Addr().Next().Next().AsSlice())
	rep, err := dhcpv4.NewReplyFromRequest(req, dhcpv4.WithMessageType(typ), dhcpv4.WithServerIP(srv),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(srv)),
		dhcpv4.WithYourIP(net.IP(lease.Addr().AsSlice())), dhcpv4.WithNetmask(net.CIDRMask(lease.Bits(), 32)),
		dhcpv4.WithRouter(net.IP(dhRouter(lease).AsSlice())), dhcpv4.WithLeaseTime(3600))
	if err != nil {
		panic(err)
	}
	msg := rep.ToBytes()
	p := make([]byte, 14+28+len(msg))
	for i := range 6 {
		p[i] = 0xff
	}
	copy(p[6:12], []byte{0x02, 0, 0, 0, 0, 0xfe})
	binary.BigEndian.PutUint16(p[12:], 0x0800)
	ip := p[14:]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(28+len(msg)))
	copy(ip[12:], srv.To4())
	copy(ip[16:], []byte{255, 255, 255, 255})
	binary.BigEndian.PutUint16(ip[10:], dataplane.ChecksumIPv4(ip[:20]))
	binary.BigEndian.PutUint16(ip[20:], 67)
	binary.BigEndian.PutUint16(ip[22:], 68)
	binary.BigEndian.PutUint16(ip[24:], uint16(8+len(msg)))
	copy(ip[28:], msg)
	return p
}

// dhInject delivers frame to the worker as received on interface ifID.
func dhInject(g *acRig, ifID uint16, frame []byte) {
	g.r.Exec(func(dp *dataplane.Dataplane) {
		id, ok := dp.Pool.AllocChainFrom(frame)
		if !ok {
			return
		}
		dp.Pool.Meta(id).InputIf = ifID
		f := dp.GetFrame()
		f.Buffers[0], f.N = id, 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	})
}

// dhRoute is the dhcp source's candidate for 0.0.0.0/0 in table, if any.
func dhRoute(g *acRig, table string) (rib.Entry, bool) {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	for _, c := range g.e.rib.Candidates(table) {
		if c.Prefix == dhDefault && c.Source == sourceDHCP {
			return c, true
		}
	}
	return rib.Entry{}, false
}

// dhMirrored reports whether the lease is in table as the connected and local
// entries of lif.
func dhMirrored(g *acRig, table string, lif config.LogicalIf, lease netip.Prefix) bool {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	var conn, local bool
	for _, c := range g.e.rib.Candidates(table) {
		conn = conn || c.Source == rib.SourceConnected && c.If == lif && c.Prefix == lease.Masked()
		local = local || c.Source == rib.SourceLocal && c.If == lif && c.Prefix == netip.PrefixFrom(lease.Addr(), 32)
	}
	return conn && local
}

func dhActive(g *acRig, table string) string {
	g.e.mu.Lock()
	defer g.e.mu.Unlock()
	s, _ := g.e.rib.ActiveSource(table, dhDefault)
	return s
}

// dhInstalled reports whether the worker has a default route in table (fib
// prefix as state() writes it: "" for main).
func dhInstalled(g *acRig, fib string) bool {
	for _, l := range g.state() {
		if strings.HasPrefix(l, "route"+fib+" 0.0.0.0/0 ") {
			return true
		}
	}
	return false
}

// A lease gives the interface's table a default route through the leased
// router, of the source dhcp at distance 254, and the leased address its
// connected and local entries. Both move with the interface to another table.
func TestDHCPEngineDefaultRoute(t *testing.T) {
	g := dhBoot(t, dhText("table blue;", "address 10.2.0.1/24;", ""))
	if err := g.commit(dhText("table blue; dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatalf("commit adding dhcp: %v", err)
	}
	vrWait(t, "the default route from the lease", func() bool { _, ok := dhRoute(g, "blue"); return ok })
	r, _ := dhRoute(g, "blue")
	if r.NextHop != dhRouter(dhLeaseA) || r.Distance != 254 {
		t.Errorf("default route %+v, want via %s at distance 254", r, dhRouter(dhLeaseA))
	}
	if got := dhActive(g, "blue"); got != sourceDHCP {
		t.Errorf("0.0.0.0/0 in blue is the %q route, want dhcp", got)
	}
	if !dhMirrored(g, "blue", vrIfA, dhLeaseA) {
		t.Error("the leased address is not connected and local in blue")
	}
	if !dhInstalled(g, "[fib1]") {
		t.Errorf("no default route on the worker:\n%s", strings.Join(g.state(), "\n"))
	}
	if _, ok := dhRoute(g, "main"); ok {
		t.Error("a default route in main, which a is not in")
	}

	// The interface moves to main, lease and all.
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatalf("commit moving a to main: %v", err)
	}
	if _, ok := dhRoute(g, "blue"); ok || dhMirrored(g, "blue", vrIfA, dhLeaseA) {
		t.Error("the lease stayed behind in blue")
	}
	if r, ok := dhRoute(g, "main"); !ok || r.NextHop != dhRouter(dhLeaseA) || !dhMirrored(g, "main", vrIfA, dhLeaseA) {
		t.Errorf("the lease did not follow a into main: %v", g.e.RIB().Candidates("main"))
	}
}

// no-default-route: the address, not the route. Taking it away gives the
// route, with the lease kept.
func TestDHCPEngineNoDefaultRoute(t *testing.T) {
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	if err := g.commit(dhText("dhcp { no-default-route; }", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the lease mirrored", func() bool { return dhMirrored(g, "main", vrIfA, dhLeaseA) })
	if _, ok := dhRoute(g, "main"); ok {
		t.Fatal("a default route with no-default-route")
	}
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatal(err)
	}
	if _, ok := dhRoute(g, "main"); !ok {
		t.Fatal("no default route once no-default-route is gone")
	}
}

// A static default route wins over the lease's (distance 1 against 254), and
// deleting it brings the lease's back.
func TestDHCPEngineStaticWins(t *testing.T) {
	const static = "route 0.0.0.0/0 { next-hop 10.2.0.9; }"
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", static))
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", static)); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "the default route from the lease", func() bool { _, ok := dhRoute(g, "main"); return ok })
	if got := dhActive(g, "main"); got != rib.SourceStatic {
		t.Fatalf("0.0.0.0/0 is the %q route, want static", got)
	}
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatal(err)
	}
	if got := dhActive(g, "main"); got != sourceDHCP {
		t.Fatalf("0.0.0.0/0 is the %q route after the static went, want dhcp", got)
	}
	if !dhInstalled(g, "") {
		t.Errorf("no default route on the worker:\n%s", strings.Join(g.state(), "\n"))
	}
}

// Two leases in one table: the interface whose name sorts first has the
// default route, and when its lease goes the other's is installed.
func TestDHCPEngineTwoInterfacesTie(t *testing.T) {
	g := dhBoot(t, dhText("", "", ""))
	if err := g.commit(dhText("dhcp;", "dhcp;", "")); err != nil {
		t.Fatal(err)
	}
	vrWait(t, "both leases", func() bool {
		return dhMirrored(g, "main", vrIfA, dhLeaseA) && dhMirrored(g, "main", dhIfB, dhLeaseB)
	})
	if r, _ := dhRoute(g, "main"); r.NextHop != dhRouter(dhLeaseA) {
		t.Fatalf("default route %+v, want a's, via %s", r, dhRouter(dhLeaseA))
	}
	if err := g.commit(dhText("", "dhcp;", "")); err != nil {
		t.Fatal(err)
	}
	if r, ok := dhRoute(g, "main"); !ok || r.NextHop != dhRouter(dhLeaseB) {
		t.Fatalf("default route %+v after a's lease went, want b's, via %s", r, dhRouter(dhLeaseB))
	}
	if !dhInstalled(g, "") {
		t.Errorf("no default route on the worker:\n%s", strings.Join(g.state(), "\n"))
	}
}

// A commit that removes dhcp withdraws the route and the mirrors when it
// returns, and the client gives the lease back.
func TestDHCPEngineDeleteWithdraws(t *testing.T) {
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	before := g.state()
	if err := g.commit(dhText("dhcp;", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatalf("commit adding dhcp: %v", err)
	}
	vrWait(t, "the default route from the lease", func() bool { _, ok := dhRoute(g, "main"); return ok })
	if err := g.commit(dhText("", "address 10.2.0.1/24;", "")); err != nil {
		t.Fatalf("commit removing dhcp: %v", err)
	}
	if _, ok := dhRoute(g, "main"); ok || dhMirrored(g, "main", vrIfA, dhLeaseA) {
		t.Fatalf("the lease is still in the RIB: %v", g.e.RIB().Candidates("main"))
	}
	if got := g.r.DHCPLeases(); len(got) != 0 {
		t.Fatalf("the runner still holds %v", got)
	}
	acDiff(t, "the worker after the lease went", g.state(), before)
}

// A commit that fails after it started a client stops it again, and the RIB
// has nothing of it.
func TestDHCPEngineFailedCommitUndone(t *testing.T) {
	g := dhBoot(t, dhText("", "address 10.2.0.1/24;", ""))
	if err := g.commit(acBadGeo + dhText("dhcp;", "address 10.2.0.1/24;", "")); err == nil {
		t.Fatal("a commit with a country database that does not exist succeeded")
	}
	if st := g.r.DHCPStatus(); len(st) != 0 {
		t.Fatalf("a client from a failed commit runs: %+v", st)
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := dhRoute(g, "main"); ok || dhMirrored(g, "main", vrIfA, dhLeaseA) {
		t.Fatal("a lease from a failed commit is in the RIB")
	}
}

// A commit that moves an irb unit to another domain gives its lease back with
// the unit's old gateway, and the RIB loses the lease at once: the default
// route through the router of the old domain and the leased subnet do not
// wait for the bell.
func TestDHCPEngineIRBMoveWithdraws(t *testing.T) {
	text := func(bd, cc string) string {
		return `interfaces {
    a { driver afpacket; bridge-domain bd; }
    b { driver afpacket; }
    irb { unit 10 { dhcp; } }
}
bridge-domains { bd { ` + bd + ` mac 02:00:00:00:10:01; } cc { ` + cc + ` mac 02:00:00:00:10:02; } }
routing { table main { } table blue { } }`
	}
	irb10 := config.LogicalIf{Device: config.IRBDevice, VLAN: 10}
	cfg, err := config.Parse("t", text("l3-interface irb.10;", ""))
	if err != nil {
		t.Fatal(err)
	}
	g := dhBoot(t, text("l3-interface irb.10;", ""))
	g.r.BdIDs = map[string]dataplane.BdID{}
	g.r.Exec(func(dp *dataplane.Dataplane) { dp.BdIndex(g.r.CreateBridge("bd")); dp.BdIndex(g.r.CreateBridge("cc")) })
	g.r.SetBridge("a", 0, "bd")
	g.r.SetBridgeIRB(cfg, "bd")
	g.r.SetDHCP(cfg) // as a boot ends: the client starts once the unit is the gateway
	vrWait(t, "the lease of irb.10", func() bool { return dhMirrored(g, "main", irb10, dhLeaseA) })
	if err := g.commit(text("", "l3-interface irb.10;")); err != nil {
		t.Fatalf("commit moving irb.10: %v", err)
	}
	if _, ok := dhRoute(g, "main"); ok || dhMirrored(g, "main", irb10, dhLeaseA) {
		t.Fatalf("the old lease is still in the RIB: %v", g.e.RIB().Candidates("main"))
	}
}

// The source's name is the engine's: no ephemeral source may take it.
func TestDHCPEngineSourceReserved(t *testing.T) {
	g := acBoot(t, dhText("", "", ""))
	if err := g.e.RegisterEphemeral(sourceDHCP, 50, 0); err == nil {
		t.Fatal("an ephemeral source registered as dhcp")
	}
}

// dhLeases is a lease per interface for each address, through its subnet's
// first address.
func dhLeases(addrs map[config.LogicalIf]netip.Prefix) map[config.LogicalIf]dhcp.Lease {
	out := map[config.LogicalIf]dhcp.Lease{}
	for lif, a := range addrs {
		out[lif] = dhcp.Lease{Addr: a, Router: dhRouter(a)}
	}
	return out
}

// dhcpEntries per table: the first name holds the default route, a
// no-default-route interface yields it, and each table has its own.
func TestDHCPEntries(t *testing.T) {
	cfg, err := config.Parse("t", `interfaces {
    a { driver afpacket; dhcp { no-default-route; } }
    b { driver afpacket; dhcp; vlan 100 { dhcp; } }
    c { driver afpacket; table blue; dhcp; }
    d { driver afpacket; }
    e { driver afpacket; vlan 100 { table red; dhcp; } vlan 2 { table red; dhcp; } }
}
routing { table main { } table blue { } table red { } }`)
	if err != nil {
		t.Fatal(err)
	}
	leases := map[config.LogicalIf]netip.Prefix{
		vrIfA:                    netip.MustParsePrefix("192.0.2.10/24"),
		dhIfB:                    netip.MustParsePrefix("198.51.100.10/24"),
		{Device: "b", VLAN: 100}: netip.MustParsePrefix("203.0.113.10/24"),
		{Device: "c"}:            netip.MustParsePrefix("10.9.0.10/24"),
		{Device: "d"}:            netip.MustParsePrefix("10.8.0.10/24"), // not configured
		{Device: "e", VLAN: 100}: netip.MustParsePrefix("10.7.0.10/24"),
		{Device: "e", VLAN: 2}:   netip.MustParsePrefix("10.6.0.10/24"), // e.2 before e.100: VLAN IDs as numbers
	}
	got := map[string]netip.Addr{}
	for _, e := range dhcpEntries(cfg.Effective(), dhLeases(leases)) {
		if e.Source != sourceDHCP || e.Prefix != dhDefault {
			t.Errorf("entry %+v", e)
		}
		if _, dup := got[e.Table]; dup {
			t.Errorf("two default routes in %s", e.Table)
		}
		got[e.Table] = e.NextHop
	}
	want := map[string]netip.Addr{"main": netip.MustParseAddr("198.51.100.1"), "blue": netip.MustParseAddr("10.9.0.1"),
		"red": netip.MustParseAddr("10.6.0.1")}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
