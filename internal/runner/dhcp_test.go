package runner

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/dhcp"
)

// dhcpRig is a two-worker runner with DHCP clients on it, its clock in the
// test's hands, and a DHCP server on every segment that answers what the
// router sends.
type dhcpRig struct {
	t     *testing.T
	r     *Runner
	cfg   *config.Config
	now   time.Time
	sent  []dataplane.RawFrame
	hooks int
	nak   bool // the server refuses every REQUEST
}

var (
	dhcpServer = netip.MustParseAddr("192.0.2.254")
	dhcpLeased = netip.MustParsePrefix("192.0.2.10/24")
	dhcpEth0   = config.LogicalIf{Device: "eth0"}
)

func dhcpSrc(eth0 string) string {
	return "interfaces {\n" +
		"    eth0 { driver afpacket; " + eth0 + " }\n" +
		"    eth1 { driver afpacket; address 198.51.100.2/24; }\n}\n" +
		"routing { table main { } table blue { } }\n"
}

func newDHCPRig(t *testing.T, src string) *dhcpRig {
	t.Helper()
	d := &dhcpRig{t: t, now: time.Unix(9000, 0)}
	d.cfg = vrrpParse(t, src)
	d.r = vrrpRunner(t, d.cfg)
	d.r.clock = func() time.Time { return d.now }
	d.r.slowTx = func(f []dataplane.RawFrame) { d.sent = append(d.sent, f...) }
	d.r.SetDHCPHook(func() { d.hooks++ })
	d.r.SetDHCP(d.cfg)
	return d
}

// dhcpSent is a frame the router sent, taken apart.
type dhcpSent struct {
	port, vlan uint16
	src        [6]byte
	m          *dhcpv4.DHCPv4
}

func dhcpDecode(t *testing.T, f dataplane.RawFrame) dhcpSent {
	t.Helper()
	s := dhcpSent{port: f.Port}
	d := f.Data
	copy(s.src[:], d[6:12])
	l3 := d[14:]
	if binary.BigEndian.Uint16(d[12:]) == 0x8100 {
		s.vlan = binary.BigEndian.Uint16(d[14:]) & 0x0fff
		l3 = d[18:]
	}
	if l3[9] != 17 || binary.BigEndian.Uint16(l3[20:]) != 68 || binary.BigEndian.Uint16(l3[22:]) != 67 {
		t.Fatalf("the router sent a frame that is no DHCP request: % x", d)
	}
	m, err := dhcpv4.FromBytes(l3[28:])
	if err != nil {
		t.Fatal(err)
	}
	s.m = m
	return s
}

func (d *dhcpRig) take() []dhcpSent {
	var out []dhcpSent
	for _, f := range d.sent {
		out = append(out, dhcpDecode(d.t, f))
	}
	d.sent = nil
	return out
}

// reply is the server's answer to req, as the IPv4 packet the workers hand
// over.
func dhcpReply(req *dhcpv4.DHCPv4, typ dhcpv4.MessageType, yi netip.Prefix) []byte {
	srv := net.IP(dhcpServer.AsSlice())
	mods := []dhcpv4.Modifier{dhcpv4.WithMessageType(typ), dhcpv4.WithServerIP(srv),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(srv))}
	if typ != dhcpv4.MessageTypeNak {
		mods = append(mods, dhcpv4.WithYourIP(net.IP(yi.Addr().AsSlice())), dhcpv4.WithNetmask(net.CIDRMask(yi.Bits(), 32)),
			dhcpv4.WithRouter(net.ParseIP("192.0.2.1")), dhcpv4.WithLeaseTime(3600))
	}
	rep, err := dhcpv4.NewReplyFromRequest(req, mods...)
	if err != nil {
		panic(err)
	}
	msg := rep.ToBytes()
	p := make([]byte, 28+len(msg))
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	s, dst := dhcpServer.As4(), yi.Addr().As4()
	copy(p[12:], s[:])
	copy(p[16:], dst[:])
	binary.BigEndian.PutUint16(p[20:], 67)
	binary.BigEndian.PutUint16(p[22:], 68)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(msg)))
	copy(p[28:], msg)
	return p
}

// step answers what the router sent (into the workers' sink) and takes one
// turn of the monitor. It returns what the router had sent.
func (d *dhcpRig) step() []dhcpSent {
	sent := d.take()
	for _, s := range sent {
		typ := dhcpv4.MessageTypeOffer
		switch s.m.MessageType() {
		case dhcpv4.MessageTypeDiscover:
		case dhcpv4.MessageTypeRequest:
			typ = dhcpv4.MessageTypeAck
			if d.nak {
				typ = dhcpv4.MessageTypeNak
			}
		default:
			continue
		}
		var ifID uint16
		found := false
		for lif, id := range d.r.IfIDs {
			p, ok := d.r.TxPort(lif.Device)
			vlan := lif.VLAN
			if lif.Device == config.IRBDevice { // its frames name the gateway, untagged
				p, ok, vlan = id, true, 0
			}
			if ok && p == s.port && vlan == s.vlan {
				ifID, found = id, true
			}
		}
		if !found {
			d.t.Fatalf("the router sent on port %d vlan %d, no interface of its own", s.port, s.vlan)
		}
		d.r.dhcpRx.DHCPPacket(ifID, dhcpReply(s.m, typ, dhcpLeased))
	}
	var pkts []dhcpPkt
	for len(d.r.dhcpRx) > 0 {
		pkts = append(pkts, <-d.r.dhcpRx)
	}
	d.r.dhcpTurn(pkts)
	return sent
}

// serve steps until the router has nothing more to say.
func (d *dhcpRig) serve() {
	for i := 0; i < 10 && len(d.sent) > 0; i++ {
		d.step()
	}
}

// local reports whether a is a local address in table on every worker (and
// fails when the workers disagree).
func (d *dhcpRig) local(table string, a netip.Addr) bool {
	d.t.Helper()
	var w [2]bool
	fib := d.r.FibIDs[table]
	d.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		e := dp.ExplainLookup4(dp.V4FibIndex(fib), be32(a))
		w[i] = e.Matched && e.Plen == 32
	})
	if w[0] != w[1] {
		d.t.Fatalf("the workers disagree about %s in %s: %v", a, table, w)
	}
	return w[0]
}

func hasMsg(sent []dhcpSent, typ dhcpv4.MessageType) bool {
	for _, s := range sent {
		if s.m.MessageType() == typ {
			return true
		}
	}
	return false
}

func TestDHCPRunnerBinds(t *testing.T) {
	d := newDHCPRig(t, dhcpSrc("dhcp;"))
	sent := d.take()
	if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeDiscover || sent[0].port != 0 ||
		sent[0].vlan != 0 || sent[0].src != vrrpPortMAC["eth0"] {
		t.Fatalf("on start: %+v, want one DISCOVER on eth0 from its MAC", sent)
	}
	d.sent = nil
	d.r.DrainNotices()
	d.r.SetDHCP(d.cfg) // nothing changed: the client goes on as it was
	if len(d.sent) != 0 {
		t.Fatalf("an unchanged configuration sent %d frames", len(d.sent))
	}
	d.r.dhcpRx.DHCPPacket(0, dhcpReply(sent[0].m, dhcpv4.MessageTypeOffer, dhcpLeased))
	d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
	d.serve()
	if !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("the leased address is not local in main")
	}
	if d.hooks != 1 {
		t.Fatalf("hook rung %d times, want 1", d.hooks)
	}
	l, ok := d.r.DHCPLeases()[dhcpEth0]
	if !ok || l.Addr != dhcpLeased || l.Router != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("leases %+v", d.r.DHCPLeases())
	}
	st := d.r.DHCPStatus()
	if len(st) != 1 || st[0].If != dhcpEth0 || st[0].State != dhcp.Bound || !st[0].Bound || st[0].Lease.Addr != dhcpLeased {
		t.Fatalf("status %+v", st)
	}
	var bound bool
	for _, n := range d.r.DrainNotices() {
		if c, ok := n.(DHCPChange); ok && c.To == dhcp.Bound && c.Addr == dhcpLeased && c.If == dhcpEth0 {
			bound = true
		}
	}
	if !bound {
		t.Fatalf("no notice of the binding")
	}
}

func bound(t *testing.T, src string) *dhcpRig {
	t.Helper()
	d := newDHCPRig(t, src)
	d.serve()
	if len(d.r.DHCPLeases()) != 1 {
		t.Fatalf("not bound: %+v", d.r.DHCPStatus())
	}
	return d
}

func TestDHCPRunnerRemoveReleases(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.cfg = vrrpParse(t, dhcpSrc(""))
	d.r.SetDHCP(d.cfg)
	sent := d.take()
	if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeRelease || sent[0].port != 0 {
		t.Fatalf("on removal: %+v, want one RELEASE on eth0", sent)
	}
	if d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("the address stayed")
	}
	if len(d.r.DHCPLeases()) != 0 || len(d.r.DHCPStatus()) != 0 || d.hooks != 2 {
		t.Fatalf("leases %v status %v hooks %d", d.r.DHCPLeases(), d.r.DHCPStatus(), d.hooks)
	}
}

func TestDHCPRunnerKeepsClientOnUnrelatedCommit(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.cfg = vrrpParse(t, "system { hostname r1; }\n"+dhcpSrc("dhcp { hostname cpe; }"))
	d.r.SetDHCP(d.cfg)
	if got := d.step(); len(got) != 2 || got[0].m.MessageType() != dhcpv4.MessageTypeRelease ||
		got[1].m.MessageType() != dhcpv4.MessageTypeDiscover || got[1].m.HostName() != "cpe" {
		t.Fatalf("a changed hostname: %+v, want a RELEASE and a new client's DISCOVER", got)
	}
	d.serve()
	if !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("the new client's lease is not local: %+v", d.r.DHCPStatus())
	}
	before := d.r.dhcp.order[0]
	hooks := d.hooks
	// eth1 changes, and the system hostname, which this client does not use.
	d.cfg = vrrpParse(t, "system { hostname r2; }\n"+
		"interfaces {\n    eth0 { driver afpacket; dhcp { hostname cpe; } }\n"+
		"    eth1 { driver afpacket; address 198.51.100.3/24; }\n}\nrouting { table main { } table blue { } }\n")
	d.r.SetDHCP(d.cfg)
	if len(d.sent) != 0 || d.r.dhcp.order[0] != before || d.hooks != hooks || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("an unrelated commit touched the client: sent %d, same %v, hooks %d", len(d.sent), d.r.dhcp.order[0] == before, d.hooks)
	}
}

func TestDHCPRunnerRebindMovesLease(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.r.Rebind("eth0", 0, "blue", nil)
	if !d.local("blue", dhcpLeased.Addr()) || d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("after the move: in blue %v, in main %v", d.local("blue", dhcpLeased.Addr()), d.local("main", dhcpLeased.Addr()))
	}
	if len(d.r.DHCPLeases()) != 1 || len(d.sent) != 0 {
		t.Fatalf("the move touched the lease")
	}
}

// A bound client on an irb unit follows a change of the unit's table too.
func TestDHCPIRBRebindMovesLease(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.r.SetBridgeIRB(d.cfg, "bd")
	d.serve()
	d.r.Rebind("irb", 10, "blue", nil)
	if !d.local("blue", dhcpLeased.Addr()) || d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("after the move: in blue %v, in main %v", d.local("blue", dhcpLeased.Addr()), d.local("main", dhcpLeased.Addr()))
	}
}

func TestDHCPRunnerNakWithdraws(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.nak = true
	d.now = d.now.Add(1801 * time.Second) // past T1
	d.r.dhcpTurn(nil)
	if !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("renewing dropped the address")
	}
	sent := d.step() // the REQUEST is refused
	if !hasMsg(sent, dhcpv4.MessageTypeRequest) {
		t.Fatalf("no renewal sent: %+v", sent)
	}
	if d.local("main", dhcpLeased.Addr()) || len(d.r.DHCPLeases()) != 0 || d.hooks != 2 {
		t.Fatalf("after the NAK: local %v, leases %v, hooks %d", d.local("main", dhcpLeased.Addr()), d.r.DHCPLeases(), d.hooks)
	}
	if !hasMsg(d.take(), dhcpv4.MessageTypeDiscover) {
		t.Fatalf("no DISCOVER after the NAK")
	}
}

func TestDHCPRunnerStopReleases(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.r.Stop()
	if sent := d.take(); !hasMsg(sent, dhcpv4.MessageTypeRelease) {
		t.Fatalf("on stop: %+v, want a RELEASE", sent)
	}
	d.r.SetDHCP(d.cfg) // a stopped runner starts nothing
	if len(d.sent) != 0 {
		t.Fatalf("a stopped runner sent %d frames", len(d.sent))
	}
}

func TestDHCPRunnerVLANAndBond(t *testing.T) {
	t.Run("vlan", func(t *testing.T) {
		d := newDHCPRig(t, dhcpSrc("vlan 100 { dhcp; }"))
		sent := d.step()
		if len(sent) != 1 || sent[0].vlan != 100 || sent[0].port != 0 || sent[0].src != vrrpPortMAC["eth0"] {
			t.Fatalf("on start: %+v, want a DISCOVER tagged 100 on eth0", sent)
		}
		d.serve()
		if l, ok := d.r.DHCPLeases()[config.LogicalIf{Device: "eth0", VLAN: 100}]; !ok || l.Addr != dhcpLeased {
			t.Fatalf("leases %+v", d.r.DHCPLeases())
		}
	})
	t.Run("bond", func(t *testing.T) {
		d := newDHCPRig(t, "interfaces {\n    eth0 { driver afpacket; }\n    eth1 { driver afpacket; }\n"+
			"    bond0 { bond { member eth0; member eth1; } dhcp; }\n}\nrouting { table main { } }\n")
		b := d.r.bonds["bond0"]
		sent := d.step()
		if len(sent) != 1 || sent[0].vlan != 0 || sent[0].port != b.ifID || sent[0].src != b.mac {
			t.Fatalf("on start: %+v, want a DISCOVER on the bond (%d) from %x", sent, b.ifID, b.mac)
		}
		d.serve()
		if _, ok := d.r.DHCPLeases()[config.LogicalIf{Device: "bond0"}]; !ok || !d.local("main", dhcpLeased.Addr()) {
			t.Fatalf("leases %+v", d.r.DHCPLeases())
		}
	})
}

// Without a test clock the monitor runs on its own: replies wake it.
func TestDHCPRunnerMonitor(t *testing.T) {
	cfg := vrrpParse(t, dhcpSrc("dhcp;"))
	r := vrrpRunner(t, cfg)
	// Raw frames only: dhcpDecode may t.Fatal, which belongs on the test
	// goroutine. A full channel drops rather than blocks, so Stop never waits.
	got := make(chan dataplane.RawFrame, 64)
	r.slowTx = func(fs []dataplane.RawFrame) {
		for _, f := range fs {
			select {
			case got <- dataplane.RawFrame{Port: f.Port, Data: append([]byte(nil), f.Data...)}:
			default:
			}
		}
	}
	r.SetDHCP(cfg)
	next := func(want dhcpv4.MessageType) *dhcpv4.DHCPv4 {
		t.Helper()
		select {
		case f := <-got:
			s := dhcpDecode(t, f)
			if s.m.MessageType() != want {
				t.Fatalf("sent %v, want %v", s.m.MessageType(), want)
			}
			return s.m
		case <-time.After(5 * time.Second):
			t.Fatalf("no %v", want)
		}
		return nil
	}
	r.dhcpRx.DHCPPacket(0, dhcpReply(next(dhcpv4.MessageTypeDiscover), dhcpv4.MessageTypeOffer, dhcpLeased))
	r.dhcpRx.DHCPPacket(0, dhcpReply(next(dhcpv4.MessageTypeRequest), dhcpv4.MessageTypeAck, dhcpLeased))
	for end := time.Now().Add(5 * time.Second); len(r.DHCPLeases()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not bound: %+v", r.DHCPStatus())
		}
	}
	r.Stop()
	next(dhcpv4.MessageTypeRelease)
}

// A client on an irb unit is a client on the gateway of its bridge domain:
// its frames name the gateway, come from the gateway's MAC and go into the
// domain untagged. Two domains, bd and cc, and the unit on one of them.
func newDHCPIRBRig(t *testing.T, cfg *config.Config) *dhcpRig {
	t.Helper()
	d := &dhcpRig{t: t, now: time.Unix(9000, 0), cfg: cfg, r: irbRunner(t)}
	d.r.BdIDs["cc"] = 2
	d.r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(2) })
	d.r.clock = func() time.Time { return d.now }
	d.r.slowTx = func(f []dataplane.RawFrame) { d.sent = append(d.sent, f...) }
	d.r.SetDHCPHook(func() { d.hooks++ })
	return d
}

func dhcpIRBCfg(t *testing.T, bd, cc string) *config.Config {
	t.Helper()
	return vrrpIRBParse(t, `interfaces {
		lan { driver afpacket; bridge-domain bd; }
		wan { driver afpacket; bridge-domain cc; }
		irb { unit 10 { dhcp; } }
	}
	bridge-domains { bd { `+bd+` mac `+irbMAC1+`; } cc { `+cc+` mac `+irbMAC2+`; } }`)
}

var dhcpIRB10 = config.LogicalIf{Device: config.IRBDevice, VLAN: 10}

func (d *dhcpRig) gateway(bd dataplane.BdID) (at uint16, ok bool) {
	d.r.execWorker0(func(dp *dataplane.Dataplane) { at, ok = dp.BVIFor(bd) })
	return at, ok
}

func TestDHCPIRBClient(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.r.SetBridgeIRB(d.cfg, "bd")
	gw, _ := d.gateway(1)
	mac, _ := d.r.BVIMAC(d.cfg, "irb.10")
	sent := d.take()
	if len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeDiscover || sent[0].port != gw ||
		sent[0].vlan != 0 || sent[0].src != mac {
		t.Fatalf("bound: %+v, want one untagged DISCOVER on the gateway (%d) from %x", sent, gw, mac)
	}
	if st := d.r.DHCPStatus(); len(st) != 1 || st[0].If != dhcpIRB10 || dhcpName(st[0].If) != "irb.10" {
		t.Fatalf("status %+v", st)
	}
	d.sent = nil
	d.r.SetDHCP(d.cfg) // the commit's own reconcile, after the domain's
	if len(d.sent) != 0 {
		t.Fatalf("an unchanged configuration sent %d frames", len(d.sent))
	}
	d.r.dhcpRx.DHCPPacket(gw, dhcpReply(sent[0].m, dhcpv4.MessageTypeOffer, dhcpLeased))
	d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
	d.serve()
	if _, ok := d.r.DHCPLeases()[dhcpIRB10]; !ok || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("not bound: %+v", d.r.DHCPStatus())
	}
}

// Until the unit is the gateway of the domain the configuration gives it,
// it has no client: started there it would ask on no LAN. The domain's own
// change starts it.
func TestDHCPIRBWaitsForDomain(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.r.SetDHCP(d.cfg)
	if st := d.r.DHCPStatus(); len(st) != 0 || len(d.sent) != 0 {
		t.Fatalf("before its domain: status %+v, %d frames", st, len(d.sent))
	}
	d.r.SetBridgeIRB(d.cfg, "bd")
	if st := d.r.DHCPStatus(); len(st) != 1 || st[0].If != dhcpIRB10 || !hasMsg(d.take(), dhcpv4.MessageTypeDiscover) {
		t.Fatalf("on its domain: status %+v", st)
	}
}

// A commit that moves the unit to another domain changes nothing in the
// unit's own configuration: the client follows the move all the same. Its
// lease goes back into the domain it leaves, while the gateway is still
// there to send it, and it asks again on the one it goes to.
func TestDHCPIRBMovesDomain(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.r.SetBridgeIRB(d.cfg, "bd")
	d.serve()
	if len(d.r.DHCPLeases()) != 1 {
		t.Fatalf("not bound: %+v", d.r.DHCPStatus())
	}
	old, _ := d.gateway(1)
	var into []bool // whether the gateway a frame names was in its domain
	d.r.slowTx = func(f []dataplane.RawFrame) {
		for _, x := range f {
			b1, ok1 := d.gateway(1)
			b2, ok2 := d.gateway(2)
			into = append(into, (ok1 && b1 == x.Port) || (ok2 && b2 == x.Port))
		}
		d.sent = append(d.sent, f...)
	}
	d.cfg = dhcpIRBCfg(t, "", "l3-interface irb.10;")
	d.r.SetBridgeIRB(d.cfg, "bd")
	d.r.SetBridgeIRB(d.cfg, "cc")
	now, _ := d.gateway(2)
	sent := d.take()
	if len(sent) != 2 || sent[0].m.MessageType() != dhcpv4.MessageTypeRelease || sent[0].port != old ||
		sent[1].m.MessageType() != dhcpv4.MessageTypeDiscover || sent[1].port != now || now == old {
		t.Fatalf("moved: %+v, want a RELEASE on %d then a DISCOVER on %d", sent, old, now)
	}
	if !into[0] || !into[1] {
		t.Fatalf("a frame named a gateway out of its domain: %v", into)
	}
	if d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the old lease stayed")
	}
	d.sent = d.sent[:0]
	d.r.dhcpRx.DHCPPacket(now, dhcpReply(sent[1].m, dhcpv4.MessageTypeOffer, dhcpLeased))
	d.r.dhcpTurn([]dhcpPkt{<-d.r.dhcpRx})
	d.serve()
	if _, ok := d.r.DHCPLeases()[dhcpIRB10]; !ok || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("not bound on cc: %+v", d.r.DHCPStatus())
	}
}
