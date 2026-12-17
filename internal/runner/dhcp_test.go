package runner

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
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
	wire  *txRecord // what the workers transmitted: routed packets
	hooks int
	nak   bool // the server refuses every REQUEST
}

// txRecord keeps a copy of every frame the workers transmit (their TxHook).
type txRecord struct {
	mu     sync.Mutex
	frames [][]byte
}

func (x *txRecord) hook(_ dataplane.BufferID, _ *dataplane.PacketBuffer, b []byte) {
	x.mu.Lock()
	x.frames = append(x.frames, append([]byte(nil), b...))
	x.mu.Unlock()
}

// toServer waits (a worker sends an injected packet on its next loop) for
// the frames sent to the server's MAC, and takes everything recorded.
func (x *txRecord) toServer() [][]byte {
	var out [][]byte
	for deadline := time.Now().Add(2 * time.Second); len(out) == 0 && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		for _, f := range x.take() {
			if len(f) >= 6 && [6]byte(f[:6]) == dhcpServerMAC {
				out = append(out, f)
			}
		}
	}
	return out
}

func (x *txRecord) take() [][]byte {
	x.mu.Lock()
	defer x.mu.Unlock()
	f := x.frames
	x.frames = nil
	return f
}

// dhcpServerMAC is the server's MAC, when the rig gives the workers it
// (knowServer): what the routed renewal goes to.
var dhcpServerMAC = [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0xfe}

// knowServer gives every worker the server's MAC, as an answered ARP would.
func (d *dhcpRig) knowServer() {
	ifID := d.r.IfIDs[dhcpEth0]
	d.r.Exec(func(dp *dataplane.Dataplane) { dp.AddNeighborStatic(ifID, be32(dhcpServer), dhcpServerMAC) })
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
	d.wire = &txRecord{}
	d.r = vrrpRunner(t, d.cfg)
	d.r.Exec(func(dp *dataplane.Dataplane) { dp.TxHook = d.wire.hook })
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
			if p, ok := d.r.TxPort(lif.Device); ok && p == s.port && lif.VLAN == s.vlan {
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

// The renewal at T1 is for the server alone: routed, to the server's MAC,
// when the workers know it. Not a broadcast frame.
func TestDHCPRunnerRenewRouted(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.knowServer()
	d.wire.take()
	d.now = d.now.Add(1801 * time.Second) // past T1
	d.r.dhcpTurn(nil)
	if len(d.sent) != 0 {
		t.Fatalf("the renewal went as %d broadcast frames, want it routed", len(d.sent))
	}
	fs := d.wire.toServer()
	if len(fs) != 1 {
		t.Fatalf("%d frames to the server's MAC, want the one renewal", len(fs))
	}
	renew := fs[0]
	if len(renew) < 14+28 || binary.BigEndian.Uint16(renew[12:]) != 0x0800 || renew[14+9] != 17 || binary.BigEndian.Uint16(renew[14+22:]) != 67 {
		t.Fatalf("not a DHCP request: % x", renew)
	}
	if [6]byte(renew[6:12]) != vrrpPortMAC["eth0"] {
		t.Fatalf("renewal frame %x > %x, want port MAC > server MAC", renew[6:12], renew[:6])
	}
	if src, dst := netip.AddrFrom4([4]byte(renew[14+12:])), netip.AddrFrom4([4]byte(renew[14+16:])); src != dhcpLeased.Addr() || dst != dhcpServer {
		t.Fatalf("renewal %s > %s, want %s > %s", src, dst, dhcpLeased.Addr(), dhcpServer)
	}
	m, err := dhcpv4.FromBytes(renew[14+28:])
	if err != nil || m.MessageType() != dhcpv4.MessageTypeRequest {
		t.Fatalf("routed renewal: %v %v", m, err)
	}
}

// With no MAC for the server yet, the renewal waits for ARP, then goes as a
// broadcast frame (which a server on the link takes) after dhcpHoldFor.
func TestDHCPRunnerRenewFallsBackToBroadcast(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.now = d.now.Add(1801 * time.Second) // past T1
	d.r.dhcpTurn(nil)
	if len(d.sent) != 0 || d.r.dhcp.order[0].held == nil {
		t.Fatalf("with ARP pending: %d broadcast frames, held %v; want the renewal held", len(d.sent), d.r.dhcp.order[0].held != nil)
	}
	if w := d.r.dhcpWait(d.now); w > dhcpHoldRetry {
		t.Fatalf("the monitor would sleep %v with a renewal held, want at most %v", w, dhcpHoldRetry)
	}
	d.now = d.now.Add(dhcpHoldFor - time.Millisecond)
	d.r.dhcpTurn(nil)
	if len(d.sent) != 0 {
		t.Fatal("the renewal fell back before dhcpHoldFor")
	}
	d.now = d.now.Add(2 * time.Millisecond)
	d.r.dhcpTurn(nil)
	if sent := d.take(); len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeRequest || d.r.dhcp.order[0].held != nil {
		t.Fatalf("after dhcpHoldFor: %+v, want the renewal as one broadcast frame", sent)
	}
}

// A renewal held for ARP that the server's MAC then answers is routed.
func TestDHCPRunnerRenewHeldThenRouted(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.now = d.now.Add(1801 * time.Second)
	d.r.dhcpTurn(nil)
	d.wire.take()
	d.knowServer()
	d.now = d.now.Add(dhcpHoldRetry)
	d.r.dhcpTurn(nil)
	if len(d.sent) != 0 || d.r.dhcp.order[0].held != nil {
		t.Fatalf("after ARP answered: %d broadcast frames, held %v", len(d.sent), d.r.dhcp.order[0].held != nil)
	}
	if len(d.wire.toServer()) != 1 {
		t.Fatal("the held renewal did not reach the wire")
	}
}

func TestDHCPRunnerNakWithdraws(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.nak = true
	d.now = d.now.Add(1801 * time.Second) // past T1
	d.r.dhcpTurn(nil)
	d.now = d.now.Add(dhcpHoldFor) // no ARP answer: the renewal goes broadcast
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
	// No MAC for the server: a release does not wait, it goes broadcast.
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

// carryTo is the second half of a port restart in the rig: a fresh runner
// for cfg that takes what the old one handed over, as StartCarrying does.
func carryTo(t *testing.T, old *dhcpRig, src string, carry *DHCPCarry) *dhcpRig {
	t.Helper()
	d := &dhcpRig{t: t, now: old.now, wire: &txRecord{}}
	d.cfg = vrrpParse(t, src)
	d.r = vrrpRunner(t, d.cfg)
	d.r.clock = func() time.Time { return d.now }
	d.r.slowTx = func(f []dataplane.RawFrame) { d.sent = append(d.sent, f...) }
	d.r.SetDHCPHook(func() { d.hooks++ })
	d.r.dhcp.carry = carry.clients
	d.r.SetDHCP(d.cfg)
	return d
}

// A port restart keeps the lease: nothing is given back or asked for, and
// the new workers have the address.
func TestDHCPRunnerHandOverKeepsLease(t *testing.T) {
	a := bound(t, dhcpSrc("dhcp;"))
	carry := a.r.DHCPHandOver(a.cfg)
	a.r.Stop()
	if len(a.sent) != 0 {
		t.Fatalf("the old runner sent %d frames handing over, want none", len(a.sent))
	}
	b := carryTo(t, a, dhcpSrc("dhcp;"), carry)
	if len(b.sent) != 0 {
		t.Fatalf("the new runner sent %+v, want nothing: the lease is kept", b.take())
	}
	if l, ok := b.r.DHCPLeases()[dhcpEth0]; !ok || l.Addr != dhcpLeased {
		t.Fatalf("new runner's leases %v, want %s", b.r.DHCPLeases(), dhcpLeased)
	}
	if !b.local("main", dhcpLeased.Addr()) || b.hooks != 1 {
		t.Fatalf("on the new workers: local %v, hooks %d", b.local("main", dhcpLeased.Addr()), b.hooks)
	}
	// It goes on: renews at T1 from the new runner.
	b.now = b.now.Add(1801 * time.Second)
	b.r.dhcpTurn(nil)
	b.now = b.now.Add(dhcpHoldFor)
	b.r.dhcpTurn(nil)
	if !hasMsg(b.take(), dhcpv4.MessageTypeRequest) {
		t.Fatal("the carried client did not renew")
	}
	// A later commit on the new runner does not see the carry again.
	if b.r.dhcp.carry != nil {
		t.Fatal("carry kept after the first SetDHCP")
	}
}

// A client the restart changes or removes gives its lease back; one with
// other options starts again.
func TestDHCPRunnerHandOverChanged(t *testing.T) {
	t.Run("options changed", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		next := dhcpSrc("dhcp { hostname other; }")
		carry := a.r.DHCPHandOver(vrrpParse(t, next))
		if !hasMsg(a.take(), dhcpv4.MessageTypeRelease) {
			t.Fatal("no RELEASE for a client whose options change")
		}
		a.r.Stop()
		b := carryTo(t, a, next, carry)
		if sent := b.take(); len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeDiscover {
			t.Fatalf("new runner sent %+v, want a DISCOVER", sent)
		}
	})
	t.Run("removed", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		next := dhcpSrc("address 192.0.2.7/24;")
		carry := a.r.DHCPHandOver(vrrpParse(t, next))
		if !hasMsg(a.take(), dhcpv4.MessageTypeRelease) || len(carry.clients) != 0 {
			t.Fatal("a removed client was not released")
		}
	})
	t.Run("MAC changed", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		carry := a.r.DHCPHandOver(a.cfg)
		a.r.Stop()
		for _, c := range carry.clients {
			c.ident = "another MAC " + c.opts // as a new runner with another port MAC computes it
		}
		b := carryTo(t, a, dhcpSrc("dhcp;"), carry)
		if sent := b.take(); len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeDiscover {
			t.Fatalf("new runner sent %+v, want a DISCOVER: the old lease belongs to another MAC", sent)
		}
	})
}

// One commit turns the lease into the same address configured statically:
// the address is applied first (it is on the interface already, so nothing
// changes), then the client goes. The address must stay, with the
// connected prefix the configuration gives it.
func TestDHCPRunnerLeaseToStaticSameAddress(t *testing.T) {
	for _, c := range []struct {
		name   string
		static netip.Prefix
	}{
		{"same prefix", dhcpLeased},
		{"longer prefix", netip.MustParsePrefix("192.0.2.10/25")},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := bound(t, dhcpSrc("dhcp;"))
			ifID := d.r.IfIDs[dhcpEth0]
			d.r.Exec(func(dp *dataplane.Dataplane) { d.r.addAddr(dp, ifID, c.static) }) // the address step of the commit
			d.r.SetDHCP(vrrpParse(t, dhcpSrc("address "+c.static.String()+";")))        // then the DHCP step
			if !hasMsg(d.take(), dhcpv4.MessageTypeRelease) {
				t.Fatal("no RELEASE")
			}
			if !d.local("main", dhcpLeased.Addr()) {
				t.Fatal("the static address went with the lease")
			}
			var conn [2]bool
			fib := d.r.FibIDs["main"]
			host := be32(netip.MustParseAddr("192.0.2.20")) // in both /24 and /25
			far := be32(netip.MustParseAddr("192.0.2.200")) // in the /24 only
			d.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
				e := dp.ExplainLookup4(dp.V4FibIndex(fib), host)
				conn[i] = e.Matched && e.Plen == uint8(c.static.Bits())
				if c.static.Bits() == 25 {
					if f := dp.ExplainLookup4(dp.V4FibIndex(fib), far); f.Matched {
						t.Errorf("worker %d: the lease's /24 is still there (/%d)", i, f.Plen)
					}
				}
			})
			if !conn[0] || !conn[1] {
				t.Fatalf("the configured connected %s is not on every worker: %v", c.static.Masked(), conn)
			}
		})
	}
}

// A lease for the network another interface already has connected in the
// same table: that interface keeps it while the lease is held, and after.
func TestDHCPRunnerLeaseClashKeepsLANNetwork(t *testing.T) {
	src := "interfaces {\n" +
		"    eth0 { driver afpacket; dhcp; }\n" +
		"    eth1 { driver afpacket; address 192.0.2.254/24; }\n}\n" +
		"routing { table main { } table blue { } }\n"
	d := newDHCPRig(t, src)
	d.serve()
	if _, ok := d.r.DHCPLeases()[dhcpEth0]; !ok {
		t.Fatal("no lease")
	}
	lan := d.r.IfIDs[config.LogicalIf{Device: "eth1"}]
	host := be32(netip.MustParseAddr("192.0.2.77"))
	onLAN := func(when string) {
		t.Helper()
		fib := d.r.FibIDs["main"]
		d.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			e := dp.ExplainLookup4(dp.V4FibIndex(fib), host)
			if !e.Matched || e.Plen != 24 || e.IfID != lan {
				t.Errorf("%s, worker %d: 192.0.2.77 goes to if %d /%d, want the LAN (if %d) /24", when, i, e.IfID, e.Plen, lan)
			}
		})
	}
	onLAN("with the lease")
	if !d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the leased address is not local")
	}
	d.r.SetDHCP(vrrpParse(t, "interfaces {\n    eth0 { driver afpacket; }\n"+
		"    eth1 { driver afpacket; address 192.0.2.254/24; }\n}\nrouting { table main { } table blue { } }\n"))
	onLAN("after the lease went")
	if d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the leased address stayed")
	}
}
