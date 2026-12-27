package runner

import (
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"strings"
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
	nak   bool         // the server refuses every REQUEST
	lease netip.Prefix // what the server gives; zero is dhcpLeased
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

// toServerWithin is what reached the server's MAC within d, waiting all of
// it: for a test that wants none.
func (x *txRecord) toServerWithin(d time.Duration) [][]byte {
	time.Sleep(d)
	var out [][]byte
	for _, f := range x.take() {
		if len(f) >= 6 && [6]byte(f[:6]) == dhcpServerMAC {
			out = append(out, f)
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

// offered is the address the fake server gives.
func (d *dhcpRig) offered() netip.Prefix {
	if d.lease.IsValid() {
		return d.lease
	}
	return dhcpLeased
}

func newDHCPRig(t *testing.T, src string) *dhcpRig { return newDHCPRigF(t, src, nil) }

// newDHCPRigF is newDHCPRig with features in the workers' IPv4 graph.
func newDHCPRigF(t *testing.T, src string, feats []dataplane.Feature) *dhcpRig {
	t.Helper()
	d := &dhcpRig{t: t, now: time.Unix(9000, 0)}
	d.cfg = vrrpParse(t, src)
	d.wire = &txRecord{}
	d.r = vrrpRunnerF(t, d.cfg, feats)
	d.r.Exec(func(dp *dataplane.Dataplane) { dp.TxHook = d.wire.hook })
	d.r.clock = func() time.Time { return d.now }
	d.r.slowTx = func(f []dataplane.RawFrame) { d.sent = append(d.sent, f...) }
	d.r.SetDHCPHook(func() { d.hooks++ })
	d.r.SetDHCP(d.cfg)
	return d
}

// toServer takes the frames the runner sent to the server's MAC out of
// sent: a renewal or a RELEASE for the server alone, which the runner frames
// itself for the next hop on the client's own port. What is left in sent is
// the broadcasts.
func (d *dhcpRig) toServer() []dataplane.RawFrame {
	var out, rest []dataplane.RawFrame
	for _, f := range d.sent {
		if [6]byte(f.Data[:6]) == dhcpServerMAC {
			out = append(out, f)
		} else {
			rest = append(rest, f)
		}
	}
	d.sent = rest
	return out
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
		d.r.dhcpRx.DHCPPacket(ifID, dhcpReply(s.m, typ, d.offered()))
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

// A table move takes the lease out of the old table with the interface's
// other addresses, and the SetDHCP at the end of the commit puts it in the
// new one: the rule that says whether it is used is the new table's.
func TestDHCPRunnerRebindMovesLease(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.r.Rebind("eth0", 0, "blue", nil)
	if d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the lease stayed in main")
	}
	d.r.SetDHCP(vrrpParse(t, dhcpSrc("table blue; dhcp;")))
	if !d.local("blue", dhcpLeased.Addr()) || d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("after the move: in blue %v, in main %v", d.local("blue", dhcpLeased.Addr()), d.local("main", dhcpLeased.Addr()))
	}
	if len(d.r.DHCPLeases()) != 1 || len(d.sent) != 0 {
		t.Fatalf("the move touched the lease: %d leases, %d frames", len(d.r.DHCPLeases()), len(d.sent))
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
	fs := d.toServer()
	if len(d.sent) != 0 {
		t.Fatalf("the renewal went as %d broadcast frames, want it routed", len(d.sent))
	}
	if len(fs) != 1 || fs[0].Port != 0 {
		t.Fatalf("%d frames to the server's MAC, want the one renewal, on eth0's port", len(fs))
	}
	if n := len(d.wire.toServerWithin(50 * time.Millisecond)); n != 0 {
		t.Fatalf("the workers sent %d more: the renewal is the runner's frame alone", n)
	}
	renew := fs[0].Data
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
	fs := d.toServer()
	if len(d.sent) != 0 || d.r.dhcp.order[0].held != nil {
		t.Fatalf("after ARP answered: %d broadcast frames, held %v", len(d.sent), d.r.dhcp.order[0].held != nil)
	}
	if len(fs) != 1 {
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
// for src that takes what the old one handed over, as StartCarrying does.
func carryTo(t *testing.T, old *dhcpRig, src string, carry *DHCPCarry) *dhcpRig {
	t.Helper()
	d := &dhcpRig{t: t, now: old.now, wire: &txRecord{}}
	d.cfg = vrrpParse(t, src)
	d.r = vrrpRunner(t, d.cfg)
	d.r.Exec(func(dp *dataplane.Dataplane) { dp.TxHook = d.wire.hook })
	d.r.clock = func() time.Time { return d.now }
	d.r.slowTx = func(f []dataplane.RawFrame) { d.sent = append(d.sent, f...) }
	d.r.SetDHCPHook(func() { d.hooks++ })
	d.r.dhcp.carry, d.r.dhcp.late = carry.clients, carry.pending
	d.r.SetDHCP(d.cfg)
	return d
}

// A port restart keeps the lease: nothing is given back or asked for, and
// the new workers have the address.
func TestDHCPRunnerHandOverKeepsLease(t *testing.T) {
	a := bound(t, dhcpSrc("dhcp;"))
	carry := a.r.DHCPHandOver()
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
	if b.r.dhcp.carry != nil {
		t.Fatal("carry kept after the first SetDHCP")
	}
}

// What a restart changes about a client is decided by the runner that starts:
// nothing is given back before it has. Then a client whose options or MAC
// changed gives its lease back, from the new runner's port, and starts again;
// and if the restart fails, the runner restored with the old configuration
// takes every client back as it was.
func TestDHCPRunnerHandOverChanged(t *testing.T) {
	t.Run("options changed", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		a.knowServer()
		next := dhcpSrc("dhcp { hostname other; }")
		carry := a.r.DHCPHandOver()
		a.r.Stop()
		if len(a.sent) != 0 {
			t.Fatalf("the old runner sent %+v before the new one started", a.take())
		}
		b := carryTo(t, a, next, carry)
		if len(b.sent) != 2 || [6]byte(b.sent[0].Data[:6]) != dhcpServerMAC {
			t.Fatalf("the old lease's RELEASE did not go to the next hop the old runner had: %d frames", len(b.sent))
		}
		sent := b.take()
		if len(sent) != 2 || sent[0].m.MessageType() != dhcpv4.MessageTypeRelease || sent[1].m.MessageType() != dhcpv4.MessageTypeDiscover ||
			sent[1].m.HostName() != "other" {
			t.Fatalf("new runner sent %+v, want the old lease's RELEASE and a DISCOVER with the new hostname", sent)
		}
	})
	t.Run("MAC changed", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		carry := a.r.DHCPHandOver()
		a.r.Stop()
		for _, c := range carry.clients {
			c.id.mac = [6]byte{2, 0, 0, 0, 0, 0x77} // the port it ran on had this MAC
		}
		b := carryTo(t, a, dhcpSrc("dhcp;"), carry)
		sent := b.take()
		if len(sent) != 2 || sent[0].m.MessageType() != dhcpv4.MessageTypeRelease || sent[1].m.MessageType() != dhcpv4.MessageTypeDiscover {
			t.Fatalf("new runner sent %+v, want the old lease's RELEASE and a DISCOVER", sent)
		}
	})
	t.Run("dhcp removed", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		a.knowServer()
		next := dhcpSrc("address 198.18.0.1/24;")
		carry := a.r.DHCPHandOver()
		a.r.Stop()
		if len(a.sent) != 0 {
			t.Fatalf("the old runner sent %+v before the new one started", a.take())
		}
		b := carryTo(t, a, next, carry)
		if len(b.sent) != 1 || [6]byte(b.sent[0].Data[:6]) != dhcpServerMAC {
			t.Fatalf("new runner sent %d frames; want the RELEASE, to the next hop the old runner had (%x)", len(b.sent), dhcpServerMAC)
		}
		if sent := b.take(); sent[0].m.MessageType() != dhcpv4.MessageTypeRelease {
			t.Fatalf("sent %+v", sent)
		}
	})
	t.Run("dhcp removed, restart failed", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		carry := a.r.DHCPHandOver()
		a.r.Stop()
		b := carryTo(t, a, dhcpSrc("dhcp;"), carry)
		if len(b.sent) != 0 || !b.local("main", dhcpLeased.Addr()) {
			t.Fatalf("restored: sent %d frames, local %v; want the lease as it was", len(b.sent), b.local("main", dhcpLeased.Addr()))
		}
	})
	t.Run("restart failed, old configuration restored", func(t *testing.T) {
		a := bound(t, dhcpSrc("dhcp;"))
		carry := a.r.DHCPHandOver()
		a.r.Stop()
		// The candidate's runner never started; the old configuration's does.
		b := carryTo(t, a, dhcpSrc("dhcp;"), carry)
		if len(b.sent) != 0 {
			t.Fatalf("the restored runner sent %+v, want nothing", b.take())
		}
		if l, ok := b.r.DHCPLeases()[dhcpEth0]; !ok || l.Addr != dhcpLeased || !b.local("main", dhcpLeased.Addr()) {
			t.Fatalf("restored: leases %v local %v", b.r.DHCPLeases(), b.local("main", dhcpLeased.Addr()))
		}
	})
}

// A renewal that waits for ARP when the ports restart is carried, and sent
// by the new runner once its next hop answers.
func TestDHCPRunnerHandOverCarriesHeldRenewal(t *testing.T) {
	a := bound(t, dhcpSrc("dhcp;"))
	a.now = a.now.Add(1801 * time.Second)
	a.r.dhcpTurn(nil)
	if a.r.dhcp.order[0].held == nil {
		t.Fatal("no renewal held")
	}
	carry := a.r.DHCPHandOver()
	a.r.Stop()
	b := carryTo(t, a, dhcpSrc("dhcp;"), carry)
	if b.r.dhcp.order[0].held == nil {
		t.Fatal("the held renewal was not carried")
	}
	b.knowServer()
	b.now = b.now.Add(dhcpHoldRetry)
	b.r.dhcpTurn(nil)
	if len(b.toServer()) != 1 || len(b.sent) != 0 {
		t.Fatalf("the carried renewal did not reach the server: %d broadcast frames", len(b.sent))
	}
}

// A held renewal is the client's only while it renews the lease it speaks
// for: rebinding makes it stale, and it is not sent after that.
func TestDHCPRunnerHeldRenewalGoesStale(t *testing.T) {
	d := bound(t, dhcpSrc("dhcp;"))
	d.now = d.now.Add(1801 * time.Second)
	d.r.dhcpTurn(nil)
	if d.r.dhcp.order[0].held == nil {
		t.Fatal("no renewal held")
	}
	d.now = d.now.Add(1350 * time.Second) // past T2 (52.5 min)
	d.r.dhcpTurn(nil)
	sent := d.take()
	if d.r.dhcp.order[0].held != nil || len(sent) != 1 || sent[0].m.MessageType() != dhcpv4.MessageTypeRequest {
		t.Fatalf("at T2: held %v, sent %+v; want the held renewal dropped and one rebinding REQUEST",
			d.r.dhcp.order[0].held != nil, sent)
	}
	d.knowServer()
	d.now = d.now.Add(dhcpHoldRetry)
	d.r.dhcpTurn(nil)
	if n := len(d.toServer()) + len(d.wire.toServerWithin(100*time.Millisecond)); n != 0 {
		t.Fatalf("%d stale renewals reached the server after rebinding began", n)
	}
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

// clashSrc is the rig with eth1 configured: eth0 leases 192.0.2.10/24 with
// router 192.0.2.1 from the rig's server.
func clashSrc(eth1 string) string {
	return "interfaces {\n" +
		"    eth0 { driver afpacket; dhcp; }\n" +
		"    eth1 { driver afpacket; " + eth1 + " }\n}\n" +
		"routing { table main { } table blue { } }\n"
}

// lookup is where each worker sends dst in table main: the interface and the
// prefix length of the route. It fails when the workers disagree.
func (d *dhcpRig) lookup(dst string) (uint16, uint8) {
	d.t.Helper()
	var ifs [2]uint16
	var plens [2]uint8
	fib := d.r.FibIDs["main"]
	d.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		e := dp.ExplainLookup4(dp.V4FibIndex(fib), be32(netip.MustParseAddr(dst)))
		ifs[i], plens[i] = e.IfID, e.Plen
	})
	if ifs[0] != ifs[1] || plens[0] != plens[1] {
		d.t.Fatalf("the workers disagree about %s: %v %v", dst, ifs, plens)
	}
	return ifs[0], plens[0]
}

// A lease that collides with what the router has in its table is held and
// not used: no address, no network, no default route; the other interface
// keeps what is its own while the lease is held and after. A lease wider than
// another interface's network is used, and that network stays more specific.
func TestDHCPRunnerLeaseCollision(t *testing.T) {
	for _, c := range []struct {
		name, eth1 string
		used       bool
		why        string
	}{
		{"same network", "address 192.0.2.253/24;", false, "192.0.2.0/24 is the network of eth1"},
		{"the LAN's own address", "address 192.0.2.10/24;", false, "is an address of eth1"},
		{"inside a wider LAN", "address 192.0.0.1/22;", false, "inside 192.0.0.0/22 on eth1"},
		{"router inside a narrower LAN", "address 192.0.2.2/30;", false, "router 192.0.2.1 is inside 192.0.2.0/30"},
		{"wider than a LAN", "address 192.0.2.193/26;", true, ""},
		{"another table", "table blue; address 192.0.2.253/24;", true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDHCPRig(t, clashSrc(c.eth1))
			d.serve()
			st := d.r.DHCPStatus()
			if len(st) != 1 || !st[0].Bound {
				t.Fatalf("not bound: %+v", st)
			}
			lan := d.r.IfIDs[config.LogicalIf{Device: "eth1"}]
			_, used := d.r.DHCPLeases()[dhcpEth0]
			if used != c.used || (st[0].Unused == "") != c.used || !strings.Contains(st[0].Unused, c.why) {
				t.Fatalf("used %v, unused %q; want used %v, a reason with %q", used, st[0].Unused, c.used, c.why)
			}
			if !c.used {
				if d.local("main", dhcpLeased.Addr()) && c.eth1 != "address 192.0.2.10/24;" {
					t.Fatal("the leased address is local although the lease is not used")
				}
				if ifID, _ := d.lookup("192.0.2.3"); ifID == d.r.IfIDs[dhcpEth0] {
					t.Fatal("the leased network was installed on eth0")
				}
			}
			if c.name == "wider than a LAN" {
				if ifID, plen := d.lookup("192.0.2.200"); ifID != lan || plen != 26 {
					t.Fatalf("192.0.2.200 goes to if %d /%d, want the LAN's /26", ifID, plen)
				}
				if ifID, plen := d.lookup("192.0.2.100"); ifID != d.r.IfIDs[dhcpEth0] || plen != 24 {
					t.Fatalf("192.0.2.100 goes to if %d /%d, want the lease's /24", ifID, plen)
				}
			}
			if c.name == "the LAN's own address" {
				// The address stays the LAN's: local, and owned by eth1.
				if !d.local("main", dhcpLeased.Addr()) {
					t.Fatal("the LAN's own address is gone")
				}
				if ifID, _ := d.lookup("192.0.2.10"); ifID != lan {
					t.Fatalf("192.0.2.10 is local on if %d, want the LAN's (if %d)", ifID, lan)
				}
			}
		})
	}
}

// The rule is checked again when the configuration changes: a lease held for
// a LAN that moves off its range comes into use, and goes out of use when a
// LAN takes the range back, without the server being asked anything.
func TestDHCPRunnerLeaseCollisionFollowsConfig(t *testing.T) {
	d := newDHCPRig(t, clashSrc("address 192.0.2.253/24;"))
	d.serve()
	if len(d.r.DHCPLeases()) != 0 {
		t.Fatal("the colliding lease is used")
	}
	lan := d.r.IfIDs[config.LogicalIf{Device: "eth1"}]
	wan := d.r.IfIDs[dhcpEth0]
	// The commit moves the LAN: its address step, then the SetDHCP at the end.
	d.r.Exec(func(dp *dataplane.Dataplane) {
		d.r.delAddr(dp, lan, netip.MustParsePrefix("192.0.2.253/24"), nil)
		d.r.addAddr(dp, lan, netip.MustParsePrefix("10.9.0.1/24"))
	})
	d.r.SetDHCP(vrrpParse(t, clashSrc("address 10.9.0.1/24;")))
	if l, ok := d.r.DHCPLeases()[dhcpEth0]; !ok || l.Addr != dhcpLeased || !d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("after the LAN moved off: leases %v", d.r.DHCPLeases())
	}
	if ifID, plen := d.lookup("192.0.2.3"); ifID != wan || plen != 24 {
		t.Fatalf("192.0.2.3 goes to if %d /%d, want the lease's /24 on eth0", ifID, plen)
	}
	// And back: the LAN takes the range again.
	d.r.Exec(func(dp *dataplane.Dataplane) { d.r.addAddr(dp, lan, netip.MustParsePrefix("192.0.2.253/24")) })
	d.r.SetDHCP(vrrpParse(t, clashSrc("address 10.9.0.1/24; address 192.0.2.253/24;")))
	if len(d.r.DHCPLeases()) != 0 || d.local("main", dhcpLeased.Addr()) {
		t.Fatal("the lease is still used with the LAN back on its range")
	}
	if ifID, plen := d.lookup("192.0.2.3"); ifID != lan || plen != 24 {
		t.Fatalf("192.0.2.3 goes to if %d /%d, want the LAN's /24", ifID, plen)
	}
	if len(d.sent) != 0 {
		t.Fatalf("the server was asked %d times", len(d.sent))
	}
}

// Every field of dhcp.Options but the MAC and Rand says who a client is, so
// each must be in dhcpOpts: one left out would let a change of it pass as the
// same client across a commit or a port restart.
func TestDHCPOptsCoversOptions(t *testing.T) {
	opts := reflect.TypeOf(dhcp.Options{}).NumField() - 2 // MAC, Rand
	if got := reflect.TypeOf(dhcpOpts{}).NumField(); got != opts {
		t.Fatalf("dhcp.Options has %d identity fields, dhcpOpts %d: add the new option to dhcpOpts and dhcpOptions", opts, got)
	}
}

// twoWANs is two clients that get the same lease from the rig's server, as
// two modems handing out one range would: eth1 binds first and uses it; eth0
// binds after, and holds its lease unused.
func twoWANs(t *testing.T) *dhcpRig {
	t.Helper()
	d := newDHCPRig(t, clashSrc("dhcp;"))
	d.serve()
	if _, ok := d.r.DHCPLeases()[config.LogicalIf{Device: "eth1"}]; !ok {
		t.Fatalf("eth1 not bound: %+v", d.r.DHCPStatus())
	}
	return d
}

func clashSrcOnlyEth1() string {
	return "interfaces {\n    eth0 { driver afpacket; }\n    eth1 { driver afpacket; dhcp; }\n}\n" +
		"routing { table main { } table blue { } }\n"
}

// Of two clients whose leases collide, the one using its lease keeps it
// across a port restart, whatever the order the new runner meets them in.
func TestDHCPRunnerCollisionOwnerKeepsItAcrossRestart(t *testing.T) {
	d := newDHCPRig(t, clashSrcOnlyEth1())
	d.serve()
	d.cfg = vrrpParse(t, clashSrc("dhcp;"))
	d.r.SetDHCP(d.cfg)
	d.serve()
	used := func(r *Runner) []string {
		var out []string
		for lif := range r.DHCPLeases() {
			out = append(out, lif.Device)
		}
		return out
	}
	if u := used(d.r); len(u) != 1 || u[0] != "eth1" {
		t.Fatalf("before: in use %v, want eth1", u)
	}
	carry := d.r.DHCPHandOver()
	d.r.Stop()
	b := carryTo(t, d, clashSrc("dhcp;"), carry)
	if u := used(b.r); len(u) != 1 || u[0] != "eth1" {
		t.Fatalf("after the restart: in use %v, want eth1 still; status %+v", u, b.r.DHCPStatus())
	}
}

// A lease that is not in use is given back on its own link: its RELEASE is not
// routed, for the table's route to its server is another interface's.
func TestDHCPRunnerUnusedLeaseReleasesOnItsOwnPort(t *testing.T) {
	d := newDHCPRig(t, clashSrcOnlyEth1())
	d.serve()
	d.cfg = vrrpParse(t, clashSrc("dhcp;"))
	d.r.SetDHCP(d.cfg)
	d.serve()
	if _, ok := d.r.DHCPLeases()[dhcpEth0]; ok {
		t.Fatal("eth0's lease is used")
	}
	d.r.Exec(func(dp *dataplane.Dataplane) {
		dp.AddNeighborStatic(d.r.IfIDs[config.LogicalIf{Device: "eth1"}], be32(dhcpServer), dhcpServerMAC)
	})
	d.wire.take()
	d.r.SetDHCP(vrrpParse(t, clashSrcOnlyEth1()))
	if len(d.sent) != 1 || d.sent[0].Port != 0 || [6]byte(d.sent[0].Data[:6]) != [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} {
		t.Fatalf("eth0's RELEASE: %d frames; want one broadcast frame on eth0's port", len(d.sent))
	}
	if n := len(d.wire.toServerWithin(200 * time.Millisecond)); n != 0 {
		t.Fatalf("%d frames were routed to the server out of eth1", n)
	}
}

// The undo of a failed commit puts back what an address step of it took from
// a lease in use: its network, and its address when the step had that too.
func TestDHCPRunnerReassertAfterUndo(t *testing.T) {
	for _, step := range []netip.Prefix{netip.MustParsePrefix("192.0.2.253/24"), dhcpLeased} {
		t.Run(step.String(), func(t *testing.T) {
			d := bound(t, dhcpSrc("dhcp;"))
			wan := d.r.IfIDs[dhcpEth0]
			lan := d.r.IfIDs[config.LogicalIf{Device: "eth1"}]
			d.r.Exec(func(dp *dataplane.Dataplane) { d.r.addAddr(dp, lan, step) })      // the step
			d.r.Exec(func(dp *dataplane.Dataplane) { d.r.delAddr(dp, lan, step, nil) }) // its undo
			d.r.DHCPReassert()
			if ifID, plen := d.lookup("192.0.2.3"); ifID != wan || plen != 24 {
				t.Fatalf("192.0.2.3 goes to if %d /%d, want the lease's /24 on eth0", ifID, plen)
			}
			if !d.local("main", dhcpLeased.Addr()) {
				t.Fatal("the leased address is not local")
			}
			if ifID, _ := d.lookup(dhcpLeased.Addr().String()); ifID != wan {
				t.Fatalf("the leased address is local on if %d, want eth0", ifID)
			}
		})
	}
}

// A bound client on an irb unit follows a change of the unit's table too.
func TestDHCPIRBRebindMovesLease(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.irbCommit("bd")
	d.serve()
	d.r.Rebind("irb", 10, "blue", nil)
	// The commit that moved it ends: the lease is written in the new table
	// only then.
	d.cfg.Interfaces[config.IRBDevice].VLANs[10].Table = "blue"
	d.r.SetDHCP(d.cfg)
	if !d.local("blue", dhcpLeased.Addr()) || d.local("main", dhcpLeased.Addr()) {
		t.Fatalf("after the move: in blue %v, in main %v", d.local("blue", dhcpLeased.Addr()), d.local("main", dhcpLeased.Addr()))
	}
}

// A client on an irb unit is a client on the gateway of its bridge domain:
// its frames name the gateway, come from the gateway's MAC and go into the
// domain untagged. Two domains, bd and cc, and the unit on one of them.
func newDHCPIRBRig(t *testing.T, cfg *config.Config) *dhcpRig {
	t.Helper()
	d := &dhcpRig{t: t, now: time.Unix(9000, 0), cfg: cfg, r: irbRunner(t)}
	d.r.BdIDs["cc"] = 2
	d.r.Ports = map[string]uint16{"lan": portLan, "wan": portWan, "lan2": portLan2}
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

// irbCommit is a commit that changes the gateway of the named domains: their
// KindIRB steps, then the SetDHCP that ends every commit (engine applyAll).
func (d *dhcpRig) irbCommit(names ...string) {
	for _, n := range names {
		d.r.SetBridgeIRB(d.cfg, n)
	}
	d.r.SetDHCP(d.cfg)
}

func (d *dhcpRig) gateway(bd dataplane.BdID) (at uint16, ok bool) {
	d.r.execWorker0(func(dp *dataplane.Dataplane) { at, ok = dp.BVIFor(bd) })
	return at, ok
}

func TestDHCPIRBClient(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.irbCommit("bd")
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
	d.r.SetDHCP(d.cfg) // another commit that changes nothing of it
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
// it has no client: started there it would ask on no LAN. The commit that
// makes it the gateway starts it, when it ends.
func TestDHCPIRBWaitsForDomain(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.r.SetDHCP(d.cfg)
	if st := d.r.DHCPStatus(); len(st) != 0 || len(d.sent) != 0 {
		t.Fatalf("before its domain: status %+v, %d frames", st, len(d.sent))
	}
	d.r.SetBridgeIRB(d.cfg, "bd")
	if st := d.r.DHCPStatus(); len(st) != 0 || len(d.sent) != 0 {
		t.Fatalf("before the commit ends: status %+v, %d frames", st, len(d.sent))
	}
	d.r.SetDHCP(d.cfg)
	if st := d.r.DHCPStatus(); len(st) != 1 || st[0].If != dhcpIRB10 || !hasMsg(d.take(), dhcpv4.MessageTypeDiscover) {
		t.Fatalf("on its domain: status %+v", st)
	}
}

// A commit that moves the unit to another domain changes nothing in the
// unit's own configuration: the client follows the move all the same. Its
// address comes off the gateway with the move, and its lease goes back when
// the commit ends, out of the port of the domain it had (the gateway is out
// of that domain by then). Then it asks again on the domain it went to.
func TestDHCPIRBMovesDomain(t *testing.T) {
	d := newDHCPIRBRig(t, dhcpIRBCfg(t, "l3-interface irb.10;", ""))
	d.irbCommit("bd")
	d.serve()
	if len(d.r.DHCPLeases()) != 1 {
		t.Fatalf("not bound: %+v", d.r.DHCPStatus())
	}
	old, _ := d.gateway(1)
	d.cfg = dhcpIRBCfg(t, "", "l3-interface irb.10;")
	d.r.SetBridgeIRB(d.cfg, "bd")
	d.r.SetBridgeIRB(d.cfg, "cc")
	if d.local("main", dhcpLeased.Addr()) || len(d.r.DHCPLeases()) != 0 || len(d.sent) != 0 {
		t.Fatalf("before the commit ends: the address is still on the old gateway (%v), or %d frames",
			d.local("main", dhcpLeased.Addr()), len(d.sent))
	}
	d.r.SetDHCP(d.cfg)
	now, _ := d.gateway(2)
	sent := d.take()
	if len(sent) != 2 || sent[0].m.MessageType() != dhcpv4.MessageTypeRelease || sent[0].port != portLan ||
		sent[1].m.MessageType() != dhcpv4.MessageTypeDiscover || sent[1].port != now || now == old {
		t.Fatalf("moved: %+v, want a RELEASE on lan (%d) then a DISCOVER on %d", sent, portLan, now)
	}
	if _, ok := d.gateway(1); ok {
		t.Fatal("bd still has a gateway")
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
