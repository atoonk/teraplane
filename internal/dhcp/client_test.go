package dhcp

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

var (
	mac    = [6]byte{2, 0, 0, 0, 0, 1}
	server = netip.MustParseAddr("192.0.2.254")
	t0     = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

func newClient(vlan uint16) *Client {
	return New(Options{MAC: mac, VLAN: vlan, ClientID: []byte{1, 2, 3}, Hostname: "r1", VendorClass: "teraplane",
		Rand: func() uint32 { return 1000 }}) // xid 1000, jitter 0
}

// sent parses a frame the client queued: the DHCP message, and the IPv4
// source and destination.
func sent(t *testing.T, f []byte) (*dhcpv4.DHCPv4, netip.Addr, netip.Addr) {
	t.Helper()
	if f[12] == 0x81 {
		f = append(f[:12:12], f[16:]...)
	}
	ip := f[14:]
	if ip[0] != 0x45 || fold(checksum(0, ip[:20])) != 0 {
		t.Fatalf("bad IPv4 header % x", ip[:20])
	}
	pl, err := udpPayload(append([]byte(nil), swapPorts(ip)...))
	if err != nil {
		t.Fatal(err)
	}
	m, err := dhcpv4.FromBytes(pl)
	if err != nil {
		t.Fatal(err)
	}
	src, _ := netip.AddrFromSlice(ip[12:16])
	dst, _ := netip.AddrFromSlice(ip[16:20])
	return m, src, dst
}

// swapPorts turns a client packet (68 to 67) into the server direction so
// udpPayload accepts it.
func swapPorts(ip []byte) []byte {
	ip = append([]byte(nil), ip...)
	ip[20], ip[21], ip[22], ip[23] = 0, 67, 0, 68
	return ip
}

// all drains what c queued: its broadcast frames, then its unicast packets,
// each framed as the runner frames one it cannot route.
func all(c *Client) [][]byte {
	fs := c.Frames()
	for _, ip := range c.Unicast() {
		fs = append(fs, c.Broadcast(ip))
	}
	return fs
}

func one(t *testing.T, c *Client) *dhcpv4.DHCPv4 {
	t.Helper()
	fs := all(c)
	if len(fs) != 1 {
		t.Fatalf("got %d frames, want 1", len(fs))
	}
	m, _, _ := sent(t, fs[0])
	return m
}

func reply(req *dhcpv4.DHCPv4, typ dhcpv4.MessageType, yi string, secs uint32, extra ...dhcpv4.Modifier) []byte {
	mods := []dhcpv4.Modifier{dhcpv4.WithMessageType(typ), dhcpv4.WithServerIP(net.IP(server.AsSlice())),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IP(server.AsSlice())))}
	if typ != dhcpv4.MessageTypeNak {
		mods = append(mods, dhcpv4.WithYourIP(net.ParseIP(yi)), dhcpv4.WithNetmask(net.CIDRMask(24, 32)),
			dhcpv4.WithRouter(net.ParseIP("192.0.2.1")), dhcpv4.WithLeaseTime(secs))
	}
	r, err := dhcpv4.NewReplyFromRequest(req, append(mods, extra...)...)
	if err != nil {
		panic(err)
	}
	dst := allOnes
	if yi != "" {
		dst = netip.MustParseAddr(yi)
	}
	return ipUDP(server, dst, r.ToBytes())
}

// bind runs DORA and returns the client bound at t0 with the given lease.
func bind(t *testing.T, c *Client, secs uint32, extra ...dhcpv4.Modifier) {
	t.Helper()
	c.Start(t0)
	d := one(t, c)
	c.Receive(swapPorts(reply(d, dhcpv4.MessageTypeOffer, "192.0.2.10", secs)), t0)
	r := one(t, c)
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeAck, "192.0.2.10", secs, extra...)), t0)
	if c.State() != Bound {
		t.Fatalf("state %s", c.State())
	}
}

func TestDORA(t *testing.T) {
	c := newClient(0)
	c.Start(t0)
	if c.State() != Selecting {
		t.Fatal(c.State())
	}
	d := one(t, c)
	if d.MessageType() != dhcpv4.MessageTypeDiscover || !d.IsBroadcast() || !equalMAC(d.ClientHWAddr) {
		t.Fatalf("bad discover %v", d)
	}
	for _, o := range []dhcpv4.OptionCode{dhcpv4.OptionClientIdentifier, dhcpv4.OptionHostName, dhcpv4.OptionClassIdentifier} {
		if d.GetOneOption(o) == nil {
			t.Fatalf("option %d missing", o)
		}
	}
	c.Receive(swapPorts(reply(d, dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), t0)
	r := one(t, c)
	if r.MessageType() != dhcpv4.MessageTypeRequest || !r.RequestedIPAddress().Equal(net.ParseIP("192.0.2.10")) ||
		!r.ServerIdentifier().Equal(net.ParseIP("192.0.2.254")) || !r.IsBroadcast() {
		t.Fatalf("bad request %v", r)
	}
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeAck, "192.0.2.10", 3600)), t0)
	want := Lease{Addr: netip.MustParsePrefix("192.0.2.10/24"), Router: netip.MustParseAddr("192.0.2.1"), Server: server,
		Duration: time.Hour, T1: 30 * time.Minute, T2: 52*time.Minute + 30*time.Second, Since: t0}
	if l, ok := c.Lease(); c.State() != Bound || !ok || l != want {
		t.Fatalf("state %s lease %+v ok %v", c.State(), l, ok)
	}
}

func equalMAC(b net.HardwareAddr) bool { return string(b) == string(mac[:]) }

func TestRetransmitBackoff(t *testing.T) {
	c := newClient(0)
	c.Start(t0)
	c.Frames()
	var got []time.Duration
	for s := time.Duration(1); s <= 200 && len(got) < 6; s++ {
		c.Advance(t0.Add(s * time.Second))
		if len(c.Frames()) > 0 {
			got = append(got, s*time.Second)
		}
	}
	want := []int{4, 12, 28, 60, 124, 188}
	if len(got) != 6 {
		t.Fatal(got)
	}
	for i, w := range want {
		if d := got[i] - time.Duration(w)*time.Second; d < -time.Second || d > time.Second {
			t.Fatalf("retransmits %v, want %v", got, want)
		}
	}
}

func TestRenewRebindExpire(t *testing.T) {
	c := newClient(0)
	bind(t, c, 3600)
	c.Advance(t0.Add(29 * time.Minute))
	if len(c.Frames()) != 0 {
		t.Fatal("early")
	}
	c.Advance(t0.Add(30 * time.Minute))
	// The renewal is for the server alone: a packet to route, not a frame.
	if n := len(c.Frames()); n != 0 {
		t.Fatalf("renewing queued %d broadcast frames, want the request as a unicast packet", n)
	}
	us := c.Unicast()
	if c.State() != Renewing || len(us) != 1 {
		t.Fatal(c.State(), len(us))
	}
	m, src, dst := sent(t, c.Broadcast(us[0]))
	if m.MessageType() != dhcpv4.MessageTypeRequest || dst != server || src != netip.MustParseAddr("192.0.2.10") ||
		!m.ClientIPAddr.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("renew %v %v %v", m, src, dst)
	}
	c.Advance(t0.Add(52*time.Minute + 30*time.Second))
	if c.State() != Rebinding {
		t.Fatal(c.State())
	}
	// Rebinding asks anyone: a broadcast frame, and nothing to route.
	fs := c.Frames()
	if len(fs) != 1 || len(c.Unicast()) != 0 {
		t.Fatalf("rebinding queued %d frames, want 1 and no unicast packet", len(fs))
	}
	if _, _, dst := sent(t, fs[0]); dst != allOnes {
		t.Fatal(dst)
	}
	c.Advance(t0.Add(time.Hour))
	if _, ok := c.Lease(); ok || c.State() != Init {
		t.Fatal(c.State())
	}
	if !c.Wake().Before(t0.Add(time.Hour + time.Second)) {
		t.Fatal("restart not due")
	}
	c.Advance(t0.Add(time.Hour))
	if m := one(t, c); m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatal(m)
	}
}

func TestNakDropsLease(t *testing.T) {
	c := newClient(0)
	bind(t, c, 3600)
	c.Advance(t0.Add(30 * time.Minute))
	req := one(t, c)
	c.Receive(swapPorts(reply(req, dhcpv4.MessageTypeNak, "", 0)), t0.Add(31*time.Minute))
	if _, ok := c.Lease(); ok || c.State() != Init {
		t.Fatal(c.State())
	}
	c.Advance(t0.Add(31 * time.Minute))
	if m := one(t, c); m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatal(m)
	}
}

func TestRenewNewAddress(t *testing.T) {
	c := newClient(0)
	bind(t, c, 3600)
	c.Advance(t0.Add(30 * time.Minute))
	req := one(t, c)
	c.Receive(swapPorts(reply(req, dhcpv4.MessageTypeAck, "192.0.2.77", 7200)), t0.Add(30*time.Minute))
	l, ok := c.Lease()
	if !ok || c.State() != Bound || l.Addr != netip.MustParsePrefix("192.0.2.77/24") || l.Duration != 2*time.Hour {
		t.Fatal(c.State(), l)
	}
}

func TestInfiniteLease(t *testing.T) {
	c := newClient(0)
	bind(t, c, 0xffffffff)
	if !c.Wake().IsZero() {
		t.Fatal(c.Wake())
	}
	for d := time.Hour; d < 30*24*time.Hour; d += time.Hour {
		c.Advance(t0.Add(d))
	}
	if len(c.Frames()) != 0 || c.State() != Bound {
		t.Fatal(c.State())
	}
}

func TestReleaseFrame(t *testing.T) {
	c := newClient(0)
	bind(t, c, 3600)
	c.Release(t0.Add(time.Minute))
	us := c.Unicast()
	if len(us) != 1 || len(c.Frames()) != 0 {
		t.Fatalf("release queued %d unicast packets, want 1 and no broadcast frame", len(us))
	}
	m, _, dst := sent(t, c.Broadcast(us[0]))
	if m.MessageType() != dhcpv4.MessageTypeRelease || dst != server || !m.ClientIPAddr.Equal(net.ParseIP("192.0.2.10")) ||
		m.GetOneOption(dhcpv4.OptionClientIdentifier) == nil || m.GetOneOption(dhcpv4.OptionServerIdentifier) == nil ||
		m.GetOneOption(dhcpv4.OptionHostName) != nil || m.GetOneOption(dhcpv4.OptionClassIdentifier) != nil {
		t.Fatal(m, dst)
	}
	if _, ok := c.Lease(); ok || c.State() != Init {
		t.Fatal(c.State())
	}
}

func TestVLANFrame(t *testing.T) {
	c := newClient(100)
	c.Start(t0)
	f := c.Frames()[0]
	if got := f[12:16]; string(got) != "\x81\x00\x00\x64" {
		t.Fatalf("% x", got)
	}
	if f[16] != 0x08 || f[17] != 0 {
		t.Fatalf("ethertype % x", f[16:18])
	}
}

func TestIgnoresForeignXID(t *testing.T) {
	c := newClient(0)
	c.Start(t0)
	d := one(t, c)
	other := *d
	other.TransactionID = dhcpv4.TransactionID{9, 9, 9, 9}
	c.Receive(swapPorts(reply(&other, dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), t0)
	wrongMAC := *d
	wrongMAC.ClientHWAddr = net.HardwareAddr{2, 0, 0, 0, 0, 9}
	c.Receive(swapPorts(reply(&wrongMAC, dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), t0)
	if c.State() != Selecting || len(c.Frames()) != 0 {
		t.Fatal(c.State())
	}
}

func TestReceiveGarbage(t *testing.T) {
	c := newClient(0)
	c.Start(t0)
	good := swapPorts(reply(one(t, c), dhcpv4.MessageTypeOffer, "192.0.2.10", 3600))
	for n := 0; n < len(good); n++ {
		c.Receive(good[:n], t0) // must not panic
	}
	bad := append([]byte(nil), good...)
	bad[0] = 0x4f // header length beyond the packet
	c.Receive(bad, t0)
	c.Receive([]byte{0x45, 0xff, 0xff}, t0)
	if c.State() != Selecting && c.State() != Requesting {
		t.Fatal(c.State())
	}
}

func timers(t *testing.T, secs uint32, t1, t2 uint32) Lease {
	t.Helper()
	c := newClient(0)
	bind(t, c, secs, dhcpv4.WithGeneric(dhcpv4.OptionRenewTimeValue, u32(t1)), dhcpv4.WithGeneric(dhcpv4.OptionRebindingTimeValue, u32(t2)))
	l, _ := c.Lease()
	return l
}

func u32(v uint32) []byte { return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)} }

func TestTimers(t *testing.T) {
	h := time.Hour
	def := func(l Lease, d time.Duration) bool { return l.T1 == d/2 && l.T2 == d*7/8 }
	if l := timers(t, 3600, 600, 1200); l.T1 != 10*time.Minute || l.T2 != 20*time.Minute {
		t.Fatal("sane T1/T2 ignored", l)
	}
	if l := timers(t, 3600, 7200, 8000); !def(l, h) {
		t.Fatal("T1 >= lease", l)
	}
	if l := timers(t, 3600, 1200, 600); !def(l, h) {
		t.Fatal("T2 < T1", l)
	}
	if l := timers(t, 0, 0, 0); l.Duration != time.Minute || !def(l, time.Minute) {
		t.Fatal("zero lease", l)
	}
}

func TestBadMaskRejected(t *testing.T) {
	for _, mask := range []net.IPMask{net.IPv4Mask(0, 0, 0, 0), net.IPv4Mask(255, 0, 255, 0)} {
		c := newClient(0)
		c.Start(t0)
		d := one(t, c)
		c.Receive(swapPorts(reply(d, dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), t0)
		r := one(t, c)
		c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeAck, "192.0.2.10", 3600, dhcpv4.WithNetmask(mask))), t0)
		if _, ok := c.Lease(); ok || c.State() != Requesting {
			t.Fatalf("mask %v accepted, state %s", mask, c.State())
		}
	}
}

func TestNakInRequesting(t *testing.T) {
	c := newClient(0)
	c.Start(t0)
	c.Receive(swapPorts(reply(one(t, c), dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), t0)
	r := one(t, c)
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeNak, "", 0)), t0)
	if c.State() != Init {
		t.Fatal(c.State())
	}
	c.Advance(t0)
	if m := one(t, c); m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatal(m)
	}
}

// Router 0.0.0.0 is no router: the lease has none, so no default route.
func TestUnspecifiedRouter(t *testing.T) {
	c := newClient(0)
	bind(t, c, 3600, dhcpv4.WithRouter(net.IPv4zero))
	if l, _ := c.Lease(); l.Router.IsValid() {
		t.Fatalf("router %v, want none", l.Router)
	}
}

// In REQUESTING only the server we asked may answer: an ACK or a NAK from
// another one is for someone else's REQUEST.
func TestRequestingIgnoresOtherServer(t *testing.T) {
	other := dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.ParseIP("192.0.2.253")))
	for _, typ := range []dhcpv4.MessageType{dhcpv4.MessageTypeAck, dhcpv4.MessageTypeNak} {
		c := newClient(0)
		c.Start(t0)
		c.Receive(swapPorts(reply(one(t, c), dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), t0)
		r := one(t, c)
		yi := "192.0.2.10"
		if typ == dhcpv4.MessageTypeNak {
			yi = ""
		}
		c.Receive(swapPorts(reply(r, typ, yi, 3600, other)), t0)
		if c.State() != Requesting {
			t.Fatalf("%s from another server: state %s", typ, c.State())
		}
		c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeAck, "192.0.2.10", 3600)), t0)
		if c.State() != Bound {
			t.Fatalf("ACK from the offer's server after a foreign %s: state %s", typ, c.State())
		}
	}
}

// A lease shorter than a minute is kept for as long as it was given, not a
// minute: the address is gone at its expiry.
func TestShortLeaseExpiresOnTime(t *testing.T) {
	c := newClient(0)
	bind(t, c, 30)
	l, ok := c.Lease()
	if !ok || l.Duration != 30*time.Second || l.T1 != 15*time.Second || l.T2 != 26250*time.Millisecond {
		t.Fatalf("lease %+v, want 30 s with T1 15 s and T2 26.25 s", l)
	}
	for _, at := range []time.Duration{15 * time.Second, 26250 * time.Millisecond, 29 * time.Second} {
		c.Advance(t0.Add(at))
		all(c)
		if _, ok := c.Lease(); !ok {
			t.Fatalf("lease gone at %v, before its 30 s", at)
		}
	}
	if w := c.Wake(); w.After(t0.Add(30 * time.Second)) {
		t.Fatalf("next wake %v after the expiry", w.Sub(t0))
	}
	c.Advance(t0.Add(30 * time.Second))
	if _, ok := c.Lease(); ok || c.State() != Init {
		t.Fatalf("at 30 s: state %v, lease kept", c.State())
	}
}

// A zero lease time is no lease a server means: a minute, not a busy loop.
func TestZeroLeaseIsAMinute(t *testing.T) {
	c := newClient(0)
	bind(t, c, 0)
	if l, _ := c.Lease(); l.Duration != time.Minute {
		t.Fatalf("zero lease: %v", l.Duration)
	}
}

// A server that refuses every request is not asked again at the rate it
// answers: the first NAK restarts at once, the next ones back off, and a
// lease ends the backoff.
func TestNakBacksOff(t *testing.T) {
	c := newClient(0)
	bind(t, c, 3600)
	now := t0.Add(30 * time.Minute)
	c.Advance(now)
	req := one(t, c)
	c.Receive(swapPorts(reply(req, dhcpv4.MessageTypeNak, "", 0)), now)
	if w := c.Wake(); w.After(now) {
		t.Fatalf("first NAK: restart at %v, want at once", w.Sub(now))
	}
	var gaps []time.Duration
	for i := 0; i < 6; i++ {
		c.Advance(now)
		d := one(t, c) // DISCOVER
		c.Receive(swapPorts(reply(d, dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), now)
		r := one(t, c) // REQUEST
		c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeNak, "", 0)), now)
		if c.State() != Init {
			t.Fatal(c.State())
		}
		c.Advance(now)
		if n := len(all(c)); n != 0 {
			t.Fatalf("NAK %d: %d frames at once, want a wait", i+2, n)
		}
		gaps = append(gaps, c.Wake().Sub(now))
		now = c.Wake()
	}
	for i, want := range []time.Duration{4, 8, 16, 32, 64, 64} {
		if d := gaps[i] - want*time.Second; d < -time.Second || d > time.Second {
			t.Fatalf("waits after NAKs %v, want 4 8 16 32 64 64 s", gaps)
		}
	}
	// A lease, and the next NAK goes straight back to DISCOVER again.
	c.Advance(now)
	d := one(t, c)
	c.Receive(swapPorts(reply(d, dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), now)
	r := one(t, c)
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeAck, "192.0.2.10", 3600)), now)
	now = now.Add(31 * time.Minute)
	c.Advance(now)
	r = one(t, c)
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeNak, "", 0)), now)
	if w := c.Wake(); w.After(now) {
		t.Fatalf("NAK after a lease: restart at %v, want at once", w.Sub(now))
	}
}

// prevLease is what a client held before the daemon restarted.
var prevLease = Lease{Addr: netip.MustParsePrefix("192.0.2.10/24"), Router: netip.MustParseAddr("192.0.2.1"), Server: server,
	Duration: time.Hour, T1: 30 * time.Minute, T2: 52*time.Minute + 30*time.Second, Since: t0.Add(-time.Minute)}

// rebooting is a client that started with the lease of before a restart.
func rebooting(t *testing.T) (*Client, *dhcpv4.DHCPv4) {
	t.Helper()
	c := newClient(0)
	c.Resume(prevLease, false)
	c.Start(t0)
	return c, one(t, c)
}

// INIT-REBOOT (RFC 2131 3.2): the address in option 50, no server identifier,
// a zero ciaddr, to everyone. Nothing of the lease is in use until an ACK.
func TestRebootRequest(t *testing.T) {
	c := newClient(0)
	c.Resume(prevLease, false)
	c.Start(t0)
	if c.State() != Rebooting {
		t.Fatal(c.State())
	}
	fs := c.Frames()
	if len(fs) != 1 || len(c.Unicast()) != 0 {
		t.Fatalf("%d broadcast frames, want 1 and no unicast packet", len(fs))
	}
	m, src, dst := sent(t, fs[0])
	if m.MessageType() != dhcpv4.MessageTypeRequest || !m.RequestedIPAddress().Equal(net.ParseIP("192.0.2.10")) ||
		m.GetOneOption(dhcpv4.OptionServerIdentifier) != nil || !m.ClientIPAddr.IsUnspecified() ||
		src != zeroAddr || dst != allOnes || !m.IsBroadcast() || !equalMAC(m.ClientHWAddr) ||
		m.GetOneOption(dhcpv4.OptionClientIdentifier) == nil {
		t.Fatalf("bad INIT-REBOOT request %v from %v to %v", m, src, dst)
	}
	if _, ok := c.Lease(); ok {
		t.Fatal("the lease of before is in use before an ACK")
	}
	if l, ok := c.Saved(); !ok || l != prevLease {
		t.Fatalf("saved %+v %v, want the lease it asks for", l, ok)
	}
	if w := c.Wake(); w != t0.Add(4*time.Second) {
		t.Fatalf("next wake %v after the start, want 4 s", w.Sub(t0))
	}
}

func TestRebootAck(t *testing.T) {
	c, r := rebooting(t)
	now := t0.Add(50 * time.Millisecond)
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeAck, "192.0.2.10", 7200)), now)
	l, ok := c.Lease()
	if c.State() != Bound || !ok || l.Addr != prevLease.Addr || l.Since != now || l.Duration != 2*time.Hour || l.T1 != time.Hour {
		t.Fatalf("state %s lease %+v ok %v", c.State(), l, ok)
	}
	if s, ok := c.Saved(); !ok || s != l {
		t.Fatalf("saved %+v, want the lease the ACK gave", s)
	}
}

// The server may give another address than the one asked for.
func TestRebootAckOtherAddress(t *testing.T) {
	c, r := rebooting(t)
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeAck, "192.0.2.77", 3600)), t0)
	if l, ok := c.Lease(); c.State() != Bound || !ok || l.Addr != netip.MustParsePrefix("192.0.2.77/24") {
		t.Fatalf("state %s lease %+v", c.State(), l)
	}
}

// A NAK ends it: the lease is forgotten and the client discovers at once, and
// does not ask for the address again.
func TestRebootNak(t *testing.T) {
	c, r := rebooting(t)
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeNak, "", 0)), t0)
	if c.State() != Init {
		t.Fatal(c.State())
	}
	if _, ok := c.Saved(); ok {
		t.Fatal("a refused lease is kept")
	}
	c.Advance(t0)
	m := one(t, c)
	if m.MessageType() != dhcpv4.MessageTypeDiscover || m.GetOneOption(dhcpv4.OptionRequestedIPAddress) != nil {
		t.Fatalf("after a NAK: %v, want a DISCOVER with no option 50", m)
	}
}

// With no answer: the request again at 4 s, then, at 12 s, a DISCOVER that
// names the address as a preference (RFC 2131 4.4.1). The lease is still the
// one to keep on disk.
func TestRebootSilence(t *testing.T) {
	c, _ := rebooting(t)
	type msg struct {
		at   time.Duration
		typ  dhcpv4.MessageType
		want string
	}
	var got []msg
	for s := time.Duration(1); s <= 15; s++ {
		c.Advance(t0.Add(s * time.Second))
		for _, f := range all(c) {
			m, _, _ := sent(t, f)
			got = append(got, msg{s, m.MessageType(), m.RequestedIPAddress().String()})
		}
	}
	if len(got) != 2 || got[0].typ != dhcpv4.MessageTypeRequest || got[0].at != 4 ||
		got[1].typ != dhcpv4.MessageTypeDiscover || got[1].at != 12 || got[1].want != "192.0.2.10" {
		t.Fatalf("messages %+v, want a REQUEST at 4 s and a DISCOVER for 192.0.2.10 at 12 s", got)
	}
	if c.State() != Selecting {
		t.Fatal(c.State())
	}
	if l, ok := c.Saved(); !ok || l != prevLease {
		t.Fatalf("saved %+v %v, want the lease still asked for", l, ok)
	}
}

// An OFFER means nothing to a client that asks for what it had.
func TestRebootIgnoresOffer(t *testing.T) {
	c, r := rebooting(t)
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeOffer, "192.0.2.10", 3600)), t0)
	if c.State() != Rebooting || len(all(c)) != 0 {
		t.Fatal(c.State())
	}
}

// Releasing what was never confirmed sends nothing, and forgets it.
func TestRebootRelease(t *testing.T) {
	c, _ := rebooting(t)
	c.Release(t0)
	if len(all(c)) != 0 || c.State() != Init {
		t.Fatalf("state %s, frames queued", c.State())
	}
	if _, ok := c.Saved(); ok {
		t.Fatal("a released lease is kept")
	}
}

// A client that was never given a lease has none to keep.
func TestSavedNone(t *testing.T) {
	c := newClient(0)
	if _, ok := c.Saved(); ok {
		t.Fatal("saved a lease from nothing")
	}
	c.Start(t0)
	if _, ok := c.Saved(); ok {
		t.Fatal("saved a lease while discovering")
	}
	bind(t, newClient(0), 3600) // a bound client's lease is the one saved
	c = newClient(0)
	bind(t, c, 3600)
	if l, ok := c.Saved(); !ok || l.Addr != netip.MustParsePrefix("192.0.2.10/24") {
		t.Fatalf("saved %+v %v", l, ok)
	}
}

// silent is a client that resumed prev with `reuse` set, and heard nothing for
// the INIT-REBOOT tries (4 s, then the switch at 12 s); the clock is at 12 s.
func silent(t *testing.T, prev Lease) (*Client, *dhcpv4.DHCPv4) {
	t.Helper()
	c := newClient(0)
	c.Resume(prev, true)
	c.Start(t0)
	req := one(t, c)
	for s := time.Duration(1); s <= 12; s++ {
		c.Advance(t0.Add(s * time.Second))
	}
	all(c) // the second REQUEST
	return c, req
}

// With the option and no answer, the lease of before is used for what is left
// of it (RFC 2131 3.2): no DISCOVER, the address is in use, and the lease on
// disk is the same one, with the instants it had.
func TestUnconfirmedAfterSilence(t *testing.T) {
	c, _ := silent(t, prevLease)
	if c.State() != Unconfirmed {
		t.Fatalf("state %s, want unconfirmed", c.State())
	}
	if l, ok := c.Lease(); !ok || l != prevLease {
		t.Fatalf("lease %+v %v, want the one of before, as it was", l, ok)
	}
	if l, ok := c.Saved(); !ok || l != prevLease {
		t.Fatalf("saved %+v %v", l, ok)
	}
}

// It goes on asking for the lease, long before T1: a server that was not
// there for the first tries (a port in STP, a server that restarts with us)
// answers the next one. The wait doubles from 16 s to 64 s and stays there
// (give or take a second); every message is the INIT-REBOOT REQUEST. That is
// about 56 broadcast messages an hour for a client.
func TestUnconfirmedKeepsAsking(t *testing.T) {
	prev := prevLease
	prev.Duration, prev.T1, prev.T2 = 24*time.Hour, 12*time.Hour, 21*time.Hour
	c, _ := silent(t, prev)
	var at []time.Duration
	for s := time.Duration(13); s <= 3600; s++ {
		c.Advance(t0.Add(s * time.Second))
		for _, f := range all(c) {
			m, src, dst := sent(t, f)
			if m.MessageType() != dhcpv4.MessageTypeRequest || !m.RequestedIPAddress().Equal(net.ParseIP("192.0.2.10")) ||
				m.GetOneOption(dhcpv4.OptionServerIdentifier) != nil || !m.ClientIPAddr.IsUnspecified() || src != zeroAddr || dst != allOnes {
				t.Fatalf("at %d s: %v from %v to %v, want the INIT-REBOOT request", s, m, src, dst)
			}
			at = append(at, s)
		}
		if c.State() != Unconfirmed {
			t.Fatalf("at %d s: %s", s, c.State())
		}
	}
	if len(at) < 52 || len(at) > 60 {
		t.Fatalf("%d requests in the first hour: %v", len(at), at)
	}
	prevAt := time.Duration(12)
	for i, a := range at {
		want := []time.Duration{16, 32, 64}[min(i, 2)]
		if gap := a - prevAt; gap < want-1 || gap > want+2 { // a second of jitter, and the polling second
			t.Fatalf("request %d at %d s, %d s after the last, want about %d", i, a, gap, want)
		}
		prevAt = a
	}
}

// The option is off: a client that heard nothing discovers, as before.
func TestUnconfirmedOffDiscovers(t *testing.T) {
	c := newClient(0)
	c.Resume(prevLease, false)
	c.Start(t0)
	for s := time.Duration(1); s <= 12; s++ {
		c.Advance(t0.Add(s * time.Second))
	}
	if c.State() != Selecting {
		t.Fatalf("state %s, want selecting", c.State())
	}
	if _, ok := c.Lease(); ok {
		t.Fatal("the lease is in use with the option off")
	}
}

// At the end of the lease the address is withdrawn and the client discovers,
// with no preference for an address it lost; nothing is renewed at T1 or T2.
func TestUnconfirmedEnds(t *testing.T) {
	c, _ := silent(t, prevLease)
	if w := c.Wake(); w.After(t0.Add(30 * time.Second)) {
		t.Fatalf("next wake %v after the start", w.Sub(t0))
	}
	end := prevLease.Since.Add(prevLease.Duration)
	for s := t0.Add(13 * time.Second); s.Before(end); s = s.Add(time.Second) {
		c.Advance(s)
		for _, ip := range c.Unicast() {
			t.Fatalf("a unicast packet at %v: %d bytes", s.Sub(t0), len(ip))
		}
		all(c)
	}
	if _, ok := c.Lease(); !ok {
		t.Fatal("the lease is gone before its end")
	}
	c.Advance(end)
	if _, ok := c.Lease(); ok || c.State() == Unconfirmed {
		t.Fatalf("state %s at the end of the lease", c.State())
	}
	c.Advance(end)
	m := one(t, c)
	if m.MessageType() != dhcpv4.MessageTypeDiscover || m.GetOneOption(dhcpv4.OptionRequestedIPAddress) != nil {
		t.Fatalf("after the end: %v", m)
	}
}

// The server comes back and says yes: a normal lease from then on.
func TestUnconfirmedAck(t *testing.T) {
	c, _ := silent(t, prevLease)
	at := t0.Add(30 * time.Second) // the request that follows the switch, 16 s after it
	c.Advance(at)
	req := one(t, c)
	c.Receive(swapPorts(reply(req, dhcpv4.MessageTypeAck, "192.0.2.10", 7200)), at)
	l, ok := c.Lease()
	if c.State() != Bound || !ok || l.Since != at || l.Duration != 2*time.Hour {
		t.Fatalf("state %s lease %+v", c.State(), l)
	}
	if s, ok := c.Saved(); !ok || s != l {
		t.Fatalf("saved %+v, want the new lease", s)
	}
}

// An ACK to one of the INIT-REBOOT requests, late, is as good.
func TestUnconfirmedLateAck(t *testing.T) {
	c, req := silent(t, prevLease)
	c.Receive(swapPorts(reply(req, dhcpv4.MessageTypeAck, "192.0.2.10", 3600)), t0.Add(13*time.Second))
	if l, ok := c.Lease(); c.State() != Bound || !ok || l.Since != t0.Add(13*time.Second) {
		t.Fatalf("state %s lease %+v", c.State(), l)
	}
}

// A NAK, at any moment, takes the address away at once.
func TestUnconfirmedNak(t *testing.T) {
	c, req := silent(t, prevLease)
	c.Receive(swapPorts(reply(req, dhcpv4.MessageTypeNak, "", 0)), t0.Add(14*time.Second))
	if _, ok := c.Lease(); ok || c.State() != Init {
		t.Fatalf("state %s after a NAK", c.State())
	}
	if _, ok := c.Saved(); ok {
		t.Fatal("a refused lease is kept")
	}
	c.Advance(t0.Add(14 * time.Second))
	if m := one(t, c); m.MessageType() != dhcpv4.MessageTypeDiscover || m.GetOneOption(dhcpv4.OptionRequestedIPAddress) != nil {
		t.Fatalf("after a NAK: %v", m)
	}
}

// Never an address from a lease that is over by the time the tries end, or
// that is dated after now (a clock that was set back): it discovers.
func TestUnconfirmedNotUsed(t *testing.T) {
	for name, since := range map[string]time.Time{
		"ended during the tries": t0.Add(-time.Hour + 5*time.Second),
		"already over":           t0.Add(-2 * time.Hour),
		"dated in the future":    t0.Add(time.Minute),
	} {
		t.Run(name, func(t *testing.T) {
			prev := prevLease
			prev.Since = since
			c := newClient(0)
			c.Resume(prev, true)
			c.Start(t0)
			for s := time.Duration(1); s <= 12; s++ {
				c.Advance(t0.Add(s * time.Second))
			}
			if _, ok := c.Lease(); ok || c.State() == Unconfirmed {
				t.Fatalf("state %s: a lease that cannot be used is used", c.State())
			}
		})
	}
}

// An infinite lease is never withdrawn, and is still asked for.
func TestUnconfirmedInfinite(t *testing.T) {
	prev := prevLease
	prev.Duration, prev.T1, prev.T2 = infinite, 0, 0
	c, _ := silent(t, prev)
	n := 0
	for d := 13 * time.Second; d < 3*24*time.Hour; d += time.Second {
		c.Advance(t0.Add(d))
		n += len(all(c))
	}
	if _, ok := c.Lease(); !ok || c.State() != Unconfirmed || c.Wake().IsZero() || n < 3*24*50 {
		t.Fatalf("state %s, %d requests in 3 days", c.State(), n)
	}
}

// The end of the lease is held in the monotonic clock from the switch on, as
// the instants of a lease that was bound are: a wall clock that is set
// afterwards moves neither the end nor what is written to disk.
func TestUnconfirmedInstantsAreMonotonic(t *testing.T) {
	now := time.Now()
	prev := prevLease
	prev.Since = now.Add(-time.Minute).Round(0) // as read from a file: no monotonic reading
	c := newClient(0)
	c.Resume(prev, true)
	c.Start(now)
	for s := time.Duration(1); s <= 12; s++ {
		c.Advance(now.Add(s * time.Second))
	}
	all(c)
	l, ok := c.Lease()
	if !ok || c.State() != Unconfirmed {
		t.Fatalf("state %s", c.State())
	}
	if !strings.Contains(c.exp.String(), "m=") || !strings.Contains(l.Since.String(), "m=") {
		t.Fatalf("end %v and since %v have no monotonic reading", c.exp, l.Since)
	}
	if !l.Since.Equal(prev.Since) || !c.exp.Equal(prev.Since.Add(prev.Duration)) {
		t.Fatalf("end %v and since %v are not the instants of the file", c.exp, l.Since)
	}
}

// Giving back an address that was in use gives it back to the server.
func TestUnconfirmedRelease(t *testing.T) {
	c, _ := silent(t, prevLease)
	c.Release(t0.Add(time.Minute))
	us := c.Unicast()
	if len(us) != 1 || c.State() != Init {
		t.Fatalf("%d releases, state %s", len(us), c.State())
	}
	if m, _, dst := sent(t, c.Broadcast(us[0])); m.MessageType() != dhcpv4.MessageTypeRelease || dst != server {
		t.Fatalf("%v to %v", m, dst)
	}
}

// Refused says whether the server said no (a NAK) to the lease of before, as
// against a lease that ran out or was never answered.
func TestRefusedTellsNakFromSilenceAndExpiry(t *testing.T) {
	c, r := rebooting(t)
	if c.Refused() {
		t.Fatal("refused before anything was said")
	}
	c.Receive(swapPorts(reply(r, dhcpv4.MessageTypeNak, "", 0)), t0)
	c.Advance(t0) // the DISCOVER that follows, in the same turn
	if c.State() != Selecting || !c.Refused() {
		t.Fatalf("state %s refused %v after a NAK, want selecting and refused", c.State(), c.Refused())
	}

	c = newClient(0)
	c.Resume(prevLease, false)
	c.Start(t0)
	for s := time.Duration(1); s <= 12; s++ {
		c.Advance(t0.Add(s * time.Second))
	}
	if c.State() != Selecting || c.Refused() {
		t.Fatalf("state %s refused %v after silence", c.State(), c.Refused())
	}

	c, req := silent(t, prevLease)
	c.Receive(swapPorts(reply(req, dhcpv4.MessageTypeNak, "", 0)), t0.Add(14*time.Second))
	if !c.Refused() {
		t.Fatal("a NAK of an unconfirmed lease is not refused")
	}

	c, _ = silent(t, prevLease)
	c.Advance(prevLease.Since.Add(prevLease.Duration))
	if c.State() != Init || c.Refused() {
		t.Fatalf("state %s refused %v at the end of the lease", c.State(), c.Refused())
	}
}
