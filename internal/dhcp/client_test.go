package dhcp

import (
	"github.com/atoonk/teraplane/internal/wire"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

var (
	mac    = [6]byte{2, 0, 0, 0, 0, 1}
	server = netip.MustParseAddr("192.0.2.254")
	t0     = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

func newClient(vlan wire.VLAN) *Client {
	return New(Options{MAC: mac, VLAN: vlan, ClientID: []byte{1, 2, 3}, Hostname: "r1", VendorClass: "teraplane",
		Rand: func() uint32 { return 1000 }}) // xid 1000, jitter 0
}

// sent parses a frame the client queued: the DHCP message, and the IPv4
// source and destination.
func sent(t *testing.T, f []byte) (*dhcpv4.DHCPv4, netip.Addr, netip.Addr) {
	t.Helper()
	for tags := 0; tags < 2 && (f[12] == 0x81 || f[12] == 0x88 && f[13] == 0xa8); tags++ {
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

// Behind two tags the client's frames carry both, 802.1ad then 802.1Q, and
// the DHCP message inside is the one it would send untagged.
func TestClientStacked(t *testing.T) {
	t.Run("802.1ad", func(t *testing.T) {
		clientStacked(t, wire.Stacked(100, 20), "\x88\xa8\x00\x64\x81\x00\x00\x14\x08\x00")
	})
	t.Run("802.1q", func(t *testing.T) {
		clientStacked(t, wire.Stacked(100, 20).WithOuter8021Q(), "\x81\x00\x00\x64\x81\x00\x00\x14\x08\x00")
	})
}

func clientStacked(t *testing.T, pair wire.VLAN, want string) {
	c := newClient(pair)
	c.Start(t0)
	discover := c.Frames()[0]
	if got := string(discover[12:22]); got != want {
		t.Fatalf("DISCOVER header % x", discover[12:22])
	}
	if m, _, _ := sent(t, discover); m.MessageType() != dhcpv4.MessageTypeDiscover {
		t.Fatalf("DISCOVER carries %v", m.MessageType())
	}

	c = newClient(pair)
	bind(t, c, 3600)
	c.Release(t0.Add(time.Minute))
	rel := c.Broadcast(c.Unicast()[0])
	if got := string(rel[12:22]); got != want {
		t.Fatalf("RELEASE header % x", rel[12:22])
	}
	if m, _, _ := sent(t, rel); m.MessageType() != dhcpv4.MessageTypeRelease {
		t.Fatalf("RELEASE carries %v", m.MessageType())
	}
	to := c.FrameTo([6]byte{2, 0, 0, 0, 0, 7}, []byte{0x45})
	if string(to[12:22]) != want {
		t.Fatalf("unicast header % x", to[12:22])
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
