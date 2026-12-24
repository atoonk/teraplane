// Package dhcp is a DHCPv4 client (RFC 2131) for one interface: the
// INIT / SELECTING / REQUESTING / BOUND / RENEWING / REBINDING machine.
//
// The package is protocol only. It owns no socket, no goroutine and no
// clock: the caller hands it received packets and the time, and collects the
// Ethernet frames to send. One Client is not safe for concurrent use.
package dhcp

import (
	"github.com/atoonk/teraplane/internal/wire"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/atoonk/teraplane/internal/vrrp"
)

// State is where the client is in RFC 2131 figure 5.
type State string

const (
	Init       State = "init"
	Selecting  State = "selecting"
	Requesting State = "requesting"
	Bound      State = "bound"
	Renewing   State = "renewing"
	Rebinding  State = "rebinding"
)

// Options is one client.
type Options struct {
	MAC  [6]byte
	VLAN wire.VLAN
	// ClientID is the raw option 61 value; empty leaves the option out.
	ClientID    []byte
	Hostname    string // option 12
	VendorClass string // option 60
	// Rand supplies the transaction id and the retransmit jitter; nil is
	// math/rand/v2.
	Rand func() uint32
}

// Lease is what the server granted.
type Lease struct {
	Addr     netip.Prefix
	Router   netip.Addr // zero when the server gave none
	Server   netip.Addr
	Duration time.Duration // 0xffffffff seconds is infinite
	T1, T2   time.Duration // 0 for an infinite lease
	Since    time.Time
}

const infinite = 0xffffffff * time.Second

// Client is the state machine.
type Client struct {
	o      Options
	state  State
	xid    dhcpv4.TransactionID
	frames [][]byte
	// unicast is the messages for the server alone (a renewal, a release),
	// as bare IPv4 packets: which frame carries one is routing's answer.
	unicast [][]byte

	offerAddr, offerServer netip.Addr
	lease                  Lease
	t1, t2, exp            time.Time // absolute; zero for infinite
	nextTx                 time.Time // next retransmit
	tries                  int
	restart                bool // go back to discovering on the next Advance
	// restartAt is when, after a NAK: the first goes straight back to
	// DISCOVER, the ones after it wait (naks counts them, a lease resets it).
	// A server that refuses whatever it offers would otherwise be asked again
	// as fast as it answers.
	restartAt time.Time
	naks      int
}

// New returns a client in INIT.
func New(o Options) *Client {
	if o.Rand == nil {
		o.Rand = rand.Uint32
	}
	return &Client{o: o, state: Init}
}

func (c *Client) State() State { return c.state }

// Lease is the current lease, valid only while bound, renewing or rebinding.
func (c *Client) Lease() (Lease, bool) {
	switch c.state {
	case Bound, Renewing, Rebinding:
		return c.lease, true
	}
	return Lease{}, false
}

// Frames drains the Ethernet frames queued to send.
func (c *Client) Frames() [][]byte {
	f := c.frames
	c.frames = nil
	return f
}

// Unicast drains the packets queued for the server alone: a renewal at T1, a
// release. Each is an IPv4 packet from the leased address to the server, to
// be routed like any packet this router originates. One that cannot be (no
// neighbor yet, no route) may go the way everything else does: Broadcast.
func (c *Client) Unicast() [][]byte {
	u := c.unicast
	c.unicast = nil
	return u
}

// Broadcast is ip in a frame to the broadcast MAC, from this client: what a
// server on the link takes whatever the packet's destination.
func (c *Client) Broadcast(ip []byte) []byte { return ethFrame(c.o.MAC, c.o.VLAN, ip) }

// FrameTo is ip in a frame to dst, from this client: for a next hop whose MAC
// the caller already knows.
func (c *Client) FrameTo(dst [6]byte, ip []byte) []byte {
	return vrrp.Frame(dst, c.o.MAC, c.o.VLAN, 0x0800, ip)
}

// Wake is the next instant Advance has work; zero is none.
func (c *Client) Wake() time.Time {
	switch c.state {
	case Selecting, Requesting, Renewing, Rebinding:
		return c.nextTx
	case Bound:
		return c.t1 // zero for an infinite lease
	}
	if c.restart {
		if c.restartAt.IsZero() {
			return time.Unix(1, 0) // already due
		}
		return c.restartAt
	}
	return time.Time{}
}

// Start leaves INIT: it queues a DISCOVER.
func (c *Client) Start(now time.Time) {
	if c.state != Init {
		return
	}
	c.discover(now)
}

func (c *Client) discover(now time.Time) {
	c.restart = false
	c.lease = Lease{}
	c.newXID()
	c.state = Selecting
	c.tries = 0
	c.sendDiscover(now)
}

func (c *Client) newXID() {
	x := c.o.Rand()
	c.xid = dhcpv4.TransactionID{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)}
}

// backoff is the wait before retransmit n: 4, 8, 16, 32, 64 seconds and then
// 64, give or take a second so clients that started together drift apart.
func (c *Client) backoff(n int) time.Duration {
	d := 4 * time.Second << min(n, 4)
	return d + time.Duration(c.o.Rand()%2001)*time.Millisecond - time.Second
}

// base is a message of the given type with the fields every one carries.
func (c *Client) base(t dhcpv4.MessageType, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	m, _ := dhcpv4.New(append([]dhcpv4.Modifier{
		dhcpv4.WithTransactionID(c.xid),
		dhcpv4.WithHwAddr(c.o.MAC[:]),
		dhcpv4.WithMessageType(t),
	}, mods...)...)
	if len(c.o.ClientID) > 0 {
		m.UpdateOption(dhcpv4.OptGeneric(dhcpv4.OptionClientIdentifier, c.o.ClientID))
	}
	if c.o.Hostname != "" {
		m.UpdateOption(dhcpv4.OptHostName(c.o.Hostname))
	}
	if c.o.VendorClass != "" {
		m.UpdateOption(dhcpv4.OptClassIdentifier(c.o.VendorClass))
	}
	return m
}

// send queues a message: one for a server's own address for routing
// (Unicast), any other in a broadcast frame.
func (c *Client) send(m *dhcpv4.DHCPv4, src, dst netip.Addr) {
	ip := ipUDP(src, dst, m.ToBytes())
	if dst != allOnes {
		c.unicast = append(c.unicast, ip)
		return
	}
	c.frames = append(c.frames, ethFrame(c.o.MAC, c.o.VLAN, ip))
}

var (
	zeroAddr  = netip.IPv4Unspecified()
	allOnes   = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	wantOpts  = []dhcpv4.OptionCode{dhcpv4.OptionSubnetMask, dhcpv4.OptionRouter, dhcpv4.OptionDomainNameServer}
	ipv4Bytes = func(a netip.Addr) net.IP { b := a.As4(); return net.IP(b[:]) }
)

func (c *Client) sendDiscover(now time.Time) {
	m := c.base(dhcpv4.MessageTypeDiscover, dhcpv4.WithBroadcast(true), dhcpv4.WithRequestedOptions(wantOpts...))
	c.send(m, zeroAddr, allOnes)
	c.nextTx = now.Add(c.backoff(c.tries))
	c.tries++
}

func (c *Client) sendRequest(now time.Time) {
	var m *dhcpv4.DHCPv4
	src, dst := zeroAddr, allOnes
	switch c.state {
	case Requesting:
		m = c.base(dhcpv4.MessageTypeRequest, dhcpv4.WithBroadcast(true),
			dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(ipv4Bytes(c.offerAddr))),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(ipv4Bytes(c.offerServer))),
			dhcpv4.WithRequestedOptions(wantOpts...))
		c.nextTx = now.Add(c.backoff(c.tries))
	default: // renewing, rebinding: ciaddr says who we are
		a := c.lease.Addr.Addr()
		m = c.base(dhcpv4.MessageTypeRequest, dhcpv4.WithBroadcast(true),
			dhcpv4.WithClientIP(ipv4Bytes(a)), dhcpv4.WithRequestedOptions(wantOpts...))
		src = a
		// Renewing asks the server that gave the lease, at its own address
		// (RFC 2131 4.4.5): the request is routed, so it reaches a server
		// behind a relay. Rebinding asks anyone, by broadcast.
		target := c.t2
		if c.state == Renewing {
			dst = c.lease.Server
		} else {
			target = c.exp
		}
		// Retry at half the time left, no sooner than a minute, never past
		// the next deadline.
		wait := max(target.Sub(now)/2, time.Minute)
		c.nextTx = now.Add(wait)
		if c.nextTx.After(target) {
			c.nextTx = target
		}
	}
	c.tries++
	c.send(m, src, dst)
}

// Receive handles a packet from the wire: l3 starts at the IPv4 header.
func (c *Client) Receive(l3 []byte, now time.Time) {
	if c.state == Init || c.state == Bound {
		return
	}
	u, err := udpPayload(l3)
	if err != nil {
		return
	}
	m, err := dhcpv4.FromBytes(u)
	if err != nil || m.OpCode != dhcpv4.OpcodeBootReply || m.TransactionID != c.xid ||
		!slices.Equal(m.ClientHWAddr, c.o.MAC[:]) {
		return
	}
	if c.state == Requesting {
		// The REQUEST named one server; the others answer someone else's.
		if srv, _ := netip.AddrFromSlice(m.ServerIdentifier().To4()); srv != c.offerServer {
			return
		}
	}
	switch m.MessageType() {
	case dhcpv4.MessageTypeOffer:
		if c.state != Selecting {
			return
		}
		srv, ok := netip.AddrFromSlice(m.ServerIdentifier().To4())
		yi, ok2 := netip.AddrFromSlice(m.YourIPAddr.To4())
		if !ok || !ok2 || yi.IsUnspecified() {
			return
		}
		c.offerAddr, c.offerServer = yi, srv
		c.state = Requesting
		c.tries = 0
		c.sendRequest(now)
	case dhcpv4.MessageTypeAck:
		c.ack(m, now)
	case dhcpv4.MessageTypeNak:
		if c.state != Selecting {
			c.drop()
			c.naks++
			if c.naks > 1 {
				c.restartAt = now.Add(c.backoff(c.naks - 2)) // 4 s, 8 s ... 64 s
			}
		}
	}
}

func (c *Client) ack(m *dhcpv4.DHCPv4, now time.Time) {
	if c.state == Selecting {
		return
	}
	yi, ok := netip.AddrFromSlice(m.YourIPAddr.To4())
	srv, ok2 := netip.AddrFromSlice(m.ServerIdentifier().To4())
	if !ok || !ok2 || yi.IsUnspecified() || m.GetOneOption(dhcpv4.OptionIPAddressLeaseTime) == nil {
		return
	}
	bits := 32
	if mask := m.SubnetMask(); mask != nil {
		var total int
		if bits, total = mask.Size(); bits == 0 || total != 32 {
			return // zero or non-canonical: never a /0 connected route
		}
	}
	l := Lease{Addr: netip.PrefixFrom(yi, bits), Server: srv, Since: now}
	if r := m.Router(); len(r) > 0 {
		if a, ok := netip.AddrFromSlice(r[0].To4()); ok && !a.IsUnspecified() { // 0.0.0.0 is no router
			l.Router = a
		}
	}
	// The lease is used for as long as the server gave it, never longer: past
	// it the server may hand the address to another client (RFC 2131 4.4.5).
	// Only a lease of zero, or none at all, which no server means, is taken
	// as a minute, so that it does not send the client straight back to
	// DISCOVER.
	l.Duration = m.IPAddressLeaseTime(0)
	if l.Duration <= 0 {
		l.Duration = time.Minute
	}
	c.t1, c.t2, c.exp = time.Time{}, time.Time{}, time.Time{}
	if l.Duration != infinite {
		l.T1, l.T2 = m.IPAddressRenewalTime(0), m.IPAddressRebindingTime(0)
		if !(0 < l.T1 && l.T1 < l.T2 && l.T2 < l.Duration) { // RFC 2131 4.4.5 defaults
			l.T1, l.T2 = l.Duration/2, l.Duration*7/8
		}
		c.t1, c.t2, c.exp = now.Add(l.T1), now.Add(l.T2), now.Add(l.Duration)
	}
	c.lease = l
	c.state = Bound
	c.tries = 0
	c.naks = 0
}

// drop is a NAK, or an expired lease: the address is gone, discover again.
func (c *Client) drop() {
	c.state = Init
	c.lease = Lease{}
	c.restart = true
	c.restartAt = time.Time{}
}

// Advance runs what is due at now: retransmits, T1, T2 and expiry.
func (c *Client) Advance(now time.Time) {
	switch c.state {
	case Init:
		if c.restart && !now.Before(c.restartAt) {
			c.discover(now)
		}
	case Selecting:
		if !now.Before(c.nextTx) {
			c.sendDiscover(now)
		}
	case Requesting:
		if now.Before(c.nextTx) {
			return
		}
		if c.tries > 5 { // the offer went stale: look again
			c.discover(now)
			return
		}
		c.sendRequest(now)
	case Bound, Renewing, Rebinding:
		if c.exp.IsZero() { // infinite
			return
		}
		switch {
		case !now.Before(c.exp):
			c.drop()
		case !now.Before(c.t2) && c.state != Rebinding:
			c.state = Rebinding
			c.sendRequest(now)
		case !now.Before(c.t1) && c.state == Bound:
			c.state = Renewing
			c.sendRequest(now)
		case c.state != Bound && !now.Before(c.nextTx):
			c.sendRequest(now)
		}
	}
}

// Release gives the lease back: a RELEASE to the server, then INIT.
func (c *Client) Release(now time.Time) {
	if l, ok := c.Lease(); ok {
		a := l.Addr.Addr()
		c.newXID()
		m := c.base(dhcpv4.MessageTypeRelease, dhcpv4.WithClientIP(ipv4Bytes(a)),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(ipv4Bytes(l.Server))))
		m.Options.Del(dhcpv4.OptionHostName) // RFC 2131 table 5: only 61 and 54
		m.Options.Del(dhcpv4.OptionClassIdentifier)
		c.send(m, a, l.Server)
	}
	c.state = Init
	c.lease = Lease{}
	c.restart = false
}
