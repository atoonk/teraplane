package runner

// DHCP clients on the control side. The protocol is internal/dhcp, a state
// machine per interface that owns no socket and no clock. This file drives
// one per logical interface configured with `dhcp`: it feeds it the replies
// the workers hand over and the time, sends the frames it queues, and puts
// the address it leases on the interface (addAddr), as a configured one
// would be.
//
// One goroutine (monitorDHCP) does all of it, under dhcpMu. A commit
// (SetDHCP) takes the same lock and reconciles: a client the commit did not
// change keeps its lease. So does one whose ports a commit restarts: the
// runner that stops hands its clients to the one that replaces it
// (DHCPHandOver, StartCarrying).
//
// A lease is used only where it collides with nothing the router already has
// in its table (dhcpConflict): its address is no other interface's, its
// network is not inside another interface's, its router is not reached
// through another interface. One that collides is held, bound, and not used:
// no address, no network, no default route. The rule is checked again
// whenever the lease or the configuration changes, so a lease comes into use
// once what it collided with is gone.
//
// What a client sends to everyone (DISCOVER, the first REQUEST, a rebinding
// REQUEST) leaves as a broadcast frame on its port. What it sends to its
// server alone (a renewal, a RELEASE) is routed like any packet the router
// originates, so it reaches a server behind a relay, but only out of its own
// interface (dataplane.NextHopOn4); see dhcpRoute. A lease not in use is not
// routed at all: the table's route to its server is somebody else's.

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/dhcp"
)

// dhcpRxQueue replies wait for the monitor at most. A client has one
// exchange in flight; this is room for a few servers answering many clients.
const dhcpRxQueue = 64

// A renewal whose next hop has no MAC yet waits for ARP: tried again every
// dhcpHoldRetry, for dhcpHoldFor at most. Then it goes as a broadcast frame,
// which a server on the link takes.
const (
	dhcpHoldFor   = 3 * time.Second
	dhcpHoldRetry = 200 * time.Millisecond
)

type dhcpPkt struct {
	ifID uint16
	data []byte
}

// dhcpSink is where the workers leave DHCP replies. It is called in the
// receive path, so it copies and never blocks: what does not fit is dropped,
// and the client retransmits.
type dhcpSink chan dhcpPkt

func (s dhcpSink) DHCPPacket(ifID uint16, l3 []byte) {
	select {
	case s <- dhcpPkt{ifID, append([]byte(nil), l3...)}:
	default:
	}
}

// dhcpOpts is who a client is, as its `dhcp` statement says: every field of
// dhcp.Options but the MAC (which the port gives) and Rand. A field added to
// dhcp.Options belongs here too (TestDHCPOptsCoversOptions): one left out
// would let a change of it pass as the same client.
type dhcpOpts struct {
	vlan        uint16
	clientID    string
	hostname    string
	vendorClass string
}

// dhcpID is a client's identity across commits and port restarts: its
// options and the MAC it sends from.
type dhcpID struct {
	mac  [6]byte
	opts dhcpOpts
}

// dhcpIf is the client of one logical interface.
type dhcpIf struct {
	lif   config.LogicalIf
	ifID  uint16
	port  uint16 // what its frames name (TxPort): the device's, the bond's
	id    dhcpID
	table string // the table the interface is bound to
	c     *dhcp.Client
	// held is a renewal waiting for its next hop's MAC, until heldUntil.
	held      []byte
	heldUntil time.Time
	// leaving: the client gave its lease back and is going. Nothing of it
	// waits for ARP.
	leaving bool
	// keep is what the interface has configured in the commit that removed
	// the client: a static address that replaces the lease in the same
	// commit is already on the interface, and must stay when the lease goes.
	keep []netip.Prefix
	// conflict says why the lease is not used (dhcpConflict); empty when it is.
	conflict string
	// claim: the client used its lease in the runner before a port restart,
	// and keeps it against another that did not (dhcpConflict), until its
	// first flush here has decided.
	claim bool
	// via is the MAC of the next hop its last routed message left by; direct
	// sends its RELEASE there without routing (a lease given back by a runner
	// that never had its routes).
	via    [6]byte
	direct bool
	// addr and router are the lease as last written to the workers and
	// reported; addr is invalid while none is (no lease, or one not used).
	addr   netip.Prefix
	router netip.Addr
	seen   dhcp.State
}

// same reports whether w is d unchanged: the same interface, port and
// identity. Anything else is another client.
func (d *dhcpIf) same(w *dhcpIf) bool { return d.ifID == w.ifID && d.port == w.port && d.id == w.id }

// dhcpAddrOf is one address the configuration puts in a table: the other
// side of the collision rule.
type dhcpAddrOf struct {
	lif   config.LogicalIf
	table string
	addr  netip.Prefix
}

type dhcpState struct {
	order   []*dhcpIf // sorted by interface
	hook    func()
	stop    chan struct{}
	wake    chan struct{}
	stopped bool // Stop ran: nothing starts again
	// carry is the clients of the runner this one replaced (StartCarrying),
	// until the first SetDHCP has taken them.
	carry map[config.LogicalIf]*dhcpCarried
	// static is the IPv4 addresses the configuration has, as of the last
	// SetDHCP: what a lease must not collide with.
	static []dhcpAddrOf
	sinkOn bool // the workers have the sink
}

func dhcpName(lif config.LogicalIf) string {
	if lif.VLAN != 0 {
		return fmt.Sprintf("%s.%d", lif.Device, lif.VLAN)
	}
	return lif.Device
}

// dhcpConfigured is the `dhcp` statements of the active interfaces of cfg.
func dhcpConfigured(cfg *config.Config) map[config.LogicalIf]*config.DHCPConfig {
	out := map[config.LogicalIf]*config.DHCPConfig{}
	for name, ifc := range cfg.Interfaces {
		if ifc.Inactive {
			continue
		}
		if ifc.DHCP != nil {
			out[config.LogicalIf{Device: name}] = ifc.DHCP
		}
		for vid, sub := range ifc.VLANs {
			if !sub.Inactive && sub.DHCP != nil {
				out[config.LogicalIf{Device: name, VLAN: vid}] = sub.DHCP
			}
		}
	}
	return out
}

// dhcpAddrs is every IPv4 address cfg configures, with its interface and
// table.
func dhcpAddrs(cfg *config.Config) []dhcpAddrOf {
	var out []dhcpAddrOf
	add := func(lif config.LogicalIf, table string, addrs []netip.Prefix) {
		for _, a := range addrs {
			if a.Addr().Is4() {
				out = append(out, dhcpAddrOf{lif, tableOr(table), a})
			}
		}
	}
	for name, ifc := range cfg.Interfaces {
		if ifc.Inactive {
			continue
		}
		add(config.LogicalIf{Device: name}, ifc.Table, ifc.Addrs)
		for vid, sub := range ifc.VLANs {
			if !sub.Inactive {
				add(config.LogicalIf{Device: name, VLAN: vid}, sub.Table, sub.Addrs)
			}
		}
	}
	return out
}

// dhcpTable is the table cfg binds lif to.
func dhcpTable(cfg *config.Config, lif config.LogicalIf) string {
	ifc := cfg.Interfaces[lif.Device]
	if ifc == nil {
		return tableOr("")
	}
	if lif.VLAN != 0 {
		if sub := ifc.VLANs[lif.VLAN]; sub != nil {
			return tableOr(sub.Table)
		}
	}
	return tableOr(ifc.Table)
}

// dhcpStatic is the addresses cfg configures on lif.
func dhcpStatic(all []dhcpAddrOf, lif config.LogicalIf) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range all {
		if a.lif == lif {
			out = append(out, a.addr)
		}
	}
	return out
}

// dhcpOptions is the options a `dhcp` statement gives its client (the MAC
// is the runner's to add), and who they say the client is.
func dhcpOptions(cfg *config.Config, lif config.LogicalIf, d *config.DHCPConfig) (dhcp.Options, dhcpOpts) {
	host := d.Hostname
	if host == "" {
		host = cfg.System.Hostname
	}
	o := dhcp.Options{VLAN: lif.VLAN, ClientID: config.ParseClientID(d.ClientID), Hostname: host, VendorClass: d.VendorClass}
	return o, dhcpOpts{vlan: o.VLAN, clientID: string(o.ClientID), hostname: o.Hostname, vendorClass: o.VendorClass}
}

// dhcpWanted is the clients the configuration asks for, each with its
// options. One whose interface, device or MAC is not there is left out.
func (r *Runner) dhcpWanted(cfg *config.Config) []*dhcpIf {
	var out []*dhcpIf
	for lif, d := range dhcpConfigured(cfg) {
		ifID, ok1 := r.IfID(lif)
		port, ok2 := r.TxPort(lif.Device)
		mac, ok3 := r.MACBytes(lif.Device)
		if !ok1 || !ok2 || !ok3 {
			slog.Warn("dhcp: interface not there, no client", "interface", dhcpName(lif))
			continue
		}
		o, opts := dhcpOptions(cfg, lif, d)
		o.MAC = mac
		out = append(out, &dhcpIf{lif: lif, ifID: ifID, port: port, seen: dhcp.Init,
			id: dhcpID{mac, opts}, table: dhcpTable(cfg, lif), c: dhcp.New(o)})
	}
	slices.SortFunc(out, func(a, b *dhcpIf) int {
		return cmp.Or(cmp.Compare(a.lif.Device, b.lif.Device), cmp.Compare(a.lif.VLAN, b.lif.VLAN))
	})
	return out
}

// programDHCP gives a worker being built the sink. Part of program(); the
// clients and the interfaces' flags come with SetDHCP once the workers run.
func (r *Runner) programDHCP(dp *dataplane.Dataplane) {
	if r.dhcpRx == nil {
		r.dhcpRx = make(dhcpSink, dhcpRxQueue)
	}
	dp.SetDHCPSink(r.dhcpRx)
	r.dhcp.sinkOn = true
}

// dhcpRelease gives d's lease back: the RELEASE is queued, and the next flush
// sends it and withdraws the address. keep is what the interface keeps
// configured. Under dhcpMu.
func (d *dhcpIf) release(now time.Time, keep []netip.Prefix) {
	d.c.Release(now)
	d.leaving = true
	d.held = nil
	d.keep = keep
}

// SetDHCP reconciles the clients with cfg. A client whose interface, MAC and
// options are unchanged keeps going, lease and all. One that is gone or
// changed gives its lease back (RELEASE) and its address is withdrawn; a
// changed one starts again from DISCOVER. Every lease is checked against
// cfg's addresses again (dhcpConflict): the engine calls this at the end of
// every commit, whatever it changed.
func (r *Runner) SetDHCP(cfg *config.Config) {
	now := r.vrrpNow()
	wanted := r.dhcpWanted(cfg)
	static := dhcpAddrs(cfg)
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	st := &r.dhcp
	if st.stopped {
		return
	}
	if r.dhcpRx == nil {
		r.dhcpRx = make(dhcpSink, dhcpRxQueue)
	}
	if !st.sinkOn { // only under NewTestRunner: program() always sets the sink
		sink := r.dhcpRx
		r.Exec(func(dp *dataplane.Dataplane) { dp.SetDHCPSink(sink) })
		st.sinkOn = true
	}
	st.static = static
	old := map[config.LogicalIf]*dhcpIf{}
	for _, d := range st.order {
		old[d.lif] = d
	}
	var order, gone, fresh []*dhcpIf
	for _, w := range wanted {
		if d := old[w.lif]; d != nil && d.same(w) {
			d.table = w.table // a commit may have moved the interface (Rebind)
			order = append(order, d)
			delete(old, w.lif)
			continue
		}
		order = append(order, w)
		c := st.carry[w.lif]
		delete(st.carry, w.lif)
		switch {
		case c != nil && c.id == w.id:
			// The client the runner before this one ran here, same MAC and
			// options: it goes on where it was, on the interface as it is
			// numbered now, with a renewal it had waiting. Its lease is
			// written to these workers by the flush below, which finds none
			// there (addr is unset).
			w.c, w.seen, w.held, w.heldUntil = c.c, c.seen, c.held, c.heldUntil
			w.claim, w.via = c.used, c.via
			if l, ok := w.c.Lease(); ok {
				slog.Info("dhcp: lease kept across the port restart", "interface", dhcpName(w.lif), "address", l.Addr)
			}
			continue
		case c != nil:
			// Its MAC or options changed with the restart: the old lease is
			// given back, from this runner's port, and a new client starts.
			g := &dhcpIf{lif: w.lif, ifID: w.ifID, port: w.port, id: c.id, table: w.table, c: c.c, seen: c.seen,
				via: c.via, direct: true}
			g.release(now, nil)
			gone = append(gone, g)
		}
		fresh = append(fresh, w)
	}
	for lif, c := range st.carry {
		// `dhcp` went with the restart, the interface stayed: the lease is
		// given back from it, to the next hop the old runner sent by.
		ifID, ok1 := r.IfID(lif)
		port, ok2 := r.TxPort(lif.Device)
		if !ok1 || !ok2 {
			slog.Warn("dhcp: the interface is not there after the port restart; its lease is not given back",
				"interface", dhcpName(lif))
			continue
		}
		g := &dhcpIf{lif: lif, ifID: ifID, port: port, id: c.id, c: c.c, seen: c.seen, via: c.via, direct: true}
		g.release(now, nil)
		gone = append(gone, g)
	}
	st.carry = nil
	for _, d := range st.order {
		if old[d.lif] == d {
			d.release(now, dhcpStatic(static, d.lif))
			gone = append(gone, d)
		}
	}
	// The interfaces that stop taking replies first: one that is replaced
	// may come back with the same ifID.
	if len(gone) > 0 || len(fresh) > 0 || !slices.Equal(order, st.order) {
		r.Exec(func(dp *dataplane.Dataplane) {
			for _, d := range gone {
				dp.SetDHCP(d.ifID, false, [6]byte{})
			}
			for _, d := range order {
				dp.SetDHCP(d.ifID, true, d.id.mac)
			}
		})
	}
	for _, d := range fresh {
		d.c.Start(now)
	}
	st.order = order
	r.dhcpFlush(append(gone, order...))
	// A test that owns the clock takes the monitor's turns itself.
	if len(order) > 0 && st.stop == nil && r.clock == nil {
		st.stop, st.wake = make(chan struct{}), make(chan struct{}, 1)
		r.dhcpWG.Add(1)
		go r.monitorDHCP(st.stop, st.wake)
	}
	select { // the timers changed under a monitor that may be waiting on them
	case st.wake <- struct{}{}:
	default:
	}
}

// dhcpConflict is why lease l of d cannot be used, or "": its address is
// another interface's; its network is another interface's or inside one; or
// its router is inside another interface's network, so the default route it
// gives would leave by that interface. Another interface is one the
// configuration addresses in d's table, or another client whose lease is in
// use there. A lease WIDER than another interface's network is used: that
// network stays more specific, and keeps its traffic. Under dhcpMu.
func (r *Runner) dhcpConflict(d *dhcpIf, l dhcp.Lease) string {
	check := func(other string, p netip.Prefix) string {
		switch {
		case p.Addr() == l.Addr.Addr():
			return fmt.Sprintf("%s is an address of %s", l.Addr.Addr(), other)
		case p.Masked() == l.Addr.Masked():
			return fmt.Sprintf("%s is the network of %s", p.Masked(), other)
		case p.Bits() <= l.Addr.Bits() && p.Masked().Contains(l.Addr.Addr()):
			return fmt.Sprintf("%s is inside %s on %s", l.Addr.Masked(), p.Masked(), other)
		case l.Router.IsValid() && p.Masked().Contains(l.Router) && p.Bits() > l.Addr.Bits():
			return fmt.Sprintf("its router %s is inside %s on %s", l.Router, p.Masked(), other)
		}
		return ""
	}
	for _, a := range r.dhcp.static {
		if a.table == d.table && a.lif != d.lif {
			if why := check(dhcpName(a.lif), a.addr); why != "" {
				return why
			}
		}
	}
	for _, o := range r.dhcp.order {
		if o == d || o.table != d.table {
			continue
		}
		p := o.addr
		if !p.IsValid() && o.claim {
			if ol, ok := o.c.Lease(); ok {
				p = ol.Addr
			}
		}
		if p.IsValid() {
			if why := check(dhcpName(o.lif)+" (leased)", p); why != "" {
				return why
			}
		}
	}
	return ""
}

// dhcpRoute sends one packet a client has for its server alone, routed in
// the table of the client's interface, and says whether it left
// (dataplane.EgressOK). EgressPending: the next hop has no MAC yet, and the
// ARP request for it is out.
func (r *Runner) dhcpRoute(d *dhcpIf, ip []byte) dataplane.EgressStatus {
	st := dataplane.EgressStopped
	var via [6]byte
	r.execWorker0(func(dp *dataplane.Dataplane) { via, st = dp.OriginateFrom4(ip, d.ifID) })
	if st == dataplane.EgressOK {
		d.via = via
	}
	return st
}

// dhcpUnicast sends a client's packets for its server, and returns the ones
// that could not be routed as broadcast frames, which is how all of them left
// before they were routed: a server on the link takes those. A renewal whose
// next hop is being resolved is held for another try (dhcpHeld); a release
// is not, the address it leaves from is about to go. Under dhcpMu.
func (r *Runner) dhcpUnicast(d *dhcpIf, now time.Time) []dataplane.RawFrame {
	var frames []dataplane.RawFrame
	for _, ip := range d.c.Unicast() {
		d.held = nil // a newer message: the one waiting is stale
		switch {
		case d.direct && d.via != [6]byte{}:
			frames = append(frames, dataplane.RawFrame{Port: d.port, Data: d.c.FrameTo(d.via, ip)})
			continue
		case d.direct || !d.addr.IsValid():
			frames = append(frames, dataplane.RawFrame{Port: d.port, Data: d.c.Broadcast(ip)})
			continue
		}
		switch st := r.dhcpRoute(d, ip); {
		case st == dataplane.EgressOK:
		case st == dataplane.EgressPending && !d.leaving:
			d.held, d.heldUntil = ip, now.Add(dhcpHoldFor)
		default:
			frames = append(frames, dataplane.RawFrame{Port: d.port, Data: d.c.Broadcast(ip)})
		}
	}
	return frames
}

// heldStale reports whether the renewal d holds is no longer the client's
// to send: it left Renewing (rebinding, a new lease, none), or the address
// the renewal speaks for is not the lease's any more.
func (d *dhcpIf) heldStale() bool {
	l, ok := d.c.Lease()
	return !ok || d.c.State() != dhcp.Renewing || netip.AddrFrom4([4]byte(d.held[12:16])) != l.Addr.Addr()
}

// dhcpHeld tries the renewals that wait for a neighbor again. Under dhcpMu.
func (r *Runner) dhcpHeld(now time.Time) {
	var frames []dataplane.RawFrame
	for _, d := range r.dhcp.order {
		if d.held == nil {
			continue
		}
		if d.heldStale() {
			d.held = nil
			continue
		}
		if !d.addr.IsValid() { // not in use: not routed (dhcpUnicast)
			frames = append(frames, dataplane.RawFrame{Port: d.port, Data: d.c.Broadcast(d.held)})
			d.held = nil
			continue
		}
		switch st := r.dhcpRoute(d, d.held); {
		case st == dataplane.EgressOK:
			d.held = nil
		case st == dataplane.EgressPending && now.Before(d.heldUntil):
		default:
			frames = append(frames, dataplane.RawFrame{Port: d.port, Data: d.c.Broadcast(d.held)})
			d.held = nil
		}
	}
	r.txSlow(frames)
}

// dhcpFlush sends what the clients queued, writes each one's lease to the
// workers when what is used of it changed, reports it, and rings the hook
// once if any did. The sending comes first: a RELEASE is routed from the
// address the second step takes away. Under dhcpMu.
func (r *Runner) dhcpFlush(clients []*dhcpIf) {
	var frames []dataplane.RawFrame
	now := r.vrrpNow()
	for _, d := range clients {
		for _, f := range d.c.Frames() {
			frames = append(frames, dataplane.RawFrame{Port: d.port, Data: f})
		}
		frames = append(frames, r.dhcpUnicast(d, now)...)
	}
	r.txSlow(frames)
	changed := false
	for _, d := range clients {
		var addr netip.Prefix
		var router netip.Addr
		conflict := ""
		l, ok := d.c.Lease()
		if ok && !d.leaving {
			if conflict = r.dhcpConflict(d, l); conflict == "" {
				addr, router = l.Addr, l.Router
			}
		}
		d.claim = false
		if conflict != d.conflict {
			if conflict != "" {
				slog.Warn("dhcp: the lease collides with what this router has in its table; it is kept, and not used",
					"interface", dhcpName(d.lif), "address", l.Addr, "because", conflict)
			} else if d.conflict != "" {
				slog.Info("dhcp: the lease no longer collides, and is used", "interface", dhcpName(d.lif), "address", l.Addr)
			}
			d.conflict = conflict
		}
		state := d.c.State()
		if state == d.seen && addr == d.addr && router == d.router {
			continue
		}
		if state != d.seen {
			switch {
			case state == dhcp.Init && d.seen == dhcp.Rebinding:
				slog.Warn("dhcp: the lease expired; its address is withdrawn", "interface", dhcpName(d.lif), "address", d.addr)
			case state == dhcp.Init && !d.leaving && d.seen != dhcp.Selecting:
				slog.Warn("dhcp: the server refused (DHCPNAK); asking again", "interface", dhcpName(d.lif), "from", d.seen)
			}
		}
		slog.Info("dhcp", "interface", dhcpName(d.lif), "from", d.seen, "to", state, "address", addr, "router", router)
		r.note(DHCPChange{If: d.lif, From: d.seen, To: state, Addr: addr, Router: router})
		d.seen = state
		if addr == d.addr && router == d.router {
			continue
		}
		if was := d.addr; addr != was {
			r.Exec(func(dp *dataplane.Dataplane) {
				// The very prefix configured in its place stays as it is.
				if was.IsValid() && !slices.Contains(d.keep, was) {
					r.delAddr(dp, d.ifID, was, d.keep)
				}
				if addr.IsValid() {
					r.addAddr(dp, d.ifID, addr)
				}
			})
		}
		d.addr, d.router = addr, router
		changed = true
	}
	if changed && r.dhcp.hook != nil {
		r.dhcp.hook()
	}
}

// dhcpTurn is one turn of the monitor: the replies, then whatever is due.
func (r *Runner) dhcpTurn(pkts []dhcpPkt) {
	now := r.vrrpNow()
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	if r.dhcp.stopped {
		return
	}
	for _, p := range pkts {
		for _, d := range r.dhcp.order {
			if d.ifID == p.ifID {
				d.c.Receive(p.data, now)
			}
		}
	}
	for _, d := range r.dhcp.order {
		// After a NAK or an expiry the wake is in the past: due now.
		if w := d.c.Wake(); !w.IsZero() && !now.Before(w) {
			d.c.Advance(now)
		}
	}
	// After the replies and the timers: a renewal they made stale is not sent.
	r.dhcpHeld(now)
	r.dhcpFlush(r.dhcp.order)
}

func (r *Runner) monitorDHCP(stop, wake <-chan struct{}) {
	defer r.dhcpWG.Done()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		timer.Reset(r.dhcpWait(r.vrrpNow()))
		select {
		case <-stop:
			return
		case p := <-r.dhcpRx:
			pkts := []dhcpPkt{p}
			for len(pkts) < dhcpRxQueue && len(r.dhcpRx) > 0 {
				pkts = append(pkts, <-r.dhcpRx)
			}
			r.dhcpTurn(pkts)
		case <-timer.C:
			r.dhcpTurn(nil)
		case <-wake:
		}
	}
}

// dhcpWait is how long until a client has something to do.
func (r *Runner) dhcpWait(now time.Time) time.Duration {
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	wait := time.Hour
	for _, d := range r.dhcp.order {
		if w := d.c.Wake(); !w.IsZero() {
			wait = min(wait, max(w.Sub(now), 0))
		}
		if d.held != nil {
			wait = min(wait, dhcpHoldRetry)
		}
	}
	return wait
}

// dhcpEnd ends the monitor for good: nothing starts again. It returns the
// clients, and the caller sends what they queued (dhcpFlush) before
// unlocking. Under dhcpMu; the returned function, called after the unlock,
// waits for the monitor to go.
func (r *Runner) dhcpEnd() (clients []*dhcpIf, wait func()) {
	st := &r.dhcp
	stop := st.stop
	st.stop, st.stopped = nil, true
	clients, st.order = st.order, nil
	return clients, func() {
		if stop != nil {
			close(stop)
			r.dhcpWG.Wait()
		}
	}
}

// dhcpStop gives every lease back and ends the monitor for good (Stop).
// Before the workers stop: the RELEASEs need one to leave by.
func (r *Runner) dhcpStop() {
	r.dhcpMu.Lock()
	now := r.vrrpNow()
	clients, wait := r.dhcpEnd()
	for _, d := range clients {
		d.release(now, nil)
	}
	r.dhcpFlush(clients)
	r.dhcpMu.Unlock()
	wait()
}

// dhcpCarried is what of a client crosses a port restart.
type dhcpCarried struct {
	c         *dhcp.Client
	seen      dhcp.State
	id        dhcpID
	held      []byte
	heldUntil time.Time
	used      bool    // its lease was in use
	via       [6]byte // the next hop toward its server, as the old runner had it
}

// DHCPCarry is the DHCP clients of a runner that is stopping for a port
// restart, for the runner that replaces it: StartCarrying. The runner that
// starts with it takes the clients; it is not to be used twice.
type DHCPCarry struct {
	clients map[config.LogicalIf]*dhcpCarried
}

// DHCPHandOver ends this runner's part in DHCP ahead of a port restart, and
// returns its clients for the runner that will run next. Nothing is given
// back here: the restart may fail, and the configuration restored then still
// wants them as they are. The next runner decides (SetDHCP): a client with
// the same MAC and options goes on, lease and all, ahead of another that
// was not using its lease; one with others, or whose `dhcp` went, gives its
// lease back and the first starts again. Only a client whose interface next
// does not have releases here, while it still has a port. Their timers run on
// while the ports are down. Stop, which follows, finds nothing left to release.
//
// The next hop toward each server is noted while this runner still has it:
// the next runner gives a lease back before its routes are in.
//
// The address a lease put on the interface goes with this runner's workers;
// the next runner writes it to its own when it takes the client.
func (r *Runner) DHCPHandOver(next *config.Config) *DHCPCarry {
	r.dhcpMu.Lock()
	now := r.vrrpNow()
	clients, wait := r.dhcpEnd()
	carry := &DHCPCarry{clients: map[config.LogicalIf]*dhcpCarried{}}
	var gone []*dhcpIf
	for _, d := range clients {
		if !dhcpIfPresent(next, d.lif) {
			d.release(now, nil)
			gone = append(gone, d)
			continue
		}
		via := d.via
		if l, ok := d.c.Lease(); ok && d.addr.IsValid() {
			r.execWorker0(func(dp *dataplane.Dataplane) {
				if mac, st := dp.NextHopOn4(d.ifID, be32(l.Server)); st == dataplane.EgressOK {
					via = mac
				}
			})
		}
		carry.clients[d.lif] = &dhcpCarried{c: d.c, seen: d.seen, id: d.id, held: d.held, heldUntil: d.heldUntil,
			used: d.addr.IsValid(), via: via}
	}
	r.dhcpFlush(gone)
	r.dhcpMu.Unlock()
	wait()
	return carry
}

// dhcpIfPresent reports whether cfg has lif as an active interface.
func dhcpIfPresent(cfg *config.Config, lif config.LogicalIf) bool {
	ifc := cfg.Interfaces[lif.Device]
	if ifc == nil || ifc.Inactive {
		return false
	}
	if lif.VLAN == 0 {
		return true
	}
	sub := ifc.VLANs[lif.VLAN]
	return sub != nil && !sub.Inactive
}

// DHCPReassert writes every lease in use to the workers again. For the undo
// of a failed commit: an address step that it undid may have held, and then
// taken away, the FIB slot of a lease's address or network, and the lease
// itself never changed for a flush to notice.
func (r *Runner) DHCPReassert() {
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	for _, d := range r.dhcp.order {
		if a := d.addr; a.IsValid() {
			r.Exec(func(dp *dataplane.Dataplane) {
				r.delAddr(dp, d.ifID, a, nil)
				r.addAddr(dp, d.ifID, a)
			})
		}
	}
}

// dhcpForget is Rebind's: the lease on ifID was taken off with the
// interface's other addresses, and the next SetDHCP, at the end of the commit,
// decides whether it is used in the new table. Under dhcpMu.
func (r *Runner) dhcpForget(ifID uint16) netip.Prefix {
	for _, d := range r.dhcp.order {
		if d.ifID == ifID && d.addr.IsValid() {
			was := d.addr
			d.addr, d.router = netip.Prefix{}, netip.Addr{}
			if r.dhcp.hook != nil {
				r.dhcp.hook()
			}
			return was
		}
	}
	return netip.Prefix{}
}

// SetDHCPHook sets what is rung when a lease, its address or its router,
// changes (the engine mirrors them into the RIB). fn runs with the DHCP lock
// held: it must not block and must not call back.
func (r *Runner) SetDHCPHook(fn func()) {
	r.dhcpMu.Lock()
	r.dhcp.hook = fn
	r.dhcpMu.Unlock()
}

// DHCPLeases returns the leases in use, per interface: what the workers have
// (a lease held but not used is not one).
func (r *Runner) DHCPLeases() map[config.LogicalIf]dhcp.Lease {
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	out := map[config.LogicalIf]dhcp.Lease{}
	for _, d := range r.dhcp.order {
		if l, ok := d.c.Lease(); ok && d.addr.IsValid() {
			out[d.lif] = l
		}
	}
	return out
}

// DHCPChange is one reported change of a client: of its state, or of the
// address or router it uses.
type DHCPChange struct {
	If       config.LogicalIf
	From, To dhcp.State
	Addr     netip.Prefix // invalid: none in use
	Router   netip.Addr
}

// DHCPStatus is one client as `show dhcp` reports it.
type DHCPStatus struct {
	If    config.LogicalIf
	State dhcp.State
	Lease dhcp.Lease
	Bound bool // Lease is valid
	// Unused says why a valid lease is not used; empty when it is.
	Unused string
}

// DHCPStatus returns every client, sorted by interface.
func (r *Runner) DHCPStatus() []DHCPStatus {
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	out := make([]DHCPStatus, 0, len(r.dhcp.order))
	for _, d := range r.dhcp.order {
		l, ok := d.c.Lease()
		out = append(out, DHCPStatus{If: d.lif, State: d.c.State(), Lease: l, Bound: ok, Unused: d.conflict})
	}
	return out
}
