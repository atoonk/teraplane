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
// What a client sends to everyone (DISCOVER, the first REQUEST, a rebinding
// REQUEST) leaves as a broadcast frame on its port. What it sends to its
// server alone (a renewal, a RELEASE) is routed like any packet the router
// originates, so it reaches a server behind a relay; see dhcpRoute.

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

// dhcpIf is the client of one logical interface.
type dhcpIf struct {
	lif  config.LogicalIf
	ifID uint16
	port uint16 // what its frames name (TxPort): the device's, the bond's
	sig  string // ifID, port and options: a change makes another client
	// ident is the sig without the ifID and the port, which a port restart
	// may renumber: what a client carried across one is matched by. opts is
	// the part of it the configuration alone decides.
	ident, opts string
	mac         [6]byte // the client's hardware address (chaddr)
	c           *dhcp.Client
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
	// addr and router are the lease as last written to the workers and
	// reported; addr is invalid while there is none.
	addr   netip.Prefix
	router netip.Addr
	seen   dhcp.State
}

type dhcpState struct {
	order   []*dhcpIf // sorted by interface
	hook    func()
	stop    chan struct{}
	wake    chan struct{}
	stopped bool // Stop ran: nothing starts again
	// carry is the clients of the runner this one replaced (StartCarrying),
	// until the first SetDHCP has taken the ones it wants.
	carry  map[config.LogicalIf]*dhcpIf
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

// dhcpStatic is the addresses cfg configures on lif.
func dhcpStatic(cfg *config.Config, lif config.LogicalIf) []netip.Prefix {
	ifc := cfg.Interfaces[lif.Device]
	if ifc == nil || ifc.Inactive {
		return nil
	}
	if lif.VLAN == 0 {
		return ifc.Addrs
	}
	if sub := ifc.VLANs[lif.VLAN]; sub != nil && !sub.Inactive {
		return sub.Addrs
	}
	return nil
}

// dhcpOptions is the options a `dhcp` statement gives its client (the MAC
// is the runner's to add), and their signature: what the configuration alone
// says of who the client is.
func dhcpOptions(cfg *config.Config, lif config.LogicalIf, d *config.DHCPConfig) (dhcp.Options, string) {
	host := d.Hostname
	if host == "" {
		host = cfg.System.Hostname
	}
	o := dhcp.Options{VLAN: lif.VLAN, ClientID: config.ParseClientID(d.ClientID), Hostname: host, VendorClass: d.VendorClass}
	return o, fmt.Sprintf("%d %x %q %q", o.VLAN, o.ClientID, o.Hostname, o.VendorClass)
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
		ident := fmt.Sprintf("%x %s", mac, opts)
		out = append(out, &dhcpIf{lif: lif, ifID: ifID, port: port, seen: dhcp.Init, mac: mac,
			sig: fmt.Sprintf("%d %d %s", ifID, port, ident), ident: ident, opts: opts,
			c: dhcp.New(o)})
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

// SetDHCP reconciles the clients with cfg. A client whose interface, MAC and
// options are unchanged keeps going, lease and all. One that is gone or
// changed gives its lease back (RELEASE) and its address is withdrawn; a
// changed one starts again from DISCOVER.
func (r *Runner) SetDHCP(cfg *config.Config) {
	now := r.vrrpNow()
	wanted := r.dhcpWanted(cfg)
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
	old := map[config.LogicalIf]*dhcpIf{}
	for _, d := range st.order {
		old[d.lif] = d
	}
	var order, gone, fresh []*dhcpIf
	kept := 0
	for _, w := range wanted {
		if d := old[w.lif]; d != nil && d.sig == w.sig {
			order = append(order, d)
			delete(old, w.lif)
			continue
		}
		order = append(order, w)
		// The client the runner before this one ran here, same MAC and
		// options: it goes on where it was, on the interface as it is
		// numbered now. Its lease is written to these workers by the flush
		// below, which finds none there (addr is unset).
		if c := st.carry[w.lif]; c != nil && c.ident == w.ident {
			w.c, w.seen = c.c, c.seen
			delete(st.carry, w.lif)
			kept++
			if l, ok := w.c.Lease(); ok {
				slog.Info("dhcp: lease kept across the port restart", "interface", dhcpName(w.lif), "address", l.Addr)
			}
			continue
		}
		fresh = append(fresh, w)
	}
	for lif := range st.carry { // its MAC changed, or its interface did not come back
		slog.Warn("dhcp: the client's lease did not survive the port restart", "interface", dhcpName(lif))
	}
	st.carry = nil // taken or not: a later commit starts its clients fresh
	for _, d := range st.order {
		if old[d.lif] == d {
			d.c.Release(now)
			d.leaving = true
			d.keep = dhcpStatic(cfg, d.lif)
			gone = append(gone, d)
		}
	}
	if len(gone) == 0 && len(fresh) == 0 && kept == 0 {
		return
	}
	// The interfaces that stop taking replies first: one that is replaced
	// may come back with the same ifID.
	r.Exec(func(dp *dataplane.Dataplane) {
		for _, d := range gone {
			dp.SetDHCP(d.ifID, false, [6]byte{})
		}
		for _, d := range order {
			dp.SetDHCP(d.ifID, true, d.mac)
		}
	})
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

// dhcpRoute sends one packet a client has for its server alone, routed in
// the table of the client's interface, and says whether it left
// (dataplane.EgressOK). EgressPending: the next hop has no MAC yet, and the
// ARP request for it is out.
func (r *Runner) dhcpRoute(d *dhcpIf, ip []byte) dataplane.EgressStatus {
	st := dataplane.EgressStopped
	r.execWorker0(func(dp *dataplane.Dataplane) { st = dp.OriginateFrom4(ip, d.ifID) })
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

// dhcpHeld tries the renewals that wait for a neighbor again. Under dhcpMu.
func (r *Runner) dhcpHeld(now time.Time) {
	var frames []dataplane.RawFrame
	for _, d := range r.dhcp.order {
		if d.held == nil {
			continue
		}
		if _, ok := d.c.Lease(); !ok { // the lease went while it waited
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
// workers when it changed, reports it, and rings the hook once if any did.
// The sending comes first: a RELEASE is routed from the address the second
// step takes away. Under dhcpMu.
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
		if l, ok := d.c.Lease(); ok {
			addr, router = l.Addr, l.Router
		}
		state := d.c.State()
		if state == d.seen && addr == d.addr && router == d.router {
			continue
		}
		slog.Info("dhcp", "interface", dhcpName(d.lif), "from", d.seen, "to", state, "address", addr, "router", router)
		r.note(DHCPChange{If: d.lif, From: d.seen, To: state, Addr: addr, Router: router})
		d.seen = state
		if addr == d.addr && router == d.router {
			continue
		}
		if was := d.addr; addr != was {
			// The leased network may already be another interface's
			// connected network in this table (a modem handing out the LAN's
			// range). The lease must not take it from that interface:
			// installed over it, and later withdrawn, it would leave the
			// network with neither. The address is used, the network stays.
			clash := false
			if addr.IsValid() {
				var owner uint16
				r.execWorker0(func(dp *dataplane.Dataplane) {
					owner, clash = dp.ConnectedOwner4(d.ifID, be32(addr.Addr()), uint8(addr.Bits()))
				})
				if clash {
					slog.Warn("dhcp: the leased network is already connected on another interface in the same table; "+
						"it stays there, and only the address is used", "interface", dhcpName(d.lif), "address", addr,
						"connected-on", r.IfNames()[owner])
				}
			}
			r.Exec(func(dp *dataplane.Dataplane) {
				// The very prefix configured in its place stays as it is.
				if was.IsValid() && !slices.Contains(d.keep, was) {
					r.delAddr(dp, d.ifID, was, d.keep)
				}
				switch {
				case !addr.IsValid():
				case clash:
					dp.SetInterfaceAddr(d.ifID, be32(addr.Addr()))
				default:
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
	r.dhcpHeld(now)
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

// dhcpStop gives every lease back and ends the monitor for good (Stop).
// Before the workers stop: the RELEASEs need one to leave by.
func (r *Runner) dhcpStop() {
	r.dhcpMu.Lock()
	st := &r.dhcp
	stop := st.stop
	st.stop, st.stopped = nil, true
	now := r.vrrpNow()
	for _, d := range st.order {
		d.c.Release(now)
		d.leaving = true
	}
	r.dhcpFlush(st.order)
	st.order = nil
	r.dhcpMu.Unlock()
	if stop != nil {
		close(stop)
		r.dhcpWG.Wait()
	}
}

// DHCPCarry is the DHCP clients of a runner that is stopping for a port
// restart, for the runner that replaces it: StartCarrying.
type DHCPCarry struct {
	clients map[config.LogicalIf]*dhcpIf
}

// DHCPHandOver ends this runner's part in DHCP ahead of a port restart, and
// returns its clients for the runner that will run next. A client next still
// asks for, with the same options, is handed over as it is: its lease is not
// given back, and its timers run on while the ports are down. The others
// release theirs here, as Stop would. Stop, which follows, finds nothing
// left to release.
//
// The address a lease put on the interface goes with this runner's workers;
// the next runner writes it to its own when it takes the client.
func (r *Runner) DHCPHandOver(next *config.Config) *DHCPCarry {
	want := dhcpConfigured(next)
	r.dhcpMu.Lock()
	st := &r.dhcp
	stop := st.stop
	st.stop, st.stopped = nil, true
	now := r.vrrpNow()
	carry := &DHCPCarry{clients: map[config.LogicalIf]*dhcpIf{}}
	var gone []*dhcpIf
	for _, d := range st.order {
		if w := want[d.lif]; w != nil {
			if _, opts := dhcpOptions(next, d.lif, w); opts == d.opts {
				d.held = nil
				carry.clients[d.lif] = d
				continue
			}
		}
		d.c.Release(now)
		d.leaving = true
		gone = append(gone, d)
	}
	r.dhcpFlush(gone)
	st.order = nil
	r.dhcpMu.Unlock()
	if stop != nil {
		close(stop)
		r.dhcpWG.Wait()
	}
	return carry
}

// dhcpAddr is the leased address on an interface, written to the workers.
// Under dhcpMu.
func (r *Runner) dhcpAddr(ifID uint16) netip.Prefix {
	for _, d := range r.dhcp.order {
		if d.ifID == ifID {
			return d.addr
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

// DHCPLeases returns the leases the clients hold, per interface.
func (r *Runner) DHCPLeases() map[config.LogicalIf]dhcp.Lease {
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	out := map[config.LogicalIf]dhcp.Lease{}
	for _, d := range r.dhcp.order {
		if l, ok := d.c.Lease(); ok {
			out[d.lif] = l
		}
	}
	return out
}

// DHCPChange is one reported change of a client: of its state, or of the
// address or router it holds.
type DHCPChange struct {
	If       config.LogicalIf
	From, To dhcp.State
	Addr     netip.Prefix // invalid: none
	Router   netip.Addr
}

// DHCPStatus is one client as `show dhcp` reports it.
type DHCPStatus struct {
	If    config.LogicalIf
	State dhcp.State
	Lease dhcp.Lease
	Bound bool // Lease is valid
}

// DHCPStatus returns every client, sorted by interface.
func (r *Runner) DHCPStatus() []DHCPStatus {
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	out := make([]DHCPStatus, 0, len(r.dhcp.order))
	for _, d := range r.dhcp.order {
		l, ok := d.c.Lease()
		out = append(out, DHCPStatus{If: d.lif, State: d.c.State(), Lease: l, Bound: ok})
	}
	return out
}
