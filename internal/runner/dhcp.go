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
// change keeps its lease.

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
	sig  string // ifID, port, domain and options: a change makes another client
	c    *dhcp.Client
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
	sinkOn  bool // the workers have the sink
}

func dhcpName(lif config.LogicalIf) string {
	if lif.VLAN != 0 {
		return fmt.Sprintf("%s.%d", lif.Device, lif.VLAN)
	}
	return lif.Device
}

// dhcpWanted is the clients the configuration asks for, each with its
// options. One whose interface, device or MAC is not there is left out.
func (r *Runner) dhcpWanted(cfg *config.Config) []*dhcpIf {
	var out []*dhcpIf
	add := func(lif config.LogicalIf, d *config.DHCPConfig) {
		ifID, ok1 := r.IfID(lif)
		vlan := lif.VLAN
		var bd dataplane.BdID
		var port uint16
		var mac [6]byte
		var ok2, ok3 bool
		if lif.Device == config.IRBDevice {
			// An irb unit asks on its bridge domain: its frames name the
			// gateway (the dataplane bridges them in), come from the
			// gateway's MAC and are untagged, its number being no VLAN.
			// Until it is the gateway of the domain the configuration gives
			// it, it waits for that domain's change (SetBridgeIRB), as its
			// virtual routers do: started now it would ask on no LAN, or on
			// the one it is leaving. Nothing to warn about.
			name, bdc := config.IRBBridge(cfg, lif.VLAN)
			if !ok1 || bdc == nil {
				return
			}
			bd = r.BdIDs[name]
			var at uint16
			var on bool
			r.ExecOne(func(dp *dataplane.Dataplane) { at, on = dp.BVIFor(bd) })
			if !on || at != ifID {
				return
			}
			port, ok2 = ifID, true
			mac, ok3, vlan = r.bviMAC(name, bdc), true, 0
		} else {
			port, ok2 = r.TxPort(lif.Device)
			mac, ok3 = r.MACBytes(lif.Device)
		}
		if !ok1 || !ok2 || !ok3 {
			slog.Warn("dhcp: interface not there, no client", "interface", dhcpName(lif))
			return
		}
		cid := config.ParseClientID(d.ClientID)
		host := d.Hostname
		if host == "" {
			host = cfg.System.Hostname
		}
		o := dhcp.Options{MAC: mac, VLAN: vlan, ClientID: cid, Hostname: host, VendorClass: d.VendorClass}
		// The domain too: a unit that moves to another one asks again there.
		out = append(out, &dhcpIf{lif: lif, ifID: ifID, port: port, seen: dhcp.Init,
			sig: fmt.Sprintf("%d %d %d %x %d %x %q %q", ifID, port, bd, o.MAC, o.VLAN, o.ClientID, o.Hostname, o.VendorClass),
			c:   dhcp.New(o)})
	}
	for name, ifc := range cfg.Interfaces {
		if ifc.Inactive {
			continue
		}
		if ifc.DHCP != nil {
			add(config.LogicalIf{Device: name}, ifc.DHCP)
		}
		for vid, sub := range ifc.VLANs {
			if !sub.Inactive && sub.DHCP != nil {
				add(config.LogicalIf{Device: name, VLAN: vid}, sub.DHCP)
			}
		}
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
	for _, w := range wanted {
		if d := old[w.lif]; d != nil && d.sig == w.sig {
			order = append(order, d)
			delete(old, w.lif)
			continue
		}
		order = append(order, w)
		fresh = append(fresh, w)
	}
	for _, d := range st.order {
		if old[d.lif] == d {
			d.c.Release(now)
			gone = append(gone, d)
		}
	}
	if len(gone) == 0 && len(fresh) == 0 {
		return
	}
	// The interfaces that stop taking replies first: one that is replaced
	// may come back with the same ifID.
	r.Exec(func(dp *dataplane.Dataplane) {
		for _, d := range gone {
			dp.SetDHCP(d.ifID, false)
		}
		for _, d := range order {
			dp.SetDHCP(d.ifID, true)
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

// dhcpFlush sends what the clients queued, writes each one's lease to the
// workers when it changed, reports it, and rings the hook once if any did.
// Under dhcpMu.
func (r *Runner) dhcpFlush(clients []*dhcpIf) {
	var frames []dataplane.RawFrame
	changed := false
	for _, d := range clients {
		for _, f := range d.c.Frames() {
			frames = append(frames, dataplane.RawFrame{Port: d.port, Data: f})
		}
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
			r.Exec(func(dp *dataplane.Dataplane) {
				if was.IsValid() {
					r.delAddr(dp, d.ifID, was, nil)
				}
				if addr.IsValid() {
					r.addAddr(dp, d.ifID, addr)
				}
			})
		}
		d.addr, d.router = addr, router
		changed = true
	}
	r.txSlow(frames)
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
	}
	r.dhcpFlush(st.order)
	st.order = nil
	r.dhcpMu.Unlock()
	if stop != nil {
		close(stop)
		r.dhcpWG.Wait()
	}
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
