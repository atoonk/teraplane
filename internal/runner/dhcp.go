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
// server alone (a renewal, a RELEASE) goes to the next hop the table of its
// interface has toward the server, so it reaches a server behind a relay, but
// only when that next hop is on its own interface (dataplane.NextHopOn4), and
// as a frame on its own port; see dhcpRoute. A lease not in use is not routed
// at all: the table's route to its server is somebody else's.
//
// A lease is given back (RELEASE) only once the commit that takes its client
// away stands. A commit that is being applied parks the client (StageDHCP):
// its address goes, its lease stays. The SetDHCP that ends the commit gives
// the lease back; the one that undoes a rejected commit puts the client back
// where it was. Across a port restart the runner that starts decides, for the
// same reason. A RELEASE that cannot leave yet (a bond with no member in the
// bundle, a link that is down) waits for the link, dhcpReleaseFor at most.
//
// Stopping is not that: the daemon that stops hands its leases to the next
// start, which asks for each address again (INIT-REBOOT, dhcp_saved.go), when
// it has them on disk (SetDHCPKeep). Only then is a lease not given back at a
// stop; with none on disk the stop gives every lease back, as it always did.

import (
	"cmp"
	"fmt"
	"log/slog"
	"maps"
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

// dhcpReleaseFor is how long a RELEASE waits for a link to send it on. After
// a port restart the link may be dark for seconds, and an LACP bundle forms
// only after that. Then it is sent anyway: the lease runs out by itself.
const dhcpReleaseFor = 15 * time.Second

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
// options and the MAC it sends from. For an irb unit that is not all: the LAN
// is its domain's members (dhcpWithin), which a gateway's number does not
// say. A port restart numbers the gateways afresh, and two domains may have
// one gateway MAC.
type dhcpID struct {
	mac  [6]byte
	opts dhcpOpts
}

// dhcpIf is the client of one logical interface.
type dhcpIf struct {
	lif  config.LogicalIf
	ifID uint16
	// port is what its frames name: the device's, the bond's (TxPort), or for
	// an irb unit its gateway's. A gateway belongs to one bridge domain for
	// good, so a unit that moves to another domain has another port, and is
	// another client.
	port uint16
	// links are where the link under the interface is read: whether a
	// RELEASE can leave now (dhcpCanSend). One for a port, a VLAN or a bond;
	// none for an irb unit, which has members.
	links []dhcpLink
	// members are the ports of an irb unit's bridge domain, as of the last
	// commit that kept the client: the LAN its lease came from. Its RELEASE
	// leaves out of each of them (dhcpIntoLAN), not by the gateway, which may
	// be out of the domain by then, or a gateway of another LAN.
	members []dhcpMember
	id      dhcpID
	table   string // the table the interface is bound to
	c       *dhcp.Client
	// reuse: `reuse-lease-if-silent`. It is no part of the client's identity
	// (dhcpOpts): a change of it keeps the client, and dhcp.Client.SetReuse
	// says what it does to a client that lives.
	reuse bool
	// optionOff: the option was just taken away from a client that used a
	// lease nobody confirmed; dhcpDecide says so, and clears it.
	optionOff bool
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
	// or in this table before a commit that moved it away and was undone,
	// and keeps it against another that did not (dhcpConflict), until the
	// next flush has decided.
	claim bool
	// via is the MAC of the next hop its last routed message left by, and
	// viaTo the server that message was for; direct sends its RELEASE there
	// without routing (a lease given back by a runner that never had its
	// routes, or after the commit took them). A next hop noted for another
	// server is not this one's: viaFor.
	via    [6]byte
	viaTo  netip.Addr
	direct bool
	// parked: a commit being applied took the client away. Its address is
	// withdrawn and its lease kept, until the commit stands (released) or is
	// undone (back in use).
	parked bool
	// bare: its interface is gone and its port is not; it only has a RELEASE
	// to send, and nothing of it is in the workers.
	bare bool
	// until: its RELEASE waits for the link, this long at most (dhcpState.pending).
	until time.Time
	// gave is the address that RELEASE gives back, and gaveTo the server it
	// is for.
	gave, gaveTo netip.Addr
	// unstarted: made by a step of a commit that is not decided yet. It asks
	// for nothing until the commit stands: the client it replaces still has
	// its lease, and a server that knows both by one MAC would hand the new
	// one the same address, which the RELEASE of the old one then takes.
	unstarted bool
	// moved: the commit being applied moved the interface to another table
	// (dhcpForget), and no address of the lease is written until the commit
	// is decided (dhcpDecide). movedFrom is the table it left, when its lease
	// was in use there, and empty when it was not: until the commit is
	// decided the lease keeps other clients off its network there
	// (dhcpConflict); undone, it is used there again ahead of them.
	moved     bool
	movedFrom string
	// used: parked while its lease was in use. Until the commit is decided
	// the lease still keeps other clients off its network (dhcpConflict): an
	// undo finds it free.
	used bool
	// addr and router are the lease as last written to the workers and
	// reported; addr is invalid while none is (no lease, or one not used).
	addr   netip.Prefix
	router netip.Addr
	seen   dhcp.State
}

// same reports whether w is d unchanged: the same interface, port and
// identity, and for an irb unit a domain that still has every member it had.
// Anything else is another client.
func (d *dhcpIf) same(w *dhcpIf) bool {
	return d.ifID == w.ifID && d.port == w.port && d.id == w.id && dhcpWithin(d.members, w.members)
}

// dhcpWithin reports whether every member of had is one of has: the LAN a
// lease was got on is still all there. A member that left may be the one the
// server is behind; one that joined changes nothing.
func dhcpWithin(had, has []dhcpMember) bool {
	for _, m := range had {
		if !slices.ContainsFunc(has, func(o dhcpMember) bool { return o.dev == m.dev && o.vlan == m.vlan }) {
			return false
		}
	}
	return true
}

// viaFor is the next hop d last sent by, when that was toward server.
func (d *dhcpIf) viaFor(server netip.Addr) [6]byte {
	if d.viaTo != server {
		return [6]byte{}
	}
	return d.via
}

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
	// parked is the clients a commit being applied took away (StageDHCP),
	// until the SetDHCP that ends or undoes it.
	parked map[config.LogicalIf]*dhcpIf
	// pending is the clients whose RELEASE waits for a link to leave by.
	pending []*dhcpIf
	// late is what the runner before this one had waiting so (StartCarrying),
	// until the first SetDHCP has taken it.
	late []*dhcpIf
	// static is the IPv4 addresses the configuration has, as of the last
	// SetDHCP: what a lease must not collide with.
	static []dhcpAddrOf
	sinkOn bool // the workers have the sink
	// saved is the leases the daemon before this one kept (CarrySavedDHCP),
	// until the first SetDHCP has used them.
	saved map[config.LogicalIf]DHCPRecord
	// changed and last are the daemon's side of keeping leases (SetDHCPKeep);
	// told is what changed was last told, if toldSet.
	changed func([]DHCPRecord)
	last    func([]DHCPRecord) bool
	told    []DHCPRecord
	toldSet bool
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

// dhcpLink is one link a client's frames can leave by (config.LinkAt).
type dhcpLink = config.Link

// dhcpMember is one port of a bridge domain: a device, or a VLAN of one
// (whose frames carry the tag), and the link under it.
type dhcpMember struct {
	dev  string
	vlan uint16
	link dhcpLink
}

// dhcpAt is where a client sends from (dhcpWhere).
type dhcpAt struct {
	port    uint16
	mac     [6]byte
	links   []dhcpLink
	members []dhcpMember
}

// dhcpWhere is where the client of lif, numbered ifID, sends from: the port
// its frames name, the MAC they come from, and the links a RELEASE waits for.
// False when that is not there.
//
// An irb unit asks on its bridge domain: its frames name the gateway (the
// dataplane bridges them in), come from the gateway's MAC and are untagged,
// its number being no VLAN. Its RELEASE leaves out of the domain's members
// (dhcpIntoLAN). Until it is the gateway of the domain the configuration gives
// it, it has nowhere to ask: it waits for that domain's change
// (SetBridgeIRB), as its virtual routers do.
func (r *Runner) dhcpWhere(cfg *config.Config, lif config.LogicalIf, ifID uint16) (dhcpAt, bool) {
	if lif.Device != config.IRBDevice {
		port, ok1 := r.TxPort(lif.Device)
		mac, ok2 := r.MACBytes(lif.Device)
		return dhcpAt{port: port, mac: mac, links: []dhcpLink{config.LinkAt(cfg, lif.Device)}}, ok1 && ok2
	}
	name, bdc := config.IRBBridge(cfg, lif.VLAN)
	if bdc == nil {
		return dhcpAt{}, false
	}
	bd := r.BdIDs[name]
	var gw uint16
	var on bool
	r.ExecOne(func(dp *dataplane.Dataplane) { gw, on = dp.BVIFor(bd) })
	if !on || gw != ifID {
		return dhcpAt{}, false
	}
	return dhcpAt{port: ifID, mac: r.bviMAC(name, bdc), members: dhcpMembers(cfg, name)}, true
}

// dhcpMembers is the ports cfg gives bridge domain name.
func dhcpMembers(cfg *config.Config, name string) []dhcpMember {
	var out []dhcpMember
	for _, dev := range slices.Sorted(maps.Keys(cfg.Interfaces)) {
		ifc := cfg.Interfaces[dev]
		if ifc.Inactive {
			continue
		}
		link := config.LinkAt(cfg, dev)
		if ifc.Bridge == name {
			out = append(out, dhcpMember{dev: dev, link: link})
		}
		for _, vid := range slices.Sorted(maps.Keys(ifc.VLANs)) {
			if sub := ifc.VLANs[vid]; !sub.Inactive && sub.Bridge == name {
				out = append(out, dhcpMember{dev: dev, vlan: vid, link: link})
			}
		}
	}
	return out
}

// dhcpWanted is the clients the configuration asks for, each with its
// options. One whose interface, device or MAC is not there is left out.
func (r *Runner) dhcpWanted(cfg *config.Config) []*dhcpIf {
	var out []*dhcpIf
	for lif, d := range dhcpConfigured(cfg) {
		ifID, ok := r.IfID(lif)
		if !ok && lif.Device == config.IRBDevice {
			continue // not the gateway of a domain (dhcpWhere)
		}
		at, ok := r.dhcpWhere(cfg, lif, ifID)
		if !ok {
			if lif.Device != config.IRBDevice {
				slog.Warn("dhcp: interface not there, no client", "interface", dhcpName(lif))
			}
			continue
		}
		o, opts := dhcpOptions(cfg, lif, d)
		o.MAC = at.mac
		if lif.Device == config.IRBDevice {
			o.VLAN, opts.vlan = 0, 0 // its frames go into the domain untagged
		}
		out = append(out, &dhcpIf{lif: lif, ifID: ifID, port: at.port, links: at.links, members: at.members,
			seen: dhcp.Init, id: dhcpID{at.mac, opts}, table: dhcpTable(cfg, lif), c: dhcp.New(o), reuse: d.ReuseLeaseIfSilent})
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
	if l, ok := d.c.Lease(); ok {
		d.gave, d.gaveTo = l.Addr.Addr(), l.Server
	}
	d.c.Release(now)
	d.leaving = true
	d.held = nil
	d.keep = keep
}

// dhcpBinding is what a server holds for a client, and what one RELEASE
// ends: an address, at that server, for the client as the server knows it.
// That is its client identifier when it sends one, and its MAC when it does
// not (RFC 2131, 4.2); never the interface it asks from. A client identifier
// moved to another port is the same client to the server, and a RELEASE from
// the first port ends the lease the second one holds.
type dhcpBinding struct {
	mac      [6]byte // zero when clientID names the client
	clientID string
	addr     netip.Addr
	server   netip.Addr
}

// binding is the one d holds, or, of a client that is leaving, the one its
// RELEASE gives back. False when it has neither.
func (d *dhcpIf) binding() (dhcpBinding, bool) {
	b := dhcpBinding{clientID: d.id.opts.clientID, addr: d.gave, server: d.gaveTo}
	if b.clientID == "" {
		b.mac = d.id.mac
	}
	if !d.leaving {
		l, ok := d.c.Lease()
		if !ok {
			return b, false
		}
		b.addr, b.server = l.Addr.Addr(), l.Server
	}
	return b, b.addr.IsValid()
}

// dhcpSuperseded takes out of the RELEASEs that wait the ones for the binding
// d has just sent the RELEASE of, d's own included: one RELEASE ends a
// binding. Only once one has left: a client that has to wait itself takes no
// other's place in the wait. Under dhcpMu.
func (r *Runner) dhcpSuperseded(d *dhcpIf) {
	b, ok := d.binding()
	if !ok {
		return
	}
	r.dhcp.pending = slices.DeleteFunc(r.dhcp.pending, func(p *dhcpIf) bool {
		pb, ok := p.binding()
		return p == d || ok && pb == b
	})
}

// SetDHCP reconciles the clients with cfg. A client whose interface, MAC and
// options are unchanged keeps going, lease and all. One that is gone or
// changed gives its lease back (RELEASE) and its address is withdrawn; a
// changed one starts again from DISCOVER. Every lease is checked against
// cfg's addresses again (dhcpConflict): the engine calls this at the end of
// every commit, whatever it changed, and when it undoes one: a client an
// earlier StageDHCP parked is given back here, or goes on where it was if cfg
// has it again.
func (r *Runner) SetDHCP(cfg *config.Config) { r.setDHCP(cfg, false) }

// StageDHCP is SetDHCP for a step of a commit that may still be rejected:
// nothing is given back. A client that is gone or changed is parked: off its
// interface, its address withdrawn, its lease kept. The SetDHCP that follows,
// with this configuration or with the one before it, decides.
func (r *Runner) StageDHCP(cfg *config.Config) { r.setDHCP(cfg, true) }

func (r *Runner) setDHCP(cfg *config.Config, stage bool) {
	now := r.vrrpNow()
	wanted := r.dhcpWanted(cfg)
	static := dhcpAddrs(cfg)
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	defer r.dhcpPublish() // before the unlock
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
		p := st.parked[w.lif]
		if p != nil && !(p.port == w.port && p.id == w.id && dhcpWithin(p.members, w.members)) {
			p = nil
		}
		// One that a step of this commit made, and that has asked for
		// nothing, gives way to the one the commit parked: the commit is
		// being undone, and that one has the lease (its domain had fewer
		// members, say, and this one fits the domain as it was too).
		if d := old[w.lif]; d != nil && d.same(w) && !(d.unstarted && p != nil) {
			d.table = w.table // a commit may have moved the interface (Rebind)
			d.links = w.links
			if !stage && d.reuse != w.reuse { // not in a step: an undo could not give the address back
				d.reuse = w.reuse
				d.optionOff = !w.reuse && d.c.State() == dhcp.Unconfirmed
				d.c.SetReuse(w.reuse, now)
			}
			if !stage {
				// The members it has when the commit stands. Not in a
				// step: an undo must find the client as it was.
				d.members = w.members
			}
			order = append(order, d)
			delete(old, w.lif)
			continue
		}
		if p != nil {
			// The commit that took it away is being undone: it goes on, and
			// the flush below puts its address back. Nothing of it is in
			// the workers, so it takes the interface as it is numbered now
			// (the undo may have made a VLAN again).
			delete(st.parked, w.lif)
			// A lease that was in use is used again, ahead of another's
			// that collides with it.
			p.claim = p.used
			p.parked, p.used, p.direct, p.keep, p.table = false, false, false, nil, w.table
			p.ifID, p.links, p.members = w.ifID, w.links, w.members
			order = append(order, p)
			continue
		}
		order = append(order, w)
		c := st.carry[w.lif]
		delete(st.carry, w.lif)
		switch {
		case c != nil && c.id == w.id && dhcpWithin(c.members, w.members):
			// The client the runner before this one ran here, same MAC and
			// options: it goes on where it was, on the interface as it is
			// numbered now, with a renewal it had waiting. Its lease is
			// written to these workers by the flush below, which finds none
			// there (addr is unset).
			w.c, w.seen, w.held, w.heldUntil = c.c, c.seen, c.held, c.heldUntil
			w.claim, w.via, w.unstarted = c.used, c.via, c.unstarted
			if l, ok := w.c.Lease(); ok {
				w.viaTo = l.Server // what the old runner noted (dhcpViaNow)
				slog.Info("dhcp: lease kept across the port restart", "interface", dhcpName(w.lif), "address", l.Addr)
			}
			continue
		case c != nil:
			// Its MAC, options or LAN changed with the restart: the old lease
			// is given back, from this runner's port (an irb unit's, out of
			// the ports its domain had), and a new client starts.
			g := &dhcpIf{lif: w.lif, ifID: w.ifID, port: w.port, links: w.links, members: dhcpRelinked(cfg, c.members), id: c.id,
				table: w.table, c: c.c, seen: c.seen, via: c.via, direct: true, bare: w.lif.Device == config.IRBDevice}
			g.release(now, nil)
			gone = append(gone, g)
		}
		st.dhcpResume(w)
		fresh = append(fresh, w)
	}
	st.dhcpUnclaimed()
	for lif, c := range st.carry {
		// `dhcp` went with the restart: the lease is given back from the
		// interface, to the next hop the old runner sent by. With a VLAN that
		// went too, from its port, which is all a frame needs. With a device
		// that went there is nothing to send from: the restart had to stand
		// before anything was given back, and now the port is closed. The
		// lease runs out at the server.
		ifID, ok1 := r.IfID(lif)
		at, ok2 := r.dhcpWhere(cfg, lif, ifID)
		if lif.Device == config.IRBDevice {
			// Out of the ports its domain had, whatever the unit is now.
			at, ok1, ok2 = dhcpAt{members: dhcpRelinked(cfg, c.members)}, false, true
		}
		if !ok2 {
			slog.Warn("dhcp: the interface went with the port restart; its lease is not given back, and runs out",
				"interface", dhcpName(lif))
			continue
		}
		g := &dhcpIf{lif: lif, ifID: ifID, port: at.port, links: at.links, members: at.members, id: c.id, c: c.c,
			seen: c.seen, via: c.via, direct: true, bare: !ok1}
		g.release(now, nil)
		gone = append(gone, g)
	}
	st.carry = nil
	for _, p := range st.late {
		// A RELEASE the runner before this one could not send: it waits on
		// here, for the same link, until the time it was given. A second
		// port restart is no reason to lose it.
		if p.lif.Device == config.IRBDevice {
			// Out of the ports its domain had (dhcpIntoLAN): nothing of the
			// unit as it is now says where its lease came from.
			p.members, p.bare = dhcpRelinked(cfg, p.members), true
			st.pending = append(st.pending, p)
			continue
		}
		ifID, _ := r.IfID(p.lif)
		at, ok := r.dhcpWhere(cfg, p.lif, ifID)
		if !ok {
			slog.Warn("dhcp: the interface went with the port restart; the release that waited for its link is not sent",
				"interface", dhcpName(p.lif))
			continue
		}
		p.port, p.links, p.bare = at.port, at.links, true
		st.pending = append(st.pending, p)
	}
	st.late = nil
	for _, d := range st.order {
		if old[d.lif] != d {
			continue
		}
		if stage {
			// The next hop toward its server is noted while its routes are
			// still in: the lease may be given back after they went.
			d.via, d.parked, d.held, d.keep = r.dhcpViaNow(d), true, nil, dhcpStatic(static, d.lif)
			// Its address may be off already: a step before this one moved
			// the interface to another table (dhcpForget).
			d.used = d.addr.IsValid() || d.movedFrom != ""
			if l, ok := d.c.Lease(); ok {
				d.viaTo = l.Server
			}
			if st.parked == nil {
				st.parked = map[config.LogicalIf]*dhcpIf{}
			}
			if was := st.parked[d.lif]; was != nil {
				// Two changes of one interface in one commit: the first one
				// parked is what the configuration before the commit had,
				// and this one never stood.
				d.parked, d.used, d.direct = false, false, true
				d.release(now, d.keep)
			} else {
				st.parked[d.lif] = d
			}
		} else {
			d.via = r.dhcpViaNow(d) // for a RELEASE that has to wait for its link (dhcpSend)
			d.release(now, dhcpStatic(static, d.lif))
		}
		gone = append(gone, d)
	}
	if !stage {
		// The commit stands, with or without them: what is still parked is
		// given back, as a frame from its port (its interface, its address
		// and its routes may all be gone).
		for _, p := range st.parked {
			p.parked, p.used, p.direct, p.bare = false, false, true, true
			p.release(now, nil)
			gone = append(gone, p)
		}
		st.parked = nil
	}
	// The interfaces that stop taking replies first: one that is replaced
	// may come back with the same ifID.
	if len(gone) > 0 || len(fresh) > 0 || !slices.Equal(order, st.order) {
		r.Exec(func(dp *dataplane.Dataplane) {
			for _, d := range gone {
				if !d.bare {
					dp.SetDHCP(d.ifID, false, [6]byte{})
				}
			}
			for _, d := range order {
				dp.SetDHCP(d.ifID, true, d.id.mac)
			}
		})
	}
	// A client starts when the commit that made it stands, and after what
	// it replaces was given back (gone is flushed first, below).
	for _, d := range fresh {
		d.unstarted = true
	}
	if !stage {
		for _, d := range order {
			if d.moved {
				// The commit is decided. Back in the table it was moved out
				// of, the lease is used there again ahead of any other; in
				// another table it is one lease among those.
				d.claim = d.claim || d.table == d.movedFrom
				d.moved, d.movedFrom = false, ""
			}
			if d.unstarted {
				d.unstarted = false
				d.c.Start(now)
			}
		}
	}
	st.order = order
	r.dhcpFlush(append(gone, order...))
	// A test that owns the clock takes the monitor's turns itself.
	if (len(order) > 0 || len(st.pending) > 0) && st.stop == nil && r.clock == nil {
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
	if why := r.dhcpStaticConflict(d, l); why != "" {
		return why
	}
	for _, o := range r.dhcp.order {
		if o != d && o.moved && o.movedFrom == d.table {
			if ol, ok := o.c.Lease(); ok {
				if why := dhcpCollides(l, dhcpName(o.lif)+" (leased)", ol.Addr); why != "" {
					return why
				}
			}
		}
		if o == d || o.table != d.table {
			continue
		}
		p := o.addr
		if !p.IsValid() && o.claim {
			// Only a claim its holder can make good: one whose own lease
			// collides with a configured address will not be used, and
			// must not keep this one out as well.
			if ol, ok := o.c.Lease(); ok && r.dhcpStaticConflict(o, ol) == "" {
				p = ol.Addr
			}
		}
		if p.IsValid() {
			if why := dhcpCollides(l, dhcpName(o.lif)+" (leased)", p); why != "" {
				return why
			}
		}
	}
	for _, o := range r.dhcp.parked {
		// A commit that is not decided yet took this one away. If it is
		// undone the client goes on with its lease, so nothing takes the
		// lease's place before then.
		if !o.used || o.lif == d.lif || o.table != d.table {
			continue
		}
		if ol, ok := o.c.Lease(); ok {
			if why := dhcpCollides(l, dhcpName(o.lif)+" (leased)", ol.Addr); why != "" {
				return why
			}
		}
	}
	return ""
}

// dhcpStaticConflict is dhcpConflict against the configured addresses alone.
func (r *Runner) dhcpStaticConflict(d *dhcpIf, l dhcp.Lease) string {
	for _, a := range r.dhcp.static {
		if a.table == d.table && a.lif != d.lif {
			if why := dhcpCollides(l, dhcpName(a.lif), a.addr); why != "" {
				return why
			}
		}
	}
	return ""
}

// dhcpCollides is why lease l cannot be used beside address p of other, or "".
func dhcpCollides(l dhcp.Lease, other string, p netip.Prefix) string {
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

// dhcpRoute is the frame for one packet a client has for its server alone:
// to the next hop the table of the client's interface has toward the server,
// on the client's own interface (dataplane.EgressOK). The frame leaves by the
// client's port as its broadcasts do, so the path looked up here is the path
// taken, whatever a route with several next hops would pick for the packet.
// EgressPending: the next hop has no MAC yet, and the ARP request for it is
// out.
func (r *Runner) dhcpRoute(d *dhcpIf, ip []byte) (dataplane.RawFrame, dataplane.EgressStatus) {
	st := dataplane.EgressStopped
	var via [6]byte
	dst := netip.AddrFrom4([4]byte(ip[16:20]))
	r.execWorker0(func(dp *dataplane.Dataplane) { via, st = dp.NextHopOn4(d.ifID, be32(dst)) })
	if st != dataplane.EgressOK {
		return dataplane.RawFrame{}, st
	}
	d.via, d.viaTo = via, dst
	return dataplane.RawFrame{Port: d.port, Data: d.c.FrameTo(via, ip)}, st
}

// dhcpViaNow is the next hop toward the server of d's lease as the workers
// have it now, or the one d last sent by for that server; zero when neither.
func (r *Runner) dhcpViaNow(d *dhcpIf) [6]byte {
	l, ok := d.c.Lease()
	if !ok {
		return [6]byte{}
	}
	via := d.viaFor(l.Server)
	if d.addr.IsValid() {
		r.execWorker0(func(dp *dataplane.Dataplane) {
			if mac, st := dp.NextHopOn4(d.ifID, be32(l.Server)); st == dataplane.EgressOK {
				via = mac
			}
		})
	}
	return via
}

// dhcpCanSend reports whether a frame of d would leave now: a link under its
// interface is up, and a bond has a member to send on. For an irb unit that is
// leaving, a port of its domain that is up and can send: the RELEASE leaves
// out of every port, and one up is a way to the server. Waiting for all of
// them would hold it back behind a port that is unplugged for good, while a
// client that replaces it with the same MAC asks the server first.
func (r *Runner) dhcpCanSend(d *dhcpIf) bool {
	if d.lif.Device == config.IRBDevice && d.leaving {
		ports := r.dhcpMemberPorts(d)
		if len(ports) == 0 {
			return false
		}
		ok := false
		for _, p := range ports {
			if r.dhcpLinkUp(p.link) {
				r.execWorker0(func(dp *dataplane.Dataplane) { ok = ok || dp.RawTxReady(p.port) })
			}
		}
		return ok
	}
	up := len(d.links) == 0
	for _, l := range d.links {
		if r.dhcpLinkUp(l) {
			up = true
			break
		}
	}
	if !up {
		return false
	}
	ok := true
	r.execWorker0(func(dp *dataplane.Dataplane) { ok = dp.RawTxReady(d.port) })
	return ok
}

// dhcpLinkUp reads a link a RELEASE waits for, raw (no hold: a frame leaves
// a link the moment it is up). A bond is its bundle, as VRRP reads it
// (vrrpLinkIsUp), and a kernel netdev its reading or operstate: a netdev that
// cannot be read at all counts as up, as it always has. A port the runner
// reads itself (dpdk, memif, vhost-user) is up only when it reads up: one
// that reads down (a memif or vhost-user port with no peer, a PMD with no
// carrier) or whose reading is not known (not read yet, a read that failed,
// a port restart) is no way out, and a RELEASE sent there would be lost while
// counted as given. It waits instead, for dhcpReleaseFor at most.
func (r *Runner) dhcpLinkUp(l dhcpLink) bool {
	if l.Bond != "" {
		return r.vrrpLinkIsUp(l)
	}
	up, known := r.portLinkAt(l)
	if l.Port == "" {
		return up || !known
	}
	return up && known
}

// dhcpMemberPort is a member of an irb unit's domain with the port this
// runner has for it.
type dhcpMemberPort struct {
	dhcpMember
	port uint16
}

// dhcpMemberPorts is the members of d's domain this runner has a port for:
// one whose device went has nothing to send from.
func (r *Runner) dhcpMemberPorts(d *dhcpIf) []dhcpMemberPort {
	var out []dhcpMemberPort
	for _, m := range d.members {
		if p, ok := r.TxPort(m.dev); ok {
			out = append(out, dhcpMemberPort{m, p})
		}
	}
	return out
}

// dhcpRelinked is members with the link under each as cfg has it (a device
// may have joined a bond since).
func dhcpRelinked(cfg *config.Config, members []dhcpMember) []dhcpMember {
	out := slices.Clone(members)
	for i, m := range out {
		if cfg.Interfaces[m.dev] != nil {
			out[i].link = config.LinkAt(cfg, m.dev)
		}
	}
	return out
}

// dhcpIntoLAN is the frames of an irb unit that is leaving, each sent out of
// every port of the domain its lease came from, tagged as the port is: not by
// the gateway, which by now may have left the domain, or have been given to
// another LAN (a domain made again, a port restart that numbered it afresh).
// The members of one domain are separate segments (else the domain loops),
// so the server gets one copy.
func (r *Runner) dhcpIntoLAN(d *dhcpIf, frames []dataplane.RawFrame) []dataplane.RawFrame {
	ports := r.dhcpMemberPorts(d)
	if len(ports) == 0 && len(frames) > 0 {
		slog.Warn("dhcp: no port of the bridge domain is left to give the lease back by; it runs out at the server",
			"interface", dhcpName(d.lif), "address", d.gave, "server", d.gaveTo)
	}
	var out []dataplane.RawFrame
	for _, f := range frames {
		for _, p := range ports {
			data := f.Data
			if p.vlan != 0 {
				data = make([]byte, 0, len(f.Data)+4)
				data = append(data, f.Data[:12]...)
				data = append(data, 0x81, 0x00, byte(p.vlan>>8), byte(p.vlan))
				data = append(data, f.Data[12:]...)
			}
			out = append(out, dataplane.RawFrame{Port: p.port, Data: data})
		}
	}
	return out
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
		switch f, st := r.dhcpRoute(d, ip); {
		case st == dataplane.EgressOK:
			frames = append(frames, f)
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
	st := d.c.State()
	return !ok || st != dhcp.Renewing || netip.AddrFrom4([4]byte(d.held[12:16])) != l.Addr.Addr()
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
		switch f, st := r.dhcpRoute(d, d.held); {
		case st == dataplane.EgressOK:
			frames = append(frames, f)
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
	r.dhcpSend(clients, false)
	if r.dhcpDecide(clients) {
		// A client gave way to another's claim, and that one was then not
		// used itself (it gave way to a third). No claim is left now, so
		// this pass is final: each lease against what is in use.
		r.dhcpDecide(clients)
	}
}

// dhcpSend sends what the clients queued. Under dhcpMu.
//
// A RELEASE ends a binding at the server, whoever holds it, so the RELEASEs
// are decided per binding, not per client. None is sent for a binding a live
// client holds (the same client identifier on a second port has the same
// lease). Of the clients that give one binding back, one sends: one whose
// link can take it now. When none can, all of them wait for their link
// (pending) and the first link back sends it; force (the runner is stopping,
// or the wait is over) sends it at once on the first one, link or none. The
// others are taken out of the wait only once a RELEASE has left. Two servers
// with one address that gave one identifier the same address look like one
// binding from here; the lease not given back runs out there.
func (r *Runner) dhcpSend(clients []*dhcpIf, force bool) {
	var frames []dataplane.RawFrame
	now := r.vrrpNow()
	send := func(d *dhcpIf) {
		var out []dataplane.RawFrame
		for _, f := range d.c.Frames() {
			out = append(out, dataplane.RawFrame{Port: d.port, Data: f})
		}
		out = append(out, r.dhcpUnicast(d, now)...)
		if d.lif.Device == config.IRBDevice && d.leaving {
			out = r.dhcpIntoLAN(d, out)
		}
		frames = append(frames, out...)
	}
	drop := func(d *dhcpIf) {
		d.c.Frames()
		d.c.Unicast()
	}
	// The RELEASEs go first: a client that replaces one with the same MAC
	// asks after the old binding has ended.
	var groups [][]*dhcpIf
	var rest []*dhcpIf
	at := map[dhcpBinding]int{}
	for _, d := range clients {
		if !d.leaving {
			rest = append(rest, d)
			continue
		}
		b, ok := d.binding()
		if !ok {
			send(d) // nothing to give back; whatever it queued goes
			continue
		}
		if r.dhcpHeldAgain(d, r.dhcp.order) {
			drop(d)
			r.dhcp.pending = slices.DeleteFunc(r.dhcp.pending, func(p *dhcpIf) bool { return p == d })
			continue
		}
		i, seen := at[b]
		if !seen {
			i = len(groups)
			at[b] = i
			groups = append(groups, nil)
		}
		groups[i] = append(groups[i], d)
	}
	for _, g := range groups {
		var by *dhcpIf
		for _, d := range g {
			if r.dhcpCanSend(d) {
				by = d
				break
			}
		}
		if by == nil && force {
			by = g[0]
		}
		if by == nil {
			for _, d := range g {
				if d.until.IsZero() {
					d.until = now.Add(dhcpReleaseFor)
					// Its address goes now, and its routes with it: the
					// RELEASE that leaves later goes to the next hop noted
					// when the lease was given back.
					d.direct = true
					r.dhcp.pending = append(r.dhcp.pending, d)
				}
			}
			continue
		}
		for _, d := range g {
			if d != by {
				drop(d)
			}
		}
		send(by)
		r.dhcpSuperseded(by)
	}
	for _, d := range rest {
		send(d)
	}
	r.txSlow(frames)
}

// dhcpPending sends the RELEASEs whose link came up, or whose wait is over.
func (r *Runner) dhcpPending(now time.Time) {
	st := &r.dhcp
	if len(st.pending) == 0 {
		return
	}
	// A binding one of whose RELEASEs can leave, or has waited long enough,
	// is decided now with all the others for it (dhcpSend): the one whose
	// link is up sends, and the rest are dropped.
	due := map[dhcpBinding]bool{}
	for _, d := range st.pending {
		if b, ok := d.binding(); ok && (!now.Before(d.until) || r.dhcpCanSend(d)) {
			due[b] = true
		}
	}
	var ready, wait []*dhcpIf
	for _, d := range st.pending {
		if b, ok := d.binding(); !ok || due[b] {
			ready = append(ready, d)
		} else {
			wait = append(wait, d)
		}
	}
	st.pending = wait
	ready = slices.DeleteFunc(ready, func(d *dhcpIf) bool {
		b, _ := d.binding()
		for _, p := range st.parked {
			// A client that holds this binding again was taken away by a
			// commit that is not decided. Undone, it goes on with the lease,
			// and this RELEASE would take it; if the commit stands the client
			// gives the lease back itself. It waits for that, whatever its
			// time: a commit is decided in a moment.
			if pb, ok := p.binding(); ok && pb == b {
				st.pending = append(st.pending, d)
				return true
			}
		}
		return r.dhcpHeldAgain(d, st.order)
	})
	r.dhcpSend(ready, true)
}

// dhcpHeldAgain reports whether one of clients holds the binding d's RELEASE
// would end: a client that started since, on this interface or another, as
// the same client to the same server, and was given the same address. The RELEASE is not
// sent then. Another server, or another client identifier, is another
// binding, and the first server is still to be told.
func (r *Runner) dhcpHeldAgain(d *dhcpIf, clients []*dhcpIf) bool {
	b, _ := d.binding()
	for _, o := range clients {
		if ob, ok := o.binding(); ok && !o.leaving && ob == b {
			slog.Info("dhcp: no release is sent; the lease is held again",
				"interface", dhcpName(d.lif), "by", dhcpName(o.lif), "address", d.gave, "server", d.gaveTo)
			return true
		}
	}
	return false
}

// dhcpDecide is the second half of dhcpFlush. It reports whether a client
// that held a claim ended up not using its lease: others decided against a
// claim that came to nothing, and are to be decided again.
func (r *Runner) dhcpDecide(clients []*dhcpIf) (again bool) {
	changed := false
	for _, d := range clients {
		var addr netip.Prefix
		var router netip.Addr
		conflict := ""
		l, ok := d.c.Lease()
		if !ok && !d.leaving {
			d.via, d.viaTo = [6]byte{}, netip.Addr{} // the lease ended: so did what was known of its server
		}
		// Not while a commit that moved its interface is undecided: the
		// workers have the interface in the new table already, and the client
		// is still decided against the old one. The SetDHCP that ends the
		// commit decides, in the table the interface ends in.
		if ok && !d.leaving && !d.parked && !d.moved {
			if conflict = r.dhcpConflict(d, l); conflict == "" {
				addr, router = l.Addr, l.Router
			}
		}
		if d.claim && !addr.IsValid() {
			again = true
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
			case d.seen == dhcp.Rebooting && state == dhcp.Unconfirmed && addr.IsValid():
				slog.Info("dhcp: no server answered; the lease of before the restart is used until a server answers",
					"interface", dhcpName(d.lif), "address", addr)
			case d.seen == dhcp.Rebooting && state == dhcp.Unconfirmed:
				slog.Info("dhcp: no server answered; the lease of before the restart is kept, and not used",
					"interface", dhcpName(d.lif), "because", conflict)
			case d.seen == dhcp.Rebooting && (state == dhcp.Init || state == dhcp.Selecting) && !d.leaving:
				why := "no answer"
				if d.c.Refused() {
					why = "the server refused (DHCPNAK)"
				}
				slog.Info("dhcp: the lease of before the restart is not confirmed; asking for a new one",
					"interface", dhcpName(d.lif), "because", why)
			case d.seen == dhcp.Unconfirmed && d.optionOff:
				slog.Info("dhcp: reuse-lease-if-silent was removed; the lease of before the restart is no longer used, and its address is withdrawn",
					"interface", dhcpName(d.lif), "address", d.addr)
			case d.seen == dhcp.Unconfirmed && (state == dhcp.Init || state == dhcp.Selecting) && !d.leaving:
				why := "it expired"
				if d.c.Refused() {
					why = "the server refused it (DHCPNAK)"
				}
				slog.Warn("dhcp: the lease of before the restart ended; its address is withdrawn",
					"interface", dhcpName(d.lif), "address", d.addr, "because", why)
			case state == dhcp.Init && d.seen == dhcp.Rebinding:
				slog.Warn("dhcp: the lease expired; its address is withdrawn", "interface", dhcpName(d.lif), "address", d.addr)
			case state == dhcp.Init && !d.leaving && d.seen != dhcp.Selecting:
				slog.Warn("dhcp: the server refused (DHCPNAK); asking again", "interface", dhcpName(d.lif), "from", d.seen)
			}
		}
		slog.Info("dhcp", "interface", dhcpName(d.lif), "from", d.seen, "to", state, "address", addr, "router", router)
		r.note(DHCPChange{If: d.lif, From: d.seen, To: state, Addr: addr, Router: router})
		d.seen, d.optionOff = state, false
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
	return again
}

// dhcpTurn is one turn of the monitor: the replies, then whatever is due.
func (r *Runner) dhcpTurn(pkts []dhcpPkt) {
	now := r.vrrpNow()
	r.dhcpMu.Lock()
	defer r.dhcpMu.Unlock()
	defer r.dhcpPublish() // before the unlock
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
	r.dhcpPending(now)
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
	if len(r.dhcp.pending) > 0 {
		wait = min(wait, dhcpHoldRetry)
	}
	return wait
}

// dhcpEnd ends the monitor for good: nothing starts again. It returns the
// clients, and the caller sends what they queued before unlocking; and the
// RELEASEs that wait for their link, which are the caller's too. Under
// dhcpMu; the returned function, called after the unlock, waits for the
// monitor to go.
func (r *Runner) dhcpEnd() (clients, pending []*dhcpIf, wait func()) {
	st := &r.dhcp
	stop := st.stop
	st.stop, st.stopped = nil, true
	clients, st.order = st.order, nil
	for _, p := range st.parked { // no commit ends while one is being applied; for completeness
		p.parked = false
		clients = append(clients, p)
	}
	st.parked = nil
	pending, st.pending = st.pending, nil
	pending, st.late = append(st.late, pending...), nil // late: a runner stopped before its first SetDHCP
	return clients, pending, func() {
		if stop != nil {
			close(stop)
			r.dhcpWG.Wait()
		}
	}
}

// dhcpStop ends the monitor for good (Stop) and gives every lease back,
// except the ones the daemon says are on disk for the next start (SetDHCPKeep):
// a RELEASE ends the lease at the server, and the next start asks for it.
// Before the workers stop: the RELEASEs need one to leave by.
func (r *Runner) dhcpStop() {
	r.dhcpMu.Lock()
	now := r.vrrpNow()
	kept, n := r.dhcpKeepAtStop() // before dhcpEnd: the daemon sees the leases as they are
	clients, pending, wait := r.dhcpEnd()
	if kept {
		// The leases are on disk, and the next start asks for them: they are
		// not given back. A RELEASE that waited for its link still leaves,
		// unless a client alive holds that binding.
		if n > 0 {
			slog.Info("dhcp: the leases are kept for the next start", "leases", n)
		}
		pending = slices.DeleteFunc(pending, func(p *dhcpIf) bool { return r.dhcpHeldAgain(p, clients) })
		r.dhcpSend(pending, true)
		r.dhcpMu.Unlock()
		wait()
		return
	}
	// Every lease is given back now, and a RELEASE that waited for its link
	// leaves now, link or none: there is no later. All in one decision: of
	// the clients that give one binding back, waiting or not, one sends, on a
	// link that is up if one of them has it.
	for _, d := range clients {
		d.release(now, nil)
	}
	r.dhcpSend(append(pending, clients...), true)
	r.dhcpDecide(clients)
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
	used      bool         // its lease was in use
	via       [6]byte      // the next hop toward its server, as the old runner had it
	unstarted bool         // it has asked for nothing yet: the next runner starts it
	members   []dhcpMember // an irb unit's: the LAN its lease came from
}

// DHCPCarry is what a runner that is stopping for a port restart hands the
// runner that replaces it (StartCarrying): its DHCP clients, and its ports'
// link state (link.go). A Start that fails leaves it whole, so the restore of
// the previous configuration starts with it too; once a runner started with
// it, it is used up.
type DHCPCarry struct {
	clients map[config.LogicalIf]*dhcpCarried
	// links is the stopping runner's link readings and what it last noted of
	// each (linkHandOver): a change during the restart is still a change, and
	// one that is not keeps its time.
	links map[string]linkCarried
	// linkOwed is the link changes the stopping runner noted that were not
	// drained yet: the next runner queues them again.
	linkOwed []LinkChange
	// oper is what the stopping runner's ports knew of their devices
	// (operHandOver): whether routing may use each, and why. Like links it is
	// read and never written, so the restore after a failed Start has it as
	// it was handed over.
	oper map[string]operCarried
	// pending is the RELEASEs that wait for their link: the next runner
	// sends them, on the port it has for the device.
	pending []*dhcpIf
	// saved is the leases a daemon kept across its restart (CarrySavedDHCP).
	saved map[config.LogicalIf]DHCPRecord
}

// DHCPHandOver ends this runner's part in DHCP ahead of a port restart, and
// returns its clients for the runner that will run next. Nothing is given
// back here: the restart may fail, and the configuration restored then still
// wants them as they are. The next runner decides (SetDHCP): a client with
// the same MAC and options goes on, lease and all, ahead of another that
// was not using its lease; one with others, or whose `dhcp` went, gives its
// lease back and the first starts again. That holds for a client whose
// interface next does not have, too: a restart that fails restores the
// configuration that has it, and a lease given back here would be gone. The
// price is that a restart which stands and closed its port cannot give that
// lease back at all; it runs out at the server. Their timers run on while the
// ports are down. Stop, which follows, finds nothing left to release.
//
// The next hop toward each server is noted while this runner still has it:
// the next runner gives a lease back before its routes are in.
//
// The address a lease put on the interface goes with this runner's workers;
// the next runner writes it to its own when it takes the client.
//
// It also stops the link monitor and hands over the ports' link state
// (linkHandOver), so the next runner's link events follow on from this one's,
// and what each port's machine knows of its device (operHandOver), so a port
// restart is not a reason to change what routing was told of a link.
func (r *Runner) DHCPHandOver() *DHCPCarry {
	r.operRestarting() // while the monitor still runs: the last thing its machines are told
	links, owed := r.linkHandOver()
	oper := r.operHandOver() // the monitor is done: nothing changes what they know
	r.dhcpMu.Lock()
	clients, pending, wait := r.dhcpEnd()
	carry := &DHCPCarry{clients: map[config.LogicalIf]*dhcpCarried{}, pending: pending, links: links, linkOwed: owed, oper: oper}
	for _, d := range clients {
		carry.clients[d.lif] = &dhcpCarried{c: d.c, seen: d.seen, id: d.id, held: d.held, heldUntil: d.heldUntil,
			used: d.addr.IsValid(), via: r.dhcpViaNow(d), unstarted: d.unstarted, members: d.members}
	}
	r.dhcpMu.Unlock()
	wait()
	return carry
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
		if d.ifID != ifID {
			continue
		}
		if !d.moved {
			// A client using its lease in the table it leaves keeps that
			// network there until the commit is decided: one that is undone
			// must find it free, not taken by a client whose lease collides
			// with it. One that was not using it has nothing to keep
			// (movedFrom is empty), and like the first writes no address
			// until then (dhcpDecide).
			d.moved, d.movedFrom = true, ""
			if d.addr.IsValid() {
				d.movedFrom = d.table
			}
		}
		if !d.addr.IsValid() {
			return netip.Prefix{}
		}
		was := d.addr
		d.addr, d.router = netip.Prefix{}, netip.Addr{}
		if r.dhcp.hook != nil {
			r.dhcp.hook()
		}
		return was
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
