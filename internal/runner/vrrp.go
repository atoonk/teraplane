package runner

// VRRP on the control side. The protocol itself is internal/vrrp, a state
// machine per virtual router that knows nothing of interfaces or time but
// what it is told. This file drives one per configured group and address
// family: it feeds it the advertisements the workers hand over, the clock and
// the link state, sends what it wants sent, and tells the workers which
// virtual routers this router is the Active Router for (dataplane.SetVRRP),
// which is what makes them answer for the virtual addresses and take frames
// addressed to the virtual MAC.
//
// One goroutine (monitorVRRP) does all of it, under vrrpMu. A commit
// (SetVRRP) takes the same lock and reconciles: a virtual router the commit
// did not change keeps its instance and with it its state.

import (
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/vrrp"
)

const (
	// vrrpLinkPoll is how often the monitor reads link state, and the period
	// the receive budget below is counted over.
	vrrpLinkPoll = 250 * time.Millisecond
	// vrrpRxQueue advertisements wait for the monitor at most. vrrpRxBudget
	// per vrrpLinkPoll is what other routers' groups get per interface, and
	// what the interface's own get in all while the table has no entry for
	// them. vrrpRxFloor is the least one virtual router gets (vrrpBudget).
	vrrpRxQueue  = 4096
	vrrpRxBudget = 512
	vrrpRxFloor  = 64
	// vrrpRxMargin times what a virtual router hears in a vrrpLinkPoll from
	// one Active Router: room for several routers claiming at once, and for
	// a refill that comes late.
	vrrpRxMargin = 4
	// vrrpFastest is the shortest advertisement interval there is. A
	// version 3 Backup times the Active Router by the interval that router
	// advertises, not by its own, so that is what it may hear.
	vrrpFastest = 10 * time.Millisecond
	// vrrpRxKeep bytes of an advertisement are kept: the longest valid one
	// (IPv6, 16 addresses) is 304.
	vrrpRxKeep = 512
)

// vrrpKey names a virtual router: an interface, a VRID and an address family.
type vrrpKey struct {
	lif  config.LogicalIf
	vrid uint8
	v6   bool
}

func (k vrrpKey) String() string {
	fam := "ipv4"
	if k.v6 {
		fam = "ipv6"
	}
	return k.name() + " " + fam
}

// name is the virtual router as the configuration writes it in `follow`.
func (k vrrpKey) name() string {
	return fmt.Sprintf("%s vrrp %d", k.lif.Name(), k.vrid)
}

// tag is the 802.1Q tag its frames are built with: the VLAN of a VLAN
// interface. An IRB unit's number is no VLAN: its frames are built untagged
// and each member of the bridge domain adds its own tag.
func (k vrrpKey) tag() wire.VLAN {
	if k.lif.Device == config.IRBDevice {
		return 0
	}
	return k.lif.VLAN
}

// tagOf is the key's tag as the dataplane is given it (Interface.Tags).
func tagOf(cfg *config.Config, k vrrpKey) wire.VLAN {
	return cfg.Interfaces[k.lif.Device].Tags(k.tag())
}

// vrrpWant is a virtual router as the configuration asks for it, resolved
// against the running dataplane.
type vrrpWant struct {
	key vrrpKey
	// tag is what the frames are built with (key.tag, plus the mark of a
	// service-vlan whose outer tag is 802.1Q).
	tag    wire.VLAN
	cfg    vrrp.Config
	ifID   uint16 // the logical interface
	port   uint16 // what a frame for it names as its port (Runner.TxPort)
	owner  bool   // the addresses are the interface's own
	accept bool   // answer pings to the virtual addresses while Active
	// Where its link state is read (config.LinkAt): a bond (the bundle's
	// state), a kernel netdev, a port whose link the runner reads itself (a
	// dpdk, memif or vhost-user port), or none, and then the link counts as
	// up.
	bond, netdev, linkPort string
	// An IRB has no link of its own. It is up while a port of its bridge
	// domain is: bridged says it is an IRB, ports are where those are read.
	bridged bool
	ports   []vrrpLink
	// tracks are the other interfaces whose link it follows. cfg.Priority is
	// the configured priority; what the instance advertises is that less the
	// decrements of the tracked interfaces that are down.
	tracks []vrrpTrack
	// follows: it runs no protocol of its own and is whatever lead is
	// (`follow <interface> vrrp <id>`), as long as its own link is up. cfg
	// then holds its VRID and addresses and nothing else.
	follows bool
	lead    vrrpKey
	// bits runs beside cfg.Addrs: the prefix length of an address that
	// brings its subnet to the interface, 0 for one that does not.
	bits []uint8
}

// vrrpLink is where one link is read (config.LinkOf).
type vrrpLink = config.Link

// vrrpTrack is a tracked interface (`track <interface> [decrement <n>]`).
type vrrpTrack struct {
	name                   string
	bond, netdev, linkPort string // where its link is read, as for the router's own
	off                    bool   // not in the configuration: down
	// An irb unit is tracked through the ports of its bridge domain: up
	// while one of them is.
	bridged bool
	ports   []vrrpLink
	// decrement lowers the priority while the interface is down. Zero is the
	// other kind: the router leaves its group for as long.
	decrement uint8
}

func (t *vrrpTrack) up(r *Runner) bool {
	if t.bridged {
		// A port whose link cannot be read (a tunnel, a port never read) is no
		// evidence here: tracking was asked for to follow the ports that
		// say, and such a port would hold the interface up for good.
		for _, p := range t.ports {
			if up, readable := r.vrrpPortUp(p); up && readable {
				return true
			}
		}
		return false
	}
	return !t.off && r.vrrpLinkIsUp(vrrpLink{Bond: t.bond, Netdev: t.netdev, Port: t.linkPort})
}

// sig is everything about a virtual router that cannot change under a running
// instance. Priority, interval, preempt and accept can, and are not in it.
func (w *vrrpWant) sig() string {
	s := fmt.Sprintf("v%d owner=%t src=%s addrs=%v if=%d port=%d",
		w.cfg.Version, w.owner, w.cfg.Source, w.cfg.Addrs, w.ifID, w.port)
	if w.follows {
		// Which router it follows is not in it: that changes under a running
		// follower, which is then whatever the new one is.
		s += fmt.Sprintf(" follows bits=%v", w.bits)
	}
	return s
}

// group is the virtual router as a worker holds it.
func (w *vrrpWant) group(active bool) dataplane.VRRPGroup {
	g := dataplane.VRRPGroup{VRID: w.key.vrid, V6: w.key.v6, Active: active, Owner: w.owner, Accept: w.accept}
	for _, a := range w.cfg.Addrs {
		if w.key.v6 {
			g.Addrs6 = append(g.Addrs6, dataplane.IP6(a.As16()))
		} else {
			g.Addrs4 = append(g.Addrs4, be32(a))
		}
	}
	if w.key.v6 {
		g.Bits6 = append([]uint8(nil), w.bits...)
	} else {
		g.Bits4 = append([]uint8(nil), w.bits...)
	}
	return g
}

// prefixes are the virtual addresses with what each brings: its subnet for
// one written with a prefix length, itself alone for any other. Link-local
// addresses, which are in no table, are left out.
func (w *vrrpWant) prefixes() []netip.Prefix {
	var out []netip.Prefix
	for i, a := range w.cfg.Addrs {
		if a.Is6() && a.IsLinkLocalUnicast() {
			continue
		}
		bits := a.BitLen()
		if i < len(w.bits) && w.bits[i] != 0 {
			bits = int(w.bits[i])
		}
		out = append(out, netip.PrefixFrom(a, bits))
	}
	return out
}

// vrrpRouter is a running virtual router.
type vrrpRouter struct {
	vrrpWant
	// inst runs the protocol. A virtual router that follows another has
	// none: its state is fstate, set from the one it follows (vrrpFollow).
	inst    *vrrp.Instance
	fstate  vrrp.State
	fsince  time.Time // when fstate last changed
	ftook   uint64    // how often it became Active
	flinkUp bool      // its own link, as last read
	// fnext is when an Active follower announces its addresses again. It
	// sends no advertisement, and its forwarded packets leave from the
	// port's own MAC: without this nothing but the one announcement at
	// takeover would ever come from its virtual MAC, a switch would forget
	// the MAC (and flood what hosts send the gateway), and one announcement
	// lost would leave the MAC on the other router's port.
	fnext time.Time
	// active is what the workers were last told. It trails the instance's
	// state by the write in vrrpFlush and never leads it.
	active bool
	// What was last reported of it (vrrpReport).
	seen       vrrp.State
	seenPrio   uint8
	seenPseudo bool
	reported   bool
	// lastActive is the Active Router it was last seen Backup to.
	lastActive netip.Addr
	// seenRx is how many advertisements it had taken when its state last
	// changed: more since says another router was heard in this state.
	seenRx uint64
	// warnedOwn: the operator was told that advertisements arrive from this
	// router's own address.
	warnedOwn bool
	// since is the configuration it was created in (vrrpBudgets.gen): what
	// arrived before is not its to take.
	since uint64
}

// state is the virtual router's state, whichever way it comes by it.
func (rt *vrrpRouter) state() vrrp.State {
	if rt.inst != nil {
		return rt.inst.State()
	}
	return rt.fstate
}

type vrrpRxKey struct {
	ifID uint16
	vrid uint8
	v6   bool
}

// vrrpState is the runner's VRRP state, guarded by Runner.vrrpMu.
type vrrpState struct {
	// log takes the log lines VRRP writes, so that a slow log never holds
	// up the protocol (vrrpLogQueue).
	log     vrrpLogQueue
	routers map[vrrpKey]*vrrpRouter
	// stalePorts is set while SetVRRP resolves the configuration: whether a
	// bridge domain still has a port the configuration took out of it.
	stalePorts func(cfg *config.Config, bridge string) bool
	order      []*vrrpRouter // routers, sorted: everything is done in this order
	byRx       map[vrrpRxKey]*vrrpRouter
	// ifSig is, per logical interface, the groups last written to the
	// workers. An interface is written only when they differ.
	ifSig map[uint16]string
	// mirror is the Active address set the hook was last rung for.
	mirror string
	hook   func()
	// pulsed is every address the workers held since VRRPTakeAddrs last
	// asked (see there).
	pulsed map[vrrpHeld]struct{}
	// drops counts advertisements that reached no virtual router, per
	// interface and reason.
	drops map[uint16]map[string]uint64
	// skipped are the configured virtual routers that do not run.
	skipped []VRRPNotRunning

	stop    chan struct{}
	stopped bool // Stop ran: no monitor is started again
	sinkOn  bool // the workers have the sink
}

// ---- from the workers ----

type vrrpPkt struct {
	ifID uint16
	gen  uint64 // the configuration it arrived under (vrrpBudgets.gen)
	data []byte
}

// vrrpSink is where the workers leave advertisements for the monitor. It is
// called in the receive path, so it copies and never blocks: what does not
// fit is dropped and counted.
//
// Every virtual router configured here has a budget of its own, per
// interface, family and VRID, sized for what it can hear (vrrpBudget): no
// other group, on the same interface or another, misconfigured or flooding,
// can spend it. The table is rebuilt with every configuration, so a router
// starts each one from nothing used. Advertisements of VRIDs not configured
// on their interface, other routers' groups on the same LAN that are only
// counted, get vrrpRxBudget per interface and at most half the queue.
//
// The queue is shared, and a monitor held up (a commit, a slow log write)
// lets it fill. What a router hears from one Active Router at its interval
// may use all of it; anything past that (the margin, kept for elections and
// for floods) only three quarters. However many groups are flooded, a
// healthy heartbeat finds room.
type vrrpSink struct {
	ch      chan vrrpPkt
	budgets atomic.Pointer[vrrpBudgets]
	// spare: one of the interface's own for which the table has no entry
	// yet (a configuration being written), held to vrrpRxBudget in all.
	spare     atomic.Uint32
	usedOther [256]atomic.Uint32 // per interface (id modulo 256), since the last refill
	dropped   atomic.Uint64
	// droppedOther: advertisements of other VRIDs not read.
	droppedOther atomic.Uint64
}

// vrrpBudgetKey names one virtual router's share of the sink.
type vrrpBudgetKey struct {
	ifID uint16
	v6   bool
	vrid uint8
}

// vrrpBudgets is one configuration's table. It is never changed once
// published: the workers read it without a lock.
type vrrpBudgets struct {
	cells map[vrrpBudgetKey]*vrrpBudgetCell
	// gen counts configurations. A packet carries the one it arrived
	// under, and a virtual router created later never takes it: it was
	// meant for the router that was there before.
	gen uint64
}

type vrrpBudgetCell struct {
	used   atomic.Uint32 // since the last refill
	limit  uint32
	expect uint32 // what one Active Router sends in a vrrpLinkPoll
}

func newVRRPSink() *vrrpSink { return &vrrpSink{ch: make(chan vrrpPkt, vrrpRxQueue)} }

// vrrpBudgetKeyOf reads the family and VRID of an advertisement (l3 starts
// at the IP header). ok is false for one too short to say.
func vrrpBudgetKeyOf(ifID uint16, l3 []byte) (k vrrpBudgetKey, ok bool) {
	if len(l3) == 0 {
		return k, false
	}
	at := 0
	switch l3[0] >> 4 {
	case 4:
		at = int(l3[0]&0x0f)*4 + 1
	case 6:
		at, k.v6 = 40+1, true
	default:
		return k, false
	}
	if at >= len(l3) {
		return k, false
	}
	k.ifID, k.vrid = ifID, l3[at]
	return k, true
}

// VRRPPacket implements dataplane.VRRPSink.
func (s *vrrpSink) VRRPPacket(ifID uint16, l3 []byte) {
	var c *vrrpBudgetCell
	b := s.budgets.Load()
	if k, ok := vrrpBudgetKeyOf(ifID, l3); ok && b != nil {
		c = b.cells[k]
	}
	extra := true // past what one Active Router sends: three quarters of the queue
	if c != nil {
		n := c.used.Add(1)
		if n > c.limit {
			s.dropped.Add(1)
			return
		}
		extra = n > c.expect
	} else if s.spare.Add(1) > vrrpRxBudget {
		s.dropped.Add(1)
		return
	}
	if (extra && len(s.ch) >= vrrpRxQueue*3/4) || !s.put(ifID, b, l3) {
		s.dropped.Add(1)
	}
}

// VRRPOtherPacket implements dataplane.VRRPSink.
func (s *vrrpSink) VRRPOtherPacket(ifID uint16, l3 []byte) {
	if s.usedOther[ifID&0xff].Add(1) > vrrpRxBudget || len(s.ch) >= vrrpRxQueue/2 || !s.put(ifID, s.budgets.Load(), l3) {
		s.droppedOther.Add(1)
	}
}

func (s *vrrpSink) put(ifID uint16, b *vrrpBudgets, l3 []byte) bool {
	if len(l3) > vrrpRxKeep {
		l3 = l3[:vrrpRxKeep]
	}
	var gen uint64
	if b != nil {
		gen = b.gen
	}
	select {
	case s.ch <- vrrpPkt{ifID, gen, append([]byte(nil), l3...)}:
		return true
	default:
		return false
	}
}

// vrrpBudget is the advertisements one virtual router may hand the monitor
// per vrrpLinkPoll, given the interval it hears. A router at 10 ms hears 25
// in that time from its Active Router, and a Backup that misses three in a
// row takes over from a healthy one.
func vrrpBudget(d time.Duration) uint32 {
	return max(uint32(min(uint64(vrrpExpect(d))*vrrpRxMargin, 1<<30)), vrrpRxFloor)
}

// vrrpExpect is what one Active Router at interval d sends in a vrrpLinkPoll.
func vrrpExpect(d time.Duration) uint32 {
	if d <= 0 {
		d = time.Second
	}
	return uint32(min(uint64((vrrpLinkPoll+d-1)/d)+1, 1<<28))
}

// setBudgets replaces the table with one for the virtual routers now
// configured, each given the interval it hears, and returns its generation.
func (s *vrrpSink) setBudgets(heard map[vrrpBudgetKey]time.Duration) uint64 {
	b := &vrrpBudgets{cells: make(map[vrrpBudgetKey]*vrrpBudgetCell, len(heard)), gen: 1}
	if old := s.budgets.Load(); old != nil {
		b.gen = old.gen + 1
	}
	for k, d := range heard {
		b.cells[k] = &vrrpBudgetCell{limit: vrrpBudget(d), expect: vrrpExpect(d)}
	}
	s.budgets.Store(b)
	return b.gen
}

func (s *vrrpSink) refill() {
	if b := s.budgets.Load(); b != nil {
		for _, c := range b.cells {
			if c.used.Load() != 0 {
				c.used.Store(0)
			}
		}
	}
	if s.spare.Load() != 0 {
		s.spare.Store(0)
	}
	for i := range s.usedOther {
		if s.usedOther[i].Load() != 0 {
			s.usedOther[i].Store(0)
		}
	}
}

// more returns first and whatever else is queued behind it.
func (s *vrrpSink) more(first vrrpPkt) []vrrpPkt { return s.queued([]vrrpPkt{first}) }

// queued returns out and everything that is in the queue now.
func (s *vrrpSink) queued(out []vrrpPkt) []vrrpPkt {
	for {
		select {
		case p := <-s.ch:
			out = append(out, p)
		default:
			return out
		}
	}
}

// ---- configuration to virtual routers ----

// vrrpLinkOf says where the link state of the interface under a virtual
// router is read (config.LinkAt): a bond is its bundle, a port on a kernel
// netdev is that netdev, a dpdk, memif or vhost-user port is the runner's raw
// reading of it (LinkReading: its PMD, the netdev under it, its peer), and an
// interface with nothing to read (a tunnel, a dpdk virtual device with no
// interface under it) counts as up.
func vrrpLinkOf(cfg *config.Config, name string) vrrpLink {
	return config.LinkAt(cfg, name)
}

// vrrpSource4 picks the address IPv4 advertisements are sent from: an address
// of the interface itself. The owner's is its first one (RFC 9568 5.1.1.1,
// "the primary IPv4 address"); any other router sends from its address in the
// virtual address's subnet, where every router of the group can check it.
func vrrpSource4(virtual []netip.Addr, owner bool, ifAddrs []netip.Prefix) netip.Addr {
	var first netip.Addr
	for _, p := range ifAddrs {
		a := p.Addr()
		if !a.Is4() {
			continue
		}
		if owner {
			return a
		}
		if p.Contains(virtual[0]) {
			return a
		}
		if !first.IsValid() {
			first = a
		}
	}
	return first
}

// vrrpAddrs6 orders an IPv6 virtual router's addresses the way an
// advertisement must list them, link-local first (RFC 9568 5.2.9), and picks
// the link-local address advertisements are sent from. A router that does
// not own the addresses and was given no link-local one gets the one derived
// from the virtual MAC, which is the one a host would form for it.
//
// The source is the interface's own link-local: a configured one that is not
// a virtual address, else the derived one. The owner's is the virtual
// router's, which is on its interface.
func vrrpAddrs6(vrid uint8, virtual []netip.Addr, owner bool, ifAddrs []netip.Prefix,
	derived func() (netip.Addr, bool)) (addrs []netip.Addr, src netip.Addr) {
	var ll, rest []netip.Addr
	for _, a := range virtual {
		if a.IsLinkLocalUnicast() {
			ll = append(ll, a)
		} else {
			rest = append(rest, a)
		}
	}
	if owner {
		if len(ll) == 0 {
			return nil, netip.Addr{}
		}
		return append(ll, rest...), ll[0]
	}
	if len(ll) == 0 {
		ll = []netip.Addr{vrrp.LinkLocal(vrid)}
	}
	addrs = append(ll, rest...)
	for _, p := range ifAddrs {
		if a := p.Addr(); a.Is6() && a.IsLinkLocalUnicast() {
			return addrs, a
		}
	}
	if a, ok := derived(); ok {
		return addrs, a
	}
	return addrs, netip.Addr{}
}

// VRRPNotRunning is a configured virtual router that does not run, and why.
// Validation refuses the configurations known to end here; what gets past it
// is shown by `show vrrp` rather than left to a line in the log.
type VRRPNotRunning struct {
	If   config.LogicalIf
	VRID uint8
	V6   bool
	Why  string
}

// The reasons a configured virtual router does not run.
const (
	vrrpNoInterface = "its interface is not in the dataplane"
	vrrpNoSource    = "the interface has no address to send advertisements from"
	vrrpNoLeader    = "the virtual router it follows is not configured, or is deactivated"
)

// vrrpWanted lists the virtual routers of a configuration, in order.
// derived6 returns an interface's derived link-local address.
func (r *Runner) vrrpWanted(cfg *config.Config, derived6 func(ifID uint16) (netip.Addr, bool), bvi func(dataplane.BdID) (uint16, bool)) []vrrpWant {
	out, _ := r.vrrpResolve(cfg, derived6, bvi)
	return out
}

// vrrpResolve is vrrpWanted, and the virtual routers that cannot run.
func (r *Runner) vrrpResolve(cfg *config.Config, derived6 func(ifID uint16) (netip.Addr, bool), bvi func(dataplane.BdID) (uint16, bool)) (out []vrrpWant, skipped []VRRPNotRunning) {
	keysOf := func(groups map[uint8]*config.VRRPGroup, lif config.LogicalIf) []vrrpKey {
		vrids := make([]int, 0, len(groups))
		for v := range groups {
			vrids = append(vrids, int(v))
		}
		sort.Ints(vrids)
		var keys []vrrpKey
		for _, v := range vrids {
			for _, v6 := range []bool{false, true} {
				if len(groups[uint8(v)].Family(v6)) > 0 {
					keys = append(keys, vrrpKey{lif, uint8(v), v6})
				}
			}
		}
		return keys
	}
	skip := func(key vrrpKey, why string) {
		r.vrrp.log.add(vrrpLogLine{warn: true, msg: "vrrp: the virtual router does not run", args: []any{"router", key.String(), "why", why}})
		skipped = append(skipped, VRRPNotRunning{If: key.lif, VRID: key.vrid, V6: key.v6, Why: why})
	}
	one := func(name string, vid wire.VLAN, ifAddrs []netip.Prefix, groups map[uint8]*config.VRRPGroup) {
		if len(groups) == 0 {
			return
		}
		lif := config.LogicalIf{Device: name, VLAN: vid}
		ifID, okIf := r.IfID(lif)
		port, okPort := r.TxPort(name)
		if name == config.IRBDevice {
			// An IRB has no port: its frames go into the bridge domain,
			// and the dataplane knows that from the interface itself.
			port, okPort = ifID, okIf
		}
		if !okIf || !okPort {
			for _, k := range keysOf(groups, lif) {
				skip(k, vrrpNoInterface)
			}
			return
		}
		link := vrrpLinkOf(cfg, name)
		var ports []vrrpLink
		stale := false
		if name == config.IRBDevice {
			// In the middle of a commit that moves gateways about, the unit
			// can still be the gateway of the domain it is leaving while the
			// configuration has it on the one it is going to. Its routers
			// wait for the change of its own domain, which starts them
			// (SetBridgeIRB): started now they would announce themselves to
			// the wrong LAN. Nothing to tell the operator about.
			bdName, _ := config.IRBBridge(cfg, vid)
			if at, ok := bvi(r.BdIDs[bdName]); bdName == "" || !ok || at != ifID {
				for _, k := range keysOf(groups, lif) {
					skipped = append(skipped, VRRPNotRunning{If: k.lif, VRID: k.vrid, V6: k.v6, Why: vrrpNoInterface})
				}
				return
			}
			// The same in the middle of a commit that changes the ports of
			// the domain: one that takes a VLAN out and puts another in adds
			// before it deletes, and a router started between the two (an
			// owner announces itself at once) would be heard on the LAN that
			// is leaving, whose Active Router yields to it and is then left
			// with nobody. The change that takes the port out starts it. A
			// router that runs already is not held: it is on that LAN now.
			// One that does not is, whatever runs beside it: a new router
			// on a unit that has others would announce its address to the
			// LAN that is leaving all the same.
			stale = r.vrrp.stalePorts != nil && r.vrrp.stalePorts(cfg, bdName)
			ports = config.IRBLinks(cfg, vid)
		}
		tracksOf := func(g *config.VRRPGroup) []vrrpTrack {
			var out []vrrpTrack
			for _, t := range g.Tracks {
				vt := vrrpTrack{name: t.Interface, decrement: uint8(t.Decrement)}
				if unit, ok := config.IRBUnit(t.Interface); ok {
					// An irb unit: up while a port of its bridge domain is.
					// With no port to read (validation refuses that) it
					// holds the router rather than being read as up.
					vt.bridged, vt.ports = true, config.IRBLinks(cfg, unit)
					out = append(out, vt)
					continue
				}
				l := vrrpLinkOf(cfg, t.Interface)
				vt.bond, vt.netdev, vt.linkPort = l.Bond, l.Netdev, l.Port
				// Validation refuses a track of an interface that is not
				// there; one that got here all the same holds the router
				// rather than being read as up.
				ti := cfg.Interfaces[t.Interface]
				vt.off = ti == nil || ti.Inactive
				out = append(out, vt)
			}
			return out
		}
		vrids := make([]int, 0, len(groups))
		for v := range groups {
			vrids = append(vrids, int(v))
		}
		sort.Ints(vrids)
		for _, v := range vrids {
			g := groups[uint8(v)]
			owner := g.Owner(ifAddrs)
			for _, v6 := range []bool{false, true} {
				addrs := g.Family(v6)
				if len(addrs) == 0 {
					continue
				}
				key := vrrpKey{lif, uint8(v), v6}
				if stale && r.vrrp.routers[key] == nil {
					skipped = append(skipped, VRRPNotRunning{If: key.lif, VRID: key.vrid, V6: key.v6, Why: vrrpNoInterface})
					continue
				}
				if g.Follow != nil {
					// It sends no advertisements, so it needs no address to
					// send them from, and none of what an election needs.
					llif, lvrid, lv6, ok := g.Leader(cfg, v6)
					if !ok {
						skip(key, vrrpNoLeader)
						continue
					}
					if v6 {
						addrs, _ = vrrpAddrs6(uint8(v), addrs, false, nil,
							func() (netip.Addr, bool) { return netip.Addr{}, false })
					}
					bits := make([]uint8, len(addrs))
					for i, a := range addrs {
						if p, ok := g.Prefix(a); ok && p.Bits() < a.BitLen() {
							bits[i] = uint8(p.Bits())
						}
					}
					out = append(out, vrrpWant{
						key:  key,
						tag:  tagOf(cfg, key),
						cfg:  vrrp.Config{VRID: uint8(v), Addrs: addrs},
						ifID: ifID, port: port, accept: !g.NoAccept,
						bond: link.Bond, netdev: link.Netdev, linkPort: link.Port,
						bridged: name == config.IRBDevice, ports: ports,
						follows: true, lead: vrrpKey{llif, lvrid, lv6}, bits: bits,
					})
					continue
				}
				var src netip.Addr
				if v6 {
					addrs, src = vrrpAddrs6(uint8(v), addrs, owner, ifAddrs,
						func() (netip.Addr, bool) { return derived6(ifID) })
				} else {
					src = vrrpSource4(addrs, owner, ifAddrs)
				}
				if !src.IsValid() {
					skip(key, vrrpNoSource)
					continue
				}
				// The checksum form is a matter of IPv4 version 3 alone.
				fixed := !v6 && g.Checksum != ""
				out = append(out, vrrpWant{
					key: key,
					tag: tagOf(cfg, key),
					cfg: vrrp.Config{
						VRID: uint8(v), Version: g.EffectiveVersion(), Priority: g.EffectivePriority(ifAddrs),
						Interval: g.EffectiveInterval(), NoPreempt: g.NoPreempt, Source: src, Addrs: addrs,
						Pseudo: fixed && g.Checksum == config.VRRPChecksumPseudo, FixedForm: fixed,
					},
					ifID: ifID, port: port, owner: owner, accept: !g.NoAccept,
					bond: link.Bond, netdev: link.Netdev, linkPort: link.Port, tracks: tracksOf(g),
					bridged: name == config.IRBDevice, ports: ports,
				})
			}
		}
	}
	for _, name := range sortedIfNames(cfg) {
		ifc := cfg.Interfaces[name]
		if ifc.Inactive {
			continue
		}
		one(name, 0, ifc.Addrs, ifc.VRRP)
		for _, v := range config.SortedVIDs(ifc.VLANs) {
			if sub := ifc.VLANs[v]; !ifc.UnitInactive(v) {
				one(name, v, sub.Addrs, sub.VRRP)
			}
		}
	}
	return out, skipped
}

// programVRRP gives a new worker the advertisement sink and every configured
// virtual router as one this router is not Active for. So the rule that a
// Backup does not take frames for the virtual MAC holds from the first
// packet, before the monitor has had its first look. Part of program(), after
// the interfaces and bonds exist.
func (r *Runner) programVRRP(dp *dataplane.Dataplane, cfg *config.Config) {
	if r.vrrpRx == nil {
		r.vrrpRx = newVRRPSink()
	}
	dp.SetVRRPSink(r.vrrpRx)
	r.vrrp.sinkOn = true
	if !cfg.HasVRRP() {
		return
	}
	byIf := map[uint16][]dataplane.VRRPGroup{}
	for _, w := range r.vrrpWanted(cfg, func(ifID uint16) (netip.Addr, bool) {
		ll, ok := dp.LinkLocal6(ifID)
		return netip.AddrFrom16(ll), ok
	}, dp.BVIFor) {
		byIf[w.ifID] = append(byIf[w.ifID], w.group(false))
	}
	for ifID, groups := range byIf {
		dp.SetVRRP(ifID, groups)
	}
}

// ---- the monitor ----

func (r *Runner) vrrpNow() time.Time {
	if r.clock != nil {
		return r.clock()
	}
	return time.Now()
}

// vrrpKick wakes the monitor for a look at the links now and not at its next
// poll: a commit changed the virtual routers, or a bond came up or went down.
func (r *Runner) vrrpKick() {
	select {
	case r.vrrpWakeCh() <- struct{}{}:
	default:
	}
}

func (r *Runner) vrrpWakeCh() chan struct{} {
	r.vrrpWakeOnce.Do(func() { r.vrrpWake = make(chan struct{}, 1) })
	return r.vrrpWake
}

// startVRRP builds the virtual routers of the boot configuration and starts
// the monitor. After the workers run: its first act is to write to them.
func (r *Runner) startVRRP(cfg *config.Config) {
	if cfg.HasVRRP() {
		r.SetVRRP(cfg)
	}
}

func (r *Runner) monitorVRRP(stop <-chan struct{}) {
	defer r.vrrpWG.Done()
	link := time.NewTicker(vrrpLinkPoll)
	defer link.Stop()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	wake := r.vrrpWakeCh()
	for {
		timer.Reset(r.vrrpWait(time.Now()))
		select {
		case <-stop:
			return
		case p := <-r.vrrpRx.ch:
			r.vrrpTurn(false, []vrrpPkt{p})
		case <-timer.C:
			r.vrrpTurn(false, nil)
		case <-link.C:
			r.vrrpRx.refill()
			r.vrrpTurn(true, nil)
		case <-wake:
			r.vrrpTurn(true, nil)
		}
	}
}

// vrrpWait is how long until a virtual router's timer runs out.
func (r *Runner) vrrpWait(now time.Time) time.Duration {
	r.vrrpMu.Lock()
	defer r.vrrpMu.Unlock()
	wait := time.Hour
	for _, rt := range r.vrrp.order {
		if rt.inst == nil {
			if rt.active {
				if d := rt.fnext.Sub(now); d < wait {
					wait = d
				}
			}
			continue
		}
		if at, ok := rt.inst.Deadline(); ok {
			if d := at.Sub(now); d < wait {
				wait = d
			}
		}
	}
	if wait < 0 {
		wait = 0
	}
	return wait
}

// vrrpLinkUp reports whether the interface under a virtual router can carry
// its advertisements.
func (r *Runner) vrrpLinkUp(rt *vrrpRouter) bool {
	if rt.bridged {
		// With every port of the domain down there is nobody to be a gateway
		// for and no way to hear another router: the Active Router of such a
		// domain would hold addresses the rest of the router then answers
		// for, and announce itself to the LAN the moment a port came back,
		// over a router that never stopped serving it.
		for _, p := range rt.ports {
			if up, _ := r.vrrpPortUp(p); up {
				return true
			}
		}
		return false
	}
	return r.vrrpLinkIsUp(vrrpLink{Bond: rt.bond, Netdev: rt.netdev, Port: rt.linkPort})
}

// vrrpPortUp reads the link of one port of a bridge domain. readable is false
// for a port that has no link state to read, or that was never read (not read
// yet in this runner): either counts as up, and is no evidence that the domain
// is. A port that was read and is not known now (a read that failed, a port
// restart under way) is what it last read (vrrpReading).
func (r *Runner) vrrpPortUp(p vrrpLink) (up, readable bool) {
	if p.Bond != "" {
		return r.vrrpLinkIsUp(p), true
	}
	if up, known := r.vrrpReading(p); known {
		return up, true
	}
	return true, false
}

// vrrpReading is the raw reading of a link (portLinkAt) and, while it is not
// known, the last reading that was: a link VRRP saw go down stays down until a
// read says it is up, and one it saw up stays up until a read says it is down.
// A read that fails is no news of the link; taking it for up would hand the
// group back to a router whose uplink is still dead, and taking it for down
// would take one out whose link never went. known is false only for a link
// never read here, where each caller keeps its own rule.
func (r *Runner) vrrpReading(l vrrpLink) (up, known bool) {
	up, known = r.portLinkAt(l)
	r.vrrpSeenMu.Lock()
	defer r.vrrpSeenMu.Unlock()
	if known {
		if r.vrrpSeen == nil {
			r.vrrpSeen = map[config.Link]bool{}
		}
		r.vrrpSeen[l] = up
		return up, true
	}
	up, known = r.vrrpSeen[l]
	return up, known
}

// vrrpLinkIsUp reads a link where vrrpLinkOf said it is read: a bond by its
// bundle, anything else by its raw reading (vrrpReading), which goes down the
// moment the link does and up the moment it is back, with no hold: VRRP has
// its own timers. A link never read (nothing to read, not read yet) counts as
// up: a virtual router is not held down, nor its priority lowered, by a link
// nobody has read, and one on a dead link relies on the other router's
// advertisements stopping, as it always has. A link that was read and is not
// known now is what it last read.
func (r *Runner) vrrpLinkIsUp(l vrrpLink) bool {
	if l.Bond != "" {
		// The bundle's state, which for an LACP bond is the protocol's
		// answer. Unknown until the bond monitor has looked: down.
		r.bondMu.Lock()
		up := r.bondUp[l.Bond]
		r.bondMu.Unlock()
		return up
	}
	if up, known := r.vrrpReading(l); known {
		return up
	}
	return true
}

// vrrpTracked reads the tracked interfaces of a virtual router: the first one
// that is down and takes the router out of its group (heldBy, "" for none),
// the priority the router has with the decrements of the others that are
// down, never under 1, and which are down.
func (r *Runner) vrrpTracked(w *vrrpWant) (heldBy string, prio uint8, down []string) {
	p := int(w.cfg.Priority)
	for i := range w.tracks {
		t := &w.tracks[i]
		if t.up(r) {
			continue
		}
		down = append(down, t.name)
		switch {
		case t.decrement != 0:
			p -= int(t.decrement)
		case heldBy == "":
			heldBy = t.name
		}
	}
	return heldBy, uint8(max(p, 1)), down
}

// vrrpTurn is the monitor's turn, whatever woke it: every advertisement in
// the queue is read before any timer is looked at, and the time is taken
// once the lock is held. A monitor that was kept from running (a long
// commit holds vrrpMu, a loaded box) wakes with its Active Router's
// advertisements queued and an Active Down timer that ran out meanwhile;
// reading the timer first would make a Backup take over from a router that
// never stopped advertising.
func (r *Runner) vrrpTurn(links bool, pkts []vrrpPkt) {
	r.vrrpMu.Lock()
	defer r.vrrpMu.Unlock()
	r.vrrpStepLocked(time.Now(), links, r.vrrpRx.queued(pkts), nil)
}

// vrrpStep is one turn of the monitor: the advertisements that arrived, the
// link state when links is set, the timers, and then whatever that produced.
func (r *Runner) vrrpStep(now time.Time, links bool, pkts []vrrpPkt) {
	r.vrrpMu.Lock()
	defer r.vrrpMu.Unlock()
	r.vrrpStepLocked(now, links, pkts, nil)
}

func (r *Runner) vrrpDrop(ifID uint16, why string) {
	st := &r.vrrp
	if st.drops == nil {
		st.drops = map[uint16]map[string]uint64{}
	}
	if st.drops[ifID] == nil {
		st.drops[ifID] = map[string]uint64{}
	}
	st.drops[ifID][why]++
}

// vrrpLogQueue holds VRRP's log lines for a goroutine that writes them.
// VRRP notes a change with its lock held, and the monitor needs that lock
// to read advertisements: a log write that blocks (a stderr pipe nobody
// reads for a while) would stop VRRP with it, and a Backup that reads
// nothing for long enough takes over from a healthy Active Router. The
// writer runs only while there is something to write. A full queue drops
// the line and says how many it dropped once it catches up.
type vrrpLogQueue struct {
	mu      sync.Mutex
	q       []vrrpLogLine
	running bool
	dropped uint64
}

type vrrpLogLine struct {
	warn bool
	msg  string
	args []any
}

// vrrpLogMax lines wait for the writer at most.
const vrrpLogMax = 4096

func (l *vrrpLogQueue) add(line vrrpLogLine) {
	l.mu.Lock()
	if len(l.q) < vrrpLogMax {
		l.q = append(l.q, line)
	} else {
		l.dropped++
	}
	start := !l.running
	l.running = true
	l.mu.Unlock()
	if start {
		go l.write()
	}
}

func (l *vrrpLogQueue) write() {
	for {
		l.mu.Lock()
		q, dropped := l.q, l.dropped
		l.q, l.dropped = nil, 0
		if len(q) == 0 && dropped == 0 {
			l.running = false
			l.mu.Unlock()
			return
		}
		l.mu.Unlock()
		for _, x := range q {
			if x.warn {
				slog.Warn(x.msg, x.args...)
			} else {
				slog.Info(x.msg, x.args...)
			}
		}
		if dropped > 0 {
			slog.Warn("vrrp: log lines dropped while the log was slow", "lines", dropped)
		}
	}
}

// vrrpNoRouter is the drop reason of a valid advertisement for a virtual
// router that is not configured on the interface it arrived on. Ordinary on
// a LAN that carries someone else's group.
const vrrpNoRouter = "no such virtual router here"

// vrrpFollowerRx is the drop reason of an advertisement for a virtual router
// that follows another: it takes part in no election, so another router
// advertising its VRID on its LAN is a router configured differently.
const vrrpFollowerRx = "for a virtual router that follows another"

// vrrpBeforeRouter is the drop reason of an advertisement that arrived
// before the virtual router it is for was configured as it is now.
const vrrpBeforeRouter = "arrived before the virtual router was configured"

// vrrpStepLocked is vrrpStep with vrrpMu held. first are frames to send
// before anything else: the goodbyes of virtual routers a commit removed.
func (r *Runner) vrrpStepLocked(now time.Time, links bool, pkts []vrrpPkt, first []dataplane.RawFrame) {
	st := &r.vrrp
	for _, p := range pkts {
		a, src, err := vrrp.ParsePacket(p.data)
		if err != nil {
			r.vrrpDrop(p.ifID, strings.TrimPrefix(err.Error(), "vrrp: "))
			continue
		}
		rt := st.byRx[vrrpRxKey{p.ifID, a.VRID, src.Is6()}]
		if rt == nil {
			r.vrrpDrop(p.ifID, vrrpNoRouter)
			continue
		}
		if rt.inst == nil {
			r.vrrpDrop(p.ifID, vrrpFollowerRx)
			if !rt.warnedOwn {
				// Said once: the other router on this LAN runs the protocol
				// for this virtual router where this one follows, so it
				// hears nothing here, becomes Active, and both are.
				rt.warnedOwn = true
				st.log.add(vrrpLogLine{warn: true, msg: "vrrp: advertisements arrive for a virtual router that follows another and are dropped",
					args: []any{"router", rt.key.String(), "from", src.String(),
						"detail", "the routers of a virtual router must be configured alike: with `follow` on all of them, or on none"}})
			}
			continue
		}
		if p.gen < rt.since {
			// Meant for the router this one replaced: a commit held the
			// monitor up while it waited. Taken now, it would set the
			// new router's timers by a router that may be long gone.
			r.vrrpDrop(p.ifID, vrrpBeforeRouter)
			continue
		}
		rt.inst.Receive(a, src, now)
	}
	for _, rt := range st.order {
		if rt.inst == nil {
			if links {
				rt.flinkUp = r.vrrpLinkUp(rt)
			}
			continue
		}
		if links {
			// The priority first: a router that starts, starts with the one
			// it has now.
			heldBy, prio, _ := r.vrrpTracked(&rt.vrrpWant)
			if !rt.owner && rt.inst.Config().Priority != prio {
				rt.inst.SetPriority(prio)
			}
			switch up := r.vrrpLinkUp(rt) && heldBy == ""; {
			case up:
				rt.inst.Start(now) // does nothing to one that runs
			case rt.inst.State() != vrrp.Init:
				rt.inst.Shutdown(now)
			}
		}
		rt.inst.Advance(now)
	}
	r.vrrpFlush(now, first)
}

// vrrpFollow gives every virtual router that follows another the state of
// the one it follows: Active with it, Backup with it, and out of it (init)
// while that one is, while it is not there at all, or while the follower's
// own link is down. The router followed is looked up each time: a commit or
// a bridge domain that changes takes routers away under their followers.
func (r *Runner) vrrpFollow(now time.Time) {
	st := &r.vrrp
	for _, rt := range st.order {
		if rt.inst != nil {
			continue
		}
		next := vrrp.Init
		if lead := st.routers[rt.lead]; lead != nil && lead.inst != nil && rt.flinkUp {
			next = lead.inst.State()
		}
		if next != rt.fstate {
			rt.fstate, rt.fsince = next, now
			if next == vrrp.Active {
				rt.ftook++
			}
		}
	}
}

// vrrpFlush sends what the instances want sent and brings the workers in
// line with their state.
//
// The order matters in one case. A router that just became Active announces
// it (an advertisement, and a gratuitous ARP or neighbor advertisement per
// address), and the switches move the virtual MAC to its port at once. The
// workers must take frames for that MAC by then, so they are written first
// and the announcement leaves second. Everything else (the periodic
// advertisements, the goodbye of a router that stops) leaves before the
// write: a router that stops is still the Active Router while it says so.
//
// A virtual router that follows another changes state in the same turn as
// that one: its workers are written in the same write, and its announcement
// (it sends no advertisement) leaves with the other's.
func (r *Runner) vrrpFlush(now time.Time, first []dataplane.RawFrame) {
	st := &r.vrrp
	r.vrrpFollow(now)
	var takeover []dataplane.RawFrame
	for _, rt := range st.order {
		if rt.inst == nil {
			if rt.fstate != vrrp.Active {
				continue
			}
			// Again at the interval of the one it follows: as often as that
			// one's advertisements teach the switches its MAC.
			every := vrrp.DefaultInterval
			if lead := st.routers[rt.lead]; lead != nil && lead.cfg.Interval > 0 {
				every = lead.cfg.Interval
			}
			to := &first
			switch {
			case !rt.active:
				to = &takeover
			case now.Before(rt.fnext) && !rt.fnext.After(now.Add(every)):
				// Not due. One further off than a whole interval was set by
				// an interval that is no longer the one: the router followed
				// was given a shorter one, or it follows another router now.
				continue
			}
			rt.fnext = now.Add(every)
			for _, a := range rt.cfg.Addrs {
				*to = append(*to, dataplane.RawFrame{Port: rt.port,
					Data: vrrp.AnnounceFrame(rt.key.vrid, a, rt.tag)})
			}
			continue
		}
		to := &first
		if rt.inst.State() == vrrp.Active && !rt.active {
			to = &takeover
		}
		for _, f := range rt.inst.Frames(rt.tag) {
			*to = append(*to, dataplane.RawFrame{Port: rt.port, Data: f})
		}
	}
	r.txSlow(first)
	r.vrrpWrite()
	r.txSlow(takeover)

	var mirror strings.Builder
	for _, rt := range st.order {
		r.vrrpReport(rt)
		rt.active = rt.state() == vrrp.Active
		if rt.active && !rt.owner {
			fmt.Fprintf(&mirror, "%d %v;", rt.ifID, rt.prefixes())
		}
	}
	if s := mirror.String(); s != st.mirror {
		st.mirror = s
		if st.pulsed == nil {
			st.pulsed = map[vrrpHeld]struct{}{}
		}
		for _, rt := range st.order {
			if rt.active && !rt.owner {
				for _, p := range rt.prefixes() {
					st.pulsed[vrrpHeld{rt.key.lif, p}] = struct{}{}
				}
			}
		}
		if st.hook != nil {
			st.hook()
		}
	}
}

// VRRPChange is one reported change of a virtual router: of its state
// (What "state": init, backup, active, or removed), of the priority it
// advertises ("priority") or of the checksum form it sends ("checksum").
type VRRPChange struct {
	If     config.LogicalIf
	VRID   uint8
	V6     bool
	What   string
	From   string
	To     string
	Detail string // why, or who the Active Router is
}

func (r *Runner) vrrpNote(rt *vrrpRouter, what, from, to, detail string) {
	r.vrrp.log.add(vrrpLogLine{msg: "vrrp " + what, args: []any{"router", rt.key.String(), "from", from, "to", to, "detail", detail}})
	r.note(VRRPChange{If: rt.key.lif, VRID: rt.key.vrid, V6: rt.key.v6, What: what, From: from, To: to, Detail: detail})
}

func vrrpForm(pseudo bool) string {
	if pseudo {
		return config.VRRPChecksumPseudo
	}
	return config.VRRPChecksumRFC
}

// vrrpReport logs what changed in a virtual router since it was last looked
// at, and queues a notice for the event stream: the one place a change is
// reported. A new router is in init, and its first step out of it is news.
// Caller holds vrrpMu.
func (r *Runner) vrrpReport(rt *vrrpRouter) {
	if rt.inst == nil {
		if !rt.reported {
			rt.reported, rt.seen = true, vrrp.Init
		}
		if rt.fstate == rt.seen {
			return
		}
		lead := r.vrrp.routers[rt.lead]
		detail := "follows " + rt.lead.name()
		if rt.fstate == vrrp.Init {
			switch {
			case !rt.flinkUp && rt.bridged:
				detail = "no port of its bridge domain is up"
			case !rt.flinkUp:
				detail = "link down"
			case lead == nil:
				detail = rt.lead.name() + ", which it follows, does not run"
			default:
				detail = rt.lead.name() + ", which it follows, left its group"
			}
		}
		r.vrrpNote(rt, "state", rt.seen.String(), rt.fstate.String(), detail)
		rt.seen = rt.fstate
		return
	}
	st := rt.inst.Status()
	if !rt.reported {
		rt.reported, rt.seen, rt.seenPrio, rt.seenPseudo = true, vrrp.Init, st.Priority, st.Pseudo
	}
	if st.State != rt.seen {
		var detail string
		switch st.State {
		case vrrp.Init:
			heldBy, _, _ := r.vrrpTracked(&rt.vrrpWant)
			switch up := r.vrrpLinkUp(rt); {
			case !up && rt.bridged:
				detail = "no port of its bridge domain is up"
			case !up:
				detail = "link down"
			case heldBy != "":
				detail = "tracked interface " + heldBy + " is down"
			}
		case vrrp.Backup:
			if st.ActiveAddr.IsValid() {
				detail = fmt.Sprintf("the Active Router is %s, priority %d", st.ActiveAddr, st.ActivePriority)
			}
		case vrrp.Active:
			switch {
			case rt.owner:
				detail = "the address owner"
			case rt.seen == vrrp.Backup && rt.lastActive.IsValid():
				detail = fmt.Sprintf("took over from %s", rt.lastActive)
			case st.Counters.AdvertsRx > rt.seenRx:
				detail = "the routers heard have a lower priority"
			default:
				detail = "no other router was heard"
			}
		}
		r.vrrpNote(rt, "state", rt.seen.String(), st.State.String(), detail)
		rt.seen, rt.seenRx = st.State, st.Counters.AdvertsRx
	}
	if st.Counters.OwnSource > 0 && !rt.warnedOwn {
		// Another router with this one's address (or a loop in the LAN):
		// neither hears the other, and both stay Active. On an IRB the
		// usual cause is two gateways with the same MAC, which gives them
		// the same link-local address.
		rt.warnedOwn = true
		hint := "another router sends from this router's address, or the LAN loops its own back"
		if rt.bridged {
			hint += "; give the bridge domain of each router its own `mac`"
		}
		r.vrrp.log.add(vrrpLogLine{warn: true, msg: "vrrp: advertisements arrive from this router's own address and are dropped",
			args: []any{"router", rt.key.String(), "source", rt.cfg.Source.String(), "detail", hint}})
	}
	if st.State == vrrp.Backup {
		rt.lastActive = st.ActiveAddr
	} else {
		rt.lastActive = netip.Addr{}
	}
	if st.Priority != rt.seenPrio {
		_, _, down := r.vrrpTracked(&rt.vrrpWant)
		detail := "configured"
		if len(down) > 0 {
			detail = "tracked interfaces down: " + strings.Join(down, " ")
		}
		r.vrrpNote(rt, "priority", fmt.Sprint(rt.seenPrio), fmt.Sprint(st.Priority), detail)
		rt.seenPrio = st.Priority
	}
	if st.Pseudo != rt.seenPseudo {
		detail := "a peer does not hear the other form"
		if rt.cfg.FixedForm {
			detail = "configured"
		}
		r.vrrpNote(rt, "checksum", vrrpForm(rt.seenPseudo), vrrpForm(st.Pseudo), detail)
		rt.seenPseudo = st.Pseudo
	}
}

// vrrpWrite writes the groups of every interface whose groups, or their
// state, differ from what the workers hold, and returns how many interfaces
// that was. A router in a steady state costs its workers nothing.
func (r *Runner) vrrpWrite() int {
	st := &r.vrrp
	want := map[uint16][]dataplane.VRRPGroup{}
	for _, rt := range st.order {
		want[rt.ifID] = append(want[rt.ifID], rt.group(rt.state() == vrrp.Active))
	}
	type write struct {
		ifID   uint16
		groups []dataplane.VRRPGroup
	}
	var writes []write
	if st.ifSig == nil {
		st.ifSig = map[uint16]string{}
	}
	for ifID, groups := range want {
		if sig := fmt.Sprint(groups); st.ifSig[ifID] != sig {
			st.ifSig[ifID] = sig
			writes = append(writes, write{ifID, groups})
		}
	}
	for ifID := range st.ifSig {
		if _, ok := want[ifID]; !ok {
			delete(st.ifSig, ifID)
			writes = append(writes, write{ifID, nil})
		}
	}
	if len(writes) == 0 {
		return 0
	}
	sort.Slice(writes, func(i, j int) bool { return writes[i].ifID < writes[j].ifID })
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
		for _, w := range writes {
			dp.SetVRRP(w.ifID, w.groups)
		}
	})
	return len(writes)
}

// SetVRRP reconciles the virtual routers with cfg (a commit, and the boot).
//
// A virtual router the configuration still has, on the same interface with
// the same addresses, keeps its instance: its priority, interval, preempt and
// accept settings change under it and it stays the Active Router or a Backup
// as it was. One that is gone, or whose addresses or interface changed, stops
// (an Active one says so on the wire) and a changed one starts again from
// the beginning.
func (r *Runner) SetVRRP(cfg *config.Config) {
	now := r.vrrpNow()
	r.vrrpMu.Lock()
	st := &r.vrrp
	if st.stopped {
		r.vrrpMu.Unlock()
		return
	}
	if r.vrrpRx == nil {
		r.vrrpRx = newVRRPSink()
	}
	if !st.sinkOn {
		sink := r.vrrpRx
		r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.SetVRRPSink(sink) })
		st.sinkOn = true
	}
	st.stalePorts = r.vrrpStalePorts
	wanted, skipped := r.vrrpResolve(cfg, func(ifID uint16) (ll netip.Addr, ok bool) {
		r.ExecOne(func(dp *dataplane.Dataplane) {
			var a dataplane.IP6
			if a, ok = dp.LinkLocal6(ifID); ok {
				ll = netip.AddrFrom16(a)
			}
		})
		return ll, ok
	}, func(id dataplane.BdID) (at uint16, ok bool) {
		r.ExecOne(func(dp *dataplane.Dataplane) { at, ok = dp.BVIFor(id) })
		return at, ok
	})
	st.stalePorts = nil
	next := make(map[vrrpKey]*vrrpRouter, len(wanted))
	var order []*vrrpRouter
	for i := range wanted {
		w := wanted[i]
		rt := st.routers[w.key]
		switch {
		case rt != nil && rt.sig() == w.sig() && w.follows:
			// The same follower, of the same router or of another now.
			rt.vrrpWant = w
		case rt != nil && rt.sig() == w.sig():
			// The same virtual router: what may change under it, changes.
			// Its priority is set in the step below, which knows what the
			// tracked interfaces make of the configured one.
			rt.inst.SetInterval(w.cfg.Interval)
			rt.inst.SetPreempt(!w.cfg.NoPreempt)
			rt.inst.SetForm(w.cfg.Pseudo, w.cfg.FixedForm)
			rt.vrrpWant = w
		case w.follows:
			rt = &vrrpRouter{vrrpWant: w}
		default:
			rt = &vrrpRouter{vrrpWant: w, inst: vrrp.New(w.cfg)}
		}
		next[w.key] = rt
		order = append(order, rt)
	}
	// What is gone or replaced says goodbye, before its interface is written.
	var bye []dataplane.RawFrame
	for _, old := range st.order {
		if next[old.key] == old {
			continue
		}
		if old.inst != nil {
			old.inst.Shutdown(now)
			for _, f := range old.inst.Frames(old.tag) {
				bye = append(bye, dataplane.RawFrame{Port: old.port, Data: f})
			}
		}
		if old.reported && old.seen != vrrp.Init {
			r.vrrpNote(old, "state", old.seen.String(), "removed", "the configuration no longer has it as it was")
		}
	}
	st.routers, st.order, st.skipped = next, order, skipped
	heard := make(map[vrrpBudgetKey]time.Duration, len(order))
	for _, rt := range order {
		if rt.inst == nil {
			continue // it hears nothing: what arrives is taken from the spare
		}
		d := rt.cfg.Interval
		if rt.cfg.Version != 2 {
			d = vrrpFastest // it follows the Active Router's, whatever its own
		}
		heard[vrrpBudgetKey{rt.ifID, rt.key.v6, rt.key.vrid}] = d
	}
	gen := r.vrrpRx.setBudgets(heard)
	for _, rt := range order {
		if rt.since == 0 {
			rt.since = gen // created by this configuration
		}
	}
	st.byRx = make(map[vrrpRxKey]*vrrpRouter, len(order))
	for _, rt := range order {
		st.byRx[vrrpRxKey{rt.ifID, rt.key.vrid, rt.key.v6}] = rt
	}
	r.vrrpStepLocked(now, true, nil, bye)
	// A test that owns the clock takes the monitor's turns itself.
	if len(order) > 0 && st.stop == nil && r.clock == nil {
		st.stop = make(chan struct{})
		r.vrrpWG.Add(1)
		go r.monitorVRRP(st.stop)
	}
	r.vrrpMu.Unlock()
	r.vrrpKick() // the timers changed under a monitor that may be waiting on them
}

// vrrpQuit stops the virtual routers on one interface, each Active one saying
// so on the wire, and takes their groups, MACs and addresses off the workers.
// For an interface that is about to stop being what it was: the gateway of a
// bridge domain that is being moved, given another MAC or taken away
// (SetBridgeIRB). A domain keeps its interface id through all of that, so the
// reconcile that follows would take the routers for the same ones and leave
// them running on an interface whose addresses and link-local source are no
// longer theirs. SetVRRP after the change starts what the configuration has.
func (r *Runner) vrrpQuit(ifID uint16) {
	now := r.vrrpNow()
	r.vrrpMu.Lock()
	defer r.vrrpMu.Unlock()
	st := &r.vrrp
	if st.stopped {
		return
	}
	var keep []*vrrpRouter
	var bye []dataplane.RawFrame
	for _, rt := range st.order {
		if rt.ifID != ifID {
			keep = append(keep, rt)
			continue
		}
		if rt.inst != nil {
			rt.inst.Shutdown(now)
			for _, f := range rt.inst.Frames(rt.tag) {
				bye = append(bye, dataplane.RawFrame{Port: rt.port, Data: f})
			}
		}
		if rt.reported && rt.seen != vrrp.Init {
			r.vrrpNote(rt, "state", rt.seen.String(), "removed", "the gateway of its bridge domain changed")
		}
		delete(st.routers, rt.key)
		delete(st.byRx, vrrpRxKey{rt.ifID, rt.key.vrid, rt.key.v6})
	}
	if len(keep) == len(st.order) {
		return
	}
	st.order = keep
	r.vrrpFlush(now, bye)
}

// vrrpStopMonitor ends the monitor for good (Stop).
func (r *Runner) vrrpStopMonitor() {
	r.vrrpMu.Lock()
	stop := r.vrrp.stop
	r.vrrp.stop, r.vrrp.stopped = nil, true
	r.vrrpMu.Unlock()
	if stop != nil {
		close(stop)
		r.vrrpWG.Wait()
	}
}

// vrrpLeave is a router that stops saying so: every virtual router it is the
// Active Router for sends an advertisement with priority 0, and the best
// Backup takes over after its skew time (a fraction of a second) and not
// after three missed advertisements. Stop calls it once the monitor has
// ended and before the workers stop, and before LACP takes its bundles out
// of use, so there is still a way out for the advertisement.
//
// A router that is killed says nothing: the Backups have their timeout.
func (r *Runner) vrrpLeave() {
	r.vrrpMu.Lock()
	defer r.vrrpMu.Unlock()
	st := &r.vrrp
	if len(st.order) == 0 {
		return
	}
	now := r.vrrpNow()
	for _, rt := range st.order {
		if rt.inst != nil {
			rt.inst.Shutdown(now)
		}
	}
	r.vrrpFlush(now, nil)
}

// vrrpStalePorts reports whether a bridge domain still has a port in the
// dataplane that the configuration no longer has in it: a VLAN that is being
// deleted, an interface on its way to another domain.
func (r *Runner) vrrpStalePorts(cfg *config.Config, bridge string) bool {
	id, ok := r.BdIDs[bridge]
	if !ok {
		return false
	}
	var live []uint16
	r.ExecOne(func(dp *dataplane.Dataplane) { live = dp.BridgePorts(id) })
	if len(live) == 0 {
		return false
	}
	want := map[uint16]bool{}
	for name, ifc := range cfg.Interfaces {
		if ifc.Inactive {
			continue
		}
		if ifc.Bridge == bridge {
			if ifID, ok := r.IfID(config.LogicalIf{Device: name}); ok {
				want[ifID] = true
			}
		}
		for vid, sub := range ifc.VLANs {
			if !ifc.UnitInactive(vid) && sub.Bridge == bridge {
				if ifID, ok := r.IfID(config.LogicalIf{Device: name, VLAN: vid}); ok {
					want[ifID] = true
				}
			}
		}
	}
	for _, m := range live {
		if !want[m] {
			return true
		}
	}
	return false
}

// SetVRRPHook sets what is rung when the set of virtual addresses this router
// holds as Active Router changes (the engine mirrors them into the RIB). fn
// runs with the VRRP lock held: it must not block and must not call back.
func (r *Runner) SetVRRPHook(fn func()) {
	r.vrrpMu.Lock()
	r.vrrp.hook = fn
	r.vrrpMu.Unlock()
}

// VRRPActiveAddrs returns, per interface, the virtual addresses the workers
// hold because this router is the Active Router for them: the addresses VRRP
// put on the interface. The owner's are not among them (they are the
// interface's own, whatever VRRP does), nor are link-local ones (which are in
// no table).
//
// Each comes as a prefix: of the address's own length for an address inside a
// subnet of the interface, and the address with its subnet for one that
// brought the subnet with it (a following virtual router's `address a/len`),
// which the workers then hold a connected route for as well.
func (r *Runner) VRRPActiveAddrs() map[config.LogicalIf][]netip.Prefix {
	now, _ := r.VRRPTakeAddrs()
	return now
}

// vrrpHeld is one address the workers held on one interface.
type vrrpHeld struct {
	lif config.LogicalIf
	p   netip.Prefix
}

// VRRPTakeAddrs is VRRPActiveAddrs and, beside it, every address the workers
// held at some moment since the last call, whether they still do or not. A
// reader that was kept waiting sees only the set as it is now, and a router
// that took over and stood down in the meantime shows no difference there;
// the workers wrote and removed its routes all the same, over whatever else
// had a route in those slots.
func (r *Runner) VRRPTakeAddrs() (now, since map[config.LogicalIf][]netip.Prefix) {
	r.vrrpMu.Lock()
	defer r.vrrpMu.Unlock()
	since = map[config.LogicalIf][]netip.Prefix{}
	for h := range r.vrrp.pulsed {
		since[h.lif] = append(since[h.lif], h.p)
	}
	clear(r.vrrp.pulsed)
	out := map[config.LogicalIf][]netip.Prefix{}
	for _, rt := range r.vrrp.order {
		if !rt.active || rt.owner {
			continue
		}
		if p := rt.prefixes(); len(p) > 0 {
			out[rt.key.lif] = append(out[rt.key.lif], p...)
		}
	}
	return out, since
}

// ---- for `show vrrp` ----

// VRRPRouterStatus is one virtual router as `show vrrp` reports it.
type VRRPRouterStatus struct {
	If     config.LogicalIf
	VRID   uint8
	Addrs  []netip.Addr // the virtual addresses, in the order advertised
	Source netip.Addr   // where its advertisements come from
	Owner  bool         // the addresses are the interface's own
	Accept bool
	LinkUp bool          // the interface under it
	Age    time.Duration // how long it has been in its state
	// Configured is the priority the configuration gives it. Status.Priority
	// is what it advertises: lower while a tracked interface with a
	// decrement is down.
	Configured uint8
	// FixedForm: the checksum form is configured (`checksum`), not followed.
	FixedForm bool
	// Follows is the virtual router it takes its state from ("eth0 vrrp
	// 10"), "" for one that runs the protocol itself. A follower sends and
	// reads no advertisements: of Status only State, V6 and Since say
	// anything.
	Follows string
	// Prefixes are the virtual addresses that are in a table, each with the
	// subnet it brings to the interface (its own length when it brings none).
	Prefixes []netip.Prefix
	// Tracks are the interfaces it tracks, as they are now. HeldBy is the
	// one that keeps it out of its group, "" for none.
	Tracks []VRRPTrackStatus
	HeldBy string
	vrrp.Status
}

// VRRPTrackStatus is a tracked interface of a virtual router.
type VRRPTrackStatus struct {
	Interface string
	Decrement uint8 // 0: the router leaves its group while the interface is down
	Up        bool
}

// VRRPStatus is the state of every running virtual router and a count of the
// VRRP packets that reached none.
type VRRPStatus struct {
	Routers []VRRPRouterStatus
	// Discards counts received VRRP packets that were not taken, by interface
	// and reason: a bad checksum or TTL, a VRID nobody configured here.
	Discards map[config.LogicalIf]map[string]uint64
	// RxDropped counts advertisements the workers could not hand over: more
	// than the monitor takes from one interface, or its queue was full.
	RxDropped uint64
	// RxOtherDropped is the same for advertisements of VRIDs not configured
	// on the interface they arrived on: other routers' groups.
	RxOtherDropped uint64
	// NotRunning are the configured virtual routers that do not run.
	NotRunning []VRRPNotRunning
}

// VRRPStatus returns the state of the virtual routers.
func (r *Runner) VRRPStatus() VRRPStatus {
	r.mapMu.RLock()
	lifs := make(map[uint16]config.LogicalIf, len(r.IfIDs))
	for lif, id := range r.IfIDs {
		lifs[id] = lif
	}
	r.mapMu.RUnlock()

	var out VRRPStatus
	if r.vrrpRx != nil {
		out.RxDropped = r.vrrpRx.dropped.Load()
		out.RxOtherDropped = r.vrrpRx.droppedOther.Load()
	}
	now := r.vrrpNow()
	r.vrrpMu.Lock()
	defer r.vrrpMu.Unlock()
	for _, rt := range r.vrrp.order {
		if rt.inst == nil {
			var age time.Duration
			if !rt.fsince.IsZero() {
				age = now.Sub(rt.fsince)
			}
			out.Routers = append(out.Routers, VRRPRouterStatus{
				If: rt.key.lif, VRID: rt.key.vrid,
				Addrs:  append([]netip.Addr(nil), rt.cfg.Addrs...),
				Accept: rt.accept, LinkUp: r.vrrpLinkUp(rt), Age: age,
				Status: vrrp.Status{State: rt.fstate, V6: rt.key.v6, Since: rt.fsince,
					Counters: vrrp.Counters{BecameActive: rt.ftook}},
				Follows: rt.lead.name(), Prefixes: rt.prefixes(),
			})
			continue
		}
		st := rt.inst.Status()
		var age time.Duration
		if !st.Since.IsZero() { // zero: it never left Init
			age = now.Sub(st.Since)
		}
		heldBy, _, down := r.vrrpTracked(&rt.vrrpWant)
		var tracks []VRRPTrackStatus
		for _, t := range rt.tracks {
			tracks = append(tracks, VRRPTrackStatus{Interface: t.name, Decrement: t.decrement, Up: !slices.Contains(down, t.name)})
		}
		out.Routers = append(out.Routers, VRRPRouterStatus{
			If: rt.key.lif, VRID: rt.key.vrid,
			Addrs:  append([]netip.Addr(nil), rt.cfg.Addrs...),
			Source: rt.cfg.Source, Owner: rt.owner, Accept: rt.accept,
			LinkUp: r.vrrpLinkUp(rt), Age: age, Status: st,
			Configured: rt.cfg.Priority, Tracks: tracks, HeldBy: heldBy,
			FixedForm: rt.cfg.FixedForm, Prefixes: rt.prefixes(),
		})
	}
	out.NotRunning = append(out.NotRunning, r.vrrp.skipped...)
	for ifID, why := range r.vrrp.drops {
		lif, ok := lifs[ifID]
		if !ok {
			lif = config.LogicalIf{Device: fmt.Sprintf("if%d", ifID)} // an interface a commit removed
		}
		if out.Discards == nil {
			out.Discards = map[config.LogicalIf]map[string]uint64{}
		}
		m := map[string]uint64{}
		for k, n := range why {
			m[k] = n
		}
		out.Discards[lif] = m
	}
	return out
}
