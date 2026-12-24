package runner

import (
	"context"
	"encoding/binary"
	"fmt"
	"github.com/atoonk/teraplane/internal/wire"
	"log/slog"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/vrrp"
)

// vrrpRig is a two-worker runner with VRRP on it, its clock and links in the
// test's hands, and other routers (vrrp.Instance) on the same segments. What
// the router sends is decoded and kept, and every frame it sends for a
// virtual router is checked against the state its workers are in at that
// moment: see tx.
type vrrpRig struct {
	t   *testing.T
	r   *Runner
	cfg *config.Config
	now time.Time
	mu  sync.Mutex
	up  map[string]bool

	sent  []vrrpSent
	peers []*vrrpPeer
	hooks int
	// lax turns off the check in tx, for a test that breaks the rule on purpose.
	lax bool
}

// vrrpSent is a frame the router sent.
type vrrpSent struct {
	port   uint16
	vlan   uint16
	kind   string // "advert", "arp", "na"
	srcMAC [6]byte
	dstMAC [6]byte
	src    netip.Addr  // advert: the IP source
	adv    vrrp.Advert // advert
	addr   netip.Addr  // arp, na: the address announced
	// workers is whether every worker held the virtual router as Active when
	// the frame left.
	workers bool
}

func (s vrrpSent) String() string {
	if s.kind == "advert" {
		return fmt.Sprintf("advert(vrid %d prio %d from %s, port %d vlan %d)", s.adv.VRID, s.adv.Priority, s.src, s.port, s.vlan)
	}
	return fmt.Sprintf("%s(%s, port %d vlan %d)", s.kind, s.addr, s.port, s.vlan)
}

// vrrpPeer is another router of a group.
type vrrpPeer struct {
	inst *vrrp.Instance
	lif  config.LogicalIf
	mute bool // its advertisements do not arrive
	deaf bool // the router's do not reach it
}

const (
	vrrpV4Only = "address 192.0.2.1;"
	vrrpBoth   = "address 192.0.2.1; address 2001:db8::1;"
)

// vrrpSrc is the rig's configuration: eth0 with the group body given, eth1
// plain. extra is more interface text for eth0.
func vrrpSrc(group, extra string) string {
	g := ""
	if group != "" {
		g = "vrrp 10 { " + group + " }"
	}
	return "interfaces {\n" +
		"    eth0 { driver afpacket; address 192.0.2.2/24; address 2001:db8::2/64; " + g + " " + extra + " }\n" +
		"    eth1 { driver afpacket; address 198.51.100.2/24; }\n}\n" +
		"routing { table main { } table blue { } }\n"
}

func vrrpParse(t *testing.T, src string) *config.Config {
	t.Helper()
	cfg, err := config.Parse("t", src)
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	if err := config.Validate(cfg); err != nil {
		t.Fatalf("validate: %v\n%s", err, src)
	}
	return cfg
}

var vrrpPortMAC = map[string][6]byte{"eth0": {2, 0, 0, 0, 0, 0xa0}, "eth1": {2, 0, 0, 0, 0, 0xa1}}

// vrrpRunner is a two-worker runner booted the way Start boots one, as far as
// VRRP is concerned: the physical interfaces and their VLANs, the bonds, and
// then programVRRP.
func vrrpRunner(t *testing.T, cfg *config.Config) *Runner {
	t.Helper()
	r := &Runner{
		IfIDs:   map[config.LogicalIf]uint16{},
		FibIDs:  map[string]dataplane.FibID{"main": 0},
		Ports:   map[string]uint16{"eth0": 0, "eth1": 1},
		PortMAC: vrrpPortMAC,
		bonds:   map[string]bondApplied{},
	}
	for i := 0; i < 2; i++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 2})
		dp.V4FibIndex(1)
		dp.V6FibIndex(1)
		r.FibIDs["blue"] = 1
		r.Workers = append(r.Workers, newWorker(i, dp, &spinIO{}, -1))
	}
	for _, w := range r.Workers {
		go w.run(64)
	}
	t.Cleanup(r.Stop)
	noWorkerPanics(t, r)
	execBootSerial(r, func(dp *dataplane.Dataplane) {
		for _, name := range []string{"eth0", "eth1"} {
			ifc := cfg.Interfaces[name]
			port := r.Ports[name]
			dp.SetPortMAC(port, r.PortMAC[name])
			if ifc == nil || isBondMember(cfg, name) {
				continue
			}
			r.IfIDs[config.LogicalIf{Device: name}] = port
			r.programLogical(dp, port, logicalCfg{ifc.Table, ifc.Addrs, ifc.Bridge, ifc.MTU, 0})
			for _, v := range sortedVIDsOf(ifc) {
				sub := ifc.VLANs[v]
				ifID := dp.AddInterface(port, v)
				r.IfIDs[config.LogicalIf{Device: name, VLAN: v}] = ifID
				r.programLogical(dp, ifID, logicalCfg{sub.Table, sub.Addrs, sub.Bridge, sub.MTU, 0})
			}
		}
		r.programBond(dp, cfg)
		r.programVRRP(dp, cfg)
	})
	return r
}

func isBondMember(cfg *config.Config, name string) bool {
	for _, ifc := range cfg.Interfaces {
		if ifc.Bond == nil {
			continue
		}
		for _, m := range ifc.Bond.Members {
			if m == name {
				return true
			}
		}
	}
	return false
}

func sortedVIDsOf(ifc *config.Interface) []wire.VLAN {
	var out []wire.VLAN
	for v := wire.VLAN(1); v < 4095; v++ {
		if _, ok := ifc.VLANs[v]; ok {
			out = append(out, v)
		}
	}
	return out
}

func newVRRPRig(t *testing.T, src string) *vrrpRig {
	t.Helper()
	v := &vrrpRig{t: t, now: time.Unix(9000, 0), up: map[string]bool{"eth0": true, "eth1": true}}
	v.cfg = vrrpParse(t, src)
	v.r = vrrpRunner(t, v.cfg)
	v.r.linkState = func(n string) bool { v.mu.Lock(); defer v.mu.Unlock(); return v.up[n] }
	v.r.clock = func() time.Time { return v.now }
	v.r.slowTx = v.tx
	v.r.SetVRRPHook(func() { v.hooks++ })
	v.r.startVRRP(v.cfg)
	return v
}

// lifOf finds the logical interface a frame on (port, vlan) belongs to.
func (v *vrrpRig) lifOf(port uint16, vlan wire.VLAN) (config.LogicalIf, uint16, bool) {
	for lif, id := range v.r.IfIDs {
		if p, ok := v.r.TxPort(lif.Device); ok && p == port && lif.VLAN == vlan {
			return lif, id, true
		}
	}
	return config.LogicalIf{}, 0, false
}

// activeOnWorkers reports, per worker, whether it holds the virtual router as
// one this router is Active for.
func (v *vrrpRig) activeOnWorkers(ifID uint16, vrid uint8, v6 bool) []bool {
	out := make([]bool, len(v.r.Workers))
	v.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		for _, g := range dp.VRRPGroups(ifID) {
			if g.VRID == vrid && g.V6 == v6 {
				out[i] = g.Active
			}
		}
	})
	return out
}

// vrrpDecode takes an Ethernet frame apart.
func vrrpDecode(t *testing.T, f dataplane.RawFrame) (s vrrpSent, l3 []byte) {
	t.Helper()
	d := f.Data
	if len(d) < 60 {
		t.Fatalf("the router sent a runt: %d bytes", len(d))
	}
	s.port = f.Port
	copy(s.dstMAC[:], d[0:6])
	copy(s.srcMAC[:], d[6:12])
	et := binary.BigEndian.Uint16(d[12:14])
	l3 = d[14:]
	if et == 0x8100 {
		s.vlan = binary.BigEndian.Uint16(d[14:16]) & 0x0fff
		et = binary.BigEndian.Uint16(d[16:18])
		l3 = d[18:]
	}
	switch {
	case et == 0x0806:
		s.kind = "arp"
		s.addr = netip.AddrFrom4([4]byte(l3[14:18]))
	case et == 0x86dd && l3[6] == 58 && l3[40] == 136:
		s.kind = "na"
		s.addr = netip.AddrFrom16([16]byte(l3[48:64]))
	default:
		a, src, err := vrrp.ParsePacket(l3)
		if err != nil {
			t.Fatalf("the router sent a frame that is neither an advertisement nor an announcement: %v", err)
		}
		s.kind, s.adv, s.src = "advert", a, src
	}
	return s, l3
}

// tx stands in for the workers' transmit. Every frame the router sends for a
// virtual router must find all of its workers holding that router as Active:
// the announcement of a takeover leaves after they were told, and the goodbye
// of a router that stops leaves before.
func (v *vrrpRig) tx(frames []dataplane.RawFrame) {
	for _, f := range frames {
		s, _ := vrrpDecode(v.t, f)
		lif, ifID, ok := v.lifOf(s.port, wire.VLAN(s.vlan))
		if !ok {
			v.t.Errorf("the router sent %v on no interface of its own", s)
			continue
		}
		vrid, v6 := s.srcMAC[5], s.srcMAC[4] == 2
		if _, _, ok := vrrp.IsVMAC(s.srcMAC[:]); !ok {
			v.t.Errorf("%v came from %x, which is no virtual router MAC", s, s.srcMAC)
		}
		on := v.activeOnWorkers(ifID, vrid, v6)
		s.workers = len(on) > 0 && allTrue(on)
		if !s.workers && !v.lax {
			v.t.Errorf("%v left while the workers hold the virtual router as %v", s, v.activeOnWorkers(ifID, vrid, v6))
		}
		v.sent = append(v.sent, s)
		v.mu.Lock()
		up := v.up[lif.Device]
		v.mu.Unlock()
		if !up || s.kind != "advert" {
			continue
		}
		for _, p := range v.peers {
			if p.lif == lif && !p.deaf {
				p.inst.Receive(s.adv, s.src, v.now)
			}
		}
	}
}

// peer adds another router to the group on lif, started.
func (v *vrrpRig) peer(lif config.LogicalIf, c vrrp.Config) *vrrpPeer {
	p := &vrrpPeer{inst: vrrp.New(c), lif: lif}
	p.inst.Start(v.now)
	v.peers = append(v.peers, p)
	v.deliver()
	return p
}

// deliver hands the peers' frames to the workers' sink.
func (v *vrrpRig) deliver() {
	for _, p := range v.peers {
		ifID, ok := v.r.IfID(p.lif)
		v.mu.Lock()
		up := v.up[p.lif.Device]
		v.mu.Unlock()
		for _, f := range p.inst.Frames(p.lif.VLAN) {
			s, l3 := vrrpDecode(v.t, dataplane.RawFrame{Data: f})
			if s.kind == "advert" && ok && up && !p.mute {
				v.r.vrrpRx.VRRPPacket(ifID, l3)
			}
		}
	}
}

func (v *vrrpRig) queued() []vrrpPkt {
	select {
	case p := <-v.r.vrrpRx.ch:
		return v.r.vrrpRx.more(p)
	default:
		return nil
	}
}

// step is one 50 ms turn of everything.
func (v *vrrpRig) step() {
	v.now = v.now.Add(50 * time.Millisecond)
	for _, p := range v.peers {
		p.inst.Advance(v.now)
	}
	v.deliver()
	if len(v.r.bonds) > 0 {
		v.r.bondStep(v.now, true, nil)
	}
	v.r.vrrpRx.refill()
	v.r.vrrpStep(v.now, true, v.queued())
}

func (v *vrrpRig) run(d time.Duration) {
	for end := v.now.Add(d); v.now.Before(end); {
		v.step()
	}
}

func (v *vrrpRig) link(name string, up bool) {
	v.mu.Lock()
	v.up[name] = up
	v.mu.Unlock()
}

func (v *vrrpRig) commit(src string) {
	v.t.Helper()
	v.cfg = vrrpParse(v.t, src)
	v.r.SetVRRP(v.cfg)
}

var (
	vrrpEth0 = config.LogicalIf{Device: "eth0"}
	vrrpK4   = vrrpKey{lif: vrrpEth0, vrid: 10}
	vrrpK6   = vrrpKey{lif: vrrpEth0, vrid: 10, v6: true}
	vrrpVIP  = netip.MustParseAddr("192.0.2.1")
	vrrpVIP6 = netip.MustParseAddr("2001:db8::1")
)

func (v *vrrpRig) router(k vrrpKey) *vrrpRouter {
	v.t.Helper()
	v.r.vrrpMu.Lock()
	defer v.r.vrrpMu.Unlock()
	rt := v.r.vrrp.routers[k]
	if rt == nil {
		v.t.Fatalf("no virtual router %v", k)
	}
	return rt
}

func (v *vrrpRig) state(k vrrpKey) vrrp.State { return v.router(k).state() }

// want checks a virtual router's state, that every worker agrees with it,
// and that the interface carries the virtual addresses exactly when it is the
// Active Router for them.
func (v *vrrpRig) want(what string, k vrrpKey, st vrrp.State) {
	v.t.Helper()
	rt := v.router(k)
	if got := rt.state(); got != st {
		v.t.Fatalf("%s: %v is %v, want %v", what, k, got, st)
	}
	wantActive := st == vrrp.Active
	for w, got := range v.activeOnWorkers(rt.ifID, k.vrid, k.v6) {
		if got != wantActive {
			v.t.Fatalf("%s: worker %d holds %v as active=%v while it is %v", what, w, k, got, st)
		}
	}
	if rt.owner {
		return
	}
	v.r.ExecEach(func(w int, dp *dataplane.Dataplane) {
		a4, a6 := dp.InterfaceAddrs(rt.ifID)
		for _, a := range rt.cfg.Addrs {
			var has bool
			if a.Is4() {
				for _, x := range a4 {
					has = has || x == be32(a)
				}
			} else {
				for _, x := range a6 {
					has = has || x == dataplane.IP6(a.As16())
				}
			}
			if has != wantActive {
				v.t.Errorf("%s: worker %d has %s on the interface: %v, while %v is %v", what, w, a, has, k, st)
			}
		}
	})
}

// take returns what the router sent since the last call.
func (v *vrrpRig) take() []vrrpSent {
	out := v.sent
	v.sent = nil
	return out
}

func kinds(sent []vrrpSent) string {
	var b []string
	for _, s := range sent {
		switch s.kind {
		case "advert":
			b = append(b, fmt.Sprintf("advert/%d", s.adv.Priority))
		default:
			b = append(b, s.kind+"/"+s.addr.String())
		}
	}
	return strings.Join(b, " ")
}

// A router alone on the segment: a Backup first, which does not take frames
// for the virtual MAC from its first packet on, and after three intervals and
// its skew the Active Router, announced once the workers know.
func TestVRRPAloneBecomesActive(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	v.want("at boot", vrrpK4, vrrp.Backup)
	if got := v.take(); len(got) != 0 {
		t.Fatalf("a Backup sent %v", kinds(got))
	}
	if len(v.r.VRRPActiveAddrs()) != 0 || v.hooks != 0 {
		t.Fatalf("active addresses %v, hook rung %d times, before anything happened", v.r.VRRPActiveAddrs(), v.hooks)
	}
	// 3 x 1 s + (256-100)/256 s = 3.609 s.
	v.run(3600 * time.Millisecond)
	v.want("just before the timer", vrrpK4, vrrp.Backup)
	if got := v.take(); len(got) != 0 {
		t.Fatalf("a Backup sent %v", kinds(got))
	}
	v.step()
	v.want("after the timer", vrrpK4, vrrp.Active)
	got := v.take()
	if kinds(got) != "advert/100 arp/192.0.2.1" {
		t.Fatalf("on taking over the router sent %q", kinds(got))
	}
	a := got[0]
	if a.port != 0 || a.vlan != 0 || a.src != netip.MustParseAddr("192.0.2.2") || a.adv.Version != 3 ||
		a.adv.VRID != 10 || a.adv.Interval != time.Second || !reflect.DeepEqual(a.adv.Addrs, []netip.Addr{vrrpVIP}) {
		t.Fatalf("the advertisement: %+v", a)
	}
	if want := map[config.LogicalIf][]netip.Prefix{vrrpEth0: hostPfx(vrrpVIP)}; !reflect.DeepEqual(v.r.VRRPActiveAddrs(), want) {
		t.Fatalf("active addresses %v, want %v", v.r.VRRPActiveAddrs(), want)
	}
	if v.hooks != 1 {
		t.Fatalf("the hook was rung %d times for one takeover", v.hooks)
	}
	// One advertisement an interval from then on, and nothing else.
	v.run(3 * time.Second)
	if got := v.take(); kinds(got) != "advert/100 advert/100 advert/100" {
		t.Fatalf("three seconds as the Active Router: %q", kinds(got))
	}
	if v.hooks != 1 {
		t.Fatalf("the hook was rung %d times with nothing changing", v.hooks)
	}
}

func (v *vrrpRig) peer4(prio uint8) *vrrpPeer {
	return v.peer(vrrpEth0, vrrp.Config{VRID: 10, Version: 3, Priority: prio, Interval: time.Second,
		Source: netip.MustParseAddr("192.0.2.3"), Addrs: []netip.Addr{vrrpVIP}})
}

// active runs the rig until the router is the Active Router of k.
func (v *vrrpRig) active(k vrrpKey) {
	v.t.Helper()
	v.run(3700 * time.Millisecond)
	v.want("alone for 3.7 s", k, vrrp.Active)
	v.take()
}

// A better router on the segment keeps this one a Backup for as long as it
// is heard, takes the addresses back when it returns, and hands them over in
// a fraction of a second when it says it is stopping.
func TestVRRPFollowsABetterRouter(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	p := v.peer4(200)
	v.run(12 * time.Second)
	v.want("with a priority 200 router on the segment", vrrpK4, vrrp.Backup)
	if p.inst.State() != vrrp.Active {
		t.Fatalf("the peer is %v", p.inst.State())
	}
	if got := v.take(); len(got) != 0 {
		t.Fatalf("a Backup sent %v", kinds(got))
	}
	if st := v.router(vrrpK4).inst.Status(); st.ActiveAddr != netip.MustParseAddr("192.0.2.3") || st.ActivePriority != 200 {
		t.Fatalf("the Active Router it knows of: %s priority %d", st.ActiveAddr, st.ActivePriority)
	}
	if v.hooks != 0 {
		t.Fatalf("the hook was rung %d times for a router that stayed a Backup", v.hooks)
	}

	// The peer falls silent.
	// The peer falls silent: its last advertisement is at most a second old,
	// and the router waits 3.609 s from it.
	p.mute = true
	v.run(2500 * time.Millisecond)
	v.want("2.5 s into the silence", vrrpK4, vrrp.Backup)
	v.run(1200 * time.Millisecond)
	v.want("3.7 s into the silence", vrrpK4, vrrp.Active)
	if v.hooks != 1 || len(v.r.VRRPActiveAddrs()[vrrpEth0]) != 1 {
		t.Fatalf("hook %d, active addresses %v", v.hooks, v.r.VRRPActiveAddrs())
	}

	// And is heard again: the better router has the addresses.
	p.mute = false
	v.run(1100 * time.Millisecond)
	v.want("the peer is back", vrrpK4, vrrp.Backup)
	if v.hooks != 2 || len(v.r.VRRPActiveAddrs()) != 0 {
		t.Fatalf("hook %d, active addresses %v", v.hooks, v.r.VRRPActiveAddrs())
	}
	v.take()

	// It stops, and says so: no three seconds of nobody answering.
	p.inst.Shutdown(v.now)
	v.deliver()
	v.run(550 * time.Millisecond)
	v.want("0.55 s after the peer's priority 0", vrrpK4, vrrp.Backup)
	v.run(200 * time.Millisecond)
	v.want("0.75 s after the peer's priority 0", vrrpK4, vrrp.Active)
	if got := v.take(); kinds(got) != "advert/100 arp/192.0.2.1" {
		t.Fatalf("on taking over the router sent %q", kinds(got))
	}
}

// preempt off: a router that finds a lesser one Active leaves it be. Turned
// on by a commit, the same instance takes over.
func TestVRRPPreemptFollowsTheCommit(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only+" preempt off;", ""))
	// The lesser router gets there first: this one's link is down meanwhile.
	v.link("eth0", false)
	v.step()
	v.want("link down", vrrpK4, vrrp.Init)
	p := v.peer4(50)
	v.run(5 * time.Second)
	if p.inst.State() != vrrp.Active {
		t.Fatalf("the peer is %v", p.inst.State())
	}
	v.link("eth0", true)
	v.run(12 * time.Second)
	v.want("preempt off, a priority 50 router Active", vrrpK4, vrrp.Backup)
	before := v.router(vrrpK4).inst

	v.commit(vrrpSrc(vrrpV4Only, ""))
	if v.router(vrrpK4).inst != before {
		t.Fatalf("a change of preempt replaced the virtual router")
	}
	v.run(3700 * time.Millisecond)
	v.want("preempt on", vrrpK4, vrrp.Active)
	if p.inst.State() != vrrp.Backup {
		t.Fatalf("the lesser router is still %v", p.inst.State())
	}

	// And off again by a commit: once the lesser router has the addresses
	// (this one's link flaps), it keeps them.
	v.commit(vrrpSrc(vrrpV4Only+" preempt off;", ""))
	v.link("eth0", false)
	v.run(5 * time.Second)
	v.link("eth0", true)
	v.run(12 * time.Second)
	v.want("preempt off again", vrrpK4, vrrp.Backup)
}

// The owner of the addresses is the Active Router the moment its link is up,
// and VRRP does not touch its addresses: they are the interface's own.
func TestVRRPOwner(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc("address 192.0.2.2;", ""))
	v.want("the owner at boot", vrrpK4, vrrp.Active)
	got := v.take()
	if kinds(got) != "advert/255 arp/192.0.2.2" {
		t.Fatalf("the owner sent %q", kinds(got))
	}
	rt := v.router(vrrpK4)
	if !rt.owner || rt.cfg.Source != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("owner=%v source=%s", rt.owner, rt.cfg.Source)
	}
	if len(v.r.VRRPActiveAddrs()) != 0 || v.hooks != 0 {
		t.Fatalf("the owner's addresses reported as VRRP's: %v (hook %d)", v.r.VRRPActiveAddrs(), v.hooks)
	}
	has := func() bool {
		var w [2]bool
		v.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			a4, _ := dp.InterfaceAddrs(0)
			for _, a := range a4 {
				w[i] = w[i] || a == be32(netip.MustParseAddr("192.0.2.2"))
			}
		})
		return w[0] && w[1]
	}
	// A higher priority there is not; one that claims the addresses is ignored.
	v.peer4(254)
	v.run(5 * time.Second)
	v.want("the owner, with another router claiming the addresses", vrrpK4, vrrp.Active)
	v.take()
	// The group goes: a goodbye, and the address stays where it was.
	v.commit(vrrpSrc("", ""))
	if got := v.take(); kinds(got) != "advert/0" {
		t.Fatalf("the owner's group removed: sent %q", kinds(got))
	}
	if !has() {
		t.Fatalf("removing the owner's group took the interface's own address with it")
	}
}

// The link under a virtual router goes down: it stops, saying so if anything
// can still hear it, and starts from the beginning when the link returns.
func TestVRRPFollowsTheLink(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	v.active(vrrpK4)
	v.link("eth1", false) // another interface's link is nothing to it
	v.step()
	v.want("eth1 down", vrrpK4, vrrp.Active)
	v.take()
	v.link("eth0", false)
	v.step()
	v.want("link down", vrrpK4, vrrp.Init)
	if got := v.take(); kinds(got) != "advert/0" {
		t.Fatalf("link down: sent %q", kinds(got))
	}
	if len(v.r.VRRPActiveAddrs()) != 0 || v.hooks != 2 {
		t.Fatalf("active addresses %v, hook %d", v.r.VRRPActiveAddrs(), v.hooks)
	}
	v.run(10 * time.Second)
	v.want("link still down", vrrpK4, vrrp.Init)
	if got := v.take(); len(got) != 0 {
		t.Fatalf("a stopped router sent %v", kinds(got))
	}
	v.link("eth0", true)
	v.step()
	v.want("link up", vrrpK4, vrrp.Backup)
	v.run(3500 * time.Millisecond)
	v.want("3.55 s after link up", vrrpK4, vrrp.Backup)
	v.run(200 * time.Millisecond)
	v.want("3.75 s after link up", vrrpK4, vrrp.Active)
}

// What a commit may change under a running virtual router, it changes; what
// makes it another router replaces it, and the old one says goodbye first.
func TestVRRPCommit(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	v.active(vrrpK4)
	first := v.router(vrrpK4).inst
	same := func(what string) {
		t.Helper()
		if v.router(vrrpK4).inst != first {
			t.Fatalf("%s replaced the virtual router", what)
		}
		v.want(what, vrrpK4, vrrp.Active)
	}
	groupOn := func(w int) dataplane.VRRPGroup {
		var g dataplane.VRRPGroup
		v.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			if i == w {
				g = dp.VRRPGroups(0)[0]
			}
		})
		return g
	}

	v.commit(vrrpSrc(vrrpV4Only+" priority 150;", ""))
	same("a priority")
	if got := v.take(); len(got) != 0 {
		t.Fatalf("a change of priority sent %q at once", kinds(got))
	}
	v.run(time.Second)
	if got := v.take(); kinds(got) != "advert/150" {
		t.Fatalf("after the change of priority: %q", kinds(got))
	}

	v.commit(vrrpSrc(vrrpV4Only+" priority 150; advertise-interval 0.5;", ""))
	same("an interval")
	v.run(2 * time.Second)
	got := v.take()
	// The advertisement already due goes at the old pace; the rest at the new.
	if len(got) < 3 || len(got) > 4 || got[len(got)-1].adv.Interval != 500*time.Millisecond {
		t.Fatalf("after the change of interval: %q, the last naming %v", kinds(got), got[len(got)-1].adv.Interval)
	}

	for w := 0; w < 2; w++ {
		if !groupOn(w).Accept {
			t.Fatalf("worker %d: accept is off by default", w)
		}
	}
	v.commit(vrrpSrc(vrrpV4Only+" priority 150; advertise-interval 0.5; accept off;", ""))
	same("accept off")
	for w := 0; w < 2; w++ {
		if g := groupOn(w); g.Accept || !g.Active {
			t.Fatalf("worker %d after accept off: %+v", w, g)
		}
	}
	if got := v.take(); len(got) != 0 {
		t.Fatalf("accept off sent %q", kinds(got))
	}
	if v.hooks != 1 {
		t.Fatalf("the hook was rung %d times by commits that moved no address", v.hooks)
	}

	// Another address: another virtual router.
	v.commit(vrrpSrc("address 192.0.2.9;", ""))
	if v.router(vrrpK4).inst == first {
		t.Fatalf("a change of address kept the virtual router")
	}
	got = v.take()
	if kinds(got) != "advert/0" || !reflect.DeepEqual(got[0].adv.Addrs, []netip.Addr{vrrpVIP}) {
		t.Fatalf("a change of address sent %q for %v", kinds(got), got[0].adv.Addrs)
	}
	v.want("the new virtual router", vrrpK4, vrrp.Backup)
	v.r.ExecEach(func(w int, dp *dataplane.Dataplane) {
		a4, _ := dp.InterfaceAddrs(0)
		for _, a := range a4 {
			if a == be32(vrrpVIP) {
				t.Errorf("worker %d still has the address of the virtual router that went", w)
			}
		}
	})
	if len(v.r.VRRPActiveAddrs()) != 0 || v.hooks != 2 {
		t.Fatalf("active addresses %v, hook %d", v.r.VRRPActiveAddrs(), v.hooks)
	}
	v.active(vrrpK4)
	if want := map[config.LogicalIf][]netip.Prefix{vrrpEth0: hostPfx(netip.MustParseAddr("192.0.2.9"))}; !reflect.DeepEqual(v.r.VRRPActiveAddrs(), want) {
		t.Fatalf("active addresses %v", v.r.VRRPActiveAddrs())
	}

	// Another version: another virtual router.
	second := v.router(vrrpK4).inst
	v.commit(vrrpSrc("address 192.0.2.9; version 2;", ""))
	if v.router(vrrpK4).inst == second {
		t.Fatalf("a change of version kept the virtual router")
	}
	if got := v.take(); kinds(got) != "advert/0" || got[0].adv.Version != 3 {
		t.Fatalf("a change of version sent %q", kinds(got))
	}
	v.run(3700 * time.Millisecond)
	v.want("version 2", vrrpK4, vrrp.Active)
	if got := v.take(); kinds(got) != "advert/100 arp/192.0.2.9" || got[0].adv.Version != 2 {
		t.Fatalf("version 2 on taking over: %q, version %d", kinds(got), got[0].adv.Version)
	}

	// Gone.
	v.commit(vrrpSrc("", ""))
	if got := v.take(); kinds(got) != "advert/0" {
		t.Fatalf("the group removed: sent %q", kinds(got))
	}
	v.r.ExecEach(func(w int, dp *dataplane.Dataplane) {
		if g := dp.VRRPGroups(0); len(g) != 0 {
			t.Errorf("worker %d still holds %v", w, g)
		}
		if a4, _ := dp.InterfaceAddrs(0); len(a4) != 1 {
			t.Errorf("worker %d: the interface has %d IPv4 addresses, want its own one", w, len(a4))
		}
	})
	v.r.vrrpMu.Lock()
	n := len(v.r.vrrp.routers) + len(v.r.vrrp.order) + len(v.r.vrrp.byRx) + len(v.r.vrrp.ifSig)
	v.r.vrrpMu.Unlock()
	if n != 0 || len(v.r.VRRPActiveAddrs()) != 0 {
		t.Fatalf("%d things left of a removed virtual router; active addresses %v", n, v.r.VRRPActiveAddrs())
	}
	v.run(5 * time.Second)
	if got := v.take(); len(got) != 0 {
		t.Fatalf("no virtual router, and yet: %q", kinds(got))
	}

	// And back.
	v.commit(vrrpSrc(vrrpV4Only, ""))
	v.want("configured again", vrrpK4, vrrp.Backup)
	v.active(vrrpK4)
}

// Two virtual routers on one interface are two routers: each its own state,
// written to the workers together.
func TestVRRPTwoGroupsOneInterface(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, "vrrp 20 { address 192.0.2.5; priority 50; }"))
	k20 := vrrpKey{lif: vrrpEth0, vrid: 20}
	v.peer(vrrpEth0, vrrp.Config{VRID: 20, Version: 3, Priority: 200, Interval: time.Second,
		Source: netip.MustParseAddr("192.0.2.3"), Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.5")}})
	v.run(8 * time.Second)
	v.want("group 10, alone", vrrpK4, vrrp.Active)
	v.want("group 20, with a better router", k20, vrrp.Backup)
	if want := map[config.LogicalIf][]netip.Prefix{vrrpEth0: hostPfx(vrrpVIP)}; !reflect.DeepEqual(v.r.VRRPActiveAddrs(), want) {
		t.Fatalf("active addresses %v", v.r.VRRPActiveAddrs())
	}
	for _, s := range v.take() {
		if s.adv.VRID != 10 && s.kind == "advert" {
			t.Fatalf("the Backup of group 20 sent %v", s)
		}
	}
	// Group 20 alone goes: group 10 is not disturbed.
	first := v.router(vrrpK4).inst
	v.commit(vrrpSrc(vrrpV4Only, ""))
	if v.router(vrrpK4).inst != first {
		t.Fatalf("removing group 20 replaced group 10")
	}
	v.want("group 10 after group 20 went", vrrpK4, vrrp.Active)
	if got := v.take(); len(got) != 0 {
		t.Fatalf("removing a Backup sent %q", kinds(got))
	}
}

// IPv4 and IPv6 of one group are two virtual routers. The IPv6 one lists a
// link-local address first (the one derived from the virtual MAC when none
// was configured), sends from the interface's link-local, and announces every
// address with a neighbor advertisement.
func TestVRRPIPv6(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpBoth, ""))
	v.want("ipv4 at boot", vrrpK4, vrrp.Backup)
	v.want("ipv6 at boot", vrrpK6, vrrp.Backup)
	v.run(3700 * time.Millisecond)
	v.want("ipv4", vrrpK4, vrrp.Active)
	v.want("ipv6", vrrpK6, vrrp.Active)
	got := v.take()
	if kinds(got) != "advert/100 arp/192.0.2.1 advert/100 na/fe80::200:5eff:fe00:20a na/2001:db8::1" {
		t.Fatalf("on taking over: %q", kinds(got))
	}
	ll, ok := v.r.LinkLocals6()[vrrpEth0]
	if !ok {
		t.Fatalf("eth0 has no link-local address")
	}
	a := got[2]
	if a.src != ll || !reflect.DeepEqual(a.adv.Addrs, []netip.Addr{vrrp.LinkLocal(10), vrrpVIP6}) ||
		a.srcMAC != vrrp.VMAC(true, 10) || got[0].srcMAC != vrrp.VMAC(false, 10) {
		t.Fatalf("the IPv6 advertisement: from %s (%x), for %v", a.src, a.srcMAC, a.adv.Addrs)
	}
	// The link-local address is in no table: the engine is told of the global.
	if want := map[config.LogicalIf][]netip.Prefix{vrrpEth0: hostPfx(vrrpVIP, vrrpVIP6)}; !reflect.DeepEqual(v.r.VRRPActiveAddrs(), want) {
		t.Fatalf("active addresses %v, want %v", v.r.VRRPActiveAddrs(), want)
	}
	if v.router(vrrpK6).key.String() != "eth0 vrrp 10 ipv6" || v.router(vrrpK4).key.String() != "eth0 vrrp 10 ipv4" {
		t.Fatalf("names: %q, %q", v.router(vrrpK6).key, v.router(vrrpK4).key)
	}

	// An IPv6 router alone takes the IPv6 half; the IPv4 half stays.
	p := v.peer(vrrpEth0, vrrp.Config{VRID: 10, Version: 3, Priority: 200, Interval: time.Second,
		Source: netip.MustParseAddr("fe80::3"), Addrs: []netip.Addr{vrrp.LinkLocal(10), vrrpVIP6}})
	v.run(5 * time.Second)
	if p.inst.State() != vrrp.Active {
		t.Fatalf("the IPv6 peer is %v", p.inst.State())
	}
	v.want("ipv4, an IPv6 peer on the segment", vrrpK4, vrrp.Active)
	v.want("ipv6, a better IPv6 router on the segment", vrrpK6, vrrp.Backup)
	if want := map[config.LogicalIf][]netip.Prefix{vrrpEth0: hostPfx(vrrpVIP)}; !reflect.DeepEqual(v.r.VRRPActiveAddrs(), want) {
		t.Fatalf("active addresses %v, want %v", v.r.VRRPActiveAddrs(), want)
	}
}

// A VLAN's virtual router speaks on the VLAN.
func TestVRRPOnAVLAN(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc("", "vlan 100 { address 203.0.113.2/24; vrrp 7 { address 203.0.113.1; } }"))
	lif := config.LogicalIf{Device: "eth0", VLAN: 100}
	k := vrrpKey{lif: lif, vrid: 7}
	v.want("at boot", k, vrrp.Backup)
	v.run(3700 * time.Millisecond)
	v.want("alone", k, vrrp.Active)
	got := v.take()
	if kinds(got) != "advert/100 arp/203.0.113.1" {
		t.Fatalf("on taking over: %q", kinds(got))
	}
	for _, s := range got {
		if s.vlan != 100 || s.port != 0 {
			t.Fatalf("%v: not on VLAN 100 of port 0", s)
		}
	}
	if got[0].src != netip.MustParseAddr("203.0.113.2") {
		t.Fatalf("sent from %s", got[0].src)
	}
	if want := map[config.LogicalIf][]netip.Prefix{lif: hostPfx(netip.MustParseAddr("203.0.113.1"))}; !reflect.DeepEqual(v.r.VRRPActiveAddrs(), want) {
		t.Fatalf("active addresses %v", v.r.VRRPActiveAddrs())
	}
	if k.String() != "eth0.100 vrrp 7 ipv4" {
		t.Fatalf("name %q", k)
	}
	// The same VRID untagged on the same port is another router's business.
	a := vrrp.Advert{Version: 3, VRID: 7, Priority: 200, Interval: time.Second, Addrs: []netip.Addr{netip.MustParseAddr("203.0.113.1")}}
	v.r.vrrpRx.VRRPPacket(0, a.Frame(netip.MustParseAddr("203.0.113.3"), 0)[14:])
	v.step()
	v.want("an advertisement for its VRID on the untagged interface", k, vrrp.Active)
	if n := v.drops(0)[vrrpNoRouter]; n != 1 {
		t.Fatalf("that advertisement counted %d times as %q: %v", n, vrrpNoRouter, v.drops(0))
	}
	// On the VLAN it is the better router.
	v.r.vrrpRx.VRRPPacket(v.router(k).ifID, a.Frame(netip.MustParseAddr("203.0.113.3"), 0)[14:])
	v.step()
	v.want("the same on the VLAN", k, vrrp.Backup)
}

func (v *vrrpRig) drops(ifID uint16) map[string]uint64 {
	v.r.vrrpMu.Lock()
	defer v.r.vrrpMu.Unlock()
	out := map[string]uint64{}
	for k, n := range v.r.vrrp.drops[ifID] {
		out[k] = n
	}
	return out
}

// What is not an advertisement for a virtual router of the interface is
// counted, by interface and reason, and changes nothing.
func TestVRRPDropsAreCounted(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	v.active(vrrpK4)
	good := func(vrid uint8) []byte {
		a := vrrp.Advert{Version: 3, VRID: vrid, Priority: 200, Interval: time.Second, Addrs: []netip.Addr{vrrpVIP}}
		return a.Frame(netip.MustParseAddr("192.0.2.3"), 0)[14:]
	}
	sum := good(10)
	sum[20+2] ^= 0xff // the priority, in a frame padded to the Ethernet minimum
	ttl := good(10)
	ttl[8] = 254
	ttl[10], ttl[11] = 0, 0
	var hdr uint32
	for i := 0; i < 20; i += 2 {
		hdr += uint32(binary.BigEndian.Uint16(ttl[i:]))
	}
	binary.BigEndian.PutUint16(ttl[10:], ^uint16(hdr+hdr>>16))
	for _, p := range [][]byte{sum, ttl, ttl, good(99), good(10)[:21]} {
		v.r.vrrpRx.VRRPPacket(0, p)
	}
	v.r.vrrpRx.VRRPPacket(1, good(10))
	v.step()
	v.want("after five things that are not for it", vrrpK4, vrrp.Active)
	short := func(e error) string { return strings.TrimPrefix(e.Error(), "vrrp: ") }
	want0 := map[string]uint64{short(vrrp.ErrChecksum): 1, short(vrrp.ErrTTL): 2, vrrpNoRouter: 1, short(vrrp.ErrShort): 1}
	if got := v.drops(0); !reflect.DeepEqual(got, want0) {
		t.Fatalf("eth0 drops %v, want %v", got, want0)
	}
	if got := v.drops(1); !reflect.DeepEqual(got, map[string]uint64{vrrpNoRouter: 1}) {
		t.Fatalf("eth1 drops %v", got)
	}
	// The one that is for it, is.
	v.r.vrrpRx.VRRPPacket(0, good(10))
	v.step()
	v.want("after a better router's advertisement", vrrpK4, vrrp.Backup)
}

// vrAd4 is the start of an IPv4 advertisement for vrid, as the sink sees it
// (from the IP header on); vrAd6 the IPv6 one.
func vrAd4(vrid uint8) []byte {
	p := make([]byte, 40)
	p[0], p[9], p[21] = 0x45, 112, vrid
	return p
}

func vrAd6(vrid uint8) []byte {
	p := make([]byte, 60)
	p[0], p[6], p[41] = 0x60, 112, vrid
	return p
}

// Other routers' groups on the same LAN, however many and however fast, do
// not use up what the interface's own virtual routers need to hear: not on
// the interface itself, not on one that shares its counter (ids 1 and 257),
// and not by filling the queue.
func TestVRRPOtherGroupsDoNotCrowdOutOurOwn(t *testing.T) {
	for _, ownIf := range []uint16{1, 257} {
		s := newVRRPSink()
		s.setBudgets(map[vrrpBudgetKey]time.Duration{{ownIf, false, 1}: time.Second})
		// 100 groups at 10 ms on interface 1: 2500 in one period.
		for i := 0; i < 2500; i++ {
			s.VRRPOtherPacket(1, vrAd4(uint8(2+i%100)))
		}
		for i := 0; i < 3; i++ {
			s.VRRPPacket(ownIf, vrAd4(1))
		}
		if got := s.dropped.Load(); got != 0 {
			t.Errorf("own interface %d: %d of its own advertisements dropped behind other groups' traffic", ownIf, got)
		}
		if got := s.droppedOther.Load(); got != 2500-vrrpRxBudget {
			t.Errorf("own interface %d: %d of the others' dropped, want %d", ownIf, got, 2500-vrrpRxBudget)
		}
		// The others never take more than half the queue: from every
		// interface at once, the own still find room.
		s.refill()
		for id := uint16(2); id < 40; id++ {
			for i := 0; i < vrrpRxBudget; i++ {
				s.VRRPOtherPacket(id, vrAd4(9))
			}
		}
		if len(s.ch) > vrrpRxQueue/2 {
			t.Errorf("other groups' advertisements fill %d of the queue's %d", len(s.ch), vrrpRxQueue)
		}
		s.VRRPPacket(ownIf, vrAd4(1))
		if got := s.dropped.Load(); got != 0 {
			t.Errorf("own interface %d: dropped with the queue full of others' advertisements", ownIf)
		}
	}
}

// Each virtual router has a budget of its own. A flood for one configured
// group (a peer speaking the wrong version at 10 ms to a version 2 router,
// say) spends that group's budget and no other's: not another group on the
// same interface, not a group on an interface that shares a counter slot.
func TestVRRPOneGroupCannotSpendAnother(t *testing.T) {
	s := newVRRPSink()
	s.setBudgets(map[vrrpBudgetKey]time.Duration{
		{1, false, 5}:   time.Second, // version 2, flooded
		{1, false, 6}:   time.Second, // version 2, beside it
		{257, false, 1}: vrrpFastest, // version 3 on a VLAN in the same slot
		{1, true, 5}:    time.Second, // the same VRID in the other family
	})
	for i := 0; i < 5000; i++ {
		s.VRRPPacket(1, vrAd4(5))
	}
	flooded := s.dropped.Load()
	if flooded != 5000-uint64(vrrpBudget(time.Second)) {
		t.Fatalf("the flooded group: %d dropped, want %d", flooded, 5000-vrrpBudget(time.Second))
	}
	for _, c := range []struct {
		name string
		ifID uint16
		pkt  []byte
		n    int
	}{
		{"the group beside it", 1, vrAd4(6), 2},
		{"the group on interface 257", 257, vrAd4(1), 25},
		{"the same VRID in IPv6", 1, vrAd6(5), 2},
	} {
		for i := 0; i < c.n; i++ {
			s.VRRPPacket(c.ifID, c.pkt)
		}
		if got := s.dropped.Load(); got != flooded {
			t.Errorf("%s: %d dropped behind the flood", c.name, got-flooded)
		}
	}
}

// A new configuration starts every router's count from nothing. A Backup
// whose other groups were removed right after a busy stretch must not find
// its surviving group already over a budget it has not used.
func TestVRRPNewConfigurationStartsFresh(t *testing.T) {
	s := newVRRPSink()
	heard := map[vrrpBudgetKey]time.Duration{}
	for v := 1; v <= 100; v++ {
		heard[vrrpBudgetKey{3, false, uint8(v)}] = vrrpFastest
	}
	s.setBudgets(heard)
	for batch := 0; batch < 6; batch++ { // six rounds of all 100 at 10 ms
		for v := 1; v <= 100; v++ {
			s.VRRPPacket(3, vrAd4(uint8(v)))
		}
	}
	s.setBudgets(map[vrrpBudgetKey]time.Duration{{3, false, 1}: vrrpFastest})
	for i := 0; i < 25; i++ { // what group 1 hears in the rest of the period
		s.VRRPPacket(3, vrAd4(1))
	}
	if got := s.dropped.Load(); got != 0 {
		t.Fatalf("%d of the surviving group's advertisements dropped after the commit", got)
	}
}

// A monitor held up while the queue fills: floods of configured groups (a
// version migration at 10 ms) do not take the room a healthy heartbeat
// needs. Past what one Active Router sends, a router gets three quarters of
// the queue; within it, all of it.
func TestVRRPHeartbeatsFindRoomInAFullQueue(t *testing.T) {
	s := newVRRPSink()
	heard := map[vrrpBudgetKey]time.Duration{{3, false, 1}: 130 * time.Millisecond}
	for v := 1; v <= 200; v++ {
		heard[vrrpBudgetKey{1, false, uint8(v)}] = time.Second // version 2
		heard[vrrpBudgetKey{2, false, uint8(v)}] = time.Second
	}
	s.setBudgets(heard)
	// Eleven rounds of every flooded group, nothing drained.
	for round := 0; round < 11; round++ {
		for v := 1; v <= 200; v++ {
			s.VRRPPacket(1, vrAd4(uint8(v)))
			s.VRRPPacket(2, vrAd4(uint8(v)))
		}
	}
	if len(s.ch) > vrrpRxQueue*3/4+2*200*int(vrrpExpect(time.Second)) {
		t.Fatalf("the flood holds %d of the queue's %d", len(s.ch), vrrpRxQueue)
	}
	before := s.dropped.Load()
	for i := 0; i < 3; i++ { // the heartbeats at 130, 260, 390 ms
		s.VRRPPacket(3, vrAd4(1))
	}
	if got := s.dropped.Load() - before; got != 0 {
		t.Fatalf("%d of three heartbeats dropped behind the flood (%d queued)", got, len(s.ch))
	}
}

// An advertisement that arrived for a virtual router which a commit then
// replaced (the same VRID, other addresses) is not the new one's to take:
// a long interval in it would hold the new router back for 3.5 times that,
// after the router that sent it may be long gone.
func TestVRRPReplacedRouterDoesNotTakeTheOldOnesAdvertisement(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only+" priority 128;", ""))
	id := v.router(vrrpK4).ifID
	old := vrrp.Advert{Version: 3, VRID: 10, Priority: 200, Interval: 40 * time.Second, Addrs: []netip.Addr{vrrpVIP}}
	v.r.vrrpRx.VRRPPacket(id, old.Frame(netip.MustParseAddr("192.0.2.3"), 0)[14:])
	v.step()
	v.want("Backup to the old Active Router", vrrpK4, vrrp.Backup)
	// Its last advertisement arrives while the commit holds the monitor.
	v.r.vrrpRx.VRRPPacket(id, old.Frame(netip.MustParseAddr("192.0.2.3"), 0)[14:])
	v.commit(vrrpSrc("address 192.0.2.9; priority 128; advertise-interval 0.01;", ""))
	before := v.drops(id)[vrrpBeforeRouter]
	v.run(200 * time.Millisecond)
	v.want("the replacement, alone, after 200 ms", vrrpK4, vrrp.Active)
	if got := v.drops(id)[vrrpBeforeRouter] - before; got != 1 {
		t.Errorf("%d advertisements dropped as from before the router, want 1", got)
	}
}

// The sink runs in the receive path of every worker: it copies, never blocks,
// and holds every virtual router to its budget, and the queue to its length.
func TestVRRPSinkIsBounded(t *testing.T) {
	s := newVRRPSink()
	lim := vrrpBudget(time.Second)
	s.setBudgets(map[vrrpBudgetKey]time.Duration{{3, false, 7}: time.Second, {4, false, 7}: time.Second})
	pkt := vrAd4(7)
	pkt = append(pkt, make([]byte, 600-len(pkt))...)
	for i := 40; i < len(pkt); i++ {
		pkt[i] = byte(i)
	}
	for i := 0; i < int(lim)+10; i++ {
		s.VRRPPacket(3, pkt)
	}
	if got := s.dropped.Load(); got != 10 {
		t.Fatalf("%d dropped past the budget, want 10", got)
	}
	s.VRRPPacket(4, vrAd4(7)) // another interface is not out of budget
	if got := s.dropped.Load(); got != 10 {
		t.Fatalf("%d dropped, want 10", got)
	}
	if len(s.ch) != int(lim)+1 {
		t.Fatalf("%d queued, want %d", len(s.ch), lim+1)
	}
	first := <-s.ch
	pkt[100] = 0xee // the sink kept a copy
	if first.ifID != 3 || len(first.data) != vrrpRxKeep || first.data[21] != 7 || first.data[100] != 100 || first.data[511] != byte(511%256) {
		t.Fatalf("the first packet: interface %d, %d bytes", first.ifID, len(first.data))
	}
	all := s.more(first)
	if len(all) != int(lim)+1 || len(s.ch) != 0 || all[len(all)-1].ifID != 4 || len(all[len(all)-1].data) != 40 {
		t.Fatalf("more returned %d packets and left %d", len(all), len(s.ch))
	}
	// A new period, a new budget.
	s.VRRPPacket(3, vrAd4(7))
	if len(s.ch) != 0 || s.dropped.Load() != 11 {
		t.Fatalf("a router out of budget got a packet in before the refill: %d queued, %d dropped", len(s.ch), s.dropped.Load())
	}
	s.refill()
	s.VRRPPacket(3, vrAd4(7))
	if len(s.ch) != 1 || s.dropped.Load() != 11 {
		t.Fatalf("after the refill: %d queued, %d dropped, want 1 and 11", len(s.ch), s.dropped.Load())
	}
	<-s.ch
	// One the table does not have yet (a configuration being written) is
	// held to vrrpRxBudget in all, and so is one too short to say which.
	s.refill()
	for i := 0; i < vrrpRxBudget+5; i++ {
		s.VRRPPacket(9, vrAd4(uint8(i)))
	}
	s.VRRPPacket(3, []byte{0x45})
	if got := s.dropped.Load(); got != 11+6 {
		t.Fatalf("%d dropped without a table entry, want 6 more than 11", got)
	}
	for len(s.ch) > 0 {
		<-s.ch
	}
	// And the queue is the other bound.
	heard := map[vrrpBudgetKey]time.Duration{}
	for v := 1; v <= 200; v++ {
		heard[vrrpBudgetKey{5, false, uint8(v)}] = vrrpFastest
	}
	s.setBudgets(heard)
	before := s.dropped.Load()
	for round := 0; round < 25; round++ {
		for v := 1; v <= 200; v++ {
			s.VRRPPacket(5, vrAd4(uint8(v)))
		}
	}
	if len(s.ch) != vrrpRxQueue || s.dropped.Load()-before != 25*200-vrrpRxQueue {
		t.Fatalf("%d queued (the queue holds %d), %d dropped", len(s.ch), vrrpRxQueue, s.dropped.Load()-before)
	}
}

// A router that stops says so while it still is the Active Router, and a
// commit that arrives after that finds nothing to do.
func TestVRRPStopSaysGoodbye(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpBoth, ""))
	v.run(3700 * time.Millisecond)
	v.want("ipv4", vrrpK4, vrrp.Active)
	v.want("ipv6", vrrpK6, vrrp.Active)
	v.take()
	v.r.Stop()
	got := v.take()
	if kinds(got) != "advert/0 advert/0" || !got[0].workers || !got[1].workers {
		t.Fatalf("on stopping the router sent %q (workers still active: %v)", kinds(got), got)
	}
	if got[0].srcMAC != vrrp.VMAC(false, 10) || got[1].srcMAC != vrrp.VMAC(true, 10) {
		t.Fatalf("the goodbyes came from %x and %x", got[0].srcMAC, got[1].srcMAC)
	}
	if v.hooks != 2 || len(v.r.VRRPActiveAddrs()) != 0 {
		t.Fatalf("hook %d, active addresses %v", v.hooks, v.r.VRRPActiveAddrs())
	}
	v.r.SetVRRP(vrrpParse(t, vrrpSrc("address 192.0.2.9;", "")))
	if got := v.take(); len(got) != 0 || v.router(vrrpK4).cfg.Addrs[0] != vrrpVIP {
		t.Fatalf("a commit after Stop did something: %q", kinds(got))
	}
}

// The monitor on the real clock: it takes over when nobody is heard, sends
// an advertisement an interval, yields to a better router the moment its
// advertisement arrives, and ends with Stop.
func TestVRRPMonitorRuns(t *testing.T) {
	cfg := vrrpParse(t, vrrpSrc("address 192.0.2.1; advertise-interval 0.05;", ""))
	r := vrrpRunner(t, cfg)
	var mu sync.Mutex
	var raw []dataplane.RawFrame
	var at []time.Time // when each write came
	wrote := make(chan struct{}, 1)
	r.linkState = func(string) bool { return true }
	r.slowTx = func(frames []dataplane.RawFrame) {
		mu.Lock()
		raw, at = append(raw, frames...), append(at, time.Now())
		mu.Unlock()
		select {
		case wrote <- struct{}{}:
		default:
		}
	}
	sent := func() []vrrpSent {
		mu.Lock()
		defer mu.Unlock()
		var out []vrrpSent
		for _, f := range raw {
			s, _ := vrrpDecode(t, f)
			out = append(out, s)
		}
		raw, at = nil, nil
		return out
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s: not within 5 s", what)
			}
		}
	}
	isActive := func() bool { return len(r.VRRPActiveAddrs()) == 1 }
	r.startVRRP(cfg)
	if isActive() {
		t.Fatalf("the Active Router before it listened")
	}
	waitFor("taking over", isActive)
	if got := kinds(sent()); !strings.HasPrefix(got, "advert/100 arp/192.0.2.1") {
		t.Fatalf("on taking over: %q", got)
	}
	// One per 0.05 s. A busy host makes some late and none early: the shortest
	// gap says whether the interval is too long, the count whether it is too
	// short.
	const interval = 50 * time.Millisecond
	start := time.Now()
	written := func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(at)
	}
	waitFor("nine advertisements", func() bool { return len(written()) >= 9 })
	times, most := written(), int(time.Since(start)/interval)+2
	shortest := time.Hour
	for i := 1; i < len(times); i++ {
		shortest = min(shortest, times[i].Sub(times[i-1]))
	}
	if shortest > interval*3/2 || len(times) > most {
		t.Fatalf("%d advertisements, at most %d fit; the shortest gap was %v at one per %v", len(times), most, shortest, interval)
	}
	// A better router: heard at once, not at the next poll or timer. Its
	// advertisement comes just after one of ours, when the next timer is a whole
	// interval away. One try can be late on a busy host, so three of five decide.
	// Each waits for one more of ours than the last, or all would come equally
	// long before a poll of the links, which has a rhythm of its own.
	better := vrrp.Advert{Version: 3, VRID: 10, Priority: 200, Interval: 50 * time.Millisecond, Addrs: []netip.Addr{vrrpVIP}}
	ifID, _ := r.IfID(vrrpEth0)
	var took []time.Duration
	for try := range 5 {
		sent()
		select { // a write from before
		case <-wrote:
		default:
		}
		for range try + 1 {
			select {
			case <-wrote:
			case <-time.After(5 * time.Second):
				t.Fatalf("no advertisement within 5 s")
			}
		}
		start = time.Now()
		r.vrrpRx.VRRPPacket(ifID, better.Frame(netip.MustParseAddr("192.0.2.3"), 0)[14:])
		for isActive() {
			if time.Since(start) > 5*time.Second {
				t.Fatalf("yielding: not within 5 s")
			}
			time.Sleep(time.Millisecond)
		}
		took = append(took, time.Since(start))
		waitFor("taking over again", isActive)
	}
	slices.Sort(took)
	if took[2] > interval/2 {
		t.Fatalf("yielding took %v", took)
	}
	sent()

	done := make(chan struct{})
	go func() { r.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("Stop did not return")
	}
	got := sent()
	if len(got) == 0 || got[len(got)-1].kind != "advert" || got[len(got)-1].adv.Priority != 0 {
		t.Fatalf("on stopping: %q", kinds(got))
	}
	time.Sleep(200 * time.Millisecond)
	if got := sent(); len(got) != 0 {
		t.Fatalf("after Stop the router still sent %q", kinds(got))
	}
}

// A commit and a bond that changes state wake the monitor: neither waits for
// its next poll.
func TestVRRPIsWoken(t *testing.T) {
	v := newVRRPRig(t, vrrpBondSrc(""))
	woken := func() bool {
		select {
		case <-v.r.vrrpWakeCh():
			return true
		default:
			return false
		}
	}
	if !woken() {
		t.Fatalf("the boot did not wake the monitor")
	}
	v.run(time.Second)
	if !woken() {
		t.Fatalf("a bond coming up did not wake the monitor")
	}
	v.run(time.Second)
	if woken() {
		t.Fatalf("woken with nothing happening")
	}
	v.commit(vrrpBondSrc("priority 50;"))
	if !woken() {
		t.Fatalf("a commit did not wake the monitor")
	}
	v.link("eth0", false)
	v.link("eth1", false)
	v.step()
	if !woken() {
		t.Fatalf("a bond going down did not wake the monitor")
	}
}

func vrrpBondSrc(group string) string {
	return `interfaces {
    eth0 { driver afpacket; }
    eth1 { driver afpacket; }
    bond0 { bond { member eth0; member eth1; } address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; ` + group + ` } }
}
routing { table main { } }
`
}

// A virtual router on a bond follows the bundle, not a member: it runs while
// the bond carries traffic, and its frames name the bond.
func TestVRRPOnABond(t *testing.T) {
	v := newVRRPRig(t, vrrpBondSrc(""))
	lif := config.LogicalIf{Device: "bond0"}
	k := vrrpKey{lif: lif, vrid: 10}
	bond := v.r.bonds["bond0"].ifID
	// Nobody has looked at the bond yet: down.
	v.want("before the bond monitor looked", k, vrrp.Init)
	v.step()
	v.want("the bond is up", k, vrrp.Backup)
	v.run(3700 * time.Millisecond)
	v.want("alone", k, vrrp.Active)
	got := v.take()
	if kinds(got) != "advert/100 arp/192.0.2.1" || got[0].port != bond || got[1].port != bond {
		t.Fatalf("on taking over: %q on ports %d and %d, want the bond (%d)", kinds(got), got[0].port, got[1].port, bond)
	}
	// One member down: the bond still carries traffic.
	v.link("eth0", false)
	v.run(time.Second)
	v.want("one member down", k, vrrp.Active)
	v.take()
	v.link("eth1", false)
	v.step()
	v.want("both members down", k, vrrp.Init)
	if got := v.take(); kinds(got) != "advert/0" {
		t.Fatalf("the bond went down: %q", kinds(got))
	}
	v.link("eth1", true)
	v.step()
	v.want("a member back", k, vrrp.Backup)
}

// An interface that moves to another table takes the virtual addresses it
// holds with it.
func TestVRRPRebindMovesTheVirtualAddresses(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpBoth, ""))
	v.run(3700 * time.Millisecond)
	v.want("ipv4", vrrpK4, vrrp.Active)
	v.want("ipv6", vrrpK6, vrrp.Active)
	local := func(table string) (in4, in6 bool) {
		var w4, w6 [2]bool // the workers answer at the same time, each in its own slot
		fib := v.r.FibIDs[table]
		v.r.ExecEach(func(i int, dp *dataplane.Dataplane) {
			e4 := dp.ExplainLookup4(dp.V4FibIndex(fib), be32(vrrpVIP))
			e6 := dp.ExplainLookup6(dp.V6FibIndex(fib), dataplane.IP6(vrrpVIP6.As16()))
			w4[i] = e4.Matched && e4.Plen == 32
			w6[i] = e6.Matched && e6.Plen == 128
		})
		if w4[0] != w4[1] || w6[0] != w6[1] {
			t.Fatalf("the workers disagree about table %s: %v %v", table, w4, w6)
		}
		return w4[0], w6[0]
	}
	if in4, in6 := local("main"); !in4 || !in6 {
		t.Fatalf("before: the virtual addresses are local in main: %v %v", in4, in6)
	}
	v.r.Rebind("eth0", 0, "blue", v.cfg.Interfaces["eth0"].Addrs)
	if in4, in6 := local("blue"); !in4 || !in6 {
		t.Fatalf("after the move the virtual addresses are local in blue: %v %v", in4, in6)
	}
	if in4, in6 := local("main"); in4 || in6 {
		t.Fatalf("after the move the virtual addresses are still local in main: %v %v", in4, in6)
	}
	v.want("ipv4 after the move", vrrpK4, vrrp.Active)
	v.want("ipv6 after the move", vrrpK6, vrrp.Active)
	// And they leave the new table when the router stops being Active.
	v.link("eth0", false)
	v.step()
	if in4, in6 := local("blue"); in4 || in6 {
		t.Fatalf("a stopped router's virtual addresses are still local in blue: %v %v", in4, in6)
	}
}

func TestVRRPLinkOf(t *testing.T) {
	cfg := &config.Config{Interfaces: map[string]*config.Interface{
		"bond0": {Bond: &config.BondConfig{Members: []string{"a"}}},
		"a":     {Driver: "afpacket"},
		"b":     {Driver: "afpacketmmap"},
		"c":     {Driver: "afxdp"},
		"d":     {Driver: "mlx5"},
		"e":     {Driver: "dpdk"},
		"f":     {Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "0000:01:00.0"}},
		"g":     {Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "net_tap0"}},
		"h":     {Driver: "memif"},
		"i":     {Driver: "dpdk", DPDK: &config.DPDKConfig{DevArgs: "rx_vec_en=0"}},
	}}
	want := map[string]vrrpLink{
		"bond0": {Bond: "bond0"}, "a": {Netdev: "a"}, "b": {Netdev: "b"}, "c": {Netdev: "c"}, "d": {Netdev: "d"},
		"e": {Netdev: "e"}, "f": {Port: "f"}, "g": {}, "h": {Port: "h"}, "i": {Netdev: "i"}, "nosuch": {},
	}
	for name, w := range want {
		if got := vrrpLinkOf(cfg, name); got != w {
			t.Errorf("%s: link read from %+v, want %+v", name, got, w)
		}
	}
}

func TestVRRPSources(t *testing.T) {
	pfx := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	addrs := func(ss ...string) []netip.Addr {
		var out []netip.Addr
		for _, s := range ss {
			out = append(out, netip.MustParseAddr(s))
		}
		return out
	}
	// IPv4: the owner's first address; anyone else's address in the virtual
	// address's subnet, wherever it is in the list.
	ifa := pfx("2001:db8::2/64", "198.51.100.2/24", "192.0.2.2/24", "192.0.2.3/24")
	for _, c := range []struct {
		virtual string
		owner   bool
		want    string
	}{
		{"192.0.2.1", false, "192.0.2.2"},
		{"198.51.100.2", true, "198.51.100.2"},
		{"192.0.2.3", true, "198.51.100.2"},
		{"203.0.113.1", false, "198.51.100.2"},
	} {
		if got := vrrpSource4(addrs(c.virtual), c.owner, ifa); got != netip.MustParseAddr(c.want) {
			t.Errorf("source for %s (owner %v): %s, want %s", c.virtual, c.owner, got, c.want)
		}
	}
	if got := vrrpSource4(addrs("192.0.2.1"), false, pfx("2001:db8::2/64")); got.IsValid() {
		t.Errorf("an IPv4 source on an interface with no IPv4 address: %s", got)
	}

	derived := netip.MustParseAddr("fe80::d")
	yes := func() (netip.Addr, bool) { return derived, true }
	no := func() (netip.Addr, bool) { return netip.Addr{}, false }
	for _, c := range []struct {
		what    string
		virtual []netip.Addr
		owner   bool
		ifAddrs []netip.Prefix
		derived func() (netip.Addr, bool)
		addrs   []netip.Addr
		src     string
	}{
		{"no link-local configured: the one of the virtual MAC, first",
			addrs("2001:db8::1", "2001:db8::9"), false, pfx("2001:db8::2/64"), yes,
			addrs("fe80::200:5eff:fe00:207", "2001:db8::1", "2001:db8::9"), "fe80::d"},
		{"a configured one goes first, whatever its place",
			addrs("2001:db8::1", "fe80::1"), false, pfx("2001:db8::2/64"), yes,
			addrs("fe80::1", "2001:db8::1"), "fe80::d"},
		{"the interface's configured link-local is the source",
			addrs("2001:db8::1"), false, pfx("192.0.2.2/24", "2001:db8::2/64", "fe80::2/64"), yes,
			addrs("fe80::200:5eff:fe00:207", "2001:db8::1"), "fe80::2"},
		{"no link-local on the interface at all: no source",
			addrs("2001:db8::1"), false, pfx("2001:db8::2/64"), no,
			addrs("fe80::200:5eff:fe00:207", "2001:db8::1"), ""},
		{"the owner sends from the virtual router's link-local, its own",
			addrs("2001:db8::2", "fe80::2"), true, pfx("2001:db8::2/64", "fe80::2/64"), yes,
			addrs("fe80::2", "2001:db8::2"), "fe80::2"},
		{"an owner without one does not run",
			addrs("2001:db8::2"), true, pfx("2001:db8::2/64"), yes,
			nil, ""},
	} {
		got, src := vrrpAddrs6(7, c.virtual, c.owner, c.ifAddrs, c.derived)
		var want netip.Addr
		if c.src != "" {
			want = netip.MustParseAddr(c.src)
		}
		if !reflect.DeepEqual(got, c.addrs) || src != want {
			t.Errorf("%s: addresses %v from %v, want %v from %v", c.what, got, src, c.addrs, want)
		}
	}
}

// An interface with nothing to send from has no virtual router, and the rest
// of the configuration runs.
func TestVRRPWithoutASource(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpBoth, ""))
	v.r.vrrpMu.Lock()
	n := len(v.r.vrrp.order)
	v.r.vrrpMu.Unlock()
	if n != 2 {
		t.Fatalf("%d virtual routers, want 2", n)
	}
	// The same asked of a dataplane that knows no link-local for eth0.
	got := v.r.vrrpWanted(v.cfg, func(uint16) (netip.Addr, bool) { return netip.Addr{}, false }, nil)
	if len(got) != 1 || got[0].key != vrrpK4 {
		t.Fatalf("without a link-local the routers are %v, want the IPv4 one alone", got)
	}
	// An interface the dataplane does not have.
	cfg := vrrpParse(t, vrrpSrc(vrrpV4Only, "")+"")
	cfg.Interfaces["eth9"] = cfg.Interfaces["eth0"]
	delete(cfg.Interfaces, "eth0")
	if got := v.r.vrrpWanted(cfg, nil, nil); len(got) != 0 {
		t.Fatalf("virtual routers on an interface that is not there: %v", got)
	}
	// A deactivated interface, and a deactivated VLAN.
	cfg = vrrpParse(t, vrrpSrc(vrrpV4Only, "vlan 100 { address 203.0.113.2/24; vrrp 7 { address 203.0.113.1; } }"))
	v2 := newVRRPRig(t, vrrpSrc(vrrpV4Only, "vlan 100 { address 203.0.113.2/24; vrrp 7 { address 203.0.113.1; } }"))
	if got := v2.r.vrrpWanted(cfg, nil, nil); len(got) != 2 {
		t.Fatalf("%d virtual routers, want 2", len(got))
	}
	cfg.Interfaces["eth0"].VLANs[100].Inactive = true
	if got := v2.r.vrrpWanted(cfg, nil, nil); len(got) != 1 || got[0].key != vrrpK4 {
		t.Fatalf("with the VLAN deactivated: %v", got)
	}
	cfg.Interfaces["eth0"].Inactive = true
	if got := v2.r.vrrpWanted(cfg, nil, nil); len(got) != 0 {
		t.Fatalf("with the interface deactivated: %v", got)
	}
}

// What a worker holds from its boot on, before the monitor has had a look:
// every virtual router as one this router is not Active for, and the sink
// its advertisements go to.
func TestVRRPAtBoot(t *testing.T) {
	cfg := vrrpParse(t, vrrpSrc(vrrpBoth, ""))
	r := vrrpRunner(t, cfg)
	r.ExecEach(func(w int, dp *dataplane.Dataplane) {
		gs := dp.VRRPGroups(0)
		if len(gs) != 2 {
			t.Errorf("worker %d holds %d virtual routers at boot, want 2", w, len(gs))
		}
		for _, g := range gs {
			if g.Active {
				t.Errorf("worker %d holds virtual router %d (IPv6 %v) as Active at boot", w, g.VRID, g.V6)
			}
		}
	})
	if t.Failed() {
		t.FailNow()
	}
	// An advertisement that arrives on a worker reaches the monitor's queue.
	adv := vrrp.Advert{Version: 3, VRID: 10, Priority: 200, Interval: time.Second, Addrs: []netip.Addr{vrrpVIP}}
	frame := adv.Frame(netip.MustParseAddr("192.0.2.3"), 0)
	r.ExecEach(func(w int, dp *dataplane.Dataplane) {
		id, ok := dp.Pool.Alloc()
		if !ok {
			t.Error("pool exhausted")
			return
		}
		copy(dp.Pool.Data(id)[dataplane.Headroom:], frame)
		dp.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(frame)), 0)
		f := dp.GetFrame()
		f.Buffers[0], f.N = id, 1
		dp.SendFrame(dp.EthernetInput, f)
		dp.RunPending()
	})
	if got := len(r.vrrpRx.ch); got != len(r.Workers) {
		t.Fatalf("%d advertisements reached the monitor's queue, want one from each of %d workers", got, len(r.Workers))
	}
	p := <-r.vrrpRx.ch
	a, src, err := vrrp.ParsePacket(p.data)
	if err != nil || p.ifID != 0 || a.VRID != 10 || a.Priority != 200 || src != netip.MustParseAddr("192.0.2.3") {
		t.Fatalf("the queued advertisement: interface %d, %+v from %v, %v", p.ifID, a, src, err)
	}
}

// A router in a steady state writes nothing to its workers: only a change of
// state, or of the groups, does.
func TestVRRPWritesOnlyChanges(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpBoth, ""))
	write := func() int {
		v.r.vrrpMu.Lock()
		defer v.r.vrrpMu.Unlock()
		return v.r.vrrpWrite()
	}
	if n := write(); n != 0 {
		t.Fatalf("a Backup that changed nothing wrote %d interfaces", n)
	}
	v.active(vrrpK4)
	v.run(3 * time.Second)
	if n := write(); n != 0 {
		t.Fatalf("an Active Router that changed nothing wrote %d interfaces", n)
	}
	// And what does change is written once. The test stops the router behind
	// the monitor's back, so its goodbye leaves after the workers were told.
	v.lax = true
	v.r.vrrpMu.Lock()
	v.r.vrrp.routers[vrrpK4].inst.Shutdown(v.now)
	n := v.r.vrrpWrite()
	again := v.r.vrrpWrite()
	v.r.vrrpMu.Unlock()
	if n != 1 || again != 0 {
		t.Fatalf("a router that stopped wrote %d interfaces, then %d; want 1, then 0", n, again)
	}
}

// The address the advertisements come from is the interface's. A commit that
// replaces it makes another virtual router: the old one says goodbye from the
// old address, the new one speaks from the new.
func TestVRRPSourceFollowsTheInterfaceAddress(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	v.active(vrrpK4)
	first := v.router(vrrpK4).inst
	v.take()
	v.commit(strings.Replace(vrrpSrc(vrrpV4Only, ""), "192.0.2.2/24", "192.0.2.3/24", 1))
	if v.router(vrrpK4).inst == first {
		t.Fatalf("a change of the address it sends from kept the virtual router")
	}
	got := v.take()
	if kinds(got) != "advert/0" || got[0].src != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("the goodbye: %q from %v", kinds(got), got[0].src)
	}
	v.run(3700 * time.Millisecond)
	v.want("the new virtual router, alone for 3.7 s", vrrpK4, vrrp.Active)
	got = v.take()
	if len(got) == 0 || got[0].kind != "advert" || got[0].src != netip.MustParseAddr("192.0.2.3") {
		t.Fatalf("after the commit the router sent %v", got)
	}
}

// A netdev that does not say what its link is doing (lo reads "unknown"), and
// a name that is no netdev at all, count as up: a virtual router is not held
// down by an interface nobody can ask.
func TestVRRPLinkStateOfANetdev(t *testing.T) {
	r := &Runner{}
	if !r.vrrpLinkUp(&vrrpRouter{vrrpWant: vrrpWant{netdev: "no-such-netdev"}}) {
		t.Errorf("a name that is no netdev reads as down")
	}
	b, err := os.ReadFile("/sys/class/net/lo/operstate")
	if err != nil || strings.TrimSpace(string(b)) != "unknown" {
		t.Skipf("lo does not read \"unknown\" here (%q, %v)", b, err)
	}
	if !r.vrrpLinkUp(&vrrpRouter{vrrpWant: vrrpWant{netdev: "lo"}}) {
		t.Errorf("a netdev whose operstate is \"unknown\" reads as down")
	}
}

// VRRPStatus is what `show vrrp` is made from: every virtual router with its
// identity, its state and for how long, and what was received and not used.
func TestVRRPStatus(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpBoth+" priority 150; accept off;", ""))
	find := func(st VRRPStatus, v6 bool) VRRPRouterStatus {
		t.Helper()
		for _, rt := range st.Routers {
			if rt.V6 == v6 {
				return rt
			}
		}
		t.Fatalf("no router with v6=%t in %+v", v6, st.Routers)
		return VRRPRouterStatus{}
	}
	st := v.r.VRRPStatus()
	if len(st.Routers) != 2 || st.Discards != nil || st.RxDropped != 0 {
		t.Fatalf("at the start: %+v", st)
	}
	r4 := find(st, false)
	if r4.If != vrrpEth0 || r4.VRID != 10 || r4.State != vrrp.Backup || !r4.LinkUp || r4.Owner || r4.Accept ||
		r4.Source != netip.MustParseAddr("192.0.2.2") || !reflect.DeepEqual(r4.Addrs, []netip.Addr{vrrpVIP}) ||
		r4.Priority != 150 || r4.Version != 3 || r4.Interval != time.Second || !r4.Preempt || r4.Age != 0 {
		t.Fatalf("the IPv4 router at the start: %+v", r4)
	}
	r6 := find(st, true)
	if r6.VRID != 10 || len(r6.Addrs) != 2 || r6.Addrs[0] != vrrp.LinkLocal(10) || r6.Addrs[1] != vrrpVIP6 || !r6.Source.Is6() {
		t.Fatalf("the IPv6 router at the start: %+v", r6)
	}
	// The caller's copy of the addresses is its own.
	r4.Addrs[0] = netip.MustParseAddr("192.0.2.99")
	if got := find(v.r.VRRPStatus(), false).Addrs[0]; got != vrrpVIP {
		t.Fatalf("writing to a status changed the router's address to %s", got)
	}

	v.run(3700 * time.Millisecond)
	v.want("alone", vrrpK4, vrrp.Active)
	a := find(v.r.VRRPStatus(), false)
	if a.State != vrrp.Active || a.ActiveAddr != a.Source || a.Age <= 0 || a.Age > 400*time.Millisecond || a.BecameActive != 1 || a.AdvertsTx == 0 {
		t.Fatalf("after it became Active: %+v", a)
	}
	v.run(2 * time.Second)
	if b := find(v.r.VRRPStatus(), false); b.Age != a.Age+2*time.Second {
		t.Fatalf("two seconds on, it has been Active for %s (was %s)", b.Age, a.Age)
	}

	v.link("eth0", false)
	v.step()
	if d := find(v.r.VRRPStatus(), false); d.State != vrrp.Init || d.LinkUp || d.Age != 0 {
		t.Fatalf("with the link down: %+v", d)
	}
	// A router that is configured while the link is down has never run.
	v.commit(vrrpSrc(vrrpBoth+" priority 150; accept off;", "vrrp 11 { address 192.0.2.5; }"))
	v.run(time.Second)
	for _, rt := range v.r.VRRPStatus().Routers {
		if rt.VRID == 11 && (rt.State != vrrp.Init || rt.Age != 0 || rt.LinkUp) {
			t.Fatalf("a router that never ran: %+v", rt)
		}
	}
	if n := len(v.r.VRRPStatus().Routers); n != 3 {
		t.Fatalf("%d routers after the commit, want 3", n)
	}
	v.link("eth0", true)
	v.step()

	// What reached no virtual router, by interface name and reason. An
	// interface that is gone since is still named, by number.
	stray := vrrp.Advert{Version: 3, VRID: 99, Priority: 200, Interval: time.Second, Addrs: []netip.Addr{vrrpVIP}}.Frame(netip.MustParseAddr("192.0.2.3"), 0)[14:]
	v.r.vrrpRx.VRRPPacket(0, stray)
	v.r.vrrpRx.VRRPPacket(1, stray)
	v.r.vrrpRx.VRRPPacket(1, stray)
	v.r.vrrpRx.VRRPPacket(77, stray)
	v.step()
	st = v.r.VRRPStatus()
	want := map[config.LogicalIf]map[string]uint64{
		vrrpEth0:         {vrrpNoRouter: 1},
		{Device: "eth1"}: {vrrpNoRouter: 2},
		{Device: "if77"}: {vrrpNoRouter: 1},
	}
	if !reflect.DeepEqual(st.Discards, want) {
		t.Fatalf("discards %v, want %v", st.Discards, want)
	}
	st.Discards[vrrpEth0][vrrpNoRouter] = 50
	if n := v.drops(0)[vrrpNoRouter]; n != 1 {
		t.Fatalf("writing to a status changed the runner's count to %d", n)
	}

	// And what the workers could not hand over.
	for i := 0; i < vrrpRxBudget+7; i++ {
		v.r.vrrpRx.VRRPPacket(1, stray)
	}
	if got := v.r.VRRPStatus().RxDropped; got != 7 {
		t.Fatalf("%d dropped at the sink, want 7", got)
	}
}

// The real VRRP monitor, a Backup behind a healthy Active Router
// (priority 200, advertising every 100 ms). The monitor goroutine is kept from
// running for 600 ms (longer than the 361 ms Active Down Interval) while the
// Active Router's advertisements keep arriving in the workers' queue. When the
// monitor runs again the evidence that the Active Router is alive is in its
// queue, and it reads that before it lets the timer take over.
func TestVRRPStalledMonitorReadsItsQueueFirst(t *testing.T) {
	cfg := vrrpParse(t, vrrpSrc("address 192.0.2.1; advertise-interval 0.1;", ""))
	r := vrrpRunner(t, cfg)
	r.linkState = func(string) bool { return true }
	r.slowTx = func([]dataplane.RawFrame) {}
	r.startVRRP(cfg) // no test clock: the real monitor goroutine
	ifID, _ := r.IfID(config.LogicalIf{Device: "eth0"})
	adv := vrrp.Advert{Version: 3, VRID: 10, Priority: 200, Interval: 100 * time.Millisecond,
		Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	l3 := adv.Frame(netip.MustParseAddr("192.0.2.3"), 0)[14:]
	feed := func(d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			r.vrrpRx.VRRPPacket(ifID, l3)
		}
	}
	became := func() uint64 { return r.VRRPStatus().Routers[0].BecameActive }
	feed(500 * time.Millisecond)
	if st := r.VRRPStatus().Routers[0]; st.State != vrrp.Backup || st.BecameActive != 0 || st.AdvertsRx == 0 {
		t.Fatalf("not a steady Backup before the probe: %+v", st.Status)
	}
	const trials = 4
	takeovers := 0
	for n := 0; n < trials; n++ {
		before := became()
		r.vrrpMu.Lock() // the monitor does not run
		feed(600 * time.Millisecond)
		r.vrrpMu.Unlock()
		feed(300 * time.Millisecond)
		if became() != before {
			takeovers++
		}
		feed(500 * time.Millisecond) // back to a steady Backup
	}
	if takeovers > 0 {
		t.Errorf("the Backup became Active %d of %d times although the Active Router never stopped advertising", takeovers, trials)
	}
}

// The receive budget follows the configuration: a virtual router at 10 ms
// hears 25 advertisements per poll from its Active Router, and a budget below
// that makes a Backup miss heartbeats on a healthy LAN. 200 of them hear more
// than the queue holds, and still get it: the monitor empties the queue as it
// fills, and the queue's own bound is what protects memory.
func TestVRRPBudgetFollowsTheConfiguration(t *testing.T) {
	if got := vrrpBudget(time.Second); got != vrrpRxFloor {
		t.Errorf("a router at 1 s: %d, want the floor %d", got, vrrpRxFloor)
	}
	if got := vrrpBudget(vrrpFastest); got < 2*25 {
		t.Fatalf("a router at 10 ms: budget %d, want at least %d", got, 2*25)
	}
	s := newVRRPSink()
	heard := map[vrrpBudgetKey]time.Duration{}
	for v := 1; v <= 200; v++ {
		heard[vrrpBudgetKey{3, false, uint8(v)}] = vrrpFastest
	}
	s.setBudgets(heard)
	for round := 0; round < 25; round++ { // one poll's worth, drained as it fills
		for v := 1; v <= 200; v++ {
			s.VRRPPacket(3, vrAd4(uint8(v)))
		}
		for len(s.ch) > 0 {
			<-s.ch
		}
	}
	if got := s.dropped.Load(); got != 0 {
		t.Fatalf("%d of %d advertisements refused from 200 routers at 10 ms", got, 200*25)
	}
	// A configuration that no longer has them gives the budget back: what
	// arrives for them now is held to the table-less allowance in all.
	s.setBudgets(nil)
	for i := 0; i < vrrpRxBudget+5; i++ {
		s.VRRPPacket(3, vrAd4(uint8(1+i%200)))
	}
	if got := s.dropped.Load(); got != 5 {
		t.Fatalf("%d refused with no table entry, want 5", got)
	}
}

// And through the configuration: SetVRRP sizes the sink. A version 3 router
// follows the interval the Active Router advertises, whatever its own is, so
// its share is sized for the fastest a peer may choose (10 ms): while the
// other router of a pair is already changed to a short interval and this one
// is not yet, its advertisements must still all be heard. A version 2 router
// accepts only its own interval, and is sized for that.
func TestVRRPBudgetIsSetFromConfig(t *testing.T) {
	more := ""
	for i := 11; i <= 15; i++ {
		more += fmt.Sprintf(" vrrp %d { address 192.0.2.%d; }", i, i)
	}
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, more)) // six routers at the default 1 s
	id := v.router(vrrpK4).ifID
	cells := v.r.vrrpRx.budgets.Load().cells
	if len(cells) != 6 {
		t.Fatalf("%d budgets for six routers", len(cells))
	}
	for k, c := range cells {
		if k.ifID != id || k.v6 || c.limit != vrrpBudget(vrrpFastest) {
			t.Fatalf("budget %+v: %d, want %d on interface %d (what a version 3 router hears from a peer at 10 ms)", k, c.limit, vrrpBudget(vrrpFastest), id)
		}
	}
	if vrrpBudget(vrrpFastest) <= vrrpRxFloor {
		t.Fatalf("the test needs a budget above the floor to see that it was set; %d", vrrpBudget(vrrpFastest))
	}
	// All of them at 10 ms from a peer, for one poll: 6 x 25.
	before := v.r.vrrpRx.dropped.Load()
	for i := 0; i < 25; i++ {
		for k := range cells {
			v.r.vrrpRx.VRRPPacket(id, vrAd4(k.vrid))
		}
	}
	if n := v.r.vrrpRx.dropped.Load() - before; n != 0 {
		t.Fatalf("%d advertisements refused", n)
	}

	more = ""
	for i := 11; i <= 15; i++ {
		more += fmt.Sprintf(" vrrp %d { address 192.0.2.%d; version 2; }", i, i)
	}
	v2 := newVRRPRig(t, vrrpSrc(vrrpV4Only+" version 2;", more))
	for k, c := range v2.r.vrrpRx.budgets.Load().cells {
		if c.limit != vrrpRxFloor {
			t.Fatalf("budget %+v of a version 2 router at 1 s: %d, want the floor %d", k, c.limit, vrrpRxFloor)
		}
	}
}

// blockingHandler is a log that stops answering until release is closed,
// as a stderr pipe does when nothing reads it.
type blockingHandler struct {
	release chan struct{}
	mu      sync.Mutex
	lines   []string
	dropped uint64 // the sum of what the notes of dropped lines say
}

func (h *blockingHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *blockingHandler) Handle(_ context.Context, r slog.Record) error {
	<-h.release
	h.mu.Lock()
	h.lines = append(h.lines, r.Message)
	if strings.Contains(r.Message, "dropped") {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "lines" {
				h.dropped += a.Value.Uint64()
			}
			return true
		})
	}
	h.mu.Unlock()
	return nil
}
func (h *blockingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *blockingHandler) WithGroup(string) slog.Handler      { return h }

// A log that blocks does not hold VRRP up: noting a change, which happens
// with the VRRP lock held, does not wait for it, and once the log moves again
// every change is either written or counted in a note of what was dropped.
// Where that note comes among the lines depends on when the writer took its
// first batch: the queue can fill again behind it.
func TestVRRPSlowLogDoesNotStallVRRP(t *testing.T) {
	v := newVRRPRig(t, vrrpSrc(vrrpV4Only, ""))
	rt := v.router(vrrpK4)
	// Only now: the rig logs as it starts, and must not be what gets stuck.
	h := &blockingHandler{release: make(chan struct{})}
	old := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(old) })

	// More than the writer's batch and a full queue behind it.
	const n = 2*vrrpLogMax + 1000
	noted := make(chan struct{})
	go func() {
		defer close(noted)
		for i := 0; i < n; i++ {
			v.r.vrrpNote(rt, "flood", "backup", "active", "")
		}
	}()
	// The log is stuck until it is released, so a note that waits for it
	// never returns: the time only has to be more than a busy host needs.
	select {
	case <-noted:
	case <-time.After(30 * time.Second):
		close(h.release)
		t.Fatalf("noting %d changes waits for a blocked log", n)
	}
	close(h.release)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		h.mu.Lock()
		written, all, dropped := 0, len(h.lines), h.dropped
		for _, l := range h.lines {
			if l == "vrrp flood" {
				written++
			}
		}
		h.mu.Unlock()
		// Lines of the rig's own start can be among the dropped ones.
		if uint64(written)+dropped >= n {
			// And among the queued ones, so this counts every line.
			if all < vrrpLogMax || dropped == 0 {
				t.Fatalf("%d lines written and %d dropped, want at least the %d queued and some dropped", all, dropped, vrrpLogMax)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the log moved again: %d changes written and %d said to be dropped, of %d", written, dropped, n)
		}
	}
}

// hostPfx is addresses as VRRPActiveAddrs reports the ones that bring no
// subnet: each a prefix of its own length.
func hostPfx(addrs ...netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out
}
