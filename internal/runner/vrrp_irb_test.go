package runner

import (
	"github.com/atoonk/teraplane/internal/wire"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/vrrp"
)

// A virtual router on an IRB lives on the gateway of a bridge domain, and the
// gateway is not a fixed thing: a commit moves it to another unit, gives it
// another MAC or takes it away, and its link is the ports of the domain.

const vrrpIRBGroup = "address 192.0.2.2/24; address 2001:db8::2/64; " +
	"vrrp 10 { address 192.0.2.1; address 2001:db8::1; }"

type vrrpIRBRig struct {
	t   *testing.T
	r   *Runner
	mu  sync.Mutex
	now time.Time
	up  bool
	out []dataplane.RawFrame
}

func newVRRPIRBRig(t *testing.T) *vrrpIRBRig {
	t.Helper()
	v := &vrrpIRBRig{t: t, r: irbRunner(t), now: time.Unix(9000, 0), up: true}
	v.r.bonds = map[string]bondApplied{}
	v.r.linkState = func(string) bool { v.mu.Lock(); defer v.mu.Unlock(); return v.up }
	v.r.clock = func() time.Time { return v.now }
	v.r.slowTx = func(f []dataplane.RawFrame) { v.out = append(v.out, f...) }
	return v
}

func (v *vrrpIRBRig) run(d time.Duration) {
	for end := v.now.Add(d); v.now.Before(end); {
		v.now = v.now.Add(50 * time.Millisecond)
		v.r.vrrpStep(v.now, true, nil)
	}
}

func (v *vrrpIRBRig) routers() map[vrrpKey]*vrrpRouter {
	v.r.vrrpMu.Lock()
	defer v.r.vrrpMu.Unlock()
	out := map[vrrpKey]*vrrpRouter{}
	for k, rt := range v.r.vrrp.routers {
		out[k] = rt
	}
	return out
}

// goodbyes counts the advertisements with priority 0 sent since the last call.
func (v *vrrpIRBRig) goodbyes() (n int) {
	for _, f := range v.out {
		if s, _ := vrrpDecode(v.t, f); s.kind == "advert" && s.adv.Priority == 0 {
			n++
		}
	}
	v.out = nil
	return n
}

// onWorkers is what every worker holds for the gateway: its groups, whether
// the IPv4 virtual MAC leads to it and whether it answers for the address.
func (v *vrrpIRBRig) onWorkers() (groups int, vmac, addr bool) {
	v.r.execWorker0(func(dp *dataplane.Dataplane) {
		bvi, ok := dp.BVIFor(1)
		if !ok {
			return
		}
		groups = len(dp.VRRPGroups(bvi))
		id, hit := dp.LookupL2Fib(1, config.VRRPMAC(false, 10))
		vmac = hit && id == bvi
		v4, _ := dp.InterfaceAddrs(bvi)
		for _, a := range v4 {
			addr = addr || a == 0xc0000201
		}
	})
	return
}

var (
	vrrpIRB1 = vrrpKey{lif: config.LogicalIf{Device: config.IRBDevice, VLAN: 1}, vrid: 10}
	vrrpIRB2 = vrrpKey{lif: config.LogicalIf{Device: config.IRBDevice, VLAN: 2}, vrid: 10}
)

func TestVRRPOnIRBFollowsTheGateway(t *testing.T) {
	v := newVRRPIRBRig(t)
	unit1 := "unit 1 { " + vrrpIRBGroup + " }"
	v.r.SetBridgeIRB(irbCfgMAC(t, "irb.1", irbMAC1, unit1), "bd")
	v.run(5 * time.Second)
	six := vrrpIRB1
	six.v6 = true
	rs := v.routers()
	if len(rs) != 2 || rs[vrrpIRB1].inst.State() != vrrp.Active || rs[six].inst.State() != vrrp.Active {
		t.Fatalf("bound at run time: routers %v", rs)
	}
	if g, vmac, addr := v.onWorkers(); g != 2 || !vmac || !addr {
		t.Fatalf("Active: groups %d, virtual MAC %t, address %t", g, vmac, addr)
	}
	src1 := rs[six].cfg.Source
	v.goodbyes()

	// Another MAC: the link-local address the IPv6 router sends from goes
	// with it, so both routers leave and start again.
	v.r.SetBridgeIRB(irbCfgMAC(t, "irb.1", irbMAC2, unit1), "bd")
	if n := v.goodbyes(); n != 2 {
		t.Fatalf("the MAC changed: %d goodbyes, want 2", n)
	}
	rs2 := v.routers()
	if rs2[vrrpIRB1] == rs[vrrpIRB1] || rs2[vrrpIRB1].inst.State() == vrrp.Active {
		t.Fatalf("the MAC changed: the IPv4 router is the old one, or still Active")
	}
	if src2 := rs2[six].cfg.Source; src2 == src1 || !src2.IsLinkLocalUnicast() {
		t.Fatalf("the MAC changed: IPv6 source %v, was %v", src2, src1)
	}
	if _, vmac, addr := v.onWorkers(); vmac || addr {
		t.Fatalf("the MAC changed: a Backup holds the virtual MAC (%t) or address (%t)", vmac, addr)
	}
	v.run(5 * time.Second)
	if g, vmac, addr := v.onWorkers(); g != 2 || !vmac || !addr {
		t.Fatalf("Active again: groups %d, virtual MAC %t, address %t", g, vmac, addr)
	}
	v.goodbyes()

	// The gateway moves to a unit with no virtual router. The configuration
	// of neither unit changed, so nothing but the move itself says so.
	moved := irbCfgMAC(t, "irb.2", irbMAC2, unit1, "unit 2 { address 198.51.100.2/24; }")
	v.r.SetBridgeIRB(moved, "bd")
	if n := v.goodbyes(); n != 2 {
		t.Fatalf("the gateway moved: %d goodbyes, want 2", n)
	}
	if rs := v.routers(); len(rs) != 0 {
		t.Fatalf("the gateway moved: routers %v still run", rs)
	}
	if g, vmac, addr := v.onWorkers(); g != 0 || vmac || addr {
		t.Fatalf("the gateway moved: groups %d, virtual MAC %t, address %t", g, vmac, addr)
	}
	v.run(5 * time.Second)
	if n := len(v.out); n != 0 {
		t.Fatalf("the gateway moved: %d frames from routers that are gone", n)
	}

	// And to a unit that has one, which starts there.
	unit2 := "unit 2 { address 198.51.100.2/24; vrrp 10 { address 198.51.100.1; } }"
	v.r.SetBridgeIRB(irbCfgMAC(t, "irb.2", irbMAC2, unit2), "bd")
	v.r.SetBridgeIRB(irbCfgMAC(t, "", irbMAC2, unit2), "bd")
	if rs := v.routers(); len(rs) != 0 {
		t.Fatalf("no gateway: routers %v", rs)
	}
	v.r.SetBridgeIRB(irbCfgMAC(t, "irb.2", irbMAC2, unit2), "bd")
	v.run(5 * time.Second)
	rs = v.routers()
	if rt := rs[vrrpIRB2]; len(rs) != 1 || rt == nil || rt.inst.State() != vrrp.Active ||
		rt.cfg.Addrs[0] != netip.MustParseAddr("198.51.100.1") {
		t.Fatalf("bound again: routers %v", rs)
	}
}

func TestVRRPOnIRBNeedsAPortOfItsDomain(t *testing.T) {
	v := newVRRPIRBRig(t)
	cfg := irbCfgMAC(t, "irb.1", irbMAC1, "unit 1 { "+vrrpIRBGroup+" }")
	v.r.SetBridgeIRB(cfg, "bd")
	v.run(5 * time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Active {
		t.Fatalf("with its port up: %v", st)
	}
	v.goodbyes()
	v.mu.Lock()
	v.up = false
	v.mu.Unlock()
	v.run(time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Init {
		t.Fatalf("with no port of the domain up: %v, want init", st)
	}
	if _, vmac, addr := v.onWorkers(); vmac || addr {
		t.Fatalf("with no port up: virtual MAC %t, address %t", vmac, addr)
	}
	var why string
	for _, n := range v.r.DrainNotices() {
		if c, ok := n.(VRRPChange); ok && c.To == "init" {
			why = c.Detail
		}
	}
	if why != "no port of its bridge domain is up" {
		t.Fatalf("reported %q", why)
	}
	v.mu.Lock()
	v.up = true
	v.mu.Unlock()
	v.run(5 * time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Active {
		t.Fatalf("with its port back: %v", st)
	}
}

// Two routers that call their domain the same thing are the usual pair, and
// must not come up with one gateway MAC between them.
func TestDefaultGatewayMACIsTheRoutersOwn(t *testing.T) {
	bd := &config.BridgeDomain{}
	mac := func(ports map[string][6]byte) [6]byte {
		r := &Runner{PortMAC: ports, BdIDs: map[string]dataplane.BdID{"bd1": 1, "bd2": 2}}
		r.setBridgeSeed()
		return r.bviMAC("bd1", bd)
	}
	a := mac(map[string][6]byte{"eth0": {2, 0, 0, 0, 0, 1}, "eth1": {2, 0, 0, 0, 0, 9}})
	b := mac(map[string][6]byte{"eth0": {2, 0, 0, 0, 0, 2}, "eth1": {2, 0, 0, 0, 0, 9}})
	if a == b || a[0] != 2 || a != mac(map[string][6]byte{"eth0": {2, 0, 0, 0, 0, 1}, "zz": {}}) {
		t.Fatalf("router A %x, router B %x", a, b)
	}
	r := &Runner{PortMAC: map[string][6]byte{"a": {}, "b": {2, 0, 0, 0, 0, 1}}, BdIDs: map[string]dataplane.BdID{"bd1": 1, "bd2": 2}}
	r.setBridgeSeed()
	if r.bviMAC("bd1", bd) == r.bviMAC("bd2", bd) || r.bviMAC("bd1", bd) != a {
		t.Fatalf("two domains of one router: %x and %x", r.bviMAC("bd1", bd), r.bviMAC("bd2", bd))
	}
	// A configured MAC is the MAC; a router with no port address keeps the
	// one made from the domain's number.
	m := config.MAC{2, 9, 9, 9, 9, 9}
	if got := r.bviMAC("bd1", &config.BridgeDomain{MAC: &m}); got != [6]byte(m) {
		t.Fatalf("configured MAC: %x", got)
	}
	if got := mac(map[string][6]byte{"m0": {}}); got != [6]byte{2, 0, 0, 0, 0, 1} {
		t.Fatalf("no port address: %x", got)
	}
}

func vrrpIRBParse(t *testing.T, src string) *config.Config {
	t.Helper()
	cfg, err := config.Parse("t", src+"\nrouting { table main { } }\n")
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	return cfg
}

// The ports behind an irb unit are the ones the configuration has now. A VLAN
// created in the domain is a port its virtual routers follow from that commit
// on, and one deleted from it is a port they stop following: the reconcile
// the engine runs for either (the VRRP summary names the ports) reads the
// list again under routers that otherwise did not change.
func TestVRRPOnIRBFollowsTheVLANsOfItsDomain(t *testing.T) {
	v := newVRRPIRBRig(t)
	upOf := map[string]bool{"lan": false, "wan": true}
	v.r.linkState = func(n string) bool { v.mu.Lock(); defer v.mu.Unlock(); return upOf[n] }
	cfg := func(wan string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; vlan 30 { bridge-domain bd; } }
			wan { driver afpacket; `+wan+` }
			irb { unit 1 { `+vrrpIRBGroup+` } }
		}
		bridge-domains { bd { l3-interface irb.1; mac `+irbMAC1+`; } }`)
	}
	one, two := cfg(""), cfg("vlan 30 { bridge-domain bd; }")
	v.r.SetBridgeIRB(one, "bd")
	v.run(5 * time.Second)
	rt := v.routers()[vrrpIRB1]
	if st := rt.inst.State(); st != vrrp.Init {
		t.Fatalf("its only port is down: %v, want init", st)
	}
	// wan.30 joins the domain, and wan has its link.
	v.r.SetVRRP(two)
	v.run(5 * time.Second)
	if got := v.routers()[vrrpIRB1]; got != rt || got.inst.State() != vrrp.Active {
		t.Fatalf("with a VLAN of a live port in the domain: %v (the same router %t), want active", got.inst.State(), got == rt)
	}
	// And leaves it again: the port that is up is no port of the domain.
	v.r.SetVRRP(one)
	v.run(time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Init {
		t.Fatalf("the live port left the domain: %v, want init", st)
	}
	if _, vmac, addr := v.onWorkers(); vmac || addr {
		t.Fatalf("with no port of the domain up: virtual MAC %t, address %t", vmac, addr)
	}
}

// One commit moves irb.1 from one bridge domain to another and gives it a
// virtual router, and changes a third domain as well. That third change comes
// first and reconciles every virtual router from the final configuration,
// while irb.1 is still the gateway of the domain it is leaving. Its router
// must not start there: an address owner would take the LAN over with
// priority 255, from a router that has no business on it.
func TestVRRPOnIRBWaitsForItsOwnDomain(t *testing.T) {
	v := newVRRPIRBRig(t)
	v.r.BdIDs["cc"] = 2
	v.r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(2) })
	cfg := func(bd, cc, group string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; bridge-domain bd; }
			wan { driver afpacket; bridge-domain cc; }
			irb { unit 1 { address 192.0.2.2/24; `+group+` } }
		}
		bridge-domains { bd { `+bd+` mac `+irbMAC1+`; } cc { `+cc+` mac `+irbMAC2+`; } }`)
	}
	before := cfg("l3-interface irb.1;", "", "")
	after := cfg("", "l3-interface irb.1;", "vrrp 10 { address 192.0.2.2; }")
	v.r.SetBridgeIRB(before, "bd")
	var old uint16
	v.r.execWorker0(func(dp *dataplane.Dataplane) { old, _ = dp.BVIFor(1) })

	// What another domain's change does at its end.
	v.r.SetVRRP(after)
	v.run(5 * time.Second)
	if rs := v.routers(); len(rs) != 0 || len(v.out) != 0 {
		t.Fatalf("before its own domain changed: %d routers, %d frames sent (to port %d)", len(rs), len(v.out), old)
	}
	if n := v.r.VRRPStatus().NotRunning; len(n) != 1 {
		t.Fatalf("not running: %v, want the one router that waits", n)
	}

	// Its own: the domain it leaves, then the one it goes to.
	v.r.SetBridgeIRB(after, "bd")
	v.r.SetBridgeIRB(after, "cc")
	v.run(5 * time.Second)
	var now uint16
	v.r.execWorker0(func(dp *dataplane.Dataplane) { now, _ = dp.BVIFor(2) })
	rt := v.routers()[vrrpIRB1]
	if rt == nil || rt.inst.State() != vrrp.Active || rt.ifID != now || now == old {
		t.Fatalf("on its own domain: %+v (gateway %d, the old one %d)", rt, now, old)
	}
	if len(v.out) == 0 {
		t.Fatal("the owner announced nothing")
	}
	for _, f := range v.out {
		if f.Port != now {
			t.Fatalf("a frame for port %d, want only the new gateway %d", f.Port, now)
		}
	}
	if n := v.r.VRRPStatus().NotRunning; len(n) != 0 {
		t.Fatalf("not running: %v", n)
	}
}

// `track irb.1`: an irb unit is down when no port of its bridge domain is up.
func TestVRRPTracksAnIRB(t *testing.T) {
	v := newVRRPIRBRig(t)
	upOf := map[string]bool{"lan": true, "wan": true}
	v.r.linkState = func(n string) bool { v.mu.Lock(); defer v.mu.Unlock(); return upOf[n] }
	v.r.BdIDs["cc"] = 2
	v.r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(2) })
	cfg := vrrpIRBParse(t, `interfaces {
		lan { driver afpacket; bridge-domain bd; }
		wan { driver afpacket; bridge-domain cc; }
		irb {
			unit 1 { address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; track irb.2; } }
			unit 2 { address 198.51.100.2/24; }
		}
	}
	bridge-domains { bd { l3-interface irb.1; mac `+irbMAC1+`; } cc { l3-interface irb.2; mac `+irbMAC2+`; } }`)
	if err := config.Validate(cfg); err != nil {
		t.Fatal(err)
	}
	v.r.SetBridgeIRB(cfg, "cc")
	v.r.SetBridgeIRB(cfg, "bd")
	v.run(5 * time.Second)
	four := vrrpIRB1
	if st := v.routers()[four].inst.State(); st != vrrp.Active {
		t.Fatalf("with both domains up: %v", st)
	}
	v.mu.Lock()
	upOf["wan"] = false
	v.mu.Unlock()
	v.run(time.Second)
	if st := v.routers()[four].inst.State(); st != vrrp.Init {
		t.Fatalf("the tracked unit's only port is down: %v, want init", st)
	}
	v.mu.Lock()
	upOf["wan"] = true
	v.mu.Unlock()
	v.run(5 * time.Second)
	if st := v.routers()[four].inst.State(); st != vrrp.Active {
		t.Fatalf("the tracked unit is back: %v", st)
	}
}

// The configuration is refused past the number of gateway MACs the MAC table
// keeps room for; the two numbers are one.
func TestGatewayMACLimitIsTheTablesReserve(t *testing.T) {
	if config.MaxGatewayMACs != dataplane.L2OwnReserve {
		t.Fatalf("config.MaxGatewayMACs = %d, the MAC table reserves %d", config.MaxGatewayMACs, dataplane.L2OwnReserve)
	}
}

// A commit that adds or removes a port starts a new Runner, whose first port
// by name may be another one. The default gateway MAC is in the hosts'
// neighbor tables and does not move with it: the seed chosen first stands
// for as long as the process runs.
func TestDefaultGatewayMACOutlivesAPortChange(t *testing.T) {
	processSeed.mu.Lock()
	was := processSeed.mac
	processSeed.mac = [6]byte{}
	processSeed.mu.Unlock()
	defer func() { processSeed.mu.Lock(); processSeed.mac = was; processSeed.mu.Unlock() }()

	bd := &config.BridgeDomain{}
	boot := func(ports map[string][6]byte) [6]byte {
		r := &Runner{PortMAC: ports, BdIDs: map[string]dataplane.BdID{"bd1": 1}}
		r.bridgeSeedOnce.Do(func() { r.setBridgeSeed(); r.bridgeSeed = keepBridgeSeed(r.bridgeSeed) })
		return r.bviMAC("bd1", bd)
	}
	first := boot(map[string][6]byte{"eth1": {2, 0, 0, 0, 0, 1}})
	if got := boot(map[string][6]byte{"eth0": {2, 0, 0, 0, 0, 7}, "eth1": {2, 0, 0, 0, 0, 1}}); got != first {
		t.Fatalf("a port added in front: the gateway MAC went from %x to %x", first, got)
	}
	if got := boot(map[string][6]byte{"eth0": {2, 0, 0, 0, 0, 7}}); got != first {
		t.Fatalf("the first port removed: the gateway MAC went from %x to %x", first, got)
	}
}

// A tracked irb unit whose bridge domain also has a memif port with no peer:
// the memif is down, and the unit with it when its other port goes down. A
// memif used to have no link state at all and counted as up for good.
func TestVRRPTrackedIRBReadsAMemifPort(t *testing.T) {
	v := newVRRPIRBRig(t)
	upOf := map[string]bool{"lan": true, "wan": true}
	v.r.linkState = func(n string) bool { v.mu.Lock(); defer v.mu.Unlock(); return upOf[n] }
	v.r.BdIDs["cc"] = 2
	v.r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(2) })
	setLinkReading(v.r, "mem0", linkSrcMemif, false) // a listener nobody has connected to
	cfg := vrrpIRBParse(t, `interfaces {
		lan { driver afpacket; bridge-domain bd; }
		wan { driver afpacket; bridge-domain cc; }
		mem0 { driver memif; mac 02:00:00:00:00:09; memif { socket /run/t.sock; } bridge-domain cc; }
		irb {
			unit 1 { address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; track irb.2; } }
			unit 2 { address 198.51.100.2/24; }
		}
	}
	bridge-domains { bd { l3-interface irb.1; mac `+irbMAC1+`; } cc { l3-interface irb.2; mac `+irbMAC2+`; } }`)
	if err := config.Validate(cfg); err != nil {
		t.Fatal(err)
	}
	v.r.SetBridgeIRB(cfg, "cc")
	v.r.SetBridgeIRB(cfg, "bd")
	v.run(5 * time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Active {
		t.Fatalf("with wan up: %v", st)
	}
	v.mu.Lock()
	upOf["wan"] = false
	v.mu.Unlock()
	v.run(time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Init {
		t.Fatalf("wan down and the memif has no peer: %v, want init", st)
	}
}

// A port with no link state to read, or whose reading is not known, is no
// evidence that a tracked unit is up. One the runner reads (dpdk, memif,
// vhost-user) is its raw reading.
func TestVRRPPortUp(t *testing.T) {
	v := newVRRPIRBRig(t)
	v.r.linkState = func(string) bool { return false }
	setLinkReading(v.r, "pmdDown", linkSrcPMD, false)
	setLinkReading(v.r, "memUp", linkSrcMemif, true)
	setLinkReading(v.r, "vhGone", linkSrcVhost, true)
	clearLinkReading(v.r, "vhGone")
	for _, tc := range []struct {
		l            vrrpLink
		up, readable bool
	}{
		{vrrpLink{}, true, false},
		{vrrpLink{Netdev: "x"}, false, true},
		{vrrpLink{Port: "absent"}, true, false},
		{vrrpLink{Port: "pmdDown"}, false, true},
		{vrrpLink{Port: "memUp"}, true, true},
		{vrrpLink{Port: "vhGone"}, true, false},
	} {
		if up, rd := v.r.vrrpPortUp(tc.l); up != tc.up || rd != tc.readable {
			t.Errorf("%+v: up %v readable %v, want %v %v", tc.l, up, rd, tc.up, tc.readable)
		}
	}
}

// A tracked irb unit whose only port read up and then cannot be read stays
// up: a read that fails is no news of the port. It used to count as no
// evidence at all, and the router left its group over a port that never went
// down. A port that read down and then cannot be read stays down.
func TestVRRPTrackedIRBKeepsItsLastReading(t *testing.T) {
	v := newVRRPIRBRig(t)
	upOf := map[string]bool{"lan": true, "wan": true}
	v.r.linkState = func(n string) bool { v.mu.Lock(); defer v.mu.Unlock(); return upOf[n] }
	v.r.BdIDs["cc"] = 2
	v.r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(2) })
	cfg := vrrpIRBParse(t, `interfaces {
		lan { driver afpacket; bridge-domain bd; }
		wan { driver dpdk; dpdk { device 0000:03:00.0; } bridge-domain cc; }
		irb {
			unit 1 { address 192.0.2.2/24; vrrp 10 { address 192.0.2.1; track irb.2; } }
			unit 2 { address 198.51.100.2/24; }
		}
	}
	bridge-domains { bd { l3-interface irb.1; mac `+irbMAC1+`; } cc { l3-interface irb.2; mac `+irbMAC2+`; } }`)
	if err := config.Validate(cfg); err != nil {
		t.Fatal(err)
	}
	setLinkReading(v.r, "wan", linkSrcPMD, true)
	v.r.SetBridgeIRB(cfg, "cc")
	v.r.SetBridgeIRB(cfg, "bd")
	v.run(5 * time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Active {
		t.Fatalf("with wan up: %v", st)
	}
	clearLinkReading(v.r, "wan")
	v.run(time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Active {
		t.Fatalf("wan read up, then unreadable: %v, want active", st)
	}
	setLinkReading(v.r, "wan", linkSrcPMD, false)
	v.run(time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Init {
		t.Fatalf("wan read down: %v, want init", st)
	}
	clearLinkReading(v.r, "wan")
	v.run(5 * time.Second)
	if st := v.routers()[vrrpIRB1].inst.State(); st != vrrp.Init {
		t.Fatalf("wan read down, then unreadable: %v, want init", st)
	}
}

// An irb unit that moves to another bridge domain takes its filters with it.
// They are attached to the gateway's number, which is the domain's, and used
// to stay on the domain the unit had left: the unit went unfiltered.
func TestIRBMoveTakesItsFilters(t *testing.T) {
	v := newVRRPIRBRig(t)
	v.r.BdIDs["cc"] = 2
	v.r.ExecEach(func(_ int, dp *dataplane.Dataplane) { dp.BdIndex(2) })
	conf := func(on string) *config.Config {
		l3 := map[string]string{"bd": "", "cc": ""}
		l3[on] = "l3-interface irb.1; "
		cfg, err := config.Parse("t", `interfaces {
			lan { driver afpacket; bridge-domain bd; }
			wan { driver afpacket; bridge-domain cc; }
			irb { unit 1 { address 192.0.2.2/24; egress-acl [ closed ]; ingress-acl [ closed ]; } }
		}
		bridge-domains { bd { `+l3["bd"]+`mac `+irbMAC1+`; } cc { `+l3["cc"]+`mac `+irbMAC2+`; } }
		acl { filter closed { default-action deny; } }
		routing { table main { } }`)
		if err != nil {
			t.Fatal(err)
		}
		if err := config.Validate(cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	attached := func(bd dataplane.BdID) (n int, has bool) {
		v.r.execWorker0(func(dp *dataplane.Dataplane) {
			if id, ok := dp.BVIFor(bd); ok {
				in, out := dp.ACLAttached(id)
				n, has = in+out, true
			}
		})
		return
	}
	a := conf("bd")
	v.r.SetBridgeIRB(a, "bd")
	if n, has := attached(1); !has || n != 2 {
		t.Fatalf("bound to bd: %d filters attached (gateway %v), want 2", n, has)
	}
	// the move, in the order the engine applies it: the new domain first
	b := conf("cc")
	v.r.SetBridgeIRB(b, "cc")
	v.r.SetBridgeIRB(b, "bd")
	if n, has := attached(2); !has || n != 2 {
		t.Fatalf("moved to cc: %d filters attached (gateway %v), want 2", n, has)
	}
	if _, has := attached(1); has {
		t.Fatal("bd still has a gateway")
	}
	// and back, through the unbound state
	v.r.SetBridgeIRB(a, "bd")
	v.r.SetBridgeIRB(a, "cc")
	if n, has := attached(1); !has || n != 2 {
		t.Fatalf("moved back to bd: %d filters attached (gateway %v), want 2", n, has)
	}
}

// One commit takes the only VLAN out of a bridge domain, puts another in and
// gives the gateway a virtual router it owns the address of. The commit adds
// before it deletes, so the router is reconciled while the VLAN that leaves
// is still a port of the domain: started then, the owner announced itself
// there, the Active Router of that LAN yielded, and nobody was left on it.
// It waits for the delete, which starts it.
func TestVRRPOnIRBWaitsForADepartingPort(t *testing.T) {
	v := newVRRPIRBRig(t)
	vlan := func(dev string, port uint16, vid wire.VLAN) {
		ids := make([]uint16, len(v.r.Workers))
		v.r.ExecEach(func(i int, dp *dataplane.Dataplane) { ids[i] = dp.AddInterface(port, vid) })
		id := ids[0]
		v.r.mapMu.Lock()
		v.r.IfIDs[config.LogicalIf{Device: dev, VLAN: vid}] = id
		v.r.mapMu.Unlock()
		v.r.SetBridge(dev, vid, "bd")
	}
	cfg := func(lan, wan, group string) *config.Config {
		return vrrpIRBParse(t, `interfaces {
			lan { driver afpacket; `+lan+` }
			wan { driver afpacket; `+wan+` }
			irb { unit 1 { address 192.0.2.2/24; `+group+` } }
		}
		bridge-domains { bd { l3-interface irb.1; mac `+irbMAC1+`; } }`)
	}
	in := "vlan 30 { bridge-domain bd; }"
	before := cfg(in, "", "")
	after := cfg("", "vlan 40 { bridge-domain bd; }", "vrrp 10 { address 192.0.2.2; }")
	vlan("lan", 0, 30)
	v.r.SetBridgeIRB(before, "bd")

	// the commit: the new VLAN, the virtual routers, then the old VLAN
	vlan("wan", 1, 40)
	v.r.SetVRRP(after)
	v.run(5 * time.Second)
	if rs := v.routers(); len(rs) != 0 || len(v.out) != 0 {
		t.Fatalf("with the old VLAN still in the domain: %d routers, %d frames sent", len(rs), len(v.out))
	}
	v.r.RemoveVLAN(before, "lan", 30)
	v.r.SetVRRP(after)
	v.run(5 * time.Second)
	rt := v.routers()[vrrpIRB1]
	if rt == nil || rt.inst.State() != vrrp.Active || len(v.out) == 0 {
		t.Fatalf("after the old VLAN left: %+v, %d frames sent", rt, len(v.out))
	}

	// A router that runs is not held by a port on its way out: it is on
	// that LAN already, and an edit of it must not take it down.
	vlan("lan", 0, 31)
	edited := cfg("", "vlan 40 { bridge-domain bd; }", "vrrp 10 { address 192.0.2.2; advertise-interval 2; }")
	v.r.SetVRRP(edited)
	v.run(time.Second)
	if got := v.routers()[vrrpIRB1]; got == nil || got.inst.State() != vrrp.Active {
		t.Fatalf("a running router with a stale port in its domain: %+v, want active", got)
	}

	// A new router beside it is held all the same: the one that runs says
	// nothing about where a new one would announce itself.
	k11 := vrrpIRB1
	k11.vrid = 11
	both := cfg("", "vlan 40 { bridge-domain bd; }", "vrrp 10 { address 192.0.2.2; advertise-interval 2; } vrrp 11 { address 192.0.2.9; }")
	v.r.SetVRRP(both)
	v.run(5 * time.Second)
	rs := v.routers()
	if rs[k11] != nil {
		t.Fatalf("a new router started beside a running one, with a port on its way out of the domain: %+v", rs[k11])
	}
	if got := rs[vrrpIRB1]; got == nil || got.inst.State() != vrrp.Active {
		t.Fatalf("the running router beside it: %+v, want active", got)
	}
	v.r.RemoveVLAN(edited, "lan", 31)
	v.r.SetVRRP(both)
	v.run(5 * time.Second)
	if got := v.routers()[k11]; got == nil || got.inst.State() != vrrp.Active {
		t.Fatalf("after the port left: %+v, want active", got)
	}
}
