package engine

import (
	"errors"
	"slices"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// stubOperstate stands in for sysfs: a netdev that is not in the map does not
// exist.
func stubOperstate(t *testing.T, state map[string]string) {
	t.Helper()
	old := lcpOperstate
	lcpOperstate = func(dev string) string { return state[dev] }
	t.Cleanup(func() { lcpOperstate = old })
}

func TestLCPLinkOf(t *testing.T) {
	cfg := &config.Config{Interfaces: map[string]*config.Interface{
		"eth0":  {Driver: "afpacket"},
		"eth1":  {Driver: "afxdp"},
		"eth2":  {Driver: "afpacketmmap"},
		"eth3":  {Driver: "mlx5"},
		"eth4":  {Driver: "dpdk"},                                                   // bifurcated: the netdev stays
		"eth5":  {Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "0000:01:00.0"}}, // vfio: no netdev
		"eth6":  {Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "net_tap0"}},
		"mif0":  {Driver: "memif"},
		"vh0":   {Driver: "vhostuser"},
		"gre0":  {Tunnel: &config.TunnelConfig{}},
		"lo1":   {Loopback: &config.LoopbackConfig{}},
		"gone0": {Driver: "afxdp"}, // named in the config, no such netdev
		"bond0": {Bond: &config.BondConfig{Members: []string{"eth0", "eth1", "gone0"}, MinLinks: 2}},
		"bond1": {Bond: &config.BondConfig{Members: []string{"eth2"}}},
	}}
	// eth5 exists as a netdev here on purpose: a PCI-addressed port is not read
	// even when a netdev happens to carry the interface's name.
	stubOperstate(t, map[string]string{"eth0": "up", "eth1": "down", "eth2": "up", "eth3": "up",
		"eth4": "up", "eth5": "up", "eth6": "up", "mif0": "up", "vh0": "up", "gre0": "up", "lo1": "up"})
	for _, tc := range []struct {
		name  string
		devs  []string
		bond  bool
		minUp int
	}{
		{"eth0", []string{"eth0"}, false, 0},
		{"eth1", []string{"eth1"}, false, 0},
		{"eth2", []string{"eth2"}, false, 0},
		{"eth3", []string{"eth3"}, false, 0},
		{"eth4", []string{"eth4"}, false, 0},
		{"eth5", nil, false, 0},
		{"eth6", nil, false, 0},
		{"mif0", nil, false, 0},
		{"vh0", nil, false, 0},
		{"gre0", nil, false, 0},
		{"lo1", nil, false, 0},
		{"gone0", nil, false, 0},
		{"nosuch", nil, false, 0},
		{"bond0", []string{"eth0", "eth1", "gone0"}, true, 2},
		{"bond1", []string{"eth2"}, true, 1},
	} {
		got := lcpLinkOf(cfg, tc.name)
		if !slices.Equal(got.devs, tc.devs) || got.bond != tc.bond || got.minUp != tc.minUp {
			t.Errorf("%s: link source %+v, want devs %v bond %v minUp %d", tc.name, got, tc.devs, tc.bond, tc.minUp)
		}
	}
}

func TestLCPLinkSrcUp(t *testing.T) {
	state := map[string]string{}
	stubOperstate(t, state)
	for _, tc := range []struct {
		why   string
		src   lcpLinkSrc
		state map[string]string
		want  bool
	}{
		{"nothing to read", lcpLinkSrc{}, nil, true},
		{"up", lcpLinkSrc{devs: []string{"a"}}, map[string]string{"a": "up"}, true},
		{"a netdev that does not report its state", lcpLinkSrc{devs: []string{"a"}}, map[string]string{"a": "unknown"}, true},
		{"down", lcpLinkSrc{devs: []string{"a"}}, map[string]string{"a": "down"}, false},
		{"a stacked device whose lower device is down", lcpLinkSrc{devs: []string{"a"}}, map[string]string{"a": "lowerlayerdown"}, false},
		{"dormant", lcpLinkSrc{devs: []string{"a"}}, map[string]string{"a": "dormant"}, false},
		{"the netdev went away", lcpLinkSrc{devs: []string{"a"}}, nil, false},
		{"bond, one of two", lcpLinkSrc{devs: []string{"a", "b"}, bond: true, minUp: 1}, map[string]string{"a": "down", "b": "up"}, true},
		{"bond, none", lcpLinkSrc{devs: []string{"a", "b"}, bond: true, minUp: 1}, map[string]string{"a": "down", "b": "down"}, false},
		{"bond under its min-links", lcpLinkSrc{devs: []string{"a", "b", "c"}, bond: true, minUp: 2}, map[string]string{"a": "up", "b": "down", "c": "down"}, false},
		{"bond at its min-links", lcpLinkSrc{devs: []string{"a", "b", "c"}, bond: true, minUp: 2}, map[string]string{"a": "up", "b": "down", "c": "up"}, true},
		{"a bond does not count a member in unknown", lcpLinkSrc{devs: []string{"a"}, bond: true, minUp: 1}, map[string]string{"a": "unknown"}, false},
	} {
		clear(state)
		for k, v := range tc.state {
			state[k] = v
		}
		if got := tc.src.up(); got != tc.want {
			t.Errorf("%s: up() = %v, want %v", tc.why, got, tc.want)
		}
	}
}

// The link listener switches a twin's carrier when a netdev its interface's
// link is read from changes, once per change, and tries again after a failure.
func TestLCPLinkSwitchesTwinCarrier(t *testing.T) {
	state := map[string]string{"eth0": "up", "eth1": "up", "eth2": "up", "other0": "up"}
	stubOperstate(t, state)
	e := &Engine{}
	m := newLCPManager(e, nil)

	var calls []string
	var fail error
	pair := func(name string, vif int, src lcpLinkSrc) *lcpPair {
		p := &lcpPair{name: name, host: "tap-" + name, vif: vif, link: src}
		p.setCarrier = func(on bool) error {
			if fail != nil {
				return fail
			}
			calls = append(calls, map[bool]string{true: name + " on", false: name + " off"}[on])
			return nil
		}
		m.byVif[vif] = p
		for _, dev := range src.devs {
			m.wires[dev] = append(m.wires[dev], p)
		}
		return p
	}
	plain := pair("eth0", 70, lcpLinkSrc{devs: []string{"eth0"}})
	bond := pair("bond0", 71, lcpLinkSrc{devs: []string{"eth1", "eth2"}, bond: true, minUp: 2})

	ring := func(typ uint16, dev string) {
		t.Helper()
		e.lcpLink(m, netlink.LinkUpdate{Header: unix.NlMsghdr{Type: typ},
			Link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: dev, Index: 9000}}})
	}
	expect := func(why string, want ...string) {
		t.Helper()
		if !slices.Equal(calls, want) {
			t.Errorf("%s: carrier calls %q, want %q", why, calls, want)
		}
		calls = nil
	}

	ring(unix.RTM_NEWLINK, "eth0")
	ring(unix.RTM_NEWLINK, "eth1")
	expect("links up and the twins created with carrier")

	state["eth0"] = "down"
	ring(unix.RTM_NEWLINK, "other0")
	expect("an update for a netdev no interface is bound to")
	ring(unix.RTM_NEWLINK, "eth0")
	expect("the link went down", "eth0 off")
	if !plain.carrierOff {
		t.Error("carrierOff not recorded")
	}
	ring(unix.RTM_NEWLINK, "eth0")
	expect("a second update with the link still down")

	// The update that rings says nothing itself: the state is read.
	state["eth0"] = "up"
	ring(unix.RTM_DELLINK, "eth0") // an AF_BRIDGE port message looks like this
	expect("the link is back", "eth0 on")

	delete(state, "eth0")
	ring(unix.RTM_DELLINK, "eth0")
	expect("the netdev was removed", "eth0 off")

	// A switch that fails leaves the record as it was, so the next update retries.
	state["eth0"] = "up"
	fail = errors.New("ioctl: no")
	ring(unix.RTM_NEWLINK, "eth0")
	if !plain.carrierOff {
		t.Error("a failed switch was recorded as done")
	}
	fail = nil
	ring(unix.RTM_NEWLINK, "eth0")
	expect("the retry after a failed switch", "eth0 on")

	// The bond needs both members.
	state["eth2"] = "down"
	ring(unix.RTM_NEWLINK, "eth2")
	expect("a bond under its min-links", "bond0 off")
	ring(unix.RTM_NEWLINK, "eth1")
	expect("the other member rings, nothing changed")
	state["eth2"] = "up"
	ring(unix.RTM_NEWLINK, "eth2")
	expect("the bond is whole again", "bond0 on")
	if bond.carrierOff {
		t.Error("bond carrierOff left set")
	}
}

// A bond that runs LACP is up when its bundle is, whatever its members' links
// say: a member's link is up for the whole negotiation, and stays up when the
// partner goes silent. A static bond is still read from its members.
func TestLCPCarrierOfAnLACPBond(t *testing.T) {
	state := map[string]string{"eth1": "up", "eth2": "up"}
	stubOperstate(t, state)
	e := &Engine{}
	m := newLCPManager(e, nil)

	bundle, isLACP := false, true
	var calls []string
	p := &lcpPair{name: "bond0", host: "tap-bond0", vif: 71,
		link: lcpLinkSrc{devs: []string{"eth1", "eth2"}, bond: true, minUp: 1,
			lacp: func() (bool, bool) { return bundle, isLACP }}}
	p.setCarrier = func(on bool) error {
		calls = append(calls, map[bool]string{true: "on", false: "off"}[on])
		return nil
	}
	m.byVif[71] = p
	m.bonds = append(m.bonds, p)
	for _, dev := range p.link.devs {
		m.wires[dev] = append(m.wires[dev], p)
	}
	// What the netlink goroutine does when the dataplane rings.
	bell := func() {
		for _, bp := range m.bonds {
			e.lcpCarrier(m, bp)
		}
	}
	expect := func(why string, want ...string) {
		t.Helper()
		if !slices.Equal(calls, want) {
			t.Errorf("%s: carrier calls %q, want %q", why, calls, want)
		}
		calls = nil
	}

	bell()
	expect("both links up, no partner yet", "off")
	bundle = true
	bell()
	expect("the bundle formed", "on")
	bell()
	expect("a second ring with nothing changed")

	// A member's link drops; the bundle still has the other.
	state["eth2"] = "down"
	e.lcpLink(m, netlink.LinkUpdate{Header: unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth2", Index: 9000}}})
	expect("one member down, the bundle stands")
	state["eth2"] = "up"

	// The partner goes silent on every member: links up, bundle gone.
	bundle = false
	bell()
	expect("the bundle fell apart with the links up", "off")

	// A commit turns LACP off: the members' links decide again.
	isLACP = false
	bell()
	expect("now a static bond with both links up", "on")
	state["eth1"], state["eth2"] = "down", "down"
	bell()
	expect("a static bond with no link", "off")
}

// The dataplane's doorbell never blocks the bond monitor that rings it, and a
// bond twin with no runner to ask falls back to its members' links.
func TestLCPBondBell(t *testing.T) {
	m := newLCPManager(&Engine{}, nil)
	for i := 0; i < 100; i++ {
		m.lcpBondBell() // nobody is listening
	}
	if len(m.bondTrig) != 1 {
		t.Fatalf("%d rings queued, want 1", len(m.bondTrig))
	}
	if up, isLACP := m.lcpBondUp("bond0")(); up || isLACP {
		t.Errorf("with no runner: up %v, lacp %v", up, isLACP)
	}
}
