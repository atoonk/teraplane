package runner

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/wire"
)

var qinq20 = wire.Stacked(100, 20)

func qinqCfg(t *testing.T, ports string) *config.Config {
	t.Helper()
	cfg, err := config.Parse("t", "interfaces {\n"+ports+"\n}\nrouting { table main { } }\n")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return cfg
}

// What the kernel netdev must be raised to: the port's largest MTU, or a
// pair's MTU plus the 8 bytes of its two tags when that is more; a bond's
// members take it from the bond's pairs.
func TestPortNetdevMTU(t *testing.T) {
	const pair = "service-vlan 100 { vlan 20 { address 192.0.2.1/24; %s } }"
	for _, c := range []struct {
		name, cfg, dev string
		want           int
	}{
		{"no pair", "eth0 { driver afpacket; mtu 1500; }", "eth0", 1500},
		{"pair at the default", "eth0 { driver afpacket; " + fmt.Sprintf(pair, "") + " }", "eth0", 1508},
		{"port above the pair", "eth0 { driver afpacket; mtu 9000; service-vlan 100 { vlan 20 { address 192.0.2.1/24; mtu 1500; } } }", "eth0", 9000},
		{"pair at the port's mtu, 802.1q", "eth0 { driver afpacket; mtu 9000; service-vlan 100 { protocol 802.1q; vlan 20 { address 192.0.2.1/24; mtu 9000; } } }", "eth0", 9008},
		{"pair inheriting a large port", "eth0 { driver afpacket; mtu 9000; " + fmt.Sprintf(pair, "") + " }", "eth0", 9008},
		{"pair inherits", "eth0 { driver afpacket; mtu 2000; " + fmt.Sprintf(pair, "") + " }", "eth0", 2008},
		{"bond member", "eth0 { driver afpacket; }\nbond0 { bond { member eth0; } " + fmt.Sprintf(pair, "") + " }", "eth0", 1508},
		{"other port", "eth0 { driver afpacket; " + fmt.Sprintf(pair, "") + " }\neth1 { driver afpacket; }", "eth1", 1500},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := portNetdevMTU(qinqCfg(t, c.cfg), c.dev); got != c.want {
				t.Fatalf("portNetdevMTU = %d, want %d", got, c.want)
			}
		})
	}
}

func stackedPortRunner(t *testing.T) *Runner {
	t.Helper()
	r := greTestRunner(t)
	r.Ports = map[string]uint16{"eth0": 0, "eth1": 1}
	return r
}

// A pair added live on a port is named after both tags, classified by every
// worker, and leaves nothing behind when it is removed again.
func TestAddRemoveStackedLive(t *testing.T) {
	const unit = "vlan 100 { address 198.51.100.1/24; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; address 2001:db8:20::1/64; mtu 1400; } }"
	with := qinqCfg(t, "eth0 { driver afpacket; "+unit+" }")
	r := stackedPortRunner(t)
	before := virtState(t, r, 100, qinq20)

	if err := r.AddVLAN(with, "eth0", 100); err != nil {
		t.Fatal(err)
	}
	if err := r.AddVLAN(with, "eth0", qinq20); err != nil {
		t.Fatal(err)
	}
	id, ok := r.IfID(config.LogicalIf{Device: "eth0", VLAN: qinq20})
	if !ok {
		t.Fatal("no interface for eth0.100.20")
	}
	if n := r.IfNames()[id]; n != "eth0.100.20" {
		t.Fatalf("named %q", n)
	}
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if got, found := dp.VLANInterface(0, qinq20); !found || got != id {
			t.Errorf("worker %d classifies 100.20 as %d (%v), want %d", i, got, found, id)
		}
		if got := dp.InterfaceMTU(id); got != 1400 {
			t.Errorf("worker %d: mtu %d, want the unit's 1400", i, got)
		}
	})

	r.RemoveVLAN(with, "eth0", qinq20)
	r.RemoveVLAN(with, "eth0", 100)
	virtSame(t, "after removing both", virtState(t, r, 100, qinq20), before)
}

// A pair on a bond is what the boot makes of it, on every member.
func TestBondStackedAddedLiveEqualsBoot(t *testing.T) {
	const pair = "vlan 100 { address 10.9.100.1/24; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }"
	with := bondCfg(t, pair)
	want := virtState(t, bondBoot(t, with), 100, qinq20)

	r := bondBoot(t, bondCfg(t, ""))
	for _, v := range []wire.VLAN{100, qinq20} {
		if err := r.AddVLAN(with, "bond0", v); err != nil {
			t.Fatal(err)
		}
	}
	virtSame(t, "bond0.100.20 added live", virtState(t, r, 100, qinq20), want)
	r.RemoveVLAN(with, "bond0", qinq20)
	r.RemoveVLAN(with, "bond0", 100)
	virtSame(t, "removed again", virtState(t, r, 100, qinq20), virtState(t, bondBoot(t, bondCfg(t, "")), 100, qinq20))
}

// The first pair on a netdev at 1500 raises it to 1508; the kernel refusing
// makes AddVLAN fail with nothing applied; the close restores the original.
func TestStackedMTULive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (creates a veth)")
	}
	const a, b = "tqq0", "tqq1"
	_ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}})
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}); err != nil {
		t.Skipf("veth: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}}) })
	mtu := func(n string) int {
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatal(err)
		}
		return l.Attrs().MTU
	}
	cfg := qinqCfg(t, a+" { driver afpacket; vlan 100 { address 198.51.100.1/24; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } } }")

	r := greTestRunner(t)
	r.Ports = map[string]uint16{a: 0}
	if err := r.ensureNetdevMTU(a, 1500); err != nil {
		t.Fatal(err)
	}
	if got := mtu(a); got != 1500 {
		t.Fatalf("netdev at %d before", got)
	}
	if err := r.AddVLAN(cfg, a, 100); err != nil {
		t.Fatal(err)
	}
	if got := mtu(a); got != 1500 {
		t.Fatalf("a plain unit raised the netdev to %d", got)
	}
	if err := r.AddVLAN(cfg, a, qinq20); err != nil {
		t.Fatal(err)
	}
	if got := mtu(a); got != 1508 {
		t.Fatalf("the first pair left the netdev at %d, want 1508", got)
	}

	// closing gives the netdev back the mtu it had before the raise
	for _, c := range r.closeAll {
		_ = c()
	}
	r.closeAll = nil
	if got := mtu(a); got != 1500 {
		t.Fatalf("close restored the netdev to %d, want 1500", got)
	}

	// the kernel refuses: the unit is not applied
	if err := netlink.LinkSetMTU(mustLink(t, a), 1500); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMTU(mustLink(t, b), 1500); err != nil {
		t.Fatal(err)
	}
	r2 := greTestRunner(t)
	r2.Ports = map[string]uint16{a: 0}
	if err := r2.ensureNetdevMTU(a, 1500); err != nil {
		t.Fatal(err)
	}
	huge := qinqCfg(t, a+" { driver afpacket; service-vlan 100 { vlan 20 { address 192.0.2.1/24; mtu 65535; } } }")
	if err := r2.AddVLAN(huge, a, qinq20); err == nil {
		t.Fatal("the kernel cannot carry 65543 on a veth, yet AddVLAN succeeded")
	}
	if _, ok := r2.IfID(config.LogicalIf{Device: a, VLAN: qinq20}); ok {
		t.Fatal("the unit exists although its netdev could not be raised")
	}
}

// A netdev the kernel cannot find when a pair is added (gone for a moment,
// recreated) is not remembered as raised: the next pair looks again and
// raises it. Remembering it would leave every later pair of the port to full
// frames the kernel refuses (EMSGSIZE) until a restart.
func TestNetdevNotFoundIsNotRememberedAsRaised(t *testing.T) {
	present, mtu := false, 1500
	var sets []int
	r := stackedPortRunner(t)
	r.netdevMTUOrig = map[string]int{"eth0": 1500}
	r.netdevOps = &netdevOps{
		byName: func(string) (netlink.Link, error) {
			if !present {
				return nil, fmt.Errorf("Link not found")
			}
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0", MTU: mtu}}, nil
		},
		setMTU: func(_ netlink.Link, to int) error { sets = append(sets, to); mtu = to; return nil },
	}
	cfg := qinqCfg(t, "eth0 { driver afpacket; vlan 100 { address 198.51.100.1/24; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } vlan 21 { address 192.0.3.1/24; } } }")
	if err := r.AddVLAN(cfg, "eth0", 100); err != nil {
		t.Fatal(err)
	}
	if err := r.AddVLAN(cfg, "eth0", wire.Stacked(100, 20)); err != nil {
		t.Fatal(err)
	}
	if len(sets) != 0 {
		t.Fatalf("raised %v with the netdev absent", sets)
	}
	present = true // it is back, at 1500
	if err := r.AddVLAN(cfg, "eth0", wire.Stacked(100, 21)); err != nil {
		t.Fatal(err)
	}
	if len(sets) != 1 || sets[0] != 1508 || mtu != 1508 {
		t.Fatalf("the next pair set %v (netdev now %d), want one raise to 1508", sets, mtu)
	}
}

func mustLink(t *testing.T, n string) netlink.Link {
	t.Helper()
	l, err := netlink.LinkByName(n)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// A commit of thousands of pairs on one port reads the netdev once: the first
// pair raises it, the others find it raised. A pair that needs more than was
// raised reads it again.
func TestNetdevIsReadOncePerPortForManyPairs(t *testing.T) {
	var lookups int

	var pairs strings.Builder
	for c := 1; c <= 300; c++ {
		fmt.Fprintf(&pairs, "vlan %d { address 10.%d.%d.1/24; mtu 1400; } ", c, c/250, c%250)
	}
	cfg := qinqCfg(t, "eth0 { driver afpacket; vlan 100 { address 198.51.100.1/24; } service-vlan 100 { "+pairs.String()+" } }")
	r := stackedPortRunner(t)
	r.netdevMTUOrig = map[string]int{"eth0": 1508}
	have := 1508
	r.netdevOps = &netdevOps{
		byName: func(string) (netlink.Link, error) {
			lookups++
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0", MTU: have}}, nil
		},
		setMTU: func(_ netlink.Link, to int) error { have = to; return nil },
	}
	if err := r.AddVLAN(cfg, "eth0", 100); err != nil {
		t.Fatal(err)
	}
	for c := uint16(1); c <= 300; c++ {
		if err := r.AddVLAN(cfg, "eth0", wire.Stacked(100, c)); err != nil {
			t.Fatal(err)
		}
	}
	if lookups != 1 {
		t.Fatalf("300 pairs read the netdev %d times, want once", lookups)
	}
	// a pair that needs more than the netdev was verified at reads it again, once
	again := func(c uint16, mtu, wantLookups int) {
		t.Helper()
		v := wire.Stacked(100, c)
		cfg.Interfaces["eth0"].VLANs[v].MTU = mtu
		r.RemoveVLAN(cfg, "eth0", v)
		if err := r.AddVLAN(cfg, "eth0", v); err != nil {
			t.Fatal(err)
		}
		if lookups != wantLookups {
			t.Fatalf("pair 100.%d at mtu %d: %d reads of the netdev, want %d", c, mtu, lookups, wantLookups)
		}
	}
	again(7, 1500, 2) // needs 1508 where 1408 was verified
	again(8, 1500, 2) // now verified at 1508
	again(9, 1501, 3) // needs 1509
}

// What a commit of 4096 pairs costs the runner on a real netdev: each pair reads
// the netdev again (what it did before the first-raise record) against once.
// It reports the times; it asserts only that the netdev is read once.
func TestStackedCommitCostAt4096Pairs(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root for a veth")
	}
	const a, b = "qcostA", "qcostB"
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}, PeerName: b}); err != nil {
		t.Skipf("veth: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: a}}) })
	var body strings.Builder
	for s := 1; s <= 64; s++ {
		fmt.Fprintf(&body, "vlan %d { address 172.16.%d.1/24; } service-vlan %d { ", s, s, s)
		for c := 1; c <= 64; c++ {
			fmt.Fprintf(&body, "vlan %d { address 10.%d.%d.1/24; } ", c, s, c)
		}
		body.WriteString("} ")
	}
	cfg := qinqCfg(t, a+" { driver afpacket; "+body.String()+" }")
	run := func(everyTime bool) time.Duration {
		r := greTestRunner(t)
		r.Ports = map[string]uint16{a: 0}
		if err := r.ensureNetdevMTU(a, 1500); err != nil {
			t.Fatal(err)
		}
		lookups := 0
		r.netdevOps = &netdevOps{
			byName: func(n string) (netlink.Link, error) { lookups++; return netlink.LinkByName(n) },
			setMTU: netlink.LinkSetMTU,
		}
		start := time.Now()
		for s := uint16(1); s <= 64; s++ {
			if err := r.AddVLAN(cfg, a, wire.VLAN(s)); err != nil {
				t.Fatal(err)
			}
			for c := uint16(1); c <= 64; c++ {
				if everyTime {
					r.mapMu.Lock()
					r.netdevRaised = nil
					r.mapMu.Unlock()
				}
				if err := r.AddVLAN(cfg, a, wire.Stacked(s, c)); err != nil {
					t.Fatal(err)
				}
			}
		}
		d := time.Since(start)
		t.Logf("netdev read at every pair=%v: 4096 pairs in %v, %d reads of the netdev", everyTime, d, lookups)
		if !everyTime && lookups != 1 { // the first pair
			t.Errorf("%d reads of the netdev for 4096 pairs", lookups)
		}
		for _, c := range r.closeAll {
			_ = c()
		}
		return d
	}
	run(true)
	run(false)
}

// A port that joins a bond live is raised for the bond's pairs, as a member
// that was there when they were added is: otherwise the full frames of a pair
// that the bond hashes to it get EMSGSIZE from the kernel.
func TestBondMemberJoiningLiveIsRaisedForThePairs(t *testing.T) {
	const pair = "vlan 100 { address 10.9.100.1/24; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }"
	both := bondCfg(t, pair)
	alone := bondCfg(t, pair)
	alone.Interfaces["bond0"].Bond.Members = []string{"eth0"}

	r := bondBoot(t, alone)
	mtu := map[string]int{"eth0": 1500, "eth1": 1500}
	r.netdevMTUOrig = map[string]int{"eth0": 1500, "eth1": 1500}
	r.netdevOps = &netdevOps{
		byName: func(n string) (netlink.Link, error) {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: n, MTU: mtu[n]}}, nil
		},
		setMTU: func(l netlink.Link, to int) error { mtu[l.Attrs().Name] = to; return nil },
	}
	for _, v := range []wire.VLAN{100, qinq20} {
		if err := r.AddVLAN(alone, "bond0", v); err != nil {
			t.Fatal(err)
		}
	}
	if mtu["eth0"] != 1508 || mtu["eth1"] != 1500 {
		t.Fatalf("with eth0 alone in the bond: eth0 %d, eth1 %d, want 1508 and 1500", mtu["eth0"], mtu["eth1"])
	}
	r.SetBond(both)
	if mtu["eth1"] != 1508 {
		t.Fatalf("eth1 joined the bond carrying bond0.100.20 and its netdev is at %d, want 1508", mtu["eth1"])
	}
}

// A port that carries a pair is sized for the header of two tags, 22 bytes,
// not the 18 of one: the frame of an AF_XDP port is a UMEM chunk (the default
// block below 1792 bytes, 4096 above it, multi-buffer past 3840), and a pair's
// packet has to fit behind both tags.
func TestPortFrameStacked(t *testing.T) {
	const pair = "service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }"
	for _, c := range []struct {
		name, cfg string
		frame     int
		block     int // 0 = the default
		multi     bool
	}{
		{"1500 with a pair", "eth0 { driver afxdp; mtu 1500; " + pair + " }", 1522, 0, false},
		{"1770 with a pair", "eth0 { driver afxdp; mtu 1770; " + pair + " }", 1792, 0, false},
		{"1771 with a pair", "eth0 { driver afxdp; mtu 1771; " + pair + " }", 1793, 4096, false},
		{"3818 with a pair", "eth0 { driver afxdp; mtu 3818; " + pair + " }", 3840, 4096, false},
		{"3819 with a pair", "eth0 { driver afxdp; mtu 3819; " + pair + " }", 3841, 4096, true},
		{"1500, no pair", "eth0 { driver afxdp; mtu 1500; }", 1518, 0, false},
		{"1771, no pair", "eth0 { driver afxdp; mtu 1771; }", 1789, 0, false},
		{"3819, no pair", "eth0 { driver afxdp; mtu 3819; }", 3837, 4096, false},
		{"1500, a plain vlan only", "eth0 { driver afxdp; mtu 1500; vlan 5 { address 10.5.0.1/24; } }", 1518, 0, false},
	} {
		cfg := qinqCfg(t, c.cfg)
		frame := portFrameFor(cfg, "eth0")
		if frame != c.frame {
			t.Errorf("%s: frame %d, want %d", c.name, frame, c.frame)
		}
		if got := afxdpFrameSizeFor(config.PoolBufSizeDefault, frame); got != c.block {
			t.Errorf("%s: chunk %d, want %d", c.name, got, c.block)
		}
		if got := afxdpMultiBufferFor(frame); got != c.multi {
			t.Errorf("%s: multi-buffer %v, want %v", c.name, got, c.multi)
		}
	}
	// a bond's members take it from the bond's pairs
	cfg := qinqCfg(t, "m0 { driver afxdp; } m1 { driver afxdp; } bond0 { bond { member m0; member m1; } "+pair+" }")
	if f := portFrameFor(cfg, "m0"); f != 1522 {
		t.Errorf("member of a bond with a pair: frame %d, want 1522", f)
	}
}

// AddVLAN with no interface id left says so and changes nothing: the next id
// would be a port's.
func TestAddVLANWithNoInterfaceIDLeft(t *testing.T) {
	cfg := qinqCfg(t, "eth0 { driver afpacket; vlan 100 { address 198.51.100.1/24; } }")
	r := greTestRunner(t)
	r.Ports = map[string]uint16{"eth0": 0}
	r.ExecEach(func(_ int, dp *dataplane.Dataplane) {
		for dp.FreeIfIDs() > 0 {
			dp.RemoveInterface(dp.AddInterface(0, 4000))
		}
	})
	if err := r.AddVLAN(cfg, "eth0", 100); err == nil || !strings.Contains(err.Error(), "no interface id") {
		t.Fatalf("AddVLAN with the ids spent: %v", err)
	}
	if _, ok := r.IfIDs[config.LogicalIf{Device: "eth0", VLAN: 100}]; ok {
		t.Fatal("the refused unit is registered")
	}
}

// A port that joins a bond carrying pairs, whose netdev refuses the raise, is
// told to the commit that adds it (SetBond returns it, and the bond stays as it
// was), not only logged: the member would otherwise lose the full-size
// frames of the pairs with nothing to say so. What was raised before the
// refusal stays raised, and is given back when the runner closes.
func TestBondJoinRefusedByTheNetdev(t *testing.T) {
	const pair = "vlan 100 { address 10.9.100.1/24; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }"
	both := bondCfg(t, pair)
	alone := bondCfg(t, pair)
	alone.Interfaces["bond0"].Bond.Members = []string{"eth0"}

	r := bondBoot(t, alone)
	mtu := map[string]int{"eth0": 1500, "eth1": 1500}
	r.netdevMTUOrig = map[string]int{"eth0": 1500, "eth1": 1500}
	refuse := "eth1"
	r.netdevOps = &netdevOps{
		byName: func(n string) (netlink.Link, error) {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: n, MTU: mtu[n]}}, nil
		},
		setMTU: func(l netlink.Link, to int) error {
			if l.Attrs().Name == refuse {
				return fmt.Errorf("%s: operation not supported (test)", refuse)
			}
			mtu[l.Attrs().Name] = to
			return nil
		},
	}
	for _, v := range []wire.VLAN{100, qinq20} {
		if err := r.AddVLAN(alone, "bond0", v); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.SetBond(both); err == nil || !strings.Contains(err.Error(), "eth1") {
		t.Fatalf("SetBond with eth1 refusing: %v, want its refusal", err)
	}
	if got := r.bonds["bond0"].members; len(got) != 1 {
		t.Fatalf("the refused bond has members %v, want it left as it was", got)
	}
	// the same call once the netdev takes it: nothing was remembered as done
	refuse = ""
	if err := r.SetBond(both); err != nil {
		t.Fatal(err)
	}
	if mtu["eth1"] != 1508 {
		t.Fatalf("eth1 at %d, want 1508", mtu["eth1"])
	}
	if _, ok := r.netdevRaised["eth1"]; !ok {
		t.Fatal("the joined port's raise is not remembered")
	}
	// and a port that leaves the bond while its pairs stay is forgotten
	if err := r.SetBond(alone); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.netdevRaised["eth1"]; ok {
		t.Fatal("eth1 left the bond and is still remembered as raised")
	}
}

// What the runner remembers of a netdev it raised is forgotten with the port's
// last pair: if the netdev is lowered meanwhile (by hand, by another tool), the
// next pair reads it and raises it again instead of trusting the record.
func TestNetdevRaiseForgottenWithTheLastPair(t *testing.T) {
	cfg := qinqCfg(t, "eth0 { driver afpacket; vlan 100 { address 198.51.100.1/24; } service-vlan 100 { vlan 20 { address 192.0.2.1/24; } vlan 21 { address 192.0.3.1/24; } } }")
	r := stackedPortRunner(t)
	r.netdevMTUOrig = map[string]int{"eth0": 1500}
	have := 1500
	r.netdevOps = &netdevOps{
		byName: func(string) (netlink.Link, error) {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "eth0", MTU: have}}, nil
		},
		setMTU: func(_ netlink.Link, to int) error { have = to; return nil },
	}
	add := func(c uint16) {
		t.Helper()
		if err := r.AddVLAN(cfg, "eth0", wire.Stacked(100, c)); err != nil {
			t.Fatal(err)
		}
	}
	add(20)
	add(21)
	if have != 1508 {
		t.Fatalf("netdev at %d after a pair, want 1508", have)
	}
	have = 1500 // lowered by someone else, while pairs exist: the record is trusted (a known limit)
	r.RemoveVLAN(cfg, "eth0", wire.Stacked(100, 20))
	add(20)
	if have != 1500 {
		t.Fatalf("with another pair left the netdev was read again (%d)", have)
	}
	r.RemoveVLAN(cfg, "eth0", wire.Stacked(100, 20))
	r.RemoveVLAN(cfg, "eth0", wire.Stacked(100, 21))
	add(21)
	if have != 1508 {
		t.Fatalf("after the last pair went and one came back the netdev is at %d, want 1508", have)
	}
}

// The port's MTU ceiling, taken from the backend's frame, counts the header of
// the pair the port carries (22 bytes, not 18). An afpacket port reports no
// frame, so it has no ceiling to be 4 bytes high when its first pair is added
// live; an afxdp port restarts at its first pair and is sized again.
func TestPortMTUCeilingCountsThePairHeader(t *testing.T) {
	const pair = "service-vlan 100 { vlan 20 { address 192.0.2.1/24; } }"
	r := stackedPortRunner(t)
	with := qinqCfg(t, "eth0 { driver afxdp; "+pair+" }")
	without := qinqCfg(t, "eth0 { driver afxdp; vlan 5 { address 10.5.0.1/24; } }")
	if err := r.checkPortFrame(with, "eth0", "afxdp", 1792); err != nil {
		t.Fatal(err)
	}
	if got, ok := r.PortMTUCeiling("eth0"); !ok || got != 1792-22 {
		t.Fatalf("ceiling with a pair %d (%v), want %d", got, ok, 1792-22)
	}
	r2 := stackedPortRunner(t)
	if err := r2.checkPortFrame(without, "eth0", "afxdp", 1792); err != nil {
		t.Fatal(err)
	}
	if got, _ := r2.PortMTUCeiling("eth0"); got != 1792-18 {
		t.Fatalf("ceiling with a vlan %d, want %d", got, 1792-18)
	}
	r3 := stackedPortRunner(t)
	if err := r3.checkPortFrame(with, "eth0", "afpacket", 0); err != nil {
		t.Fatal(err)
	}
	if got, ok := r3.PortMTUCeiling("eth0"); ok {
		t.Fatalf("an afpacket port (no frame reported) has a ceiling of %d", got)
	}
}

// FreeIfIDs is the least of the workers' (one worker's lead is not the
// runner's), and reading it from the workers does not race.
func TestRunnerFreeIfIDsIsTheLeastOfTheWorkers(t *testing.T) {
	r := greTestRunner(t)
	all := r.FreeIfIDs()
	r.ExecEach(func(i int, dp *dataplane.Dataplane) {
		if i == 1 {
			dp.RemoveInterface(dp.AddInterface(0, 4000))
		}
	})
	if got := r.FreeIfIDs(); got != all-1 {
		t.Errorf("FreeIfIDs = %d, want %d (the worker that spent one)", got, all-1)
	}
}

// A runner whose workers have stopped has not run out of ids: FreeIfIDs does
// not read a worker that did not answer as having none.
func TestRunnerFreeIfIDsOfAStoppedRunner(t *testing.T) {
	r := greTestRunner(t)
	r.Stop()
	if got := r.FreeIfIDs(); got < 1 {
		t.Errorf("FreeIfIDs after Stop = %d: a worker that did not answer is not a worker with no ids", got)
	}
}
