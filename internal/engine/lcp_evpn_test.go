package engine

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/robustness"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestEVPNClassify pins the FDB filter against the flags FRR 8.4.4 was MEASURED
// to write. The two route types do not carry the same flags:
//
//	Type-3:  00:00:00:00:00:00 dst 10.2.0.2 self permanent      <- no extern_learn
//	Type-2:  02:00:00:00:00:22 dst 10.2.0.2 self extern_learn   <- not permanent
//
// so a filter demanding either flag consumes nothing of the other kind, silently.
// The rest of the table is the noise that shares the device.
func TestEVPNClassify(t *testing.T) {
	local := netip.MustParseAddr("10.1.0.1")
	// Every address this router owns, not just this domain's VTEP.
	ours := map[netip.Addr]bool{
		local:                           true,
		netip.MustParseAddr("10.9.9.9"): true, // an unrelated interface of ours
	}
	mac := func(s string) net.HardwareAddr {
		hw, err := net.ParseMAC(s)
		if err != nil {
			t.Fatal(err)
		}
		return hw
	}
	cases := []struct {
		name    string
		n       netlink.Neigh
		wantOK  bool
		wantT3  bool
		wantIP  string
		wantMAC string
	}{
		{
			name: "a received Type-3 IMET",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("00:00:00:00:00:00"), IP: net.ParseIP("10.2.0.2")},
			wantOK: true, wantT3: true, wantIP: "10.2.0.2",
		},
		{
			name: "a received Type-2 MAC",
			n: netlink.Neigh{Flags: unix.NTF_SELF | unix.NTF_EXT_LEARNED,
				HardwareAddr: mac("02:00:00:00:00:22"), IP: net.ParseIP("10.2.0.2")},
			wantOK: true, wantT3: false, wantIP: "10.2.0.2", wantMAC: "02:00:00:00:00:22",
		},
		{
			// The vxlan device's own MAC. It is `permanent self` like a Type-3,
			// and the ONLY thing separating them is that it has no dst.
			name: "the device's own address",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("aa:bb:cc:dd:ee:ff")},
		},
		{
			// The `self` check in isolation. A real bridge-side row carries no
			// dst either (see the kernel test), so this shape does not occur --
			// it is here so the flag check is pinned on its own rather than
			// resting on the dst check that would also have caught it.
			name: "an entry that is not `self`",
			n: netlink.Neigh{Flags: 0, HardwareAddr: mac("02:00:00:00:00:33"),
				IP: net.ParseIP("10.2.0.2")},
		},
		{
			name: "our own VTEP: a tunnel to ourselves is a loop that looks like a flood list",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("00:00:00:00:00:00"), IP: net.ParseIP("10.1.0.1")},
		},
		{
			name: "ANOTHER of our own addresses: the tunnel still comes back to us",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("00:00:00:00:00:00"), IP: net.ParseIP("10.9.9.9")},
		},
		{
			name: "a loopback VTEP",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("00:00:00:00:00:00"), IP: net.ParseIP("127.0.0.1")},
		},
		{
			name: "a link-local VTEP",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("00:00:00:00:00:00"), IP: net.ParseIP("169.254.1.1")},
		},
		{
			name: "an unspecified VTEP",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("00:00:00:00:00:00"), IP: net.ParseIP("0.0.0.0")},
		},
		{
			name: "a multicast VTEP (a group-mode vxlan device, not head-end replication)",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("00:00:00:00:00:00"), IP: net.ParseIP("239.1.1.1")},
		},
		{
			name: "an IPv6 VTEP: excluded, not truncated to the wrong v4 address",
			n: netlink.Neigh{Flags: unix.NTF_SELF, State: unix.NUD_PERMANENT,
				HardwareAddr: mac("00:00:00:00:00:00"), IP: net.ParseIP("2001:db8::2")},
		},
		{
			name: "a group MAC cannot be a station",
			n: netlink.Neigh{Flags: unix.NTF_SELF | unix.NTF_EXT_LEARNED,
				HardwareAddr: mac("01:00:5e:00:00:01"), IP: net.ParseIP("10.2.0.2")},
		},
		{
			name: "an entry with no MAC at all",
			n:    netlink.Neigh{Flags: unix.NTF_SELF, IP: net.ParseIP("10.2.0.2")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := evpnClassify(tc.n, local, ours)
			if ok != tc.wantOK {
				t.Fatalf("consumed = %v, want %v", ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if got.Type3 != tc.wantT3 {
				t.Errorf("Type3 = %v, want %v", got.Type3, tc.wantT3)
			}
			if got.VTEP.String() != tc.wantIP {
				t.Errorf("VTEP = %s, want %s", got.VTEP, tc.wantIP)
			}
			if tc.wantMAC != "" && net.HardwareAddr(got.MAC[:]).String() != tc.wantMAC {
				t.Errorf("MAC = %s, want %s", net.HardwareAddr(got.MAC[:]), tc.wantMAC)
			}
		})
	}
}

// TestEVPNTwinAgainstTheKernel drives the whole inbound path on real devices:
// build the twin, write the two kinds of entry zebra writes, dump them back
// through netlink and see what the filter makes of them.
//
// This is the half a table test cannot cover. The flags are only half the
// assumption -- the other half is that the netlink library reports a bridge
// FDB row with the MAC in HardwareAddr and the remote VTEP in IP, which is not
// how it reports an ordinary ARP entry, and is where an incorrect guess would
// have produced an empty flood list with no error anywhere.
func TestEVPNTwinAgainstTheKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates netdevices")
	}
	defer robustness.LockE2E()()

	const vni = 5099
	local := netip.MustParseAddr("10.99.0.1")
	brName, vxName, locName := config.VXLANTwinNames(vni)
	for _, n := range []string{vxName, locName, brName} {
		if l, err := netlink.LinkByName(n); err == nil {
			_ = netlink.LinkDel(l)
		}
	}
	tw, err := buildEVPNTwin("tenant", &config.VXLANConfig{VNI: vni, Local: local, EVPN: true})
	if err != nil {
		t.Fatalf("build the twin: %v", err)
	}
	t.Cleanup(func() {
		for _, l := range tw.links {
			_ = netlink.LinkDel(l)
		}
	})
	for _, n := range []string{brName, vxName, locName} {
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatalf("%s was not created: %v", n, err)
		}
		if l.Attrs().OperState == netlink.OperDown && l.Attrs().Flags&net.FlagUp == 0 {
			t.Errorf("%s is down", n)
		}
	}
	// The VXLAN device has to carry the VNI and the local VTEP, or zebra will
	// not recognise it as an L2 VNI at all.
	vxl, err := netlink.LinkByName(vxName)
	if err != nil {
		t.Fatal(err)
	}
	v, ok := vxl.(*netlink.Vxlan)
	if !ok {
		t.Fatalf("%s is a %T, not a vxlan device", vxName, vxl)
	}
	if v.VxlanId != vni {
		t.Errorf("%s carries VNI %d, want %d", vxName, v.VxlanId, vni)
	}
	if !v.SrcAddr.Equal(net.IP(local.AsSlice())) {
		t.Errorf("%s has local VTEP %s, want %s", vxName, v.SrcAddr, local)
	}
	if v.Learning {
		t.Errorf("%s is learning: a MAC learned off the wire would be "+
			"indistinguishable from one zebra installed from a route", vxName)
	}

	bridgeFDB := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("bridge", append([]string{"fdb"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("bridge fdb %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	snap := newEVPNTwins([]*lcpEVPNTwin{tw}, nil)
	scan := func(why string) (map[netip.Addr]bool, int) {
		t.Helper()
		out, macs, err := evpnScan(snap)
		if err != nil {
			t.Fatalf("scan (%s): %v", why, err)
		}
		return out["tenant"].Tunnels, macs
	}
	// The noise that shares the device: a bridge-side entry on the same port,
	// which is what an ordinary learned MAC looks like. It carries the same
	// ifindex as the EVPN rows, so only the filter separates them.
	bridgeFDB("add", "02:00:00:00:00:33", "dev", vxName, "master", "static")
	if got, macs := scan("nothing received yet"); len(got) != 0 || macs != 0 {
		t.Fatalf("a local `master` entry was consumed as an EVPN route: %v, %d macs", got, macs)
	}

	// Each route type is written and checked ALONE, and they name DIFFERENT
	// VTEPs, so consuming one does not hide a failure to consume the other.
	// Exactly what FRR writes, measured -- note the flags are not the same.
	t3, t2 := netip.MustParseAddr("10.99.0.2"), netip.MustParseAddr("10.99.0.3")
	bridgeFDB("add", "00:00:00:00:00:00", "dev", vxName, "dst", t3.String(), "self", "permanent")
	got, macs := scan("a Type-3 alone")
	if len(got) != 1 || !got[t3] {
		t.Fatalf("the Type-3 IMET (self permanent, NO extern_learn) was not consumed: %v", got)
	}
	if macs != 0 {
		t.Errorf("the all-zero MAC of a Type-3 was counted as a station: %d macs", macs)
	}

	// `dynamic` matters: without it the kernel stores the entry as
	// `extern_learn permanent`, which is NOT what zebra writes -- and a test
	// entry that is permanent would pass a filter that wrongly demanded it.
	bridgeFDB("add", "02:00:00:00:00:22", "dev", vxName, "dst", t2.String(),
		"self", "extern_learn", "dynamic")
	got, macs = scan("both types")
	if !got[t2] {
		t.Fatalf("the Type-2 MAC (self extern_learn, NOT permanent) was not consumed: %v", got)
	}
	if len(got) != 2 {
		t.Fatalf("the tunnel set is %v, want both VTEPs -- it is the UNION of the "+
			"route types, not whichever arrived last", got)
	}
	if macs != 1 {
		t.Errorf("%d remote MACs seen, want 1", macs)
	}

	// Withdrawal. The entry leaves the dump and the next scan simply does not
	// contain it -- nothing tracks which route went away.
	bridgeFDB("del", "00:00:00:00:00:00", "dev", vxName, "dst", t3.String(), "self")
	bridgeFDB("del", "02:00:00:00:00:22", "dev", vxName, "dst", t2.String(), "self")
	if got, macs := scan("after withdrawal"); len(got) != 0 || macs != 0 {
		t.Errorf("%d remote VTEPs and %d MACs survive a full withdrawal, want none", len(got), macs)
	}
}

// TestEVPNExportAgainstTheKernel drives the outbound half on real devices: the
// exact flags a local station is published with, and -- the part that would go
// wrong silently -- the read-back that decides what to withdraw.
//
// The trap is the dummy port's OWN address, which is a `master` entry too. If
// the read-back cannot tell it from a station we published, every pass deletes
// the port's address from the bridge. And the kernel returns each bridge entry
// twice, once per VLAN view, so a count-based read-back sees two stations where
// there is one.
func TestEVPNExportAgainstTheKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates netdevices")
	}
	defer robustness.LockE2E()()

	const vni = 5098
	brName, vxName, locName := config.VXLANTwinNames(vni)
	for _, n := range []string{vxName, locName, brName} {
		if l, err := netlink.LinkByName(n); err == nil {
			_ = netlink.LinkDel(l)
		}
	}
	tw, err := buildEVPNTwin("tenant", &config.VXLANConfig{
		VNI: vni, Local: netip.MustParseAddr("10.98.0.1"), EVPN: true})
	if err != nil {
		t.Fatalf("build the twin: %v", err)
	}
	t.Cleanup(func() {
		for _, l := range tw.links {
			_ = netlink.LinkDel(l)
		}
	})

	// What the read-back sees on the dummy port, by MAC.
	ours := func() map[string]bool {
		t.Helper()
		fdb, err := netlink.NeighList(0, unix.AF_BRIDGE)
		if err != nil {
			t.Fatalf("dump: %v", err)
		}
		out := map[string]bool{}
		for i := range fdb {
			if fdb[i].LinkIndex == tw.locVif && evpnIsOurs(fdb[i]) {
				out[fdb[i].HardwareAddr.String()] = true
			}
		}
		return out
	}
	if n := len(ours()); n != 0 {
		t.Fatalf("a fresh twin already looks like it has %d published stations: "+
			"the dummy port's own address is being read as one of ours", n)
	}

	station := [6]byte{0x02, 0, 0, 0, 0, 0x77}
	if err := evpnPublishMAC(tw.locLink, station, true); err != nil {
		t.Fatalf("publish: %v", err)
	}
	got := ours()
	if !got["02:00:00:00:00:77"] {
		t.Fatalf("the published station was not read back: %v", got)
	}
	if len(got) != 1 {
		t.Errorf("%d stations read back for one published: the kernel's per-VLAN "+
			"duplicate is being counted twice (%v)", len(got), got)
	}
	// It must look to zebra like a locally-learned MAC on a bridge port.
	out, err := exec.Command("bridge", "fdb", "show", "dev", locName).CombinedOutput()
	if err != nil {
		t.Fatalf("bridge fdb show: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "02:00:00:00:00:77 master "+brName+" static") {
		t.Errorf("the station is not a `master %s static` entry, which is what zebra "+
			"originates Type-2 from:\n%s", brName, out)
	}

	if err := evpnPublishMAC(tw.locLink, station, false); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if got := ours(); len(got) != 0 {
		t.Errorf("the station survived its withdrawal: %v", got)
	}
	// And the port's own address is still there. A read-back that swept it
	// would have removed it above and this is the only thing that would say so.
	out, _ = exec.Command("bridge", "fdb", "show", "dev", locName).CombinedOutput()
	if !strings.Contains(string(out), "permanent") {
		t.Errorf("the dummy port's own address was swept along with our station:\n%s", out)
	}
	// Withdrawing something already gone is not an error: the export runs every
	// couple of seconds and races the kernel's own aging.
	if err := evpnPublishMAC(tw.locLink, station, false); err != nil {
		t.Errorf("a second withdrawal reported an error: %v", err)
	}
}

// TestLCPManagerIsFullyConstructed: every map and channel the manager declares
// must be made by its constructor.
//
// This is a regression test for a real crash, not a style check. evpnLoc was
// added to the struct and missed at the literal that built it, so the first
// EVPN twin panicked on `assignment to entry in nil map` and took the daemon
// down at startup -- on a path no unit test reached, because the engine tests
// build twins directly and the lab only found it as "the daemon is gone".
// Reflection, so a field added later is covered without anyone remembering to.
func TestLCPManagerIsFullyConstructed(t *testing.T) {
	m := newLCPManager(nil, nil)
	v := reflect.ValueOf(m).Elem()
	for i := 0; i < v.NumField(); i++ {
		f, name := v.Field(i), v.Type().Field(i).Name
		switch f.Kind() {
		case reflect.Map, reflect.Chan:
			if f.IsNil() {
				t.Errorf("%s is nil: the first write to it panics and takes the daemon with it", name)
			}
		}
	}
}

// TestEVPNTwinRefusesForeignDevices: the twin names are derived from the VNI,
// and Teraplane DELETES them on teardown -- so a host that already has an
// unrelated `br<vni>` must never have it adopted and destroyed. The rule is to
// delete only what this router created; the alias marker is how that record
// survives a crash.
func TestEVPNTwinRefusesForeignDevices(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates netdevices")
	}
	defer robustness.LockE2E()()

	const vni = 5097
	brName, vxName, locName := config.VXLANTwinNames(vni)
	for _, n := range []string{vxName, locName, brName} {
		if l, err := netlink.LinkByName(n); err == nil {
			_ = netlink.LinkDel(l)
		}
	}
	// Somebody else's bridge, already on the box, with the name we derive.
	foreign := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: brName}}
	if err := netlink.LinkAdd(foreign); err != nil {
		t.Fatalf("create the foreign bridge: %v", err)
	}
	defer func() {
		if l, err := netlink.LinkByName(brName); err == nil {
			_ = netlink.LinkDel(l)
		}
	}()

	vx := &config.VXLANConfig{VNI: vni, Local: netip.MustParseAddr("10.97.0.1"), EVPN: true}
	tw, err := buildEVPNTwin("tenant", vx)
	if err == nil {
		for _, l := range tw.links {
			_ = netlink.LinkDel(l)
		}
		t.Fatal("adopted a bridge this router did not create")
	}
	if !strings.Contains(err.Error(), "not ours") {
		t.Errorf("the refusal does not say the device is not ours: %v", err)
	}
	// And it must still be there. This is the whole point.
	if _, err := netlink.LinkByName(brName); err != nil {
		t.Fatalf("the foreign bridge was DELETED: %v", err)
	}

	// Our own devices, by contrast, are adopted across a restart.
	_ = netlink.LinkDel(foreign)
	tw, err = buildEVPNTwin("tenant", vx)
	if err != nil {
		t.Fatalf("build our own twin: %v", err)
	}
	defer func() {
		for _, l := range tw.links {
			_ = netlink.LinkDel(l)
		}
	}()
	for _, n := range []string{brName, vxName, locName} {
		l, err := netlink.LinkByName(n)
		if err != nil {
			t.Fatalf("%s missing: %v", n, err)
		}
		if l.Attrs().Alias != evpnAliasFor("tenant") {
			t.Errorf("%s carries alias %q, want %q: without the marker the next start "+
				"cannot tell its own device from someone else's",
				n, l.Attrs().Alias, evpnAliasFor("tenant"))
		}
	}
	again, err := buildEVPNTwin("tenant", vx) // the restart case
	if err != nil {
		t.Fatalf("our own twin was not adopted on a second build: %v", err)
	}
	if again.vif != tw.vif {
		t.Errorf("the adopted vxlan device has ifindex %d, want the existing %d "+
			"(it was rebuilt rather than adopted)", again.vif, tw.vif)
	}

	// A twin belonging to a DIFFERENT bridge domain is also not ours.
	if _, err := buildEVPNTwin("other", vx); err == nil {
		t.Error("adopted another bridge domain's twin devices")
	}
}

// TestEVPNScanCapsRemoteVTEPs: the FDB's size is decided by BGP peers, and each
// remote VTEP costs a dataplane interface id that is never reused. A peer
// advertising (or flapping) unbounded VTEPs must not be able to exhaust that
// space or grow the flood list without limit.
func TestEVPNScanCapsRemoteVTEPs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates netdevices")
	}
	defer robustness.LockE2E()()

	const vni = 5096
	brName, vxName, locName := config.VXLANTwinNames(vni)
	for _, n := range []string{vxName, locName, brName} {
		if l, err := netlink.LinkByName(n); err == nil {
			_ = netlink.LinkDel(l)
		}
	}
	tw, err := buildEVPNTwin("tenant", &config.VXLANConfig{
		VNI: vni, Local: netip.MustParseAddr("10.96.0.1"), EVPN: true})
	if err != nil {
		t.Fatalf("build the twin: %v", err)
	}
	t.Cleanup(func() {
		for _, l := range tw.links {
			_ = netlink.LinkDel(l)
		}
	})

	// More IMET routes than the cap allows, as zebra would write them.
	// Planted from i=1: i=0 would be 10.96.0.1, the twin's OWN local VTEP,
	// which evpnClassify filters as a tunnel pointing back at ourselves. That
	// would make every count below one short of the obvious arithmetic.
	const want = evpnMaxRemoteVTEPs + 50
	for i := 1; i <= want; i++ {
		dst := netip.AddrFrom4([4]byte{10, 96, byte(i / 250), byte(i%250 + 1)})
		// `append`, not `add`: the all-zero MAC is the flood list, and a list
		// is exactly what a multi-VTEP IMET set is.
		out, err := exec.Command("bridge", "fdb", "append", "00:00:00:00:00:00",
			"dev", vxName, "dst", dst.String(), "self", "permanent").CombinedOutput()
		if err != nil {
			t.Fatalf("plant entry %d (%s): %v %s", i, dst, err, out)
		}
	}

	got, _, err := evpnScan(newEVPNTwins([]*lcpEVPNTwin{tw}, nil))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	n := len(got["tenant"].Tunnels)
	if n != evpnMaxRemoteVTEPs {
		t.Errorf("%d remote VTEPs consumed from %d advertised, want the cap of %d: "+
			"a peer decides how many interface ids this router burns", n, want, evpnMaxRemoteVTEPs)
	}

	// The refusal count is a GAUGE of the current scan, not a running total.
	// It accumulated across scans at first, so a domain 50 VTEPs over the
	// limit read as thousands after an hour, and -- worse -- never came back
	// to zero once the fabric shrank under the cap. `show bridge-domains`
	// asks "is this domain over the limit now?"; only a gauge answers it.
	if r := tw.refused.Load(); r != uint64(want-evpnMaxRemoteVTEPs) {
		t.Errorf("refused = %d after one scan, want %d", r, want-evpnMaxRemoteVTEPs)
	}
	if _, _, err := evpnScan(newEVPNTwins([]*lcpEVPNTwin{tw}, nil)); err != nil {
		t.Fatalf("second scan: %v", err)
	}
	if r := tw.refused.Load(); r != uint64(want-evpnMaxRemoteVTEPs) {
		t.Errorf("refused = %d after a SECOND identical scan, want %d unchanged: "+
			"the column is accumulating scans rather than reporting the fabric", r,
			want-evpnMaxRemoteVTEPs)
	}

	// Shrink back under the limit: the gauge must return to zero.
	for i := evpnMaxRemoteVTEPs - 50; i <= want; i++ {
		dst := netip.AddrFrom4([4]byte{10, 96, byte(i / 250), byte(i%250 + 1)})
		_ = exec.Command("bridge", "fdb", "del", "00:00:00:00:00:00",
			"dev", vxName, "dst", dst.String(), "self").Run()
	}
	if _, _, err := evpnScan(newEVPNTwins([]*lcpEVPNTwin{tw}, nil)); err != nil {
		t.Fatalf("third scan: %v", err)
	}
	if r := tw.refused.Load(); r != 0 {
		t.Errorf("refused = %d after the fabric shrank back under the cap, want 0: "+
			"the domain is reported as over the limit for ever", r)
	}
}

// TestTwinFailureIsPrunedAndRetried: a domain whose twin could not be built is
// remembered so `show bridge-domains` can say why -- but that record has to
// have a way OUT, in both directions. If the domain leaves the config the
// record must go with it (otherwise the router reports a problem for a domain
// that no longer exists, forever), and if the obstruction is cleared the build
// must be retried (otherwise the operator does exactly what the message tells
// them to do and nothing happens until some unrelated commit).
func TestTwinFailureIsPrunedAndRetried(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates netdevices")
	}
	defer robustness.LockE2E()()

	const vni = 5095
	brName, vxName, locName := config.VXLANTwinNames(vni)
	cleanup := func() {
		for _, n := range []string{vxName, locName, brName} {
			if l, err := netlink.LinkByName(n); err == nil {
				_ = netlink.LinkDel(l)
			}
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	// Somebody else's bridge is squatting the name we derive.
	foreign := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: brName}}
	if err := netlink.LinkAdd(foreign); err != nil {
		t.Fatalf("create the foreign bridge: %v", err)
	}

	cfg := cfgFor("tenant", vni, "10.95.0.1")
	e := &Engine{candidate: cfg}
	m := newLCPManager(e, nil)
	e.lcp = m
	e.reconcileEVPNTwinsLocked(m, cfg)

	if info := e.EVPNTwins()["tenant"]; info.Up || info.Problem == "" {
		t.Fatalf("the refused build was not recorded: %+v", info)
	}

	// The operator removes the conflicting device and waits. Nothing else
	// happens -- no commit, no config change -- which is exactly the situation
	// the failure message puts them in.
	_ = netlink.LinkDel(foreign)
	problemsBefore := len(e.lcpProblems)
	e.superviseEVPNTwins(m)
	if info := e.EVPNTwins()["tenant"]; !info.Up {
		t.Errorf("the twin did not come back after the obstruction was removed "+
			"(%+v): EVPN stays dead until an unrelated commit", info)
	}
	// A retry must not leave commit problems behind for whoever commits next.
	if n := len(e.lcpProblems) - problemsBefore; n != 0 {
		t.Errorf("the background retry queued %d problem(s) for the next commit's "+
			"response: %v", n, e.lcpProblems[problemsBefore:])
	}

	// Someone deletes the twin's devices out from under the router. Nothing in
	// the config changed, so the reconcile's own snapshot still says the
	// domain is fine -- it has to ask the kernel to find out otherwise.
	cleanup()
	e.superviseEVPNTwins(m)
	if info := e.EVPNTwins()["tenant"]; !info.Up {
		t.Errorf("the twin was not rebuilt after its devices were deleted: %+v", info)
	}
	if _, missing := twinDevicesExist(t, vni); len(missing) > 0 {
		t.Errorf("devices still missing after the rebuild: %v", missing)
	}

	// And a failure that persists: the domain leaves EVPN while broken, so the
	// record must leave with it.
	cleanup()
	if err := netlink.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: brName}}); err != nil {
		t.Fatalf("re-create the foreign bridge: %v", err)
	}
	t.Cleanup(func() {
		if l, err := netlink.LinkByName(brName); err == nil {
			_ = netlink.LinkDel(l)
		}
	})
	e.reconcileEVPNTwinsLocked(m, cfg) // fails again, records the problem
	if info := e.EVPNTwins()["tenant"]; info.Problem == "" {
		t.Fatal("the second failure was not recorded")
	}
	out := cfgFor("tenant", vni, "10.95.0.1")
	out.Bridges["tenant"].VXLAN.EVPN = false // opted out
	e.reconcileEVPNTwinsLocked(m, out)
	if _, reported := e.EVPNTwins()["tenant"]; reported {
		t.Error("a domain that left EVPN is still reported as having a broken twin")
	}
}

// cfgFor is a config with one EVPN-enabled bridge domain.
func cfgFor(bd string, vni uint32, local string) *config.Config {
	c := config.New()
	c.Bridges = map[string]*config.BridgeDomain{bd: {VXLAN: &config.VXLANConfig{
		VNI: vni, Local: netip.MustParseAddr(local), EVPN: true}}}
	return c
}

// twinDevicesExist reports which of a VNI's three derived devices are present.
func twinDevicesExist(t *testing.T, vni uint32) (present, missing []string) {
	t.Helper()
	br, vx, bdl := config.VXLANTwinNames(vni)
	for _, n := range []string{br, vx, bdl} {
		if _, err := netlink.LinkByName(n); err == nil {
			present = append(present, n)
		} else {
			missing = append(missing, n)
		}
	}
	return present, missing
}

// TestEVPNTwinMovesWithoutDestroyingItself covers the reconcile paths where a
// twin CHANGES rather than appears or disappears -- the gap that let a silent,
// unrecoverable outage ship with a green suite.
//
// The devices are named from the VNI alone, so a domain that moves only its
// local VTEP rebuilds under the SAME names. The old code built first and
// deleted second, and the delete looked devices up BY NAME: it found its own
// ownership alias on the freshly built devices and deleted them. The domain
// was left with no twin while the published snapshot said it had one, so no
// later commit ever repaired it -- EVPN dead until a restart, showing only
// `learned none`, which is what a healthy idle fabric shows too.
func TestEVPNTwinMovesWithoutDestroyingItself(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: creates netdevices")
	}
	defer robustness.LockE2E()()

	cleanup := func(vnis ...uint32) {
		for _, vni := range vnis {
			br, vx, bdl := config.VXLANTwinNames(vni)
			for _, n := range []string{vx, bdl, br} {
				if l, err := netlink.LinkByName(n); err == nil {
					_ = netlink.LinkDel(l)
				}
			}
		}
	}

	for _, tc := range []struct {
		name       string
		from, to   *config.Config
		wantVNI    uint32
		alsoAbsent uint32 // a VNI whose devices must NOT survive (0 = none)
	}{
		{
			name:    "the local VTEP moves, the VNI does not",
			from:    cfgFor("tenant", 4301, "10.9.0.1"),
			to:      cfgFor("tenant", 4301, "10.9.0.2"),
			wantVNI: 4301,
		},
		{
			name:       "the VNI moves",
			from:       cfgFor("tenant", 4302, "10.9.0.1"),
			to:         cfgFor("tenant", 4303, "10.9.0.1"),
			wantVNI:    4303,
			alsoAbsent: 4302,
		},
		{
			// The names are the same but the OWNER changes, so the build must
			// find its predecessor already gone rather than refusing itself.
			name:    "the bridge domain is renamed, keeping its VNI",
			from:    cfgFor("tenant", 4304, "10.9.0.1"),
			to:      cfgFor("tenant2", 4304, "10.9.0.1"),
			wantVNI: 4304,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cleanup(4301, 4302, 4303, 4304)
			t.Cleanup(func() { cleanup(4301, 4302, 4303, 4304) })
			e := &Engine{}
			m := newLCPManager(e, nil)

			e.reconcileEVPNTwinsLocked(m, tc.from)
			if _, missing := twinDevicesExist(t, tc.from.Bridges[bdName(tc.from)].VXLAN.VNI); len(missing) > 0 {
				t.Fatalf("the initial twin was not built: missing %v", missing)
			}
			e.reconcileEVPNTwinsLocked(m, tc.to)

			present, missing := twinDevicesExist(t, tc.wantVNI)
			if len(missing) > 0 {
				t.Errorf("after the move, %v are GONE (present: %v) -- the domain has no "+
					"twin, and the snapshot below claims it does, so no later commit "+
					"repairs it", missing, present)
			}
			if tc.alsoAbsent != 0 {
				if p, _ := twinDevicesExist(t, tc.alsoAbsent); len(p) > 0 {
					t.Errorf("the OLD twin's devices %v survived the move", p)
				}
			}
			// The snapshot must describe reality, and it must describe the NEW
			// state -- a stale entry is what makes the failure permanent.
			snap := m.twins.Load()
			bd := bdName(tc.to)
			tw := snap.byBD[bd]
			if tw == nil {
				t.Fatalf("the snapshot has no twin for %q after the move", bd)
			}
			wantLocal := tc.to.Bridges[bd].VXLAN.Local
			if tw.vni != tc.wantVNI || tw.local != wantLocal {
				t.Errorf("the snapshot holds vni %d local %s, want %d/%s: it describes the "+
					"state BEFORE the move", tw.vni, tw.local, tc.wantVNI, wantLocal)
			}
			// And the device it names must be the one that exists.
			vx := func() string { _, v, _ := config.VXLANTwinNames(tc.wantVNI); return v }()
			l, err := netlink.LinkByName(vx)
			if err != nil {
				t.Fatalf("%s missing: %v", vx, err)
			}
			if l.Attrs().Index != tw.vif {
				t.Errorf("the snapshot points at ifindex %d but %s is %d: FDB rows for the "+
					"live device would match no twin", tw.vif, vx, l.Attrs().Index)
			}
		})
	}
}

// bdName returns the single bridge-domain name in a test config.
func bdName(c *config.Config) string {
	for n := range c.Bridges {
		return n
	}
	return ""
}
