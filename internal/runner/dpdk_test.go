package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/config"
)

// The device string handed to dpdk.Open is derived from the interface, and
// two derivations matter: a bare name is the device (a kernel netdev the
// backend resolves), and a net_af_packet vdev gets qpairs=<queues> appended
// unless the operator wrote one, because without it the PMD opens one pair
// whatever `queues` says.
func TestDpdkDeviceString(t *testing.T) {
	cases := []struct {
		name         string
		ifc          *config.Interface
		rx, tx       int
		wantDev, arg string
	}{
		{"eno2", &config.Interface{Driver: "dpdk"}, 4, 4, "eno2", ""},
		{"dp0", &config.Interface{Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "0000:c1:00.1", DevArgs: "rx_vec_en=0"}}, 4, 4, "0000:c1:00.1", "rx_vec_en=0"},
		{"dv0", &config.Interface{Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "net_af_packet0,iface=veth1"}}, 2, 2, "net_af_packet0,iface=veth1,qpairs=2", ""},
		// Beside a wider interface: one receive queue, a transmit queue per
		// worker. A pair is one of each, so the wider count decides.
		{"dv1", &config.Interface{Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "net_af_packet0,iface=veth1"}}, 1, 4, "net_af_packet0,iface=veth1,qpairs=4", ""},
		{"dv2", &config.Interface{Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "net_af_packet0,iface=veth1,qpairs=8"}}, 4, 4, "net_af_packet0,iface=veth1,qpairs=8", ""},
		{"dv3", &config.Interface{Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "net_af_packet0,iface=veth1", DevArgs: "qpairs=8"}}, 4, 4, "net_af_packet0,iface=veth1", "qpairs=8"},
		{"dt0", &config.Interface{Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "net_tap0,iface=tap9"}}, 4, 4, "net_tap0,iface=tap9", ""},
	}
	for _, c := range cases {
		dev, arg := dpdkDeviceString(c.name, c.ifc, c.rx, c.tx)
		if dev != c.wantDev || arg != c.arg {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", c.name, dev, arg, c.wantDev, c.arg)
		}
	}
}

// DPDK's environment is fixed by the first Open, and a process whose first
// device is a virtual one can never open a PCI device afterwards. The open
// order therefore puts dpdk PCI devices first and leaves everything else in
// its place; port numbering (the index) is untouched.
func TestDpdkOpenOrder(t *testing.T) {
	cfg := &config.Config{Interfaces: map[string]*config.Interface{
		"a0":   {Driver: "afpacket"},
		"dv0":  {Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "net_af_packet0,iface=veth1"}},
		"eno2": {Driver: "dpdk"},
		"dp0":  {Driver: "dpdk", DPDK: &config.DPDKConfig{Device: "0000:c1:00.1"}},
		"m0":   {Driver: "memif"},
	}}
	names := []string{"a0", "dv0", "eno2", "dp0", "m0"}
	got := dpdkOpenOrder(cfg, names)
	want := []int{2, 3, 0, 1, 4}
	if len(got) != len(want) {
		t.Fatalf("order %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
	// No dpdk at all: identity, so the mixed-driver topology is unchanged
	// by this code existing.
	plain := []string{"a0", "m0"}
	if o := dpdkOpenOrder(cfg, plain); o[0] != 0 || o[1] != 1 {
		t.Fatalf("plain order %v", o)
	}
}

// A Mellanox card taken from the kernel is refused before the EAL is
// touched, because DPDK's own error for it ("-12 Cannot allocate memory",
// observed on sao-1) sends the reader after hugepages instead of after the
// binding. Everything else -- another vendor's card on vfio-pci, a ConnectX
// still on mlx5_core, a vdev, an address this box does not have -- passes
// through untouched.
func TestDpdkBifurcatedRefusal(t *testing.T) {
	root := t.TempDir()
	old := sysfsPCIRoot
	sysfsPCIRoot = root
	t.Cleanup(func() { sysfsPCIRoot = old })

	dev := func(bdf, vendor, driver string) {
		dir := filepath.Join(root, bdf)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "vendor"), []byte(vendor+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if driver != "" {
			if err := os.Symlink(filepath.Join(root, "drivers", driver), filepath.Join(dir, "driver")); err != nil {
				t.Fatal(err)
			}
		}
	}
	dev("0000:c1:00.1", "0x15b3", "vfio-pci")  // the rig's eno2, devbound
	dev("0000:c1:00.0", "0x15b3", "mlx5_core") // bifurcated: fine
	dev("0000:01:00.0", "0x8086", "vfio-pci")  // Intel on vfio: fine
	dev("0000:02:00.0", "0x15b3", "")          // bound to nothing: let the EAL speak

	for _, c := range []struct {
		device string
		refuse bool
	}{
		{"0000:c1:00.1", true},
		{"0000:c1:00.1,rx_vec_en=0", true}, // packetio appends devargs to Mellanox
		{"0000:c1:00.0", false},
		{"0000:01:00.0", false},
		{"0000:02:00.0", false},
		{"net_af_packet0,iface=veth1", false},
		{"0000:99:00.0", false}, // not on this box
	} {
		err := dpdkBifurcatedRefusal(c.device)
		if c.refuse && err == nil {
			t.Errorf("%s: expected a refusal", c.device)
		}
		if !c.refuse && err != nil {
			t.Errorf("%s: unexpected refusal: %v", c.device, err)
		}
		if c.refuse && err != nil && !strings.Contains(err.Error(), "--bind=mlx5_core") {
			t.Errorf("%s: the refusal must say how to undo it: %v", c.device, err)
		}
	}
}

// A port restart re-probes every dpdk device. The ENA PMD cannot be probed
// twice in one process, so a device on it blocks the restart with a reason
// that names the port, the PMD and the device; every other PMD does not.
func TestDpdkReopenBlocker(t *testing.T) {
	ena := DpdkPortInfo{Device: "0000:00:06.0", Driver: "net_ena"}
	got := dpdkReopenBlocker("ens6", ena)
	for _, want := range []string{"ens6", "net_ena", "0000:00:06.0", "cannot be reopened"} {
		if !strings.Contains(got, want) {
			t.Errorf("blocker %q lacks %q", got, want)
		}
	}
	for _, drv := range []string{"mlx5_pci", "net_ixgbe", "net_af_packet", ""} {
		if got := dpdkReopenBlocker("dp0", DpdkPortInfo{Device: "x", Driver: drv}); got != "" {
			t.Errorf("%s: blocked a restart: %q", drv, got)
		}
	}
}

// A dpdk port is opened with a frame that must carry the largest MTU of the
// pool tier the config selects, because `mtu` can be raised to that value
// without a restart. The middle tier once got a 4096-byte frame, which
// carries 3776 bytes where its largest MTU needs 4036, and every dpdk port
// with an mtu of 1967 to 4014 refused to open. Checked for every MTU a config
// can name, so a new tier or a changed boundary cannot bring it back.
func TestDpdkFrameCarriesTierMTU(t *testing.T) {
	for mtu := 68; mtu <= config.MaxMTU; mtu++ {
		buf := config.PoolBufSizeFor(mtu)
		frame := dpdkFrameSizeFor(buf)
		if frame&(frame-1) != 0 {
			t.Fatalf("mtu %d: frame %d is not a power of two", mtu, frame)
		}
		carries, needs := frame-dpdkFrameOverhead, config.PoolMTUCeiling(buf)+dpdkHeaderRoom
		if carries < needs {
			t.Fatalf("mtu %d (pool buffer %d): a %d-byte frame carries %d and the tier's largest MTU needs %d",
				mtu, buf, frame, carries, needs)
		}
	}
	// The sizes themselves, because each one is hugepage memory per port:
	// a change here is a change to what a deployment has to reserve.
	for _, c := range []struct{ buf, frame int }{
		{config.PoolBufSizeDefault, 4096},
		{config.PoolBufSizeMid, 8192},
		{config.PoolBufSizeJumbo, 16384},
	} {
		if got := dpdkFrameSizeFor(c.buf); got != c.frame {
			t.Errorf("pool buffer %d: frame %d, want %d", c.buf, got, c.frame)
		}
	}
}

// A refill that failed is no lost packet on a Mellanox card.
func TestDpdkLostPackets(t *testing.T) {
	for driver, want := range map[string]uint64{"mlx5_pci": 3, "net_ixgbe": 1023, "net_ena": 1023, "": 1023} {
		if got := (DpdkPortInfo{Driver: driver, Missed: 3, NoBuffer: 1020, InErrors: 7}).Lost(); got != want {
			t.Errorf("%q: %d lost, want %d", driver, got, want)
		}
	}
}
