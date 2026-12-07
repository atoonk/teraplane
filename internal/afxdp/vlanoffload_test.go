package afxdp

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/atoonk/teraplane/internal/robustness"
)

// TestDecideVlanOffloads pins the policy a physical IPv6 trial had to discover
// by measurement: on a port carrying 802.1Q subinterfaces, an RX VLAN offload
// is not tuning, it is a correctness fault. AF_XDP reads the frame the driver
// left in the UMEM, so a tag lifted into a descriptor is beyond our reach (see
// the file comment for why recovery is closed to us), and the frame is
// classified to the parent port with nothing dropped and no counter moved.
func TestDecideVlanOffloads(t *testing.T) {
	on := featureState{active: true, changeable: true}
	off := featureState{active: false, changeable: true}
	fixedOn := featureState{active: true, changeable: false}
	fixedOff := featureState{active: false, changeable: false}

	cases := []struct {
		name        string
		have        map[string]featureState
		hasVLANs    bool
		wantTurnOff []string
		wantStuck   []string
	}{
		{
			name:     "no subinterfaces: a stripped tag costs nothing, leave the NIC alone",
			have:     map[string]featureState{"rx-vlan-hw-parse": on, "rx-vlan-filter": on},
			hasVLANs: false,
		},
		{
			name:        "the ixgbe default: both on, both must go",
			have:        map[string]featureState{"rx-vlan-hw-parse": on, "rx-vlan-filter": on},
			hasVLANs:    true,
			wantTurnOff: []string{"rx-vlan-hw-parse", "rx-vlan-filter"},
		},
		{
			name:        "the reported bug: stripping on, filtering already off",
			have:        map[string]featureState{"rx-vlan-hw-parse": on, "rx-vlan-filter": off},
			hasVLANs:    true,
			wantTurnOff: []string{"rx-vlan-hw-parse"},
		},
		{
			name:     "an already-correct NIC is not touched",
			have:     map[string]featureState{"rx-vlan-hw-parse": off, "rx-vlan-filter": off},
			hasVLANs: true,
		},
		{
			name:      "fixed-on is reported, not corrected: refusing would take out a working box",
			have:      map[string]featureState{"rx-vlan-hw-parse": fixedOn},
			hasVLANs:  true,
			wantStuck: []string{"rx-vlan-hw-parse"},
		},
		{
			name:     "fixed-off needs nothing said about it",
			have:     map[string]featureState{"rx-vlan-hw-parse": fixedOff},
			hasVLANs: true,
		},
		{
			name:     "a driver that reports neither feature (veth) is left alone",
			have:     map[string]featureState{"tx-checksumming": on},
			hasVLANs: true,
		},
		{
			name:        "one changeable, one fixed: correct what we can, say the rest",
			have:        map[string]featureState{"rx-vlan-hw-parse": on, "rx-vlan-filter": fixedOn},
			hasVLANs:    true,
			wantTurnOff: []string{"rx-vlan-hw-parse"},
			wantStuck:   []string{"rx-vlan-filter"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			turnOff, stuck := decideVlanOffloads(tc.have, tc.hasVLANs)
			if strings.Join(turnOff, ",") != strings.Join(tc.wantTurnOff, ",") {
				t.Errorf("turnOff = %v, want %v", turnOff, tc.wantTurnOff)
			}
			if strings.Join(stuck, ",") != strings.Join(tc.wantStuck, ",") {
				t.Errorf("stuck = %v, want %v", stuck, tc.wantStuck)
			}
		})
	}
}

// Every feature this package will disable must have an operator-facing
// explanation. The log line and the error both interpolate it, so a name added
// without one prints an empty clause during an incident.
func TestVlanOffloadNamesAllExplained(t *testing.T) {
	for _, name := range vlanOffloadNames {
		why, ok := vlanOffloadWhy[name]
		if !ok || strings.TrimSpace(why) == "" {
			t.Errorf("%s has no entry in vlanOffloadWhy", name)
		}
	}
}

// Every feature must map to the shorthand `ethtool -K` accepts.
func TestVlanOffloadFlagsAreEthtoolNames(t *testing.T) {
	for _, name := range vlanOffloadNames {
		if _, ok := vlanOffloadFlag[name]; !ok {
			t.Errorf("%s has no ethtool -K shorthand", name)
		}
	}
	if got := ethtoolFlags(vlanOffloadNames); got != "rxvlan off rx-vlan-filter off" {
		t.Errorf("ethtoolFlags = %q", got)
	}
}

// featureBlocks sizes the ethtool bitmap. Off by one here means either a short
// buffer handed to an ioctl, or a feature silently unreachable.
func TestFeatureBlocks(t *testing.T) {
	for _, tc := range []struct{ n, want int }{
		{0, 0}, {1, 1}, {31, 1}, {32, 1}, {33, 2}, {64, 2}, {65, 3}, {96, 3},
	} {
		if got := featureBlocks(tc.n); got != tc.want {
			t.Errorf("featureBlocks(%d) = %d, want %d", tc.n, got, tc.want)
		}
	}
}

// The warning is read during an incident by someone who did not build this. It
// has to name the interface, what changed, why it matters, and the behaviour
// that will surprise them: a clean shutdown puts the offload back.
func TestVlanTuningStringSaysTheConsequence(t *testing.T) {
	var nilT *vlanTuning
	if nilT.String() != "" {
		t.Error("nil tuning should render as empty")
	}
	s := (&vlanTuning{ifname: "eno2", turned: []string{"rx-vlan-hw-parse"}}).String()
	// The remediation must match what the docs tell operators to type
	// (interfaces.mdx says `rxvlan off`). Modern ethtool accepts the kernel's
	// internal name too, so this is about recognisability, not correctness.
	for _, want := range []string{"eno2", "restores it", "ethtool -K eno2 rxvlan off"} {
		if !strings.Contains(s, want) {
			t.Errorf("the note does not mention %q:\n%s", want, s)
		}
	}
}

// Two ports on one netdev. The second finds the offload ALREADY off, because
// the first turned it off — so its decideVlanOffloads has nothing to do. If
// that short-circuits before the refcount, the second port holds no reference
// and the first port's Close re-enables the offload underneath it, leaving a
// live port silently deaf on its subinterfaces.
//
// The refcount block existed for exactly this case and the ordering meant it
// could never fire. Nothing tested it.
func TestVlanOffloadRefcountSurvivesASecondPort(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root: needs a netdev whose features can be changed")
	}
	defer robustness.LockE2E()()
	const ifn = "vorc0"
	exec.Command("ip", "link", "del", ifn).Run()
	if err := exec.Command("ip", "link", "add", ifn, "type", "veth",
		"peer", "name", ifn+"p").Run(); err != nil {
		t.Skipf("cannot create veth: %v", err)
	}
	defer exec.Command("ip", "link", "del", ifn).Run()

	active := func() bool {
		have, _, err := getFeatures(ifn)
		if err != nil {
			t.Fatalf("getFeatures: %v", err)
		}
		return have["rx-vlan-hw-parse"].active
	}
	if !active() {
		t.Skip("this kernel's veth does not enable rx-vlan-hw-parse; nothing to reconcile")
	}

	first, err := reconcileVlanOffloads(ifn, true)
	if err != nil {
		t.Fatalf("first port: %v", err)
	}
	if first == nil || active() {
		t.Fatal("the first port did not disable the offload")
	}
	second, err := reconcileVlanOffloads(ifn, true)
	if err != nil {
		t.Fatalf("second port: %v", err)
	}
	if second == nil {
		t.Fatal("the second port got no handle, so it holds no reference and " +
			"the first port's close will re-enable the offload under it")
	}

	first.restore()
	if active() {
		t.Fatal("the first port's close re-enabled the offload while a second " +
			"port is still bound: that port is now silently deaf on its VLANs")
	}
	second.restore()
	if !active() {
		t.Fatal("the last close did not restore the offload")
	}

	// A stale double-close must not decrement a reference a later port took.
	third, err := reconcileVlanOffloads(ifn, true)
	if err != nil || third == nil {
		t.Fatalf("third port: %v", err)
	}
	first.restore() // stale handle from a port that is long gone
	if active() {
		t.Fatal("a stale restore re-enabled the offload under a live port")
	}
	third.restore()
}
