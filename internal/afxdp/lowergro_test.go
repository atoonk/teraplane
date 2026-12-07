package afxdp

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
)

// TestDecideGROOffloads pins the policy and, as importantly, the names: the
// kernel string set calls GRO rx-gro, not the generic-receive-offload that
// `ethtool -k` prints, and a policy keyed on the ethtool spelling matches
// nothing and changes nothing without a word.
func TestDecideGROOffloads(t *testing.T) {
	on := featureState{active: true, changeable: true}
	fixed := featureState{active: true, changeable: false}
	off := featureState{active: false, changeable: true}

	turn, stuck := decideGROOffloads(map[string]featureState{
		"rx-gro": on, "rx-gro-hw": fixed, "rx-lro": off,
		"generic-receive-offload": on, // the ethtool spelling is not a string-set name
	})
	if !reflect.DeepEqual(turn, []string{"rx-gro"}) || !reflect.DeepEqual(stuck, []string{"rx-gro-hw"}) {
		t.Fatalf("turnOff=%v stuck=%v", turn, stuck)
	}
	if turn, stuck := decideGROOffloads(map[string]featureState{"rx-gro": off}); turn != nil || stuck != nil {
		t.Fatalf("nothing on: turnOff=%v stuck=%v", turn, stuck)
	}
	if got := groFlags([]string{"rx-gro", "rx-lro"}); got != "gro off lro off" {
		t.Fatalf("groFlags = %q", got)
	}
}

// TestLowerDevices walks a fake sysfs: a VLAN on a bond reaches the bond and
// both members, once each; a VLAN whose lower link is not visible is reported
// stranded; a veth (iflink is its peer) is not.
func TestLowerDevices(t *testing.T) {
	root := t.TempDir()
	old := sysNet
	sysNet = root
	defer func() { sysNet = old }()

	mk := func(dev string, idx, link int, devtype string, lower ...string) {
		d := filepath.Join(root, dev)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(d, "ifindex"), []byte(strconv.Itoa(idx)+"\n"), 0o644)
		os.WriteFile(filepath.Join(d, "iflink"), []byte(strconv.Itoa(link)+"\n"), 0o644)
		ue := "INTERFACE=" + dev + "\n"
		if devtype != "" {
			ue += "DEVTYPE=" + devtype + "\n"
		}
		os.WriteFile(filepath.Join(d, "uevent"), []byte(ue), 0o644)
		for _, l := range lower {
			os.Symlink("../"+l, filepath.Join(d, "lower_"+l))
		}
	}
	mk("eth1", 2, 2, "")
	mk("eth2", 3, 3, "")
	mk("bond0", 4, 4, "bond", "eth1", "eth2")
	mk("bond0.7", 5, 4, "vlan", "bond0")
	mk("vlan.9", 6, 99, "vlan") // parent in another namespace
	mk("veth0", 7, 8, "")       // peer in another namespace

	if l, s := lowerDevices("bond0.7"); !reflect.DeepEqual(l, []string{"bond0", "eth1", "eth2"}) || s {
		t.Fatalf("bond0.7: lower=%v stranded=%v", l, s)
	}
	if l, s := lowerDevices("vlan.9"); len(l) != 0 || !s {
		t.Fatalf("vlan.9: lower=%v stranded=%v", l, s)
	}
	if l, s := lowerDevices("veth0"); len(l) != 0 || s {
		t.Fatalf("veth0: lower=%v stranded=%v", l, s)
	}
	// Native mode never touches anything, whatever is below.
	if g := reconcileLowerGRO("bond0.7", "native"); g != nil {
		t.Fatalf("native mode produced a tuning: %+v", g)
	}
}
