//go:build linux

package afxdp

import (
	"os"
	"path/filepath"
	"testing"
)

// The sweep restores what a dead daemon changed, leaves a live owner's entries
// alone, and drops entries for devices that were recreated or are gone.
func TestRecoverHostSettingsSweep(t *testing.T) {
	journalDir = t.TempDir()
	defer func() { journalDir = "/run/teraplane/host-settings" }()

	idx := map[string]int{"eth9": 7, "eth8": 8, "eth7": 9}
	oldIdx, oldRestore, oldStart := netInterfaceIndex, restoreEntry, procStart
	defer func() { netInterfaceIndex, restoreEntry, procStart = oldIdx, oldRestore, oldStart }()
	netInterfaceIndex = func(n string) (int, error) {
		if i, ok := idx[n]; ok {
			return i, nil
		}
		return 0, os.ErrNotExist
	}
	const live, dead, reused = 100, 200, 300
	procStart = func(pid int) (uint64, error) {
		switch pid {
		case live:
			return 5, nil
		case reused:
			return 99, nil // the pid exists, but it is a different process now
		}
		return 0, os.ErrNotExist
	}
	var restored []string
	restoreEntry = func(e journalEntry) error { restored = append(restored, e.Ifname+"."+e.Kind); return nil }

	for _, e := range []journalEntry{
		{Ifname: "eth9", Ifindex: 7, Kind: jChannels, PID: dead, PIDStart: 1, Queues: 4},                            // restore
		{Ifname: "eth9", Ifindex: 7, Kind: jGRO, PID: reused, PIDStart: 1, FeaturesOn: []string{"rx-gro"}},          // restore
		{Ifname: "eth8", Ifindex: 8, Kind: jVLAN, PID: live, PIDStart: 5, FeaturesOn: []string{"rx-vlan-hw-parse"}}, // keep
		{Ifname: "eth7", Ifindex: 3, Kind: jChannels, PID: dead, PIDStart: 1, Queues: 4},                            // recreated: drop
		{Ifname: "gone0", Ifindex: 4, Kind: jChannels, PID: dead, PIDStart: 1, Queues: 4},                           // gone: drop
	} {
		if err := writeJournal(e); err != nil {
			t.Fatal(err)
		}
	}
	RecoverHostSettings()

	want := map[string]bool{"eth9.channels": true, "eth9.gro": true}
	if len(restored) != len(want) {
		t.Fatalf("restored %v, want %v", restored, want)
	}
	for _, r := range restored {
		if !want[r] {
			t.Fatalf("restored %v, want %v", restored, want)
		}
	}
	left, _ := filepath.Glob(filepath.Join(journalDir, "*.json"))
	if len(left) != 1 || filepath.Base(left[0]) != "eth8.vlan-offload.json" {
		t.Fatalf("left %v, want only the live owner's entry", left)
	}
}

func TestProcStartOfSelf(t *testing.T) {
	s, err := procStart(os.Getpid())
	if err != nil || s == 0 {
		t.Fatalf("procStart(self) = %d, %v", s, err)
	}
	if !ownerAlive(os.Getpid(), s) || ownerAlive(os.Getpid(), s+1) {
		t.Fatal("ownerAlive does not match on start time")
	}
}
